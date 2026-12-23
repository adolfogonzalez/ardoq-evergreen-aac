import itertools
import logging
import threading
from typing import Any, Optional, Protocol

from ld_openfeature import LaunchDarklyProvider
from ldclient.config import Config as LDConfig
from openfeature import api as openfeature_api
from openfeature.client import OpenFeatureClient

# openfeature is a namespace package whose py.typed marker does not cover this
# subpackage; pyright still reads its typed source.
from openfeature.evaluation_context import (  # pyright: ignore[reportMissingTypeStubs]
    EvaluationContext,
)
from openfeature.provider.no_op_provider import (  # pyright: ignore[reportMissingTypeStubs]
    NoOpProvider,
)

from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.security import sanitize_for_log

FEATURE_FLAG_CONTEXT_KEY: str = "ardoq-sync"

# How long close() waits for the provider to flush and stop.
PROVIDER_STOP_WAIT_SECONDS: float = 5.0
_DOMAIN_NUMBERS = itertools.count(1)
# Initial LaunchDarkly connection timeout.
PROVIDER_START_WAIT_SECONDS: float = 5.0


class FeatureFlags(Protocol):
    """What the sync reads flags through; FeatureFlagClient is the production source."""

    def is_enabled(self, flag_key: str, default: bool = False) -> bool: ...

    def close(self) -> None: ...


class FeatureFlagClient:
    """
    Vendor-neutral feature flag client using OpenFeature with the LaunchDarkly
    server provider (``launchdarkly-openfeature-server``).

    Fail-safe by design: if the SDK key is missing or the LaunchDarkly service
    cannot be reached, construction raises ConfigurationError so the sync aborts
    rather than running against unknown flag state.
    """

    def __init__(self, sdk_key: Optional[str]) -> None:
        self._log = logging.getLogger(f"{__name__}.FeatureFlagClient")
        self._client: Optional[OpenFeatureClient] = None
        self._provider: Optional[LaunchDarklyProvider] = None
        # A domain of its own: closing this client stops this client's provider and
        # no other that the process registered with OpenFeature.
        self._domain = f"{FEATURE_FLAG_CONTEXT_KEY}-{next(_DOMAIN_NUMBERS)}"
        self._registered = False
        self._stopped = threading.Event()

        if not sdk_key:
            msg = "LAUNCHDARKLY_SDK_KEY not configured - aborting sync (Fail-Safe)."
            self._log.critical(msg)
            raise ConfigurationError(msg)

        try:
            # The provider owns its LaunchDarkly client; set_provider_and_wait blocks
            # until initialisation settles so a flag read never races the connection.
            provider = LaunchDarklyProvider(
                LDConfig(sdk_key=sdk_key), start_wait=PROVIDER_START_WAIT_SECONDS
            )
            self._provider = provider
            self._signal_when_stopped(provider)
            self._registered = True
            openfeature_api.set_provider_and_wait(provider, self._domain)

            if not provider.client.is_initialized():
                raise ConfigurationError(
                    "LaunchDarkly client failed to initialize (timeout/unreachable)."
                )

            self._client = openfeature_api.get_client(self._domain)
            self._log.info("LaunchDarkly OpenFeature provider initialised.")
        except ConfigurationError:
            self.close()
            raise
        except Exception as e:
            self.close()
            # Several SDK errors stringify to "", which would hide the cause.
            detail = sanitize_for_log(e) or type(e).__name__
            self._log.critical(
                "LaunchDarkly initialisation failed: %s. Aborting sync (Fail-Safe).", detail
            )
            raise ConfigurationError(
                f"LaunchDarkly initialisation failed: {detail}. Aborting sync (Fail-Safe)."
            ) from e

    def is_enabled(self, flag_key: str, default: bool = False) -> bool:
        """
        Evaluates a boolean flag. An evaluation error or a closed client aborts the
        sync rather than silently falling back, so a degraded flag service cannot
        flip connectors or destructive features on.
        """
        if self._client is None:
            raise ConfigurationError("FeatureFlagClient is closed - aborting sync (Fail-Safe).")
        try:
            ctx = EvaluationContext(targeting_key=FEATURE_FLAG_CONTEXT_KEY)
            return bool(self._client.get_boolean_value(flag_key, default, ctx))
        except Exception as e:
            self._log.error(
                "Flag evaluation failed for '%s': %s. Aborting sync (Fail-Safe).",
                sanitize_for_log(flag_key, 120),
                sanitize_for_log(e),
            )
            raise ConfigurationError(
                f"Flag evaluation failed for '{sanitize_for_log(flag_key, 120)}': "
                f"{sanitize_for_log(e)}. Aborting sync (Fail-Safe)."
            ) from e

    def _signal_when_stopped(self, provider: Any) -> None:
        """Makes ``provider`` set ``_stopped`` once its own shutdown has run.
        OpenFeature shuts a replaced provider down on a thread of its own; this is
        how ``close`` knows the LaunchDarkly client has flushed and stopped."""
        shutdown = provider.shutdown
        stopped = self._stopped

        def shut_down() -> None:
            try:
                shutdown()
            finally:
                stopped.set()

        provider.shutdown = shut_down

    def close(self) -> None:
        """Shuts this client's provider down, and no other: its domain is given a
        provider that does nothing, which makes OpenFeature stop the one it
        replaces, and the stop is waited for. Safe to call more than once."""
        self._client = None
        self._provider = None
        if not self._registered:
            return
        self._registered = False
        try:
            openfeature_api.set_provider(NoOpProvider(), self._domain)
            if self._stopped.wait(PROVIDER_STOP_WAIT_SECONDS):
                self._log.debug("OpenFeature provider shut down.")
            else:
                self._log.debug("OpenFeature provider did not stop in time.")
        except Exception as e:
            self._log.debug("OpenFeature shutdown error (non-fatal): %s", sanitize_for_log(e))
