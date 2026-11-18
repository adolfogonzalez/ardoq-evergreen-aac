"""Cached Microsoft Entra ID access tokens for Azure REST APIs."""

import logging
import threading
import time
from typing import Any, Callable, Optional, Protocol, Tuple

from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.security import sanitize_for_log

TOKEN_REFRESH_MARGIN_SECONDS = 120


class TokenCredential(Protocol):
    def get_token(self, *scopes: str) -> Any: ...


class EntraTokenCache:
    """Returns a bearer token for one scope, refreshing it shortly before expiry.

    Safe to share between threads: the token and its expiry are replaced together,
    and one thread refreshes while the others wait for its result.
    """

    def __init__(
        self,
        credential: TokenCredential,
        scope: str,
        service_name: str,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.EntraTokenCache")
        self._credential = credential
        self._scope = scope
        self._service_name = service_name
        self._clock = clock
        # (token, expires_on) as one value, so a reader never pairs a token with
        # another token's expiry.
        self._cached: Optional[Tuple[str, float]] = None
        self._refresh_lock = threading.Lock()

    def bearer_token(self) -> str:
        token = self._fresh_token()
        if token is None:
            with self._refresh_lock:
                # Checked again: another thread may have refreshed while this one waited.
                token = self._fresh_token()
                if token is None:
                    token = self._refresh()
        return token

    def _fresh_token(self) -> Optional[str]:
        cached = self._cached
        if cached is None or not cached[0]:
            return None
        if self._clock() >= cached[1] - TOKEN_REFRESH_MARGIN_SECONDS:
            return None
        return cached[0]

    def _refresh(self) -> str:
        try:
            access_token = self._credential.get_token(self._scope)
        except Exception as error:
            self._log.error(
                "Could not obtain a %s token: %s", self._service_name, sanitize_for_log(error)
            )
            raise APIError(f"Could not authenticate to {self._service_name}.") from error
        token = str(access_token.token)
        self._cached = (token, float(getattr(access_token, "expires_on", 0)))
        return token

    def close(self) -> None:
        """Closes the underlying credential transport when supported."""
        close_fn = getattr(self._credential, "close", None)
        if callable(close_fn):
            close_fn()
