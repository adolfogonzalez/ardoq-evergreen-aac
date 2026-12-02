"""`ardoq-sync-api` entry point: runs the API under uvicorn behind the gateway.

The web framework comes with the api extra, which a plain install does not hold,
so nothing of it is imported until the command has checked for it and can say
what to install.
"""

import argparse
import logging
import os
import sys
from importlib import util
from typing import List, Optional, Sequence

from ardoq_sync.api.settings import ApiSettings
from ardoq_sync.utils.cribl import attach_cribl_handler
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.logging import setup_root_logger
from ardoq_sync.utils.security import sanitize_for_log

logger = logging.getLogger(__name__)

API_EXTRA_INSTALL = "pip install 'ardoq-sync[api]'"
# What the API imports beyond a plain install.
REQUIRED_MODULES = ("fastapi", "uvicorn", "jwt", "anyio")


def missing_api_modules() -> List[str]:
    """The modules of the api extra that cannot be imported here."""
    return [name for name in REQUIRED_MODULES if util.find_spec(name) is None]


def attach_log_forwarding() -> None:
    """Forwards logs and audit events to Cribl (ADR 0006) with the settings in the
    API's own environment: ``CRIBL_INGEST_URL``, ``CRIBL_AUTH_TOKEN`` and
    ``CRIBL_LOG_LEVEL``, as the canonical job reads them.

    The API never reads API Management: the identity that could would read every
    engine secret there. Without a URL the API still runs, but logs stay local,
    which is reported at start-up.
    """
    if not os.environ.get("CRIBL_INGEST_URL"):
        logger.warning("CRIBL_INGEST_URL is not set; API logs are not forwarded to Cribl.")
        return
    from ardoq_sync.engine_settings import EngineSettings
    from ardoq_sync.settings_sources import EnvironmentSettings

    settings = EngineSettings.load_log_forwarding(EnvironmentSettings(os.environ))
    attach_cribl_handler(
        settings.cribl_ingest_url, settings.cribl_auth_token, settings.cribl_log_level
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ardoq-sync-api",
        description="The ardoq-sync control-plane API, served by uvicorn. It takes no "
        "arguments: every setting is an ARDOQ_API_* environment variable.",
    )
    parser.parse_args(argv)
    missing = missing_api_modules()
    if missing:
        # Logging is not set up yet, and the names are this module's own.
        sys.stderr.write(
            f"Cannot start the API: ardoq-sync-api needs {', '.join(missing)}, which the "
            f"api extra installs: {API_EXTRA_INSTALL}\n"
        )
        return 1
    import uvicorn

    from ardoq_sync.api.app import create_app
    from ardoq_sync.api.gateway.auth import jwks_key_resolver

    setup_root_logger()
    try:
        attach_log_forwarding()
        settings = ApiSettings.from_env()
        app = create_app(settings, key_resolver=jwks_key_resolver(settings.jwks_url))
    except ConfigurationError as e:
        # A setting that is missing or refused, wherever start-up reads it.
        logger.error("Cannot start the API: %s", sanitize_for_log(e))
        return 2
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        proxy_headers=True,
        forwarded_allow_ips=settings.trusted_proxies,
        server_header=False,
        log_config=None,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
