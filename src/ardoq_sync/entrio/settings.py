"""The settings of the Entrio name exchange (ADR 0059), parsed once at start-up.

Six keys, each with a default that sends and asks nothing: how the portfolio is
handed to Entrio, whether its answers are read, which kinds of name may leave,
where the override file is, and how the corrected names go back to ServiceNow.
"""

import re
from typing import NamedTuple, Optional, Tuple

from ardoq_sync.entrio.names import NAME_KINDS
from ardoq_sync.settings_sources import SettingsSource
from ardoq_sync.utils.exceptions import ConfigurationError

TRANSPORT_NONE = "none"
TRANSPORT_FILE = "file"
# Entrio publishes no call that takes a portfolio: the file is uploaded by hand.
TRANSPORT_API = "api"
TRANSPORTS: Tuple[str, ...] = (TRANSPORT_NONE, TRANSPORT_FILE)

ANSWERS_NONE = "none"
ANSWERS_API = "api"
ANSWER_SOURCES: Tuple[str, ...] = (ANSWERS_NONE, ANSWERS_API)


MODE_DRY_RUN = "dry_run"
MODE_APPLY = "apply"
WRITE_BACK_MODES: Tuple[str, ...] = (MODE_DRY_RUN, MODE_APPLY)

MAX_PATH_LENGTH = 1024
# A ServiceNow table name: lower case, digits and underscores, as its API takes it.
_TABLE_NAME = re.compile(r"[a-z][a-z0-9_]{0,79}")


class EntrioEnrichmentSettings(NamedTuple):
    """What the operator chose for the name exchange."""

    transport: str = TRANSPORT_NONE
    answers: str = ANSWERS_NONE
    names_sent: Tuple[str, ...] = NAME_KINDS
    overrides_path: Optional[str] = None
    write_back_mode: str = MODE_DRY_RUN
    write_back_staging_table: Optional[str] = None


def _choice(source: SettingsSource, key: str, allowed: Tuple[str, ...], default: str) -> str:
    value = (source.get_secret(key) or "").strip().lower() or default
    if value not in allowed:
        raise ConfigurationError(f"{key} must be one of: {', '.join(allowed)}.")
    return value


def _transport(source: SettingsSource) -> str:
    key = "ENTRIO_PORTFOLIO_TRANSPORT"
    if (source.get_secret(key) or "").strip().lower() == TRANSPORT_API:
        raise ConfigurationError(
            f"{key}=api is not available: Entrio publishes no call that accepts a "
            "portfolio. Use 'file' and upload the export to Entrio."
        )
    return _choice(source, key, TRANSPORTS, TRANSPORT_NONE)


def _names_sent(source: SettingsSource) -> Tuple[str, ...]:
    key = "ENTRIO_NAMES_SENT"
    raw = source.get_secret(key)
    if raw is None or not raw.strip():
        return NAME_KINDS
    kinds = tuple(dict.fromkeys(item.strip().lower() for item in raw.split(",") if item.strip()))
    unknown = [kind for kind in kinds if kind not in NAME_KINDS]
    if unknown or not kinds:
        raise ConfigurationError(f"{key} must list only: {', '.join(NAME_KINDS)}.")
    return kinds


def _path(source: SettingsSource, key: str) -> Optional[str]:
    path = (source.get_secret(key) or "").strip()
    if not path:
        return None
    if (
        len(path) > MAX_PATH_LENGTH
        or not path.startswith("/")
        or ".." in path.split("/")
        or any(ord(char) < 32 for char in path)
    ):
        raise ConfigurationError(f"{key} must be an absolute path without '..'.")
    return path


def _staging_table(source: SettingsSource) -> Optional[str]:
    key = "SERVICENOW_WRITE_BACK_STAGING_TABLE"
    table = (source.get_secret(key) or "").strip()
    if not table:
        return None
    if not _TABLE_NAME.fullmatch(table):
        raise ConfigurationError(f"{key} must be a ServiceNow table name.")
    return table


def entrio_enrichment_settings(source: SettingsSource) -> EntrioEnrichmentSettings:
    """The six settings ``source`` holds; one that is not understood raises, so a
    typing error never sends more than was meant."""
    mode = _choice(source, "SERVICENOW_WRITE_BACK_MODE", WRITE_BACK_MODES, MODE_DRY_RUN)
    table = _staging_table(source)
    if mode == MODE_APPLY and table is None:
        raise ConfigurationError(
            "SERVICENOW_WRITE_BACK_MODE=apply needs SERVICENOW_WRITE_BACK_STAGING_TABLE."
        )
    return EntrioEnrichmentSettings(
        transport=_transport(source),
        answers=_choice(source, "ENTRIO_ANSWERS", ANSWER_SOURCES, ANSWERS_NONE),
        names_sent=_names_sent(source),
        overrides_path=_path(source, "ENTRIO_NAME_OVERRIDES_PATH"),
        write_back_mode=mode,
        write_back_staging_table=table,
    )
