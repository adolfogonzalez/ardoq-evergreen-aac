"""What the rotation ledger says of an application, stamped on its components
(ADR 0033): the sites and hosts it is active on, when it last changed site, how
many days ago, and whether that is within its interval.

The canonical job keeps the ledger and its compliance view; this step only reads
the view, once a run and only when a tree holds a node that needs it, as the last
canonical run left it. The view is named here because the sync never imports the
canonical model. A node takes the five fields from its application's row. When the
view cannot be read, or holds no row for the application, the five are marked
unsettled, so the mapper keeps the values Ardoq holds rather than empty them.

Nothing here writes a survey answer: ``DR_Plan_Verified`` stays a person's.
"""

import logging
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.csdm import BUSINESS_APPLICATION_TYPE
from ardoq_sync.default_registries import (
    ROTATION_POSTURE,
    UNSETTLED_POSTURE_FIELDS,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import C4Level, ResourceNode
from ardoq_sync.source_descriptors import ARCHITECTURE_SOURCE, SERVICENOW_SOURCE
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation
from ardoq_sync.utils.dog_tag import APM_PATTERN, DOG_TAG_APM_FIELD
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.feature_flags import FeatureFlags
from ardoq_sync.utils.flag_keys import FF_FEATURE_SITE_ROTATION_ATTESTATION
from ardoq_sync.utils.json_types import is_json_array
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.numbers import number_of
from ardoq_sync.utils.security import sanitize_for_log

VIEW_COMPLIANCE = "vw_app_site_rotation_compliance"
SOFTWARE_SYSTEM_TYPE = "Software System"
# More applications than this is not an estate the view was built for: the read
# fails and every node keeps what Ardoq holds, rather than take part of a result.
MAX_APPLICATIONS = 50_000
COMPLIANCE_READ = (
    "SELECT dog_tag_apm, active_sites, active_hosts, last_rotation_at, "  # noqa: S608
    "rotation_compliance_status, days_since_last_rotation, in_rotation_scope "
    f"FROM IDENTIFIER(:view) WHERE dog_tag_apm IS NOT NULL LIMIT {MAX_APPLICATIONS + 1}"
)

IN_ROTATION_SCOPE = "in_rotation_scope"

Summary = Mapping[str, Any]


class PinnedRotationFlag:
    """``flags`` with the site rotation flag read once: the connectors, the fields
    the mapper owns and the posture step of one run then agree on it, though the
    flag changes while the run goes on. Every other flag is read as ``flags`` reads it."""

    def __init__(self, flags: FeatureFlags) -> None:
        self._flags = flags
        self._on = bool(flags.is_enabled(FF_FEATURE_SITE_ROTATION_ATTESTATION, default=False))

    def is_enabled(self, flag_key: str, default: bool = False) -> bool:
        if flag_key == FF_FEATURE_SITE_ROTATION_ATTESTATION:
            return self._on
        return self._flags.is_enabled(flag_key, default)

    def close(self) -> None:
        self._flags.close()


def _text(value: object) -> Optional[str]:
    """A list the view joined, taken whole: the view names at most 20, and a name may
    hold a comma. None when empty."""
    return str(value or "").strip() or None


def _whole(value: object) -> Optional[int]:
    number = number_of(value)
    return None if number is None else int(number)


def _flag(value: object) -> Optional[bool]:
    """A BOOLEAN column as the warehouse returns it. A statement's JSON_ARRAY
    result gives every value as text, so true arrives as ``"true"``; anything
    that is neither true nor false is no answer."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return {"true": True, "false": False}.get(value.strip().lower())
    return None


def summary_of(row: Sequence[Any]) -> Tuple[str, Summary]:
    """An application's dog-tag and the fields its row of the view gives it. A
    field the view leaves empty is left out, so the mapper empties it in Ardoq."""
    tag, sites, hosts, rotated, status, days = row[:6]
    # Whether the view holds the application to a rotation interval. It is no
    # field of Ardoq's: the scorecard reads it, so that an application nothing
    # asks to rotate is not failed for not rotating (ADR 0050).
    scope: object = row[6] if len(row) > 6 else None
    fields: Dict[str, Any] = {
        "active_sites": _text(sites),
        "active_hosts": _text(hosts),
        "last_rotation_at": str(rotated) if rotated is not None else None,
        "rotation_compliance_status": str(status) if status is not None else None,
        "days_since_last_rotation": _whole(days),
        IN_ROTATION_SCOPE: _flag(scope),
    }
    return str(tag), {name: value for name, value in fields.items() if value is not None}


# The name the run gives the view when it says which inputs it did not load.
ROTATION_INPUT = "rotation compliance view"


class RotationPosture:
    """The compliance view's rows by dog-tag, read once a run on first use."""

    def __init__(self, client: Callable[[], SqlWarehouseClient], view: Optional[Relation]) -> None:
        """``view`` is None when no catalog is configured: every read then fails."""
        self._log = logging.getLogger(f"{__name__}.RotationPosture")
        self._audit = AuditLogger("RotationPosture")
        self._client = client
        self._view = view
        self._lock = threading.Lock()
        self._read = False
        self._summaries: Optional[Dict[str, Summary]] = None

    def start_run(self) -> None:
        """Forgets what the last run read."""
        with self._lock:
            self._read = False
            self._summaries = None

    def summaries(self) -> Optional[Mapping[str, Summary]]:
        """Each application's fields, or None when the view could not be read. A
        failed read is not tried again in the same run."""
        with self._lock:
            if not self._read:
                self._read = True
                self._summaries = self._load()
            return self._summaries

    def unloaded_inputs(self) -> Tuple[str, ...]:
        """The fields this run asked the view for and could not read: all of the
        step's, when a read was tried and failed. An application the view was
        read for and holds no row of is not among them."""
        with self._lock:
            if self._read and self._summaries is None:
                return (*ROTATION_POSTURE, IN_ROTATION_SCOPE)
            return ()

    def _load(self) -> Optional[Dict[str, Summary]]:
        try:
            if self._view is None:
                raise ConfigurationError("No Unity Catalog catalog is configured.")
            rows = self._client().execute(COMPLIANCE_READ, {"view": self._view.quoted})
            if len(rows) > MAX_APPLICATIONS:
                raise ValueError(f"The view holds more than {MAX_APPLICATIONS} applications.")
            return dict(summary_of(row) for row in rows)
        except Exception as error:
            self._log.error(
                "The rotation compliance view could not be read; no component is given "
                "its rotation posture, and Ardoq keeps the values it holds: %s",
                sanitize_for_log(error),
            )
            self._audit.log(
                "posture.failed",
                tree_source="all",
                posture="rotation posture",
                error=type(error).__name__,
            )
            return None


def takes_rotation_posture(node: ResourceNode) -> bool:
    """Whether ``node`` is a Business Application or a declared software system
    that carries an application's dog-tag."""
    if not APM_PATTERN.match(str(node.extra_fields.get(DOG_TAG_APM_FIELD) or "")):
        return False
    if node.source == SERVICENOW_SOURCE:
        return node.resource_type == BUSINESS_APPLICATION_TYPE
    return (
        node.source == ARCHITECTURE_SOURCE
        and node.c4_level == C4Level.CONTEXT.value
        and node.resource_type == SOFTWARE_SYSTEM_TYPE
    )


def stamp_rotation_posture(
    nodes: Sequence[ResourceNode], posture: Optional[RotationPosture]
) -> int:
    """Gives each node that takes one its rotation posture and returns how many
    were given it. ``posture`` is None while the feature is off: nothing is read
    and no node changes. The view is read only when a node needs it."""
    if posture is None:
        return 0
    wanted: List[ResourceNode] = [node for node in nodes if takes_rotation_posture(node)]
    if not wanted:
        return 0
    summaries = posture.summaries()
    stamped = 0
    for node in wanted:
        summary = (summaries or {}).get(str(node.extra_fields[DOG_TAG_APM_FIELD]))
        if summary is None:
            _keep_unsettled(node)
            continue
        for name in (*ROTATION_POSTURE, IN_ROTATION_SCOPE):
            node.extra_fields.pop(name, None)
        node.extra_fields.update(summary)
        stamped += 1
    return stamped


def _keep_unsettled(node: ResourceNode) -> None:
    held: object = node.extra_fields.get(UNSETTLED_POSTURE_FIELDS)
    known = {str(name) for name in held} if is_json_array(held) else set[str]()
    node.extra_fields[UNSETTLED_POSTURE_FIELDS] = sorted(known | set(ROTATION_POSTURE))


def build_rotation_posture(
    flags: FeatureFlags,
    client: Callable[[], SqlWarehouseClient],
    settings: EngineSettings,
) -> Optional[RotationPosture]:
    """The step's reader when the feature is on, otherwise None. Without a catalog
    the view has no name, so its reads fail and Ardoq keeps what it holds."""
    if not flags.is_enabled(FF_FEATURE_SITE_ROTATION_ATTESTATION, default=False):
        return None
    catalog = settings.unity_catalog_catalog
    view = Relation(catalog, settings.canonical_schemas.gold, VIEW_COMPLIANCE) if catalog else None
    return RotationPosture(client, view)
