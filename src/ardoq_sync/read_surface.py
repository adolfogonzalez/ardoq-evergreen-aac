"""The names of the read surface, and nothing that needs the engine.

The read surface is what the platform publishes to Unity Catalog for people and
programs to query: the catalogue tables and views, the tables and views of the
API's read model, the typed evidence views and the governed run measures. The
sync publishes them, the canonical model describes them to Genie, and the API
and the MCP server read them through a SQL warehouse. All four must agree on
what each is called, so the names are here, in a module that imports nothing of
the package: the API and the MCP server take them without loading any part of
the engine.

Here are the table and view names, the categories evidence is filed under, the
columns the three views of findings add to an envelope's, what each column
means, the limits a published value is cut to, and the start a run ID begins
with. The definitions built from them are in ``ardoq_sync.store.evidence_views``
and ``ardoq_sync.store.read_model_tables``; the publishers are in
``ardoq_sync.sync.unity_catalog`` and ``ardoq_sync.sync.read_model``.
"""

from datetime import datetime, timezone
from typing import Mapping, Optional, Tuple

Columns = Tuple[Tuple[str, str], ...]

# --- The catalogue: every source's items as they were last read ---------------

TABLE_CATALOG_ITEMS = "catalog_items"
TABLE_SYNC_RUNS = "sync_runs"
VIEW_CATALOG_ITEMS = "v_catalog_items"
VIEW_SOURCES = "v_sources"
VIEW_SYNC_RUNS = "v_sync_runs"
VOLUMES_PREFIX = "/Volumes/"
MAX_PAYLOAD_BYTES = 65_536
MAX_FIELD_LENGTH = 512

# --- The API's read model ------------------------------------------------------

TABLE_BACKUPS = "backups"
TABLE_EVIDENCE = "evidence"
TABLE_RUN_RESULTS = "sync_run_results"
TABLE_ENVIRONMENTS = "environments"
TABLE_ENABLED_SOURCES = "enabled_sources"
# In the evidence table's masked_sha256, and so in the sha256 a masked reader is
# served: an envelope that could not be read or verified to be masked.
UNMASKABLE_EVIDENCE = "unmaskable"
VIEW_BACKUPS = "v_backups"
VIEW_EVIDENCE = "v_evidence"
VIEW_RUN_RESULTS = "v_sync_run_results"
VIEW_ENVIRONMENTS = "v_environments"
VIEW_ENABLED_SOURCES = "v_enabled_sources"
METRIC_VIEW_SYNC_SLO = "mv_platform_sync_slo"

# --- The typed evidence views ---------------------------------------------------

VIEW_DRIFT_FINDINGS = "v_evidence_drift_findings"
VIEW_POLICY_VIOLATIONS = "v_evidence_policy_violations"
VIEW_THREAT_EXPOSURES = "v_evidence_threat_exposures"
VIEW_DATA_QUALITY = "v_evidence_data_quality"
DRIFT_CATEGORY = "architecture_drift"
POLICY_CATEGORY = "architecture_policy"
THREAT_CATEGORIES = ("threat_intel", "threat_intel_partial")
DATA_QUALITY_CATEGORY = "data_quality"
CANONICAL_DATA_QUALITY_CATEGORY = "canonical_data_quality"
VIEW_SITE_ROTATIONS = "v_evidence_site_rotations"
# What Task 5 of the canonical model files its rotation envelopes under (ADR 0033).
SITE_ROTATION_CATEGORY = "site_rotation"
# Every typed view starts with the envelope columns.
ENVELOPE_COLUMNS: Columns = (
    ("evidence_id", "STRING"),
    ("created_at", "TIMESTAMP"),
    ("sha256", "STRING"),
    ("signed", "BOOLEAN"),
)
# What each view of findings adds to the envelope's columns. The MCP server
# answers with rows of the same columns, read from the newest envelope.
DRIFT_FINDING_COLUMNS: Columns = (
    ("drift_kind", "STRING"),
    ("severity", "STRING"),
    ("element_id", "STRING"),
    ("provider", "STRING"),
    ("resource_id", "STRING"),
    ("resource_name", "STRING"),
    ("resource_type", "STRING"),
    ("capability", "STRING"),
    ("declared_value", "STRING"),
    ("observed_value", "STRING"),
    ("message", "STRING"),
    ("ccc_control_ids", "ARRAY<STRING>"),
    ("aigf_control_ids", "ARRAY<STRING>"),
)
POLICY_VIOLATION_COLUMNS: Columns = (
    ("rule", "STRING"),
    ("severity", "STRING"),
    ("element_id", "STRING"),
    ("risk_id", "STRING"),
    ("message", "STRING"),
    ("elevated_risks", "BIGINT"),
    ("exceptions_expiring_30d", "BIGINT"),
    ("ccc_control_ids", "ARRAY<STRING>"),
    ("aigf_control_ids", "ARRAY<STRING>"),
)
THREAT_EXPOSURE_COLUMNS: Columns = (
    ("category", "STRING"),
    ("provider", "STRING"),
    ("cve_id", "STRING"),
    ("intel_key", "STRING"),
    ("exploitation_state", "STRING"),
    ("component_id", "STRING"),
    ("match_method", "STRING"),
    ("matched_on", "STRING"),
)

# --- What a column means -------------------------------------------------------

# What each column of the read surface's views means: these views and the API's
# read model (ardoq_sync.sync.read_model). One meaning per name.
READ_SURFACE_COLUMN_COMMENTS: Mapping[str, str] = {
    "source_id": "The source a row is about, as --sources names it, such as Azure or Entrio.",
    "item_id": "The item ID within its source.",
    "name": "The name the source gives the item.",
    "item_type": "The type the source gives the item.",
    "region": "The region or location the source reports for the item.",
    "content_hash": "Digest of the item content; it changes when the item changes.",
    "stale": "True when the source no longer returns the item; it is deleted after 7 days.",
    "stale_since": "When the item went missing from its source; empty while it is present.",
    "last_published_at": "When the item, or the latest of the source, was last published.",
    "item_count": "Items the source holds that are not stale.",
    "stale_count": "Items the source no longer returns, within their 7 days.",
    "ardoq_pending": "Items still waiting to reach Ardoq after the latest run.",
    "run_id": "The sync run, named after its UTC start time, yyyyMMddTHHmmssZ.",
    "started_at": "When the run started.",
    "published_at": "When the run was published to Unity Catalog.",
    "source_count": "Sources the run published.",
    "workspace_key": "The Ardoq workspace the backup is of, by its workspace key.",
    "backup_id": "The backup, by its file name.",
    "kind": "full or delta; a delta records changes since the full backup it builds on.",
    "created_at": "When the backup or the evidence was created.",
    "base_backup_id": "For a delta, the full backup it builds on.",
    "component_count": "Components in the backup.",
    "reference_count": "References in the backup.",
    "evidence_id": "The evidence envelope, by its file name.",
    "category": (
        "What the evidence records: threat_intel, threat_intel_partial, architecture_policy "
        "or architecture_drift, among others."
    ),
    "source": "The source the evidence is about.",
    "sha256": "SHA-256 digest of the evidence content.",
    "signed": (
        "True when the envelope carries an HMAC-SHA256 signature that verified with the "
        "platform signing key when it was published."
    ),
    "content": "The whole signed evidence envelope as JSON; the v_evidence_ views type it.",
    "masked_sha256": (
        "SHA-256 digest of masked_content; the word unmaskable where an envelope that was to "
        "be masked could not be read; empty where the masked form is not of the current rules."
    ),
    "masked_content": (
        "The envelope with its content masked and its digest taken over that, which a "
        "reader of a masked read model is served as content; empty where it is not masked."
    ),
    "request_id": "The API request that started the run, if any.",
    "extracted": "Items the source returned in the run.",
    "upserts": "Items created or changed in the run.",
    "deletes": "Items deleted in the run.",
    "breaker_tripped": "True when the deletion breaker held back deletions in the run.",
    "env_id": "Ardoq environment priority: 4 PROD, 3 UAT, 2 QA, 1 DEV.",
    "label": "Ardoq environment label: PROD, UAT, QA or DEV.",
    "role": "primary for the authoritative environment, else secondary.",
    "host": "The Ardoq host of the environment.",
    "drift_status": (
        "in_sync, drifted (a secondary that failed every retry) or unknown (not pushed)."
    ),
    "last_push_at": "When the environment was last pushed successfully.",
}

# --- A run's ID ----------------------------------------------------------------

RUN_ID_TIME_FORMAT = "%Y%m%dT%H%M%SZ"


def run_started_at(run_id: str) -> Optional[datetime]:
    """The UTC start a run ID begins with, or None for an ID in another form."""
    try:
        started = datetime.strptime(run_id.split("-", 1)[0], RUN_ID_TIME_FORMAT)
    except ValueError:
        return None
    return started.replace(tzinfo=timezone.utc)
