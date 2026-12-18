"""Names and vocabulary of the canonical data model (ADR 0015).

Only constants and validators live here: the five medallion schemas and their
defaults, the source systems the model accepts with the token their tables are
named after, the canonical attributes survivorship decides and the match rules
identity resolution applies. Nothing here reads configuration or the network,
so the registry validator and the configuration facade can both import it.
"""

import re
from dataclasses import dataclass, fields
from types import MappingProxyType
from typing import FrozenSet, Mapping, Optional, Tuple

from ardoq_sync.utils.exceptions import ConfigurationError, ValidationError
from ardoq_sync.utils.security import sanitize_for_log

DEFAULT_BRONZE_SCHEMA = "01_bronze_raw"
DEFAULT_SILVER_CLEANSED_SCHEMA = "02_silver_cleansed"
DEFAULT_SILVER_IDENTITY_SCHEMA = "02b_silver_identity"
DEFAULT_SILVER_CANONICAL_SCHEMA = "03_silver_canonical"
DEFAULT_GOLD_SCHEMA = "04_gold_architecture"

# Databricks accepts a non-delimited identifier of letters, digits and underscores
# unless it is made only of digits, so "01_bronze_raw" needs no quoting. Unity
# Catalog stores names in lower case and caps them at 255 characters. The
# publishers' own validators require a leading letter and would refuse these.
_OBJECT_NAME = re.compile(r"^(?![0-9]+$)[a-z0-9_]{1,255}$")

# Source name, as each connector publishes it, to the lower-case token its Bronze
# and cleansed tables are named after (DatabricksStore.safe_name of the name).
# Table names are built only from these tokens, never from a caller's value.
SOURCE_TABLE_TOKENS: Mapping[str, str] = MappingProxyType(
    {
        "Ansible": "ansible",
        "ArchitectureAsCode": "architectureascode",
        "AWS": "aws",
        "Azure": "azure",
        "Collibra": "collibra",
        "Databricks": "databricks",
        "Entrio": "entrio",
        "GCP": "gcp",
        "GitHub": "github",
        "IBM_ACE": "ibm_ace",
        "IBM_B2BI": "ibm_b2bi",
        "IriusRisk": "iriusrisk",
        "IriusRiskLibrary": "iriusrisklibrary",
        "Jira": "jira",
        "Kubernetes": "kubernetes",
        "Lucidchart": "lucidchart",
        "OCI": "oci",
        "ServiceNow": "servicenow",
        "VMware": "vmware",
    }
)
# Providers of threat-intelligence attributes, as ardoq_sync.intel.models names them.
THREAT_INTEL_PROVIDERS: Tuple[str, ...] = ("GTI", "Sentinel")
SURVIVORSHIP_SOURCES: FrozenSet[str] = frozenset(SOURCE_TABLE_TOKENS) | frozenset(
    THREAT_INTEL_PROVIDERS
)

# The attributes survivorship decides, in canonical_entity's column order; each has
# a precedence list in CANONICAL_SURVIVORSHIP_REGISTRY.
CANONICAL_ATTRIBUTES: Tuple[str, ...] = (
    "canonical_name",
    "entity_type",
    "c4_level",
    "region",
    "owner_email",
    "application_criticality",
    "data_sensitivity",
    "pattern_id",
    "pattern_role",
    "pattern_conformance",
    "exploitation_state",
    # The dog-tag, CSDM and TBM placement of the entity (ADR 0022, ADR 0023).
    "dog_tag_apm",
    "dog_tag_trmp",
    "csdm_class",
    "csdm_lifecycle_stage",
    "csdm_lifecycle_status",
    "tbm_cost_pool",
    "tbm_tower",
    "tbm_sub_tower",
    "cost_center",
    # The AI governance of the entity (ADR 0030).
    "ai_risk_tier",
    "ai_approval_status",
    "ai_model_family",
    "ai_hosting_type",
    # The asset life cycle and vulnerability exposure of the entity (ADR 0032).
    "asset_tag",
    "serial_number",
    "asset_lifecycle_state",
    "end_of_life_date",
    "end_of_support_date",
    "warranty_expiration_date",
    "license_compliance_status",
    "vr_remediation_status",
    "vr_open_vit_count",
    "vr_critical_vit_count",
    "vr_overdue_sla_count",
    "vr_max_risk_score",
    # Where the entity is active and how often it must move (ADR 0033).
    "active_state",
    "hosting_site",
    "hosting_unit",
    "rotation_max_interval_days",
    "rotation_min_soak_hours",
)
# Computed from survived attributes; their provenance is DERIVED. The CSDM domain is
# its class's, so the two never disagree.
DERIVED_ATTRIBUTES: Tuple[str, ...] = ("inherent_risk_score", "csdm_domain")

# What _attr_provenance names when no source supplied an attribute: its default
# (DEFAULT_POLICY), nothing (NONE), or a value computed from others (DERIVED).
DEFAULT_POLICY = "DEFAULT_POLICY"
DERIVED = "DERIVED"
NONE = "NONE"

ACTIVE = "ACTIVE"
MERGED = "MERGED"
STALE = "STALE"

# Where Tasks 1 to 5 run (CANONICAL_EXECUTION): inside the sync, after it publishes
# to Unity Catalog, or in the canonical Lakeflow job, which loads what the sync staged.
EXECUTION_SYNC = "sync"
EXECUTION_JOB = "job"
CANONICAL_EXECUTIONS: Tuple[str, ...] = (EXECUTION_SYNC, EXECUTION_JOB)

SINGLETON_RULE = "SINGLETON"
MATCH_RULES: Tuple[str, ...] = (
    "EXACT_NATURAL_KEY",
    "EXACT_DOG_TAG",
    "EXACT_CPE",
    "EXACT_CLEANSED_NAME_TYPE",
    "CROSS_WORKSPACE_LINK",
    "FUZZY_NAME_REGION",
    SINGLETON_RULE,
)


def validate_object_name(name: object, context: str) -> str:
    """Returns ``name`` when it is a Unity Catalog name the model may use, or raises."""
    if type(name) is not str or not _OBJECT_NAME.fullmatch(name):
        raise ConfigurationError(
            f"{context} must be 1-255 lowercase letters, digits and underscores, "
            "and not only digits."
        )
    return name


def source_token(source_id: str) -> str:
    """The table token of an accepted source; any other source is refused."""
    token = SOURCE_TABLE_TOKENS.get(source_id)
    if token is None:
        raise ValidationError(
            f"Source '{sanitize_for_log(source_id, 64)}' is not one the canonical model accepts."
        )
    return token


@dataclass(frozen=True)
class CanonicalSchemas:
    """The five medallion schemas inside UNITY_CATALOG_CATALOG."""

    bronze: str = DEFAULT_BRONZE_SCHEMA
    silver_cleansed: str = DEFAULT_SILVER_CLEANSED_SCHEMA
    silver_identity: str = DEFAULT_SILVER_IDENTITY_SCHEMA
    silver_canonical: str = DEFAULT_SILVER_CANONICAL_SCHEMA
    gold: str = DEFAULT_GOLD_SCHEMA

    def validated(self, existing_schema: Optional[str] = None) -> "CanonicalSchemas":
        """These schemas, after checking each name, that they differ, and that none
        is ``existing_schema``: the publishers' tables must never share a schema
        with the canonical layers."""
        names = [
            validate_object_name(getattr(self, f.name), f"Canonical {f.name} schema")
            for f in fields(self)
        ]
        if len(set(names)) != len(names):
            raise ConfigurationError("The five canonical schemas must have different names.")
        if existing_schema and existing_schema in names:
            raise ConfigurationError(
                "UNITY_CATALOG_SCHEMA must not be one of the canonical schemas."
            )
        return self
