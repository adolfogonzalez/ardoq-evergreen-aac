"""The JSON registries the sync and the canonical model map with, and their defaults.

``TYPE_REGISTRY`` and ``ATTRIBUTE_REGISTRY`` map source records to Ardoq component
types and fields, ``THREAT_REGISTRY`` maps resource types to IriusRisk threats, and
the canonical registries order the sources of each canonical attribute and set the
match rules' priorities (ADR 0015). Each is read from APIM as JSON, validated, and
merged over the defaults here.
"""

import json
import logging
from typing import TYPE_CHECKING, Any, Dict, FrozenSet, List, Optional, Tuple, cast

from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
    RENAMED_TYPE_KEYS,
)
from ardoq_sync.registry_validator import (
    MATCH_REGISTRY,
    SURVIVORSHIP_REGISTRY,
    RegistryValidationError,
    RegistryValidator,
)
from ardoq_sync.utils.security import sanitize_for_log

if TYPE_CHECKING:
    from ardoq_sync.settings_sources import SecretsManager

logger = logging.getLogger(__name__)

# Who supplies each canonical attribute, most trusted first. Entrio names
# vendors and applications; declared architecture owns C4 levels, owners and
# patterns; Collibra owns data sensitivity; the clouds own where a resource runs and
# what it physically is; GTI is preferred to Sentinel for exploitation. ServiceNow,
# the CMDB, owns dog-tags, CSDM classes and life cycles, and TBM placement (ADR 0022,
# ADR 0023).
_CLOUDS = ("Azure", "AWS", "GCP", "OCI", "VMware")
_NAMING_PRECEDENCE = (
    "Entrio",
    "ArchitectureAsCode",
    "ServiceNow",
    "Collibra",
    "IriusRisk",
    "GitHub",
    "IBM_ACE",
    "IBM_B2BI",
    "Ansible",
    *_CLOUDS,
    "Databricks",
    "Kubernetes",
    "Jira",
    "ArchitectureScorecard",
    "Lucidchart",
)
_PHYSICAL_PRECEDENCE = (*_CLOUDS, "Ansible", "IBM_ACE", "IBM_B2BI", "ArchitectureAsCode")
# Who may say where a workload is active: what discovers it, then the CMDB. Never
# the declared architecture, which states what should be (ADR 0033).
_PLACEMENT_PRECEDENCE = (*_CLOUDS, "Kubernetes", "Ansible", "IBM_ACE", "ServiceNow")
_DECLARED_ONLY = ("ArchitectureAsCode",)
_DOG_TAG_PRECEDENCE = (
    "ServiceNow",
    "ArchitectureAsCode",
    "Entrio",
    "GitHub",
    *_CLOUDS,
    "Kubernetes",
    "Ansible",
    "Collibra",
    "IBM_ACE",
    "Databricks",
    "Jira",
    "Lucidchart",
)
_CMDB_PRECEDENCE = ("ServiceNow", "ArchitectureAsCode")
_SERVICENOW_ONLY = ("ServiceNow",)
_TBM_PRECEDENCE = ("ServiceNow", "ArchitectureAsCode", *_CLOUDS)
_SURVIVORSHIP_DEFAULTS: Dict[str, Tuple[str, ...]] = {
    "canonical_name": _NAMING_PRECEDENCE,
    # Work, scorecards and drawings last: their records are entities of their own,
    # typed by them alone. A scorecard says no dog-tag here, so what holds the key of
    # an application is never its scorecard (ADR 0090).
    "entity_type": _PHYSICAL_PRECEDENCE
    + (
        "Databricks",
        "Kubernetes",
        "ServiceNow",
        "GitHub",
        "Collibra",
        "IriusRisk",
        "Entrio",
        "Jira",
        "ArchitectureScorecard",
        "Lucidchart",
    ),
    # A drawing's C4 level only where the declared model has none.
    "c4_level": ("ArchitectureAsCode", "Lucidchart"),
    # The CMDB last, and only with the site it records for rotation (ADR 0033).
    "region": (*_PHYSICAL_PRECEDENCE, "Kubernetes", "ServiceNow"),
    # The clouds last: a resource's Owner tag names it only when nothing else does.
    "owner_email": (
        "ArchitectureAsCode",
        "ServiceNow",
        "Entrio",
        "Collibra",
        "GitHub",
        *_CLOUDS,
        "Databricks",
        "Kubernetes",
        "Jira",
        "Lucidchart",
    ),
    # Lucidchart last: a drawing describes the estate, it does not own it.
    "application_criticality": ("Entrio", "ServiceNow", "ArchitectureAsCode", "Lucidchart"),
    "data_sensitivity": ("Collibra", "ServiceNow", "ArchitectureAsCode", "Lucidchart"),
    "pattern_id": ("ArchitectureAsCode",),
    "pattern_role": ("ArchitectureAsCode",),
    "pattern_conformance": ("ArchitectureAsCode",),
    "exploitation_state": ("GTI", "Sentinel"),
    "dog_tag_apm": _DOG_TAG_PRECEDENCE,
    "dog_tag_trmp": _DOG_TAG_PRECEDENCE,
    # A declared class is the CMDB's or the manifest's; every other source's records
    # take the class their entity class stands for.
    "csdm_class": (
        "ServiceNow",
        "ArchitectureAsCode",
        "Collibra",
        "GitHub",
        "IBM_ACE",
        "IBM_B2BI",
        *_CLOUDS,
        "Ansible",
        # A shape drawn at a C4 level takes that level's class; other shapes have none.
        "Lucidchart",
    ),
    "csdm_lifecycle_stage": _CMDB_PRECEDENCE,
    "csdm_lifecycle_status": _CMDB_PRECEDENCE,
    "tbm_cost_pool": _TBM_PRECEDENCE,
    "tbm_tower": _TBM_PRECEDENCE,
    "tbm_sub_tower": _TBM_PRECEDENCE,
    "cost_center": ("ServiceNow", "Entrio", "ArchitectureAsCode", *_CLOUDS),
    # AI Control Tower governs; a declared architecture fills what it leaves empty.
    "ai_risk_tier": _CMDB_PRECEDENCE,
    "ai_approval_status": _CMDB_PRECEDENCE,
    # An Azure AI account names its family by its kind when nothing else does.
    "ai_model_family": (*_CMDB_PRECEDENCE, "Azure"),
    "ai_hosting_type": _CMDB_PRECEDENCE,
    # Asset management and Vulnerability Response are the CMDB's alone; a declared
    # architecture may state the support dates of what it runs on, and discovery
    # reads the serial number of the hardware it runs on (ADR 0032).
    "asset_tag": _SERVICENOW_ONLY,
    "serial_number": ("ServiceNow", "Ansible"),
    "asset_lifecycle_state": _SERVICENOW_ONLY,
    "end_of_life_date": _CMDB_PRECEDENCE,
    "end_of_support_date": _CMDB_PRECEDENCE,
    "warranty_expiration_date": _SERVICENOW_ONLY,
    "license_compliance_status": _SERVICENOW_ONLY,
    "vr_remediation_status": _SERVICENOW_ONLY,
    "vr_open_vit_count": _SERVICENOW_ONLY,
    "vr_critical_vit_count": _SERVICENOW_ONLY,
    "vr_overdue_sla_count": _SERVICENOW_ONLY,
    "vr_max_risk_score": _SERVICENOW_ONLY,
    "active_state": _PLACEMENT_PRECEDENCE,
    "hosting_site": _PLACEMENT_PRECEDENCE,
    "hosting_unit": _PLACEMENT_PRECEDENCE,
    "rotation_max_interval_days": _DECLARED_ONLY,
    "rotation_min_soak_hours": _DECLARED_ONLY,
}


def parse_registry(key: str, raw: Optional[str]) -> Dict[str, Any]:
    """A registry's JSON, validated; an absent or empty value is ``{}``.

    Malformed JSON raises RegistryValidationError: running with the defaults
    instead would map components to the wrong Ardoq types without notice.
    """
    try:
        parsed: Any = json.loads(raw) if raw else {}
    except (json.JSONDecodeError, TypeError) as e:
        logger.error(
            "Registry %s is not valid JSON: %s", sanitize_for_log(key, 64), sanitize_for_log(e)
        )
        raise RegistryValidationError(
            f"Registry {sanitize_for_log(key, 64)} is not valid JSON: {sanitize_for_log(e)}"
        ) from e
    RegistryValidator.validate(key, parsed)
    # validate() has checked that parsed is a dict with string keys.
    return cast(Dict[str, Any], parsed)


class RegistryManager:
    """Manages APIM JSON Registries for dynamic mapping."""

    # The built-in type and attribute tables live in a module of their own, which
    # the use-case blueprint also reads (ADR 0031). A published TYPE_REGISTRY or
    # ATTRIBUTE_REGISTRY entry wins over them, and a default attribute's field is
    # published only where the workspace model has it (ADR 0024).
    DEFAULT_TYPE_REGISTRY: Dict[str, Any] = dict(DEFAULT_TYPE_REGISTRY)
    RENAMED_TYPE_KEYS: Dict[str, str] = dict(RENAMED_TYPE_KEYS)
    DEFAULT_ATTRIBUTE_REGISTRY: Dict[str, str] = dict(DEFAULT_ATTRIBUTE_REGISTRY)

    DEFAULT_THREAT_REGISTRY: Dict[str, str] = {
        "s3": "iriusrisk_threat_s3_misconfiguration",
        "ec2": "iriusrisk_threat_unpatched_ec2",
        "virtualmachine": "iriusrisk_threat_unpatched_vm",
        "vmwarevirtualmachine": "iriusrisk_threat_unpatched_vm",
        "sql": "iriusrisk_threat_sql_injection_db",
        "rds": "iriusrisk_threat_sql_injection_db",
    }

    DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY: Dict[str, List[str]] = {
        attribute: list(sources) for attribute, sources in _SURVIVORSHIP_DEFAULTS.items()
    }

    # Priority 1 is applied first. A dog-tag is a business key the CMDB issues, so it
    # comes straight after the provider IDs (ADR 0022). A shared CPE names a product,
    # not an instance; a cross-workspace link joins an element to its repository or
    # threat model; a fuzzy name can join different things. None of them shows two
    # records are one thing, so they stay off until identity resolution defines
    # where each applies.
    DEFAULT_CANONICAL_MATCH_REGISTRY: Dict[str, Dict[str, Any]] = {
        "EXACT_NATURAL_KEY": {"priority": 1, "enabled": True},
        "EXACT_DOG_TAG": {"priority": 2, "enabled": True},
        "EXACT_CPE": {"priority": 3, "enabled": False},
        "EXACT_CLEANSED_NAME_TYPE": {"priority": 4, "enabled": True},
        "CROSS_WORKSPACE_LINK": {"priority": 5, "enabled": False},
        "FUZZY_NAME_REGION": {"priority": 6, "enabled": False},
        "SINGLETON": {"priority": 7, "enabled": True},
    }

    def __init__(self, secrets: "SecretsManager") -> None:
        self._log = logging.getLogger(f"{__name__}.RegistryManager")
        self._secrets = secrets
        self.type_registry: Dict[str, Any] = {}
        self.attribute_registry: Dict[str, str] = {}
        # The attribute_registry keys whose entry is a default the published registry
        # does not restate.
        self.attribute_defaults: FrozenSet[str] = frozenset()
        self.threat_registry: Dict[str, str] = {}
        self.canonical_survivorship_registry: Dict[str, List[str]] = {}
        self.canonical_match_registry: Dict[str, Dict[str, Any]] = {}
        self._load_registries()

    def _load_one(self, key: str, fallback: Dict[str, Any]) -> Dict[str, Any]:
        """Loads and validates a single registry (``parse_registry``). An absent or
        empty registry uses the built-in defaults."""
        return parse_registry(key, self._secrets.get_secret(key, default="{}")) or dict(fallback)

    def _apply_renamed_type_keys(self, registry: Dict[str, Any]) -> None:
        for old, new in self.RENAMED_TYPE_KEYS.items():
            if old in registry and new not in registry:
                registry[new] = registry[old]
                self._log.warning(
                    "TYPE_REGISTRY key '%s' is now '%s'; rename it in APIM.", old, new
                )

    def _load_registries(self) -> None:
        # Each published registry is merged over its defaults, its own entries winning:
        # replacing them dropped every default mapping a registry did not restate.
        published_types = self._load_one("TYPE_REGISTRY", {})
        self._apply_renamed_type_keys(published_types)
        self.type_registry = {**self.DEFAULT_TYPE_REGISTRY, **published_types}
        self.attribute_registry, self.attribute_defaults = self.merged_attributes(
            self._load_one("ATTRIBUTE_REGISTRY", {})
        )
        self.threat_registry = {
            **self.DEFAULT_THREAT_REGISTRY,
            **self._load_one("THREAT_REGISTRY", {}),
        }
        self.canonical_survivorship_registry = self._load_survivorship()
        self.canonical_match_registry = self._load_match_rules()

    @classmethod
    def merged_attributes(cls, published: Dict[str, Any]) -> Tuple[Dict[str, str], FrozenSet[str]]:
        """The default attribute mappings with the published ones over them, and the
        source keys whose mapping is still a default. A published registry used to
        replace the defaults, so restating them was the only way to keep them."""
        defaulted = frozenset(cls.DEFAULT_ATTRIBUTE_REGISTRY) - frozenset(published)
        merged = {**cls.DEFAULT_ATTRIBUTE_REGISTRY, **{k: str(v) for k, v in published.items()}}
        return merged, defaulted

    def _load_survivorship(self) -> Dict[str, List[str]]:
        return self.merged_survivorship(self._load_one(SURVIVORSHIP_REGISTRY, {}))

    @classmethod
    def merged_survivorship(cls, overrides: Any) -> Dict[str, List[str]]:
        """The default precedence, with each attribute ``overrides`` lists replaced,
        so an operator overrides one attribute without restating the others. The
        canonical pipeline reads its overrides from its own configuration."""
        RegistryValidator.validate(SURVIVORSHIP_REGISTRY, overrides)
        merged = {
            attribute: list(sources)
            for attribute, sources in cls.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY.items()
        }
        merged.update(
            {
                attribute: list(sources)
                for attribute, sources in cast(Dict[str, List[str]], overrides).items()
            }
        )
        RegistryValidator.validate(SURVIVORSHIP_REGISTRY, merged)
        return merged

    def _load_match_rules(self) -> Dict[str, Dict[str, Any]]:
        return self.merged_match(self._load_one(MATCH_REGISTRY, {}))

    @classmethod
    def merged_match(cls, overrides: Any) -> Dict[str, Dict[str, Any]]:
        """The default rules, with each setting ``overrides`` gives replaced; the
        merged result is checked again, because priorities must differ across rules.
        The canonical job reads its overrides from its environment."""
        RegistryValidator.validate(MATCH_REGISTRY, overrides)
        merged = {
            rule: dict(settings) for rule, settings in cls.DEFAULT_CANONICAL_MATCH_REGISTRY.items()
        }
        for rule, settings in cast(Dict[str, Dict[str, Any]], overrides).items():
            merged[rule].update(settings)
        RegistryValidator.validate(MATCH_REGISTRY, merged)
        return merged
