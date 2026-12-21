"""The MCP resources: reference documents an assistant reads before it answers.

Each is built from the code that defines it when it is read, so none can drift
from what the platform does: the Genie ontology from its builder, the data
quality anomalies from the SQL of the exceptions view, and the survivorship order
and CSDM mapping from their registries.
"""

import re
from dataclasses import replace
from typing import Any, Dict, List, Optional

from ardoq_sync.canonical.dq_exceptions import ANOMALY_CODES, exceptions_body
from ardoq_sync.canonical.genie_ontology import build_genie_ontology_spec
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.csdm import CSDM_CLASS_DOMAINS, SERVICENOW_RESOURCE_TYPES, servicenow_csdm_class
from ardoq_sync.mcp.protocol import Resource
from ardoq_sync.registries import RegistryManager

ONTOLOGY_URI = "ardoq-sync://ontology/genie"
ANOMALIES_URI = "ardoq-sync://governance/dq-anomalies"
SURVIVORSHIP_URI = "ardoq-sync://governance/survivorship-and-csdm"
# Names used when no Gold schema is configured, so the document still shows its shape.
ILLUSTRATIVE_CATALOG = "example_catalog"
ILLUSTRATIVE_READ_SCHEMA = "example_read_schema"

_FINDING = re.compile(
    r"'(?P<dimension>[a-z_]+)' AS dama_dimension, '(?P<severity>[A-Z]+)' AS severity, "
    r"'(?P<code>[A-Z_]+)' AS anomaly_code.*?'(?P<remediation>[^']*)' AS remediation_action",
    re.DOTALL,
)


def anomaly_catalogue() -> List[Dict[str, Any]]:
    """Every anomaly code with the DAMA dimensions and severities the exceptions view
    gives it and the remediation it tells the owner, read from the view's own SQL."""
    # Placeholder relation names: only the constants of the statement are read.
    sql = exceptions_body(
        "e", "s", "x", "q", "sq", {}, "f", "fv", "r", rotation=("c", "m"), names="n"
    )
    found: Dict[str, Dict[str, Any]] = {}
    for match in _FINDING.finditer(sql):
        entry = found.setdefault(
            match["code"],
            {"anomaly_code": match["code"], "dama_dimensions": set(), "severities": set()},
        )
        entry["dama_dimensions"].add(match["dimension"])
        entry["severities"].add(match["severity"])
        entry["remediation_action"] = match["remediation"]
    return [
        {
            **found[code],
            "dama_dimensions": sorted(found[code]["dama_dimensions"]),
            "severities": sorted(found[code]["severities"]),
        }
        for code in ANOMALY_CODES
        if code in found
    ]


def survivorship_and_csdm() -> Dict[str, Any]:
    return {
        "survivorship": {
            "note": "Built-in order, most trusted source first. A deployment may override "
            "it with the CANONICAL_SURVIVORSHIP_REGISTRY named value, which this server "
            "cannot read; attr_provenance on an entity names the source that won.",
            "attribute_sources": RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY,
        },
        "csdm": {
            "class_domains": dict(CSDM_CLASS_DOMAINS),
            "servicenow_resource_type_classes": {
                resource_type: servicenow_csdm_class(resource_type)
                for resource_type in SERVICENOW_RESOURCE_TYPES
            },
        },
    }


def build_resources(
    gold_schema: Optional[str] = None, read_schema: Optional[str] = None
) -> List[Resource]:
    """``gold_schema`` and ``read_schema`` are ``<catalog>.<schema>`` names; without
    a Gold schema the ontology is built over illustrative names and says so."""

    def ontology() -> Dict[str, Any]:
        configured = gold_schema is not None
        catalog, gold = (gold_schema or f"{ILLUSTRATIVE_CATALOG}.{CanonicalSchemas().gold}").split(
            "."
        )
        read = (read_schema or f"{catalog}.{ILLUSTRATIVE_READ_SCHEMA}").split(".")[-1]
        spec = build_genie_ontology_spec(catalog, replace(CanonicalSchemas(), gold=gold), read)
        return {"identifiers_are_configured": configured, **spec}

    return [
        Resource(
            ONTOLOGY_URI,
            "Genie ontology",
            "The certified views and metric views, the vocabulary and its synonyms, the "
            "join guardrails and the Genie space of each persona.",
            ontology,
        ),
        Resource(
            ANOMALIES_URI,
            "Data quality anomaly codes",
            f"Each of the {len(ANOMALY_CODES)} anomaly codes with its DAMA dimension, severity "
            "and the remediation its owner should carry out.",
            lambda: {"anomalies": anomaly_catalogue()},
        ),
        Resource(
            SURVIVORSHIP_URI,
            "Survivorship order and CSDM classes",
            "Which source supplies each canonical attribute, most trusted first, and the "
            "CSDM 5.0 class and domain of each ServiceNow record type.",
            survivorship_and_csdm,
        ),
    ]
