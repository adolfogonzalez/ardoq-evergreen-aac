"""CSDM 5.0 classes and domains of canonical entities (ADR 0022).

A record's CSDM class is the one it declares, as the ServiceNow connector stamps
``csdm_class`` on every CMDB record, when that is a CSDM class. Otherwise it is the
class its entity class stands for in CSDM terms (``ENTITY_CLASS_CSDM``): a declared
software system or a system Collibra registers is a Business Application, a
container an Application Service, a repository or a component of code an SDLC
Component, discovered estate an Infrastructure CI, a data domain or asset an
Information Object, and a technology standard a Technology Product Model; each CSDM
class of a ServiceNow record stands for itself. Accounts, groupings, risks, patterns, threat
models and organisations have no counterpart and get none, nor does a person of a
design, who is no application (``PERSON``, ADR 0083), and neither do Lucidchart
diagrams, pages and undeclared shapes (``DIAGRAM_CLASSES``): a drawing describes the
estate and is not part of it. A Lucidchart shape declared at a C4 level takes that
level's class, and so the CSDM class declared architecture of that level has.

``csdm_class_sql`` renders it for survivorship's SQL. The domain is not survived
on its own: it is derived from the survived class (``CSDM_DOMAIN_SQL``), so the
two never disagree.
"""

from types import MappingProxyType
from typing import Mapping

from ardoq_sync.canonical import classification as classes
from ardoq_sync.csdm import (
    AI_APPLICATION,
    AI_DIGITAL_ASSET,
    AI_FUNCTION,
    AI_PRODUCT_MODEL,
    APPLICATION_SERVICE,
    BUSINESS_APPLICATION,
    BUSINESS_CAPABILITY,
    BUSINESS_SERVICE,
    BUSINESS_SERVICE_OFFERING,
    CSDM_CLASS_DOMAINS,
    CSDM_CLASSES,
    CSDM_DOMAINS,
    HARDWARE_ASSET,
    HARDWARE_PRODUCT_MODEL,
    INFORMATION_OBJECT,
    INFRASTRUCTURE_CI,
    SAAS_SUBSCRIPTION,
    SDLC_COMPONENT,
    SOFTWARE_ENTITLEMENT,
    TECHNICAL_SERVICE,
    TECHNICAL_SERVICE_OFFERING,
    TECHNOLOGY_PRODUCT_MODEL,
    VALUE_STREAM,
    VALUE_STREAM_STAGE,
)

CSDM_CLASS = "csdm_class"
CSDM_DOMAIN = "csdm_domain"

ENTITY_CLASS_CSDM: Mapping[str, str] = MappingProxyType(
    {
        classes.BUSINESS_CAPABILITY: BUSINESS_CAPABILITY,
        classes.SOFTWARE_SYSTEM: BUSINESS_APPLICATION,
        classes.BUSINESS_APPLICATION: BUSINESS_APPLICATION,
        classes.INFORMATION_OBJECT: INFORMATION_OBJECT,
        classes.DATA_DOMAIN: INFORMATION_OBJECT,
        classes.DATA_ASSET: INFORMATION_OBJECT,
        classes.SDLC_COMPONENT: SDLC_COMPONENT,
        classes.COMPONENT: SDLC_COMPONENT,
        classes.CODE_ELEMENT: SDLC_COMPONENT,
        classes.REPOSITORY: SDLC_COMPONENT,
        classes.APPLICATION_SERVICE: APPLICATION_SERVICE,
        classes.CONTAINER: APPLICATION_SERVICE,
        # An integration flow runs as a deployed service other applications call.
        classes.INTEGRATION: APPLICATION_SERVICE,
        classes.TECHNICAL_SERVICE: TECHNICAL_SERVICE,
        classes.TECHNICAL_SERVICE_OFFERING: TECHNICAL_SERVICE_OFFERING,
        classes.BUSINESS_SERVICE: BUSINESS_SERVICE,
        classes.BUSINESS_SERVICE_OFFERING: BUSINESS_SERVICE_OFFERING,
        classes.CLOUD_RESOURCE: INFRASTRUCTURE_CI,
        classes.DEPLOYMENT_NODE: INFRASTRUCTURE_CI,
        classes.INFRASTRUCTURE_NODE: INFRASTRUCTURE_CI,
        classes.TECHNOLOGY_STANDARD: TECHNOLOGY_PRODUCT_MODEL,
        classes.TECHNOLOGY_PRODUCT: TECHNOLOGY_PRODUCT_MODEL,
        classes.AI_PRODUCT_MODEL: AI_PRODUCT_MODEL,
        classes.AI_DIGITAL_ASSET: AI_DIGITAL_ASSET,
        classes.AI_FUNCTION: AI_FUNCTION,
        classes.AI_APPLICATION: AI_APPLICATION,
        classes.HARDWARE_PRODUCT_MODEL: HARDWARE_PRODUCT_MODEL,
        classes.HARDWARE_ASSET: HARDWARE_ASSET,
        classes.SOFTWARE_ENTITLEMENT: SOFTWARE_ENTITLEMENT,
        classes.SAAS_SUBSCRIPTION: SAAS_SUBSCRIPTION,
        classes.VALUE_STREAM: VALUE_STREAM,
        classes.VALUE_STREAM_STAGE: VALUE_STREAM_STAGE,
    }
)


# Classes that stand for nothing in CSDM, by design: kept out of ENTITY_CLASS_CSDM.
DIAGRAM_CLASSES = frozenset({classes.DIAGRAM, classes.DIAGRAM_PAGE, classes.DIAGRAM_ELEMENT})


def _literal(value: str) -> str:
    if "'" in value or "\\" in value:
        raise ValueError(f"CSDM literal {value!r} may not hold a quote or a backslash.")
    return f"'{value}'"


_DECLARED = (
    "coalesce("
    + ", ".join(
        f"nullif(trim(get_json_object(attributes_json, '$.{prefix}{CSDM_CLASS}')), '')"
        for prefix in ("", "extra_fields.")
    )
    + ")"
)
_KNOWN = ", ".join(_literal(name) for name in CSDM_CLASSES)


# The class a row declares, when it is one of CSDM's.
DECLARED_CSDM_CLASS_SQL = f"CASE WHEN {_DECLARED} IN ({_KNOWN}) THEN {_DECLARED} END"


def csdm_class_sql(token: str) -> str:
    """The CSDM class of a row of ``<token>_clean``, or null."""
    declared = DECLARED_CSDM_CLASS_SQL
    possible = classes.classes_of(token)
    branches = " ".join(
        f"WHEN {_literal(entity_class)} THEN {_literal(csdm)}"
        for entity_class, csdm in ENTITY_CLASS_CSDM.items()
        if entity_class in possible
    )
    if not branches:
        return declared
    return f"coalesce({declared}, CASE {classes.class_sql(token)} {branches} END)"


def _domain_branch(wanted: str) -> str:
    names = ", ".join(
        _literal(name) for name, domain in CSDM_CLASS_DOMAINS.items() if domain == wanted
    )
    return f"WHEN {CSDM_CLASS} IN ({names}) THEN {_literal(wanted)}"


# The survived class's domain; a class that is none of CSDM's has no domain.
CSDM_DOMAIN_SQL: str = (
    "CASE " + " ".join(_domain_branch(wanted) for wanted in CSDM_DOMAINS) + " ELSE NULL END"
)
