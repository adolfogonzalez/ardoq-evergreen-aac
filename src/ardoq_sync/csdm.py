"""The ServiceNow Common Service Data Model (CSDM 5.0) vocabulary the platform aligns to
(ADR 0022), with the AI classes of ServiceNow AI Control Tower (ADR 0030) and the
asset classes of Hardware and Software Asset Management (ADR 0032).

A CSDM class is what a record is in the CMDB's terms, such as a Business
Application or a Technical Service Offering, and each class belongs to one CSDM
domain. The connector stamps both on ServiceNow nodes, the canonical model
derives them for every source's entities (``ardoq_sync.canonical.csdm``), and the
default type registry maps the classes to Ardoq component types of the same names.
Nothing here reads configuration or the network.
"""

from types import MappingProxyType
from typing import Mapping, Optional, Tuple

FOUNDATION = "Foundation"
DESIGN_AND_PLANNING = "Design and Planning"
BUILD_AND_INTEGRATION = "Build and Integration"
SERVICE_DELIVERY = "Service Delivery"
SERVICE_CONSUMPTION = "Service Consumption"
CSDM_DOMAINS: Tuple[str, ...] = (
    FOUNDATION,
    DESIGN_AND_PLANNING,
    BUILD_AND_INTEGRATION,
    SERVICE_DELIVERY,
    SERVICE_CONSUMPTION,
)

BUSINESS_CAPABILITY = "Business Capability"
BUSINESS_APPLICATION = "Business Application"
INFORMATION_OBJECT = "Information Object"
SDLC_COMPONENT = "SDLC Component"
APPLICATION_SERVICE = "Application Service"
TECHNICAL_SERVICE = "Technical Service"
TECHNICAL_SERVICE_OFFERING = "Technical Service Offering"
BUSINESS_SERVICE = "Business Service"
BUSINESS_SERVICE_OFFERING = "Business Service Offering"
TECHNOLOGY_PRODUCT_MODEL = "Technology Product Model"
INFRASTRUCTURE_CI = "Infrastructure CI"
AI_PRODUCT_MODEL = "AI Product Model"
AI_DIGITAL_ASSET = "AI Digital Asset"
AI_FUNCTION = "AI Function"
AI_APPLICATION = "AI Application"
# The classes of a running AI system, external or self-hosted.
AI_RUNTIME_CLASSES: Tuple[str, ...] = (AI_FUNCTION, AI_APPLICATION)
AI_CSDM_CLASSES: Tuple[str, ...] = (AI_PRODUCT_MODEL, AI_DIGITAL_ASSET, *AI_RUNTIME_CLASSES)
HARDWARE_PRODUCT_MODEL = "Hardware Product Model"
HARDWARE_ASSET = "Hardware Asset"
SOFTWARE_ENTITLEMENT = "Software Entitlement"
SAAS_SUBSCRIPTION = "SaaS Subscription"
# Business architecture records (ADR 0046): what a business does end to end for a
# client, and the steps it does it in. Capabilities are a CSDM class already.
VALUE_STREAM = "Value Stream"
VALUE_STREAM_STAGE = "Value Stream Stage"
# A decision ServiceNow Enterprise Architecture holds (ADR 0084). No CSDM class
# either; it is named here as the others are, so that one place names them all.
ARCHITECTURE_DECISION = "Architecture Decision"

# What the asset and vulnerability records of ServiceNow say of an entity
# (ADR 0032). Here, not with the readers: the canonical model and the read-only
# servers name these values and may load no connector.
DISPOSED = "DISPOSED"
RETIRED = "RETIRED"
COMPLIANT = "COMPLIANT"
NON_COMPLIANT = "NON_COMPLIANT"
OVER_LICENSED = "OVER_LICENSED"
COMPLIANCE_STATUSES: Tuple[str, ...] = (COMPLIANT, NON_COMPLIANT, OVER_LICENSED)
CLEAN = "CLEAN"
WITHIN_TTR = "WITHIN_TTR"
APPROACHING_TTR = "APPROACHING_TTR"
PAST_DUE_TTR = "PAST_DUE_TTR"
DEFERRED = "DEFERRED"
EXPIRED_DEFERRAL = "EXPIRED_DEFERRAL"
# A record's remediation status is the first of these one of its items meets.
REMEDIATION_STATUS_ORDER: Tuple[str, ...] = (
    EXPIRED_DEFERRAL,
    PAST_DUE_TTR,
    APPROACHING_TTR,
    WITHIN_TTR,
    DEFERRED,
)
REMEDIATION_STATUSES: Tuple[str, ...] = (CLEAN, *REMEDIATION_STATUS_ORDER)
MAX_RISK_SCORE = 100

# Each class's domain: product models are foundation data, applications and the
# capabilities and information they serve are designed and planned, SDLC components
# are built, services and the infrastructure under them are delivered, and business
# services and their offerings are consumed.
CSDM_CLASS_DOMAINS: Mapping[str, str] = MappingProxyType(
    {
        TECHNOLOGY_PRODUCT_MODEL: FOUNDATION,
        AI_PRODUCT_MODEL: FOUNDATION,
        HARDWARE_PRODUCT_MODEL: FOUNDATION,
        BUSINESS_CAPABILITY: DESIGN_AND_PLANNING,
        BUSINESS_APPLICATION: DESIGN_AND_PLANNING,
        INFORMATION_OBJECT: DESIGN_AND_PLANNING,
        VALUE_STREAM: DESIGN_AND_PLANNING,
        VALUE_STREAM_STAGE: DESIGN_AND_PLANNING,
        ARCHITECTURE_DECISION: DESIGN_AND_PLANNING,
        SDLC_COMPONENT: BUILD_AND_INTEGRATION,
        AI_DIGITAL_ASSET: BUILD_AND_INTEGRATION,
        SOFTWARE_ENTITLEMENT: BUILD_AND_INTEGRATION,
        SAAS_SUBSCRIPTION: BUILD_AND_INTEGRATION,
        APPLICATION_SERVICE: SERVICE_DELIVERY,
        TECHNICAL_SERVICE: SERVICE_DELIVERY,
        TECHNICAL_SERVICE_OFFERING: SERVICE_DELIVERY,
        INFRASTRUCTURE_CI: SERVICE_DELIVERY,
        AI_FUNCTION: SERVICE_DELIVERY,
        AI_APPLICATION: SERVICE_DELIVERY,
        HARDWARE_ASSET: SERVICE_DELIVERY,
        BUSINESS_SERVICE: SERVICE_CONSUMPTION,
        BUSINESS_SERVICE_OFFERING: SERVICE_CONSUMPTION,
    }
)
CSDM_CLASSES: Tuple[str, ...] = tuple(CSDM_CLASS_DOMAINS)

# ServiceNow resource types (the connector's own for applications and products and
# for service offerings, the CI's class otherwise), lower-cased, to CSDM classes.
BUSINESS_APPLICATION_TYPE = "BusinessApplication"
TECHNOLOGY_PRODUCT_TYPE = "TechnologyProduct"
BUSINESS_OFFERING_TYPE = "BusinessServiceOffering"
TECHNICAL_OFFERING_TYPE = "TechnicalServiceOffering"
AI_PRODUCT_MODEL_TYPE = "AIProductModel"
AI_DIGITAL_ASSET_TYPE = "AIDigitalAsset"
HARDWARE_PRODUCT_MODEL_TYPE = "HardwareProductModel"
HARDWARE_ASSET_TYPE = "HardwareAsset"
SOFTWARE_ENTITLEMENT_TYPE = "SoftwareEntitlement"
SAAS_SUBSCRIPTION_TYPE = "SaaSSubscription"
VALUE_STREAM_TYPE = "ValueStream"
VALUE_STREAM_STAGE_TYPE = "ValueStreamStage"
ARCHITECTURE_DECISION_TYPE = "ArchitectureDecision"
BUSINESS_CAPABILITY_CLASS = "cmdb_ci_business_capability"
# The records only the business architecture read adds to a tree.
BUSINESS_ARCHITECTURE_RESOURCE_TYPES: Tuple[str, ...] = (
    VALUE_STREAM_TYPE,
    VALUE_STREAM_STAGE_TYPE,
)
# The records only Hardware or Software Asset Management adds to a tree.
ASSET_RESOURCE_TYPES: Tuple[str, ...] = (
    HARDWARE_PRODUCT_MODEL_TYPE,
    HARDWARE_ASSET_TYPE,
    SOFTWARE_ENTITLEMENT_TYPE,
    SAAS_SUBSCRIPTION_TYPE,
)
AI_FUNCTION_CLASS = "cmdb_ci_function_ai"
AI_APPLICATION_CLASS = "cmdb_ci_appl_ai_application"
INFRASTRUCTURE_CLASSES: Tuple[str, ...] = (
    "cmdb_ci_vm_instance",
    "cmdb_ci_server",
    "cmdb_ci_linux_server",
    "cmdb_ci_win_server",
    "cmdb_ci_db_instance",
    "cmdb_ci_storage_volume",
    "cmdb_ci_appl",
)
AI_CI_CLASSES: Tuple[str, ...] = (AI_FUNCTION_CLASS, AI_APPLICATION_CLASS)
SERVICENOW_CLASS_CSDM: Mapping[str, str] = MappingProxyType(
    {
        BUSINESS_APPLICATION_TYPE.lower(): BUSINESS_APPLICATION,
        TECHNOLOGY_PRODUCT_TYPE.lower(): TECHNOLOGY_PRODUCT_MODEL,
        BUSINESS_OFFERING_TYPE.lower(): BUSINESS_SERVICE_OFFERING,
        TECHNICAL_OFFERING_TYPE.lower(): TECHNICAL_SERVICE_OFFERING,
        AI_PRODUCT_MODEL_TYPE.lower(): AI_PRODUCT_MODEL,
        AI_DIGITAL_ASSET_TYPE.lower(): AI_DIGITAL_ASSET,
        HARDWARE_PRODUCT_MODEL_TYPE.lower(): HARDWARE_PRODUCT_MODEL,
        HARDWARE_ASSET_TYPE.lower(): HARDWARE_ASSET,
        SOFTWARE_ENTITLEMENT_TYPE.lower(): SOFTWARE_ENTITLEMENT,
        SAAS_SUBSCRIPTION_TYPE.lower(): SAAS_SUBSCRIPTION,
        VALUE_STREAM_TYPE.lower(): VALUE_STREAM,
        VALUE_STREAM_STAGE_TYPE.lower(): VALUE_STREAM_STAGE,
        ARCHITECTURE_DECISION_TYPE.lower(): ARCHITECTURE_DECISION,
        AI_FUNCTION_CLASS: AI_FUNCTION,
        AI_APPLICATION_CLASS: AI_APPLICATION,
        BUSINESS_CAPABILITY_CLASS: BUSINESS_CAPABILITY,
        "cmdb_ci_information_object": INFORMATION_OBJECT,
        "cmdb_ci_sdlc_component": SDLC_COMPONENT,
        "cmdb_ci_service_discovered": APPLICATION_SERVICE,
        "cmdb_ci_service_auto": APPLICATION_SERVICE,
        "cmdb_ci_service_technical": TECHNICAL_SERVICE,
        "cmdb_ci_service_business": BUSINESS_SERVICE,
        **{name: INFRASTRUCTURE_CI for name in INFRASTRUCTURE_CLASSES},
    }
)


# The resource types a ServiceNow tree's records carry, as the connector writes them.
SERVICENOW_RESOURCE_TYPES: Tuple[str, ...] = (
    BUSINESS_APPLICATION_TYPE,
    TECHNOLOGY_PRODUCT_TYPE,
    BUSINESS_OFFERING_TYPE,
    TECHNICAL_OFFERING_TYPE,
    AI_PRODUCT_MODEL_TYPE,
    AI_DIGITAL_ASSET_TYPE,
    *ASSET_RESOURCE_TYPES,
    *BUSINESS_ARCHITECTURE_RESOURCE_TYPES,
    ARCHITECTURE_DECISION_TYPE,
    *(name for name in SERVICENOW_CLASS_CSDM if name.startswith("cmdb_ci_")),
)


# Whether a resource is serving, as its source reported it (ADR 0033). A source
# that reports no state gives UNKNOWN, never ACTIVE.
ACTIVE = "ACTIVE"
STANDBY = "STANDBY"
STOPPED = "STOPPED"
UNKNOWN = "UNKNOWN"
ACTIVE_STATES: Tuple[str, ...] = (ACTIVE, STANDBY, STOPPED, UNKNOWN)

# The kinds of move the rotation ledger records, the widest first.
REGION_FAILOVER = "REGION_FAILOVER"
DATACENTER_SWITCHOVER = "DATACENTER_SWITCHOVER"
ZONE_ROTATION = "ZONE_ROTATION"
ESXI_HOST_ROTATION = "ESXI_HOST_ROTATION"
ROTATION_TYPES: Tuple[str, ...] = (
    REGION_FAILOVER,
    DATACENTER_SWITCHOVER,
    ZONE_ROTATION,
    ESXI_HOST_ROTATION,
)
SITE_REGION = "REGION"
SITE_DATACENTER = "DATACENTER"


def servicenow_csdm_class(resource_type: str) -> Optional[str]:
    """The CSDM class of a ServiceNow node's resource type, or None for a type the
    model does not classify, such as the instance or a group of records."""
    return SERVICENOW_CLASS_CSDM.get(resource_type.lower())


def csdm_domain(csdm_class: Optional[str]) -> Optional[str]:
    return CSDM_CLASS_DOMAINS.get(csdm_class) if csdm_class else None
