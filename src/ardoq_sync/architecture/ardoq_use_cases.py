"""The Ardoq use cases the sync supplies data for, as data (ADR 0031).

Each use case names the Ardoq solution it starts from, the workspace roles it
reads, the fields it needs and the reports it expects. Beside them are the
surveys, broadcasts, viewpoints and dashboards an administrator builds in Ardoq:
Ardoq documents no API to create them, so they are described here and written to
a setup guide instead.

Every name is a recommendation an operator may override: a field or type name by
publishing a registry entry, a report name in the platform parameters. This
module imports only a feature's own rows. A module of rows imports, of the
package, at most the names the identity sources share
(``ardoq_sync.identity_attributes``) or the source descriptions
(``ardoq_sync.source_descriptors``), and those two import the standard library
alone, so both sides of the trust boundary and the bootstrap script can read it.
"""

from dataclasses import dataclass, replace
from typing import Dict, Sequence, Tuple

import ardoq_sync.architecture.ardoq_business_architecture as business
import ardoq_sync.architecture.cloud_network_catalogue as network
import ardoq_sync.architecture.network_exposure_catalogue as exposure
import ardoq_sync.architecture.scorecard_use_cases as scorecards
import ardoq_sync.entrio_attributes as entrio
import ardoq_sync.security_findings.catalog as security_findings
from ardoq_sync.aws_iam_attributes import (
    AWS_IAM_BROADCASTS,
    AWS_IAM_REPORT_NAMES,
    AWS_IAM_REPORTS,
    AWS_IAM_VIEWPOINTS,
    AWS_IAM_WIDGETS,
    PRODUCT_AWS_IDENTITY,
)
from ardoq_sync.azure_migrate_fields import (
    AZURE_MIGRATE_BROADCASTS,
    AZURE_MIGRATE_DEPENDENCY_REPORTS,
    AZURE_MIGRATE_DEPENDENCY_VIEWPOINTS,
    AZURE_MIGRATE_DEPENDENCY_WIDGETS,
    AZURE_MIGRATE_REPORTS,
    AZURE_MIGRATE_SECURITY_WIDGETS,
    AZURE_MIGRATE_UPKEEP_WIDGETS,
    AZURE_MIGRATE_VIEWPOINTS,
    PRODUCT_AZURE_MIGRATE,
    PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
)
from ardoq_sync.cmdb_first.attributes import (
    CMDB_BROADCASTS,
    CMDB_REPORTS,
    CMDB_STATUS_CHARTS,
    CMDB_VIEWPOINTS,
    PRODUCT_CMDB,
)
from ardoq_sync.data_architecture.model import (
    DATA_BROADCAST_ROWS,
    DATA_PRODUCT,
    DATA_REPORT_ROWS,
    DATA_USE_CASE_FIELDS,
    DATA_USE_CASE_REPORTS,
    DATA_USE_CASE_ROLES,
    DATA_VIEWPOINT_ROWS,
    DATA_WIDGET_ROWS,
    UC_DATA,
)
from ardoq_sync.entra_attributes import (
    ENTRA_BROADCASTS,
    ENTRA_MORE_REPORTS,
    ENTRA_REPORTS,
    ENTRA_USE_CASE,
    ENTRA_USE_CASE_ID,
    ENTRA_VIEWPOINTS,
    ENTRA_WIDGETS,
)
from ardoq_sync.gcp_identity_attributes import (
    GCP_IDENTITY_BROADCASTS,
    GCP_IDENTITY_REPORT_NAMES,
    GCP_IDENTITY_REPORT_SCOPES,
    GCP_IDENTITY_REPORTS,
    GCP_IDENTITY_USE_CASE_FIELDS,
    GCP_IDENTITY_VIEWPOINTS,
    GCP_IDENTITY_WIDGETS,
    PRODUCT_GCP_IDENTITY,
)
from ardoq_sync.identity_attributes import PRODUCT_IDENTITY
from ardoq_sync.kubernetes_attributes import (
    KUBERNETES_REPORTS,
    KUBERNETES_USE_CASE_NAME,
    KUBERNETES_USE_CASE_NUMBER,
    KUBERNETES_VIEWPOINTS,
    PRODUCT_KUBERNETES,
)
from ardoq_sync.lucid_design_attributes import (
    DESIGN_REPORTS,
    DESIGN_USE_CASE_NAME,
    DESIGN_USE_CASE_NUMBER,
    DESIGN_VIEWPOINTS,
    PRODUCT_DESIGN,
)
from ardoq_sync.messaging.model import (
    MESSAGING_BROADCAST_ROWS,
    MESSAGING_PRODUCT,
    MESSAGING_REPORT_ROWS,
    MESSAGING_USE_CASE_FIELDS,
    MESSAGING_USE_CASE_REPORTS,
    MESSAGING_USE_CASE_ROLES,
    MESSAGING_VIEWPOINT_ROWS,
    MESSAGING_WIDGET_ROWS,
    UC_MESSAGING,
)
from ardoq_sync.oci_identity_attributes import (
    OCI_IDENTITY_BROADCASTS,
    OCI_IDENTITY_GAIN,
    OCI_IDENTITY_REPORTS,
    OCI_IDENTITY_VIEWPOINTS,
    OCI_IDENTITY_WIDGETS,
    PRODUCT_OCI_IDENTITY,
)
from ardoq_sync.openshift_attributes import (
    OPENSHIFT_BROADCASTS,
    OPENSHIFT_CLUSTER_MANAGER_GAIN,
    OPENSHIFT_GAIN,
    OPENSHIFT_REPORT_PRODUCTS,
    OPENSHIFT_REPORT_SCOPES,
    OPENSHIFT_REPORTS,
    OPENSHIFT_VIEWPOINTS,
    PRODUCT_CLUSTER_MANAGER,
    PRODUCT_OPENSHIFT,
)
from ardoq_sync.vmware_property_fields import (
    PRODUCT_VMWARE_PLATFORM,
    VMWARE_PLATFORM_BROADCASTS,
    VMWARE_PLATFORM_REPORTS,
    VMWARE_PLATFORM_VIEWPOINTS,
    VMWARE_SECURITY_WIDGETS,
    VMWARE_UPKEEP_WIDGETS,
)

# The ServiceNow products a feature flag switches on (ADR 0032), as
# ardoq_sync.default_registries names them. A use case or report that names
# products is wanted only where one of them is on.
HAM = "ham"
SAM = "sam"
VR = "vr"
# Placement and rotation attestation is switched on the same way (ADR 0033).
ROTATION = "rotation"
# So is the CMDB as the system of record (ADR 0045).
CMDB = PRODUCT_CMDB
# And so is the business architecture read (ADR 0046).
BUSINESS = business.PRODUCT
# And so is a cluster's flavour and cloud footing (ADR 0052).
KUBERNETES = PRODUCT_KUBERNETES
# And the identity sources, each by its own flag (ADR 0047, ADR 0054).
IDENTITY = PRODUCT_IDENTITY
AWS_IDENTITY = PRODUCT_AWS_IDENTITY
# And so is the reading of each cloud's security findings (ADR 0048).
FINDINGS = security_findings.PRODUCT
# And network exposure (ADR 0049).
EXPOSURE = exposure.EXPOSURE_PRODUCT
# And the network model of the four clouds (ADR 0060).
NETWORK = network.NETWORK_PRODUCT
# And so are the architecture scorecards (ADR 0050).
SCORECARD = scorecards.PRODUCT
# And so are the data store stamps (ADR 0051).
DATA = DATA_PRODUCT
# And vCenter's platform properties (ADR 0053).
VMWARE_PLATFORM = PRODUCT_VMWARE_PLATFORM
AZURE_MIGRATE = PRODUCT_AZURE_MIGRATE
AZURE_MIGRATE_DEPENDENCIES = PRODUCT_AZURE_MIGRATE_DEPENDENCIES
# And Google Cloud IAM, by its own source's flag (ADR 0055). It shares the
# identity use case and the fields that mean the same with Entra ID, so what
# reads those fields is wanted with either on.
GCP_IDENTITY = PRODUCT_GCP_IDENTITY
# And Oracle Cloud identity, by its source's flag (ADR 0056).
OCI_IDENTITY = PRODUCT_OCI_IDENTITY
# And the name normalisation and vendor profile (ADR 0059).
NAMES = entrio.PRODUCT_NAMES
# And the internals of cloud messaging (ADR 0062).
MESSAGING = MESSAGING_PRODUCT
# And the architects' designs in Lucidchart (ADR 0065).
DESIGN = PRODUCT_DESIGN
# Every identity source: what all of them say alike is wanted by any of them.
IDENTITY_SOURCES: Tuple[str, ...] = (IDENTITY, AWS_IDENTITY, GCP_IDENTITY, OCI_IDENTITY)
SERVICENOW_PRODUCTS: Tuple[str, ...] = (
    HAM,
    SAM,
    VR,
    ROTATION,
    CMDB,
    BUSINESS,
    IDENTITY,
    FINDINGS,
    EXPOSURE,
    SCORECARD,
    DATA,
    KUBERNETES,
    VMWARE_PLATFORM,
    AWS_IDENTITY,
    GCP_IDENTITY,
    OCI_IDENTITY,
    NAMES,
    NETWORK,
    MESSAGING,
    PRODUCT_OPENSHIFT,
    PRODUCT_CLUSTER_MANAGER,
    AZURE_MIGRATE,
    AZURE_MIGRATE_DEPENDENCIES,
    DESIGN,
)

# Answered by people in Ardoq surveys; the sync never writes them.
SURVEY_FIELDS: Tuple[str, ...] = (
    "Architecture_Notes",
    "Business_Criticality",
    "DR_Plan_Verified",
    "Data_Classification",
)
# The field the sync fills with a component's owner, which surveys and
# broadcasts address.
AUDIENCE_FIELD = "Survey_Owner_Email"
# Fields the mapper works out itself rather than taking from a registry entry.
DERIVED_FIELDS: Tuple[str, ...] = (AUDIENCE_FIELD, "Inherent_Risk_Score", "Residual_Risk_Score")


@dataclass(frozen=True)
class UseCase:
    """``products``: the ServiceNow products of which one must be on for the use
    case to be wanted; none, always."""

    id: str
    name: str
    solution: str
    audiences: Tuple[str, ...]
    workspaces: Tuple[str, ...]
    fields: Tuple[str, ...]
    reports: Tuple[str, ...]
    products: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Survey:
    field: str
    question: str
    answer_type: str
    workspace: str
    use_case: str


@dataclass(frozen=True)
class Report:
    name: str
    workspace: str
    columns: Tuple[str, ...]
    products: Tuple[str, ...] = ()
    # (field, operator, value) the components listed must meet; empty for all.
    scope: Tuple[str, ...] = ()


def wanted(needs: Tuple[str, ...], products: Sequence[str]) -> bool:
    """Whether what needs one of ``needs`` is wanted with ``products`` on."""
    return not needs or any(product in products for product in needs)


@dataclass(frozen=True)
class Broadcast:
    name: str
    use_case: str
    workspace: str
    field: str
    operator: str
    value: str
    cadence: str
    products: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Viewpoint:
    name: str
    use_case: str
    component_types: Tuple[str, ...]
    reference_types: Tuple[str, ...]
    products: Tuple[str, ...] = ()
    # (product, component types): what the viewpoint also follows while that
    # product gives a component it reaches a type of its own.
    more_types: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()

    def types_with(self, products: Sequence[str]) -> Tuple[str, ...]:
        """The component types the viewpoint follows with ``products`` on."""
        more = (name for product, names in self.more_types if product in products for name in names)
        return (*self.component_types, *more)


@dataclass(frozen=True)
class Widget:
    workspace: str
    field: str
    chart: str


@dataclass(frozen=True)
class Dashboard:
    name: str
    audience: str
    use_cases: Tuple[str, ...]
    widgets: Tuple[Widget, ...]


ARB = "Architecture review board and data stewards"
PRODUCT_OWNERS = "Product owners"
BUSINESS_OWNERS = "Business owners"
CIO = "CIO"
CTO = "CTO"
CISO = "CISO"
CDO = "CDO"
CFO = "CFO and VP FinOps"
AUDIENCES: Tuple[str, ...] = (ARB, PRODUCT_OWNERS, BUSINESS_OWNERS, CIO, CTO, CISO, CDO, CFO)

REPORTS: Tuple[Report, ...] = (
    Report(
        "Application Portfolio Health",
        "servicenow",
        ("CSDM_Lifecycle_Stage", "Application_Criticality", "Operational_Status", "Dog_Tag_Status"),
    ),
    Report(
        "Business Capability Realization",
        "servicenow",
        ("CSDM_Class", "CSDM_Domain", "Business_Unit"),
    ),
    Report(
        "Technology Lifecycle Radar",
        "servicenow",
        ("Vendor", "Version", "End_Of_Life_Date", "End_Of_Support_Date"),
    ),
    Report(
        "Architecture Traceability",
        "architecture",
        ("C4_Level", "CALM_Unique_ID", "Technologies"),
    ),
    Report(
        "Pattern Conformance",
        "architecture",
        (
            "Reference_Pattern_ID",
            "Resiliency_Compliance_Status",
            "Resiliency_Score",
            "Policy_Violation_Count",
        ),
    ),
    Report(
        "Runtime Drift",
        "architecture",
        ("Drift_Status", "Drift_Summary", "Runtime_Provider", "Runtime_Resource_ID"),
    ),
    Report("Integration Dependencies", "ace", ("Integration_Protocol",)),
    Report("Data Sensitivity and Lineage", "collibra", ("Data_Sensitivity",)),
    Report(
        "Risk Register and Waivers",
        "architecture",
        (
            "Risk_Category",
            "Risk_Likelihood",
            "Risk_Impact",
            "Exception_Expires",
            "Inherent_Risk_Score",
            "Residual_Risk_Score",
        ),
    ),
    Report(
        "Active Exploit Exposure",
        "architecture",
        ("Exploitation_State", "Risk_Rating", "Exploit_Availability"),
    ),
    Report(
        "Resiliency Readiness",
        "architecture",
        ("NFR_Tier", "NFR_RTO_Minutes", "NFR_RPO_Minutes", "RTO_Minutes"),
    ),
    Report(
        "Technology Cost Attribution",
        "servicenow",
        ("TBM_Tower", "TBM_Cost_Pool", "TBM_Actual_Cost", "TBM_Budget_Cost", "Cost_Center"),
    ),
    Report(
        "AI Governance Posture",
        "servicenow",
        ("AI_Governance_Posture", "AI_Risk_Tier", "AI_Approval_Status"),
    ),
    # Every resource HCP Terraform manages that names a cloud resource, with
    # whether this run's inventory holds it (ADR 0042).
    Report(
        "Managed Resource Coverage",
        "terraform_cloud",
        (
            "Cloud_Provider",
            "Cloud_Link_Status",
            "Cloud_Resource_Name",
            "Terraform_Resource_Type",
        ),
    ),
    # Each workspace's drift, last run and module versions, and each registry
    # module's versions in use (ADR 0043).
    Report(
        "Terraform Workspace Health",
        "terraform_cloud",
        (
            "Terraform_Drift_Status",
            "Terraform_Module_Status",
            "Terraform_Last_Run_Status",
            "Terraform_Last_Applied",
            "Terraform_Version",
            "Terraform_Latest_Version",
            "Terraform_Workspaces_Behind",
        ),
    ),
    # Each cloud's open security findings, by the application its dog-tag names
    # (ADR 0048).
    *(Report(*report, (FINDINGS,)) for report in security_findings.REPORTS),
    # Each cloud's resources with whether the internet reaches them (ADR 0049).
    *(Report(*report) for report in exposure.NETWORK_EXPOSURE_REPORTS),
    *(Report(*report) for report in network.NETWORK_REPORTS),
    Report(
        "Data Quality and Attestation",
        "default",
        ("Data_Quality_Score", "Data_Quality_Status", "Missing_Required_Fields", AUDIENCE_FIELD),
    ),
    # What each data store says of its data, and lakehouse lineage (ADR 0051).
    *(Report(*row) for row in DATA_REPORT_ROWS),
    Report(
        "IT Asset Lifecycle",
        "servicenow",
        (
            "Asset_Lifecycle_State",
            "Warranty_Expiration_Date",
            "Lifecycle_Posture",
            "License_Compliance_Status",
            "Unlicensed_Installs",
        ),
        (HAM, SAM),
    ),
    Report(
        "Vulnerability Response Posture",
        "servicenow",
        (
            "VR_Exposure_Posture",
            "VR_Remediation_Status",
            "VR_Critical_VIT_Count",
            "VR_Overdue_SLA_Count",
            "VR_Max_Risk_Score",
        ),
        (VR,),
    ),
    Report(
        "Workload Rotation Posture",
        "servicenow",
        (
            "Rotation_Compliance_Status",
            "Active_Sites",
            "Active_Hosts",
            "Last_Rotation_At",
            "Days_Since_Last_Rotation",
        ),
        (ROTATION,),
    ),
    *(Report(*row, (CMDB,)) for row in CMDB_REPORTS),
    *(Report(*row, (BUSINESS,)) for row in business.REPORTS),
    # What Entra ID says of the identities applications sign in with (ADR 0047).
    # The first reads only what every identity source says, so any of them wants it.
    Report(*ENTRA_REPORTS[0], IDENTITY_SOURCES),
    *(Report(*row, (IDENTITY,)) for row in ENTRA_REPORTS[1:]),
    # And what AWS IAM says of an account's roles and users (ADR 0054).
    *(Report(*row, (AWS_IDENTITY,)) for row in AWS_IAM_REPORTS),
    # What only Google Cloud says of a service account (ADR 0055).
    *(
        Report(*row, (GCP_IDENTITY,), GCP_IDENTITY_REPORT_SCOPES.get(row[0], ()))
        for row in GCP_IDENTITY_REPORTS
    ),
    # What Oracle Cloud alone says of its identities (ADR 0056).
    *(Report(*row, (OCI_IDENTITY,)) for row in OCI_IDENTITY_REPORTS),
    # The architects' designs against what runs (ADR 0065).
    *(Report(*row, (DESIGN,)) for row in DESIGN_REPORTS),
    *(Report(*row, (SCORECARD,)) for row in scorecards.REPORTS),
    # Each cluster's flavour, versions and cloud footing (ADR 0052).
    *(Report(*row, (KUBERNETES,)) for row in KUBERNETES_REPORTS),
    # What vCenter's other API says of virtual machines and hosts (ADR 0053).
    *(Report(*row, (VMWARE_PLATFORM,)) for row in VMWARE_PLATFORM_REPORTS),
    # How each ServiceNow name stands against Entrio and the overrides (ADR 0059).
    *(Report(*row[:3], (NAMES,), row[3]) for row in entrio.REPORTS),
    # What each cloud's messaging resources feed, take from and lack (ADR 0062).
    *(Report(*row) for row in MESSAGING_REPORT_ROWS),
    # What OpenShift adds to a cluster, and Azure's own of one it runs (ADR 0063).
    *(
        Report(*row, (OPENSHIFT_REPORT_PRODUCTS[row[0]],), OPENSHIFT_REPORT_SCOPES.get(row[0], ()))
        for row in OPENSHIFT_REPORTS
    ),
    *(Report(*row, (AZURE_MIGRATE,)) for row in AZURE_MIGRATE_REPORTS),
    *(Report(*row, (AZURE_MIGRATE_DEPENDENCIES,)) for row in AZURE_MIGRATE_DEPENDENCY_REPORTS),
)

_REPORT_COLUMNS: Dict[str, Tuple[str, ...]] = {report.name: report.columns for report in REPORTS}


def _use_case(
    number: int,
    name: str,
    solution: str,
    audiences: Tuple[str, ...],
    workspaces: Tuple[str, ...],
    report: str,
    more_fields: Tuple[str, ...] = (),
    products: Tuple[str, ...] = (),
    more_reports: Tuple[str, ...] = (),
) -> UseCase:
    """A use case needs the columns of its reports and whatever else it names."""
    reports = (report, *more_reports)
    columns = tuple(column for name in reports for column in _REPORT_COLUMNS[name])
    fields = dict.fromkeys(columns + more_fields)
    return UseCase(
        f"UC-{number:02d}",
        name,
        solution,
        audiences,
        workspaces,
        tuple(fields),
        reports,
        products,
    )


USE_CASES: Tuple[UseCase, ...] = (
    _use_case(
        1,
        "Application Portfolio Management and Rationalization",
        "Application Portfolio Management",
        (CIO, BUSINESS_OWNERS, PRODUCT_OWNERS),
        ("default", "servicenow"),
        "Application Portfolio Health",
        ("Dog_Tag_APM", "ServiceNow_SysID", "TBM_Actual_Cost"),
    ),
    _use_case(
        2,
        "Business Capability and CSDM 5.0 Service Realization",
        "Business Capability Realization",
        (CIO, BUSINESS_OWNERS),
        ("default", "servicenow"),
        "Business Capability Realization",
        ("CSDM_Lifecycle_Stage", "CSDM_Lifecycle_Status"),
    ),
    _use_case(
        3,
        "Technology Portfolio Management, Lifecycle and Tech Radar",
        "Technology Portfolio Management",
        (CTO, ARB),
        ("servicenow", "architecture", "github", "product_reference"),
        "Technology Lifecycle Radar",
        ("Technology_Status", "Technology_Replacement", "Dog_Tag_TRMP", "CPE"),
    ),
    _use_case(
        4,
        "Executable C4 and FINOS CALM Architecture Traceability",
        "Application Portfolio Management",
        (ARB, CTO),
        ("architecture", "github", "lucidchart"),
        "Architecture Traceability",
    ),
    _use_case(
        5,
        "Reference Architecture Pattern Conformance and ARB Fast-Track",
        "Application Portfolio Management",
        (ARB, CTO),
        ("architecture",),
        "Pattern Conformance",
        ("Pattern_Role", "Pattern_Version", "Policy_Violations"),
    ),
    _use_case(
        6,
        "Cloud Migration, Hybrid Hosting and Runtime Drift Detection",
        "Cloud Migration and Hosting",
        (CTO, CIO, PRODUCT_OWNERS),
        ("architecture", "azure", "aws", "gcp", "oci", "vmware", "terraform_cloud"),
        "Runtime Drift",
        (
            "Runtime_Region",
            "Dog_Tag_Status",
            "Managed_By_Code",
            "Cloud_Link_Status",
            "Terraform_Drift_Status",
            "Terraform_Module_Status",
        ),
    ),
    _use_case(
        7,
        "Application Integration and B2B Partner Dependency Management",
        "Application Integration",
        (CTO, PRODUCT_OWNERS),
        ("ace", "b2bi"),
        "Integration Dependencies",
    ),
    _use_case(
        8,
        "Data Governance, Sensitivity Classification and Data Lineage",
        "Data Lineage",
        (CDO, ARB),
        ("collibra", "servicenow"),
        "Data Sensitivity and Lineage",
    ),
    _use_case(
        9,
        "Application Risk Management, Waivers and Regulatory Assurance",
        "Application Risk and Compliance",
        (CISO, ARB, BUSINESS_OWNERS),
        ("architecture",),
        "Risk Register and Waivers",
        ("Risk_Owner", "Control_References", "Exception_Reason", "Exception_Approved_By"),
    ),
    _use_case(
        10,
        "Cyber Vulnerability, Threat Modeling and Active Exploit Exposure",
        "Application Risk and Compliance",
        (CISO,),
        ("architecture", "iriusrisk", "github"),
        "Active Exploit Exposure",
        (
            "Threat_State",
            "Threat_Risk",
            "Dependabot_Open_Alerts",
            "Dependabot_Highest_Severity",
        ),
    ),
    _use_case(
        11,
        "Operational Resiliency and Disaster Recovery Readiness",
        "Application Risk and Compliance",
        (CIO, CISO, BUSINESS_OWNERS),
        ("architecture", "ansible"),
        "Resiliency Readiness",
        ("NFR_Multi_Zone", "Resiliency_Score", "Resiliency_Compliance_Status"),
    ),
    _use_case(
        12,
        "IT Cost Management and TBM / FinOps Attribution",
        "IT Cost Management",
        (CFO, CIO),
        ("servicenow",),
        "Technology Cost Attribution",
        ("TBM_Sub_Tower", "TBM_Service_Category", "TBM_Currency", "TBM_Fiscal_Period"),
    ),
    _use_case(
        13,
        "Enterprise AI Governance, Shadow AI and FINOS AIGF",
        "AI Lens",
        (CISO, CDO, ARB),
        ("servicenow", "architecture", "azure", "aws", "gcp"),
        "AI Governance Posture",
        (
            "AI_Model_Family",
            "AI_Hosting_Type",
            "AI_Guardrails_Required",
            "AI_Human_In_The_Loop",
            "Declared_AIGF_Controls",
        ),
    ),
    _use_case(
        14,
        "Owner Attestation Surveys, 6-Dimension DQ and Broadcasts",
        "Application Portfolio Management",
        (ARB, PRODUCT_OWNERS, BUSINESS_OWNERS),
        ("default",),
        "Data Quality and Attestation",
    ),
    # Each field of these two is required only where its own product is on
    # (ardoq_sync.default_registries.PRODUCT_ATTRIBUTES), so with SAM alone the
    # hardware fields of UC-15 are not looked for.
    _use_case(
        15,
        "IT Asset Management, License Compliance and Hardware Refresh",
        "Technology Portfolio Management",
        (CIO, CFO, PRODUCT_OWNERS, BUSINESS_OWNERS),
        ("servicenow",),
        "IT Asset Lifecycle",
        (
            "Serial_Number",
            "FQDN",
            "IP_Address",
            "Asset_Tag",
            "End_Of_Extended_Support_Date",
            "Entitlement_ID",
            "Purchased_Rights",
            "True_Up_Cost",
        ),
        (HAM, SAM),
    ),
    _use_case(
        16,
        "Unified Security Exposure Management and Vulnerability Response",
        "Application Risk and Compliance",
        (CISO, PRODUCT_OWNERS),
        ("servicenow",),
        "Vulnerability Response Posture",
        ("VR_Open_VIT_Count", "VR_Deferred_VIT_Count", "VR_Expired_Deferral_Count"),
        (VR,),
    ),
    # Where each application is active and when it last changed site (ADR 0033).
    # DR_Plan_Verified stays a person's answer under UC-14; nothing here writes it.
    _use_case(
        17,
        "Automated Site, Region and Host Rotation Governance",
        "Application Risk and Compliance",
        (CIO, CTO, CISO, PRODUCT_OWNERS),
        ("servicenow",),
        "Workload Rotation Posture",
        ("Active_State", "Hosting_Site", "Hosting_Unit"),
        (ROTATION,),
    ),
    # Capabilities by level and delivery model, the value streams they enable
    # and the applications under them (ADR 0046).
    _use_case(
        business.USE_CASE_NUMBER,
        business.USE_CASE_NAME,
        business.SOLUTION,
        (CIO, BUSINESS_OWNERS, ARB),
        (business.WORKSPACE,),
        business.REPORT_NAMES[0],
        business.MORE_FIELDS,
        (BUSINESS,),
        business.REPORT_NAMES[1:],
    ),
    # Who owns each application identity, when its credentials lapse and what
    # it may do (ADR 0047), for every identity source that is on (ADR 0054,
    # ADR 0055, ADR 0056): each adds its own reports below, where the use cases gain.
    _use_case(*ENTRA_USE_CASE, products=IDENTITY_SOURCES),
    # What each cloud's own security service found wrong with a resource, by the
    # application the resource runs (ADR 0048): a report for each cloud workspace.
    UseCase(
        security_findings.USE_CASE,
        security_findings.USE_CASE_NAME,
        "Application Risk and Compliance",
        (CISO, ARB),
        security_findings.WORKSPACES,
        security_findings.USE_CASE_FIELDS,
        tuple(report[0] for report in security_findings.REPORTS),
        (FINDINGS,),
    ),
    # Whether the internet reaches each cloud resource, through what, and the
    # worst of it for the application (ADR 0049): one report for each cloud.
    _use_case(
        exposure.EXPOSURE_USE_CASE_NUMBER,
        exposure.EXPOSURE_USE_CASE_NAME,
        exposure.EXPOSURE_USE_CASE_SOLUTION,
        (CISO, CTO),
        exposure.NETWORK_EXPOSURE_ROLES,
        exposure.NETWORK_EXPOSURE_REPORTS[0][0],
        products=(EXPOSURE,),
        more_reports=tuple(report[0] for report in exposure.NETWORK_EXPOSURE_REPORTS[1:]),
    ),
    _use_case(
        scorecards.USE_CASE_NUMBER,
        scorecards.USE_CASE.name,
        scorecards.USE_CASE.solution,
        (ARB, CTO, CISO, CFO),
        *scorecards.USE_CASE[2:5],
        (SCORECARD,),
        scorecards.USE_CASE.more_reports,
    ),
    # Which flavour and version each cluster runs, and whether this run's cloud
    # inventory holds the machines it runs on (ADR 0052).
    _use_case(
        KUBERNETES_USE_CASE_NUMBER,
        KUBERNETES_USE_CASE_NAME,
        "Cloud Migration and Hosting",
        (CTO, CIO, PRODUCT_OWNERS),
        (KUBERNETES_REPORTS[0][1],),
        KUBERNETES_REPORTS[0][0],
        (),
        (KUBERNETES,),
    ),
    # Which names ServiceNow holds differ from the ones Entrio or an operator
    # gives, which applications are built in-house and how much each vendor
    # supplies (ADR 0059).
    _use_case(
        entrio.USE_CASE_NUMBER,
        entrio.USE_CASE_NAME,
        entrio.SOLUTION,
        (CIO, ARB, PRODUCT_OWNERS),
        (entrio.WORKSPACE,),
        entrio.REPORT_NAMES[0],
        entrio.MORE_FIELDS,
        (NAMES,),
        entrio.REPORT_NAMES[1:],
    ),
    # Each cloud's networks, subnets, routes, peerings and gateways in one
    # vocabulary, and where each resource sits in them (ADR 0060): three
    # reports for each cloud.
    _use_case(
        network.NETWORK_USE_CASE_NUMBER,
        network.NETWORK_USE_CASE_NAME,
        network.NETWORK_USE_CASE_SOLUTION,
        (CTO, CISO, ARB),
        network.NETWORK_ROLES,
        network.NETWORK_REPORTS[0][0],
        products=(NETWORK,),
        more_reports=tuple(report[0] for report in network.NETWORK_REPORTS[1:]),
    ),
    # What the architects designed in Lucidchart against what runs (ADR 0065).
    _use_case(
        DESIGN_USE_CASE_NUMBER,
        DESIGN_USE_CASE_NAME,
        "Architecture Governance",
        (CTO, CIO),
        (DESIGN_REPORTS[0][1],),
        DESIGN_REPORTS[0][0],
        (),
        (DESIGN,),
        (DESIGN_REPORTS[1][0],),
    ),
)

SURVEYS: Tuple[Survey, ...] = (
    Survey(
        "Business_Criticality",
        "How critical is this application to the business?",
        "List",
        "default",
        "UC-14",
    ),
    Survey(
        "Data_Classification",
        "What is the most sensitive class of data this application holds?",
        "List",
        "default",
        "UC-14",
    ),
    Survey(
        "DR_Plan_Verified",
        "Was the disaster recovery plan exercised in the last twelve months?",
        "Checkbox",
        "default",
        "UC-14",
    ),
    Survey(
        "Architecture_Notes",
        "What should the architecture review board know about this application?",
        "Text",
        "default",
        "UC-14",
    ),
)

BROADCASTS: Tuple[Broadcast, ...] = (
    Broadcast(
        "Dog-tag missing or malformed",
        "UC-01",
        "servicenow",
        "Dog_Tag_Status",
        "is not",
        "Valid",
        "weekly",
    ),
    *(Broadcast(*row) for row in CMDB_BROADCASTS),
    Broadcast(
        "Technology end of life approaching",
        "UC-03",
        "servicenow",
        "End_Of_Life_Date",
        "within days",
        "180",
        "monthly",
    ),
    Broadcast(
        "Runtime drift detected",
        "UC-06",
        "architecture",
        "Drift_Status",
        "is not",
        "In Sync",
        "daily",
    ),
    Broadcast(
        "Terraform drift detected",
        "UC-06",
        "terraform_cloud",
        "Terraform_Drift_Status",
        "is",
        "Drifted",
        "daily",
    ),
    Broadcast(
        "Terraform module behind its latest version",
        "UC-06",
        "terraform_cloud",
        "Terraform_Module_Status",
        "is",
        "Behind latest version",
        "weekly",
    ),
    *(Broadcast(*row) for row in VMWARE_PLATFORM_BROADCASTS),
    *(Broadcast(*row, (PRODUCT_OPENSHIFT,)) for row in OPENSHIFT_BROADCASTS),
    *(Broadcast(*row) for row in AZURE_MIGRATE_BROADCASTS),
    Broadcast(
        "Risk waiver expiring",
        "UC-09",
        "architecture",
        "Exception_Expires",
        "within days",
        "30",
        "weekly",
    ),
    Broadcast(
        "Unapproved AI",
        "UC-13",
        "servicenow",
        "AI_Governance_Posture",
        "is",
        "Unapproved AI",
        "daily",
    ),
    Broadcast(
        "Shadow AI candidate on Azure",
        "UC-13",
        "azure",
        "AI_Governance_Posture",
        "is",
        "Shadow AI Candidate",
        "daily",
    ),
    Broadcast(
        "Shadow AI candidate on AWS",
        "UC-13",
        "aws",
        "AI_Governance_Posture",
        "is",
        "Shadow AI Candidate",
        "daily",
    ),
    Broadcast(
        "Shadow AI candidate on GCP",
        "UC-13",
        "gcp",
        "AI_Governance_Posture",
        "is",
        "Shadow AI Candidate",
        "daily",
    ),
    Broadcast(
        "Required fields missing",
        "UC-14",
        "default",
        "Missing_Required_Fields",
        "is not empty",
        "",
        "weekly",
    ),
    Broadcast(
        "Site rotation overdue",
        "UC-17",
        "servicenow",
        "Rotation_Compliance_Status",
        "is",
        "OVERDUE",
        "weekly",
    ),
    *(Broadcast(*row) for row in DATA_BROADCAST_ROWS),
    Broadcast(*business.BROADCAST),
    *(Broadcast(*row) for row in ENTRA_BROADCASTS),
    *(Broadcast(*row) for row in AWS_IAM_BROADCASTS),
    *(Broadcast(*row, (GCP_IDENTITY,)) for row in GCP_IDENTITY_BROADCASTS),
    *(Broadcast(*row) for row in OCI_IDENTITY_BROADCASTS),
    *(Broadcast(*row) for row in MESSAGING_BROADCAST_ROWS),
    *(
        Broadcast(name, security_findings.USE_CASE, workspace, field, operator, value, cadence)
        for name, workspace, field, operator, value, cadence in security_findings.BROADCASTS
    ),
    *(Broadcast(*broadcast) for broadcast in exposure.NETWORK_EXPOSURE_BROADCASTS),
)

VIEWPOINTS: Tuple[Viewpoint, ...] = (
    Viewpoint(
        "Capability to Runtime",
        "UC-02",
        ("Business Capability", "Business Application", "Application Service", "Infrastructure CI"),
        ("contains", "servicenowDogTagAppLink", "servicenowDiscoveryRuntimeLink"),
    ),
    *(Viewpoint(*row, (BUSINESS,)) for row in business.VIEWPOINTS),
    Viewpoint(
        "Technology Standard Usage",
        "UC-03",
        ("Technology Product Model", "Technology Standard", "Container"),
        ("servicenowDogTagTechProductLink", "contains"),
    ),
    # A product and what surrounds it (C4 level 1), its capabilities (level 2),
    # and the technology product of the CMDB it is (ADR 0037).
    Viewpoint(
        "Product Reference Context",
        "UC-03",
        ("Vendor", "Reference Product", "Business Application"),
        ("contains", "connects", "servicenowDogTagAppLink"),
    ),
    Viewpoint(
        "Product Reference Capabilities",
        "UC-03",
        ("Reference Product", "Product Capability"),
        ("contains",),
    ),
    Viewpoint(
        "Technology Product Reference",
        "UC-03",
        ("Technology Product Model", "Reference Product", "Product Capability"),
        ("servicenowDogTagTechProductLink", "contains"),
    ),
    Viewpoint(
        "C4 Traceability",
        "UC-04",
        ("Software System", "Container", "Component", "DeploymentNode", "InfrastructureNode"),
        (
            "contains",
            "connects",
            "calmUses",
            "calmFlowsTo",
            "repositoryLink",
            "architectureRuntimeLink",
        ),
    ),
    Viewpoint(
        "Pattern Conformance",
        "UC-05",
        ("Reference Pattern", "Pattern Building Block", "Container"),
        ("contains", "conformsTo"),
    ),
    Viewpoint(
        "Integration Dependencies",
        "UC-07",
        (
            "Technical Service Offering",
            "Integration Application",
            "Integration Flow",
            "Trading Partner",
        ),
        ("contains", "connects"),
    ),
    Viewpoint(
        "Data Lineage",
        "UC-08",
        ("Data Community", "Data Domain", "Data Store", "Data Object"),
        ("contains", "connects"),
    ),
    # What is managed as code and what it manages (ADR 0042): a cloud resource no
    # managed resource reaches was made by hand, or by code this run did not read.
    Viewpoint(
        "Infrastructure as Code Coverage",
        "UC-06",
        (
            "Terraform Organization",
            "Terraform Project",
            "Terraform Workspace",
            "Terraform Managed Resource",
            "Infrastructure CI",
        ),
        ("contains", "terraformManagedLink"),
    ),
    *(Viewpoint(*row) for row in KUBERNETES_VIEWPOINTS),
    *(Viewpoint(*row, (NAMES,)) for row in entrio.VIEWPOINTS),
    *(Viewpoint(*row, (PRODUCT_OPENSHIFT,)) for row in OPENSHIFT_VIEWPOINTS),
    # Which workspace's run or state another depends on, and which registry modules
    # each uses (ADR 0043).
    Viewpoint(
        "Terraform Workspace Dependencies",
        "UC-06",
        ("Terraform Project", "Terraform Workspace", "Terraform Module"),
        ("contains", "connects"),
    ),
    *(Viewpoint(*row, (CMDB,)) for row in CMDB_VIEWPOINTS),
    # An application's identities and what each may reach (ADR 0047).
    *(Viewpoint(*row, (IDENTITY,)) for row in ENTRA_VIEWPOINTS),
    *(Viewpoint(*row, (AWS_IDENTITY,)) for row in AWS_IAM_VIEWPOINTS),
    # A project's service accounts, their keys and whom each may act as (ADR 0055).
    *(Viewpoint(*row, (GCP_IDENTITY,)) for row in GCP_IDENTITY_VIEWPOINTS),
    *(Viewpoint(*row, (OCI_IDENTITY,)) for row in OCI_IDENTITY_VIEWPOINTS),
    # A design's link reaches a network, a subnet or a gateway in the type the
    # cloud network model gives it, while that product is on (ADR 0065).
    *(
        Viewpoint(*row, (DESIGN,), ((NETWORK, network.NETWORK_COMPONENT_TYPES),))
        for row in DESIGN_VIEWPOINTS
    ),
    *(
        Viewpoint(v.name, scorecards.USE_CASE_ID, *v[1:], (SCORECARD,))
        for v in scorecards.VIEWPOINTS
    ),
    *(Viewpoint(*row, (VMWARE_PLATFORM,)) for row in VMWARE_PLATFORM_VIEWPOINTS),
    *(Viewpoint(*row) for row in MESSAGING_VIEWPOINT_ROWS),
    *(Viewpoint(*row, (AZURE_MIGRATE,)) for row in AZURE_MIGRATE_VIEWPOINTS),
    *(
        Viewpoint(*row, (AZURE_MIGRATE_DEPENDENCIES,))
        for row in AZURE_MIGRATE_DEPENDENCY_VIEWPOINTS
    ),
    Viewpoint(
        "Threat Exposure",
        "UC-10",
        ("Vulnerability", "Threat Actor", "Container", "Threat Model", "Threat"),
        ("affects", "targets", "uses", "threatLink", "threatEngineLink"),
    ),
    Viewpoint(
        "AI Estate",
        "UC-13",
        ("AI Product Model", "AI Digital Asset", "AI Application", "AI Agent", "AI Service"),
        ("contains", "servicenowDiscoveryRuntimeLink"),
    ),
    # From an application through its cloud resource to the finding open on it
    # (ADR 0048).
    Viewpoint(
        security_findings.VIEWPOINT_NAME,
        security_findings.USE_CASE,
        security_findings.VIEWPOINT_COMPONENT_TYPES,
        security_findings.VIEWPOINT_REFERENCE_TYPES,
        (FINDINGS,),
    ),
    *(Viewpoint(*viewpoint) for viewpoint in exposure.NETWORK_EXPOSURE_VIEWPOINTS),
    *(Viewpoint(*viewpoint) for viewpoint in network.NETWORK_VIEWPOINTS),
    *(Viewpoint(*row) for row in DATA_VIEWPOINT_ROWS),
)

_DASHBOARDS: Tuple[Dashboard, ...] = (
    Dashboard(
        "Architecture Review Board",
        ARB,
        ("UC-04", "UC-05", "UC-14"),
        (
            Widget("architecture", "Resiliency_Compliance_Status", "pie"),
            Widget("architecture", "Policy_Violation_Count", "bar"),
            Widget("default", "Data_Quality_Status", "pie"),
        ),
    ),
    Dashboard(
        "Product Owner",
        PRODUCT_OWNERS,
        ("UC-01", "UC-06", "UC-14"),
        (
            Widget("architecture", "Drift_Status", "pie"),
            Widget("servicenow", "Dog_Tag_Status", "pie"),
            Widget("default", "Missing_Required_Fields", "table"),
        ),
    ),
    Dashboard(
        "Business Owner",
        BUSINESS_OWNERS,
        ("UC-01", "UC-02", "UC-09", business.USE_CASE_ID),
        (
            Widget("servicenow", "Application_Criticality", "bar"),
            Widget("servicenow", "CSDM_Lifecycle_Stage", "bar"),
            Widget("architecture", "Residual_Risk_Score", "bar"),
            *(Widget(*row) for row in business.WIDGETS),
        ),
    ),
    Dashboard(
        "CIO Portfolio",
        CIO,
        ("UC-01", "UC-02", "UC-11", "UC-12", entrio.USE_CASE_ID),
        (
            Widget("servicenow", "CSDM_Lifecycle_Stage", "pie"),
            Widget("servicenow", "TBM_Actual_Cost", "number"),
            Widget("architecture", "NFR_Tier", "bar"),
            *(Widget(*row) for row in entrio.WIDGETS),
        ),
    ),
    Dashboard(
        "CTO Technology",
        CTO,
        ("UC-03", "UC-04", "UC-06", "UC-07", exposure.EXPOSURE_USE_CASE, network.NETWORK_USE_CASE),
        (
            Widget("architecture", "Technology_Status", "pie"),
            Widget("servicenow", "End_Of_Life_Date", "timeline"),
            Widget("architecture", "Drift_Status", "bar"),
            Widget("terraform_cloud", "Cloud_Link_Status", "pie"),
            Widget("terraform_cloud", "Terraform_Drift_Status", "pie"),
            Widget("terraform_cloud", "Terraform_Module_Status", "pie"),
            *(Widget(role, "CMDB_Status", "pie") for role in CMDB_STATUS_CHARTS),
            Widget("azure", "Managed_By_Code", "pie"),
            Widget("aws", "Managed_By_Code", "pie"),
            Widget("gcp", "Managed_By_Code", "pie"),
            Widget("oci", "Managed_By_Code", "pie"),
            *(Widget(*widget) for widget in exposure.INFRASTRUCTURE_WIDGETS),
            *(Widget(*widget) for widget in network.NETWORK_WIDGETS),
            *(Widget(*row) for row in VMWARE_UPKEEP_WIDGETS),
            *(Widget(*row) for row in MESSAGING_WIDGET_ROWS),
            *(Widget(*row) for row in AZURE_MIGRATE_UPKEEP_WIDGETS),
            *(Widget(*row) for row in AZURE_MIGRATE_DEPENDENCY_WIDGETS),
        ),
    ),
    Dashboard(
        "CISO Risk and Threat",
        CISO,
        (
            "UC-09",
            "UC-10",
            "UC-11",
            "UC-13",
            ENTRA_USE_CASE_ID,
            security_findings.USE_CASE,
            exposure.EXPOSURE_USE_CASE,
        ),
        (
            Widget("architecture", "Exploitation_State", "bar"),
            Widget("architecture", "Inherent_Risk_Score", "bar"),
            Widget("servicenow", "AI_Governance_Posture", "pie"),
            *(Widget(*row) for row in ENTRA_WIDGETS),
            *(Widget(*row) for row in GCP_IDENTITY_WIDGETS),
            *(Widget(*row) for row in AWS_IAM_WIDGETS),
            *(Widget(*row) for row in OCI_IDENTITY_WIDGETS),
            *(Widget(*widget) for widget in security_findings.WIDGETS),
            *(Widget(*widget) for widget in exposure.SECURITY_WIDGETS),
            *(Widget(*row) for row in VMWARE_SECURITY_WIDGETS),
            *(Widget(*row) for row in AZURE_MIGRATE_SECURITY_WIDGETS),
        ),
    ),
    Dashboard(
        "CDO Data and AI",
        CDO,
        ("UC-08", "UC-13"),
        (
            Widget("collibra", "Data_Sensitivity", "pie"),
            Widget("servicenow", "AI_Risk_Tier", "bar"),
            *(Widget(*row) for row in DATA_WIDGET_ROWS),
        ),
    ),
    Dashboard(
        "FinOps Cost",
        CFO,
        ("UC-12",),
        (
            Widget("servicenow", "TBM_Tower", "bar"),
            Widget("servicenow", "TBM_Actual_Cost", "number"),
            Widget("servicenow", "TBM_Budget_Cost", "number"),
        ),
    ),
)


def _with_scorecards(dashboard: Dashboard) -> Dashboard:
    """``dashboard`` with the scorecards' use case and charts, where it takes any."""
    rows = scorecards.DASHBOARD_WIDGETS.get(dashboard.name, ())
    if not rows:
        return dashboard
    return Dashboard(
        dashboard.name,
        dashboard.audience,
        (*dashboard.use_cases, scorecards.USE_CASE_ID),
        (*dashboard.widgets, *(Widget(*row) for row in rows)),
    )


DASHBOARDS: Tuple[Dashboard, ...] = tuple(_with_scorecards(d) for d in _DASHBOARDS)

USE_CASE_IDS: Tuple[str, ...] = tuple(use_case.id for use_case in USE_CASES)


def _columns_of(reports: Sequence[str]) -> Tuple[str, ...]:
    """The columns of the named reports, each once, in their order."""
    return tuple(dict.fromkeys(column for name in reports for column in _REPORT_COLUMNS[name]))


# What a use case gains while a product is on: (use case, product, workspace
# roles, reports, fields). With the product off the use case is as the
# catalogue lists it. The data use case gains the stores' workspaces (ADR 0051).
_GAINS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]], ...] = (
    (UC_DATA, DATA, DATA_USE_CASE_ROLES, DATA_USE_CASE_REPORTS, DATA_USE_CASE_FIELDS),
    # Each identity source adds the reports of what only it says (ADR 0054).
    (ENTRA_USE_CASE_ID, IDENTITY, (), ENTRA_MORE_REPORTS, _columns_of(ENTRA_MORE_REPORTS)),
    (
        ENTRA_USE_CASE_ID,
        AWS_IDENTITY,
        (),
        AWS_IAM_REPORT_NAMES,
        _columns_of(AWS_IAM_REPORT_NAMES),
    ),
    # And what only Google Cloud says (ADR 0055).
    (
        ENTRA_USE_CASE_ID,
        GCP_IDENTITY,
        (),
        GCP_IDENTITY_REPORT_NAMES,
        GCP_IDENTITY_USE_CASE_FIELDS,
    ),
    # The identity use case gains Oracle Cloud's reports (ADR 0056).
    OCI_IDENTITY_GAIN,
    # The integration use case gains the clouds' messaging (ADR 0062).
    (
        UC_MESSAGING,
        MESSAGING,
        MESSAGING_USE_CASE_ROLES,
        MESSAGING_USE_CASE_REPORTS,
        MESSAGING_USE_CASE_FIELDS,
    ),
    # The hosting use case gains what OpenShift adds (ADR 0063).
    OPENSHIFT_GAIN,
    OPENSHIFT_CLUSTER_MANAGER_GAIN,
)


def _with_gains(use_case: UseCase, products: Sequence[str]) -> UseCase:
    for use_case_id, product, roles, reports, fields in _GAINS:
        if use_case_id == use_case.id and product in products:
            use_case = replace(
                use_case,
                workspaces=tuple(dict.fromkeys(use_case.workspaces + roles)),
                reports=tuple(dict.fromkeys(use_case.reports + reports)),
                fields=tuple(dict.fromkeys(use_case.fields + fields)),
            )
    return use_case


def use_cases_for(products: Sequence[str]) -> Tuple[UseCase, ...]:
    """The use cases wanted with ``products`` on, in the catalogue's order, each
    with what those products add to it."""
    return tuple(
        _with_gains(use_case, products)
        for use_case in USE_CASES
        if wanted(use_case.products, products)
    )


def expected_report_names(products: Sequence[str] = ()) -> Tuple[str, ...]:
    """The blueprint's report names wanted with ``products`` on."""
    return tuple(report.name for report in REPORTS if wanted(report.products, products))


# The report names wanted with no product on.
EXPECTED_REPORT_NAMES: Tuple[str, ...] = expected_report_names()
