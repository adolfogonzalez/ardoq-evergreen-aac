"""The use-case catalogue, the blueprint built from it and the judgement of a
tenant against it (ADR 0031)."""

import ast
import json
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Set, Tuple

from ardoq_sync import entrio_attributes
from ardoq_sync.architecture import (
    ardoq_blueprint,
    ardoq_business_architecture,
    ardoq_judgement,
    ardoq_use_cases,
)
from ardoq_sync.architecture.ardoq_blueprint import (
    FIELD_TYPES,
    REFERENCE_TYPES,
    ROLE_NAMES,
    ROLES,
    build_blueprint,
    effective_reference_types,
    field_sources,
    render_blueprint,
    render_guide,
    requirement_for,
    source_component_types,
    workspace_requirements,
)
from ardoq_sync.architecture.ardoq_judgement import (
    KIND_COMPONENT_TYPE,
    KIND_FIELD,
    KIND_REFERENCE_TYPE,
    KIND_REPORT,
    KIND_SURVEY_FIELD,
    KIND_WORKSPACE,
    KINDS,
    STATUS_AMBIGUOUS,
    STATUS_MISSING,
    STATUS_NOT_CONFIGURED,
    STATUS_PRESENT,
    STATUS_UNREACHABLE,
    STATUSES,
    ReadinessCheck,
    judge_reports,
    judge_workspace,
    summarise,
    unconfigured_workspace,
    unreachable_reports,
    unreachable_workspace,
)
from ardoq_sync.architecture.ardoq_use_cases import (
    AUDIENCE_FIELD,
    AUDIENCES,
    BROADCASTS,
    DASHBOARDS,
    DERIVED_FIELDS,
    EXPECTED_REPORT_NAMES,
    REPORTS,
    SERVICENOW_PRODUCTS,
    SURVEY_FIELDS,
    SURVEYS,
    USE_CASE_IDS,
    USE_CASES,
    VIEWPOINTS,
    expected_report_names,
    use_cases_for,
)
from ardoq_sync.architecture.cloud_network_catalogue import (
    NETWORK_PRODUCT as PRODUCT_NETWORK,
)
from ardoq_sync.architecture.cloud_network_catalogue import (
    NETWORK_REFERENCE_NAMES,
    NETWORK_REPORTS,
    NETWORK_USE_CASE,
)
from ardoq_sync.architecture_decisions import PRODUCT_DECISIONS
from ardoq_sync.aws_iam_attributes import (
    AWS_IAM_ATTRIBUTE_FIELDS,
    AWS_IAM_FIELD_TYPES,
    AWS_IAM_REPORT_NAMES,
    AWS_IAM_TYPE_NAMES,
    AWS_RUNS_AS_FIELDS,
    PRODUCT_AWS_IDENTITY,
)
from ardoq_sync.azure_migrate_fields import (
    AZURE_MIGRATE_CROSS_DATACENTER_REPORT_NAME,
    AZURE_MIGRATE_DEPENDENCY_REPORT_NAME,
    AZURE_MIGRATE_REPORT_NAME,
    AZURE_MIGRATE_WORKLOADS_NAME,
    PRODUCT_AZURE_MIGRATE,
    PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
)
from ardoq_sync.cmdb_first.attributes import (
    PRODUCT_CMDB,
)
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
    PRODUCT_ATTRIBUTES,
    PRODUCT_BUSINESS,
    PRODUCT_DATA,
    PRODUCT_EXPOSURE,
    PRODUCT_FINDINGS,
    PRODUCT_HAM,
    PRODUCT_ROTATION,
    PRODUCT_SAM,
    PRODUCT_SCORECARD,
    PRODUCT_SOURCE_ATTRIBUTES,
    PRODUCT_TYPE_KEYS,
    PRODUCT_TYPE_NAMES,
    PRODUCT_VR,
)
from ardoq_sync.entra_attributes import (
    ENTRA_ATTRIBUTE_FIELDS,
    ENTRA_FIELD_TYPES,
    ENTRA_REPORTS,
    ENTRA_TYPE_NAMES,
    ENTRA_USE_CASE_ID,
)
from ardoq_sync.field_model import workspace_fields
from ardoq_sync.gcp_identity_attributes import (
    GCP_IDENTITY_ATTRIBUTE_FIELDS,
    GCP_IDENTITY_FIELD_TYPES,
    GCP_IDENTITY_REPORT_NAMES,
    GCP_IDENTITY_TYPE_NAMES,
    GCP_IDENTITY_USE_CASE_FIELDS,
    PRODUCT_GCP_IDENTITY,
)
from ardoq_sync.identity_attributes import (
    PRODUCT_IDENTITY,
    SHARED_IDENTITY_ATTRIBUTES,
    SHARED_IDENTITY_FIELDS,
)
from ardoq_sync.kubernetes_attributes import KUBERNETES_USE_CASE, PRODUCT_KUBERNETES
from ardoq_sync.lucid_design_attributes import (
    C4_LEVELS,
    DESIGN_REPORTS,
    DESIGN_USE_CASE,
    PRODUCT_DESIGN,
)
from ardoq_sync.merged_attributes import PRODUCT_MERGED
from ardoq_sync.messaging.model import MESSAGING_PRODUCT
from ardoq_sync.oci_identity_attributes import OCI_IDENTITY_REPORT_NAMES, PRODUCT_OCI_IDENTITY
from ardoq_sync.openshift_attributes import (
    OPENSHIFT_REPORT_NAMES,
    PRODUCT_CLUSTER_MANAGER,
    PRODUCT_OPENSHIFT,
    ROSA_REPORT,
)
from ardoq_sync.setting_parsers import WORKSPACE_ID_SETTINGS, WORKSPACE_SETTING_SOURCES
from ardoq_sync.sync.mapper import MAPPER_FIELDS, OWNER_EMAIL_FIELD, SURVEY_ANSWER_FIELDS
from ardoq_sync.sync.runtime_resources import PROVIDER_SOURCES
from ardoq_sync.vmware_property_fields import PRODUCT_VMWARE_PLATFORM, VMWARE_PLATFORM_NAME

REPO_ROOT = Path(__file__).resolve().parents[1]
TYPE_NAMES = set(DEFAULT_TYPE_REGISTRY.values())
FIELD_NAMES = set(DEFAULT_ATTRIBUTE_REGISTRY.values()) | set(MAPPER_FIELDS)
ASSET_REPORT = "IT Asset Lifecycle"
IDENTITY_REPORTS = tuple(name for name, _, _ in ENTRA_REPORTS)
# The one report every identity source's product asks for.
SHARED_IDENTITY_REPORT = "Expiring Application Credentials"
ROTATION_REPORT = "Workload Rotation Posture"
EXPOSURE_REPORT = "Vulnerability Response Posture"
# Network exposure's use case and its report for each cloud (ADR 0049).
INTERNET_USE_CASE = "UC-21"
INTERNET_REPORTS = [
    "Internet Exposure - Azure",
    "Internet Exposure - AWS",
    "Internet Exposure - Google Cloud",
    "Internet Exposure - OCI",
]
BUSINESS_REPORTS = [
    "Business Capability Map",
    "Value Stream Stages",
    "Partner Dependent Capabilities and Stages",
]
SCORECARD_REPORTS = [
    "Well-Architected Scorecard",
    "Cyber Resiliency Scorecard",
    "Scorecard Findings by Pillar",
]
# What every workspace's components carry, the scorecards' own workspace too.
EVERY_SOURCE_FIELDS = {
    "Data_Quality_Score",
    "Data_Quality_Status",
    "Dog_Tag_APM",
    "Dog_Tag_TRMP",
    "Missing_Required_Fields",
    "Survey_Owner_Email",
}
CI_FIELDS = {"Serial_Number", "FQDN", "IP_Address"}


def owned_fields(product: str) -> Set[str]:
    """The fields of the attributes ``product`` needs."""
    return {
        DEFAULT_ATTRIBUTE_REGISTRY[name]
        for name, owners in PRODUCT_ATTRIBUTES.items()
        if product in owners
    } | {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in PRODUCT_SOURCE_ATTRIBUTES.get(product, ())}


def role_fields(role: str) -> Set[str]:
    return {field.name for field in requirement_for(role, SERVICENOW_PRODUCTS).fields}


def full_context(role: str, products: Tuple[str, ...] = ()) -> Dict[str, Any]:
    """A workspace context that holds everything ``role`` needs."""
    requirement = requirement_for(role, products)
    keys = [field.name for field in requirement.fields] + list(requirement.survey_fields)
    return {
        "customFields": [{"apiKey": key} for key in keys],
        "componentTypes": [
            {"typeId": f"p{index}", "name": name, "customFields": keys}
            for index, name in enumerate(requirement.component_types)
        ],
        "referenceTypes": [
            {"type": index, "name": entry.key}
            for index, entry in enumerate(requirement.reference_types)
        ],
    }


def configured(role: str) -> Dict[str, object]:
    return {
        entry.key: (index if entry.numeric else entry.key)
        for index, entry in enumerate(requirement_for(role).reference_types)
    }


def by_kind(checks: List[ReadinessCheck], kind: str) -> Dict[str, ReadinessCheck]:
    return {check.name: check for check in checks if check.kind == kind}


USE_CASE_NAMES = frozenset(
    {
        "Application Identity and Access Governance",
        "Application Integration and B2B Partner Dependency Management",
        "Application Portfolio Management and Rationalization",
        "Application Risk Management, Waivers and Regulatory Assurance",
        "Automated Site, Region and Host Rotation Governance",
        "Business Architecture: Capabilities and Value Streams",
        "Business Capability and CSDM 5.0 Service Realization",
        "Cloud Migration, Hybrid Hosting and Runtime Drift Detection",
        "Cloud Network Topology and Connectivity",
        "Cloud Security Posture Findings",
        "Cyber Vulnerability, Threat Modeling and Active Exploit Exposure",
        "Data Governance, Sensitivity Classification and Data Lineage",
        "Design and Running Consistency",
        "Enterprise AI Governance, Shadow AI and FINOS AIGF",
        "Executable C4 and FINOS CALM Architecture Traceability",
        "IT Asset Management, License Compliance and Hardware Refresh",
        "IT Cost Management and TBM / FinOps Attribution",
        "Internet Exposure and Attack Surface",
        "Kubernetes Cluster Flavours, Versions and Cloud Footing",
        "Operational Resiliency and Disaster Recovery Readiness",
        "Owner Attestation Surveys, 6-Dimension DQ and Broadcasts",
        "Reference Architecture Pattern Conformance and ARB Fast-Track",
        "Technology Portfolio Management, Lifecycle and Tech Radar",
        "Unified Security Exposure Management and Vulnerability Response",
        "Vendor and Name Normalisation",
        "Well-Architected and Cyber Resiliency Scorecards",
    }
)


AUDIENCE_NAMES = frozenset(
    {
        "Architecture review board and data stewards",
        "Business owners",
        "CDO",
        "CFO and VP FinOps",
        "CIO",
        "CISO",
        "CTO",
        "Product owners",
    }
)


REFERENCE_TYPE_KEYS = frozenset(
    {
        "affects",
        "architectureRuntimeLink",
        "awsIamResourceLink",
        "calmFlowsTo",
        "calmUses",
        "conformsTo",
        "connects",
        "contains",
        "designRunningLink",
        "gcpIdentityResourceLink",
        "kubernetesCloudLink",
        "networkAttachmentLink",
        "networkLocationLink",
        "networkPeeringLink",
        "networkRouteLink",
        "networkRuleLink",
        "ociIdentityResourceLink",
        "repositoryLink",
        "servicenowDecisionLink",
        "servicenowDiscoveryRuntimeLink",
        "servicenowDogTagAppLink",
        "servicenowDogTagTechProductLink",
        "targets",
        "terraformManagedLink",
        "threatEngineLink",
        "threatLink",
        "uses",
        "vmwareDependencyLink",
    }
)


NAMED_REFERENCE_TYPE_KEYS = frozenset(
    {
        "affects",
        "calmFlowsTo",
        "calmUses",
        "conformsTo",
        "connects",
        "contains",
        "networkAttachmentLink",
        "networkLocationLink",
        "networkPeeringLink",
        "networkRouteLink",
        "networkRuleLink",
        "servicenowDecisionLink",
        "targets",
        "uses",
        "vmwareDependencyLink",
    }
)


NETWORK_REFERENCE_KEYS = frozenset(
    {
        "networkAttachmentLink",
        "networkLocationLink",
        "networkPeeringLink",
        "networkRouteLink",
        "networkRuleLink",
    }
)


PLAIN_USE_CASE_IDS = frozenset(
    {
        "UC-01",
        "UC-02",
        "UC-03",
        "UC-04",
        "UC-05",
        "UC-06",
        "UC-07",
        "UC-08",
        "UC-09",
        "UC-10",
        "UC-11",
        "UC-12",
        "UC-13",
        "UC-14",
    }
)


PLAIN_REPORT_NAMES = frozenset(
    {
        "AI Governance Posture",
        "Active Exploit Exposure",
        "Application Portfolio Health",
        "Architecture Traceability",
        "Business Capability Realization",
        "Data Quality and Attestation",
        "Data Sensitivity and Lineage",
        "Integration Dependencies",
        "Managed Resource Coverage",
        "Pattern Conformance",
        "Resiliency Readiness",
        "Risk Register and Waivers",
        "Runtime Drift",
        "Technology Cost Attribution",
        "Technology Lifecycle Radar",
        "Terraform Workspace Health",
    }
)


BUSINESS_VIEWPOINTS = frozenset(
    {
        "Business Capability Map",
        "Value Stream to Capability",
        "Value Stream to Runtime",
    }
)


EXPOSURE_BROADCASTS = frozenset(
    {
        "Resource exposed to the internet - AWS",
        "Resource exposed to the internet - Azure",
        "Resource exposed to the internet - Google Cloud",
        "Resource exposed to the internet - OCI",
    }
)


EXPOSURE_FIELDS = frozenset(
    {
        "Application_Internet_Exposure",
        "Exposure_Application_Criticality",
        "Exposure_Entry_Points",
        "Exposure_Open_Ports",
        "Exposure_Path",
        "Exposure_Role",
        "Exposure_Source_Range",
        "Internet_Exposure",
    }
)


ROTATION_FIELDS = frozenset(
    {
        "Active_Hosts",
        "Active_Sites",
        "Active_State",
        "Days_Since_Last_Rotation",
        "Hosting_Site",
        "Hosting_Unit",
        "Last_Rotation_At",
        "Rotation_Compliance_Status",
    }
)


class CatalogueTest(unittest.TestCase):
    def test_the_use_cases_are_numbered_without_a_gap_and_named_once(self) -> None:
        self.assertEqual(sorted(u.name for u in USE_CASES), sorted(USE_CASE_NAMES))
        numbered = [f"UC-{n:02d}" for n in range(1, len(USE_CASES) + 1)]
        self.assertEqual(list(USE_CASE_IDS), numbered)
        self.assertEqual(len({use_case.name for use_case in USE_CASES}), len(USE_CASES))

    def test_each_use_case_is_rendered_in_the_setup_guide(self) -> None:
        guide = render_guide(build_blueprint(products=SERVICENOW_PRODUCTS))
        for use_case in USE_CASES:
            with self.subTest(use_case=use_case.id):
                self.assertIn(use_case.id, guide)

    def test_each_use_case_reads_known_roles_fields_and_reports(self) -> None:
        reports = {report.name: report for report in REPORTS}
        for use_case in USE_CASES:
            with self.subTest(use_case=use_case.id):
                self.assertTrue(use_case.solution)
                self.assertTrue(set(use_case.audiences) <= set(AUDIENCES))
                self.assertTrue(set(use_case.workspaces) <= set(ROLE_NAMES))
                available: Set[str] = set()
                for role in use_case.workspaces:
                    available |= role_fields(role)
                self.assertEqual(set(use_case.fields) - available, set())
                for name in use_case.reports:
                    self.assertIn(reports[name].workspace, use_case.workspaces)

    def test_every_audience_has_a_use_case_and_a_dashboard(self) -> None:
        self.assertEqual(sorted(AUDIENCES), sorted(AUDIENCE_NAMES))
        served = {audience for use_case in USE_CASES for audience in use_case.audiences}
        self.assertEqual(served, set(AUDIENCES))
        self.assertEqual({dashboard.audience for dashboard in DASHBOARDS}, set(AUDIENCES))

    def test_the_survey_fields_are_the_ones_the_mapper_never_writes(self) -> None:
        self.assertEqual(set(SURVEY_FIELDS), set(SURVEY_ANSWER_FIELDS))
        self.assertEqual({survey.field for survey in SURVEYS}, set(SURVEY_ANSWER_FIELDS))
        self.assertEqual(AUDIENCE_FIELD, OWNER_EMAIL_FIELD)
        self.assertEqual(set(DERIVED_FIELDS), set(MAPPER_FIELDS))
        self.assertEqual(FIELD_NAMES & set(SURVEY_FIELDS), set())
        for survey in SURVEYS:
            self.assertIn(survey.answer_type, FIELD_TYPES)
            self.assertIn(survey.use_case, USE_CASE_IDS)
            self.assertIn(survey.workspace, ROLE_NAMES)

    def test_reports_broadcasts_and_dashboards_name_fields_their_workspace_holds(self) -> None:
        for report in REPORTS:
            with self.subTest(report=report.name):
                self.assertEqual(set(report.columns) - role_fields(report.workspace), set())
        for broadcast in BROADCASTS:
            with self.subTest(broadcast=broadcast.name):
                self.assertIn(broadcast.field, role_fields(broadcast.workspace))
                self.assertIn(broadcast.use_case, USE_CASE_IDS)
        for dashboard in DASHBOARDS:
            self.assertTrue(set(dashboard.use_cases) <= set(USE_CASE_IDS))
            for widget in dashboard.widgets:
                with self.subTest(dashboard=dashboard.name, field=widget.field):
                    self.assertIn(widget.field, role_fields(widget.workspace))
        self.assertEqual(len({report.name for report in REPORTS}), len(REPORTS))

    def test_viewpoints_traverse_default_types_and_configured_reference_types(self) -> None:
        keys = {entry.key for entry in REFERENCE_TYPES}
        for viewpoint in VIEWPOINTS:
            with self.subTest(viewpoint=viewpoint.name):
                self.assertEqual(set(viewpoint.component_types) - TYPE_NAMES, set())
                self.assertEqual(set(viewpoint.reference_types) - keys, set())
                self.assertIn(viewpoint.use_case, USE_CASE_IDS)

    def test_the_catalogue_modules_import_nothing_of_the_engine(self) -> None:
        allowed = {
            "json",
            "dataclasses",
            "typing",
            "ardoq_sync.architecture.ardoq_use_cases",
            "ardoq_sync.architecture.ardoq_business_architecture",
            "ardoq_sync.architecture.ardoq_blueprint",
            "ardoq_sync.cmdb_first.attributes",
            # The words of a decision, which import nothing of it (ADR 0084).
            "ardoq_sync.architecture_decisions",
            # Network exposure's fields, types and visuals (ADR 0049).
            "ardoq_sync.architecture.network_exposure_catalogue",
            "ardoq_sync.architecture.cloud_network_catalogue",
            "ardoq_sync.architecture.scorecard_fields",
            "ardoq_sync.architecture.scorecard_use_cases",
            "ardoq_sync.default_registries",
            "ardoq_sync.merged_attributes",
            "ardoq_sync.csdm",
            "ardoq_sync.data_architecture.model",
            # The messaging internals, as plain data (ADR 0062).
            "ardoq_sync.messaging.model",
            "ardoq_sync.entra_attributes",
            # What every identity source says alike, and AWS IAM's own (ADR 0054).
            "ardoq_sync.identity_attributes",
            "ardoq_sync.aws_iam_attributes",
            "ardoq_sync.gcp_identity_attributes",
            "ardoq_sync.oci_identity_attributes",
            "ardoq_sync.kubernetes_attributes",
            # The architects' designs in Lucidchart (ADR 0065).
            "ardoq_sync.lucid_design_attributes",
            # The OpenShift fields and visuals, from the standard library alone (ADR 0063).
            "ardoq_sync.openshift_attributes",
            "ardoq_sync.source_descriptors",
            "ardoq_sync.security_findings.catalog",
            "ardoq_sync.field_model",
            # The products and the sources each brings, read from the rows (ADR 0066).
            "ardoq_sync.feature_manifest",
            "ardoq_sync.utils.json_types",
            # What a number in text is, from the standard library alone (ADR 0066).
            "ardoq_sync.utils.numbers",
            # Names only; it imports nothing.
            "ardoq_sync.vmware_property_fields",
            "ardoq_sync.entrio_attributes",
            "ardoq_sync.azure_migrate_fields",
        }
        for module in (
            ardoq_use_cases,
            ardoq_blueprint,
            ardoq_judgement,
            ardoq_business_architecture,
        ):
            tree = ast.parse(Path(str(module.__file__)).read_text(encoding="utf-8"))
            imported: Set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module)
                elif isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
            with self.subTest(module=module.__name__):
                self.assertEqual(imported - allowed, set())


class RequirementTest(unittest.TestCase):
    def test_the_roles_are_the_configured_workspace_settings(self) -> None:
        self.assertTrue(ROLES)
        self.assertEqual(tuple(role.setting for role in ROLES), WORKSPACE_ID_SETTINGS)
        for role in ROLES:
            with self.subTest(role=role.role):
                pushed = set(WORKSPACE_SETTING_SOURCES[role.setting])
                self.assertEqual(pushed - set(role.sources), set())
        self.assertEqual(len({role.expected_name for role in ROLES}), len(ROLES))

    def test_every_source_with_a_default_type_feeds_one_role(self) -> None:
        sources = [source for role in ROLES for source in role.sources]
        # Threat intelligence is added to the trees it enriches, and only those.
        shared = {source for source in sources if sources.count(source) > 1}
        self.assertEqual(shared, {"ThreatIntel"})
        self.assertEqual(
            {role.role for role in ROLES if "ThreatIntel" in role.sources},
            {"architecture", "github", "servicenow"},
        )
        for key in DEFAULT_TYPE_REGISTRY:
            self.assertTrue(any(key.startswith(f"{source}_") for source in sources), key)

    def test_each_reference_type_is_named_once_and_asked_of_the_roles_that_send_it(self) -> None:
        keys = [entry.key for entry in REFERENCE_TYPES]
        self.assertEqual(sorted(keys), sorted(REFERENCE_TYPE_KEYS))
        # A type the sync finds by its name, or sends as another, is set by no number.
        by_name = {entry.key for entry in REFERENCE_TYPES if not entry.numeric}
        self.assertEqual(by_name, NAMED_REFERENCE_TYPE_KEYS)
        self.assertLessEqual(
            {*ardoq_blueprint._DEFAULT_NAMES, *ardoq_blueprint._FALLBACK_KEYS}, by_name
        )

        every = {entry.key for entry in requirement_for("vmware").reference_types}
        self.assertEqual(every, {"contains", "connects"})
        intel = {"affects", "targets", "uses"}
        github = {entry.key for entry in requirement_for("github").reference_types}
        self.assertEqual(github, every | intel)
        own = {
            "architecture": {
                "conformsTo",
                "calmUses",
                "calmFlowsTo",
                "repositoryLink",
                "threatLink",
                "architectureRuntimeLink",
                *intel,
            },
            "iriusrisk": {"threatEngineLink"},
            "servicenow": {
                "servicenowDiscoveryRuntimeLink",
                "servicenowDogTagAppLink",
                "servicenowDogTagTechProductLink",
                *intel,
            },
        }
        for role, links in own.items():
            with self.subTest(role=role):
                asked = {entry.key for entry in requirement_for(role).reference_types}
                self.assertEqual(asked, every | links)
        terraform = {entry.key for entry in requirement_for("terraform_cloud").reference_types}
        self.assertEqual(terraform, every | {"terraformManagedLink"})
        kubernetes = {entry.key for entry in requirement_for("kubernetes").reference_types}
        self.assertEqual(kubernetes, every | {"kubernetesCloudLink"})
        # The link from an IAM role is asked for only with its product (ADR 0054).
        identity = {entry.key for entry in requirement_for("identity").reference_types}
        self.assertEqual(identity, every)
        with_aws = requirement_for("identity", ("aws_identity",)).reference_types
        self.assertEqual({entry.key for entry in with_aws}, every | {"awsIamResourceLink"})
        # The link from a service account is the Google Cloud identity product's
        # (ADR 0055): without it the identity workspace needs no such type.
        with_google = requirement_for("identity", (PRODUCT_GCP_IDENTITY,))
        self.assertEqual(
            {entry.key for entry in with_google.reference_types},
            every | {"gcpIdentityResourceLink"},
        )
        # And Oracle Cloud's only with its own (ADR 0056).
        oracle = requirement_for("identity", ("oci_identity",)).reference_types
        self.assertEqual({entry.key for entry in oracle}, every | {"ociIdentityResourceLink"})
        # And the five of the network model only with it, in a cloud's workspace (ADR 0060).
        self.assertEqual({entry.key for entry in requirement_for("oci").reference_types}, every)
        modelled = requirement_for("oci", ("network",)).reference_types
        self.assertEqual(set(NETWORK_REFERENCE_NAMES), NETWORK_REFERENCE_KEYS)
        self.assertEqual({entry.key for entry in modelled} - every, set(NETWORK_REFERENCE_NAMES))
        # The link from a design element is the design product's (ADR 0065):
        # without it the Lucidchart workspace needs no such type.
        drawings = {entry.key for entry in requirement_for("lucidchart").reference_types}
        self.assertNotIn("designRunningLink", drawings)
        designs = requirement_for("lucidchart", ("design",)).reference_types
        self.assertEqual({entry.key for entry in designs}, drawings | {"designRunningLink"})

    def test_the_design_viewpoint_follows_a_design_to_all_its_links_reach(self) -> None:
        # Every type a cloud or VMware resource takes, with the designs alone and
        # with the network model too, but a finding and the internet boundary,
        # which no binding names; the CMDB's application and product; and the
        # code a component is built of (ADR 0065).
        discovered = {
            name
            for key, name in DEFAULT_TYPE_REGISTRY.items()
            if key.split("_", 1)[0] in PROVIDER_SOURCES.values()
        } - {"Security Finding", "Internet"}
        for products in ((PRODUCT_DESIGN,), (PRODUCT_DESIGN, PRODUCT_NETWORK)):
            with self.subTest(products=products):
                blueprint = build_blueprint(products=products)
                (viewpoint,) = [
                    v for v in blueprint["viewpoints"] if v["name"] == "Design to Running"
                ]
                types = set(viewpoint["componentTypes"])
                held = {n for w in blueprint["workspaces"].values() for n in w["componentTypes"]}
                self.assertEqual(types & discovered, discovered & held)
                self.assertIn("Infrastructure CI", types)
                self.assertEqual(PRODUCT_NETWORK in products, "Subnet" in types)
                self.assertLessEqual(
                    {*C4_LEVELS, "Business Application", "Technology Product Model"}, types
                )
                self.assertIn("Code", types)
                self.assertEqual(len(types), len(viewpoint["componentTypes"]))

    def test_the_c4_level_types_are_asked_of_the_drawings_only_with_the_designs(self) -> None:
        # Other sources name the same component types, so the level types are
        # gated by their registry keys: with the designs off the Lucidchart
        # workspace is asked for what it was before them (ADR 0065).
        levels = {"Code", "Component", "Container", "Context", "DeploymentNode"}
        levels.add("InfrastructureNode")
        drawings = set(requirement_for("lucidchart").component_types)
        self.assertEqual(drawings, {"Diagram", "Diagram Element", "Diagram Page"})
        designs = set(requirement_for("lucidchart", ("design",)).component_types)
        self.assertEqual(designs, drawings | levels | {"Design Consistency", "Design Finding"})
        for field in requirement_for("lucidchart").fields:
            self.assertFalse(set(field.component_types) & levels, field.name)
        self.assertLessEqual(levels, set(requirement_for("architecture").component_types))

    def test_every_type_and_field_is_a_value_of_the_default_registries(self) -> None:
        seen_types: Set[str] = set()
        seen_fields: Set[str] = set()
        for requirement in workspace_requirements(products=SERVICENOW_PRODUCTS):
            seen_types |= set(requirement.component_types)
            for field in requirement.fields:
                seen_fields.add(field.name)
                self.assertIn(field.type, FIELD_TYPES)
                self.assertTrue(field.component_types, field.name)
                self.assertTrue(set(field.component_types) <= set(requirement.component_types))
        self.assertEqual(seen_types, TYPE_NAMES)
        self.assertEqual(seen_fields, FIELD_NAMES)

    def test_without_threat_intelligence_no_role_needs_what_it_alone_sends(self) -> None:
        intel_types = set(source_component_types("ThreatIntel"))
        intel_keys = {"affects", "targets", "uses"}
        sources = field_sources()
        for full, bare in zip(workspace_requirements(), workspace_requirements(False), strict=True):
            with self.subTest(role=full.role):
                self.assertNotIn("ThreatIntel", bare.sources)
                self.assertFalse({entry.key for entry in bare.reference_types} & intel_keys)
                dropped_types = set(full.component_types) - set(bare.component_types)
                self.assertLessEqual(dropped_types, intel_types)
                dropped_fields = {f.name for f in full.fields} - {f.name for f in bare.fields}
                for name in dropped_fields:
                    self.assertIn("ThreatIntel", sources[name])
                if "ThreatIntel" in full.sources:
                    self.assertTrue(dropped_types)
                    self.assertTrue(intel_keys <= {entry.key for entry in full.reference_types})
                else:
                    self.assertEqual(full, bare)

    def test_every_default_attribute_has_its_sources(self) -> None:
        self.assertEqual(set(field_sources()), FIELD_NAMES)
        known = {source for role in ROLES for source in role.sources}
        for field, sources in field_sources().items():
            self.assertTrue(sources and set(sources) <= known, field)


class EffectiveReferenceTypesTest(unittest.TestCase):
    def test_unset_keys_take_the_fallbacks_the_engine_uses(self) -> None:
        resolved = effective_reference_types({"connects": 5, "repositoryLink": 7, "other": 1})
        self.assertEqual(resolved["contains"], "Contains")
        self.assertEqual(resolved["connects"], 5)
        self.assertEqual((resolved["affects"], resolved["targets"], resolved["uses"]), (5, 5, 5))
        self.assertEqual((resolved["calmUses"], resolved["calmFlowsTo"]), ("Uses", "Flows To"))
        self.assertEqual(resolved["repositoryLink"], 7)
        self.assertNotIn("other", resolved)
        self.assertNotIn("threatLink", resolved)
        self.assertNotIn("conformsTo", effective_reference_types({"conformsTo": ""}))

    def test_an_explicit_setting_wins_over_its_fallback(self) -> None:
        resolved = effective_reference_types({"affects": "Affects", "calmUses": 3})
        self.assertEqual((resolved["affects"], resolved["targets"]), ("Affects", "Connects"))
        self.assertEqual(resolved["calmUses"], 3)

    def test_every_key_has_an_expected_name(self) -> None:
        for entry in REFERENCE_TYPES:
            self.assertTrue(entry.expected_name and entry.expected_name.isascii(), entry.key)


class BlueprintTest(unittest.TestCase):
    def test_two_builds_are_byte_identical(self) -> None:
        first = render_blueprint(build_blueprint())
        self.assertEqual(first, render_blueprint(build_blueprint()))
        self.assertTrue(first.endswith("}\n"))
        self.assertTrue(first.isascii())
        self.assertEqual(render_guide(build_blueprint()), render_guide(build_blueprint()))

    def test_the_blueprint_holds_the_keys_of_the_data_model(self) -> None:
        blueprint = build_blueprint()
        self.assertEqual(
            sorted(blueprint),
            [
                "broadcasts",
                "dashboards",
                "reports",
                "surveys",
                "useCases",
                "version",
                "viewpoints",
                "workspaces",
            ],
        )
        self.assertEqual(blueprint["version"], 1)
        plain = [use_case.id for use_case in use_cases_for(())]
        self.assertEqual(sorted(plain), sorted(PLAIN_USE_CASE_IDS))
        self.assertEqual([use_case["id"] for use_case in blueprint["useCases"]], plain)
        self.assertEqual(list(blueprint["workspaces"]), list(ROLE_NAMES))
        architecture = blueprint["workspaces"]["architecture"]
        self.assertEqual(architecture["setting"], "ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID")
        self.assertIn(
            {"key": "threatLink", "numeric": True, "expectedName": "Threat Model Link"},
            architecture["referenceTypes"],
        )
        self.assertEqual(blueprint["workspaces"]["default"]["surveyFields"], sorted(SURVEY_FIELDS))

    def test_overrides_replace_names_and_reports(self) -> None:
        blueprint = build_blueprint({"aws": "Cloud AWS"}, ["Only One"])
        self.assertEqual(blueprint["workspaces"]["aws"]["expectedName"], "Cloud AWS")
        self.assertEqual(blueprint["workspaces"]["gcp"]["expectedName"], "GCP")
        self.assertEqual(
            blueprint["reports"], [{"name": "Only One", "workspace": "", "columns": []}]
        )
        self.assertEqual({len(entry["reports"]) for entry in blueprint["useCases"]}, {0})

    def test_a_listed_blueprint_report_keeps_its_detail_and_use_cases(self) -> None:
        drift = next(report for report in REPORTS if report.name == "Runtime Drift")
        blueprint = build_blueprint(None, ["runtime drift", "Board Pack"])
        self.assertEqual(
            blueprint["reports"][0],
            {"name": "runtime drift", "workspace": drift.workspace, "columns": list(drift.columns)},
        )
        listed = {report["name"] for report in blueprint["reports"]}
        for entry in blueprint["useCases"]:
            with self.subTest(use_case=entry["id"]):
                self.assertLessEqual(set(entry["reports"]), listed)
        uc06 = next(entry for entry in blueprint["useCases"] if entry["id"] == "UC-06")
        self.assertEqual(uc06["reports"], ["runtime drift"])

    def test_every_use_case_report_is_a_blueprint_report(self) -> None:
        blueprint = build_blueprint()
        listed = {report["name"] for report in blueprint["reports"]}
        for entry in blueprint["useCases"]:
            self.assertLessEqual(set(entry["reports"]), listed)

    def test_the_guide_has_a_section_for_each_part(self) -> None:
        guide = render_guide(build_blueprint())
        self.assertTrue(guide.isascii())
        for heading in (
            "## Use cases",
            "## Workspaces",
            "## Surveys",
            "## Broadcasts",
            "## Viewpoints",
            "## Dashboards",
            "## Reports",
        ):
            self.assertIn(heading, guide)
        for use_case in use_cases_for(()):
            self.assertIn(f"### {use_case.id}: {use_case.name}", guide)
        for role in ROLE_NAMES:
            self.assertIn(f"### {role}\n", guide)
        self.assertNotIn("### UC-15", guide)
        every = render_guide(build_blueprint(products=SERVICENOW_PRODUCTS))
        self.assertIn("- Needs one of the ServiceNow products: ham, sam", every)
        self.assertIn("### UC-16", every)


class JudgeWorkspaceTest(unittest.TestCase):
    def test_a_complete_workspace_gives_one_present_check_per_requirement(self) -> None:
        for role in ROLE_NAMES:
            requirement = requirement_for(role)
            checks = judge_workspace(
                "production", requirement, full_context(role), configured(role)
            )
            expected = (
                1
                + len(requirement.component_types)
                + len(requirement.fields)
                + len(requirement.survey_fields)
                + len(requirement.reference_types)
            )
            with self.subTest(role=role):
                self.assertEqual(len(checks), expected)
                self.assertEqual({check.status for check in checks}, {STATUS_PRESENT})
                self.assertEqual({check.environment for check in checks}, {"production"})
                self.assertEqual({check.workspace_role for check in checks}, {role})
                self.assertTrue({check.kind for check in checks} <= set(KINDS))

    def test_the_judgement_of_a_field_agrees_with_the_mapper(self) -> None:
        def variant(label: str, change: Callable[[Dict[str, Any]], None]) -> Tuple[str, Any]:
            context = full_context("servicenow")
            change(context)
            return label, context

        def flag(name: str) -> Callable[[Dict[str, Any]], None]:
            def change(context: Dict[str, Any]) -> None:
                for entry in context["customFields"]:
                    entry[name] = entry["apiKey"] == "Dog_Tag_Status"

            return change

        def off_every_type(context: Dict[str, Any]) -> None:
            for entry in context["componentTypes"]:
                entry["customFields"] = [k for k in entry["customFields"] if k != "Dog_Tag_Status"]

        def by_id_only(context: Dict[str, Any]) -> None:
            for entry in context["componentTypes"]:
                del entry["name"]

        requirement = requirement_for("servicenow")
        variants = (
            variant("complete", lambda context: None),
            variant("readOnly", flag("readOnly")),
            variant("calculated", flag("calculated")),
            variant("on no type", off_every_type),
            variant("types keyed by ID only", by_id_only),
        )
        expected_present = {
            "complete": True,
            "readOnly": False,
            "calculated": False,
            "on no type": False,
            "types keyed by ID only": True,
        }
        for label, context in variants:
            fields = workspace_fields(context)
            assert fields is not None
            checks = by_kind(judge_workspace("uat", requirement, context, {}), KIND_FIELD)
            with self.subTest(context=label):
                present = checks["Dog_Tag_Status"].status == STATUS_PRESENT
                self.assertEqual(present, expected_present[label])
            for field in requirement.fields:
                named = [name for name in field.component_types if name in fields.by_type]
                writable = any(
                    field.name in fields.writable(name) for name in named or fields.by_type
                )
                with self.subTest(context=label, field=field.name):
                    self.assertEqual(checks[field.name].status == STATUS_PRESENT, writable)

    def test_a_missing_type_field_survey_field_and_reference_type_are_each_reported(self) -> None:
        context = full_context("default")
        context["componentTypes"] = []
        context["customFields"] = [
            entry for entry in context["customFields"] if entry["apiKey"] != "DR_Plan_Verified"
        ]
        context["referenceTypes"] = [{"type": 0, "name": "contains"}]
        checks = judge_workspace(
            "qa", requirement_for("default"), context, {"contains": "contains", "connects": 9}
        )
        self.assertEqual(by_kind(checks, KIND_WORKSPACE)["Application Portfolio"].status, "present")
        self.assertEqual(
            by_kind(checks, KIND_COMPONENT_TYPE)["Business Application"].status, STATUS_MISSING
        )
        self.assertEqual(by_kind(checks, KIND_FIELD)["Data_Quality_Score"].status, STATUS_MISSING)
        surveys = by_kind(checks, KIND_SURVEY_FIELD)
        self.assertEqual(surveys["DR_Plan_Verified"].status, STATUS_MISSING)
        self.assertEqual(surveys["Business_Criticality"].status, STATUS_PRESENT)
        self.assertEqual(surveys["DR_Plan_Verified"].use_cases, ("UC-14",))
        references = by_kind(checks, KIND_REFERENCE_TYPE)
        self.assertEqual(references["contains"].status, STATUS_PRESENT)
        self.assertEqual(references["connects"].status, STATUS_MISSING)

    def test_a_field_that_is_not_writable_on_its_type_is_missing(self) -> None:
        for flag in ("readOnly", "calculated"):
            context = full_context("github")
            for entry in context["customFields"]:
                if entry["apiKey"] == "Dependabot_Open_Alerts":
                    entry[flag] = True
            checks = by_kind(
                judge_workspace("production", requirement_for("github"), context, {}), KIND_FIELD
            )
            with self.subTest(flag=flag):
                self.assertEqual(checks["Dependabot_Open_Alerts"].status, STATUS_MISSING)
                self.assertIn("calculated, read-only", checks["Dependabot_Open_Alerts"].message)
                self.assertEqual(checks["Dog_Tag_APM"].status, STATUS_PRESENT)
        context = full_context("github")
        for entry in context["componentTypes"]:
            entry["customFields"] = []
        checks = by_kind(
            judge_workspace("production", requirement_for("github"), context, {}), KIND_FIELD
        )
        self.assertEqual(checks["Dependabot_Open_Alerts"].status, STATUS_MISSING)

    def test_aws_and_oci_are_asked_for_a_location_only_while_placement_is_read(self) -> None:
        self.assertEqual(field_sources()["Location"], ("ServiceNow", "Azure", "GCP", "AWS", "OCI"))
        # The roles whose sources always state one are asked either way.
        for role, source in (("azure", "Azure"), ("gcp", "GCP"), ("servicenow", "ServiceNow")):
            for products in ((), (PRODUCT_ROTATION,)):
                with self.subTest(role=role, products=products):
                    held = {f.name: f for f in requirement_for(role, products).fields}["Location"]
                    self.assertEqual(
                        set(held.component_types), set(source_component_types(source, products))
                    )
        # An AWS or OCI resource states a location only with the rotation product on.
        for role, source in (("aws", "AWS"), ("oci", "OCI")):
            with self.subTest(role=role):
                self.assert_location_follows_placement(role, source)

    def assert_location_follows_placement(self, role: str, source: str) -> None:
        without = requirement_for(role)
        self.assertNotIn("Location", {field.name for field in without.fields})
        checks = by_kind(judge_workspace("production", without, full_context(role), {}), KIND_FIELD)
        self.assertNotIn("Location", checks)
        self.assertEqual(checks["Dog_Tag_APM"].status, STATUS_PRESENT)
        requirement = requirement_for(role, (PRODUCT_ROTATION,))
        asked = {field.name: field for field in requirement.fields}["Location"]
        self.assertEqual(
            set(asked.component_types), set(source_component_types(source, (PRODUCT_ROTATION,)))
        )
        context = full_context(role, (PRODUCT_ROTATION,))
        checks = by_kind(judge_workspace("production", requirement, context, {}), KIND_FIELD)
        self.assertEqual(checks["Location"].status, STATUS_PRESENT)
        for entry in context["componentTypes"]:
            entry["customFields"] = [key for key in entry["customFields"] if key != "Location"]
        checks = by_kind(judge_workspace("production", requirement, context, {}), KIND_FIELD)
        self.assertEqual(checks["Location"].status, STATUS_MISSING)
        self.assertEqual(checks["Dog_Tag_APM"].status, STATUS_PRESENT)

    def test_a_field_is_looked_for_on_any_type_when_the_workspace_renamed_its_types(self) -> None:
        context = full_context("github")
        for entry in context["componentTypes"]:
            entry["name"] = "Renamed " + entry["name"]
        checks = judge_workspace("production", requirement_for("github"), context, {})
        self.assertEqual(by_kind(checks, KIND_FIELD)["Dog_Tag_APM"].status, STATUS_PRESENT)
        self.assertEqual(
            by_kind(checks, KIND_COMPONENT_TYPE)["SDLC Component"].status, STATUS_MISSING
        )

    def test_only_a_field_a_use_case_names_is_required(self) -> None:
        context = full_context("servicenow")
        context["customFields"] = []
        checks = by_kind(
            judge_workspace("production", requirement_for("servicenow"), context, {}), KIND_FIELD
        )
        self.assertTrue(checks["TBM_Tower"].required)
        self.assertEqual(checks["TBM_Tower"].use_cases, ("UC-12",))
        self.assertTrue(checks["TBM_Tower"].is_gap)
        self.assertFalse(checks["Edition"].required)
        self.assertEqual(checks["Edition"].use_cases, ())
        self.assertFalse(checks["Edition"].is_gap)

    def test_a_reference_type_is_matched_by_number_or_name_and_may_be_unconfigured(self) -> None:
        context = full_context("iriusrisk")
        context["referenceTypes"] = [{"type": 7, "name": "Threat Engine"}, {"type": True}, "x"]
        requirement = requirement_for("iriusrisk")
        for wanted, status in (
            (7, STATUS_PRESENT),
            ("7", STATUS_PRESENT),
            ("Threat Engine", STATUS_PRESENT),
            (8, STATUS_MISSING),
            (True, STATUS_MISSING),
            ("", STATUS_NOT_CONFIGURED),
            (None, STATUS_NOT_CONFIGURED),
        ):
            checks = by_kind(
                judge_workspace("production", requirement, context, {"threatEngineLink": wanted}),
                KIND_REFERENCE_TYPE,
            )
            with self.subTest(wanted=wanted):
                self.assertEqual(checks["threatEngineLink"].status, status)
                self.assertEqual(checks["contains"].status, STATUS_NOT_CONFIGURED)

    def test_a_context_without_the_documented_lists_is_unreachable(self) -> None:
        contexts: List[object] = [
            None,
            [],
            {"componentTypes": []},
            {"customFields": {}, "componentTypes": []},
        ]
        for context in contexts:
            checks = judge_workspace("production", requirement_for("aws"), context, {})
            with self.subTest(context=context):
                self.assertEqual([check.status for check in checks], [STATUS_UNREACHABLE])

    def test_a_role_without_configuration_and_an_unreachable_one(self) -> None:
        requirement = requirement_for("oci")
        missing = unconfigured_workspace("development", requirement)
        self.assertEqual(missing.status, STATUS_NOT_CONFIGURED)
        self.assertIn("OCI_ARDOQ_WORKSPACE_ID", missing.message)
        failed = unreachable_workspace("development", requirement, "HTTP 403")
        self.assertEqual((failed.kind, failed.status), (KIND_WORKSPACE, STATUS_UNREACHABLE))
        self.assertIn("HTTP 403", failed.message)
        self.assertEqual(failed.use_cases, ("UC-06", "UC-13"))

    def test_a_check_serialises_with_a_bounded_message(self) -> None:
        check = unreachable_workspace("production", requirement_for("aws"), "x" * 1000)
        row = check.as_dict()
        self.assertEqual(
            sorted(row),
            [
                "environment",
                "kind",
                "message",
                "name",
                "required",
                "status",
                "use_cases",
                "workspace_role",
            ],
        )
        self.assertEqual(len(row["message"]), ardoq_judgement.MAX_MESSAGE_LENGTH)
        self.assertEqual(row["use_cases"], ["UC-06", "UC-13"])


class JudgeReportsTest(unittest.TestCase):
    def test_a_report_is_present_missing_or_ambiguous(self) -> None:
        names = [" runtime drift ", "Pattern Conformance", "pattern conformance", "Other"]
        checks = by_kind(judge_reports("production", names), KIND_REPORT)
        self.assertEqual(len(checks), len(EXPECTED_REPORT_NAMES))
        self.assertEqual(checks["Runtime Drift"].status, STATUS_PRESENT)
        self.assertEqual(checks["Runtime Drift"].use_cases, ("UC-06",))
        self.assertEqual(checks["Pattern Conformance"].status, STATUS_AMBIGUOUS)
        self.assertIn("2 reports", checks["Pattern Conformance"].message)
        self.assertEqual(checks["AI Governance Posture"].status, STATUS_MISSING)
        self.assertEqual(checks["Runtime Drift"].workspace_role, "")

    def test_expected_names_may_be_replaced(self) -> None:
        checks = judge_reports("uat", ["Mine"], ["Mine", "Theirs"])
        self.assertEqual([check.status for check in checks], [STATUS_PRESENT, STATUS_MISSING])
        self.assertEqual(checks[0].use_cases, ())
        self.assertEqual({check.required for check in checks}, {True})

    def test_a_listed_blueprint_report_keeps_its_use_cases(self) -> None:
        checks = judge_reports("uat", ["Runtime Drift"], [" runtime drift ", "Board Pack"])
        self.assertEqual(checks[0].use_cases, ("UC-06",))
        self.assertEqual(checks[0].status, STATUS_PRESENT)
        self.assertEqual(checks[1].use_cases, ())
        self.assertTrue(checks[1].required)

    def test_an_unreadable_report_list_marks_every_report(self) -> None:
        checks = unreachable_reports("qa", "HTTP 403")
        self.assertEqual(len(checks), len(EXPECTED_REPORT_NAMES))
        self.assertEqual({check.status for check in checks}, {STATUS_UNREACHABLE})
        self.assertEqual(len(unreachable_reports("qa", "HTTP 403", ["A"])), 1)

    def test_the_summary_counts_every_status(self) -> None:
        checks = judge_reports("production", ["Runtime Drift"])
        summary = summarise(checks)
        self.assertEqual(list(summary), list(STATUSES))
        self.assertEqual(summary[STATUS_PRESENT], 1)
        self.assertEqual(summary[STATUS_MISSING], len(EXPECTED_REPORT_NAMES) - 1)
        self.assertEqual(summary[STATUS_NOT_CONFIGURED], 0)


class ProductTest(unittest.TestCase):
    """UC-15 and UC-16 and what the ServiceNow products of ADR 0032 add."""

    def test_the_catalogue_names_the_products_of_the_registries(self) -> None:
        self.assertEqual(ardoq_use_cases.SERVICENOW_PRODUCTS, SERVICENOW_PRODUCTS)
        named = {p for entry in USE_CASES for p in entry.products}
        named |= {p for report in REPORTS for p in report.products}
        # The decisions add components and references, and the merged record two
        # fields; neither has a use case or a report of its own (ADR 0084, ADR 0086).
        self.assertEqual(named, set(SERVICENOW_PRODUCTS) - {PRODUCT_DECISIONS, PRODUCT_MERGED})
        by_id = {use_case.id: use_case for use_case in USE_CASES}
        self.assertEqual(by_id["UC-15"].products, (PRODUCT_HAM, PRODUCT_SAM))
        self.assertEqual(by_id["UC-16"].products, (PRODUCT_VR,))
        self.assertEqual(by_id["UC-17"].products, (PRODUCT_ROTATION,))
        self.assertEqual(by_id["UC-17"].reports, (ROTATION_REPORT,))
        # Any identity source lets the use case in, with the report that reads what
        # they all say; each adds its own reports while it is on (ADR 0054, ADR 0056).
        self.assertEqual(
            by_id[ENTRA_USE_CASE_ID].products,
            (
                PRODUCT_IDENTITY,
                PRODUCT_AWS_IDENTITY,
                PRODUCT_GCP_IDENTITY,
                PRODUCT_OCI_IDENTITY,
            ),
        )
        self.assertEqual(by_id[ENTRA_USE_CASE_ID].reports, (SHARED_IDENTITY_REPORT,))
        gained = {use_case.id: use_case for use_case in use_cases_for((PRODUCT_IDENTITY,))}
        self.assertEqual(gained[ENTRA_USE_CASE_ID].reports, IDENTITY_REPORTS)
        self.assertEqual(by_id["UC-15"].reports, (ASSET_REPORT,))
        self.assertEqual(by_id["UC-16"].reports, (EXPOSURE_REPORT,))
        for use_case in USE_CASES[:14]:
            self.assertEqual(use_case.products, ())

    def test_uc15_needs_ham_or_sam_and_uc16_needs_vr(self) -> None:
        def ids(*products: str) -> List[str]:
            return [use_case.id for use_case in use_cases_for(products)]

        first = [f"UC-{n:02d}" for n in range(1, 15)]
        self.assertEqual(ids(), first)
        self.assertEqual(ids(PRODUCT_HAM), [*first, "UC-15"])
        self.assertEqual(ids(PRODUCT_SAM), [*first, "UC-15"])
        self.assertEqual(ids(PRODUCT_VR), [*first, "UC-16"])
        self.assertEqual(ids(*SERVICENOW_PRODUCTS), list(USE_CASE_IDS))
        self.assertEqual(ids("unknown"), first)

    def test_with_no_product_nothing_a_product_owns_is_required_or_described(self) -> None:
        types = {name for names in PRODUCT_TYPE_NAMES.values() for name in names}
        fields: Set[str] = set()
        for product in SERVICENOW_PRODUCTS:
            fields |= owned_fields(product)
        for requirement in workspace_requirements():
            with self.subTest(role=requirement.role):
                self.assertEqual(requirement.products, ())
                self.assertFalse(set(requirement.component_types) & types)
                self.assertFalse({field.name for field in requirement.fields} & fields)
        # The reports no product owns: a scorecard's are wanted only with it on.
        self.assertEqual(sorted(EXPECTED_REPORT_NAMES), sorted(PLAIN_REPORT_NAMES))
        self.assertEqual(
            EXPECTED_REPORT_NAMES, tuple(report.name for report in REPORTS if not report.products)
        )
        self.assertFalse(set(SCORECARD_REPORTS) & set(EXPECTED_REPORT_NAMES))
        self.assertEqual(expected_report_names(), EXPECTED_REPORT_NAMES)
        blueprint = build_blueprint()
        ids = [entry["id"] for entry in blueprint["useCases"]]
        self.assertEqual(ids, list(USE_CASE_IDS[:14]))
        self.assertEqual(
            [report["name"] for report in blueprint["reports"]], list(EXPECTED_REPORT_NAMES)
        )
        # The entries of UC-01 to UC-14 keep the keys they had.
        for entry in blueprint["useCases"]:
            self.assertNotIn("products", entry)

    def test_each_product_adds_only_its_own_types_fields_and_report(self) -> None:
        reports = {
            PRODUCT_HAM: [ASSET_REPORT],
            PRODUCT_SAM: [ASSET_REPORT],
            PRODUCT_VR: [EXPOSURE_REPORT],
            PRODUCT_ROTATION: [ROTATION_REPORT],
            PRODUCT_BUSINESS: BUSINESS_REPORTS,
            PRODUCT_IDENTITY: list(IDENTITY_REPORTS),
            # One report for each cloud workspace (ADR 0048).
            PRODUCT_FINDINGS: [
                f"Open Security Findings by Application ({cloud})"
                for cloud in ("Azure", "AWS", "GCP", "OCI")
            ],
            PRODUCT_EXPOSURE: INTERNET_REPORTS,
            PRODUCT_SCORECARD: SCORECARD_REPORTS,
            # Each cluster's flavour, versions and cloud footing (ADR 0052).
            PRODUCT_KUBERNETES: ["Kubernetes Cluster Footing"],
            PRODUCT_VMWARE_PLATFORM: [VMWARE_PLATFORM_NAME],
            # The report of what every identity source says, and AWS IAM's own (ADR 0054).
            PRODUCT_AWS_IDENTITY: [SHARED_IDENTITY_REPORT, *AWS_IAM_REPORT_NAMES],
            # And Google Cloud IAM's own (ADR 0055).
            PRODUCT_GCP_IDENTITY: [SHARED_IDENTITY_REPORT, *GCP_IDENTITY_REPORT_NAMES],
            # And Oracle Cloud identity's own (ADR 0056).
            PRODUCT_OCI_IDENTITY: [SHARED_IDENTITY_REPORT, *OCI_IDENTITY_REPORT_NAMES],
            # The names Entrio and the overrides give, and the vendors (ADR 0059).
            entrio_attributes.PRODUCT_NAMES: list(entrio_attributes.REPORT_NAMES),
            # Three reports for each cloud workspace (ADR 0060).
            PRODUCT_NETWORK: [report[0] for report in NETWORK_REPORTS],
            # What an OpenShift cluster says of itself, and Red Hat's record of
            # one, each with its own flag (ADR 0063).
            PRODUCT_OPENSHIFT: [name for name in OPENSHIFT_REPORT_NAMES if name != ROSA_REPORT],
            PRODUCT_CLUSTER_MANAGER: [ROSA_REPORT],
            # Azure Migrate's discovery of a VMware estate (ADR 0064).
            PRODUCT_AZURE_MIGRATE: [AZURE_MIGRATE_REPORT_NAME, AZURE_MIGRATE_WORKLOADS_NAME],
            # And the dependencies between its servers, by their own flag.
            PRODUCT_AZURE_MIGRATE_DEPENDENCIES: [
                AZURE_MIGRATE_DEPENDENCY_REPORT_NAME,
                AZURE_MIGRATE_CROSS_DATACENTER_REPORT_NAME,
            ],
            # The designs against what runs (ADR 0065).
            PRODUCT_DESIGN: [name for name, _, _ in DESIGN_REPORTS],
            # Components and references, and no report (ADR 0084).
            PRODUCT_DECISIONS: [],
            # Two fields, and no report (ADR 0086).
            PRODUCT_MERGED: [],
        }
        added_use_case = {
            entrio_attributes.PRODUCT_NAMES: entrio_attributes.USE_CASE_ID,
            PRODUCT_VR: "UC-16",
            PRODUCT_ROTATION: "UC-17",
            PRODUCT_BUSINESS: "UC-18",
            PRODUCT_IDENTITY: ENTRA_USE_CASE_ID,
            PRODUCT_AWS_IDENTITY: ENTRA_USE_CASE_ID,
            PRODUCT_GCP_IDENTITY: ENTRA_USE_CASE_ID,
            PRODUCT_OCI_IDENTITY: ENTRA_USE_CASE_ID,
            PRODUCT_FINDINGS: "UC-20",
            PRODUCT_EXPOSURE: INTERNET_USE_CASE,
            PRODUCT_SCORECARD: "UC-22",
            PRODUCT_KUBERNETES: KUBERNETES_USE_CASE,
            PRODUCT_NETWORK: NETWORK_USE_CASE,
            PRODUCT_DESIGN: DESIGN_USE_CASE,
        }
        # The data store stamps add to a use case that is always wanted, not a
        # use case of their own; tests/test_data_architecture.py holds them. So do
        # the messaging internals (ADR 0062); tests/test_messaging.py holds those.
        elsewhere = (PRODUCT_DATA, MESSAGING_PRODUCT)
        for product in (name for name in SERVICENOW_PRODUCTS if name not in elsewhere):
            if product == PRODUCT_CMDB:
                # Two reports under a use case that is always wanted, and no use
                # case of its own (ADR 0045): tests/test_cmdb_first.py holds it.
                continue
            with self.subTest(product=product):
                added_types: Set[str] = set()
                added_fields: Set[str] = set()
                pairs = zip(
                    workspace_requirements(),
                    workspace_requirements(products=(product,)),
                    strict=True,
                )
                for bare, full in pairs:
                    self.assertEqual(full.products, (product,))
                    self.assertLessEqual(set(bare.component_types), set(full.component_types))
                    added_types |= set(full.component_types) - set(bare.component_types)
                    added_fields |= {f.name for f in full.fields} - {f.name for f in bare.fields}
                # And the types of the registry keys it alone brings, whose
                # names other sources share.
                by_key = {DEFAULT_TYPE_REGISTRY[key] for key in PRODUCT_TYPE_KEYS.get(product, ())}
                self.assertEqual(added_types, set(PRODUCT_TYPE_NAMES[product]) | by_key)
                self.assertTrue(added_fields)
                # A workspace that gains its first types also gains the fields every
                # source's nodes carry, which another workspace already requires.
                common = {f.name for bare in workspace_requirements() for f in bare.fields}
                self.assertLessEqual(added_fields - common, owned_fields(product))
                self.assertTrue(added_fields & owned_fields(product))
                added_reports = set(expected_report_names((product,))) - set(EXPECTED_REPORT_NAMES)
                self.assertEqual(added_reports, set(reports[product]))
                blueprint = build_blueprint(products=(product,))
                listed = [report["name"] for report in blueprint["reports"]]
                self.assertEqual(
                    sorted(listed), sorted([*EXPECTED_REPORT_NAMES, *reports[product]])
                )
                entries = {entry["id"]: entry for entry in blueprint["useCases"]}
                if product in (
                    PRODUCT_VMWARE_PLATFORM,
                    PRODUCT_AZURE_MIGRATE,
                    PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
                    PRODUCT_OPENSHIFT,
                    PRODUCT_CLUSTER_MANAGER,
                    PRODUCT_DECISIONS,
                    PRODUCT_MERGED,
                ):
                    # The decisions add components and references alone, and the
                    # merged record two fields.
                    # Either VMware reading adds fields, reports, a viewpoint,
                    # broadcasts and charts, and no use case; OpenShift's add theirs
                    # to the hybrid hosting use case every estate has.
                    self.assertEqual(set(entries), set(USE_CASE_IDS[:14]))
                    continue
                added = added_use_case.get(product, "UC-15")
                self.assertEqual(set(entries) - set(USE_CASE_IDS[:14]), {added})
                self.assertEqual(entries[added]["reports"], list(reports[product]))
                self.assertIn(product, entries[added]["products"])
                # A broadcast is listed only with its use case (ADR 0033).
                broadcasts = {b["useCase"] for b in blueprint["broadcasts"]}
                self.assertEqual("UC-17" in broadcasts, product == PRODUCT_ROTATION)
                self.assertEqual("UC-18" in broadcasts, product == PRODUCT_BUSINESS)
                self.assertEqual(INTERNET_USE_CASE in broadcasts, product == PRODUCT_EXPOSURE)
                self.assertEqual(
                    ENTRA_USE_CASE_ID in broadcasts,
                    product
                    in (
                        PRODUCT_IDENTITY,
                        PRODUCT_AWS_IDENTITY,
                        PRODUCT_GCP_IDENTITY,
                        PRODUCT_OCI_IDENTITY,
                    ),
                )
                self.assertEqual("UC-20" in broadcasts, product == PRODUCT_FINDINGS)

    def test_identity_off_leaves_no_trace_and_on_adds_all_of_it(self) -> None:
        # ADR 0047: Entra ID is switched on like a product, by its source's flag.
        fields = set(ENTRA_ATTRIBUTE_FIELDS.values())
        self.assertEqual(owned_fields(PRODUCT_IDENTITY), fields)
        self.assertLessEqual(set(ENTRA_FIELD_TYPES), fields)
        self.assertEqual(
            set(ENTRA_TYPE_NAMES),
            {name for key, name in DEFAULT_TYPE_REGISTRY.items() if key.startswith("EntraID_")},
        )
        bare = build_blueprint()
        text = json.dumps(bare)
        for name in (*fields, *IDENTITY_REPORTS, ENTRA_USE_CASE_ID, "Application Identity"):
            self.assertNotIn(name, text)
        identity = bare["workspaces"]["identity"]
        self.assertEqual((identity["componentTypes"], identity["fields"]), ([], []))
        self.assertEqual(requirement_for("identity").fields, ())
        full = build_blueprint(products=(PRODUCT_IDENTITY,))
        identity = full["workspaces"]["identity"]
        self.assertEqual(set(identity["componentTypes"]), set(ENTRA_TYPE_NAMES))
        self.assertLessEqual(fields, {field["name"] for field in identity["fields"]})
        self.assertEqual(full["useCases"][-1]["id"], ENTRA_USE_CASE_ID)
        self.assertEqual(full["useCases"][-1]["workspaces"], ["identity"])
        added = {
            "broadcasts": [
                "Application credential expiring",
                "Application identity without an owner",
            ],
            "viewpoints": ["Application Identity and Access"],
        }
        for key, names in added.items():
            with self.subTest(key=key):
                mine = [e["name"] for e in full[key] if e["useCase"] == ENTRA_USE_CASE_ID]
                self.assertEqual(mine, names)
                self.assertEqual(
                    [e for e in full[key] if e["useCase"] != ENTRA_USE_CASE_ID], bare[key]
                )
        for with_it, without in zip(full["dashboards"], bare["dashboards"], strict=True):
            more = [w for w in with_it["widgets"] if w not in without["widgets"]]
            extra = set(with_it["useCases"]) - set(without["useCases"])
            if with_it["name"] == "CISO Risk and Threat":
                self.assertEqual([w["field"] for w in more], sorted(w["field"] for w in more))
                self.assertEqual({w["workspace"] for w in more}, {"identity"})
                self.assertEqual(len(more), 3)
                self.assertEqual(extra, {ENTRA_USE_CASE_ID})
            else:
                self.assertEqual((more, extra), ([], set()))
        # Every other workspace is as it was.
        for role, workspace in bare["workspaces"].items():
            if role != "identity":
                self.assertEqual(full["workspaces"][role], workspace)
        # ADR 0054: with Entra ID alone, nothing of AWS IAM is asked for.
        text = json.dumps(full)
        for name in ("AWS_IAM_", "Runs_As_Identity", "IAM Role", "IAM User", *AWS_IAM_REPORT_NAMES):
            self.assertNotIn(name, text)

    def test_aws_identity_off_leaves_no_trace_and_on_adds_all_of_it(self) -> None:
        # ADR 0054: AWS IAM is switched on like a product, by its source's flag.
        own = set(AWS_IAM_ATTRIBUTE_FIELDS.values()) - set(SHARED_IDENTITY_FIELDS.values())
        runs_as = set(AWS_RUNS_AS_FIELDS.values())
        fields = set(AWS_IAM_ATTRIBUTE_FIELDS.values())
        self.assertEqual(owned_fields(PRODUCT_AWS_IDENTITY), fields | runs_as)
        self.assertLessEqual(set(AWS_IAM_FIELD_TYPES), own)
        self.assertEqual(
            set(AWS_IAM_TYPE_NAMES),
            {name for key, name in DEFAULT_TYPE_REGISTRY.items() if key.startswith("AwsIam_")},
        )
        bare = build_blueprint()
        text = json.dumps(bare)
        for name in (*fields, *runs_as, *AWS_IAM_REPORT_NAMES, "AWS Identity and Access"):
            self.assertNotIn(name, text)
        full = build_blueprint(products=(PRODUCT_AWS_IDENTITY,))
        identity = full["workspaces"]["identity"]
        self.assertEqual(set(identity["componentTypes"]), set(AWS_IAM_TYPE_NAMES))
        held = {field["name"]: field for field in identity["fields"]}
        self.assertLessEqual(fields, set(held))
        self.assertEqual(held["Identity_Created"]["type"], "Date")
        self.assertEqual(held["AWS_IAM_Unused_Credentials"]["type"], "Number")
        self.assertEqual(held["AWS_IAM_Trust"]["type"], "List")
        self.assertEqual(held["Identity_Privilege"]["type"], "List")
        self.assertEqual(
            held["AWS_IAM_Trust"]["componentTypes"], ["IAM Role", "IAM User", "Identity Tenant"]
        )
        # Nothing of Entra ID is asked for.
        self.assertEqual([name for name in held if name.startswith("Entra_")], [])
        self.assertNotIn("App Registration", json.dumps(full))
        # The resource side: an AWS resource names the identity it runs as.
        aws = {field["name"] for field in full["workspaces"]["aws"]["fields"]}
        self.assertLessEqual(runs_as, aws)
        for role, workspace in bare["workspaces"].items():
            if role not in ("identity", "aws"):
                self.assertEqual(full["workspaces"][role], workspace)
        self.assertEqual(full["useCases"][-1]["id"], ENTRA_USE_CASE_ID)
        self.assertEqual(
            full["useCases"][-1]["reports"], [SHARED_IDENTITY_REPORT, *AWS_IAM_REPORT_NAMES]
        )
        self.assertEqual(
            [v["name"] for v in full["viewpoints"] if v["useCase"] == ENTRA_USE_CASE_ID],
            ["AWS Identity and Access"],
        )
        self.assertEqual(
            [b["name"] for b in full["broadcasts"] if b["useCase"] == ENTRA_USE_CASE_ID],
            [
                "Application credential expiring",
                "Application identity without an owner",
                "Console user without MFA",
                "Role assumable by any AWS principal",
                "Role assumable by any identity of a federated provider",
            ],
        )
        ciso = next(d for d in full["dashboards"] if d["name"] == "CISO Risk and Threat")
        charted = {w["field"] for w in ciso["widgets"] if w["workspace"] == "identity"}
        self.assertEqual(
            charted,
            {
                "AWS_IAM_Console",
                "AWS_IAM_Trust",
                "Identity_Credential_Status",
                "Identity_Ownership",
                "Identity_Privilege",
            },
        )
        # Both sources on: every type and field of each, and each report once.
        both = build_blueprint(products=(PRODUCT_IDENTITY, PRODUCT_AWS_IDENTITY))
        identity = both["workspaces"]["identity"]
        self.assertEqual(set(identity["componentTypes"]), {*ENTRA_TYPE_NAMES, *AWS_IAM_TYPE_NAMES})
        names = [field["name"] for field in identity["fields"]]
        self.assertEqual(len(names), len(set(names)))
        self.assertLessEqual(fields | set(ENTRA_ATTRIBUTE_FIELDS.values()), set(names))
        self.assertEqual(
            both["useCases"][-1]["reports"], [*IDENTITY_REPORTS, *AWS_IAM_REPORT_NAMES]
        )

    def test_google_identity_off_leaves_no_trace_and_on_adds_only_its_own(self) -> None:
        # ADR 0055: Google Cloud identity is a product of its own, and shares
        # the identity use case and the fields that mean the same with Entra ID.
        own = set(GCP_IDENTITY_ATTRIBUTE_FIELDS.values())
        shared = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in SHARED_IDENTITY_ATTRIBUTES}
        entra_only = set(ENTRA_ATTRIBUTE_FIELDS.values()) - shared
        self.assertEqual(owned_fields(PRODUCT_GCP_IDENTITY), own | shared)
        self.assertLessEqual(set(GCP_IDENTITY_FIELD_TYPES), own)
        self.assertEqual(
            set(GCP_IDENTITY_TYPE_NAMES),
            {name for key, name in DEFAULT_TYPE_REGISTRY.items() if key.startswith("GCPIdentity_")},
        )
        bare = build_blueprint()
        text = json.dumps(bare)
        for name in (*own, *GCP_IDENTITY_REPORT_NAMES, *GCP_IDENTITY_TYPE_NAMES):
            self.assertNotIn(name, text)
        # Nor does a blueprint built without the product, with Entra ID on or
        # off, name the source, its link type or anything else of Google's in
        # the identity workspace, the use case and what hangs from it.
        for products in ((), (PRODUCT_IDENTITY,)):
            without = build_blueprint(products=products)
            for word in ("GCPIdentity", "gcpIdentityResourceLink", "Is The Identity Of"):
                self.assertNotIn(word, json.dumps(without), products)
            about_identity = json.dumps(
                [
                    without["workspaces"]["identity"],
                    # The product is named among those of the use case only
                    # while it is on.
                    [e for e in without["useCases"] if e["id"] == ENTRA_USE_CASE_ID],
                    [
                        e
                        for key in ("reports", "viewpoints", "broadcasts")
                        for e in without[key]
                        if e.get("useCase") == ENTRA_USE_CASE_ID or e.get("workspace") == "identity"
                    ],
                ]
            )
            for word in ("Google", "GCP", "gcp", "Service Account", "service account"):
                self.assertNotIn(word, about_identity, products)
        with_it = build_blueprint(products=(PRODUCT_GCP_IDENTITY,))
        self.assertIn("GCPIdentity", with_it["workspaces"]["identity"]["sources"])
        full = build_blueprint(products=(PRODUCT_GCP_IDENTITY,))
        identity = full["workspaces"]["identity"]
        self.assertEqual(set(identity["componentTypes"]), set(GCP_IDENTITY_TYPE_NAMES))
        named = {field["name"] for field in identity["fields"]}
        self.assertLessEqual((own - {"GCP_Workload_Identity_Pool"}) | shared, named)
        self.assertEqual(named & entra_only, set())
        # The account a resource runs as, and a cluster's pool, on the inventory.
        inventory = {field["name"] for field in full["workspaces"]["gcp"]["fields"]}
        before = {field["name"] for field in bare["workspaces"]["gcp"]["fields"]}
        self.assertEqual(inventory - before, {"GCP_Service_Account", "GCP_Workload_Identity_Pool"})
        use_case = full["useCases"][-1]
        self.assertEqual(use_case["id"], ENTRA_USE_CASE_ID)
        self.assertEqual(use_case["reports"], [SHARED_IDENTITY_REPORT, *GCP_IDENTITY_REPORT_NAMES])
        self.assertEqual(set(use_case["fields"]) & entra_only, set())
        self.assertLessEqual(set(GCP_IDENTITY_USE_CASE_FIELDS), set(use_case["fields"]))
        # A report both sources share lists only what Google Cloud writes.
        columns = {c for report in full["reports"] for c in report["columns"]}
        self.assertEqual(columns & entra_only, set())
        added = {
            # Entra ID's two alerts read fields Google Cloud writes too.
            "broadcasts": [
                "Application credential expiring",
                "Application identity without an owner",
                "Default service account with Editor",
                "Default service account with Owner",
                "Service account or project open to everyone",
                "Service account key older than 90 days",
            ],
            "viewpoints": ["Service Account Access"],
        }
        for key, names in added.items():
            with self.subTest(key=key):
                mine = [e["name"] for e in full[key] if e["useCase"] == ENTRA_USE_CASE_ID]
                self.assertEqual(mine, names)
        for with_it, without in zip(full["dashboards"], bare["dashboards"], strict=True):
            more = [w for w in with_it["widgets"] if w not in without["widgets"]]
            if with_it["name"] == "CISO Risk and Threat":
                self.assertEqual(
                    {w["field"] for w in more},
                    {
                        # Entra ID's three charts read fields Google Cloud writes too.
                        "Identity_Credential_Status",
                        "Identity_Ownership",
                        "Identity_Privilege",
                        "GCP_Default_Service_Account",
                        "GCP_Key_Age_Status",
                    },
                )
            else:
                self.assertEqual(more, [])
        for role, workspace in bare["workspaces"].items():
            if role not in ("identity", "gcp"):
                self.assertEqual(full["workspaces"][role], workspace)
        # With both identity sources on, Entra ID's reports keep every column.
        both = build_blueprint(products=(PRODUCT_IDENTITY, PRODUCT_GCP_IDENTITY))
        entra = build_blueprint(products=(PRODUCT_IDENTITY,))
        by_name = {report["name"]: report for report in both["reports"]}
        for report in entra["reports"]:
            self.assertEqual(by_name[report["name"]], report)
        self.assertEqual(
            set(both["workspaces"]["identity"]["componentTypes"]),
            {*ENTRA_TYPE_NAMES, *GCP_IDENTITY_TYPE_NAMES},
        )
        # And Entra ID alone is asked for nothing of Google Cloud's.
        self.assertEqual(
            {f["name"] for f in entra["workspaces"]["identity"]["fields"]} & own, set()
        )
        for name in (*GCP_IDENTITY_REPORT_NAMES, "Service Account Access", "Service Account Key"):
            self.assertNotIn(name, json.dumps(entra))

    def test_a_blueprint_names_nothing_it_does_not_hold(self) -> None:
        # Whatever products are on or off, every list below the workspaces names
        # only a use case that is included, a field of its own workspace and a
        # component type some workspace has.
        product_sets = [(), SERVICENOW_PRODUCTS, *((product,) for product in SERVICENOW_PRODUCTS)]
        for products in product_sets:
            blueprint = build_blueprint(products=products)
            included = {entry["id"] for entry in blueprint["useCases"]}
            workspaces = blueprint["workspaces"]
            held = {
                role: {f["name"] for f in w["fields"]} | set(w["surveyFields"])
                for role, w in workspaces.items()
            }
            types = {name for w in workspaces.values() for name in w["componentTypes"]}
            with self.subTest(products=products):
                for viewpoint in blueprint["viewpoints"]:
                    self.assertIn(viewpoint["useCase"], included)
                    self.assertLessEqual(set(viewpoint["componentTypes"]), types)
                for broadcast in blueprint["broadcasts"]:
                    self.assertIn(broadcast["useCase"], included)
                    self.assertIn(broadcast["filter"]["field"], held[broadcast["workspace"]])
                for survey in blueprint["surveys"]:
                    self.assertIn(survey["useCase"], included)
                for dashboard in blueprint["dashboards"]:
                    self.assertLessEqual(set(dashboard["useCases"]), included)
                    self.assertTrue(dashboard["useCases"])
                    for widget in dashboard["widgets"]:
                        self.assertIn(widget["field"], held[widget["workspace"]])

    def test_the_business_product_off_leaves_the_blueprint_as_it_was(self) -> None:
        bare = build_blueprint()
        self.assertNotIn("UC-18", json.dumps(bare))
        for name in ("Value Stream", "Capability_Delivery_Model", "Value_Stream_Type"):
            self.assertNotIn(name, json.dumps(bare))
        full = build_blueprint(products=(PRODUCT_BUSINESS,))
        self.assertEqual(
            [v for v in full["viewpoints"] if v["useCase"] != "UC-18"], bare["viewpoints"]
        )
        mine = sorted(v["name"] for v in full["viewpoints"] if v["useCase"] == "UC-18")
        self.assertEqual(mine, sorted(BUSINESS_VIEWPOINTS))
        owner = {d["name"]: d for d in full["dashboards"]}
        plain = {d["name"]: d for d in bare["dashboards"]}
        self.assertEqual(set(owner), set(plain))
        added = [
            widget["field"]
            for name, dashboard in owner.items()
            for widget in dashboard["widgets"]
            if widget not in plain[name]["widgets"]
        ]
        self.assertEqual(
            added, ["Capability_Delivery_Model", "Stage_Execution_Type", "Value_Stream_Type"]
        )

    def test_the_exposure_product_off_leaves_the_blueprint_as_it_was(self) -> None:
        # ADR 0049: with the flag off nothing of network exposure is asked of a
        # tenant: no field, type, report, use case, broadcast, viewpoint or widget.
        bare = build_blueprint()
        written = json.dumps(bare)
        for name in (INTERNET_USE_CASE, "Exposure_", "Internet_Exposure", "Internet Exposure"):
            self.assertNotIn(name, written)
        for workspace in bare["workspaces"].values():
            self.assertNotIn("Internet", workspace["componentTypes"])
        self.assertEqual([r["name"] for r in bare["reports"]], list(EXPECTED_REPORT_NAMES))
        cto = {d["name"]: d for d in bare["dashboards"]}["CTO Technology"]
        self.assertEqual(cto["useCases"], ["UC-03", "UC-04", "UC-06", "UC-07"])
        full = build_blueprint(products=(PRODUCT_EXPOSURE,))
        self.assertEqual(full["useCases"][:-1], bare["useCases"])
        self.assertEqual(full["surveys"], bare["surveys"])
        entry = full["useCases"][-1]
        self.assertEqual((entry["id"], entry["reports"]), (INTERNET_USE_CASE, INTERNET_REPORTS))
        self.assertEqual(entry["workspaces"], ["azure", "aws", "gcp", "oci"])
        self.assertEqual(
            [v for v in full["viewpoints"] if v["useCase"] != INTERNET_USE_CASE],
            bare["viewpoints"],
        )
        (viewpoint,) = [v for v in full["viewpoints"] if v["useCase"] == INTERNET_USE_CASE]
        self.assertEqual(
            (viewpoint["name"], viewpoint["componentTypes"]),
            ("Internet Exposure Paths", ["Internet", "Infrastructure CI", "Business Application"]),
        )
        mine = [b for b in full["broadcasts"] if b["useCase"] == INTERNET_USE_CASE]
        self.assertEqual(sorted(b["name"] for b in mine), sorted(EXPOSURE_BROADCASTS))
        self.assertEqual([b for b in full["broadcasts"] if b not in mine], bare["broadcasts"])
        before = {d["name"]: d for d in bare["dashboards"]}
        added = {
            dashboard["name"]: sorted(
                {
                    w["field"]
                    for w in dashboard["widgets"]
                    if w not in before[dashboard["name"]]["widgets"]
                }
            )
            for dashboard in full["dashboards"]
            if dashboard != before[dashboard["name"]]
        }
        self.assertEqual(
            added,
            {
                "CTO Technology": ["Exposure_Role"],
                "CISO Risk and Threat": [
                    "Application_Internet_Exposure",
                    "Exposure_Application_Criticality",
                    "Internet_Exposure",
                ],
            },
        )
        for workspace in ("azure", "aws", "gcp", "oci"):
            self.assertIn("Internet", full["workspaces"][workspace]["componentTypes"])
            fields = {f["name"] for f in full["workspaces"][workspace]["fields"]}
            self.assertLessEqual(owned_fields(PRODUCT_EXPOSURE), fields)
        self.assertEqual(owned_fields(PRODUCT_EXPOSURE), EXPOSURE_FIELDS)

    def test_rotation_leaves_the_survey_and_the_other_use_cases_alone(self) -> None:
        # ADR 0033: DR_Plan_Verified stays a person's answer under UC-14.
        bare = build_blueprint()
        full = build_blueprint(products=(PRODUCT_ROTATION,))
        self.assertEqual(full["surveys"], bare["surveys"])
        self.assertIn("DR_Plan_Verified", [survey["field"] for survey in full["surveys"]])
        self.assertEqual(full["useCases"][:-1], bare["useCases"])
        self.assertEqual(full["useCases"][-1]["id"], "UC-17")
        self.assertEqual(
            full["useCases"][-1]["name"], "Automated Site, Region and Host Rotation Governance"
        )
        self.assertEqual(
            [b for b in full["broadcasts"] if b["useCase"] != "UC-17"], bare["broadcasts"]
        )
        rotation_fields = owned_fields(PRODUCT_ROTATION)
        self.assertEqual(rotation_fields, ROTATION_FIELDS)
        self.assertFalse(rotation_fields & set(ardoq_use_cases.SURVEY_FIELDS))
        for requirement in workspace_requirements():
            self.assertFalse({f.name for f in requirement.fields} & rotation_fields)

    def test_serial_number_fqdn_and_ip_address_are_required_only_with_ham(self) -> None:
        for products in ((), (PRODUCT_SAM,), (PRODUCT_VR,), (PRODUCT_SAM, PRODUCT_VR)):
            with self.subTest(products=products):
                fields = {f.name for f in requirement_for("servicenow", products).fields}
                self.assertFalse(fields & CI_FIELDS)
        ham = (PRODUCT_HAM,)
        context = full_context("servicenow", ham)
        context["customFields"] = []
        checks = by_kind(
            judge_workspace("production", requirement_for("servicenow", ham), context, {}),
            KIND_FIELD,
        )
        for name in CI_FIELDS:
            with self.subTest(field=name):
                self.assertTrue(checks[name].required)
                self.assertEqual(checks[name].use_cases, ("UC-15",))
                self.assertTrue(checks[name].is_gap)
        # Ansible sends a serial number and an FQDN too; no use case reads them there.
        ansible = by_kind(
            judge_workspace("production", requirement_for("ansible", ham), {**context}, {}),
            KIND_FIELD,
        )
        self.assertFalse(ansible["Serial_Number"].required)

    def test_the_judgement_names_uc15_and_uc16_only_where_their_products_are_on(self) -> None:
        def use_cases(checks: List[ReadinessCheck]) -> Set[str]:
            return {name for check in checks for name in check.use_cases}

        bare = requirement_for("servicenow")
        checks = judge_workspace("production", bare, full_context("servicenow"), {})
        self.assertFalse(use_cases(checks) & {"UC-15", "UC-16"})
        self.assertFalse(use_cases([unconfigured_workspace("qa", bare)]) & {"UC-15", "UC-16"})
        vr = requirement_for("servicenow", (PRODUCT_VR,))
        checks = judge_workspace("production", vr, full_context("servicenow", (PRODUCT_VR,)), {})
        self.assertIn("UC-16", use_cases(checks))
        self.assertNotIn("UC-15", use_cases(checks))
        self.assertIn("UC-16", unreachable_workspace("qa", vr, "HTTP 500").use_cases)
        reports = by_kind(judge_reports("uat", [], products=(PRODUCT_VR,)), KIND_REPORT)
        self.assertEqual(reports[EXPOSURE_REPORT].use_cases, ("UC-16",))
        self.assertTrue(reports[EXPOSURE_REPORT].is_gap)
        self.assertNotIn(ASSET_REPORT, reports)
        unread = unreachable_reports("uat", "HTTP 403", products=(PRODUCT_HAM,))
        self.assertIn(ASSET_REPORT, {check.name for check in unread})
        # A product's report the operator lists while the product is off is the
        # operator's own: required, under no use case.
        listed = judge_reports("uat", [ASSET_REPORT], [ASSET_REPORT])
        self.assertEqual(listed[0].use_cases, ())
        self.assertTrue(listed[0].required)


if __name__ == "__main__":
    unittest.main()
