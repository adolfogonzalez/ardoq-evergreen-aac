"""The built-in registries cover what the connectors emit and nothing else (ADR 0031)."""

import ast
import importlib
import json
import re
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple, cast
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, make_node

import ardoq_sync
from ardoq_sync import default_registries, feature_manifest, oci_identity_attributes
from ardoq_sync import gcp_identity_attributes as gcp_identity_names
from ardoq_sync.architecture import product_reference, scorecard_fields
from ardoq_sync.architecture.ai_products import AI_PRODUCTS
from ardoq_sync.architecture.ardoq_blueprint import (
    TAG_CARRIED_KEYS,
    TAG_MAPPED_SOURCES,
    field_sources,
)
from ardoq_sync.architecture.cloud_network_catalogue import NETWORK_COMPONENT_TYPES
from ardoq_sync.architecture.network_exposure_catalogue import (
    NETWORK_EXPOSURE_ATTRIBUTES,
    NETWORK_EXPOSURE_SOURCES,
)
from ardoq_sync.architecture.scorecard_fields import ATTRIBUTE_REGISTRY as SCORECARD_REGISTRY
from ardoq_sync.architecture.technology_products import (
    NAMED_PRODUCTS,
    NON_PRODUCT_SOURCES,
    OPEN_SOURCES,
    TechnologyProduct,
    technology_fields,
)
from ardoq_sync.aws_iam_attributes import (
    AWS_IAM_ATTRIBUTE_FIELDS,
    AWS_IAM_ATTRIBUTES,
    AWS_IAM_TYPE_NAMES,
    AWS_RUNS_AS_FIELDS,
)
from ardoq_sync.azure_migrate_fields import AZURE_MIGRATE_TYPE_NAMES, SHARED_PLATFORM_FIELDS
from ardoq_sync.canonical.survivorship import COST_CENTER_KEYS, TBM_CARRIERS, TBM_FIELDS
from ardoq_sync.config import Config
from ardoq_sync.connectors import (
    aws,
    aws_iam,
    databricks,
    entra,
    github,
    iriusrisk,
    jira,
    kubernetes,
    lucidchart,
    servicenow,
    vmware,
)
from ardoq_sync.csdm import CSDM_CLASS_DOMAINS, SERVICENOW_RESOURCE_TYPES, servicenow_csdm_class
from ardoq_sync.declared_sources.definition import packaged_definitions
from ardoq_sync.default_registries import (
    ATTRIBUTE_SYNONYMS,
    C4_LEVEL_TYPES,
    CLOUD_TAGGED_SOURCES,
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
    DOG_TAGGED_TYPES,
    POSTURE_ATTRIBUTES,
    RENAMED_TYPE_KEYS,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.entra_attributes import ENTRA_ATTRIBUTE_FIELDS, ENTRA_ATTRIBUTES, ENTRA_TYPE_NAMES
from ardoq_sync.feature_manifest import FLAG_NEEDS
from ardoq_sync.field_model import workspace_fields
from ardoq_sync.gcp_identity_attributes import (
    GCP_IDENTITY_ATTRIBUTE_FIELDS,
    GCP_IDENTITY_ATTRIBUTES,
)
from ardoq_sync.gcp_identity_attributes import SOURCE as GCP_IDENTITY_SOURCE
from ardoq_sync.identity_attributes import SHARED_IDENTITY_ATTRIBUTES, SHARED_IDENTITY_FIELDS
from ardoq_sync.intel import enricher
from ardoq_sync.kubernetes_attributes import CLUSTER_FIELD, KUBERNETES_ATTRIBUTE_FIELDS
from ardoq_sync.messaging.model import MESSAGING_COMPONENT_TYPES
from ardoq_sync.models import (
    PATTERN_BUILDING_BLOCK_TYPE,
    PATTERN_TYPE,
    RISK_REGISTER_TYPE,
    RISK_TYPE,
    TECHNOLOGY_CATALOGUE_TYPE,
    TECHNOLOGY_STANDARD_TYPE,
    C4Level,
)
from ardoq_sync.oci_identity_attributes import (
    OCI_IDENTITY_ATTRIBUTE_FIELDS,
    OCI_IDENTITY_ATTRIBUTES,
    OCI_IDENTITY_TYPE_NAMES,
)
from ardoq_sync.openshift_attributes import (
    OPENSHIFT_ATTRIBUTE_FIELDS,
    OPENSHIFT_TYPE_NAMES,
    PLATFORM_FIELD,
)
from ardoq_sync.registries import RegistryManager
from ardoq_sync.source_descriptors import SOURCE_NAMES
from ardoq_sync.sync.gated_defaults import GATED_DEFAULTS, ardoq_settings, withheld_attributes
from ardoq_sync.sync.mapper import RESERVED_PAYLOAD_KEYS, SURVEY_ANSWER_FIELDS, ArdoqModelMapper
from ardoq_sync.sync.runtime_resources import PROVIDER_SOURCES
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_AWS_IAM,
    FF_CONNECTOR_ENTRA_ID,
    FF_CONNECTOR_GCP_IDENTITY,
    FF_CONNECTOR_OCI_IDENTITY,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

PACKAGE = Path(ardoq_sync.__file__).parent
ARCHITECTURE = "ArchitectureAsCode"
AWS_TYPES = [name.replace("::", "-") for name in aws.TARGET_RESOURCE_TYPES + aws.AI_RESOURCE_TYPES]

# (source, resource type, depth, C4 level) of every node type with a closed
# vocabulary, built from the constants the connectors emit them with.
CLOSED: List[Tuple[str, str, int, Optional[str]]] = [
    ("Entrio", "Application", 0, None),
    *((ARCHITECTURE, "Some Manifest Type", 3, level.value) for level in C4Level),
    (ARCHITECTURE, PATTERN_TYPE, 0, None),
    (ARCHITECTURE, PATTERN_BUILDING_BLOCK_TYPE, 1, None),
    (ARCHITECTURE, RISK_REGISTER_TYPE, 0, None),
    (ARCHITECTURE, RISK_TYPE, 1, None),
    (ARCHITECTURE, TECHNOLOGY_CATALOGUE_TYPE, 0, None),
    (ARCHITECTURE, TECHNOLOGY_STANDARD_TYPE, 1, None),
    (enricher.THREAT_INTEL_SOURCE, enricher.THREAT_INTEL_ROOT_TYPE, 0, None),
    *((enricher.THREAT_INTEL_SOURCE, name, 1, None) for name in enricher._KIND_TYPE.values()),
    ("Azure", "Subscription", 0, None),
    ("Azure", "Region", 1, None),
    ("AWS", "AWSAccount", 0, None),
    ("AWS", aws.CLOUDFORMATION_STACK_TYPE, 1, None),
    *(("AWS", name, 1, None) for name in AWS_TYPES),
    ("GCP", "GCPProject", 0, None),
    ("GCP", "GCPLocation", 1, None),
    ("OCI", "OCITenancy", 0, None),
    ("OCI", "AvailabilityDomain", 1, None),
    *(
        (vmware.SOURCE_NAME, name, depth, None)
        for name in (*vmware.RESOURCE_TYPES.values(), vmware.STANDALONE_TYPE)
        for depth in (0, 2, 5)
    ),
    (github.SOURCE_NAME, "GitHubOrganization", 0, None),
    (github.SOURCE_NAME, github.REPOSITORY_RESOURCE_TYPE, 1, None),
    (github.SOURCE_NAME, "GitHubUser", 2, None),
    (github.SOURCE_NAME, "ProgrammingLanguage", 3, None),
    (github.SOURCE_NAME, "SoftwareLibrary", 3, None),
    ("Collibra", "CollibraSystem", 0, None),
    ("Collibra", "CollibraDataset", 1, None),
    ("Collibra", "CollibraCommunity", 0, None),
    ("Collibra", "CollibraDomain", 0, None),
    ("Collibra", "CollibraDomain", 1, None),
    ("IBM_ACE", "IntegrationServer", 0, None),
    ("IBM_ACE", "ACEApplication", 1, None),
    ("IBM_ACE", "ACEMessageFlow", 2, None),
    ("IBM_ACE", "ACEMessageNode", 3, None),
    *(
        ("IBM_B2BI", name, depth, None)
        for name in ("B2BiAdapter", "B2BiBusinessProcess", "B2BiTradingPartner", "B2BiDataMap")
        for depth in (0, 1)
    ),
    ("Ansible", "AWXInventory", 0, None),
    ("Ansible", "AWXGroup", 1, None),
    ("Ansible", "AWXHost", 2, None),
    ("Ansible", "AWXJobTemplate", 2, None),
    (iriusrisk.SOURCE_NAME, "IriusRiskProject", 0, None),
    (iriusrisk.SOURCE_NAME, iriusrisk.COMPONENT_RESOURCE_TYPE, 1, None),
    (iriusrisk.SOURCE_NAME, "IriusRiskThreat", 2, None),
    (iriusrisk.SOURCE_NAME, "IriusRiskCountermeasure", 2, None),
    *((iriusrisk.LIBRARY_SOURCE_NAME, name, 0, None) for name in iriusrisk.LIBRARY_RESOURCE_TYPES),
    (servicenow.SOURCE_NAME, servicenow.INSTANCE_TYPE, 0, None),
    (servicenow.SOURCE_NAME, servicenow.GROUP_TYPE, 1, None),
    *((servicenow.SOURCE_NAME, name, 2, None) for name in SERVICENOW_RESOURCE_TYPES),
    (kubernetes.SOURCE_NAME, kubernetes.CLUSTER_TYPE, 0, None),
    (kubernetes.SOURCE_NAME, kubernetes.NAMESPACE_TYPE, 1, None),
    *((kubernetes.SOURCE_NAME, kind.resource_type, 2, None) for kind in kubernetes.KINDS),
    (entra.SOURCE, entra.TENANT_TYPE, 0, None),
    (entra.SOURCE, entra.APPLICATION_TYPE, 1, None),
    (entra.SOURCE, entra.SERVICE_PRINCIPAL_TYPE, 1, None),
    (entra.SOURCE, entra.SERVICE_PRINCIPAL_TYPE, 2, None),
    (entra.SOURCE, entra.MANAGED_IDENTITY_TYPE, 1, None),
    (entra.SOURCE, entra.API_TYPE, 1, None),
    (entra.SOURCE, entra.POLICY_TYPE, 1, None),
    (GCP_IDENTITY_SOURCE, gcp_identity_names.PROJECT_TYPE, 0, None),
    (GCP_IDENTITY_SOURCE, gcp_identity_names.ACCOUNT_TYPE, 1, None),
    (GCP_IDENTITY_SOURCE, gcp_identity_names.EXTERNAL_ACCOUNT_TYPE, 1, None),
    (GCP_IDENTITY_SOURCE, gcp_identity_names.KEY_TYPE, 2, None),
    (oci_identity_attributes.SOURCE, oci_identity_attributes.TENANCY_TYPE, 0, None),
    *(
        (oci_identity_attributes.SOURCE, name, 1, None)
        for name in (
            oci_identity_attributes.DOMAIN_TYPE,
            oci_identity_attributes.USER_TYPE,
            oci_identity_attributes.GROUP_TYPE,
            oci_identity_attributes.DYNAMIC_GROUP_TYPE,
            oci_identity_attributes.POLICY_TYPE,
        )
    ),
    *(
        (declared.source, item.record_type, item.depth, None)
        for declared in packaged_definitions()
        for item in declared.all_collections()
    ),
    (lucidchart.SOURCE_NAME, lucidchart.DOCUMENT_TYPE, 0, None),
    (lucidchart.SOURCE_NAME, lucidchart.PAGE_TYPE, 1, None),
    *(
        (lucidchart.SOURCE_NAME, name, depth, None)
        for name in (lucidchart.SHAPE_TYPE, lucidchart.GROUP_TYPE)
        for depth in (2, 9)
    ),
    (databricks.SOURCE_NAME, databricks.WORKSPACE_TYPE, databricks.DEPTH_WORKSPACE, None),
    (databricks.SOURCE_NAME, databricks.CATALOG_TYPE, databricks.DEPTH_GROUP, None),
    (databricks.SOURCE_NAME, databricks.GROUP_TYPE, databricks.DEPTH_GROUP, None),
    *(
        (databricks.SOURCE_NAME, name, databricks.DEPTH_RESOURCE, None)
        for name in (
            databricks.SCHEMA_TYPE,
            # A warehouse and a cluster take the source's type at that depth.
            databricks.WAREHOUSE_TYPE,
            databricks.CLUSTER_TYPE,
            databricks.JOB_TYPE,
            databricks.PIPELINE_TYPE,
            databricks.ENDPOINT_TYPE,
        )
    ),
    (
        product_reference.SOURCE_NAME,
        product_reference.VENDOR_TYPE,
        product_reference.DEPTH_VENDOR,
        None,
    ),
    (
        product_reference.SOURCE_NAME,
        product_reference.PRODUCT_TYPE,
        product_reference.DEPTH_PRODUCT,
        None,
    ),
    (
        product_reference.SOURCE_NAME,
        product_reference.CAPABILITY_TYPE,
        product_reference.DEPTH_CAPABILITY,
        None,
    ),
    (scorecard_fields.SOURCE_NAME, scorecard_fields.ROOT_TYPE, 0, None),
    (scorecard_fields.SOURCE_NAME, scorecard_fields.SCORECARD_TYPE, 1, None),
    (scorecard_fields.SOURCE_NAME, scorecard_fields.FINDING_TYPE, 2, None),
    (aws_iam.SOURCE, aws_iam.ACCOUNT_TYPE, 0, None),
    (aws_iam.SOURCE, aws_iam.ROLE_TYPE, 1, None),
    (aws_iam.SOURCE, aws_iam.USER_TYPE, 1, None),
    (jira.SOURCE_NAME, jira.SITE_RESOURCE_TYPE, jira.DEPTH_SITE, None),
    (jira.SOURCE_NAME, jira.PROJECT_RESOURCE_TYPE, jira.DEPTH_PROJECT, None),
    (jira.SOURCE_NAME, jira.EPIC_RESOURCE_TYPE, jira.DEPTH_EPIC, None),
]

# The modules that build the nodes of a source whose types CLOSED lists from
# their constants: every type one of them writes as a literal is a row there.
CLOSED_EMITTERS = {
    "connectors/databricks.py": databricks.SOURCE_NAME,
    "architecture/product_reference.py": product_reference.SOURCE_NAME,
    "connectors/architecture_scorecard.py": scorecard_fields.SOURCE_NAME,
    "connectors/aws_iam.py": aws_iam.SOURCE,
    "connectors/jira.py": jira.SOURCE_NAME,
}

# The modules that build nodes, and the source each builds them for.
EMITTERS = {
    "connectors/ace.py": "IBM_ACE",
    "connectors/ansible.py": "Ansible",
    "connectors/aws.py": "AWS",
    "connectors/azure.py": "Azure",
    "connectors/b2bi.py": "IBM_B2BI",
    "connectors/collibra.py": "Collibra",
    "connectors/gcp.py": "GCP",
    "connectors/github.py": "GitHub",
    "connectors/iriusrisk.py": "IriusRisk",
    "connectors/oci.py": "OCI",
}


def default_type(source: str, resource_type: str, depth: int, level: Optional[str]) -> Any:
    node = make_node(source=source, resource_type=resource_type, depth=depth)
    node.c4_level = level
    keys = ArdoqModelMapper.type_registry_keys(node)
    return next((DEFAULT_TYPE_REGISTRY[key] for key in keys if key in DEFAULT_TYPE_REGISTRY), None)


ENTRA_FIELD_NAMES = frozenset(
    {
        "Entra_App_ID",
        "Entra_Azure_Resource_ID",
        "Entra_Azure_Roles",
        "Entra_Conditional_Access",
        "Entra_Conditional_Access_Policies",
        "Entra_Directory_Roles",
        "Entra_Home_Tenant",
        "Entra_Owner_Count",
        "Entra_Owners",
        "Entra_Policy_Controls",
        "Entra_Policy_Scope",
        "Entra_Policy_State",
        "Entra_Service_Principal_Type",
        "Entra_Sign_In_Audience",
        "Identity_Activity",
        "Identity_Created",
        "Identity_Credential_Count",
        "Identity_Credential_Expires",
        "Identity_Credential_Status",
        "Identity_Credentials",
        "Identity_Enabled",
        "Identity_Expired_Credentials",
        "Identity_High_Privilege",
        "Identity_Kind",
        "Identity_Last_Used",
        "Identity_Ownership",
        "Identity_Permission_Count",
        "Identity_Permissions",
        "Identity_Privilege",
    }
)


AWS_IAM_FIELD_NAMES = frozenset(
    {
        "AWS_IAM_ARN",
        "AWS_IAM_Console",
        "AWS_IAM_Credential_Report_Time",
        "AWS_IAM_Groups",
        "AWS_IAM_Instance_Profiles",
        "AWS_IAM_Permissions_Boundary",
        "AWS_IAM_Resource_Applications",
        "AWS_IAM_Resource_Link_Status",
        "AWS_IAM_Trust",
        "AWS_IAM_Trusted",
        "AWS_IAM_Unique_ID",
        "AWS_IAM_Unused_Credentials",
        "AWS_IAM_Workloads",
        "Identity_Activity",
        "Identity_Created",
        "Identity_Credential_Count",
        "Identity_Credential_Expires",
        "Identity_Credential_Status",
        "Identity_Credentials",
        "Identity_Expired_Credentials",
        "Identity_High_Privilege",
        "Identity_Kind",
        "Identity_Last_Used",
        "Identity_Ownership",
        "Identity_Permission_Count",
        "Identity_Permissions",
        "Identity_Privilege",
        "Runs_As_Identity",
    }
)


GCP_IDENTITY_FIELD_NAMES = frozenset(
    {
        "GCP_Can_Impersonate",
        "GCP_Default_Service_Account",
        "GCP_Impersonated_By",
        "GCP_Impersonator_Count",
        "GCP_Key_Age_Days",
        "GCP_Key_Age_Status",
        "GCP_Key_Algorithm",
        "GCP_Key_Origin",
        "GCP_Public_Access",
        "GCP_Resource_Link_Status",
        "GCP_Service_Account",
        "GCP_Service_Account_ID",
        "GCP_Used_By",
        "GCP_Used_By_Count",
        "GCP_Workload_Identity_Pool",
    }
)


BUSINESS_FIELD_NAMES = frozenset(
    {
        "Business_Capability_ID",
        "Business_Description",
        "Capability_Application_Count",
        "Capability_Delivery_Model",
        "Capability_Executing_Entities",
        "Capability_Level",
        "Capability_Parent",
        "Capability_Stage_Count",
        "Capability_Value_Streams",
        "Stage_Capability_Count",
        "Stage_Execution_Type",
        "Stage_Participating_Entities",
        "Stage_Sequence",
        "Value_Stream",
        "Value_Stream_Client_Segment",
        "Value_Stream_ID",
        "Value_Stream_Stage_Count",
        "Value_Stream_Stage_ID",
        "Value_Stream_Trigger",
        "Value_Stream_Type",
        "Value_Stream_Value_Delivered",
    }
)


class EmittedTypes:
    """The literal strings a module's ``resource_type=`` and ``source=`` arguments
    can take: written in place, through a module constant, through a parameter
    of a helper the module calls with literals, or through a loop over a literal
    table. A value read from a source's own data is not a literal and is skipped."""

    def __init__(self, path: Path, module: Any) -> None:
        self.tree = ast.parse(path.read_text(encoding="utf-8"))
        self.module = module
        self.parents: Dict[ast.AST, ast.AST] = {
            child: parent
            for parent in ast.walk(self.tree)
            for child in ast.iter_child_nodes(parent)
        }
        self.functions: Dict[str, ast.FunctionDef] = {
            node.name: node for node in ast.walk(self.tree) if isinstance(node, ast.FunctionDef)
        }
        self.calls = [node for node in ast.walk(self.tree) if isinstance(node, ast.Call)]

    def _enclosing(self, node: ast.AST, kind: Any) -> Iterator[Any]:
        current = self.parents.get(node)
        while current is not None:
            if isinstance(current, kind):
                yield current
            current = self.parents.get(current)

    def _table(self, table: ast.expr, at: ast.AST) -> Optional[ast.expr]:
        """A loop's literal table, written in place or assigned in its function."""
        if isinstance(table, (ast.Tuple, ast.List)):
            return table
        if isinstance(table, ast.Name):
            for function in self._enclosing(at, ast.FunctionDef):
                for node in ast.walk(function):
                    if (
                        isinstance(node, ast.Assign)
                        and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Name)
                        and node.targets[0].id == table.id
                    ):
                        return node.value
        return None

    def _from_loop(self, name: str, at: ast.AST, seen: Set[Tuple[str, int]]) -> Set[str]:
        found: Set[str] = set()
        for loop in self._enclosing(at, ast.For):
            target = loop.target
            if not isinstance(target, ast.Tuple):
                continue
            names = [elt.id if isinstance(elt, ast.Name) else None for elt in target.elts]
            if name not in names:
                continue
            table = self._table(loop.iter, loop)
            for row in table.elts if isinstance(table, (ast.Tuple, ast.List)) else ():
                if isinstance(row, ast.Tuple) and len(row.elts) == len(names):
                    found |= self.values(row.elts[names.index(name)], loop, seen)
            return found
        return found

    def _from_callers(self, name: str, at: ast.AST, seen: Set[Tuple[str, int]]) -> Set[str]:
        found: Set[str] = set()
        for function in self._enclosing(at, ast.FunctionDef):
            params = [arg.arg for arg in function.args.args]
            if name not in params:
                continue
            index = params.index(name) - (1 if params[:1] == ["self"] else 0)
            for call in self.calls:
                func = call.func
                called = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
                if called != function.name:
                    continue
                if index < len(call.args):
                    found |= self.values(call.args[index], call, seen)
                found |= {
                    value
                    for keyword in call.keywords
                    if keyword.arg == name
                    for value in self.values(keyword.value, call, seen)
                }
            return found
        return found

    def values(self, expr: ast.expr, at: ast.AST, seen: Set[Tuple[str, int]]) -> Set[str]:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return {expr.value}
        if not isinstance(expr, ast.Name) or (expr.id, id(at)) in seen:
            return set()
        seen = seen | {(expr.id, id(at))}
        constant = getattr(self.module, expr.id, None)
        if isinstance(constant, str):
            return {constant}
        return self._from_loop(expr.id, at, seen) | self._from_callers(expr.id, at, seen)

    def emitted(self, own_source: str) -> Set[Tuple[str, str]]:
        """(source, resource type) for every literal type a node can be given."""
        pairs: Set[Tuple[str, str]] = set()
        for call in self.calls:
            arguments = {keyword.arg: keyword.value for keyword in call.keywords}
            if "resource_type" not in arguments:
                continue
            source = arguments.get("source")
            sources = (
                self.values(source, call, set())
                if source is not None and not isinstance(source, ast.Attribute)
                else {own_source}
            ) or {own_source}
            for resource_type in self.values(arguments["resource_type"], call, set()):
                pairs |= {(each, resource_type) for each in sources}
        return pairs


def emitted_types(module: str, source: str) -> Set[Tuple[str, str]]:
    imported = importlib.import_module(f"ardoq_sync.{module[:-3].replace('/', '.')}")
    return EmittedTypes(PACKAGE / module, imported).emitted(source)


def mapped_fields(document: object) -> Set[str]:
    """Every field name a mapping file's collections give their records."""
    found: Set[str] = set()
    if isinstance(document, dict):
        entries = cast(Dict[str, object], document)
        fields = entries.get("fields")
        if isinstance(fields, dict):
            found |= {str(name) for name in cast(Dict[object, object], fields)}
        for value in entries.values():
            found |= mapped_fields(value)
    elif isinstance(document, list):
        for value in cast(List[object], document):
            found |= mapped_fields(value)
    return found


def string_literals(path: Path) -> Set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


class DefaultTypeRegistryTest(unittest.TestCase):
    def test_every_closed_node_type_has_a_default(self) -> None:
        for source, resource_type, depth, level in CLOSED:
            with self.subTest(source=source, resource_type=resource_type, depth=depth):
                self.assertTrue(default_type(source, resource_type, depth, level))

    def test_every_resource_type_a_connector_writes_as_a_literal_has_a_default(self) -> None:
        for module, own_source in EMITTERS.items():
            for source, resource_type in sorted(emitted_types(module, own_source)):
                with self.subTest(source=source, resource_type=resource_type):
                    stem = f"{source}_{resource_type}"
                    self.assertTrue(
                        any(
                            key == stem or key.startswith(f"{stem}_")
                            for key in DEFAULT_TYPE_REGISTRY
                        )
                    )

    def test_every_source_is_judged_by_one_of_the_two_lists(self) -> None:
        # A source in neither has no test of its types: a new one of its own
        # would take the fallback type at run time, with a warning alone.
        judged = {source for source, _, _, _ in CLOSED} | set(EMITTERS.values())
        self.assertEqual(set(SOURCE_NAMES) - judged, set())

    def test_every_literal_type_of_a_closed_source_s_module_is_a_closed_row(self) -> None:
        closed = {(source, resource_type) for source, resource_type, _, _ in CLOSED}
        for module, own_source in CLOSED_EMITTERS.items():
            emitted = emitted_types(module, own_source)
            self.assertTrue(emitted, module)
            for source, resource_type in sorted(emitted):
                with self.subTest(source=source, resource_type=resource_type):
                    self.assertIn((source, resource_type), closed)

    def test_the_scan_finds_types_passed_through_constants_helpers_and_tables(self) -> None:
        self.assertEqual(
            emitted_types("connectors/collibra.py", "Collibra"),
            {
                ("Collibra", "CollibraCommunity"),
                ("Collibra", "CollibraDomain"),
                ("Collibra", "CollibraSystem"),
                ("Collibra", "CollibraDataset"),
            },
        )
        self.assertEqual(
            emitted_types("connectors/iriusrisk.py", "IriusRisk"),
            {
                ("IriusRisk", "IriusRiskProject"),
                ("IriusRisk", "IriusRiskComponent"),
                ("IriusRisk", "IriusRiskThreat"),
                ("IriusRisk", "IriusRiskCountermeasure"),
                ("IriusRiskLibrary", "Threat"),
                ("IriusRiskLibrary", "Weakness"),
                ("IriusRiskLibrary", "Countermeasure"),
            },
        )

    def test_a_c4_element_takes_its_level_whatever_its_own_type(self) -> None:
        self.assertEqual(sorted(C4_LEVEL_TYPES), sorted(level.value for level in C4Level))
        for level in C4Level:
            for depth in (0, 4):
                with self.subTest(level=level.value, depth=depth):
                    self.assertEqual(
                        default_type(ARCHITECTURE, "API", depth, level.value), level.value
                    )

    def test_an_open_vocabulary_resource_takes_its_depth_default(self) -> None:
        for source, resource_type in (
            ("Azure", "microsoft.storage/storageaccounts"),
            ("AWS", "AWS-S3-Bucket"),
            ("GCP", "storage.googleapis.com/Bucket"),
            ("OCI", "Instance"),
            ("ServiceNow", "cmdb_ci_unclassified_thing"),
        ):
            with self.subTest(source=source):
                self.assertEqual(default_type(source, resource_type, 2, None), "Infrastructure CI")
        self.assertEqual(default_type("AWS", "AWS-S3-Bucket", 1, None), "Resource Group")
        self.assertEqual(default_type("AWS", aws.CLOUDFORMATION_STACK_TYPE, 1, None), "Stack")

    def test_every_classified_ai_resource_type_has_a_named_default(self) -> None:
        lowered = {key.lower(): value for key, value in DEFAULT_TYPE_REGISTRY.items()}
        for source, type_key in AI_PRODUCTS:
            with self.subTest(source=source, type_key=type_key):
                self.assertIn(f"{source}_{type_key}_2".lower(), lowered)
        for name, expected in (
            ("AWS-Bedrock-Agent", "AI Agent"),
            ("AWS-Bedrock-Guardrail", "AI Guardrail"),
            ("AWS-Bedrock-KnowledgeBase", "AI Knowledge Base"),
        ):
            self.assertEqual(default_type("AWS", name, 2, None), expected)

    def test_servicenow_records_keep_their_csdm_class(self) -> None:
        for resource_type in SERVICENOW_RESOURCE_TYPES:
            with self.subTest(resource_type=resource_type):
                self.assertEqual(
                    default_type("ServiceNow", resource_type, 2, None),
                    servicenow_csdm_class(resource_type),
                )

    def test_a_default_is_a_name_and_never_a_workspace_id(self) -> None:
        identifier = re.compile(r"^[0-9a-f]{24}$|^[0-9a-f]{8}-[0-9a-f]{4}-")
        for key, value in DEFAULT_TYPE_REGISTRY.items():
            with self.subTest(key=key):
                self.assertIsInstance(value, str)
                self.assertTrue(value.strip())
                self.assertIsNone(identifier.match(value))

    def test_the_manager_serves_the_tables_under_its_own_names(self) -> None:
        self.assertEqual(RegistryManager.DEFAULT_TYPE_REGISTRY, DEFAULT_TYPE_REGISTRY)
        self.assertEqual(RegistryManager.DEFAULT_ATTRIBUTE_REGISTRY, DEFAULT_ATTRIBUTE_REGISTRY)
        self.assertEqual(RegistryManager.RENAMED_TYPE_KEYS, RENAMED_TYPE_KEYS)
        for new in RENAMED_TYPE_KEYS.values():
            self.assertIn(new, DEFAULT_TYPE_REGISTRY)

    def test_the_module_imports_only_the_csdm_names(self) -> None:
        tree = ast.parse(Path(default_registries.__file__).read_text(encoding="utf-8"))
        imported = {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        } | {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        self.assertEqual(
            imported,
            {
                "typing",
                # The words of a decision, as plain data (ADR 0084).
                "ardoq_sync.architecture_decisions",
                # What a merged component says of its sources, as plain data (ADR 0086).
                "ardoq_sync.merged_attributes",
                "ardoq_sync.csdm",
                # What a source is: the standard library only (ADR 0066).
                "ardoq_sync.source_descriptors",
                "ardoq_sync.data_architecture.model",
                # The messaging fields and types, as plain data (ADR 0062).
                "ardoq_sync.messaging.model",
                "ardoq_sync.cmdb_first.attributes",
                "ardoq_sync.declared_sources.definition",
                "ardoq_sync.entra_attributes",
                # What every identity source says alike, and AWS IAM's own (ADR 0054).
                "ardoq_sync.identity_attributes",
                "ardoq_sync.aws_iam_attributes",
                # Names only; it imports nothing (ADR 0055).
                "ardoq_sync.gcp_identity_attributes",
                # The Oracle Cloud identity fields and types, kept together (ADR 0056).
                "ardoq_sync.oci_identity_attributes",
                # The architects' designs in Lucidchart, kept together (ADR 0065).
                "ardoq_sync.lucid_design_attributes",
                # What the cloud security findings give the model, as data (ADR 0048).
                "ardoq_sync.security_findings.catalog",
                "ardoq_sync.architecture.network_exposure_catalogue",
                # The network model's names, as data (ADR 0060).
                "ardoq_sync.architecture.cloud_network_catalogue",
                # Names only: the module imports nothing of the package.
                "ardoq_sync.architecture.scorecard_fields",
                "ardoq_sync.kubernetes_attributes",
                # What OpenShift adds to a cluster, as data (ADR 0063).
                "ardoq_sync.openshift_attributes",
                # Names only; it imports nothing.
                "ardoq_sync.vmware_property_fields",
                "ardoq_sync.entrio_attributes",
                "ardoq_sync.azure_migrate_fields",
            },
        )


class DefaultAttributeRegistryTest(unittest.TestCase):
    def test_every_default_key_is_one_the_package_writes(self) -> None:
        written: Set[str] = set()
        for path in PACKAGE.rglob("*.py"):
            # The blueprint lists every default key, so it proves nothing here.
            if path.name not in ("default_registries.py", "registries.py", "ardoq_blueprint.py"):
                written |= string_literals(path)
        # A source declared in a mapping file writes the field names the file gives.
        for path in (PACKAGE / "declared_sources").glob("*.json"):
            written |= mapped_fields(json.loads(path.read_text(encoding="utf-8")))
        named = {
            default_registries.AI_GUARDRAILS_REQUIRED,
            default_registries.AI_HUMAN_IN_THE_LOOP,
            default_registries.DECLARED_AIGF_CONTROLS,
            *POSTURE_ATTRIBUTES,
            default_registries.LIFECYCLE_POSTURE,
            default_registries.VR_EXPOSURE_POSTURE,
        }
        # The rotation summary is stamped through ROTATION_POSTURE (ADR 0033).
        named |= set(default_registries.ROTATION_POSTURE)
        # A cluster's attributes are paths of its one field (ADR 0052): the field
        # and each leaf are written, and the path is put together from them.
        self.assertIn(CLUSTER_FIELD, written)
        for key in KUBERNETES_ATTRIBUTE_FIELDS:
            field, _, leaf = key.partition(".")
            self.assertEqual(field, CLUSTER_FIELD)
            self.assertIn(leaf, written, key)
        named |= set(KUBERNETES_ATTRIBUTE_FIELDS)
        # And so are what OpenShift adds, each a path of its one field (ADR 0063).
        self.assertIn(PLATFORM_FIELD, written)
        for key in OPENSHIFT_ATTRIBUTE_FIELDS:
            field, _, leaf = key.partition(".")
            self.assertEqual(field, PLATFORM_FIELD)
            self.assertIn(leaf, written, key)
        named |= set(OPENSHIFT_ATTRIBUTE_FIELDS)
        self.assertIn("ROTATION_POSTURE", (PACKAGE / "sync/rotation_posture.py").read_text())
        # A synonym is a name an operator's own tags may use for the same thing.
        synonyms = {name for group in ATTRIBUTE_SYNONYMS for name in group}
        unwritten = set(DEFAULT_ATTRIBUTE_REGISTRY) - written - named - synonyms
        self.assertEqual(sorted(unwritten), [])
        # The named ones are written through their constants.
        users = (PACKAGE / "sync/posture.py").read_text() + (PACKAGE / "sync/mapper.py").read_text()
        for constant in (
            "AI_GUARDRAILS_REQUIRED",
            "AI_HUMAN_IN_THE_LOOP",
            "DECLARED_AIGF_CONTROLS",
            "DRIFT_STATUS",
            "DRIFT_SUMMARY",
            "DOG_TAG_STATUS",
            "AI_GOVERNANCE_POSTURE",
            "LIFECYCLE_POSTURE",
            "VR_EXPOSURE_POSTURE",
        ):
            with self.subTest(constant=constant):
                self.assertIn(constant, users)

    def test_no_default_targets_a_survey_answer_or_a_reserved_key(self) -> None:
        targets = set(DEFAULT_ATTRIBUTE_REGISTRY.values())
        self.assertEqual(sorted(targets & SURVEY_ANSWER_FIELDS), [])
        self.assertEqual(sorted(targets & RESERVED_PAYLOAD_KEYS), [])

    def test_no_two_attributes_of_different_meaning_share_a_field(self) -> None:
        by_field: Dict[str, List[str]] = {}
        for key, field_name in DEFAULT_ATTRIBUTE_REGISTRY.items():
            by_field.setdefault(field_name, []).append(key)
        shared = {tuple(sorted(keys)) for keys in by_field.values() if len(keys) > 1}
        self.assertEqual(shared, {tuple(sorted(group)) for group in ATTRIBUTE_SYNONYMS})

    def test_a_field_name_is_one_ardoq_accepts(self) -> None:
        for field_name in DEFAULT_ATTRIBUTE_REGISTRY.values():
            with self.subTest(field=field_name):
                self.assertRegex(field_name, r"^[A-Za-z][A-Za-z0-9_]{0,63}$")

    def test_the_posture_attributes_have_their_fields(self) -> None:
        self.assertEqual(
            [DEFAULT_ATTRIBUTE_REGISTRY[name] for name in POSTURE_ATTRIBUTES],
            ["Drift_Status", "Drift_Summary", "Dog_Tag_Status", "AI_Governance_Posture"],
        )

    def test_an_empty_published_registry_gives_the_defaults_all_withheld_until_known(self) -> None:
        def get_secret(key: str, default: Optional[str] = None) -> Optional[str]:
            return "{}" if key in ("TYPE_REGISTRY", "ATTRIBUTE_REGISTRY") else default

        secrets = MagicMock()
        secrets.get_secret.side_effect = get_secret
        registry = RegistryManager(secrets)
        self.assertEqual(registry.type_registry, DEFAULT_TYPE_REGISTRY)
        self.assertEqual(registry.attribute_registry, DEFAULT_ATTRIBUTE_REGISTRY)
        self.assertEqual(registry.attribute_defaults, frozenset(DEFAULT_ATTRIBUTE_REGISTRY))


CONNECTORS = PACKAGE / "connectors"
# What a connector module calls to write a node's dog-tag fields.
TAG_WRITERS = frozenset({"stamp_dog_tag_fields", "stamp_tag"})


def called_names(tree: ast.Module) -> Set[str]:
    names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                names.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                names.add(node.func.attr)
    return names


def source_names(stem: str, tree: ast.Module) -> Set[str]:
    """The ``source_name`` a connector module's class passes, as a literal or as a
    name the module defines."""
    module = importlib.import_module(f"ardoq_sync.connectors.{stem}")
    names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "source_name":
            value: object = None
            if isinstance(node.value, ast.Constant):
                value = node.value.value
            elif isinstance(node.value, ast.Name):
                value = getattr(module, node.value.id)
            if isinstance(value, str):
                names.add(value)
    return names


def connector_sources(writes: Callable[[ast.Module], bool], what: str) -> Set[str]:
    """Each source a connector module ``writes`` for. A helper module with no source
    of its own writes for the connector modules that import it."""
    trees = {
        path.stem: ast.parse(path.read_text(encoding="utf-8"))
        for path in CONNECTORS.glob("*.py")
        if path.stem != "__init__"
    }
    named = {stem: source_names(stem, tree) for stem, tree in trees.items()}
    sources: Set[str] = set()
    for stem, tree in trees.items():
        if not writes(tree):
            continue
        owners = set(named[stem])
        if not owners:
            for other, other_tree in trees.items():
                if any(
                    isinstance(node, ast.ImportFrom)
                    and node.module == f"ardoq_sync.connectors.{stem}"
                    for node in ast.walk(other_tree)
                ):
                    owners |= named[other]
        assert owners, f"connectors/{stem}.py writes {what} for no source"
        sources |= owners
    return sources


# A connector module that names no source and that no connector module imports:
# the source whose nodes it writes for, and why the scan cannot tell.
FIELD_WRITERS_OF = {
    # HCP Terraform is declared in a mapping file, and its two enrichments are
    # called from the declared sources, outside this folder (ADR 0038).
    "terraform_governance": "TerraformCloud",
    "terraform_state": "TerraformCloud",
}

# (module, key) of a literal that is a default attribute's name and is written
# into a record of the module's own, never onto a node: the scan reads the
# key, and cannot tell what the mapping it is written into becomes.
NOT_A_NODE_FIELD = {
    # The state of a peering, a gateway or a circuit, in a network leaf (ADR 0060).
    ("cloud_network_aws", "state"): "a network leaf",
    ("cloud_network_azure", "state"): "a network leaf",
    ("cloud_network_gcp", "state"): "a network leaf",
    ("cloud_network_oci", "state"): "a network leaf",
    # A route's priority, and the customer equipment a connection ends at.
    ("cloud_network_gcp", "priority"): "a route of a network leaf",
    ("cloud_network_oci", "cpe"): "the table of a network leaf's kinds",
    # The flat record a search result becomes: placement reads its state from
    # there and the node is built without it (ADR 0033).
    ("gcp", "state"): "the flat record of a resource",
    ("gcp_identity", "state"): "the flat record of a resource",
    # A parameter of the request that lists open alerts.
    ("github", "state"): "a request parameter",
    # Leaves of the cluster's one field and of what OpenShift adds to it, sent
    # under paths of their own (ADR 0052, ADR 0063).
    ("kubernetes_nodes", "cloud_provider"): "a leaf of the cluster's field",
    ("kubernetes_openshift", "version"): "a leaf of the platform's field",
}


def imported_connectors(tree: ast.Module) -> Set[str]:
    """The stems of the connector modules a module imports."""
    stems: Set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom) or not node.module:
            continue
        if node.module == "ardoq_sync.connectors":
            stems |= {alias.name for alias in node.names}
        elif node.module.startswith("ardoq_sync.connectors."):
            stems.add(node.module.rsplit(".", 1)[1])
    return stems


def literal_key(expr: Optional[ast.expr], module: object) -> Optional[str]:
    """The text of a key written as a literal, as a name the module holds or as
    a name of a module it imports; None for a key made at run time."""
    value: object = None
    if isinstance(expr, ast.Constant):
        value = expr.value
    elif isinstance(expr, ast.Name):
        value = getattr(module, expr.id, None)
    elif isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        value = getattr(getattr(module, expr.value.id, None), expr.attr, None)
    return value if isinstance(value, str) else None


def written_keys(stem: str, tree: ast.Module) -> Set[str]:
    """Every key a connector module assigns to in a mapping or gives a dict
    display, where the scan can read it."""
    module = importlib.import_module(f"ardoq_sync.connectors.{stem}")
    keys: Set[Optional[str]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store):
            keys.add(literal_key(node.slice, module))
        elif isinstance(node, ast.Dict):
            keys |= {literal_key(key, module) for key in node.keys}
    return {key for key in keys if key is not None}


class FieldWriters:
    """Each connector module with the sources it writes for: its own, or for a
    helper that names none, those of the connector modules that import it,
    through other helpers too."""

    def __init__(self) -> None:
        self.trees = {
            path.stem: ast.parse(path.read_text(encoding="utf-8"))
            for path in CONNECTORS.glob("*.py")
            if path.stem != "__init__"
        }
        self.own = {stem: source_names(stem, tree) for stem, tree in self.trees.items()}
        self._imports = {stem: imported_connectors(tree) for stem, tree in self.trees.items()}

    def importers(self, stem: str, seen: Optional[Set[str]] = None) -> Set[str]:
        """The sources of the connector modules that reach ``stem``."""
        if self.own[stem]:
            return set(self.own[stem])
        seen = set() if seen is None else seen
        if stem in seen:
            return set()
        seen.add(stem)
        sources: Set[str] = set()
        for other, imported in self._imports.items():
            if stem in imported:
                sources |= self.importers(other, seen)
        return sources

    def uncarried(self, carried: Dict[str, Tuple[str, ...]]) -> List[Tuple[str, str, List[str]]]:
        """(module, key, sources) for each default attribute a module writes
        whose field names none of them a carrier. A module with a source of its
        own writes for each; of a helper's importers one is enough, the scan
        cannot tell which of them takes the field."""
        found: List[Tuple[str, str, List[str]]] = []
        for stem, tree in sorted(self.trees.items()):
            own = set(self.own[stem])
            declared = FIELD_WRITERS_OF.get(stem)
            if declared and not own:
                own = {declared}
            sources = own or self.importers(stem)
            for key in sorted(written_keys(stem, tree) & set(DEFAULT_ATTRIBUTE_REGISTRY)):
                if (stem, key) in NOT_A_NODE_FIELD:
                    continue
                carriers = set(carried[DEFAULT_ATTRIBUTE_REGISTRY[key]])
                uncarried = bool(own - carriers) if own else not sources & carriers
                if uncarried:
                    found.append((stem, key, sorted(sources)))
        return found


def tag_writing_sources() -> Set[str]:
    """Each source a connector module writes a dog-tag for."""
    return connector_sources(lambda tree: bool(called_names(tree) & TAG_WRITERS), "a dog-tag")


# The extra field a connector puts a resource's free-form tags or labels under.
TAG_MAP_KEYS = frozenset({"tags", "labels"})


# A value that is a list of tag names, which flattening gives no keys to.
_TAG_LISTS = (ast.List, ast.ListComp, ast.Tuple, ast.Set)


def writes_tag_map(tree: ast.Module) -> bool:
    """Whether a module puts a map, not a list of names, under a tag key of a
    record: in a dict display or by assigning to the key."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict) and any(
            isinstance(key, ast.Constant)
            and key.value in TAG_MAP_KEYS
            and not isinstance(value, _TAG_LISTS)
            for key, value in zip(node.keys, node.values, strict=True)
        ):
            return True
        if (
            isinstance(node, ast.Assign)
            and not isinstance(node.value, _TAG_LISTS)
            and any(
                isinstance(target, ast.Subscript)
                and isinstance(target.slice, ast.Constant)
                and target.slice.value in TAG_MAP_KEYS
                for target in node.targets
            )
        ):
            return True
    return False


def passes_technologies(tree: ast.Module) -> bool:
    """Whether a module gives a node its declared technologies."""
    return any(
        isinstance(node, ast.keyword) and node.arg == "technologies" for node in ast.walk(tree)
    )


class ServiceNowProductsTest(unittest.TestCase):
    """What hardware, software and vulnerability response add (ADR 0032)."""

    TYPES = {
        "HardwareProductModel": ("Hardware Product Model", "Foundation"),
        "HardwareAsset": ("Hardware Asset", "Service Delivery"),
        "SoftwareEntitlement": ("Software Entitlement", "Build and Integration"),
        "SaaSSubscription": ("SaaS Subscription", "Build and Integration"),
        # The business architecture read's own records (ADR 0046).
        "ValueStream": ("Value Stream", "Design and Planning"),
        "ValueStreamStage": ("Value Stream Stage", "Design and Planning"),
    }

    def test_each_node_type_has_a_class_a_domain_and_a_default_type(self) -> None:
        for resource_type, (csdm_class, domain) in self.TYPES.items():
            with self.subTest(resource_type=resource_type):
                self.assertEqual(servicenow_csdm_class(resource_type), csdm_class)
                self.assertEqual(CSDM_CLASS_DOMAINS[csdm_class], domain)
                self.assertEqual(default_type("ServiceNow", resource_type, 2, None), csdm_class)

    def test_every_field_a_product_writes_has_a_default_and_an_owner(self) -> None:
        for name in (
            "serial_number",
            "fqdn",
            "ip_address",
            "asset_tag",
            "asset_lifecycle_state",
            "warranty_expiration_date",
            "lease_end_date",
            "model_number",
            "end_of_extended_support_date",
            "lifecycle_posture",
            "installed_software_count",
            "eol_software",
            "entitlement_id",
            "license_number",
            "license_metric",
            "license_cost",
            "purchase_date",
            "purchased_rights",
            "license_compliance_status",
            "unlicensed_installs",
            "true_up_cost",
            "reclamation_savings",
            "subscription_count",
            "shadow_ai_candidate",
            "vr_open_vit_count",
            "vr_critical_vit_count",
            "vr_high_vit_count",
            "vr_max_risk_score",
            "vr_overdue_sla_count",
            "vr_deferred_vit_count",
            "vr_expired_deferral_count",
            "vr_open_task_count",
            "vr_remediation_status",
            "vr_scanner_sources",
            "vr_exposure_posture",
        ):
            with self.subTest(name=name):
                self.assertIn(name, DEFAULT_ATTRIBUTE_REGISTRY)
                self.assertIn(name, default_registries.PRODUCT_ATTRIBUTES)

    def test_the_hardware_support_date_is_an_input_of_drift_and_no_ardoq_field(self) -> None:
        self.assertNotIn("hardware_end_of_support_date", DEFAULT_ATTRIBUTE_REGISTRY)
        self.assertNotIn("hardware_end_of_support_date", default_registries.PRODUCT_ATTRIBUTES)

    def test_an_owner_is_a_product_and_only_what_two_sources_give_has_two(self) -> None:
        products = set(feature_manifest.PRODUCTS)
        self.assertEqual(
            products,
            {
                "ham",
                "sam",
                "vr",
                "rotation",
                "cmdb",
                "business",
                "identity",
                "findings",
                "exposure",
                "scorecard",
                "data",
                "kubernetes",
                "vmware",
                "aws_identity",
                "gcp_identity",
                "oci_identity",
                "names",
                "network",
                "messaging",
                "openshift",
                "openshift_cluster_manager",
                "migrate",
                "migrate_dependencies",
                "design",
                "decisions",
                "merged_record",
            },
        )
        shared: Set[str] = set()
        for name, owners in default_registries.PRODUCT_ATTRIBUTES.items():
            self.assertTrue(owners and set(owners) <= products, name)
            self.assertIn(name, DEFAULT_ATTRIBUTE_REGISTRY)
            if len(owners) > 1:
                shared.add(name)
        # And what every identity source says alike is each one's (ADR 0054, ADR 0056).
        # A field one of them never writes is not that one's: IAM has no state
        # that switches an identity off.
        # Entra ID, Google Cloud (ADR 0055) and Oracle Cloud (ADR 0056) write it.
        both = set(SHARED_IDENTITY_FIELDS)
        # And what vCenter and Azure Migrate both report of a machine is each one's (ADR 0064).
        expected = {"end_of_extended_support_date", "lifecycle_posture", *both}
        self.assertEqual(shared, expected | set(SHARED_PLATFORM_FIELDS))
        self.assertEqual(
            default_registries.PRODUCT_ATTRIBUTES["identity_enabled"],
            ("identity", "gcp_identity", "oci_identity"),
        )
        for name in both - {"identity_enabled"}:
            self.assertEqual(
                default_registries.PRODUCT_ATTRIBUTES[name],
                ("identity", "aws_identity", "gcp_identity", "oci_identity"),
            )
        for name, owners in default_registries.PRODUCT_ATTRIBUTES.items():
            self.assertEqual(name.startswith("vr_"), owners == ("vr",), name)
        self.assertEqual(set(default_registries.PRODUCT_TYPE_NAMES), products)
        # The scorecards are a source of their own, not records of ServiceNow.
        self.assertEqual(
            default_registries.PRODUCT_TYPE_NAMES["scorecard"],
            ("Scorecard Set", "Application Scorecard", "Scorecard Finding"),
        )
        self.assertEqual(
            set(default_registries.PRODUCT_SOURCE_ATTRIBUTES["scorecard"]),
            set(SCORECARD_REGISTRY),
        )
        owned = [
            name
            for product, names in default_registries.PRODUCT_TYPE_NAMES.items()
            if product
            not in (default_registries.PRODUCT_FINDINGS, "exposure", "scorecard", "network")
            for name in names
        ]
        self.assertEqual(
            sorted(owned),
            sorted(
                [
                    *(csdm for csdm, _ in self.TYPES.values()),
                    *ENTRA_TYPE_NAMES,
                    *AWS_IAM_TYPE_NAMES,
                    *gcp_identity_names.GCP_IDENTITY_TYPE_NAMES,
                    *OCI_IDENTITY_TYPE_NAMES,
                    # The vendor and the discovered software title the name
                    # normalisation adds (ADR 0059).
                    "CMDB Vendor",
                    "Discovered Software",
                    # The four parts of a messaging service (ADR 0062).
                    *MESSAGING_COMPONENT_TYPES,
                    *OPENSHIFT_TYPE_NAMES,
                    *AZURE_MIGRATE_TYPE_NAMES,
                    "Design Consistency",
                    "Design Finding",
                    "Architecture Decision",
                ]
            ),
        )
        # The network model's types are named by its own catalogue (ADR 0060).
        self.assertEqual(
            default_registries.PRODUCT_TYPE_NAMES[default_registries.PRODUCT_NETWORK],
            tuple(NETWORK_COMPONENT_TYPES),
        )
        # A cloud's security findings are gated the same way (ADR 0048).
        self.assertEqual(
            default_registries.PRODUCT_TYPE_NAMES[default_registries.PRODUCT_FINDINGS],
            ("Security Finding",),
        )
        # The node that stands for the internet in a cloud tree is gated too (ADR 0049).
        self.assertEqual(default_registries.PRODUCT_TYPE_NAMES["exposure"], ("Internet",))

    def test_rotation_owns_eight_fields_and_no_survey_answer(self) -> None:
        # ADR 0033: the placement and rotation fields are gated by one product.
        owned = {
            name
            for name, owners in default_registries.PRODUCT_ATTRIBUTES.items()
            if owners == (default_registries.PRODUCT_ROTATION,)
        }
        self.assertEqual(
            owned,
            {*default_registries.PLACEMENT_ATTRIBUTES, *default_registries.ROTATION_POSTURE},
        )
        self.assertEqual(len(owned), 8)
        fields = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in owned}
        self.assertEqual(
            fields,
            {
                "Active_State",
                "Hosting_Site",
                "Hosting_Unit",
                "Active_Sites",
                "Active_Hosts",
                "Last_Rotation_At",
                "Rotation_Compliance_Status",
                "Days_Since_Last_Rotation",
            },
        )
        self.assertFalse(fields & set(SURVEY_ANSWER_FIELDS))
        self.assertIn("DR_Plan_Verified", SURVEY_ANSWER_FIELDS)
        self.assertNotIn("DR_Plan_Verified", DEFAULT_ATTRIBUTE_REGISTRY.values())
        self.assertLessEqual(
            set(default_registries.ROTATION_POSTURE),
            set(default_registries.POSTURE_STEP_ATTRIBUTES),
        )
        self.assertEqual(default_registries.PRODUCT_TYPE_NAMES["rotation"], ())

    def test_no_identifier_is_named_like_a_secret(self) -> None:
        # The log filter redacts a key named like a licence key.
        for name in DEFAULT_ATTRIBUTE_REGISTRY:
            self.assertNotIn("license_key", name.replace("-", "_").lower())
            self.assertNotIn("licensekey", name.lower())


class DogTaggedSourcesTest(unittest.TestCase):
    """The one table of tagged sources, which the blueprint and the posture step
    read, is derived from the connectors that write a tag."""

    def test_the_table_names_each_source_whose_connector_writes_a_tag(self) -> None:
        # A declared source writes a tag when a collection of its file names its tags.
        declared = {
            item.source
            for item in packaged_definitions()
            if any(collection.dog_tag_topics for collection in item.all_collections())
        }
        self.assertEqual(
            tag_writing_sources() | declared, set(CLOUD_TAGGED_SOURCES) | set(DOG_TAGGED_TYPES)
        )
        self.assertFalse(set(CLOUD_TAGGED_SOURCES) & set(DOG_TAGGED_TYPES))

    def test_each_judged_type_is_one_its_source_emits(self) -> None:
        emitted = {(source, resource_type) for source, resource_type, _, _ in CLOSED}
        for source, types in DOG_TAGGED_TYPES.items():
            for resource_type in types:
                with self.subTest(source=source, resource_type=resource_type):
                    self.assertIn((source, resource_type), emitted)

    def test_the_cloud_sources_are_the_providers_judged_by_depth(self) -> None:
        self.assertEqual(
            set(CLOUD_TAGGED_SOURCES), set(PROVIDER_SOURCES.values()) - {vmware.SOURCE_NAME}
        )

    def test_the_blueprint_asks_for_each_tag_field_its_sources_send(self) -> None:
        sources = field_sources()
        for name in ("Dog_Tag_APM", "Dog_Tag_TRMP"):
            self.assertEqual(set(sources[name]), set(CLOUD_TAGGED_SOURCES) | set(DOG_TAGGED_TYPES))
        judged = {source for source, types in DOG_TAGGED_TYPES.items() if types}
        self.assertEqual(set(sources["Dog_Tag_Status"]), set(CLOUD_TAGGED_SOURCES) | judged)
        self.assertNotIn("Lucidchart", sources["Dog_Tag_Status"])


# Any product: only the names of the fields a classified node is stamped with matter.
PRODUCT = TechnologyProduct("product-x", "X", "Vendor", "AWS", "Compute", "Container", "Container")


class FieldSourcesFollowTheEmittersTest(unittest.TestCase):
    """The sources the blueprint names for a field are the ones whose nodes can
    carry it, as the connectors and the enrichers write it: the mapper empties a
    default-only field on those sources' components alone (ADR 0031)."""

    def test_the_tag_mapped_sources_are_those_whose_connectors_write_a_tag_map(self) -> None:
        self.assertEqual(set(TAG_MAPPED_SOURCES), connector_sources(writes_tag_map, "a tag map"))

    def test_each_tag_carried_key_is_carried_by_every_tag_mapped_source(self) -> None:
        sources = field_sources()
        for key in TAG_CARRIED_KEYS:
            with self.subTest(key=key):
                field = DEFAULT_ATTRIBUTE_REGISTRY[key]
                self.assertLessEqual(set(TAG_MAPPED_SOURCES), set(sources[field]))

    def test_every_key_the_canonical_model_reads_from_a_tag_is_tag_carried(self) -> None:
        read = set(TBM_FIELDS) | {
            key.split(".", 1)[1] for key in COST_CENTER_KEYS if key.split(".", 1)[0] in TBM_CARRIERS
        }
        self.assertLessEqual(read & set(DEFAULT_ATTRIBUTE_REGISTRY), set(TAG_CARRIED_KEYS))

    def test_the_technologies_come_from_the_connectors_that_declare_them(self) -> None:
        self.assertEqual(
            set(field_sources()["Technologies"]),
            connector_sources(passes_technologies, "technologies"),
        )

    def test_the_product_fields_come_from_every_source_the_catalogue_classifies(self) -> None:
        classified = (
            {source for source, _ in NAMED_PRODUCTS}
            | set(OPEN_SOURCES)
            | {source for source, _ in AI_PRODUCTS}
            | {"ServiceNow"}
        ) - set(NON_PRODUCT_SOURCES)
        # The product reference names the product each of its nodes describes.
        declared = {"ArchitectureAsCode", "ServiceNow", "ProductReference"}
        for key in technology_fields(PRODUCT):
            with self.subTest(key=key):
                field = DEFAULT_ATTRIBUTE_REGISTRY[key]
                self.assertEqual(set(field_sources()[field]), classified | declared)

    def test_every_literal_field_a_connector_writes_names_its_source_a_carrier(self) -> None:
        # A source the field's row leaves out is asked for no such field by the
        # readiness check, and the sync never empties the field on its components.
        self.assertEqual(FieldWriters().uncarried(field_sources()), [])

    def test_the_scan_finds_a_field_whose_row_leaves_its_writer_out(self) -> None:
        carried = dict(field_sources())
        carried["Location"] = tuple(source for source in carried["Location"] if source != "AWS")
        self.assertEqual(FieldWriters().uncarried(carried), [("aws", "location", ["AWS"])])

    def test_the_scan_reads_keys_through_names_and_helpers(self) -> None:
        writers = FieldWriters()
        # A key held in a name of the module, and one in a dict display.
        self.assertIn("runs_as_identity", written_keys("aws", writers.trees["aws"]))
        self.assertIn(
            "identity_kind", written_keys("entra_identity", writers.trees["entra_identity"])
        )
        # A helper writes for the connectors that import it, by either form of import.
        self.assertEqual(writers.importers("entra_identity"), {"EntraID"})
        self.assertEqual(writers.importers("gcp_identity_facts"), {"GCP", "GCPIdentity"})
        self.assertEqual(writers.importers("cloud_network_oci_api"), {"OCI"})

    def test_every_excuse_of_the_scan_is_still_needed(self) -> None:
        writers = FieldWriters()
        for stem, source in FIELD_WRITERS_OF.items():
            with self.subTest(module=stem):
                self.assertEqual(writers.importers(stem), set())
                self.assertIn(source, SOURCE_NAMES)
        for stem, key in NOT_A_NODE_FIELD:
            with self.subTest(module=stem, key=key):
                self.assertIn(key, written_keys(stem, writers.trees[stem]))
                sources = writers.own[stem] or writers.importers(stem)
                carriers = set(field_sources()[DEFAULT_ATTRIBUTE_REGISTRY[key]])
                self.assertFalse(sources & carriers)


def context(type_name: str, type_id: str, names: List[str]) -> Dict[str, Any]:
    return {
        "customFields": [
            {"apiKey": name, "calculated": False, "readOnly": False} for name in names
        ],
        "componentTypes": [{"typeId": type_id, "name": type_name, "customFields": names}],
        "referenceTypes": [],
    }


class DefaultsInTheMapperTest(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = dict(DEFAULT_TYPE_REGISTRY)
        Config.ATTRIBUTE_REGISTRY = dict(DEFAULT_ATTRIBUTE_REGISTRY)
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset(DEFAULT_ATTRIBUTE_REGISTRY)
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-fallback"
        self.mapper = ArdoqModelMapper()
        self.mapper.set_metamodel(
            {
                "componentTypes": [
                    {"_id": "ct-general", "name": "General"},
                    {"_id": "ct-fallback", "name": "Fallback"},
                    {"_id": "ct-host", "name": "Host"},
                    {"_id": "ct-server", "name": "Server"},
                ]
            }
        )
        self.host = make_node(
            source="VMware",
            resource_type="VMwareESXiHost",
            depth=2,
            extra_fields={"vendor": "Dell", "environment": "prod", "notes": "x"},
        )

    def custom_fields(self) -> Dict[str, Any]:
        data: Dict[str, Any] = self.mapper.build_ops([self.host], "ws-1")[0]["data"]
        fields: Dict[str, Any] = data.get("customFields") or {}
        return fields

    def test_a_default_type_name_resolves_against_the_model(self) -> None:
        self.assertEqual(self.mapper.type_id_for(self.host), "ct-host")

    def test_a_published_type_wins_over_the_default(self) -> None:
        Config.TYPE_REGISTRY = {**DEFAULT_TYPE_REGISTRY, "VMware_VMwareESXiHost_2": "Server"}
        self.assertEqual(self.mapper.type_id_for(self.host), "ct-server")

    def test_a_default_name_the_model_lacks_falls_back_with_the_warning(self) -> None:
        cluster = make_node(source="VMware", resource_type="VMwareCluster", depth=1)
        with self.assertLogs("ardoq_sync.sync.mapper", "WARNING") as logs:
            self.assertEqual(self.mapper.type_id_for(cluster), "ct-fallback")
        self.assertIn("ARDOQ_FALLBACK_COMPONENT_TYPE_ID", logs.output[0])

    def test_a_default_field_is_sent_where_the_type_holds_it(self) -> None:
        self.mapper.set_workspace_fields(workspace_fields(context("Host", "ct-host", ["Vendor"])))
        fields = self.custom_fields()
        self.assertEqual(fields.get("Vendor"), "Dell")
        self.assertNotIn("Environment", fields)

    def test_every_default_is_withheld_while_the_fields_are_unknown(self) -> None:
        fields = self.custom_fields()
        self.assertNotIn("Vendor", fields)
        self.assertNotIn("Environment", fields)

    def test_the_withheld_defaults_are_counted_in_one_warning_per_workspace(self) -> None:
        second = make_node(
            node_id="host-2",
            source="VMware",
            resource_type="VMwareESXiHost",
            depth=2,
            extra_fields={"vendor": "HP"},
        )
        with self.assertLogs("ardoq_sync.sync.mapper", "WARNING") as logs:
            self.mapper.build_ops([self.host, second], "ws-1")
        warnings = [line for line in logs.output if "could not be read" in line]
        self.assertEqual(len(warnings), 1)
        self.assertIn("'ws-1'", warnings[0])
        withheld = [
            "Data_Quality_Score",
            "Data_Quality_Status",
            "Environment",
            "Missing_Required_Fields",
            "Vendor",
        ]
        self.assertIn(str(withheld), warnings[0])
        self.assertEqual(sorted(self.mapper._defaults_withheld), withheld)
        self.mapper.set_workspace_fields(
            workspace_fields(context("Host", "ct-host", ["Vendor", "Environment"]))
        )
        self.mapper.build_ops([self.host], "ws-1")
        self.assertEqual(self.mapper._defaults_withheld, set())

    def test_a_published_entry_is_sent_while_the_fields_are_unknown(self) -> None:
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset(DEFAULT_ATTRIBUTE_REGISTRY) - {"vendor"}
        self.assertEqual(self.custom_fields().get("Vendor"), "Dell")

    def test_no_registry_writes_a_survey_answer_field(self) -> None:
        Config.ATTRIBUTE_REGISTRY = {**DEFAULT_ATTRIBUTE_REGISTRY, "notes": "Architecture_Notes"}
        self.mapper.set_workspace_fields(
            workspace_fields(context("Host", "ct-host", ["Vendor", "Architecture_Notes"]))
        )
        with self.assertLogs("ardoq_sync.sync.mapper", "WARNING"):
            fields = self.custom_fields()
        self.assertNotIn("Architecture_Notes", fields)
        self.assertEqual(fields.get("Vendor"), "Dell")


class RotationFieldsFollowTheFlagTest(unittest.TestCase):
    ROTATION_FIELDS = {
        "Active_State",
        "Hosting_Site",
        "Hosting_Unit",
        "Active_Sites",
        "Active_Hosts",
        "Last_Rotation_At",
        "Rotation_Compliance_Status",
        "Days_Since_Last_Rotation",
    }

    def settings(self, published: Dict[str, Any]) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes(published)
        return EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)

    def flags(self, without: str = "") -> FakeFlags:
        """Every gated feature on, but for ``without``, and the flags that are no
        gated feature of their own but that one needs (``FLAG_NEEDS``)."""
        gated = {flag for flag, _ in GATED_DEFAULTS}
        on = gated - {without}
        needed = {FLAG_NEEDS[flag] for flag in on if flag in FLAG_NEEDS} - gated
        return FakeFlags(**{flag: True for flag in on | needed})

    def owned(self, settings: EngineSettings) -> Set[str]:
        sources = ("VMware", "AWS", "ServiceNow", "TerraformCloud", ARCHITECTURE)
        return ArdoqModelMapper.owned_fields(settings).union(
            *(ArdoqModelMapper.default_owned_fields(source, settings) for source in sources)
        )

    def test_the_eight_fields_are_the_rotation_products(self) -> None:
        rotation = {
            target
            for name, target in DEFAULT_ATTRIBUTE_REGISTRY.items()
            if default_registries.PRODUCT_ATTRIBUTES.get(name) == ("rotation",)
        }
        self.assertEqual(rotation, self.ROTATION_FIELDS)

    def test_with_the_flag_off_the_sync_neither_writes_nor_empties_them(self) -> None:
        full = self.settings({})
        self.assertTrue(self.ROTATION_FIELDS <= self.owned(full))
        off = ardoq_settings(self.flags(without=FF_FEATURE_SITE_ROTATION_ATTESTATION), full)
        self.assertEqual(self.owned(off) & self.ROTATION_FIELDS, set())
        self.assertEqual(set(off.attribute_registry.values()) & self.ROTATION_FIELDS, set())
        # Every other default is left as it was.
        self.assertEqual(self.owned(full) - self.owned(off), self.ROTATION_FIELDS)
        self.assertEqual(off.ardoq_batch_size, full.ardoq_batch_size)

    def test_with_the_entra_source_off_its_fields_are_none_of_the_syncs(self) -> None:
        # ADR 0047: a workspace's own Entra_* field is left alone until the
        # source is switched on.
        self.assertIn((FF_CONNECTOR_ENTRA_ID, ENTRA_ATTRIBUTES), GATED_DEFAULTS)
        fields = set(ENTRA_ATTRIBUTE_FIELDS.values())
        self.assertEqual(fields, ENTRA_FIELD_NAMES)
        full = self.settings({})

        def owned(settings: EngineSettings) -> Set[str]:
            mapper = ArdoqModelMapper
            return mapper.owned_fields(settings) | mapper.default_owned_fields("EntraID", settings)

        self.assertLessEqual(fields, owned(full))
        identity_sources = (
            FF_CONNECTOR_ENTRA_ID,
            FF_CONNECTOR_AWS_IAM,
            FF_CONNECTOR_GCP_IDENTITY,
            FF_CONNECTOR_OCI_IDENTITY,
        )
        others = {flag: True for flag, _ in GATED_DEFAULTS if flag not in identity_sources}
        off = ardoq_settings(FakeFlags(**others), full)
        self.assertEqual(owned(off) & fields, set())
        self.assertEqual(set(off.attribute_registry.values()) & fields, set())
        only_entra = ardoq_settings(FakeFlags(**others, **{FF_CONNECTOR_ENTRA_ID: True}), full)
        self.assertEqual(owned(only_entra) - owned(off), fields)
        oracle = set(OCI_IDENTITY_ATTRIBUTE_FIELDS.values())
        self.assertEqual(set(off.attribute_registry.values()) & oracle, set())
        self.assertIn((FF_CONNECTOR_OCI_IDENTITY, OCI_IDENTITY_ATTRIBUTES), GATED_DEFAULTS)
        self.assertEqual(owned(ardoq_settings(FakeFlags(), full)) & fields, set())
        on = ardoq_settings(FakeFlags(**{FF_CONNECTOR_ENTRA_ID: True}), full)
        self.assertLessEqual(fields, owned(on))
        # ADR 0054: what every identity source says alike stays the sync's while
        # another of them is on; only Entra ID's own fields are left alone.
        shared = set(SHARED_IDENTITY_FIELDS.values())
        self.assertLess(shared, fields)
        without_entra = ardoq_settings(self.flags(without=FF_CONNECTOR_ENTRA_ID), full)
        # The field AWS IAM never writes is Google Cloud's too (ADR 0055), so
        # it stays the sync's while that source is on, and not with AWS alone.
        self.assertEqual(set(without_entra.attribute_registry.values()) & fields, shared)
        only_aws = ardoq_settings(FakeFlags(**{FF_CONNECTOR_AWS_IAM: True}), full)
        self.assertEqual(
            set(only_aws.attribute_registry.values()) & fields, shared - {"Identity_Enabled"}
        )
        # A field an operator maps an attribute to by hand stays theirs.
        published = self.settings({"identity_ownership": "Identity_Owner_State"})
        kept = ardoq_settings(FakeFlags(), published)
        self.assertEqual(kept.attribute_registry.get("identity_ownership"), "Identity_Owner_State")
        self.assertIn("Identity_Owner_State", owned(kept))

    def test_with_the_aws_iam_source_off_its_fields_are_none_of_the_syncs(self) -> None:
        # ADR 0054: an AWS_IAM_* field, the Identity_* fields and Runs_As_Identity
        # are left alone until the source is switched on.
        self.assertIn((FF_CONNECTOR_AWS_IAM, AWS_IAM_ATTRIBUTES), GATED_DEFAULTS)
        self.assertEqual(set(AWS_IAM_ATTRIBUTES), {*AWS_IAM_ATTRIBUTE_FIELDS, *AWS_RUNS_AS_FIELDS})
        fields = {*AWS_IAM_ATTRIBUTE_FIELDS.values(), *AWS_RUNS_AS_FIELDS.values()}
        self.assertEqual(fields, AWS_IAM_FIELD_NAMES)
        # Every shared field but the one IAM never writes.
        self.assertNotIn("Identity_Enabled", fields)
        shared = set(SHARED_IDENTITY_FIELDS.values()) - {"Identity_Enabled"}
        self.assertLess(shared, fields)
        for name, field in {**AWS_IAM_ATTRIBUTE_FIELDS, **AWS_RUNS_AS_FIELDS}.items():
            self.assertEqual(DEFAULT_ATTRIBUTE_REGISTRY[name], field)

        def owned(settings: EngineSettings) -> Set[str]:
            mapper = ArdoqModelMapper
            return (
                mapper.owned_fields(settings)
                | mapper.default_owned_fields("AwsIam", settings)
                | mapper.default_owned_fields("AWS", settings)
            )

        full = self.settings({})
        self.assertLessEqual(fields, owned(full))
        # With Entra ID on, the shared fields stay; the rest go.
        off = ardoq_settings(self.flags(without=FF_CONNECTOR_AWS_IAM), full)
        self.assertEqual(set(off.attribute_registry.values()) & fields, shared)
        self.assertEqual(owned(full) - owned(off), fields - shared)
        # With no identity source on, none is the sync's.
        none = ardoq_settings(FakeFlags(), full)
        self.assertEqual(owned(none) & fields, set())
        self.assertEqual(set(none.attribute_registry.values()) & fields, set())
        on = ardoq_settings(FakeFlags(**{FF_CONNECTOR_AWS_IAM: True}), full)
        self.assertLessEqual(fields, owned(on))
        self.assertEqual(
            set(on.attribute_registry.values()) & set(ENTRA_ATTRIBUTE_FIELDS.values()), shared
        )

    def test_the_aws_iam_types_are_registered_and_none_is_judged_for_a_dog_tag(self) -> None:
        self.assertEqual(
            {key: name for key, name in DEFAULT_TYPE_REGISTRY.items() if key.startswith("AwsIam_")},
            {
                "AwsIam_AwsIamAccount_0": "Identity Tenant",
                "AwsIam_AwsIamRole_1": "IAM Role",
                "AwsIam_AwsIamUser_1": "IAM User",
            },
        )
        # A role AWS manages is not the account's to tag: ownership is a field, not a rule.
        self.assertEqual(default_registries.DOG_TAGGED_TYPES["AwsIam"], frozenset())

    def test_with_the_google_identity_source_off_its_fields_are_none_of_the_syncs(self) -> None:
        # ADR 0055: a workspace's own GCP_* field is left alone until the source
        # is on, and a field shared with Entra ID until either is.
        self.assertIn((FF_CONNECTOR_GCP_IDENTITY, GCP_IDENTITY_ATTRIBUTES), GATED_DEFAULTS)
        own = set(GCP_IDENTITY_ATTRIBUTE_FIELDS.values())
        self.assertEqual(own, GCP_IDENTITY_FIELD_NAMES)
        shared = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in SHARED_IDENTITY_ATTRIBUTES}
        full = self.settings({})

        def owned(settings: EngineSettings) -> Set[str]:
            mapper = ArdoqModelMapper
            return mapper.owned_fields(settings).union(
                *(
                    mapper.default_owned_fields(source, settings)
                    for source in ("GCPIdentity", "GCP")
                )
            )

        self.assertLessEqual(own | shared, owned(full))
        off = ardoq_settings(self.flags(without=FF_CONNECTOR_GCP_IDENTITY), full)
        self.assertEqual(owned(full) - owned(off), own)
        self.assertEqual(set(off.attribute_registry.values()) & own, set())
        nothing_on = ardoq_settings(FakeFlags(), full)
        self.assertEqual(owned(nothing_on) & (own | shared), set())
        on = ardoq_settings(FakeFlags(**{FF_CONNECTOR_GCP_IDENTITY: True}), full)
        self.assertLessEqual(own | shared, owned(on))
        entra_only = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in ENTRA_ATTRIBUTES} - shared
        self.assertEqual(owned(on) & entra_only, set())
        # A field an operator maps an attribute to by hand stays theirs.
        published = self.settings({"gcp_default_account": "Default_Account_State"})
        kept = ardoq_settings(FakeFlags(), published)
        self.assertEqual(
            kept.attribute_registry.get("gcp_default_account"), "Default_Account_State"
        )
        self.assertIn("Default_Account_State", owned(kept))

    def test_with_the_flag_on_the_settings_are_unchanged(self) -> None:
        full = self.settings({})
        self.assertIs(ardoq_settings(self.flags(), full), full)

    def test_every_gated_feature_keeps_its_fields_out_while_its_flag_is_off(self) -> None:
        full = self.settings({})
        seen: Set[str] = set()
        for flag, attributes in GATED_DEFAULTS:
            with self.subTest(flag=flag):
                self.assertTrue(attributes)
                seen.update(attributes)
                # A flag another needs switches that one's fields off with its own.
                group = {flag, *(key for key, needed in FLAG_NEEDS.items() if needed == flag)}
                others = {a for other, row in GATED_DEFAULTS if other not in group for a in row}
                own = {a for other, row in GATED_DEFAULTS if other in group for a in row} - others
                fields = {DEFAULT_ATTRIBUTE_REGISTRY[attribute] for attribute in own}
                off = ardoq_settings(self.flags(without=flag), full)
                self.assertEqual(self.owned(full) - self.owned(off), fields & self.owned(full))
                self.assertEqual(set(off.attribute_registry.values()) & fields, set())
                self.assertEqual(withheld_attributes(self.flags(without=flag)), frozenset(own))
        self.assertEqual(withheld_attributes(self.flags()), frozenset())
        self.assertEqual(withheld_attributes(FakeFlags()), frozenset(seen))

    def test_the_business_architecture_fields_are_left_alone_while_its_flag_is_off(self) -> None:
        # ADR 0046: a workspace that keeps a field of one of these names by hand
        # is not emptied by a sync that does not read the business architecture.
        full = self.settings({})
        fields = {
            DEFAULT_ATTRIBUTE_REGISTRY[name]
            for name in default_registries.BUSINESS_ARCHITECTURE_ATTRIBUTES
        }
        self.assertEqual(fields, BUSINESS_FIELD_NAMES)
        self.assertTrue(fields <= self.owned(full))
        off = ardoq_settings(self.flags(without=FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE), full)
        self.assertEqual(self.owned(off) & fields, set())
        self.assertEqual(self.owned(full) - self.owned(off), fields)
        self.assertEqual(set(off.attribute_registry.values()) & fields, set())
        self.assertIs(ardoq_settings(self.flags(), full), full)

    def test_network_exposure_off_leaves_its_eight_fields_alone(self) -> None:
        # ADR 0049: a workspace that keeps a field of one of these names by hand
        # keeps its values while the flag is off.
        exposure = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in NETWORK_EXPOSURE_ATTRIBUTES}
        self.assertEqual(len(exposure), 8)
        self.assertIn("Exposure_Application_Criticality", exposure)

        def owned(settings: EngineSettings) -> Set[str]:
            fields: Set[str] = set()
            for source in NETWORK_EXPOSURE_SOURCES:
                fields |= ArdoqModelMapper.default_owned_fields(source, settings)
            return fields

        full = self.settings({})
        for source in NETWORK_EXPOSURE_SOURCES:
            with self.subTest(source=source):
                self.assertLessEqual(exposure, ArdoqModelMapper.default_owned_fields(source, full))
        off = ardoq_settings(self.flags(without=FF_FEATURE_NETWORK_EXPOSURE), full)
        self.assertEqual(owned(full) - owned(off), exposure)
        self.assertEqual(set(off.attribute_registry.values()) & exposure, set())
        self.assertEqual(self.owned(full) - self.owned(off), exposure & self.owned(full))
        on = ardoq_settings(FakeFlags(**{FF_FEATURE_NETWORK_EXPOSURE: True}), full)
        self.assertLessEqual(exposure, owned(on))

    def test_a_shared_attribute_stays_a_default_while_either_feature_is_on(self) -> None:
        rows = (("feature.one.enabled", ("shared", "one")), ("feature.two.enabled", ("shared",)))
        with patch("ardoq_sync.sync.gated_defaults.GATED_DEFAULTS", rows):
            one_on = withheld_attributes(FakeFlags(**{"feature.one.enabled": True}))
            two_on = withheld_attributes(FakeFlags(**{"feature.two.enabled": True}))
            neither = withheld_attributes(FakeFlags())
        self.assertEqual(one_on, frozenset())
        self.assertEqual(two_on, frozenset({"one"}))
        self.assertEqual(neither, frozenset({"shared", "one"}))

    def test_a_published_mapping_stays_the_operators(self) -> None:
        published = self.settings({"hosting_site": "Data_Centre"})
        off = ardoq_settings(FakeFlags(), published)
        self.assertEqual(off.attribute_registry.get("hosting_site"), "Data_Centre")
        self.assertIn("Data_Centre", self.owned(off))
        self.assertNotIn("active_state", off.attribute_registry)


if __name__ == "__main__":
    unittest.main()
