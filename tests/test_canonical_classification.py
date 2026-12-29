"""Entity classes of cleansed records."""

import json
import sqlite3
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, cast

from _fakewarehouse import connect, eval_cleansed_sql, for_duckdb

from ardoq_sync import registries
from ardoq_sync.architecture.c4 import ELEMENT_ID_PATTERN
from ardoq_sync.architecture_findings import (
    EVALUATION_TYPE,
    FINDING_ID_PREFIX,
    evaluation_id,
)
from ardoq_sync.architecture_findings import FINDING_TYPE as ARCHITECTURE_FINDING_TYPE
from ardoq_sync.canonical import classification as classes
from ardoq_sync.canonical import identity_resolution
from ardoq_sync.canonical.bronze_silver import prepare_batch
from ardoq_sync.canonical.csdm import DIAGRAM_CLASSES, ENTITY_CLASS_CSDM, csdm_class_sql
from ardoq_sync.canonical.identity_resolution import (
    GITHUB_REPOSITORY_PREFIX,
    IRIUSRISK_COMPONENT_PREFIX,
    IRIUSRISK_PROJECT_PREFIX,
    KEYS_REFRESH,
)
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS
from ardoq_sync.connectors import jira
from ardoq_sync.connectors.architecture_as_code import (
    NODE_ID_PREFIX,
    RISK_REGISTER_NODE_ID,
    component_node_id,
)
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.lucid_design_attributes import KIND_FIELD
from ardoq_sync.models import (
    PATTERN_BUILDING_BLOCK_TYPE,
    PATTERN_NODE_ID_PREFIX,
    PATTERN_TYPE,
    RISK_REGISTER_TYPE,
    RISK_TYPE,
    TECHNOLOGY_CATALOGUE_TYPE,
    TECHNOLOGY_NODE_ID_PREFIX,
    TECHNOLOGY_STANDARD_TYPE,
    ResourceNode,
    pattern_node_id,
    technology_node_id,
)
from ardoq_sync.security_findings.catalog import FINDING_TYPE
from ardoq_sync.utils.json_types import is_json_object

RUN = "20261120T120000Z-0123abcd"
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)


def cleansed(source: str, *records: object) -> List[Dict[str, Any]]:
    """Records as Task 1 cleanses them, so the classes are decided from real rows."""
    batch = prepare_batch(source, RUN, records, NOW)
    try:
        assert not batch.quarantine, list(batch.quarantine)
        return list(batch.clean)
    finally:
        batch.close()


def node(
    source: str, node_id: str, depth: int, resource_type: str = "", c4_level: Optional[str] = None
) -> ResourceNode:
    return ResourceNode(
        id=node_id,
        name=node_id,
        depth=depth,
        source=source,
        resource_type=resource_type,
        c4_level=c4_level,
    )


# (source, records, expected class of each)
CASES: List[Tuple[str, List[object], List[str]]] = [
    (
        "Azure",
        [
            node("Azure", "sub", 0),
            node("Azure", "rg", 1),
            node("Azure", "vm", 2),
            node("Azure", "disk", 3),
            # What Defender for Cloud says of the machine is no resource (ADR 0048).
            node("Azure", "vm#finding-0123456789ab", 3, FINDING_TYPE),
        ],
        [
            classes.CLOUD_ACCOUNT,
            classes.CLOUD_GROUPING,
            classes.CLOUD_RESOURCE,
            classes.CLOUD_RESOURCE,
            classes.SECURITY_FINDING,
        ],
    ),
    (
        "AWS",
        [
            node("AWS", "acct", 0),
            node("AWS", "aws#db", 2, "AWS-RDS-DBInstance"),
            node("AWS", "aws#db#finding-0123456789ab", 3, FINDING_TYPE),
        ],
        [classes.CLOUD_ACCOUNT, classes.CLOUD_RESOURCE, classes.SECURITY_FINDING],
    ),
    (
        "GCP",
        [node("GCP", "gcp#bucket", 2), node("GCP", "gcp#bucket#finding-01", 3, FINDING_TYPE)],
        [classes.CLOUD_RESOURCE, classes.SECURITY_FINDING],
    ),
    (
        "OCI",
        [node("OCI", "oci#bucket", 2), node("OCI", "oci#bucket#finding-01", 3, FINDING_TYPE)],
        [classes.CLOUD_RESOURCE, classes.SECURITY_FINDING],
    ),
    (
        # VMware has no findings service read: its deepest records stay resources.
        "VMware",
        [node("VMware", "vm-1", 2), node("VMware", "vm-1#finding-01", 3, FINDING_TYPE)],
        [classes.CLOUD_RESOURCE, classes.CLOUD_RESOURCE],
    ),
    (
        "ArchitectureAsCode",
        [
            node("ArchitectureAsCode", RISK_REGISTER_NODE_ID, 0, RISK_REGISTER_TYPE),
            node("ArchitectureAsCode", f"{NODE_ID_PREFIX}risk-R1", 1, RISK_TYPE),
            node("ArchitectureAsCode", pattern_node_id("PAT-WEB"), 0, PATTERN_TYPE),
            node(
                "ArchitectureAsCode",
                pattern_node_id("PAT-WEB", "frontend"),
                1,
                PATTERN_BUILDING_BLOCK_TYPE,
            ),
            node("ArchitectureAsCode", technology_node_id(), 0, TECHNOLOGY_CATALOGUE_TYPE),
            node("ArchitectureAsCode", technology_node_id("Redis"), 1, TECHNOLOGY_STANDARD_TYPE),
            node("ArchitectureAsCode", component_node_id("shop"), 0, "System", "Context"),
            node("ArchitectureAsCode", component_node_id("shopper"), 0, "Person", "Context"),
            node("ArchitectureAsCode", component_node_id("api"), 1, "Service", "Container"),
            node("ArchitectureAsCode", component_node_id("prod"), 0, "Env", "DeploymentNode"),
            # An element whose own ID starts like a risk is still an element.
            node("ArchitectureAsCode", component_node_id("risk-engine"), 1, "Service", "Component"),
            node("ArchitectureAsCode", component_node_id("note"), 1, "Note"),
        ],
        [
            classes.RISK,
            classes.RISK,
            classes.REFERENCE_PATTERN,
            classes.REFERENCE_PATTERN,
            classes.TECHNOLOGY_STANDARD,
            classes.TECHNOLOGY_STANDARD,
            classes.SOFTWARE_SYSTEM,
            classes.PERSON,
            classes.CONTAINER,
            classes.DEPLOYMENT_NODE,
            classes.COMPONENT,
            classes.OTHER,
        ],
    ),
    (
        "GitHub",
        [
            node("GitHub", "github-org-acme", 0),
            node("GitHub", f"{GITHUB_REPOSITORY_PREFIX}acme/payments", 1),
            node("GitHub", "github-user-octocat", 2),
        ],
        [classes.OTHER, classes.REPOSITORY, classes.OTHER],
    ),
    (
        "Collibra",
        [
            node("Collibra", "collibra-community-1", 0, "CollibraCommunity"),
            node("Collibra", "collibra-domain-1", 1, "CollibraDomain"),
            node("Collibra", "collibra-asset-1", 0, "System"),
        ],
        [classes.DATA_DOMAIN, classes.DATA_DOMAIN, classes.DATA_ASSET],
    ),
    (
        "IriusRisk",
        [
            node("IriusRisk", f"{IRIUSRISK_PROJECT_PREFIX}pay", 0),
            node("IriusRisk", f"{IRIUSRISK_COMPONENT_PREFIX}api", 1),
            node("IriusRisk", "iriusrisk-threat-1", 2),
        ],
        [classes.THREAT_MODEL, classes.THREAT_MODEL_COMPONENT, classes.THREAT_MODEL_ITEM],
    ),
    ("IriusRiskLibrary", [node("IriusRiskLibrary", "library-1", 0)], [classes.KNOWLEDGE_BASE]),
    ("IBM_ACE", [node("IBM_ACE", "flow-1", 1)], [classes.INTEGRATION]),
    ("IBM_B2BI", [node("IBM_B2BI", "partner-1", 1)], [classes.INTEGRATION]),
    (
        "Ansible",
        [
            node("Ansible", "ansible-awx-inventory", 0),
            node("Ansible", "ansible-awx-inventory#prod", 1),
            node("Ansible", "ansible-awx-inventory#prod#web1", 2, "AWXHost"),
            node("Ansible", "ansible-awx-inventory#prod#template-1", 2, "AWXJobTemplate"),
        ],
        [
            classes.INFRASTRUCTURE_GROUPING,
            classes.INFRASTRUCTURE_GROUPING,
            classes.INFRASTRUCTURE_NODE,
            classes.OTHER,
        ],
    ),
    ("Entrio", [{"id": "e-1", "name": "Acme", "type": "vendor"}], [classes.ORGANIZATION]),
    (
        "Lucidchart",
        [
            node("Lucidchart", "lucidchart-doc-d", 0, "LucidchartDocument"),
            node("Lucidchart", "lucidchart-page-d-p", 1, "LucidchartPage"),
            node("Lucidchart", "lucidchart-shape-d-p-a", 2, "LucidchartShape", "Context"),
            node("Lucidchart", "lucidchart-shape-d-p-b", 3, "LucidchartShape", "Container"),
            node("Lucidchart", "lucidchart-shape-d-p-c", 4, "LucidchartShape", "DeploymentNode"),
            node("Lucidchart", "lucidchart-shape-d-p-d", 2, "LucidchartShape"),
            node("Lucidchart", "lucidchart-group-d-p-g", 2, "LucidchartGroup"),
        ],
        [
            classes.DIAGRAM,
            classes.DIAGRAM_PAGE,
            classes.SOFTWARE_SYSTEM,
            classes.CONTAINER,
            classes.DEPLOYMENT_NODE,
            classes.DIAGRAM_ELEMENT,
            classes.DIAGRAM_ELEMENT,
        ],
    ),
    (
        "Jira",
        [
            node("Jira", "jira-site-acme.atlassian.net", 0, "JiraSite"),
            node("Jira", "jira-project-acme.atlassian.net-PAY", 1, "JiraProject"),
            node("Jira", "jira-epic-acme.atlassian.net-PAY-1", 2, "JiraEpic"),
        ],
        [classes.DELIVERY_TOOL, classes.DELIVERY_PROJECT, classes.DELIVERY_EPIC],
    ),
    (
        "Databricks",
        [
            node("Databricks", "databricks-dbc-1.cloud.databricks.com", 0, "DatabricksWorkspace"),
            node("Databricks", "databricks-dbc-1-catalog-main", 1, "DatabricksCatalog"),
            node("Databricks", "databricks-dbc-1-group-jobs", 1, "DatabricksResourceGroup"),
            node("Databricks", "databricks-dbc-1-schema-main.sales", 2, "DatabricksSchema"),
            node("Databricks", "databricks-dbc-1-jobs-7", 2, "DatabricksJob"),
            node("Databricks", "databricks-dbc-1-endpoints-rank", 2, "DatabricksServingEndpoint"),
        ],
        [
            classes.CLOUD_ACCOUNT,
            classes.CLOUD_GROUPING,
            classes.CLOUD_GROUPING,
            classes.DATA_ASSET,
            classes.CLOUD_RESOURCE,
            classes.CLOUD_RESOURCE,
        ],
    ),
    (
        "Kubernetes",
        [
            node("Kubernetes", "kubernetes-prod", 0, "KubernetesCluster"),
            node("Kubernetes", "kubernetes-prod-ns-shop", 1, "KubernetesNamespace"),
            node("Kubernetes", "kubernetes-prod-deployment-shop/web", 2, "KubernetesDeployment"),
            node("Kubernetes", "kubernetes-prod-service-shop/web", 2, "KubernetesService"),
        ],
        [
            classes.CLOUD_ACCOUNT,
            classes.CLOUD_GROUPING,
            classes.CLOUD_RESOURCE,
            classes.CLOUD_RESOURCE,
        ],
    ),
]


def expected_classes(records: List[object], expected: List[str]) -> Dict[str, str]:
    ids = [
        r.id if isinstance(r, ResourceNode) else str(cast(Dict[str, Any], r)["id"]) for r in records
    ]
    return dict(zip(ids, expected, strict=True))


def sqlite_classes(token: str, rows: List[Dict[str, Any]]) -> Dict[str, str]:
    """``class_sql`` run by SQLite over the cleansed rows, by record ID."""
    db = sqlite3.connect(":memory:")

    def get_json_object(document: Optional[str], path: str) -> Optional[str]:
        value: Any = json.loads(document) if document else None
        for key in path[2:].split("."):
            value = value.get(key) if is_json_object(value) else None
        return None if value is None else (value if isinstance(value, str) else json.dumps(value))

    def left(text: Optional[str], length: int) -> Optional[str]:
        return None if text is None else text[:length]

    db.create_function("get_json_object", 2, get_json_object)
    db.create_function("left", 2, left)
    db.execute("CREATE TABLE r (source_record_id, entity_type, c4_level, attributes_json)")
    db.executemany(
        "INSERT INTO r VALUES (?, ?, ?, ?)",
        [
            (row["source_record_id"], row["entity_type"], row["c4_level"], row["attributes_json"])
            for row in rows
        ],
    )
    # SQLite has no try_cast; its CAST is as lenient for the depths used here.
    sql = classes.class_sql(token).replace("try_cast(", "CAST(")
    found = {
        record_id: value
        for (record_id, value) in db.execute(f"SELECT source_record_id, {sql} FROM r")  # noqa: S608
    }
    db.close()
    return found


class TestEntityClasses(unittest.TestCase):
    def test_each_connectors_records_get_their_class(self) -> None:
        for source, records, expected in CASES:
            token = SOURCE_TABLE_TOKENS[source]
            rows = cleansed(source, *records)
            evaluated = eval_cleansed_sql(classes.class_sql(token), rows)
            with self.subTest(source=source):
                self.assertEqual(
                    {
                        row["source_record_id"]: cls
                        for row, cls in zip(rows, evaluated, strict=True)
                    },
                    expected_classes(records, expected),
                )

    def test_the_sql_gives_the_same_class_in_sqlite_and_duckdb(self) -> None:
        for source, records, expected in CASES:
            token = SOURCE_TABLE_TOKENS[source]
            with self.subTest(source=source):
                self.assertEqual(
                    sqlite_classes(token, cleansed(source, *records)),
                    expected_classes(records, expected),
                )

    def test_the_prefixes_are_the_connectors_own(self) -> None:
        self.assertEqual(classes.ARCHITECTURE_RISK_PREFIX, f"{NODE_ID_PREFIX}risk")
        self.assertTrue(RISK_REGISTER_NODE_ID.startswith(classes.ARCHITECTURE_RISK_PREFIX))
        self.assertEqual(classes.ARCHITECTURE_PATTERN_PREFIX, PATTERN_NODE_ID_PREFIX)
        self.assertEqual(classes.ARCHITECTURE_TECHNOLOGY_PREFIX, TECHNOLOGY_NODE_ID_PREFIX)
        self.assertEqual(classes.GITHUB_REPOSITORY_PREFIX, GITHUB_REPOSITORY_PREFIX)
        self.assertEqual(classes.IRIUSRISK_PROJECT_PREFIX, IRIUSRISK_PROJECT_PREFIX)
        self.assertEqual(classes.IRIUSRISK_COMPONENT_PREFIX, IRIUSRISK_COMPONENT_PREFIX)
        self.assertEqual(classes.JIRA_PROJECT_PREFIX, jira.PROJECT_ID_PREFIX)
        self.assertEqual(classes.JIRA_EPIC_PREFIX, jira.EPIC_ID_PREFIX)

    def test_every_source_has_a_class_for_every_record(self) -> None:
        for token in SOURCE_TABLE_TOKENS.values():
            with self.subTest(token=token):
                self.assertTrue(classes.class_sql(token))
        with self.assertRaises(ValueError):
            classes.rules_of("trello")


class TestAssetClasses(unittest.TestCase):
    """The records of hardware and software asset management (ADR 0032)."""

    RECORDS = (
        ("HardwareProductModel", classes.HARDWARE_PRODUCT_MODEL, "Hardware Product Model"),
        ("HardwareAsset", classes.HARDWARE_ASSET, "Hardware Asset"),
        ("SoftwareEntitlement", classes.SOFTWARE_ENTITLEMENT, "Software Entitlement"),
        ("SaaSSubscription", classes.SAAS_SUBSCRIPTION, "SaaS Subscription"),
        # The business architecture records (ADR 0046).
        ("ValueStream", classes.VALUE_STREAM, "Value Stream"),
        ("ValueStreamStage", classes.VALUE_STREAM_STAGE, "Value Stream Stage"),
        ("cmdb_ci_business_capability", classes.BUSINESS_CAPABILITY, "Business Capability"),
        ("cmdb_ci_esx_server", classes.INFRASTRUCTURE_NODE, "Infrastructure CI"),
        ("cmdb_ci_rack", classes.INFRASTRUCTURE_NODE, "Infrastructure CI"),
        ("cmdb_ci_chassis_server", classes.INFRASTRUCTURE_NODE, "Infrastructure CI"),
    )

    def test_each_record_has_its_entity_class_and_its_csdm_class(self) -> None:
        records: List[object] = [
            node("ServiceNow", f"servicenow-{n}", 2, resource_type)
            for n, (resource_type, _, _) in enumerate(self.RECORDS)
        ]
        rows = cleansed("ServiceNow", *records)
        found = eval_cleansed_sql(classes.class_sql("servicenow"), rows)
        by_id = {row["source_record_id"]: cls for row, cls in zip(rows, found, strict=True)}
        for n, (resource_type, entity_class, csdm_class) in enumerate(self.RECORDS):
            with self.subTest(resource_type=resource_type):
                self.assertEqual(by_id[f"servicenow-{n}"], entity_class)
                self.assertEqual(ENTITY_CLASS_CSDM[entity_class], csdm_class)


class TestDiagramClasses(unittest.TestCase):
    def test_diagram_classes_have_no_csdm_class_and_c4_shapes_do(self) -> None:
        self.assertEqual(sorted(DIAGRAM_CLASSES & set(ENTITY_CLASS_CSDM)), [])
        rows = cleansed(
            "Lucidchart",
            node("Lucidchart", "lucidchart-doc-d", 0, "LucidchartDocument"),
            node("Lucidchart", "lucidchart-shape-d-p-a", 2, "LucidchartShape", "Container"),
            node("Lucidchart", "lucidchart-shape-d-p-b", 2, "LucidchartShape"),
        )
        evaluated = eval_cleansed_sql(csdm_class_sql("lucidchart"), rows)
        found = {row["source_record_id"]: cls for row, cls in zip(rows, evaluated, strict=True)}
        self.assertEqual(
            found,
            {
                "lucidchart-doc-d": None,
                "lucidchart-shape-d-p-a": ENTITY_CLASS_CSDM[classes.CONTAINER],
                "lucidchart-shape-d-p-b": None,
            },
        )

    def test_a_person_drawn_at_the_level_of_the_systems_is_no_system(self) -> None:
        shapes = [
            node("Lucidchart", f"lucidchart-shape-d-p-{name}", 2, "LucidDesignContext", "Context")
            for name in ("person", "system")
        ]
        for shape, kind in zip(shapes, ("person", "system"), strict=True):
            shape.extra_fields[KIND_FIELD] = kind
        rows = cleansed("Lucidchart", *shapes)
        self.assertEqual(
            eval_cleansed_sql(classes.class_sql("lucidchart"), rows),
            [classes.PERSON, classes.SOFTWARE_SYSTEM],
        )
        self.assertEqual(
            eval_cleansed_sql(csdm_class_sql("lucidchart"), rows), [None, BUSINESS_APPLICATION]
        )

    def test_a_drawing_is_never_matched_to_the_estate(self) -> None:
        # No class of its records is filtered: the whole source is left out, so a
        # shape that carries an application's dog-tag never joins that application.
        self.assertFalse(classes.has_unmatched_classes("lucidchart"))
        self.assertEqual(classes.DRAWING_TOKENS, ("lucidchart",))
        self.assertIn("lucidchart", identity_resolution._UNMATCHED_SOURCES)
        self.assertNotIn("lucidchart", identity_resolution._MATCHED_TOKENS)
        self.assertIn(":clean_servicenow)", KEYS_REFRESH)
        self.assertNotIn(":clean_lucidchart)", KEYS_REFRESH)

    def test_a_drawing_s_entities_are_typed_and_classed_by_it_alone(self) -> None:
        for attribute in ("entity_type", "csdm_class", "canonical_name", "c4_level"):
            with self.subTest(attribute=attribute):
                self.assertEqual(registries._SURVIVORSHIP_DEFAULTS[attribute][-1], "Lucidchart")

    def test_the_estate_predicate_leaves_out_an_entity_of_a_drawing_alone(self) -> None:
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)

        def size(value: str) -> int:
            return len(json.loads(value))

        def array_contains(value: str, item: str) -> bool:
            return item in json.loads(value)

        connection.create_function("size", 1, size)
        connection.create_function("array_contains", 2, array_contains)
        rows = {
            name: connection.execute(
                f"SELECT {classes.not_a_drawing_sql('?')}",  # noqa: S608
                (json.dumps(sources),) * 2,
            ).fetchone()[0]
            for name, sources in (
                ("drawing", ["Lucidchart"]),
                ("estate", ["ServiceNow"]),
                ("both", ["Lucidchart", "ServiceNow"]),
            )
        }
        self.assertEqual(rows, {"drawing": 0, "estate": 1, "both": 1})

    def test_estate_entity_sql_excludes_drawings_library_and_unmerged_aac_metadata(self) -> None:
        conn = connect()
        self.addCleanup(conn.close)
        conn.execute(
            "CREATE TABLE e (id VARCHAR, contributing_sources VARCHAR[], "
            "c4_level VARCHAR, entity_type VARCHAR)"
        )
        conn.executemany(
            "INSERT INTO e VALUES (?, ?, ?, ?)",
            [
                ("app", ["ServiceNow"], None, "businessapplication"),
                ("c4-container", ["ArchitectureAsCode"], "Container", "service"),
                ("drawing", ["Lucidchart"], None, "lucidchartshape"),
                ("library", ["IriusRiskLibrary"], None, "threat"),
                ("epic", ["Jira"], None, "jiraepic"),
                ("risk-reg", ["ArchitectureAsCode"], None, "risk register"),
                ("risk", ["ArchitectureAsCode"], None, "risk"),
                ("pattern", ["ArchitectureAsCode"], None, "reference pattern"),
                ("block", ["ArchitectureAsCode"], None, "pattern building block"),
                ("catalogue", ["ArchitectureAsCode"], None, "technology catalogue"),
                ("unmerged-std", ["ArchitectureAsCode"], None, "technology standard"),
                ("merged-std", ["ArchitectureAsCode", "ServiceNow"], None, "technologyproduct"),
                # A cloud's finding is no asset of the estate (ADR 0048).
                ("finding", ["AWS"], None, "securityfinding"),
                # Nor is what the policy engine or the drift comparison found (ADR 0079).
                ("evaluation", ["ArchitectureAsCode"], None, "architecture evaluation"),
                ("drift", ["ArchitectureAsCode"], None, "architecture finding"),
                # Nor is a decision about it (ADR 0084).
                ("decision", ["ServiceNow"], None, "architecturedecision"),
                ("design-decision", ["ArchitectureAsCode"], None, "architecture decision record"),
                # Nor is how an application scored (ADR 0090): by its source, whatever
                # the type says, and by its type, whatever the source.
                ("card", ["ArchitectureScorecard"], None, None),
                *((f"card-{kind}", ["AWS"], None, kind) for kind in classes.SCORECARD_TYPES),
                ("bucket", ["AWS"], None, "aws-s3-bucket"),
            ],
        )
        kept = [
            r[0]
            for r in conn.execute(
                for_duckdb(
                    f"SELECT id FROM e WHERE {classes.estate_entity_sql()} ORDER BY id"  # noqa: S608
                )
            ).fetchall()
        ]
        self.assertEqual(kept, ["app", "bucket", "c4-container", "merged-std"])


class TestUnmatchedClasses(unittest.TestCase):
    def test_only_sources_that_publish_such_records_are_filtered(self) -> None:
        filtered = {t for t in SOURCE_TABLE_TOKENS.values() if classes.has_unmatched_classes(t)}
        clouds = {"aws", "azure", "gcp", "oci"}
        self.assertEqual(
            filtered,
            {
                "architectureascode",
                "architecturescorecard",
                "iriusrisklibrary",
                "servicenow",
                *clouds,
            },
        )
        self.assertIsNone(classes.matchable_sql("vmware"))

    def test_a_security_finding_is_never_matched_and_never_survives_into_an_asset(self) -> None:
        # A finding travels in its cloud's tree (ADR 0048). Left a cloud resource it
        # would be matched to configuration items, reported as a resource the CMDB
        # does not track and counted with the estate.
        self.assertEqual(classes.SECURITY_FINDING_TYPE, FINDING_TYPE.lower())
        self.assertIn(classes.SECURITY_FINDING, classes.UNMATCHED_CLASSES)
        self.assertNotIn(classes.SECURITY_FINDING, ENTITY_CLASS_CSDM)
        sources = {token: source for source, token in SOURCE_TABLE_TOKENS.items()}
        for token in ("aws", "azure", "gcp", "oci"):
            source = sources[token]
            with self.subTest(token=token):
                filter_sql = classes.matchable_sql(token)
                assert filter_sql is not None
                self.assertIn("'SECURITY_FINDING'", filter_sql)
                matchable = f"(SELECT * FROM IDENTIFIER(:clean_{token}) WHERE {filter_sql})"  # noqa: S608
                self.assertIn(matchable, KEYS_REFRESH)
                rows = cleansed(
                    source,
                    node(source, "res", 2, "Bucket"),
                    node(source, "res#finding-01", 3, FINDING_TYPE),
                )
                kept = eval_cleansed_sql(filter_sql, rows)
                self.assertEqual(
                    {
                        row["source_record_id"]: bool(keep)
                        for row, keep in zip(rows, kept, strict=True)
                    },
                    {"res": True, "res#finding-01": False},
                )

    def test_match_keys_leave_out_risk_and_pattern_records(self) -> None:
        filter_sql = classes.matchable_sql("architectureascode")
        assert filter_sql is not None
        matchable = "(SELECT * FROM IDENTIFIER(:clean_architectureascode) WHERE "  # noqa: S608
        self.assertIn(f"{matchable}{filter_sql})", KEYS_REFRESH)
        # Only the dog-tag rule reads every row, and only of the classes it keys: a
        # declared software system by its APMnnnnn, a technology standard by its TRMPnnnnn.
        unfiltered = "FROM IDENTIFIER(:clean_architectureascode) WHERE :rule"
        dog_tag = f"{unfiltered}_exact_dog_tag = 'on' AND {classes.class_sql('architectureascode')}"
        self.assertEqual(KEYS_REFRESH.count(unfiltered), 2)
        self.assertEqual(KEYS_REFRESH.count(f"{dog_tag} IN ('SOFTWARE_SYSTEM')"), 1)
        self.assertEqual(KEYS_REFRESH.count(f"{dog_tag} IN ('TECHNOLOGY_STANDARD')"), 1)
        self.assertIn(
            "NOT IN ('KNOWLEDGE_BASE', 'RISK', 'REFERENCE_PATTERN', 'TECHNOLOGY_STANDARD', "
            "'SECURITY_FINDING', 'ARCHITECTURE_FINDING', 'ARCHITECTURE_DECISION', "
            "'ARCHITECTURE_SCORECARD')",
            filter_sql,
        )

    def test_a_policy_or_drift_finding_is_never_matched_and_is_no_element(self) -> None:
        # The findings travel in the architecture source's batch (ADR 0079). Left
        # an element of a design, a finding would be matched to the estate by its
        # name and counted as a component of an application.
        self.assertEqual(classes.ARCHITECTURE_EVALUATION_TYPE, EVALUATION_TYPE.lower())
        self.assertEqual(classes.ARCHITECTURE_FINDING_TYPE, ARCHITECTURE_FINDING_TYPE.lower())
        self.assertIn(classes.ARCHITECTURE_FINDING, classes.UNMATCHED_CLASSES)
        self.assertNotIn(classes.ARCHITECTURE_FINDING, ENTITY_CLASS_CSDM)
        self.assertTrue(evaluation_id("policy").startswith(classes.ARCHITECTURE_FINDING_PREFIX))
        self.assertTrue(FINDING_ID_PREFIX.startswith(classes.ARCHITECTURE_FINDING_PREFIX))
        # No element can take such an ID: an element's starts with a letter or a digit.
        self.assertIsNone(ELEMENT_ID_PATTERN.match("_finding-0123456789abcdef"))
        filter_sql = classes.matchable_sql("architectureascode")
        assert filter_sql is not None
        source = "ArchitectureAsCode"
        rows = cleansed(
            source,
            node(source, "architecture-as-code-orders", 1, "Service"),
            node(source, evaluation_id("drift"), 0, EVALUATION_TYPE),
            node(source, f"{FINDING_ID_PREFIX}0123456789abcdef", 0, ARCHITECTURE_FINDING_TYPE),
            # An element an architect gave the type of a finding is still an element.
            node(source, "architecture-as-code-odd", 1, ARCHITECTURE_FINDING_TYPE),
        )
        kept = eval_cleansed_sql(filter_sql, rows)
        self.assertEqual(
            {row["source_record_id"]: bool(keep) for row, keep in zip(rows, kept, strict=True)},
            {
                "architecture-as-code-orders": True,
                evaluation_id("drift"): False,
                f"{FINDING_ID_PREFIX}0123456789abcdef": False,
                "architecture-as-code-odd": True,
            },
        )


if __name__ == "__main__":
    unittest.main()
