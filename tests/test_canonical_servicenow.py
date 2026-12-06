"""ServiceNow in the canonical model (ADR 0022): Discovery CIs resolve to the
resources they name, dog-tags join applications and products and relate what they
tag, CMDB relationships keep their types, the CSDM and TBM attributes survive, and
tables created before those attributes gain them. Each scenario runs the real
tasks on the stateful warehouse of ``_fakewarehouse``."""

import json
import sqlite3
import unittest
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, cast

from _fakewarehouse import StatefulWarehouse, eval_cleansed_sql
from test_canonical_resolution_scenarios import DEFAULTS, SCHEMAS, Scenario

from ardoq_sync.canonical import classification as classes
from ardoq_sync.canonical import identity_keys
from ardoq_sync.canonical.csdm import CSDM_DOMAIN_SQL, csdm_class_sql
from ardoq_sync.canonical.dog_tags import APM, TRMP, all_sql, primary_sql
from ardoq_sync.canonical.identity_resolution import EXACT_DOG_TAG, EXACT_NATURAL_KEY
from ardoq_sync.canonical.layout import DERIVED
from ardoq_sync.canonical.relationships import (
    CANONICAL_RELATIONSHIP_TABLE,
    CONNECTS,
    REALIZED_BY,
    STANDARDIZED_ON,
    SUPPORTED_BY,
)
from ardoq_sync.canonical.statements import (
    COLUMNS_READ,
    evolve_table,
    quoted,
)
from ardoq_sync.canonical.survivorship import (
    CANONICAL_ENTITY_COLUMNS,
    CANONICAL_ENTITY_TABLE,
    EVOLVED_ATTRIBUTES,
    SurvivorshipPlan,
)
from ardoq_sync.connectors.architecture_as_code import component_node_id
from ardoq_sync.models import TECHNOLOGY_NODE_ID_PREFIX, TECHNOLOGY_STANDARD_TYPE, ResourceNode
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.utils.serial_numbers import PLACEHOLDER_SERIALS, serial_key


def snow(sys_id: str, kind: str, **extra: Any) -> ResourceNode:
    return ResourceNode(
        id=f"servicenow-{sys_id}",
        name=f"ServiceNow {sys_id}",
        depth=2,
        source="ServiceNow",
        parent_id="servicenow-group",
        resource_type=kind,
        extra_fields=dict(extra),
    )


def cloud(record: str, identifier: str, **extra: Any) -> ResourceNode:
    return ResourceNode(
        id=record,
        name=identifier,
        depth=2,
        source="AWS",
        resource_type="AWS::EC2::Instance",
        extra_fields={"identifier": identifier, **extra},
    )


def system(element: str, **extra: Any) -> ResourceNode:
    return ResourceNode(
        id=component_node_id(element),
        name=element.title(),
        depth=1,
        source="ArchitectureAsCode",
        resource_type="Software System",
        c4_level="Context",
        extra_fields=dict(extra),
    )


def row(document: Mapping[str, Any], **columns: Any) -> Dict[str, Any]:
    return {"attributes_json": json.dumps(document), **columns}


def primary_of(token: str, cleansed_row: Mapping[str, Any], kind: str) -> Optional[str]:
    return cast(Optional[str], eval_cleansed_sql(primary_sql(token, kind), [cleansed_row])[0])


def all_of(token: str, cleansed_row: Mapping[str, Any], kind: str) -> List[str]:
    return cast(List[str], eval_cleansed_sql(all_sql(token, kind), [cleansed_row])[0])


def csdm_class_of(token: str, cleansed_row: Mapping[str, Any]) -> Optional[str]:
    return cast(Optional[str], eval_cleansed_sql(csdm_class_sql(token), [cleansed_row])[0])


def entity_class(token: str, cleansed_row: Mapping[str, Any]) -> str:
    return str(eval_cleansed_sql(classes.class_sql(token), [cleansed_row])[0])


class TestDogTags(unittest.TestCase):
    def test_the_primary_key_is_the_stamped_one_upper_cased(self) -> None:
        stamped = row({"extra_fields": {"dog_tag_apm": " apm00001 "}})
        self.assertEqual(primary_of("aws", stamped, APM), "APM00001")
        self.assertIsNone(primary_of("aws", stamped, TRMP))
        self.assertIsNone(primary_of("aws", row({"dog_tag_apm": "APM1"}), APM))

    def test_every_key_comes_from_the_full_field_else_the_primary(self) -> None:
        both = row(
            {
                "extra_fields": {
                    "dog_tag_apm": "APM00002",
                    "dog_tag_apm_all": ["APM00002", "x", "apm00003"],
                }
            }
        )
        self.assertEqual(all_of("gcp", both, APM), ["APM00002", "APM00003"])
        self.assertEqual(all_of("gcp", row({"dog_tag_trmp": "TRMP00009"}), TRMP), ["TRMP00009"])
        self.assertEqual(all_of("gcp", row({}), TRMP), [])

    def test_entrios_raw_dog_tag_is_parsed(self) -> None:
        raw = row({"name": "Orders", "dog_tag": "junk__apm00004; TRMP00005 apm00006"})
        self.assertEqual(primary_of("entrio", raw, APM), "APM00004")
        self.assertEqual(all_of("entrio", raw, APM), ["APM00004", "APM00006"])
        self.assertEqual(all_of("entrio", raw, TRMP), ["TRMP00005"])
        # Only Entrio is staged raw; any other source's raw field is no dog-tag.
        self.assertIsNone(primary_of("aws", raw, APM))

    def test_a_raw_tag_of_the_other_kind_leaves_the_records_own_key(self) -> None:
        # The raw tag's empty APM list ended the coalesce, so a
        # record tagged only with a product lost its own application key.
        raw = row({"dog_tag": "TRMP00005", "extra_fields": {"dog_tag_apm": "APM00007"}})
        self.assertEqual(all_of("entrio", raw, APM), ["APM00007"])
        self.assertEqual(all_of("entrio", raw, TRMP), ["TRMP00005"])
        self.assertIn("nullif(filter(split(upper(", all_sql("entrio", APM))
        self.assertIn(", array())", all_sql("entrio", APM))

    def test_the_sql_holds_no_quote_or_backslash_in_its_literals(self) -> None:
        for sql in (primary_sql("entrio", APM), all_sql("entrio", TRMP), all_sql("aws", APM)):
            self.assertNotIn("\\", sql)
            self.assertIn("RLIKE '^", sql)
        self.assertIn("split(upper(", primary_sql("entrio", APM))
        self.assertNotIn("split(", primary_sql("aws", APM))


def sqlite_csdm(token: str, rows: Sequence[Mapping[str, Any]]) -> List[Optional[str]]:
    """``csdm_class_sql`` run by SQLite over cleansed rows."""
    db = sqlite3.connect(":memory:")

    def get_json_object(document: Optional[str], path: str) -> Optional[str]:
        value: Any = json.loads(document) if document else None
        for key in path[2:].split("."):
            value = cast(Dict[str, Any], value).get(key) if isinstance(value, dict) else None
        return None if value is None else (value if isinstance(value, str) else json.dumps(value))

    db.create_function("get_json_object", 2, get_json_object)

    def left(text: Optional[str], length: int) -> Optional[str]:
        return None if text is None else text[:length]

    db.create_function("left", 2, left)
    db.execute("CREATE TABLE r (n, source_record_id, entity_type, c4_level, attributes_json)")
    db.executemany(
        "INSERT INTO r VALUES (?, ?, ?, ?, ?)",
        [
            (
                i,
                r.get("source_record_id"),
                r.get("entity_type"),
                r.get("c4_level"),
                r["attributes_json"],
            )
            for i, r in enumerate(rows)
        ],
    )
    # SQLite has no try_cast; its CAST is as lenient for the depths used here.
    sql = csdm_class_sql(token).replace("try_cast(", "CAST(")
    query = f"SELECT {sql} FROM r ORDER BY n"  # noqa: S608
    found = [value for (value,) in db.execute(query).fetchall()]
    db.close()
    return found


class TestCsdmClasses(unittest.TestCase):
    CASES: Sequence[Tuple[str, Dict[str, Any], Optional[str]]] = (
        (
            "servicenow",
            row(
                {"depth": 2, "extra_fields": {"csdm_class": "Business Application"}},
                entity_type="businessapplication",
            ),
            "Business Application",
        ),
        ("servicenow", row({"depth": 2}, entity_type="cmdb_ci_linux_server"), "Infrastructure CI"),
        (
            "servicenow",
            row(
                {"depth": 2, "extra_fields": {"csdm_class": "Not CSDM"}},
                entity_type="technologyproduct",
            ),
            "Technology Product Model",
        ),
        ("servicenow", row({"depth": 0}, entity_type="servicenowinstance"), None),
        ("architectureascode", row({"depth": 1}, c4_level="Context"), "Business Application"),
        ("architectureascode", row({"depth": 2}, c4_level="Container"), "Application Service"),
        ("aws", row({"depth": 2}), "Infrastructure CI"),
        ("aws", row({"depth": 0}), None),
        ("github", row({}, source_record_id="github-repo-orders"), "SDLC Component"),
        ("collibra", row({}), "Information Object"),
        ("collibra", row({}, entity_type="collibrasystem"), "Business Application"),
        ("entrio", row({}), None),
    )

    def test_sql_and_python_agree_on_every_class(self) -> None:
        for token, cleansed, expected in self.CASES:
            with self.subTest(token=token, row=cleansed):
                self.assertEqual(csdm_class_of(token, cleansed), expected)
                self.assertEqual(sqlite_csdm(token, [cleansed]), [expected])

    def test_the_domain_is_the_class_domain(self) -> None:
        for csdm_class, domain in (
            ("Business Application", "Design and Planning"),
            ("Technology Product Model", "Foundation"),
            ("SDLC Component", "Build and Integration"),
            ("Infrastructure CI", "Service Delivery"),
            ("Business Service Offering", "Service Consumption"),
            ("Something else", None),
            (None, None),
        ):
            found = eval_cleansed_sql(CSDM_DOMAIN_SQL, [{"csdm_class": csdm_class}])[0]
            self.assertEqual(found, domain)

    def test_servicenow_records_fall_in_their_csdm_classes(self) -> None:
        for kind, depth, expected in (
            ("businessapplication", 2, classes.BUSINESS_APPLICATION),
            ("technologyproduct", 2, classes.TECHNOLOGY_PRODUCT),
            ("technicalserviceoffering", 2, classes.TECHNICAL_SERVICE_OFFERING),
            ("businessserviceoffering", 2, classes.BUSINESS_SERVICE_OFFERING),
            ("cmdb_ci_service_discovered", 2, classes.APPLICATION_SERVICE),
            ("cmdb_ci_service_technical", 2, classes.TECHNICAL_SERVICE),
            ("cmdb_ci_service_business", 2, classes.BUSINESS_SERVICE),
            ("cmdb_ci_business_capability", 2, classes.BUSINESS_CAPABILITY),
            ("cmdb_ci_information_object", 2, classes.INFORMATION_OBJECT),
            ("cmdb_ci_sdlc_component", 2, classes.SDLC_COMPONENT),
            # A Discovery CI is in the class the record of the same resource is in.
            ("cmdb_ci_vm_instance", 2, classes.CLOUD_RESOURCE),
            ("cmdb_ci_linux_server", 2, classes.INFRASTRUCTURE_NODE),
            ("cmdb_ci_unknown", 2, classes.OTHER),
            ("servicenowgroup", 1, classes.CMDB_GROUPING),
        ):
            cleansed = row({"depth": depth}, entity_type=kind)
            self.assertEqual(entity_class("servicenow", cleansed), expected)


class ServiceNowScenario(Scenario):
    def relationships(self) -> Set[Tuple[str, str, str]]:
        return {
            (
                r["source_enterprise_entity_id"],
                r["relationship_type"],
                r["target_enterprise_entity_id"],
            )
            for r in self.table(SCHEMAS.silver_canonical, CANONICAL_RELATIONSHIP_TABLE)
            if r["record_status"] == "ACTIVE"
        }


class TestDiscoveryIdentity(unittest.TestCase):
    def test_a_ci_resolves_to_every_resource_it_names(self) -> None:
        scenario = ServiceNowScenario()
        vm = ResourceNode(
            id="vmware-vm-101",
            name="vm-101",
            depth=3,
            source="VMware",
            resource_type="VMwareVirtualMachine",
            extra_fields={"vmware_id": "vm-101", "instance_uuid": "4210-ABCD"},
        )
        host = ResourceNode(
            id="ansible-web-01",
            name="web-01",
            depth=2,
            source="Ansible",
            resource_type="AWXHost",
            extra_fields={"fqdn": "Web-01.Example.com"},
        )
        scenario.sync(
            0,
            {
                "AWS": [cloud("aws-i-0abc", "i-0abc")],
                "VMware": [vm],
                "Ansible": [host],
                "ServiceNow": [
                    snow("ec2", "cmdb_ci_vm_instance", runtime_bindings=["aws|i-0abc"]),
                    snow(
                        "linux",
                        "cmdb_ci_linux_server",
                        runtime_bindings=["vmware|4210-abcd", "ansible|web-01.example.com"],
                    ),
                ],
            },
        )
        self.assertEqual(
            scenario.entity("ServiceNow", "servicenow-ec2"), scenario.entity("AWS", "aws-i-0abc")
        )
        linux = scenario.entity("ServiceNow", "servicenow-linux")
        self.assertEqual(linux, scenario.entity("VMware", "vmware-vm-101"))
        self.assertEqual(linux, scenario.entity("Ansible", "ansible-web-01"))
        self.assertEqual(
            scenario.xref()[("ServiceNow", "servicenow-ec2")]["match_rule"], EXACT_NATURAL_KEY
        )

    def test_a_binding_to_nothing_this_estate_holds_joins_nothing(self) -> None:
        scenario = ServiceNowScenario()
        scenario.sync(
            0,
            {
                "AWS": [cloud("aws-i-0abc", "i-0abc")],
                "ServiceNow": [
                    snow("gone", "cmdb_ci_vm_instance", runtime_bindings=["aws|i-0ffff", "nope|x"])
                ],
            },
        )
        self.assertNotEqual(
            scenario.entity("ServiceNow", "servicenow-gone"), scenario.entity("AWS", "aws-i-0abc")
        )


class TestSerialNumberIdentity(unittest.TestCase):
    """A hardware serial number is a natural key of the machine it names (ADR 0032)."""

    def host(self, name: str, serial: object) -> ResourceNode:
        return ResourceNode(
            id=f"ansible-{name}",
            name=name,
            depth=2,
            source="Ansible",
            resource_type="AWXHost",
            extra_fields={"serial_number": serial},
        )

    def machine(self, name: str, serial: str) -> ResourceNode:
        return ResourceNode(
            id=f"vmware-{name}",
            name=name,
            depth=3,
            source="VMware",
            resource_type="VMwareHost",
            extra_fields={"vmware_id": name, "serial_number": serial},
        )

    def test_records_of_one_serial_number_are_one_entity(self) -> None:
        scenario = ServiceNowScenario()
        scenario.sync(
            0,
            {
                "Ansible": [self.host("esx-01", " cz1234abcd ")],
                "VMware": [self.machine("host-9", "CZ1234ABCD")],
                "ServiceNow": [snow("esx", "cmdb_ci_esx_server", serial_number="CZ1234ABCD")],
            },
        )
        item = scenario.entity("ServiceNow", "servicenow-esx")
        self.assertEqual(item, scenario.entity("Ansible", "ansible-esx-01"))
        # The VMware connector reads no serial number, so a field of that name on
        # one of its records is no key: nothing it emits could be told from it.
        self.assertNotEqual(item, scenario.entity("VMware", "vmware-host-9"))
        self.assertEqual(
            scenario.xref()[("ServiceNow", "servicenow-esx")]["match_rule"], EXACT_NATURAL_KEY
        )

    def test_a_placeholder_is_no_key(self) -> None:
        placeholders = [
            "None",
            "N/A",
            "na",
            "Unknown",
            "Default string",
            "To Be Filled By O.E.M.",
            "System Serial Number",
            "Not Specified",
            "0",
            "00000000",
            "VMware-42 1a 2b 3c",
            "abc",
            "",
        ]
        for value in placeholders:
            self.assertIsNone(serial_key(value), value)
        self.assertEqual(serial_key(" CZ1234abcd "), "cz1234abcd")
        for value in (
            "Not Applicable",
            "not available",
            "Chassis Serial Number",
            "0123456789",
            "123456789",
        ):
            self.assertIsNone(serial_key(value), value)
        # SQL trim takes spaces off and nothing else; the key here must be the
        # one the canonical model makes of the same value.
        self.assertEqual(serial_key(" CZ1234abcd\t"), "cz1234abcd\t")
        self.assertIsNone(serial_key(12345678))
        scenario = ServiceNowScenario()
        scenario.sync(
            0,
            {
                "Ansible": [self.host(f"h{n}", value) for n, value in enumerate(placeholders)],
                "ServiceNow": [
                    snow(f"s{n}", "cmdb_ci_linux_server", serial_number=value)
                    for n, value in enumerate(placeholders)
                ],
            },
        )
        for n in range(len(placeholders)):
            with self.subTest(serial=placeholders[n]):
                self.assertNotEqual(
                    scenario.entity("ServiceNow", f"servicenow-s{n}"),
                    scenario.entity("Ansible", f"ansible-h{n}"),
                )

    def test_the_sql_and_the_python_rule_share_their_placeholders(self) -> None:
        sql = " ".join(identity_keys._serial_keys())  # pyright: ignore[reportPrivateUsage]
        for name in PLACEHOLDER_SERIALS:
            self.assertIn(f"'{name}'", sql)
        self.assertIn("NOT LIKE 'vmware-%'", sql)
        # Only the sources whose connector reads a serial number: the vSphere API
        # the VMware connector uses returns none.
        self.assertEqual(identity_keys.SERIAL_TOKENS, ("servicenow", "ansible"))
        self.assertEqual(sql.count("'serial|'"), 2)


class TestDogTagIdentity(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = ServiceNowScenario()
        standard = ResourceNode(
            id=f"{TECHNOLOGY_NODE_ID_PREFIX}postgres",
            name="PostgreSQL",
            depth=1,
            source="ArchitectureAsCode",
            resource_type=TECHNOLOGY_STANDARD_TYPE,
            extra_fields={"dog_tag_trmp": "TRMP00007"},
        )
        repository = ResourceNode(
            id="github-repo-orders",
            name="orders",
            depth=1,
            source="GitHub",
            resource_type="GitHubRepository",
            extra_fields={"dog_tag_apm": "APM00001", "dog_tag_trmp": "TRMP00007"},
        )
        self.scenario.sync(
            0,
            {
                "ServiceNow": [
                    snow(
                        "app",
                        "BusinessApplication",
                        dog_tag_apm="APM00001",
                        csdm_class="Business Application",
                        csdm_lifecycle_stage="Operational",
                        csdm_lifecycle_status="In Use",
                        tbm_tower="Application",
                        cost_center="CC-100",
                    ),
                    snow("pg", "TechnologyProduct", dog_tag_trmp="TRMP00007"),
                ],
                "ArchitectureAsCode": [system("orders", dog_tag_apm="APM00001"), standard],
                "AWS": [cloud("aws-i-0abc", "i-0abc", dog_tag_apm="APM00001")],
                "GitHub": [repository],
                "Entrio": [{"id": "entrio-orders", "name": "Orders Suite", "dog_tag": "apm00001"}],
            },
        )

    def test_an_application_and_its_declared_system_are_one_entity(self) -> None:
        app = self.scenario.entity("ServiceNow", "servicenow-app")
        self.assertEqual(
            app, self.scenario.entity("ArchitectureAsCode", component_node_id("orders"))
        )
        self.assertEqual(
            self.scenario.xref()[("ServiceNow", "servicenow-app")]["match_rule"], EXACT_DOG_TAG
        )

    def test_a_product_and_its_technology_standard_are_one_entity(self) -> None:
        self.assertEqual(
            self.scenario.entity("ServiceNow", "servicenow-pg"),
            self.scenario.entity("ArchitectureAsCode", f"{TECHNOLOGY_NODE_ID_PREFIX}postgres"),
        )

    def test_entrios_application_is_the_same_entity_by_its_raw_dog_tag(self) -> None:
        self.assertEqual(
            self.scenario.entity("Entrio", "entrio-orders"),
            self.scenario.entity("ServiceNow", "servicenow-app"),
        )

    def test_what_a_dog_tag_tags_stays_its_own_entity_and_is_related(self) -> None:
        app = self.scenario.entity("ServiceNow", "servicenow-app")
        product = self.scenario.entity("ServiceNow", "servicenow-pg")
        instance = self.scenario.entity("AWS", "aws-i-0abc")
        repository = self.scenario.entity("GitHub", "github-repo-orders")
        self.assertEqual(len({app, instance, repository}), 3)
        found = self.scenario.relationships()
        self.assertIn((app, SUPPORTED_BY, instance), found)
        self.assertIn((app, REALIZED_BY, repository), found)
        self.assertIn((repository, STANDARDIZED_ON, product), found)

    def test_the_cmdb_attributes_survive_and_the_domain_is_derived(self) -> None:
        entity = self.scenario.canonical("ServiceNow", "servicenow-app")
        self.assertEqual(entity["dog_tag_apm"], "APM00001")
        self.assertEqual(entity["csdm_class"], "Business Application")
        self.assertEqual(entity["csdm_domain"], "Design and Planning")
        self.assertEqual(entity["csdm_lifecycle_stage"], "Operational")
        self.assertEqual(entity["csdm_lifecycle_status"], "In Use")
        self.assertEqual(entity["tbm_tower"], "Application")
        self.assertEqual(entity["cost_center"], "CC-100")
        provenance = entity["_attr_provenance"]
        self.assertEqual(provenance["csdm_class"], "ServiceNow")
        self.assertEqual(provenance["csdm_domain"], DERIVED)
        self.assertEqual(
            self.scenario.canonical("Entrio", "entrio-orders")["dog_tag_apm"], "APM00001"
        )
        self.assertEqual(
            self.scenario.canonical("AWS", "aws-i-0abc")["csdm_class"], "Infrastructure CI"
        )


class TestCmdbRelationships(unittest.TestCase):
    def test_cmdb_relationships_keep_their_types(self) -> None:
        scenario = ServiceNowScenario()
        app = snow(
            "svc",
            "cmdb_ci_service_discovered",
            cmdb_relationships=[["servicenow-db", "DEPENDS_ON"], ["servicenow-vm", "RUNS_ON"]],
        )
        app.connections = ["servicenow-db", "servicenow-vm"]
        scenario.sync(
            0,
            {
                "ServiceNow": [
                    app,
                    snow("db", "cmdb_ci_db_instance"),
                    snow("vm", "cmdb_ci_vm_instance"),
                ]
            },
        )
        service = scenario.entity("ServiceNow", "servicenow-svc")
        found = {(s, kind, t) for s, kind, t in scenario.relationships() if s == service}
        self.assertEqual(
            found,
            {
                (service, "DEPENDS_ON", scenario.entity("ServiceNow", "servicenow-db")),
                (service, "RUNS_ON", scenario.entity("ServiceNow", "servicenow-vm")),
            },
        )
        self.assertNotIn(CONNECTS, {kind for _, kind, _ in found})


OLD_COLUMNS = tuple(c for c in CANONICAL_ENTITY_COLUMNS if c[0] not in EVOLVED_ATTRIBUTES)


class TestSchemaEvolution(unittest.TestCase):
    def test_a_table_created_before_the_attributes_gains_them(self) -> None:
        scenario = ServiceNowScenario()
        canonical = quoted("arch", SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        scenario.warehouse.execute(
            "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("
            + ", ".join(f"{name} {kind}" for name, kind in OLD_COLUMNS)
            + ") COMMENT 'old' TBLPROPERTIES ('delta.enableChangeDataFeed' = 'true')",
            {"table": canonical},
        )
        scenario.sync(
            0, {"ServiceNow": [snow("app", "BusinessApplication", dog_tag_apm="APM00001")]}
        )
        columns = scenario.warehouse.columns[canonical]
        self.assertEqual(columns[len(OLD_COLUMNS) :], list(EVOLVED_ATTRIBUTES))
        self.assertEqual(
            scenario.canonical("ServiceNow", "servicenow-app")["dog_tag_apm"], "APM00001"
        )

    def test_nothing_is_added_when_the_columns_are_there_or_unknown(self) -> None:
        warehouse = StatefulWarehouse(SurvivorshipPlan(DEFAULTS))
        client = cast(SqlWarehouseClient, warehouse)
        wanted = tuple(c for c in CANONICAL_ENTITY_COLUMNS if c[0] in EVOLVED_ATTRIBUTES)
        # Unknown is said aloud: the task has just created the table, so no column
        # means the identity may not read the information schema.
        with self.assertLogs("ardoq_sync.canonical.statements", "ERROR"):
            self.assertEqual(evolve_table(client, "arch", "s", "missing", wanted), ())
        self.assertEqual(warehouse.executed, [COLUMNS_READ])


if __name__ == "__main__":
    unittest.main()
