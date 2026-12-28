"""The CMDB first (ADR 0045): the map of data elements, what a configuration item
and the resource discovered for it say of each other, and when in a run they say
it."""

import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

from _catalog_doubles import scripted
from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node
from test_connector_servicenow import SERVER, FakeTableApi, field, row, table_rows
from test_connector_servicenow_placement import asked, read
from test_field_model import MapperFieldsCase
from test_manager import TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_blueprint import build_blueprint, requirement_for
from ardoq_sync.cmdb_first import elements, page
from ardoq_sync.cmdb_first.attributes import (
    CMDB_FIRST_ATTRIBUTES,
    CMDB_STAMPED_ATTRIBUTES,
    PRODUCT_CMDB,
)
from ardoq_sync.cmdb_first.elements import (
    AS_EMAIL,
    AS_HOST,
    AS_SERIAL,
    HOME_CMDB,
    HOME_CONNECTOR,
    HOME_DERIVED,
    DataElementError,
    DataElements,
    Enrichment,
    parse,
    same_host,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors import servicenow_records as records
from ardoq_sync.connectors.contract import UntoldTypes
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    UNSETTLED_POSTURE_FIELDS,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.setting_parsers import ServiceNowTables
from ardoq_sync.source_descriptors import SOURCES
from ardoq_sync.sync import cmdb_first
from ardoq_sync.sync.ardoq_readiness import products_switched_on
from ardoq_sync.sync.cmdb_first import (
    AMBIGUOUS,
    CMDB_ONLY,
    DISCOVERY_SOURCES,
    IN_CMDB,
    MAX_DIFFERENCES,
    MAX_VALUE_LENGTH,
    NO_IDENTIFIER,
    NOT_IN_CMDB,
    SOURCE_NOT_READ,
    CmdbItem,
    CmdbRecords,
    Discovered,
    compare,
    keep_unsettled,
    stamp_cmdb_items,
    stamp_discovered,
    value_at,
)
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.mapper import MAPPER_FIELDS
from ardoq_sync.sync.posture import dog_tag_status
from ardoq_sync.sync.run_records import score_nodes
from ardoq_sync.sync.runtime_resources import binding_names
from ardoq_sync.utils.flag_keys import FF_FEATURE_CMDB_FIRST

REPO = Path(__file__).resolve().parents[1]
GUIDE = REPO / "docs" / "cmdb_data_elements.md"
KNOWN = frozenset(source.name for source in SOURCES)
MAP = elements.load()
ON = {FF_FEATURE_CMDB_FIRST: True, "feature.model_aligner.enabled": False}
OFF = {"feature.model_aligner.enabled": False}
INSTANCE_ID = "i-0abc1234def567890"
SERIAL = "VMW-SERIAL-0001"
STAMPS = frozenset(CMDB_STAMPED_ATTRIBUTES)


def item(node_id: str = "servicenow-1", name: str = "pay-web-01", **fields: Any) -> ResourceNode:
    fields.setdefault("sys_class_name", "cmdb_ci_vm_instance")
    return make_node(
        node_id,
        name,
        depth=2,
        source="ServiceNow",
        resource_type=fields["sys_class_name"],
        extra_fields=fields,
    )


def bound(**fields: Any) -> ResourceNode:
    return item(runtime_bindings=[f"aws|{INSTANCE_ID}"], **fields)


def instance(name: str = "pay-web-01", **fields: Any) -> ResourceNode:
    return make_node(
        "aws-instance",
        name,
        depth=2,
        source="AWS",
        resource_type="AWS-EC2-Instance",
        extra_fields={"identifier": INSTANCE_ID, **fields},
    )


def host(name: str = "pay-db-01", **fields: Any) -> ResourceNode:
    return make_node(
        f"awx-{name}", name, depth=2, source="Ansible", resource_type="AWXHost",
        extra_fields=fields,
    )  # fmt: skip


def machine(node_id: str, name: str, vmware_id: str = "vm-101") -> ResourceNode:
    return make_node(
        node_id, name, depth=2, source="VMware", resource_type="VMwareVirtualMachine",
        extra_fields={"vmware_id": vmware_id},
    )  # fmt: skip


def index(*trees: Tuple[str, List[ResourceNode]]) -> Discovered:
    discovered = Discovered()
    for source, nodes in trees:
        discovered.add_tree(source, nodes)
    return discovered


def stamp_items(nodes: List[ResourceNode], discovered: Optional[Discovered] = None) -> CmdbRecords:
    return stamp_cmdb_items(nodes, discovered or index(), MAP)


def as_read(node: ResourceNode) -> Dict[str, Any]:
    """The fields ``node`` was read with: all but the comparison's own."""
    return {
        name: copy.deepcopy(value)
        for name, value in node.extra_fields.items()
        if name not in STAMPS
    }


def entry(**changes: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "element": "Environment",
        "about": "Whether it is production.",
        "home": "cmdb",
        "cmdb": ["cmdb_ci.environment"],
        "fields": ["environment"],
        "enrichedBy": ["AWS"],
        "enrich": {"field": "environment", "from": ["tags.env"], "compare": True, "offer": True},
    }
    base.update(changes)
    return {key: value for key, value in base.items() if value is not None}


class TestTheMap(unittest.TestCase):
    def test_the_shipped_map_names_every_published_attribute_once(self) -> None:
        carried = [field for element in MAP.elements for field in element.fields]
        self.assertEqual(len(carried), len(set(carried)))
        self.assertEqual(sorted(set(DEFAULT_ATTRIBUTE_REGISTRY) - set(carried)), [])
        self.assertEqual(MAP.carried_fields(), frozenset(carried))

    def test_every_element_says_where_it_is_at_home(self) -> None:
        homes = {element.home for element in MAP.elements}
        self.assertEqual(homes, {HOME_CMDB, HOME_CONNECTOR, HOME_DERIVED})
        for element in MAP.elements:
            with self.subTest(element=element.name):
                self.assertEqual(
                    element.home == HOME_CMDB, bool(element.cmdb or element.custom_columns)
                )
                self.assertLessEqual(set(element.enriched_by), KNOWN)
                self.assertNotIn("ServiceNow", element.enriched_by)
        self.assertGreaterEqual(sum(e.home == HOME_CMDB for e in MAP.elements), 30)

    def test_only_discovery_sources_resources_are_compared(self) -> None:
        compared = MAP.enriched
        self.assertEqual([e.name for e, _ in compared], [e.name for e in MAP.elements if e.enrich])
        for element, enrich in compared:
            with self.subTest(element=element.name):
                self.assertEqual(element.home, HOME_CMDB)
                self.assertTrue(set(element.enriched_by) & set(DISCOVERY_SOURCES))
                self.assertTrue(enrich.places)
                self.assertNotIn(".", enrich.field)

    def test_a_small_map_is_read(self) -> None:
        small = parse({"elements": [entry(enrich=None, customColumns=["cmdb_ci.u_env"])]}, KNOWN)
        (only,) = small.elements
        self.assertEqual((only.name, only.home, only.enrich), ("Environment", "cmdb", None))
        self.assertEqual(only.custom_columns, ("cmdb_ci.u_env",))
        self.assertEqual(small.blank_values, frozenset())
        with_blanks = parse({"blankValues": [" Unknown ", "n/a"], "elements": [entry()]}, KNOWN)
        (compared,) = with_blanks.elements
        self.assertEqual(compared.enrich, Enrichment("environment", ("tags.env",), True, True))
        self.assertEqual(with_blanks.blank_values, frozenset({"unknown", "n/a"}))
        self.assertTrue(with_blanks.is_blank("UNKNOWN "))
        self.assertTrue(with_blanks.is_blank("  "))
        self.assertFalse(with_blanks.is_blank("prod"))

    def test_a_map_that_contradicts_itself_is_refused(self) -> None:
        enrich = entry()["enrich"]
        cases: List[Tuple[str, object]] = [
            ("between 1 and", []),
            ("between 1 and", {"elements": []}),
            ("between 1 and", {"elements": [entry()] * (elements.MAX_ELEMENTS + 1)}),
            ("must be an object", {"elements": ["x"]}),
            ("needs a name", {"elements": [entry(element=" ")]}),
            ("described twice", {"elements": [entry(), entry()]}),
            ("needs a sentence", {"elements": [entry(about="")]}),
            ("home must be one of", {"elements": [entry(home="elsewhere")]}),
            ("must be a list of names", {"elements": [entry(cmdb="cmdb_ci.environment")]}),
            ("must be a list of names", {"elements": [entry(fields=[1])]}),
            ("must be table.field", {"elements": [entry(cmdb=["environment"])]}),
            ("must be table.field", {"elements": [entry(cmdb=["a.b.c"])]}),
            ("names its columns", {"elements": [entry(cmdb=[])]}),
            ("names its columns", {"elements": [entry(home="derived", enrich=None)]}),
            (
                "also carried by",
                {"elements": [entry(), entry(element="Other", enrich=None)]},
            ),
            ("no source is described as Nowhere", {"elements": [entry(enrichedBy=["Nowhere"])]}),
            (
                "only a connector reads names it",
                {"elements": [entry(home="connector", cmdb=[], enrichedBy=[], enrich=None)]},
            ),
            ("enrich must be an object", {"elements": [entry(enrich=[])]}),
            ("enrich needs a field", {"elements": [entry(enrich={**enrich, "field": ""})]}),
            # The item's value is read as one field and written nowhere: a path
            # would be read nested and never found.
            (
                "must be a field, not a path",
                {"elements": [entry(enrich={**enrich, "field": "tags.env"})]},
            ),
            ("each true or false", {"elements": [entry(enrich={**enrich, "offer": "yes"})]}),
            (
                "neither compares nor offers",
                {"elements": [entry(enrich={**enrich, "offer": False, "compare": False})]},
            ),
            (
                "compareAs must be one of",
                {"elements": [entry(enrich={**enrich, "compareAs": "x"})]},
            ),
            ("at least one place", {"elements": [entry(enrich={**enrich, "from": []})]}),
            ("lists of words", {"elements": [entry(enrich={**enrich, "same": "prod"})]}),
            ("lists of words", {"elements": [entry(enrich={**enrich, "same": [[1]]})]}),
            (
                "only an element at home in the CMDB is enriched",
                {"elements": [entry(home="connector", cmdb=[])]},
            ),
            (
                "also compared by",
                {"elements": [entry(), entry(element="Other", fields=["other"])]},
            ),
            ("blankValues must be a list", {"blankValues": "unknown", "elements": [entry()]}),
            ("blankValues must be a list", {"blankValues": [" "], "elements": [entry()]}),
            (
                "blankValues must be a list",
                {"blankValues": ["x"] * (elements.MAX_BLANK_VALUES + 1), "elements": [entry()]},
            ),
        ]
        for message, document in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(DataElementError, message):
                    parse(copy.deepcopy(document), KNOWN)

    def test_values_that_say_the_same_agree(self) -> None:
        text = Enrichment(
            "environment", ("x",), True, True, same=(frozenset({"production", "prod"}),)
        )
        self.assertTrue(text.agree(" Production ", "PROD"))
        self.assertTrue(text.agree("Test", "test"))
        self.assertFalse(text.agree("production", "test"))
        self.assertFalse(text.agree("web01", "web01.corp"))
        named = Enrichment("fqdn", ("fqdn",), True, True, AS_HOST)
        self.assertTrue(named.agree("pay-db-01", "PAY-DB-01.corp.example.com."))
        self.assertFalse(named.agree("pay-db-01.a.example", "pay-db-01.b.example"))
        self.assertFalse(named.agree("pay-db-01", "pay-db-02.corp"))
        self.assertTrue(same_host("a.corp", "A.CORP"))
        mail = Enrichment("owner_email", ("x",), True, True, AS_EMAIL)
        self.assertTrue(mail.agree("ann@example.com", "Ann Smith <Ann@Example.com>"))
        self.assertFalse(mail.agree("ann@example.com", "Bob <bob@example.com>"))
        serial = Enrichment("serial_number", ("x",), True, True, AS_SERIAL)
        self.assertTrue(serial.usable("ABCD-1234"))
        for made_up in ("To be filled by O.E.M.", "VMware-42 1a 2b", "0"):
            with self.subTest(serial=made_up):
                self.assertFalse(serial.usable(made_up))
        self.assertTrue(text.usable("0"))

    def test_the_published_table_is_the_map(self) -> None:
        # The page is what the map gives, to the letter: a row, a word that means
        # the same or a sentence the map lacks cannot stay on it.
        self.assertEqual(GUIDE.read_text(encoding="utf-8"), page.render(MAP))

    def test_the_page_says_everything_the_map_does(self) -> None:
        text = page.render(MAP)
        for element in MAP.elements:
            self.assertEqual(text.count(f"- **{element.name}:** {element.about}\n"), 1)
        for element, enrich in MAP.enriched:
            self.assertIn(f"| {element.name} | `{enrich.field}` |", text)
            for group in enrich.same:
                listed = ", ".join(f"`{word}`" for word in sorted(group))
                self.assertIn(f"- {element.name}: {listed}\n", text)
        for word in MAP.blank_values:
            self.assertIn(f"`{word}`", text)
        for status in (IN_CMDB, NOT_IN_CMDB, CMDB_ONLY, SOURCE_NOT_READ, NO_IDENTIFIER, AMBIGUOUS):
            self.assertIn(f"| `{status}` |", text)
        changed = DataElements(MAP.elements[:3], frozenset({"zzz"}))
        self.assertNotEqual(page.render(changed), text)
        self.assertIn("describes 3 data elements", page.render(changed))

    def test_the_page_is_written_by_a_command(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "page.md"
            self.assertEqual(page.main([str(target)]), 0)
            self.assertEqual(target.read_text(encoding="utf-8"), page.render(MAP))
        with mock.patch("sys.stderr"):
            self.assertEqual(page.main([]), 2)

    def test_an_option_is_not_taken_for_the_path_of_the_page(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            before = Path.cwd()
            os.chdir(folder)
            try:
                with mock.patch("sys.stderr") as stderr:
                    self.assertEqual(page.main(["--help"]), 2)
            finally:
                os.chdir(before)
            self.assertEqual(list(Path(folder).iterdir()), [])
        self.assertIn("usage:", stderr.write.call_args.args[0])

    def test_the_map_file_is_plain_data_a_developer_can_edit(self) -> None:
        path = REPO / "src" / "ardoq_sync" / "cmdb_first" / elements.MAP_FILE
        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(parse(document, KNOWN), MAP)
        self.assertEqual(set(document), {"blankValues", "elements"})
        self.assertIs(elements.load(), MAP)

    def test_a_map_that_cannot_be_read_says_so_and_stops_nothing_at_import(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            broken = Path(folder) / "data_elements.json"
            broken.write_text("{not json", encoding="utf-8")
            with self.assertRaisesRegex(DataElementError, "cannot be read"):
                elements.read_map(broken)
            with self.assertRaisesRegex(DataElementError, "cannot be read"):
                elements.read_map(Path(folder) / "absent.json")
            broken.write_text(json.dumps({"elements": [entry(home="nowhere")]}), encoding="utf-8")
            with self.assertRaisesRegex(DataElementError, "home must be one of"):
                elements.read_map(broken)
        # Nothing of the map is a module attribute: importing reads no file.
        self.assertFalse(hasattr(elements, "ELEMENTS"))
        self.assertFalse(hasattr(elements, "ENRICHED"))


class TestValues(unittest.TestCase):
    def test_a_value_is_a_name_a_field_or_a_key_of_a_mapping(self) -> None:
        node = instance(
            tags={"Environment": " prod ", "n": 7, "on": True, "cc": 1001.0, "rate": 0.5},
            region="us-east-2",
        )
        held = {
            "name": "pay-web-01",
            "region": "us-east-2",
            "tags.Environment": "prod",
            "tags.n": "7",
            "tags.on": "true",
            "tags.cc": "1001",
            "tags.rate": "0.5",
        }
        for place, text in held.items():
            with self.subTest(place=place):
                self.assertEqual(value_at(node, place, MAP), (text, False))
        for place in ("tags.missing", "region.zone", "absent", "tags.n.x"):
            with self.subTest(place=place):
                self.assertEqual(value_at(node, place, MAP), (None, False))
        # A mapping where one value is expected is something, and no value.
        self.assertEqual(value_at(node, "tags", MAP), (None, True))

    def test_a_word_that_stands_for_no_value_is_no_value(self) -> None:
        for word in ("unknown", "N/A", " None ", "Not Specified", "To be filled by O.E.M.", ""):
            with self.subTest(word=word):
                self.assertEqual(value_at(instance(region=word), "region", MAP), (None, False))

    def test_the_names_an_item_may_know_a_resource_by(self) -> None:
        self.assertEqual(binding_names("AWS", instance()), ((f"aws|{INSTANCE_ID}",), None))
        ansible = host(ansible_host="10.0.0.5", fqdn="pay-db-01.corp", serial_number=SERIAL)
        names, serial = binding_names("Ansible", ansible)
        self.assertEqual(names, ("ansible|10.0.0.5", "ansible|pay-db-01.corp", "ansible|pay-db-01"))
        self.assertEqual(serial, SERIAL.lower())
        region = make_node("aws-region", "us-east-2", depth=1, source="AWS")
        template = make_node("awx-t", "deploy", source="Ansible", resource_type="AWXJobTemplate")
        for source, node in (("AWS", region), ("Ansible", template), ("GitHub", instance())):
            with self.subTest(source=source):
                self.assertEqual(binding_names(source, node), ((), None))


class TestComparison(unittest.TestCase):
    def test_each_side_is_offered_what_the_other_holds_and_differences_are_listed(self) -> None:
        ci = bound(environment="Production", owner_email="ann@example.com", dog_tag_apm="APM10001")
        resource = instance(
            "PAY-WEB-01",
            tags={"env": "test", "CostCenter": "CC-9"},
            dog_tag_apm="APM10001",
            region="us-east-2",
        )
        result = compare(CmdbItem.of(ci, MAP), resource, MAP)
        self.assertEqual(result.differences, ("Environment: CMDB 'Production', AWS 'test'",))
        self.assertEqual(
            result.from_resource, (("Location and site", "us-east-2"), ("Cost centre", "CC-9"))
        )
        self.assertEqual(result.from_item, (("Owner", "ann@example.com"),))

    def test_words_that_mean_the_same_and_names_in_another_case_are_no_difference(self) -> None:
        ci = bound(environment="Production")
        resource = instance("PAY-WEB-01", tags={"Environment": "prod"})
        self.assertEqual(compare(CmdbItem.of(ci, MAP), resource, MAP).differences, ())

    def test_a_long_value_is_cut_and_a_name_is_compared_but_never_offered(self) -> None:
        ci = bound()
        long = "pay web " * 25
        (difference,) = compare(CmdbItem.of(ci, MAP), instance(long), MAP).differences
        kept = long[: MAX_VALUE_LENGTH - 3].rsplit(" ", 1)[0]
        self.assertIn(f"'{kept}...'", difference)
        # One word longer than is kept is left out whole (ADR 0067).
        (difference,) = compare(CmdbItem.of(ci, MAP), instance("x" * 200), MAP).differences
        self.assertIn("AWS '...'", difference)
        unnamed = compare(CmdbItem.of(ci, MAP), instance(" "), MAP)
        self.assertEqual(unnamed.differences, ())
        self.assertNotIn("Server, virtual machine and host", dict(unnamed.from_item))

    def test_a_placeholder_is_neither_offered_nor_a_difference(self) -> None:
        ci = bound(environment="Unknown", owner_email="ann@example.com")
        resource = instance(tags={"Owner": "unknown", "Environment": "N/A", "CostCenter": "none"})
        result = compare(CmdbItem.of(ci, MAP), resource, MAP)
        self.assertEqual(result.differences, ())
        self.assertEqual(result.from_resource, ())
        self.assertEqual(result.from_item, (("Owner", "ann@example.com"),))

    def test_a_serial_number_that_names_no_machine_is_no_value(self) -> None:
        ci = item(
            name="pay-db-01",
            runtime_bindings=["ansible|pay-db-01"],
            serial_number="VMware-42 1a 2b",
        )
        made_up = compare(CmdbItem.of(ci, MAP), host(serial_number="Not Specified"), MAP)
        self.assertEqual(
            (made_up.differences, made_up.from_resource, made_up.from_item), ((), (), ())
        )
        firmware = host(serial_number="To be filled by O.E.M.")
        blank = item(name="pay-db-01", runtime_bindings=["ansible|pay-db-01"])
        self.assertEqual(compare(CmdbItem.of(blank, MAP), firmware, MAP).from_resource, ())
        real = item(
            name="pay-db-01", runtime_bindings=["ansible|pay-db-01"], serial_number="ABCD-1234"
        )
        (difference,) = compare(
            CmdbItem.of(real, MAP), host(serial_number="WXYZ-9876"), MAP
        ).differences
        self.assertEqual(difference, "Serial number: CMDB 'ABCD-1234', Ansible 'WXYZ-9876'")
        same = compare(CmdbItem.of(real, MAP), host(serial_number=" abcd-1234 "), MAP)
        self.assertEqual(same.differences, ())

    def test_a_host_written_with_and_without_its_domain_is_one_host(self) -> None:
        ci = item(name="pay-db-01", serial_number=SERIAL, fqdn="pay-db-01.corp.example.com")
        short = host("pay-db-01.corp.example.com", serial_number=SERIAL, fqdn="pay-db-01")
        self.assertEqual(compare(CmdbItem.of(ci, MAP), short, MAP).differences, ())
        other = host("pay-db-02", serial_number=SERIAL, fqdn="pay-db-02.corp.example.com")
        self.assertEqual(len(compare(CmdbItem.of(ci, MAP), other, MAP).differences), 2)

    def test_a_list_where_a_value_is_expected_is_neither_blank_nor_compared(self) -> None:
        ci = bound(environment=["Production", "DR"], owner_email={"name": "ann"})
        resource = instance(tags={"env": "test", "Owner": "bob@example.com", "CostCenter": ["a"]})
        result = compare(CmdbItem.of(ci, MAP), resource, MAP)
        self.assertEqual((result.differences, result.from_resource, result.from_item), ((), (), ()))
        self.assertEqual(CmdbItem.of(ci, MAP).opaque, ("Owner", "Environment"))

    def test_numbers_and_addresses_are_compared_as_what_they_are(self) -> None:
        ci = bound(cost_center="1001", owner_email="ann@example.com")
        resource = instance(tags={"CostCenter": 1001.0, "Owner": "Ann Smith <ann@example.com>"})
        self.assertEqual(compare(CmdbItem.of(ci, MAP), resource, MAP).differences, ())
        differs = instance(tags={"CostCenter": 1002, "Owner": "ann@example.com"})
        self.assertEqual(
            compare(CmdbItem.of(ci, MAP), differs, MAP).differences,
            ("Cost centre: CMDB '1001', AWS '1002'",),
        )


class TestConfigurationItems(unittest.TestCase):
    def test_an_item_says_whether_it_was_discovered(self) -> None:
        found = bound(environment="Production")
        gone = item("servicenow-2", "old-vm", runtime_bindings=["aws|i-0ffffffffffffffff"])
        other = item("servicenow-3", "az-vm", runtime_bindings=["azure|/subscriptions/1/x"])
        bare = item("servicenow-4", "unnamed", sys_class_name="cmdb_ci_server")
        service = item("servicenow-5", "Payments", sys_class_name="cmdb_ci_service_business")
        blank = item("servicenow-6", "odd", runtime_bindings=["aws|", "broken"])
        resource = instance(tags={"Environment": "test", "Owner": "bob@example.com"})
        before = as_read(found)
        stamp_items([found, gone, other, bare, service, blank], index(("AWS", [resource])))
        self.assertEqual(found.extra_fields["cmdb_status"], IN_CMDB)
        self.assertEqual(found.extra_fields["cmdb_discovered_by"], "AWS")
        self.assertEqual(
            found.extra_fields["cmdb_enriched_fields"], ["Owner: bob@example.com (AWS)"]
        )
        self.assertEqual(found.extra_fields["cmdb_difference_count"], 1)
        self.assertEqual(
            found.extra_fields["cmdb_differences"], ["Environment: CMDB 'Production', AWS 'test'"]
        )
        # What the resource holds is offered, never written into the item's field.
        self.assertEqual(as_read(found), before)
        self.assertNotIn("owner_email", found.extra_fields)
        self.assertEqual(gone.extra_fields["cmdb_status"], CMDB_ONLY)
        self.assertEqual(other.extra_fields["cmdb_status"], SOURCE_NOT_READ)
        self.assertEqual(bare.extra_fields["cmdb_status"], NO_IDENTIFIER)
        self.assertNotIn("cmdb_status", service.extra_fields)
        self.assertEqual(blank.extra_fields["cmdb_status"], NO_IDENTIFIER)
        for node in (gone, other, bare):
            self.assertNotIn("cmdb_differences", node.extra_fields)
            self.assertNotIn("cmdb_difference_count", node.extra_fields)

    def test_an_item_is_found_by_its_serial_number_too(self) -> None:
        server = item(serial_number=SERIAL, sys_class_name="cmdb_ci_server")
        lost = item("servicenow-2", "lost", serial_number="OTHER-SERIAL-9")
        discovered = index(("Ansible", [host(serial_number=SERIAL.lower(), fqdn="pay-db-01.corp")]))
        stamp_items([server, lost], discovered)
        self.assertEqual(server.extra_fields["cmdb_status"], IN_CMDB)
        self.assertEqual(server.extra_fields["cmdb_discovered_by"], "Ansible")
        self.assertIn(
            "Host name and address: pay-db-01.corp (Ansible)",
            server.extra_fields["cmdb_enriched_fields"],
        )
        self.assertNotIn("fqdn", server.extra_fields)
        self.assertEqual(lost.extra_fields["cmdb_status"], CMDB_ONLY)
        unread = item(serial_number=SERIAL)
        stamp_items([unread])
        self.assertEqual(unread.extra_fields["cmdb_status"], SOURCE_NOT_READ)

    def test_not_discovered_is_said_only_when_every_named_source_was_read(self) -> None:
        both = ["vmware|vm-101", "ansible|pay-web-01.corp"]
        ansible_only = index(("Ansible", [host()]))
        vm = item(runtime_bindings=both)
        stamp_items([vm], ansible_only)
        # The VMware tree would hold it and was not read: absence is not known.
        self.assertEqual(vm.extra_fields["cmdb_status"], SOURCE_NOT_READ)
        cloud = bound(serial_number="ec2a1b2c-3d4e")
        stamp_items([cloud], ansible_only)
        self.assertEqual(cloud.extra_fields["cmdb_status"], SOURCE_NOT_READ)
        vm = item(runtime_bindings=both)
        stamp_items([vm], index(("Ansible", [host()]), ("VMware", [machine("v", "x", "vm-9")])))
        self.assertEqual(vm.extra_fields["cmdb_status"], CMDB_ONLY)
        vm = item(runtime_bindings=both)
        stamp_items([vm], index(("VMware", [machine("v", "x", "vm-101")])))
        # Found where it was read; the unread source takes nothing from that.
        self.assertEqual(vm.extra_fields["cmdb_status"], IN_CMDB)

    def test_an_item_two_sources_discovered_names_both(self) -> None:
        ci = item(
            runtime_bindings=["vmware|vm-101", "ansible|pay-web-01.corp"], owner_email="a@x.io"
        )
        vm = machine("v", "pay-web-01")
        vm.extra_fields["tags"] = {"Owner": "b@x.io", "env": "prod"}
        managed = host("pay-web-01", fqdn="pay-web-01.corp", environment="test")
        stamp_items([ci], index(("VMware", [vm]), ("Ansible", [managed])))
        fields = ci.extra_fields
        self.assertEqual(fields["cmdb_discovered_by"], "VMware, Ansible")
        self.assertEqual(fields["cmdb_differences"], ["Owner: CMDB 'a@x.io', VMware 'b@x.io'"])
        # The first source that holds an element is the one offered.
        self.assertIn("Environment: prod (VMware)", fields["cmdb_enriched_fields"])
        self.assertNotIn("Environment: test (Ansible)", fields["cmdb_enriched_fields"])

    def test_a_host_is_found_by_its_first_label_when_one_name_has_no_domain(self) -> None:
        qualified = item(runtime_bindings=["ansible|pay-db-01.corp.example.com"])
        short = host(fqdn="pay-db-01")
        records = stamp_items([qualified], index(("Ansible", [short])))
        self.assertEqual(qualified.extra_fields["cmdb_status"], IN_CMDB)
        self.assertEqual(stamp_discovered("Ansible", [short], records, MAP), 1)
        bare = item(runtime_bindings=["ansible|app-02"])
        full = host("app-02.corp.example.com")
        records = stamp_items([bare], index(("Ansible", [full])))
        self.assertEqual(bare.extra_fields["cmdb_status"], IN_CMDB)
        self.assertEqual(stamp_discovered("Ansible", [full], records, MAP), 1)
        # Two domains are two hosts, and an address has no first label.
        elsewhere = item(runtime_bindings=["ansible|pay-db-01.other.example"])
        there = host("pay-db-01.corp.example.com")
        stamp_items([elsewhere], index(("Ansible", [there])))
        self.assertEqual(elsewhere.extra_fields["cmdb_status"], CMDB_ONLY)
        by_address = item(runtime_bindings=["ansible|10.0.0.5"])
        stamp_items([by_address], index(("Ansible", [host("h", ansible_host="10.1.1.1")])))
        self.assertEqual(by_address.extra_fields["cmdb_status"], CMDB_ONLY)
        twice = item(runtime_bindings=["ansible|web"])
        a, b = host("web.a.example"), host("web.b.example")
        records = stamp_items([twice], index(("Ansible", [a, b])))
        self.assertEqual(twice.extra_fields["cmdb_status"], AMBIGUOUS)
        self.assertEqual(stamp_discovered("Ansible", [a, b], records, MAP), 0)

    def test_no_more_differences_are_listed_than_a_field_holds(self) -> None:
        fields: Dict[str, object] = {}
        cmdb_first._say_differences(fields, [f"d{n}" for n in range(MAX_DIFFERENCES + 5)])
        self.assertEqual(fields["cmdb_difference_count"], MAX_DIFFERENCES + 5)
        self.assertEqual(fields["cmdb_differences"], [f"d{n}" for n in range(MAX_DIFFERENCES)])


class TestOneIdentifierNamesOneThing(unittest.TestCase):
    def test_an_identifier_on_two_resources_matches_neither(self) -> None:
        ci = item(runtime_bindings=["vmware|vm-101"], owner_email="a@x.io", dog_tag_apm="APM10001")
        first, second = machine("vc1-vm", "vm-a"), machine("vc2-vm", "other-machine")
        before = [as_read(first), as_read(second)]
        records = stamp_items([ci], index(("VMware", [first, second])))
        self.assertEqual(ci.extra_fields["cmdb_status"], AMBIGUOUS)
        self.assertNotIn("cmdb_discovered_by", ci.extra_fields)
        self.assertEqual(stamp_discovered("VMware", [first, second], records, MAP), 0)
        for node in (first, second):
            self.assertEqual(node.extra_fields["cmdb_status"], AMBIGUOUS)
            for name in ("cmdb_ci_name", "cmdb_supplied_fields", "cmdb_differences"):
                self.assertNotIn(name, node.extra_fields)
        self.assertEqual([as_read(first), as_read(second)], before)

    def test_an_identifier_two_items_claim_matches_neither(self) -> None:
        one = bound(owner_email="first@x.io")
        two = item(
            "servicenow-2", "dup", runtime_bindings=[f"aws|{INSTANCE_ID}"], owner_email="b@x"
        )
        alone = item("servicenow-3", "other", runtime_bindings=["aws|i-0other"])
        resource = instance()
        records = stamp_items([one, two, alone], index(("AWS", [resource])))
        self.assertEqual(one.extra_fields["cmdb_status"], AMBIGUOUS)
        self.assertEqual(two.extra_fields["cmdb_status"], AMBIGUOUS)
        self.assertEqual(alone.extra_fields["cmdb_status"], CMDB_ONLY)
        self.assertEqual(stamp_discovered("AWS", [resource], records, MAP), 0)
        self.assertEqual(resource.extra_fields["cmdb_status"], AMBIGUOUS)
        self.assertNotIn("cmdb_ci_name", resource.extra_fields)
        self.assertNotIn("cmdb_supplied_fields", resource.extra_fields)

    def test_two_items_with_one_serial_number_match_nothing(self) -> None:
        one = item(serial_number=SERIAL)
        two = item("servicenow-2", "copy", serial_number=SERIAL.lower())
        machine_host = host(serial_number=SERIAL)
        records = stamp_items([one, two], index(("Ansible", [machine_host])))
        self.assertEqual(one.extra_fields["cmdb_status"], AMBIGUOUS)
        self.assertEqual(stamp_discovered("Ansible", [machine_host], records, MAP), 0)
        self.assertEqual(machine_host.extra_fields["cmdb_status"], AMBIGUOUS)

    def test_one_usable_identifier_is_enough(self) -> None:
        ci = item(runtime_bindings=["vmware|vm-101", "ansible|pay-web-01"])
        first, second = machine("vc1-vm", "a"), machine("vc2-vm", "b")
        stamp_items([ci], index(("VMware", [first, second]), ("Ansible", [host("pay-web-01")])))
        self.assertEqual(ci.extra_fields["cmdb_status"], IN_CMDB)
        self.assertEqual(ci.extra_fields["cmdb_discovered_by"], "Ansible")


class TestDiscoveredResources(unittest.TestCase):
    def test_a_resource_says_whether_the_cmdb_holds_it(self) -> None:
        records = stamp_items(
            [bound(environment="Production", owner_email="ann@example.com", cost_center="CC-1")]
        )
        held = instance(tags={"env": "test"})
        missing = make_node(
            "aws-other", "other", depth=2, source="AWS", extra_fields={"identifier": "i-0other"}
        )
        region = make_node("aws-region", "us-east-2", depth=1, source="AWS")
        before = as_read(held)
        self.assertEqual(stamp_discovered("AWS", [held, missing, region], records, MAP), 1)
        self.assertEqual(held.extra_fields["cmdb_status"], IN_CMDB)
        self.assertEqual(held.extra_fields["cmdb_ci_name"], "pay-web-01")
        self.assertEqual(held.extra_fields["cmdb_ci_class"], "cmdb_ci_vm_instance")
        self.assertEqual(
            held.extra_fields["cmdb_supplied_fields"],
            ["Owner: ann@example.com", "Cost centre: CC-1"],
        )
        self.assertEqual(as_read(held), before)
        self.assertEqual(held.extra_fields["cmdb_difference_count"], 1)
        self.assertEqual(missing.extra_fields["cmdb_status"], NOT_IN_CMDB)
        self.assertNotIn("cmdb_ci_name", missing.extra_fields)
        self.assertEqual(region.extra_fields, {})

    def test_the_cmdbs_application_does_not_make_a_resource_tagged(self) -> None:
        # The tag posture and the quality score read the resource's own fields:
        # what the CMDB knows of it must not look like a tag it carries.
        vm = machine("vm", "pay-web-01", "vm-7")
        ci = item(runtime_bindings=["vmware|vm-7"], dog_tag_apm="APM10001", owner_email="a@x.io")
        posture, score, read_as = dog_tag_status(vm), score_nodes("VMware", [vm]), as_read(vm)
        records = stamp_items([ci], index(("VMware", [vm])))
        self.assertEqual(stamp_discovered("VMware", [vm], records, MAP), 1)
        self.assertEqual(
            vm.extra_fields["cmdb_supplied_fields"],
            ["Application a resource belongs to: APM10001", "Owner: a@x.io"],
        )
        self.assertNotIn("dog_tag_apm", vm.extra_fields)
        self.assertEqual(as_read(vm), read_as)
        self.assertEqual(dog_tag_status(vm), posture)
        self.assertEqual(score_nodes("VMware", [vm]), score)
        # The other way round: a tagged resource does not tag its item.
        tagged = instance(dog_tag_apm="APM10002")
        untagged = bound()
        stamp_items([untagged], index(("AWS", [tagged])))
        self.assertNotIn("dog_tag_apm", untagged.extra_fields)
        self.assertEqual(
            untagged.extra_fields["cmdb_enriched_fields"],
            ["Application a resource belongs to: APM10002 (AWS)"],
        )

    def test_an_ansible_host_is_held_by_its_serial_or_its_name(self) -> None:
        by_serial = item(serial_number=SERIAL, sys_class_name="cmdb_ci_server")
        by_name = item(
            "servicenow-2", "app-02", runtime_bindings=["ansible|app-02.corp"], support_group="Ops"
        )
        records = stamp_items([by_serial, by_name])
        first = host(serial_number=SERIAL)
        second = host("app-02", fqdn="APP-02.corp")
        template = make_node("awx-t", "deploy", source="Ansible", resource_type="AWXJobTemplate")
        self.assertEqual(stamp_discovered("Ansible", [first, second, template], records, MAP), 2)
        self.assertEqual(first.extra_fields["cmdb_ci_name"], "pay-web-01")
        self.assertEqual(second.extra_fields["cmdb_supplied_fields"], ["Support group: Ops"])
        self.assertNotIn("support_group", second.extra_fields)
        self.assertNotIn("cmdb_status", template.extra_fields)

    def test_another_sources_nodes_say_nothing(self) -> None:
        node = instance()
        self.assertEqual(stamp_discovered("GitHub", [node], stamp_items([bound()]), MAP), 0)
        self.assertNotIn("cmdb_status", node.extra_fields)
        ignored = Discovered()
        ignored.add_tree("GitHub", [node])
        self.assertEqual(ignored.providers, set())


class TestTheItemsRead(ConfigSandbox):
    """With the CMDB first an item's cost centre and support group are read with
    the request already made; off, the request is the one before."""

    TABLES = ServiceNowTables(ci_classes=("cmdb_ci_linux_server",))

    def _rows(self) -> Dict[str, List[Dict[str, Any]]]:
        rows = table_rows()
        server = dict(
            SERVER,
            **row(cost_center=field("cc1", "CC-100"), support_group=field("g1", "Platform Ops")),
        )
        rows["cmdb_ci_linux_server"] = [server]
        return rows

    def test_on_the_two_fields_are_asked_for_and_kept(self) -> None:
        api, plain = FakeTableApi(self._rows()), FakeTableApi(self._rows())
        tree = read(api, FakeFlags(**{FF_FEATURE_CMDB_FIRST: True}), self.TABLES)
        read(plain, None, self.TABLES)
        self.assertEqual([r["table"] for r in api.requests], [r["table"] for r in plain.requests])
        self.assertEqual(
            asked(api, "cmdb_ci_linux_server"), [*records.CI_FIELDS, *records.CMDB_FIRST_CI_FIELDS]
        )
        fields = tree[record_node_id(str(SERVER["sys_id"]["value"]))].extra_fields
        self.assertEqual(fields["cost_center"], "CC-100")
        self.assertEqual(fields["support_group"], "Platform Ops")

    def test_off_nothing_is_asked_for_and_a_blank_is_left_out(self) -> None:
        for flags in (None, FakeFlags()):
            with self.subTest(flags=flags):
                api = FakeTableApi(self._rows())
                tree = read(api, flags, self.TABLES)
                self.assertEqual(asked(api, "cmdb_ci_linux_server"), list(records.CI_FIELDS))
                fields = tree[record_node_id(str(SERVER["sys_id"]["value"]))].extra_fields
                self.assertNotIn("cost_center", fields)
                self.assertNotIn("support_group", fields)
        self.assertEqual(records.cmdb_first_fields(row(cost_center="")), {})


class TestRunOrder(ConfigSandbox):
    """The discovery sources' trees are read before the ServiceNow tree is pushed,
    and only a whole read is evidence of what exists."""

    def _manager(
        self, flags: Dict[str, bool], aws: Any, servicenow: Any, tripped: Tuple[str, ...] = ()
    ) -> Any:
        sources = [
            TreeStub(aws, "AWS", workspace="ws-aws"),
            TreeStub(servicenow, "ServiceNow", workspace="ws-sn"),
            TreeStub([make_node("gh-1", "repo", source="GitHub")], "GitHub", workspace="ws-gh"),
        ]
        mgr = bare_manager(sources, FakeFlags(**flags))
        scripted(mgr.state.lifecycle).tripped_sources = frozenset(tripped)
        return mgr

    def _run(
        self,
        flags: Dict[str, bool],
        aws: Any = None,
        servicenow: Any = None,
        tripped: Tuple[str, ...] = (),
    ) -> Tuple[Any, ResourceNode, ResourceNode]:
        ci = bound(environment="Production")
        cloud = instance(tags={"env": "prod", "Owner": "bob@example.com"})
        mgr = self._manager(
            flags,
            [cloud] if aws is None else aws,
            [ci] if servicenow is None else servicenow,
            tripped,
        )
        mgr.trees.push_model_trees()
        return mgr, ci, cloud

    def _unsettled(self, node: ResourceNode) -> bool:
        held: object = node.extra_fields.get(UNSETTLED_POSTURE_FIELDS)
        self.assertFalse(STAMPS & set(node.extra_fields))
        return held == sorted(STAMPS)

    def test_both_sides_say_what_the_other_holds_and_servicenow_is_still_pushed_first(
        self,
    ) -> None:
        mgr, ci, cloud = self._run(ON)
        pushed = [call.args[1] for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list]
        self.assertEqual(pushed, ["ws-sn", "ws-aws", "ws-gh"])
        self.assertEqual(ci.extra_fields["cmdb_status"], IN_CMDB)
        self.assertEqual(ci.extra_fields["cmdb_enriched_fields"], ["Owner: bob@example.com (AWS)"])
        self.assertEqual(cloud.extra_fields["cmdb_status"], IN_CMDB)
        self.assertEqual(cloud.extra_fields["cmdb_ci_name"], "pay-web-01")
        self.assertEqual(cloud.extra_fields["cmdb_difference_count"], 0)
        self.assertEqual(mgr.state.failed_sources, set())
        for node in (ci, cloud):
            self.assertNotIn(UNSETTLED_POSTURE_FIELDS, node.extra_fields)

    def test_a_resource_no_item_names_is_not_judged_while_items_are_held_back(self) -> None:
        """One of those ServiceNow held back may be its item (ADR 0085)."""
        other = make_node(
            "aws-other", "other", depth=2, source="AWS", extra_fields={"identifier": "i-0other"}
        )
        named = instance()
        mgr = self._manager(ON, [named, other], [bound()])
        snow = mgr.state.connectors[1]
        snow._state(untold_types=UntoldTypes(frozenset(), "why"))
        mgr.trees.push_model_trees()
        self.assertTrue(self._unsettled(other))
        self.assertEqual(named.extra_fields["cmdb_status"], IN_CMDB)
        self.assertNotIn(UNSETTLED_POSTURE_FIELDS, named.extra_fields)

    def test_the_bronze_copy_holds_the_stamps_and_every_field_as_it_was_read(self) -> None:
        ci = bound(environment="Production", dog_tag_apm="APM10001")
        cloud = instance(tags={"env": "prod"})
        read_as = {"ServiceNow": as_read(ci), "AWS": as_read(cloud)}
        mgr = self._manager(ON, [cloud], [ci])
        copied: Dict[str, Dict[str, Any]] = {}

        def keep(connector: Any, nodes: List[ResourceNode]) -> None:
            for node in nodes:
                copied[connector.source_name] = copy.deepcopy(node.extra_fields)

        with mock.patch.object(mgr.trees.copy, "keep_as_read", side_effect=keep):
            mgr.trees.push_model_trees()
        for source in ("ServiceNow", "AWS"):
            with self.subTest(source=source):
                fields = copied[source]
                self.assertEqual(fields["cmdb_status"], IN_CMDB)
                self.assertNotIn(UNSETTLED_POSTURE_FIELDS, fields)
                self.assertEqual(
                    {name: value for name, value in fields.items() if name not in STAMPS},
                    read_as[source],
                )
        self.assertNotIn("dog_tag_apm", copied["AWS"])
        self.assertEqual(
            copied["AWS"]["cmdb_supplied_fields"], ["Application a resource belongs to: APM10001"]
        )

    def test_with_the_flag_off_nothing_is_said_and_the_map_is_not_read(self) -> None:
        with mock.patch(
            "ardoq_sync.sync.cmdb_steps.load_data_elements", side_effect=DataElementError("x")
        ) as load:
            mgr, ci, cloud = self._run(OFF)
        load.assert_not_called()
        self.assertEqual(as_mock(mgr.state.ardoq.push_model_tree).call_count, 3)
        for node in (ci, cloud):
            self.assertNotIn("cmdb_status", node.extra_fields)
            self.assertNotIn(UNSETTLED_POSTURE_FIELDS, node.extra_fields)

    def test_a_map_that_contradicts_itself_stops_the_run_only_with_the_flag_on(self) -> None:
        mgr = self._manager(ON, [instance()], [bound()])
        with mock.patch(
            "ardoq_sync.sync.cmdb_steps.load_data_elements",
            side_effect=DataElementError("element 'Owner': is described twice"),
        ):
            with self.assertRaisesRegex(DataElementError, "described twice"):
                mgr.trees.push_model_trees()
        as_mock(mgr.state.ardoq.push_model_tree).assert_not_called()

    def test_without_a_whole_servicenow_tree_nothing_is_said_and_ardoq_keeps_its_values(
        self,
    ) -> None:
        with self.assertLogs("test.SyncManager", level="ERROR"):
            _, _, cloud = self._run(ON, servicenow=RuntimeError("down"))
        self.assertTrue(self._unsettled(cloud))
        _, _, cloud = self._run(ON, servicenow=[])
        self.assertTrue(self._unsettled(cloud))
        cloud = instance()
        mgr = self._manager(ON, [cloud], [bound()])
        mgr.state.failed_sources.add("ServiceNow")
        with self.assertLogs("test.SyncManager", level="INFO") as logs:
            mgr.trees.push_model_trees()
        self.assertIn("no whole ServiceNow tree is read this run", "\n".join(logs.output))
        self.assertTrue(self._unsettled(cloud))

    def test_a_servicenow_read_the_breaker_held_back_judges_nothing(self) -> None:
        # More of the CMDB went missing than the breaker allows: the items read
        # may be a part, so a resource without one is not known to lack one.
        held = instance()
        other = make_node(
            "aws-2", "other", depth=2, source="AWS", resource_type="AWS-EC2-Instance",
            extra_fields={"identifier": "i-0aaaaaaaaaaaaaaaa"},
        )  # fmt: skip
        ci = bound()
        mgr = self._manager(ON, [held, other], [ci], tripped=("ServiceNow",))
        with self.assertLogs("test.SyncManager", level="INFO") as logs:
            mgr.trees.push_model_trees()
        self.assertIn("no whole ServiceNow tree", "\n".join(logs.output))
        for node in (held, other, ci):
            self.assertTrue(self._unsettled(node))
        self.assertEqual(as_mock(mgr.state.ardoq.push_model_tree).call_count, 3)

    def test_a_discovery_read_the_breaker_held_back_is_no_evidence_of_absence(self) -> None:
        gone = item("servicenow-2", "gone?", runtime_bindings=["aws|i-0bbbbbbbbbbbbbbbb"])
        ci = bound()
        cloud = instance()
        mgr = self._manager(ON, [cloud], [ci, gone], tripped=("AWS",))
        with self.assertLogs("test.SyncManager", level="WARNING"):
            mgr.trees.push_model_trees()
        # Neither says "CMDB only, not discovered", so no broadcast fires.
        self.assertEqual(gone.extra_fields["cmdb_status"], SOURCE_NOT_READ)
        self.assertEqual(ci.extra_fields["cmdb_status"], SOURCE_NOT_READ)
        # The resources that were read are still judged against the whole CMDB.
        self.assertEqual(cloud.extra_fields["cmdb_status"], IN_CMDB)

    def test_a_comparison_that_fails_says_nothing_and_the_trees_are_still_pushed(self) -> None:
        ci, cloud = bound(), instance()
        mgr = self._manager(ON, [cloud], [ci])

        def half(nodes: List[ResourceNode], *_: Any) -> CmdbRecords:
            nodes[0].extra_fields["cmdb_status"] = IN_CMDB
            raise TypeError("unexpected value")

        with mock.patch("ardoq_sync.sync.cmdb_steps.stamp_cmdb_items", side_effect=half):
            with self.assertLogs("test.SyncManager", level="ERROR") as logs:
                mgr.trees.push_model_trees()
        self.assertIn("[ServiceNow] The comparison with the CMDB failed", "\n".join(logs.output))
        self.assertEqual(as_mock(mgr.state.ardoq.push_model_tree).call_count, 3)
        self.assertTrue(self._unsettled(ci))
        self.assertTrue(self._unsettled(cloud))
        mgr = self._manager(ON, [cloud], [bound()])
        with mock.patch("ardoq_sync.sync.cmdb_steps.stamp_discovered", side_effect=TypeError("x")):
            with self.assertLogs("test.SyncManager", level="ERROR"):
                mgr.trees.push_model_trees()
        self.assertTrue(self._unsettled(cloud))

    def test_a_discovery_source_that_cannot_be_read_fails_once_and_is_named_unread(self) -> None:
        with self.assertLogs("test.SyncManager", level="ERROR") as logs:
            mgr, ci, _ = self._run(ON, aws=RuntimeError("down"))
        self.assertEqual("\n".join(logs.output).count("[AWS] Model-tree read failed"), 1)
        self.assertEqual(mgr.state.failed_trees, {"AWS"})
        pushed = [call.args[1] for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list]
        self.assertEqual(pushed, ["ws-sn", "ws-gh"])
        self.assertEqual(ci.extra_fields["cmdb_status"], SOURCE_NOT_READ)

    def test_an_empty_discovery_tree_is_not_an_estate_without_resources(self) -> None:
        _, ci, _ = self._run(ON, aws=[])
        self.assertEqual(ci.extra_fields["cmdb_status"], SOURCE_NOT_READ)

    def test_a_discovery_source_that_already_failed_is_not_read(self) -> None:
        cloud = instance()
        mgr = self._manager(ON, [cloud], [bound()])
        mgr.state.failed_sources.add("AWS")
        mgr.trees.push_model_trees()
        self.assertNotIn("cmdb_status", cloud.extra_fields)


class TestWhatArdoqIsTold(MapperFieldsCase):
    """The mapper empties a field the sync owns and a node no longer supplies; a
    run that could not compare has no value, and the flag off owns nothing."""

    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = {
            name: DEFAULT_ATTRIBUTE_REGISTRY[name] for name in CMDB_FIRST_ATTRIBUTES
        }
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset(CMDB_FIRST_ATTRIBUTES)
        self.with_fields(["CMDB_Status", "CMDB_CI_Name", "Support_Group", *MAPPER_FIELDS])

    def test_a_run_that_could_not_compare_keeps_what_ardoq_holds(self) -> None:
        compared = make_node(source="AWS")
        fields = self.data(compared)["customFields"]
        self.assertIsNone(fields["CMDB_Status"])
        self.assertIsNone(fields["CMDB_CI_Name"])
        uncompared = make_node(source="AWS")
        keep_unsettled([uncompared])
        self.assertEqual(
            uncompared.extra_fields[UNSETTLED_POSTURE_FIELDS], sorted(CMDB_STAMPED_ATTRIBUTES)
        )
        fields = self.data(uncompared)["customFields"]
        self.assertNotIn("CMDB_Status", fields)
        self.assertNotIn("CMDB_CI_Name", fields)
        self.assertNotIn(UNSETTLED_POSTURE_FIELDS, fields)
        # A mark another step left is kept beside this one.
        marked = make_node(source="AWS", extra_fields={UNSETTLED_POSTURE_FIELDS: ["drift_status"]})
        keep_unsettled([marked])
        self.assertIn("drift_status", marked.extra_fields[UNSETTLED_POSTURE_FIELDS])

    def test_the_item_fields_are_owned_on_servicenow_only(self) -> None:
        for source, expected in (("ServiceNow", True), ("AWS", False), ("GitHub", False)):
            with self.subTest(source=source):
                fields = self.data(make_node(source=source))["customFields"]
                self.assertEqual("Support_Group" in fields, expected)
        self.assertNotIn("CMDB_Status", self.data(make_node(source="GitHub"))["customFields"])

    def test_with_the_flag_off_the_sync_owns_none_of_the_fields(self) -> None:
        active = Config.current()
        on = ardoq_settings(FakeFlags(**{FF_FEATURE_CMDB_FIRST: True}), active)
        # Another feature's gate may change other settings; these stay.
        self.assertEqual(on.attribute_registry, active.attribute_registry)
        self.assertEqual(on.attribute_registry_defaults, active.attribute_registry_defaults)
        off = ardoq_settings(FakeFlags(), active)
        self.assertEqual(off.attribute_registry, {})
        self.assertEqual(off.attribute_registry_defaults, frozenset())
        for source in ("ServiceNow", "AWS", "VMware", "Ansible"):
            with self.subTest(source=source):
                self.assertEqual(self.mapper.default_owned_fields(source, off), set())
                self.assertTrue(self.mapper.default_owned_fields(source, on))
        # A hand-kept Support_Group is therefore left alone, as before the feature.
        self.assertNotIn("Support_Group", self.mapper.default_owned_fields("ServiceNow", off))

    def test_a_field_the_operator_published_stays_the_operators(self) -> None:
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset(CMDB_FIRST_ATTRIBUTES) - {"support_group"}
        off = ardoq_settings(FakeFlags(), Config.current())
        self.assertEqual(off.attribute_registry, {"support_group": "Support_Group"})
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        untouched = Config.current()
        kept = ardoq_settings(FakeFlags(), untouched)
        self.assertEqual(kept.attribute_registry, untouched.attribute_registry)
        self.assertEqual(kept.attribute_registry_defaults, frozenset())


class TestTheBlueprint(unittest.TestCase):
    """Ardoq is asked for the fields, reports and views only with the flag on."""

    FIELDS = frozenset(DEFAULT_ATTRIBUTE_REGISTRY[name] for name in CMDB_FIRST_ATTRIBUTES)

    def _named(self, blueprint: Dict[str, Any]) -> Dict[str, List[str]]:
        return {
            "reports": [r["name"] for r in blueprint["reports"] if r["name"].startswith("CMDB")],
            "broadcasts": [
                b["name"] for b in blueprint["broadcasts"] if b["filter"]["field"] in self.FIELDS
            ],
            "viewpoints": [v["name"] for v in blueprint["viewpoints"] if "CMDB" in v["name"]],
            "widgets": [
                widget["workspace"]
                for dashboard in blueprint["dashboards"]
                for widget in dashboard["widgets"]
                if widget["field"] in self.FIELDS
            ],
        }

    def test_off_nothing_of_it_is_asked_for(self) -> None:
        empty: Dict[str, List[str]] = {
            "reports": [], "broadcasts": [], "viewpoints": [], "widgets": []
        }  # fmt: skip
        self.assertEqual(self._named(build_blueprint()), empty)
        for role in ("servicenow", "aws", "vmware", "ansible"):
            with self.subTest(role=role):
                held = {field.name for field in requirement_for(role).fields}
                self.assertEqual(held & self.FIELDS, set())

    def test_on_each_workspace_is_asked_for_the_fields_its_source_carries(self) -> None:
        named = self._named(build_blueprint(products=(PRODUCT_CMDB,)))
        self.assertEqual(named["reports"], ["CMDB Coverage", "CMDB Versus Discovered"])
        self.assertEqual(len(named["broadcasts"]), 2)
        self.assertEqual(named["viewpoints"], ["CMDB Coverage"])
        self.assertEqual(named["widgets"], ["servicenow", "azure", "aws", "gcp", "oci", "vmware"])
        on = (PRODUCT_CMDB,)
        item_fields = {field.name for field in requirement_for("servicenow", on).fields}
        self.assertLessEqual(
            {"CMDB_Status", "CMDB_Discovered_By", "CMDB_Enriched_Fields", "Support_Group"},
            item_fields,
        )
        self.assertNotIn("CMDB_CI_Name", item_fields)
        for role in ("aws", "vmware", "ansible"):
            with self.subTest(role=role):
                held = {field.name for field in requirement_for(role, on).fields}
                self.assertLessEqual({"CMDB_Status", "CMDB_CI_Name", "CMDB_Supplied_Fields"}, held)
                self.assertNotIn("Support_Group", held)
                self.assertNotIn("CMDB_Discovered_By", held)

    def test_the_flag_switches_the_product_on(self) -> None:
        self.assertEqual(products_switched_on(FakeFlags()), ())
        self.assertEqual(
            products_switched_on(FakeFlags(**{FF_FEATURE_CMDB_FIRST: True})), (PRODUCT_CMDB,)
        )


if __name__ == "__main__":
    unittest.main()
