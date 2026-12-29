"""The rules that grade a flow or a connection, and the file they are read from (ADR 0074)."""

import json
import unittest
from importlib import resources
from typing import Any, Dict, Sequence, Tuple

from ardoq_sync.data_flows import observed, rules
from ardoq_sync.data_flows.rules import FlowRulesError, flow_block, load_rules, parse_rules


def shipped() -> Dict[str, Any]:
    text = resources.files("ardoq_sync.data_flows").joinpath(rules.RULES_FILE)
    held: Dict[str, Any] = json.loads(text.read_text(encoding="utf-8"))
    return held


def changed(**values: Any) -> str:
    return json.dumps({**shipped(), **values})


class TestTheShippedRules(unittest.TestCase):
    def test_the_grades_are_the_closed_vocabulary_in_order(self) -> None:
        self.assertEqual(
            rules.GRADES,
            (
                "RECORDED",
                "LINEAGE",
                "OBSERVED CONNECTION",
                "DECLARED CONNECTION",
                "DEPENDENCY",
                "PERMITTED",
            ),
        )
        self.assertEqual(tuple(shipped()["grades"]), rules.GRADES)
        self.assertEqual(set(rules.GRADE_BASIS), set(rules.GRADES))
        self.assertEqual(rules.GRADE_BASIS[rules.LINEAGE], rules.BASIS_LINEAGE)
        self.assertEqual(rules.GRADE_BASIS[rules.OBSERVED_CONNECTION], rules.BASIS_OBSERVED)
        self.assertEqual(rules.GRADE_BASIS[rules.RECORDED], rules.BASIS_DECLARED)

    def test_each_type_has_its_grade_its_start_and_its_direction(self) -> None:
        held = load_rules()
        found = {
            rule.relationship_type: (rule.grade, rule.starts_from, rule.data) for rule in held.types
        }
        self.assertEqual(
            found,
            {
                "Flows To": (rules.RECORDED, "source", "from to"),
                "RECEIVES_DATA_FROM": (rules.RECORDED, "target", "from to"),
                "EXCHANGES_DATA_WITH": (rules.RECORDED, "source", "both ways"),
                rules.FEEDS: (rules.LINEAGE, "source", "from to"),
                rules.DELIVERS_TO: (rules.LINEAGE, "source", "from to"),
                "DEPENDS_ON": (rules.DEPENDENCY, "source", "not reported"),
                "CONSUMES": (rules.DEPENDENCY, "source", "not reported"),
                "CONNECTS_TO": (rules.DEPENDENCY, "source", "not reported"),
                "CONNECTED_BY": (rules.DEPENDENCY, "target", "not reported"),
            },
        )
        self.assertEqual(held.types_of(rules.LINEAGE), (rules.FEEDS, rules.DELIVERS_TO))
        self.assertEqual(held.graded_types, tuple(found))

    def test_a_permission_is_of_no_flow_type(self) -> None:
        held = load_rules()
        self.assertEqual(held.permitted_types, ("CONNECTS",))
        self.assertEqual(
            held.permitted_sources, ("AwsIam", "EntraID", "GCPIdentity", "OCIIdentity")
        )
        self.assertFalse(set(held.permitted_types) & set(held.graded_types))
        self.assertEqual(held.permitted_grade, rules.PERMITTED)
        self.assertEqual(held.observed_grade, rules.OBSERVED_CONNECTION)
        self.assertEqual(held.declared_flow_grade, rules.RECORDED)

    def test_the_vocabularies_and_the_shared_services_are_read(self) -> None:
        held = load_rules()
        self.assertEqual(held.styles, ("synchronous", "event", "batch", "file"))
        self.assertEqual(
            held.sensitivities, ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED", "SECRET")
        )
        self.assertEqual(
            held.application_links, ("REALIZED_BY", "SUPPORTED_BY", "RUNS_ON", "CONTAINS")
        )
        services = {service.category: service for service in held.shared_services}
        self.assertEqual(
            list(services),
            [
                "DNS",
                "Directory",
                "Time",
                "Monitoring",
                "Backup",
                "Patching",
                "Proxy",
                "Load balancer",
            ],
        )
        self.assertEqual(services["DNS"].ports, (53,))
        self.assertEqual(services["Backup"].ports, ())
        self.assertEqual(services["Backup"].applications, ())


class TestAFileThatIsRefused(unittest.TestCase):
    def refused(self, text: str, words: str) -> None:
        with self.assertRaises(FlowRulesError) as raised:
            parse_rules(text)
        self.assertIn(words, str(raised.exception))

    def test_what_is_not_the_file(self) -> None:
        self.refused("{", "not valid JSON")
        self.refused("[]", "must hold exactly")
        self.refused(json.dumps({**shipped(), "extra": 1}), "must hold exactly")
        self.refused(" " * (rules.MAX_RULES_BYTES + 1), "larger than")

    def test_a_grade_or_a_direction_outside_the_vocabulary(self) -> None:
        self.refused(changed(grades=["RECORDED"]), "grades must be")
        first = shipped()["relationshipTypes"][0]
        for key, value, words in (
            ("grade", "PERMITTED", "one of RECORDED, LINEAGE, DEPENDENCY"),
            ("grade", "GUESSED", "one of"),
            ("from", "middle", "one of source, target"),
            ("data", "sideways", "one of"),
        ):
            self.refused(changed(relationshipTypes=[{**first, key: value}]), words)
        self.refused(changed(relationshipTypes=[{**first, "more": 1}]), "exactly")
        self.refused(changed(relationshipTypes=[]), "not empty")
        self.refused(changed(relationshipTypes=[first, first]), "twice")
        self.refused(changed(declaredFlowGrade="LINEAGE"), "one of RECORDED")
        self.refused(changed(observedGrade="RECORDED"), "one of OBSERVED CONNECTION")
        self.refused(changed(permittedGrade="RECORDED"), "one of PERMITTED")

    def test_a_permitted_type_that_is_a_flow_type(self) -> None:
        self.refused(changed(permittedTypes=["Flows To"]), "may not be a relationship type")

    def test_a_word_a_statement_could_not_quote(self) -> None:
        for word in ("it's", "a\\b", "x; DROP", "", "a" * 81, "(53|", 7, None):
            with self.subTest(word=word):
                self.refused(changed(applicationLinks=[word]), "letters, digits")
        self.refused(changed(styles="batch"), "must be a list")
        self.refused(changed(styles=["batch", "batch"]), "twice")

    def test_a_shared_service_that_is_not_one(self) -> None:
        service = {"category": "DNS", "ports": [53], "applications": []}
        for bad, words in (
            ({**service, "ports": [0]}, "must be a port"),
            ({**service, "ports": [65536]}, "must be a port"),
            ({**service, "ports": [True]}, "must be a port"),
            ({**service, "ports": ["53"]}, "must be a port"),
            ({**service, "ports": "53"}, "list of at most"),
            ({**service, "ports": list(range(1, rules.MAX_PORTS + 2))}, "list of at most"),
            ({**service, "applications": ["o'brien"]}, "letters, digits"),
            ({**service, "applications": "orders"}, "list of at most"),
            ({**service, "category": "D'NS"}, "letters, digits"),
            ({"category": "DNS", "ports": [53]}, "exactly"),
        ):
            with self.subTest(bad=bad):
                self.refused(changed(sharedServices=[bad]), words)
        self.refused(changed(sharedServices=[service, service]), "twice")
        self.refused(changed(sharedServices={}), "list of at most")

    def test_ports_and_applications_are_kept_once_in_order_and_lower_cased(self) -> None:
        service = {"category": "Backup", "ports": [9, 3, 9], "applications": ["Orders", "APM00043"]}
        held = parse_rules(changed(sharedServices=[service])).shared_services[0]
        self.assertEqual(held.ports, (3, 9))
        self.assertEqual(held.applications, ("apm00043", "orders"))


class TestWhatWasLookedForAndWhatIsBounded(unittest.TestCase):
    def refused(self, text: str, words: str) -> None:
        with self.assertRaises(FlowRulesError) as raised:
            parse_rules(text)
        self.assertIn(words, str(raised.exception))

    def test_the_sources_that_record_and_that_observe_are_rows_of_the_file(self) -> None:
        held = load_rules()
        self.assertEqual(
            [(source.source, source.state_field) for source in held.recording_sources],
            [
                ("ArchitectureAsCode", ""),
                ("Collibra", "collibra_flows"),
                ("Databricks", "data_lineage_status"),
                ("ServiceNow", rules.CMDB_FLOWS_FIELD),
                # Each cloud states what a channel delivers to, and says on a
                # messaging resource whether it was read.
                ("AWS", "messaging_read_status"),
                ("Azure", "messaging_read_status"),
                ("GCP", "messaging_read_status"),
                ("OCI", "messaging_read_status"),
            ],
        )
        self.assertEqual(
            [(source.source, source.state_field) for source in held.observing_sources],
            [
                ("VMware", "vmware_dependency_status"),
                # The state every reader of a cloud's logs writes (ADR 0080).
                ("AWS", observed.STATUS_FIELD),
                ("Azure", observed.STATUS_FIELD),
                ("GCP", observed.STATUS_FIELD),
                ("OCI", observed.STATUS_FIELD),
                # And the one of the traces of its workloads (ADR 0089).
                ("Kubernetes", observed.STATUS_FIELD),
            ],
        )
        self.assertEqual(held.host_classes, ("Infrastructure CI",))
        # Another source that observes is one more row, and it is read.
        more = shipped()["observingSources"] + [{"source": "Flow_Logs", "stateField": "seen"}]
        added = parse_rules(changed(observingSources=more)).observing_sources
        self.assertEqual(added[-1], rules.StatedSource("Flow_Logs", "seen"))

    def test_a_source_row_that_is_not_one_is_refused(self) -> None:
        row = {"source": "VMware", "stateField": "vmware_dependency_status"}
        cases: Sequence[Tuple[object, str]] = (
            ({}, "list of at most"),
            ([row] * (rules.MAX_SOURCES + 1), "list of at most"),
            ([row, row], "twice"),
            ([{"source": "VMware"}], "must hold exactly"),
            ([{**row, "more": 1}], "must hold exactly"),
            (["VMware"], "must hold exactly"),
            ([{**row, "stateField": "it's"}], "stateField must be"),
            ([{**row, "stateField": "Upper"}], "stateField must be"),
            ([{**row, "stateField": "a" * 65}], "stateField must be"),
            ([{**row, "stateField": "a b"}], "stateField must be"),
            ([{**row, "stateField": 7}], "stateField must be"),
            ([{**row, "stateField": None}], "stateField must be"),
            ([{**row, "source": "x'; DROP"}], "letters, digits"),
        )
        for key in ("recordingSources", "observingSources"):
            for bad, words in cases:
                with self.subTest(key=key, bad=bad):
                    self.refused(changed(**{key: bad}), words)
        self.assertEqual(parse_rules(changed(observingSources=[])).observing_sources, ())
        self.assertEqual(
            len(
                parse_rules(
                    changed(
                        observingSources=[
                            {"source": f"S{number}", "stateField": "a" * 64}
                            for number in range(rules.MAX_SOURCES)
                        ]
                    )
                ).observing_sources
            ),
            rules.MAX_SOURCES,
        )

    def test_the_protocols_are_a_closed_list_that_never_names_other(self) -> None:
        held = load_rules()
        self.assertIn("HTTPS", held.protocols)
        self.assertIn("SFTP", held.protocols)
        self.assertNotIn(rules.OTHER_PROTOCOL, held.protocols)
        self.assertEqual(rules.OTHER_PROTOCOL, "Other")
        self.assertEqual(len({name.lower() for name in held.protocols}), len(held.protocols))
        self.refused(changed(protocols="HTTPS"), "list of at most")
        self.refused(changed(protocols=["P"] * (rules.MAX_PROTOCOLS + 1)), "list of at most")
        self.refused(changed(protocols=["HTTPS", "https"]), "twice, case ignored")
        self.refused(changed(protocols=["HTTPS", "other"]), "names Other")
        self.refused(changed(protocols=["it's"]), "letters, digits")
        self.assertEqual(parse_rules(changed(protocols=["Kafka"])).protocols, ("Kafka",))
        full = [f"P{number}" for number in range(rules.MAX_PROTOCOLS)]
        self.assertEqual(len(parse_rules(changed(protocols=full)).protocols), rules.MAX_PROTOCOLS)

    def test_the_applications_shown_for_one_end_are_bounded(self) -> None:
        self.assertEqual(load_rules().max_applications_per_end, 5)
        for bad in (0, -1, rules.MAX_APPLICATIONS_PER_END + 1, True, "5", 2.0, None):
            with self.subTest(bad=bad):
                self.refused(changed(maxApplicationsPerEnd=bad), "whole number, 1 to")
        for good in (1, rules.MAX_APPLICATIONS_PER_END):
            held = parse_rules(changed(maxApplicationsPerEnd=good))
            self.assertEqual(held.max_applications_per_end, good)


class TestWhatASourceGrants(unittest.TestCase):
    def test_the_grants_are_listed_once_in_order(self) -> None:
        fields: Dict[str, Any] = {"name": "client"}
        rules.state_grants(fields, ["b", "a", "b"])
        self.assertEqual(fields, {"name": "client", rules.ACCESS_GRANTS_FIELD: ["a", "b"]})
        self.assertEqual(rules.ACCESS_GRANTS_FIELD, "access_grants")

    def test_a_record_that_holds_no_grant_is_left_as_it_was(self) -> None:
        fields: Dict[str, Any] = {"name": "client"}
        rules.state_grants(fields, [])
        self.assertEqual(fields, {"name": "client"})


class TestAFlowBlock(unittest.TestCase):
    def test_a_block_is_its_known_keys_as_text(self) -> None:
        block = {
            "data": " Card payments ",
            "sensitivity": "CONFIDENTIAL",
            "style": "batch",
            "protocol": "SFTP",
            "authentication": "SSH key",
            "purpose": "Nightly settlement",
        }
        self.assertEqual(flow_block(block, "flow"), {**block, "data": "Card payments"})
        # A block that names no direction holds none: the relationship's own is kept.
        self.assertEqual(tuple(flow_block(block, "flow")), rules.FLOW_KEYS[:-1])
        for direction in rules.FLOW_DIRECTIONS:
            stated = flow_block({**block, "direction": direction}, "flow")
            self.assertEqual(tuple(stated), rules.FLOW_KEYS)
            self.assertEqual(stated["direction"], direction)
        self.assertEqual(rules.FLOW_DIRECTIONS, ("from_to", "to_from", "both"))
        self.assertEqual(flow_block({"protocol": "HTTPS"}, "flow"), {"protocol": "HTTPS"})

    def test_what_is_no_block_is_refused_by_name(self) -> None:
        cases: Sequence[Tuple[object, str]] = (
            ({}, "not empty"),
            ([], "not empty"),
            ("HTTPS", "not empty"),
            ({"sender": "x"}, "unsupported keys"),
            ({"style": "carrier pigeon"}, "must be one of"),
            ({"sensitivity": "confidential"}, "must be one of"),
            ({"direction": "sideways"}, "must be one of"),
            ({"direction": "Both"}, "must be one of"),
            ({"protocol": ""}, "line of text"),
            ({"protocol": "  "}, "line of text"),
            ({"protocol": 443}, "line of text"),
            ({"purpose": "a\nb"}, "line of text"),
            ({"data": "x" * (rules.MAX_FLOW_TEXT_LENGTH + 1)}, "line of text"),
        )
        for bad, words in cases:
            with self.subTest(bad=bad), self.assertRaises(FlowRulesError) as raised:
                flow_block(bad, "relationships[0].flow")
            self.assertIn("relationships[0].flow", str(raised.exception))
            self.assertIn(words, str(raised.exception))


if __name__ == "__main__":
    unittest.main()
