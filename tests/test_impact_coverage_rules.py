"""The rules of impact and review coverage, and the file they are read from (ADR 0077)."""

import json
import unittest
from importlib import resources
from typing import Any, Dict, List, Set

from ardoq_sync import (
    architecture_decisions,
    collibra_relation_rules,
    models,
    servicenow_vocabulary,
)
from ardoq_sync.architecture import ardoq_blueprint, calm_projection
from ardoq_sync.architecture.cloud_network_catalogue import NETWORK_REFERENCE_TYPES
from ardoq_sync.azure_migrate_fields import DEPENDENCY_REFERENCE_NAME
from ardoq_sync.canonical import ai_governance, hosting_exposure_sql, relationships
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS
from ardoq_sync.connectors import servicenow_ai, servicenow_ham, servicenow_records, servicenow_sam
from ardoq_sync.data_flows import rules as flow_rules
from ardoq_sync.hosting_exposure import rules as hosting_rules
from ardoq_sync.impact_coverage import rules
from ardoq_sync.impact_coverage.rules import (
    EFFECT_AFFECTED,
    EFFECT_NONE,
    EFFECT_POSSIBLY,
    ImpactRulesError,
    load_rules,
    parse_rules,
)
from ardoq_sync.sync.link_steps import LINK_STEPS


def shipped() -> Dict[str, Any]:
    text = resources.files("ardoq_sync.impact_coverage").joinpath(rules.RULES_FILE)
    held: Dict[str, Any] = json.loads(text.read_text(encoding="utf-8"))
    return held


def changed(**values: Any) -> str:
    return json.dumps({**shipped(), **values})


def written_types() -> Set[str]:
    """Every relationship type the code itself writes into the staged data or
    states between two sources. A type an architecture file names in its own
    words is not among them, and is held to be of no known direction."""
    types: Set[str] = {
        relationships.CONTAINS,
        relationships.CONNECTS,
        relationships.REFERENCE,
        relationships.SUPPORTED_BY,
        relationships.REALIZED_BY,
        relationships.STANDARDIZED_ON,
        ai_governance.GROUNDED_ON,
        architecture_decisions.GOVERNS,
        *servicenow_vocabulary.RELATIONSHIP_TYPES.values(),
        *servicenow_vocabulary.FLOW_RELATIONSHIP_TYPES.values(),
        *servicenow_records.PLACEMENT_RELATIONSHIP_TYPES.values(),
        servicenow_ai.DEPLOYED_AS,
        servicenow_ai.INSTANCE_OF,
        servicenow_ham.INSTANCE_OF,
        servicenow_sam.INSTANCE_OF,
        collibra_relation_rules.FLOWS_TO,
        collibra_relation_rules.CONNECTS,
        calm_projection.FLOWS_TO,
        models.DEFAULT_REF_TYPE_CONTAINS,
        models.DEFAULT_REF_TYPE_CONNECTS,
        models.DEFAULT_REF_TYPE_USES,
        models.DEFAULT_REF_TYPE_FLOWS_TO,
        DEPENDENCY_REFERENCE_NAME,
        *(name for _, name, _ in NETWORK_REFERENCE_TYPES),
        # The reference types sent by name; one sent by a number of its own is
        # a link between two sources, and those are the link types below.
        *(kind.expected_name for kind in ardoq_blueprint.REFERENCE_TYPES if not kind.numeric),
        *(rule.relationship_type for rule in flow_rules.load_rules().types),
        *hosting_rules.load_rules().relation_types,
        *hosting_exposure_sql.LINK_TYPES,
    }
    return types


class TestTheDirectionTable(unittest.TestCase):
    def test_every_type_the_code_writes_has_a_direction(self) -> None:
        held = load_rules().direction_of
        written = written_types()
        self.assertGreater(len(written), 25)
        self.assertEqual(sorted(written - set(held)), [])

    def test_a_type_the_code_writes_and_the_table_lacks_is_found(self) -> None:
        # The check above is one that can fail: without an entry it does.
        fewer = [entry for entry in shipped()["failureDirections"] if entry["type"] != "DEPENDS_ON"]
        held = parse_rules(changed(failureDirections=fewer)).direction_of
        self.assertEqual(sorted(written_types() - set(held)), ["DEPENDS_ON"])

    def test_the_table_holds_no_type_nothing_writes(self) -> None:
        self.assertEqual(sorted(set(load_rules().direction_of) - written_types()), [])

    def test_a_connection_states_no_direction(self) -> None:
        held = load_rules()
        self.assertEqual(
            set(held.undirected_types),
            {
                "CONNECTS",
                "Connects",
                "CONNECTS_TO",
                "CONNECTED_BY",
                "REFERENCE",
                "REALIZES",
                "DEPLOYED_AS",
                "INSTANCE_OF",
                "Peers With",
                "Attached To",
            },
        )
        for kind in held.undirected_types:
            direction = held.direction_of[kind]
            self.assertFalse(direction.known, kind)
            self.assertNotIn(kind, held.types_with(EFFECT_AFFECTED, True))
            self.assertNotIn(kind, held.types_with(EFFECT_AFFECTED, False))

    def test_what_needs_a_thing_fails_with_it_and_not_the_other_way(self) -> None:
        held = load_rules().direction_of
        needs = (
            "DEPENDS_ON",
            "CONSUMES",
            "Uses",
            "RUNS_ON",
            "SUPPORTED_BY",
            "REALIZED_BY",
            "STANDARDIZED_ON",
            "GROUNDED_ON",
            "Located In",
            "Routes Through",
        )
        for kind in needs:
            self.assertEqual(
                (held[kind].source_fails, held[kind].target_fails),
                (EFFECT_NONE, EFFECT_AFFECTED),
                kind,
            )
        # A call one server was seen to make is no proof it cannot do without.
        self.assertEqual(
            (held["Depends On"].source_fails, held["Depends On"].target_fails),
            (EFFECT_NONE, EFFECT_POSSIBLY),
        )

    def test_data_and_containment_travel_from_the_source(self) -> None:
        held = load_rules().direction_of
        for kind in ("CONTAINS", "Contains", "Flows To", "FEEDS", "DELIVERS_TO"):
            self.assertEqual(
                (held[kind].source_fails, held[kind].target_fails),
                (EFFECT_AFFECTED, EFFECT_POSSIBLY),
                kind,
            )
        received = held["RECEIVES_DATA_FROM"]
        self.assertEqual(
            (received.source_fails, received.target_fails), (EFFECT_POSSIBLY, EFFECT_AFFECTED)
        )
        for kind in ("EXCHANGES_DATA_WITH", "CLUSTER_IS_CLOUD_RESOURCE"):
            self.assertEqual(
                (held[kind].source_fails, held[kind].target_fails),
                (EFFECT_AFFECTED, EFFECT_AFFECTED),
                kind,
            )
        machine = held["CLUSTER_RUNS_ON_INSTANCE"]
        self.assertEqual(
            (machine.source_fails, machine.target_fails), (EFFECT_NONE, EFFECT_POSSIBLY)
        )

    def test_a_rule_a_record_or_a_finding_carries_no_failure(self) -> None:
        held = load_rules()
        silent = {
            "Governed By",
            "MANAGED_AS_CODE",
            "ConformsTo",
            "Affects",
            "Targets",
            "GOVERNS",
            "Governs",
        }
        self.assertEqual(
            set(held.types_with(EFFECT_NONE, True)) & set(held.types_with(EFFECT_NONE, False)),
            silent,
        )

    def test_every_type_is_in_exactly_one_effect_for_each_end(self) -> None:
        held = load_rules()
        for source_fails in (True, False):
            listed: List[str] = []
            for effect in rules.EFFECTS:
                listed += held.types_with(effect, source_fails)
            self.assertEqual(sorted(listed), sorted(held.direction_of))

    def test_the_lineage_types_are_the_ones_the_flow_rules_grade_as_lineage(self) -> None:
        lineage = {
            rule.relationship_type
            for rule in flow_rules.load_rules().types
            if rule.grade == "LINEAGE"
        }
        self.assertEqual(set(load_rules().lineage_types), lineage)


class TestTheShippedRules(unittest.TestCase):
    def test_the_walk_is_five_steps_and_bounded(self) -> None:
        held = load_rules()
        self.assertEqual((held.max_steps, held.max_entities_per_step), (5, 2000))

    def test_every_source_named_is_one_the_tables_know(self) -> None:
        held = load_rules()
        named = {
            *held.declared_sources,
            *held.dependency_sources,
            *held.tagged_sources,
            *(source for area in held.areas for source in area.sources),
            *(source for doubt in held.doubted for source in doubt.sources),
        }
        self.assertEqual(sorted(named - set(SOURCE_TABLE_TOKENS)), [])

    def test_the_sources_of_each_list_are_the_ones_named(self) -> None:
        held = load_rules()
        # The sources a person or a record states a relationship in.
        self.assertEqual(
            held.declared_sources,
            (
                "ArchitectureAsCode",
                "ServiceNow",
                "Collibra",
                "Entrio",
                "Jira",
                "Lucidchart",
                "IriusRisk",
                "IriusRiskLibrary",
            ),
        )
        # The sources that can state that one thing depends on another.
        self.assertEqual(
            held.dependency_sources,
            ("ServiceNow", "ArchitectureAsCode", "Collibra", "Databricks", "VMware"),
        )
        # A running resource that can carry a key is one the infrastructure is read from.
        infrastructure = {area.area: area.sources for area in held.areas}[rules.AREA_INFRASTRUCTURE]
        self.assertEqual(sorted(held.tagged_sources), sorted(infrastructure))
        self.assertEqual(len(held.tagged_sources), 6)

    def test_each_area_is_answered_by_the_sources_that_can_say_it(self) -> None:
        clouds = ("Azure", "AWS", "GCP", "OCI")
        self.assertEqual(
            {area.area: area.sources for area in load_rules().areas},
            {
                rules.AREA_COMPOSITION: ("ArchitectureAsCode", "GitHub"),
                rules.AREA_TECHNOLOGY: (
                    "ArchitectureAsCode",
                    "GitHub",
                    "Kubernetes",
                    *clouds,
                    "VMware",
                ),
                rules.AREA_INFRASTRUCTURE: (*clouds, "VMware", "Kubernetes"),
                rules.AREA_EXPOSURE: (*clouds, "Kubernetes"),
                rules.AREA_DATA_FLOWS: (
                    "ArchitectureAsCode",
                    "ServiceNow",
                    "Collibra",
                    "Databricks",
                ),
                rules.AREA_OWNERSHIP: ("ServiceNow", "ArchitectureAsCode"),
                rules.AREA_RECOVERY: ("ArchitectureAsCode",),
                rules.AREA_COST: (),
                # What the two engines found of a design is staged with the design.
                rules.AREA_POLICY: ("ArchitectureAsCode",),
                rules.AREA_DRIFT: ("ArchitectureAsCode",),
                rules.AREA_DECISIONS: ("ServiceNow", "ArchitectureAsCode"),
                # The scoring is a source of its own, read after the others.
                rules.AREA_SCORECARD: ("ArchitectureScorecard",),
                rules.AREA_CAPABILITIES: (*clouds, "VMware"),
            },
        )

    def test_the_areas_are_the_thirteen_of_a_review_in_order(self) -> None:
        held = load_rules()
        self.assertEqual(tuple(area.area for area in held.areas), rules.REVIEW_AREAS)
        self.assertEqual(len(rules.REVIEW_AREAS), 13)
        # The areas added later are the last: the eight before them keep their order.
        self.assertEqual(
            rules.REVIEW_AREAS[8:],
            (
                rules.AREA_POLICY,
                rules.AREA_DRIFT,
                rules.AREA_DECISIONS,
                rules.AREA_SCORECARD,
                rules.AREA_CAPABILITIES,
            ),
        )
        self.assertEqual(rules.REVIEW_AREAS[7], rules.AREA_COST)
        kinds = {area.area: area.kind for area in held.areas}
        self.assertEqual(kinds.pop(rules.AREA_COST), rules.KIND_FINOPS)
        self.assertEqual(set(kinds.values()), {rules.KIND_RECORDS})
        for area in held.areas:
            # Cost is answered by whichever source gave cost rows.
            self.assertEqual(bool(area.sources), area.area != rules.AREA_COST, area.area)

    def test_a_running_resource_area_is_not_answered_by_the_cmdb(self) -> None:
        held = {area.area: area.sources for area in load_rules().areas}
        for area in (rules.AREA_INFRASTRUCTURE, rules.AREA_EXPOSURE):
            self.assertNotIn("ServiceNow", held[area], area)
            self.assertLessEqual(set(held[area]), set(hosting_rules.load_rules().running_sources))

    def test_the_links_are_the_ones_the_sync_makes_in_its_order(self) -> None:
        held = load_rules()
        self.assertEqual([link.link for link in held.links], [step.name for step in LINK_STEPS])
        by_status: Dict[str, List[str]] = {}
        for link in held.links:
            by_status.setdefault(link.status, []).append(link.link)
        self.assertEqual(
            by_status,
            {
                rules.LINK_CARRIED: ["repository", "runtime", "terraform", "kubernetes"],
                rules.LINK_NOT_CARRIED: ["threat_engine"],
                rules.LINK_PARTLY: [
                    "threat_model",
                    "servicenow",
                    "aws_iam",
                    "gcp_identity",
                    "oci_identity",
                    "design",
                    "merged_record",
                ],
            },
        )
        for link in held.links:
            self.assertEqual(bool(link.held_in), link.status != rules.LINK_NOT_CARRIED, link.link)
            self.assertEqual(bool(link.gap), link.status != rules.LINK_CARRIED, link.link)

    def test_the_rules_are_read_once(self) -> None:
        self.assertIs(load_rules(), load_rules())


class TestRulesThatAreRefused(unittest.TestCase):
    def refused(self, text: str) -> None:
        with self.assertRaises(ImpactRulesError):
            parse_rules(text)

    def test_text_that_is_no_rules_file(self) -> None:
        self.refused("{")
        self.refused("[]")
        self.refused(json.dumps({**shipped(), "another": 1}))
        without = shipped()
        del without["maxSteps"]
        self.refused(json.dumps(without))
        self.refused(" " * (rules.MAX_RULES_BYTES + 1))

    def test_the_comment_may_be_left_out(self) -> None:
        without = shipped()
        del without["$comment"]
        self.assertEqual(parse_rules(json.dumps(without)), load_rules())

    def test_a_bound_that_is_no_whole_number_in_range(self) -> None:
        for value in (0, -1, rules.MAX_STEPS + 1, True, 2.0, "5", None):
            self.refused(changed(maxSteps=value))
        for value in (0, rules.MAX_ENTITIES_PER_STEP + 1, False, "2000"):
            self.refused(changed(maxEntitiesPerStep=value))
        held = parse_rules(
            changed(maxSteps=rules.MAX_STEPS, maxEntitiesPerStep=rules.MAX_ENTITIES_PER_STEP)
        )
        self.assertEqual(held.max_steps, rules.MAX_STEPS)
        self.assertEqual(parse_rules(changed(maxSteps=1, maxEntitiesPerStep=1)).max_steps, 1)

    def test_a_direction_out_of_form(self) -> None:
        good = {"type": "DEPENDS_ON", "sourceFails": EFFECT_NONE, "targetFails": EFFECT_AFFECTED}
        self.assertTrue(
            parse_rules(changed(failureDirections=[good], lineageTypes=[], doubtedDirections=[]))
        )
        self.refused(changed(failureDirections=[]))
        self.refused(changed(failureDirections="DEPENDS_ON"))
        self.refused(changed(failureDirections=[good, good], lineageTypes=[], doubtedDirections=[]))
        self.refused(
            changed(
                failureDirections=[{**good, "sourceFails": "broken"}],
                lineageTypes=[],
                doubtedDirections=[],
            )
        )
        self.refused(
            changed(
                failureDirections=[{**good, "targetFails": ""}],
                lineageTypes=[],
                doubtedDirections=[],
            )
        )
        self.refused(
            changed(
                failureDirections=[{**good, "type": "IT'S"}], lineageTypes=[], doubtedDirections=[]
            )
        )
        self.refused(
            changed(
                failureDirections=[{**good, "type": " X"}], lineageTypes=[], doubtedDirections=[]
            )
        )
        self.refused(
            changed(failureDirections=[{**good, "more": 1}], lineageTypes=[], doubtedDirections=[])
        )
        self.refused(
            changed(
                failureDirections=[{"type": "DEPENDS_ON"}], lineageTypes=[], doubtedDirections=[]
            )
        )
        self.refused(
            changed(
                failureDirections=[good] * (rules.MAX_DIRECTIONS + 1),
                lineageTypes=[],
                doubtedDirections=[],
            )
        )

    def test_a_lineage_type_of_no_direction(self) -> None:
        self.refused(changed(lineageTypes=["NOT_IN_THE_TABLE"]))
        self.refused(changed(lineageTypes=["FEEDS", "FEEDS"]))

    def test_a_list_of_sources_out_of_form(self) -> None:
        for key in ("declaredSources", "dependencySources", "taggedSources"):
            self.refused(changed(**{key: "ServiceNow"}))
            self.refused(changed(**{key: ["Service'Now"]}))
            self.refused(changed(**{key: ["Azure", "Azure"]}))
            self.refused(changed(**{key: [1]}))
            self.refused(changed(**{key: [f"S{place}" for place in range(rules.MAX_LISTED + 1)]}))

    def test_a_list_that_names_nothing(self) -> None:
        # Each would leave a statement with nothing to read, or an answer that
        # no source stands behind.
        for key in (
            "failureDirections",
            "dependencySources",
            "taggedSources",
            "reviewAreas",
            "crossSourceLinks",
        ):
            with self.subTest(key=key):
                self.refused(changed(**{key: []}))
        areas = shipped()["reviewAreas"]
        self.assertEqual(areas[0]["kind"], rules.KIND_RECORDS)
        self.refused(changed(reviewAreas=[{**areas[0], "sources": []}, *areas[1:]]))
        # Costs come from whichever source gave any: the area names none.
        place = [area["area"] for area in areas].index(rules.AREA_COST)
        cost = areas[place]
        self.assertEqual((cost["kind"], cost["sources"]), (rules.KIND_FINOPS, []))
        named = {**cost, "sources": ["ServiceNow"]}
        self.refused(changed(reviewAreas=[*areas[:place], named, *areas[place + 1 :]]))
        # These three may name nothing: no lineage, every source observed, no doubt.
        held = parse_rules(changed(lineageTypes=[], declaredSources=[], doubtedDirections=[]))
        self.assertEqual((held.lineage_types, held.declared_sources, held.doubted), ((), (), ()))

    def test_a_doubted_direction_out_of_form(self) -> None:
        good = {"type": "CONTAINS", "sources": ["ServiceNow"]}
        doubt = rules.DoubtedDirection("CONTAINS", ("ServiceNow",))
        self.assertEqual(parse_rules(changed(doubtedDirections=[good])).doubted, (doubt,))
        self.assertEqual(load_rules().doubted, ())
        for bad in (
            {**good, "type": "NOT_IN_THE_TABLE"},
            {**good, "type": "IT'S"},
            {**good, "sources": []},
            {**good, "sources": "ServiceNow"},
            {**good, "sources": ["Service'Now"]},
            {**good, "sources": ["ServiceNow", "ServiceNow"]},
            {**good, "more": 1},
            {"type": "CONTAINS"},
            "CONTAINS",
        ):
            with self.subTest(bad=bad):
                self.refused(changed(doubtedDirections=[bad]))
        self.refused(changed(doubtedDirections=[good, good]))
        self.refused(changed(doubtedDirections="CONTAINS"))
        without = shipped()
        del without["doubtedDirections"]
        self.refused(json.dumps(without))

    def test_the_areas_out_of_form(self) -> None:
        areas = shipped()["reviewAreas"]
        self.refused(changed(reviewAreas=areas[:-1]))
        self.refused(changed(reviewAreas=list(reversed(areas))))
        self.refused(changed(reviewAreas=[*areas, areas[0]]))
        self.refused(changed(reviewAreas=[{**areas[0], "kind": "other"}, *areas[1:]]))
        self.refused(changed(reviewAreas=[{**areas[0], "area": "scores"}, *areas[1:]]))
        self.refused(changed(reviewAreas=[{**areas[0], "sources": ["A'"]}, *areas[1:]]))
        self.refused(changed(reviewAreas=[{"area": areas[0]["area"]}, *areas[1:]]))

    def test_a_link_out_of_form(self) -> None:
        links = shipped()["crossSourceLinks"]
        carried = next(link for link in links if link["status"] == rules.LINK_CARRIED)
        absent = next(link for link in links if link["status"] == rules.LINK_NOT_CARRIED)
        partly = next(link for link in links if link["status"] == rules.LINK_PARTLY)
        self.assertTrue(parse_rules(changed(crossSourceLinks=[carried, absent, partly])))
        for bad in (
            {**carried, "status": "guessed"},
            {**carried, "in": ""},
            {**carried, "gap": "A gap of what is carried"},
            {**absent, "in": "vw_canonical_entity_current"},
            {**absent, "gap": ""},
            {**partly, "gap": ""},
            {**partly, "in": ""},
            {**carried, "in": "Not A View"},
            {**carried, "link": "Not A Name"},
            {**carried, "links": "it's"},
            {**absent, "gap": "it's"},
            {**carried, "more": 1},
        ):
            self.refused(changed(crossSourceLinks=[bad]))
        self.refused(changed(crossSourceLinks=[carried, carried]))
        self.refused(changed(crossSourceLinks="repository"))


if __name__ == "__main__":
    unittest.main()
