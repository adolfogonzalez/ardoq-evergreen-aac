"""ServiceNow architecture decisions through the connector (ADR 0084): which
artifacts are decisions, where each stands, what it governs, and what is said
where they were not read."""

import functools
import unittest
from typing import Any, Dict, List, Mapping, Optional, Sequence

from _servicenow_decision_rows import (
    ARTIFACT,
    RELATED,
    STATES,
    VERSION,
    Rows,
    artifact,
    decision_rows,
    related,
    version,
)
from _testsupport import ConfigSandbox, FakeFlags
from test_connector_servicenow import INSTANCE, TABLES, field, session, table_rows
from test_connector_servicenow_business import BusinessApi

from ardoq_sync import csdm
from ardoq_sync.architecture_decisions import GOVERNS, VERSION_STATES
from ardoq_sync.connectors import servicenow_decisions as decisions
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.setting_parsers import (
    ServiceNowDecisionMarker,
    ServiceNowDecisionRead,
    servicenow_tables,
)
from ardoq_sync.settings_sources import EnvironmentSettings
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS

ON = FakeFlags(**{FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS: True})
BY_CATEGORY = ServiceNowDecisionMarker(
    False, "architectural_category.name", "architecture decision"
)
READ = ServiceNowDecisionRead(BY_CATEGORY)
LOG = "ardoq_sync.connectors.servicenow_decisions"


def answer_of(rows: Rows, table: str, columns: Sequence[str], query: str) -> List[Dict[str, Any]]:
    """The rows of ``table`` as they are held, in the order they are held."""
    return rows[table]


class DecisionCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.api = BusinessApi(decision_rows())

    def read(
        self,
        rows: Optional[Rows] = None,
        flags: Optional[FakeFlags] = ON,
        how: ServiceNowDecisionRead = READ,
    ) -> Dict[str, ResourceNode]:
        if rows is not None:
            self.api = BusinessApi(rows)
        self.snow = ServiceNowConnector(
            session(self.api), INSTANCE, TABLES._replace(decisions=how), flags=flags
        )
        self.tree = {node.id: node for node in self.snow.resource_tree_from(self.snow.fetch_data())}
        return self.tree

    def decisions(self) -> Dict[str, ResourceNode]:
        return {
            str(node.extra_fields["sys_id"]): node
            for node in self.tree.values()
            if node.resource_type == csdm.ARCHITECTURE_DECISION_TYPE
        }

    def fields(self, sys_id: str) -> Dict[str, Any]:
        return self.tree[record_node_id(sys_id)].extra_fields

    def standing(self, sys_id: str) -> Dict[str, Any]:
        return {
            name.removeprefix("decision_"): value
            for name, value in self.fields(sys_id).items()
            if name.endswith(("_state", "_version", "_standing_unread"))
        }


class TestTheSwitch(DecisionCase):
    def test_off_nothing_is_asked_and_no_record_differs(self) -> None:
        plain = BusinessApi(table_rows())
        before = ServiceNowConnector(session(plain), INSTANCE, TABLES, flags=None)
        expected = {node.id: node for node in before.resource_tree_from(before.fetch_data())}
        for flags in (None, FakeFlags()):
            self.api.requests.clear()
            self.assertEqual(self.read(flags=flags), expected)
            self.assertEqual(self.api.requests, plain.requests)
            self.assertEqual(self.snow.read_report().owned_reference_types, ())

    def test_on_three_tables_are_read_and_no_column_of_what_a_decision_says(self) -> None:
        self.read()
        added = [r for r in self.api.requests if str(r["table"]).startswith("sn_apm_")]
        self.assertEqual({r["table"] for r in added}, {ARTIFACT, VERSION, RELATED})
        asked = {name for r in added for name in str(r["sysparm_fields"]).split(",")}
        self.assertEqual(
            asked,
            {
                *decisions.ARTIFACT_FIELDS,
                *decisions.VERSION_FIELDS,
                *decisions.RELATED_FIELDS,
                BY_CATEGORY.column,
            },
        )
        said = ("body", "descr", "comment", "note", "url", "attach", "content", "file")
        self.assertEqual([name for name in asked if any(word in name for word in said)], [])
        for request in added:
            # The mark is in no query: the instance would answer one on a
            # column it lacks with every row.
            self.assertNotIn("Decision", str(request["sysparm_query"]))
            self.assertFalse(request["allow_redirects"])

    def test_two_runs_give_equal_records(self) -> None:
        self.assertEqual(self.read(), self.read())


class TestWhichAreDecisions(DecisionCase):
    def test_a_diagram_and_a_standard_are_none(self) -> None:
        self.read()
        self.assertEqual(sorted(self.decisions()), ["d1", "d2", "d3"])

    def test_the_mark_is_a_value_or_what_it_displays_whatever_its_case(self) -> None:
        for column, value in (
            ("architectural_category", "cat1"),
            ("architectural_category", "ARCHITECTURE DECISION"),
            ("architectural_category.name", "Architecture Decision"),
        ):
            with self.subTest(column=column, value=value):
                self.read(
                    how=ServiceNowDecisionRead(ServiceNowDecisionMarker(False, column, value))
                )
                self.assertEqual(sorted(self.decisions()), ["d1", "d2", "d3"])

    def test_the_mark_may_be_on_a_version(self) -> None:
        rows = decision_rows()
        for held in rows[VERSION]:
            if held["sys_id"]["value"] in ("v1", "v3"):
                held["template.name"] = field("ADR template")
        how = ServiceNowDecisionRead(
            ServiceNowDecisionMarker(True, "template.name", "adr template")
        )
        self.read(rows, how=how)
        # One version that carries it makes the artifact a decision.
        self.assertEqual(sorted(self.decisions()), ["d1", "d2"])
        self.assertEqual(self.standing("d2")["version"], "1.0")

    def test_an_artifact_the_run_holds_as_something_else_stays_that(self) -> None:
        rows = decision_rows()
        rows[ARTIFACT].append(artifact("a1", "Orders again"))
        self.read(rows)
        self.assertNotIn("a1", self.decisions())
        self.assertEqual(self.tree[record_node_id("a1")].name, "Orders")


class TestWhereItStands(DecisionCase):
    def test_the_approved_version_with_the_later_one_beside_it(self) -> None:
        self.read()
        self.assertEqual(
            self.standing("d1"),
            {"state": "Approved", "version": "1.0", "document_state": "Active"},
        )
        self.assertEqual(
            self.standing("d2"),
            {
                "state": "Approved",
                "version": "1.0",
                "newer_version": "2.0",
                "newer_state": "Draft",
                "document_state": "Active",
            },
        )

    def test_without_an_approved_one_the_latest_and_its_own_state(self) -> None:
        self.read()
        self.assertEqual(self.standing("d3")["state"], "Submitted")
        self.assertNotIn("newer_version", self.standing("d3"))

    def with_versions(self, approved: Optional[str], *versions: Dict[str, Any]) -> Dict[str, Any]:
        rows = {**table_rows(), ARTIFACT: [artifact("d9", "D", approved)]}
        rows[RELATED] = [related("e9", "d9", "a1")]
        self.read({**rows, VERSION: list(versions)})
        return self.standing("d9")

    def test_the_version_the_artifact_names_wins_over_a_later_approved_one(self) -> None:
        two = (version("n1", "d9", "1", "approved"), version("n2", "d9", "2", "approved"))
        self.assertEqual(self.with_versions("n1", *two)["version"], "1.0")
        self.assertEqual(self.with_versions("n1", *two)["newer_version"], "2.0")
        # Where it names none, the highest number is the approved one.
        self.assertEqual(self.with_versions(None, *reversed(two))["version"], "2.0")
        self.assertNotIn("newer_version", self.with_versions(None, *two))

    def test_a_number_is_compared_as_a_number(self) -> None:
        held = self.with_versions(
            None, version("n1", "d9", "9", "draft"), version("n2", "d9", "10", "rejected")
        )
        self.assertEqual((held["version"], held["state"]), ("10.0", "Rejected"))

    def test_without_numbers_the_time_it_was_made_decides(self) -> None:
        # The later one has the lower ID.
        early, late = (
            version(f"n{9 - day}", "d9", str(day), "draft", version_number="", version=f"r{day}")
            for day in (3, 4)
        )
        for given in ((early, late), (late, early)):
            self.assertEqual(self.with_versions(None, *given)["version"], "r4")

    def test_made_at_one_time_the_order_of_the_rows_decides_nothing(self) -> None:
        """Asked of the reader alone: the connector gives rows by their ID."""
        one, two = (
            version(sys_id, "d9", "3", "draft", version_number="", version=sys_id)
            for sys_id in ("n1", "n2")
        )
        for given in ([one, two], [two, one]):
            rows = {
                ARTIFACT: [artifact("d9", "D")],
                VERSION: given,
                RELATED: [related("e9", "d9", "a1")],
            }
            found = decisions.read_architecture_decisions(
                functools.partial(answer_of, rows), lambda table: False, READ, INSTANCE, []
            )
            self.assertEqual(found.records[0]["fields"]["decision_version"], "n2")

    def test_a_version_without_a_number_comes_before_one_with_one(self) -> None:
        numbered = version("n1", "d9", "1", "draft")
        without = version("n2", "d9", "9", "submitted", version_number="")
        for given in ((numbered, without), (without, numbered)):
            held = self.with_versions(None, *given)
            self.assertEqual((held["version"], held["state"]), ("1.0", "Draft"))
            self.assertNotIn("newer_version", held)

    def test_a_named_version_that_is_not_approved_has_the_newer_one_beside_it(self) -> None:
        held = self.with_versions(
            "n1",
            version("n1", "d9", "1", "approved_not_current"),
            version("n2", "d9", "2", "submitted"),
        )
        self.assertEqual(
            held,
            {
                "state": "Approved, not current",
                "version": "1.0",
                "newer_version": "2.0",
                "newer_state": "Submitted",
                "document_state": "Active",
            },
        )

    def test_a_version_without_a_label_is_called_by_its_number_or_not_reported(self) -> None:
        held = self.with_versions(
            None,
            version("n1", "d9", "1", "approved", version=""),
            version("n2", "d9", "2", "draft", version=""),
        )
        self.assertEqual((held["version"], held["newer_version"]), ("1", "2"))
        unnamed = version("n2", "d9", "2", "draft", version="", version_number="")
        held = self.with_versions(
            None, version("n1", "d9", "1", "approved", version_number=""), unnamed
        )
        self.assertEqual(held["newer_version"], "Not reported")

    def test_a_named_version_that_was_not_returned_is_not_reported(self) -> None:
        held = self.with_versions("hidden", version("n1", "d9", "1", "approved"))
        self.assertEqual(held, {"state": "Not reported", "document_state": "Active"})
        self.assertEqual(self.with_versions(None)["state"], "Not reported")

    def test_every_state_is_said_in_plain_words(self) -> None:
        self.assertEqual(set(VERSION_STATES), set(STATES))
        for state, words in VERSION_STATES.items():
            with self.subTest(state=state):
                held = self.with_versions(None, version("n1", "d9", "1", state))
                self.assertEqual(held["state"], words)
        held = self.with_versions(None, version("n1", "d9", "1", "parked"))
        self.assertEqual(held["state"], "Parked")
        held = self.with_versions(None, version("n1", "d9", "1", ""))
        self.assertEqual(held["state"], "Not reported")

    def test_an_expired_artifact_with_an_approved_version_says_both(self) -> None:
        rows = {**decision_rows()}
        rows[ARTIFACT][0]["state"] = field("expired", "Expired")
        self.read(rows)
        self.assertEqual(self.standing("d1")["state"], "Approved")
        self.assertEqual(self.standing("d1")["document_state"], "Expired")


class TestWhatIsSaidOfIt(DecisionCase):
    def test_a_record_holds_what_it_is_called_and_no_word_of_its_text(self) -> None:
        self.read()
        node = self.decisions()["d1"]
        self.assertEqual(node.name, "Use one event bus")
        self.assertEqual(
            {k: v for k, v in node.extra_fields.items() if k != "cmdb_relationships"},
            {
                "sys_id": "d1",
                "sys_class_name": ARTIFACT,
                "csdm_class": csdm.ARCHITECTURE_DECISION,
                "csdm_domain": csdm.DESIGN_AND_PLANNING,
                "owner_email": "pat.doe@example.com",
                "decision_state": "Approved",
                "decision_version": "1.0",
                "decision_document_state": "Active",
                "decision_category": "Architecture Decision",
                "decision_address": f"{INSTANCE}/{ARTIFACT}.do?sys_id=d1",
                "decision_changed_at": "2026-11-20 09:30:00",
            },
        )

    def test_the_address_follows_the_path_of_the_setting(self) -> None:
        self.read(how=READ._replace(path="/now/apm/record/{sys_id}?view=adr"))
        self.assertEqual(
            self.fields("d1")["decision_address"], f"{INSTANCE}/now/apm/record/d1?view=adr"
        )

    def test_a_long_category_is_cut(self) -> None:
        rows = decision_rows()
        rows[ARTIFACT][0]["architectural_category"] = field("cat1", "Decision " * 60)
        self.read(rows)
        category = self.fields("d1")["decision_category"]
        self.assertLessEqual(len(category), decisions.MAX_TEXT_LENGTH)
        self.assertTrue(category.startswith("Decision Decision"))

    def test_an_id_cannot_change_the_address(self) -> None:
        """The connector refuses such an ID; the address does not lean on that."""
        rows = {
            ARTIFACT: [artifact("a/../b?x=1", "D")],
            VERSION: [version("v1", "a/../b?x=1", "1", "approved")],
            RELATED: [related("e1", "a/../b?x=1", "a1")],
        }
        found = decisions.read_architecture_decisions(
            functools.partial(answer_of, rows), lambda table: False, READ, INSTANCE, []
        )
        self.assertEqual(
            found.records[0]["fields"]["decision_address"],
            f"{INSTANCE}/{ARTIFACT}.do?sys_id=a%2F..%2Fb%3Fx%3D1",
        )

    def test_a_decision_without_a_title_is_named_by_its_id(self) -> None:
        rows = decision_rows()
        rows[ARTIFACT][0]["name"] = field("")
        self.read(rows)
        self.assertEqual(self.decisions()["d1"].name, "d1")


class TestWhatItGoverns(DecisionCase):
    def governs(self, sys_id: str) -> List[List[str]]:
        return sorted(self.fields(sys_id).get("cmdb_relationships", []))

    def test_each_thing_once_and_only_what_the_run_holds(self) -> None:
        self.read()
        self.assertEqual(self.governs("d1"), [[record_node_id("a1"), GOVERNS]])
        self.assertEqual(
            self.governs("d2"), [[record_node_id("a1"), GOVERNS], [record_node_id("p1"), GOVERNS]]
        )
        self.assertEqual(self.governs("d3"), [[record_node_id("c1"), GOVERNS]])
        self.assertEqual(self.fields("d3")["decision_targets_not_found"], 1)
        self.assertEqual(
            self.fields("d3")["decision_targets_not_found_list"], ["cmdb_ci_server gone1"]
        )
        self.assertNotIn("decision_targets_not_found", self.fields("d1"))

    def test_an_application_and_a_product_get_a_reference_and_a_server_does_not(self) -> None:
        self.read()
        held = {sid: node.relationships for sid, node in self.decisions().items()}
        self.assertEqual(
            held,
            {
                "d1": [(record_node_id("a1"), "Governs")],
                "d2": [(record_node_id("a1"), "Governs"), (record_node_id("p1"), "Governs")],
                "d3": [],
            },
        )
        # And none is a Connects reference.
        for node in self.decisions().values():
            self.assertEqual(list(node.connections), [])
        others = [
            n for n in self.tree.values() if n.id not in {d.id for d in self.decisions().values()}
        ]
        self.assertTrue(others and not any(n.relationships for n in others))

    def test_twenty_of_what_was_not_found_are_named_and_all_are_counted(self) -> None:
        rows = decision_rows()
        rows[RELATED] = [related(f"m{n:02d}", "d1", f"gone{n:02d}") for n in range(25)]
        # The same thing twice is one thing; a relation that names nothing is none.
        rows[RELATED] += [related("m90", "d1", "gone00"), related("m91", "d1", "")]
        self.read(rows)
        named = self.fields("d1")["decision_targets_not_found_list"]
        self.assertEqual(self.fields("d1")["decision_targets_not_found"], 25)
        self.assertEqual(named, [f"cmdb_ci_business_app gone{n:02d}" for n in range(20)])
        self.assertNotIn("what it is called", str(named))

    def test_what_was_not_found_in_a_table_without_a_name_says_so(self) -> None:
        rows = decision_rows()
        rows[RELATED] = [related("m1", "d1", "gone1", "")]
        self.read(rows)
        self.assertEqual(
            self.fields("d1")["decision_targets_not_found_list"], ["unnamed table gone1"]
        )

    def test_another_decision_is_not_something_it_governs(self) -> None:
        rows = decision_rows()
        rows[RELATED] = [related("m1", "d1", "d2", ARTIFACT)]
        self.read(rows)
        self.assertEqual(self.governs("d1"), [])
        self.assertEqual(self.fields("d1")["decision_targets_not_found_list"], [f"{ARTIFACT} d2"])


class TestNotRead(DecisionCase):
    def unread(self, reason: str) -> None:
        self.assertEqual(self.decisions(), {})
        self.not_all(reason)

    def not_all(self, reason: str) -> None:
        said = self.fields("a1")
        self.assertEqual(said["architecture_decisions_read"], "Not read")
        self.assertEqual(said["architecture_decisions_reason"], reason)
        # Its components are kept and it removes no reference.
        self.assertEqual(
            self.snow.read_report().unread_resource_types,
            frozenset({csdm.ARCHITECTURE_DECISION_TYPE}),
        )
        self.assertEqual(self.snow.read_report().owned_reference_types, ())

    def test_read_whole_the_references_are_its_own(self) -> None:
        self.read()
        self.assertEqual(self.snow.read_report().unread_resource_types, frozenset())
        self.assertEqual(self.snow.read_report().owned_reference_types, ("Governs",))

    def test_without_a_marker_nothing_is_asked(self) -> None:
        with self.assertLogs(LOG, "WARNING") as logged:
            self.read(how=ServiceNowDecisionRead())
        self.assertEqual(len(logged.output), 1)
        self.unread("SERVICENOW_DECISION_MARKER is not set")
        self.assertFalse([r for r in self.api.requests if "sn_apm" in str(r["table"])])

    def test_a_column_the_instance_lacks_makes_no_diagram_a_decision(self) -> None:
        for on_version in (False, True):
            marker = ServiceNowDecisionMarker(on_version, "u_kind", "ADR")
            with self.subTest(marker=marker), self.assertLogs(LOG, "WARNING") as logged:
                self.read(how=ServiceNowDecisionRead(marker))
                self.assertEqual(len(logged.output), 1)
                self.assertIn("u_kind", logged.output[0])
                self.unread("No row has the column u_kind that SERVICENOW_DECISION_MARKER names")

    def test_a_table_the_instance_lacks_leaves_the_rest_of_the_source(self) -> None:
        for table in (ARTIFACT, VERSION, RELATED):
            with self.subTest(table=table), self.assertLogs(LOG, "WARNING"):
                self.api = BusinessApi(decision_rows())
                self.api.missing.add(table)
                self.read()
                self.unread(f"The instance has no table {table}")

    def test_a_table_that_answers_no_row_proves_nothing(self) -> None:
        """An account that may not see the rows is answered as an empty table is."""
        by_version = ServiceNowDecisionRead(ServiceNowDecisionMarker(True, "state", "Approved"))
        for table, how in ((ARTIFACT, READ), (RELATED, READ), (VERSION, by_version)):
            with self.subTest(table=table), self.assertLogs(LOG, "WARNING") as logged:
                self.read({**decision_rows(), table: []}, how=how)
                self.assertEqual(len(logged.output), 1)
                self.unread(
                    f"The table {table} answered no row: it is empty, or the account may "
                    "not read it"
                )

    def test_a_value_nothing_carries_is_never_none(self) -> None:
        """A category that was renamed, or a value with a slip in it, looks as an
        instance without a decision would."""
        for marker in (
            BY_CATEGORY._replace(value="Principle"),
            ServiceNowDecisionMarker(True, "state", "No such state"),
        ):
            with self.subTest(marker=marker), self.assertLogs(LOG, "WARNING") as logged:
                self.read(decision_rows(), how=ServiceNowDecisionRead(marker))
                self.assertEqual(len(logged.output), 1)
                self.unread("No artifact carries the value that SERVICENOW_DECISION_MARKER names")

    def test_a_version_with_the_mark_of_no_artifact_given_is_no_decision(self) -> None:
        rows = decision_rows()
        rows[VERSION] = [version("v8", "elsewhere", "1", "in_process")]
        marker = ServiceNowDecisionMarker(True, "state", "in_process")
        with self.assertLogs(LOG, "WARNING"):
            self.read(rows, how=ServiceNowDecisionRead(marker))
        self.unread("No artifact carries the value that SERVICENOW_DECISION_MARKER names")

    def hold_back(self, *sys_ids: str, how: ServiceNowDecisionRead = READ) -> None:
        self.api = BusinessApi(decision_rows())
        self.api.hidden_ids.update(sys_ids)
        self.read(how=how)

    def test_the_decisions_given_are_kept_and_not_taken_for_all(self) -> None:
        """Who may read a decision is set on the decision, and ServiceNow counts
        a row it holds back."""
        relation = str(decision_rows()[RELATED][0]["sys_id"]["value"])
        for hidden, table, given in (
            ("d2", ARTIFACT, ["d1", "d3"]),
            ("v1", VERSION, ["d1", "d2", "d3"]),
            (relation, RELATED, ["d1", "d2", "d3"]),
        ):
            with self.subTest(table=table), self.assertLogs(LOG, "WARNING") as logged:
                self.hold_back(hidden)
                self.assertEqual(len(logged.output), 1)
                self.assertEqual(sorted(self.decisions()), given)
                self.not_all(f"Not every row of the table {table} is known to have been given")

    def test_where_rows_were_held_back_that_is_the_reason_nothing_is_marked(self) -> None:
        no_such = BY_CATEGORY._replace(value="Principle")
        with self.assertLogs(LOG, "WARNING") as logged:
            self.hold_back("d1", how=ServiceNowDecisionRead(no_such))
        self.assertEqual(len(logged.output), 2)
        self.unread(f"Not every row of the table {ARTIFACT} is known to have been given")

    def test_every_relation_held_back_leaves_the_decisions(self) -> None:
        every = [str(held["sys_id"]["value"]) for held in decision_rows()[RELATED]]
        with self.assertLogs(LOG, "WARNING"):
            self.hold_back(*every)
        self.assertEqual(sorted(self.decisions()), ["d1", "d2", "d3"])
        self.not_all(f"Not every row of the table {RELATED} is known to have been given")

    def test_a_version_held_back_leaves_no_older_one_called_approved(self) -> None:
        """An artifact that names no version, whose newer approved one the
        account was not given."""
        self.api = BusinessApi(decision_rows())
        self.api.tables[ARTIFACT][1]["approved_version"] = field("")
        self.api.tables[VERSION].append(version("v5", "d2", "3", "approved"))
        self.read()
        self.assertEqual(self.standing("d2")["version"], "3.0")
        self.api.hidden_ids.add("v5")
        with self.assertLogs(LOG, "WARNING"):
            self.read()
        # The curated data says that no state is reported; Ardoq keeps its own.
        self.assertEqual(self.standing("d2"), {"standing_unread": True, "document_state": "Active"})
        # One that names its version is not in doubt.
        self.assertEqual(self.standing("d1")["state"], "Approved")
        self.assertNotIn("standing_unread", self.standing("d1"))

    def test_a_named_version_held_back_is_not_read_rather_than_not_there(self) -> None:
        with self.assertLogs(LOG, "WARNING"):
            self.hold_back(str(decision_rows()[ARTIFACT][0]["approved_version"]["value"]))
        self.assertEqual(self.standing("d1"), {"standing_unread": True, "document_state": "Active"})

    def test_without_a_version_a_decision_is_listed_and_never_approved(self) -> None:
        self.read({**decision_rows(), VERSION: []})
        self.assertEqual(sorted(self.decisions()), ["d1", "d2", "d3"])
        self.assertEqual(
            {self.fields(name)["decision_state"] for name in self.decisions()}, {"Not reported"}
        )

    def test_any_other_refusal_fails_the_source(self) -> None:
        for table in (ARTIFACT, VERSION, RELATED):
            self.api = BusinessApi(decision_rows())
            self.api.failing[table] = (403, {"error": {"message": "Insufficient rights"}})
            with self.subTest(table=table), self.assertRaises(APIError):
                self.read()

    def test_only_an_application_says_whether_they_were_read(self) -> None:
        self.read()
        said = {
            node.resource_type
            for node in self.tree.values()
            if "architecture_decisions_read" in node.extra_fields
        }
        self.assertEqual(said, {csdm.BUSINESS_APPLICATION_TYPE})


class TestSettings(unittest.TestCase):
    def parsed(self, values: Mapping[str, str]) -> ServiceNowDecisionRead:
        return servicenow_tables(EnvironmentSettings(values)).decisions

    def test_nothing_set_marks_nothing(self) -> None:
        self.assertEqual(self.parsed({}), ServiceNowDecisionRead())
        self.assertIsNone(self.parsed({"SERVICENOW_DECISION_MARKER": "  "}).marker)

    def test_a_marker_names_a_table_a_column_and_a_value(self) -> None:
        for raw, expected in {
            "artifact:architectural_category.name=Architecture Decision": (
                False,
                "architectural_category.name",
                "Architecture Decision",
            ),
            " version:template= a=b, c ": (True, "template", "a=b, c"),
        }.items():
            with self.subTest(raw=raw):
                self.assertEqual(
                    self.parsed({"SERVICENOW_DECISION_MARKER": raw}).marker,
                    ServiceNowDecisionMarker(*expected),
                )

    def test_a_marker_of_another_form_is_refused(self) -> None:
        for raw in (
            "Architecture Decision",
            "name=ADR",
            "document:name=ADR",
            "artifact:=ADR",
            "artifact:name=",
            "artifact:name= \t",
            "artifact:name,description=ADR",
            "artifact:description=ADR",
            "version:discussion=ADR",
            "artifact:architectural_category.description=ADR",
            "artifact:u_description=ADR",
            "artifact:x_app_work_notes=ADR",
            "version:document_body=ADR",
            "version:body_html=ADR",
            "artifact:u__description=ADR",
            "artifact:u_descriptions=ADR",
            "artifact:u_urls=ADR",
            "artifact:name^ORname=ADR",
            "artifact:a.b.c=ADR",
            "artifact:Name=ADR",
            f"artifact:{'n' * 81}=ADR",
            "artifact:name=A\nB",
            f"artifact:name={'v' * 101}",
        ):
            with self.subTest(raw=raw), self.assertRaises(ConfigurationError) as refused:
                self.parsed({"SERVICENOW_DECISION_MARKER": raw})
            self.assertIn("SERVICENOW_DECISION_MARKER", str(refused.exception))

    def test_the_kind_of_a_body_can_mark_a_decision(self) -> None:
        marker = self.parsed({"SERVICENOW_DECISION_MARKER": "version:body_type=ADR"}).marker
        self.assertEqual(marker, ServiceNowDecisionMarker(True, "body_type", "ADR"))

    def test_a_path_stays_on_the_instance(self) -> None:
        path = "/now/nav/ui/classic/params/target/x.do%3Fsys_id%3D{sys_id}"
        self.assertEqual(self.parsed({"SERVICENOW_DECISION_PATH": path}).path, path)
        for raw in (
            "https://other.example.com/{sys_id}",
            "//other.example.com/{sys_id}",
            "now/{sys_id}",
            "/now/record",
            "/now/{sys_id}/{sys_id}",
            "/now/{table}/{sys_id}",
            "/now@other.example.com/{sys_id}",
            "/now/\\other/{sys_id}",
            "/now/{sys_id}#x",
            "/now/../{sys_id}",
            "/now//other.example.com/{sys_id}",
            "/nav_to.do?uri=%2F%2Fother.example.com%2F{sys_id}",
            "/nav_to.do?uri=/%2fother.example.com/{sys_id}",
            "/nav_to.do?uri=https%3A%2F%2Fother.example.com%2F{sys_id}",
            "/nav_to.do?uri=https%3A/other.example.com/{sys_id}",
            "/now/%2e%2e/{sys_id}",
            "/now/%252F%252Fother.example.com/{sys_id}",
            "/now/%5Cother/{sys_id}",
            f"/{'p' * 202}{{sys_id}}",
        ):
            with self.subTest(raw=raw), self.assertRaises(ConfigurationError) as refused:
                self.parsed({"SERVICENOW_DECISION_PATH": raw})
            self.assertIn("SERVICENOW_DECISION_PATH", str(refused.exception))


if __name__ == "__main__":
    unittest.main()
