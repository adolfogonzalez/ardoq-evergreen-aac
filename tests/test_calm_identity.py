"""A renamed FINOS CALM element keeps its Ardoq component: it is renamed in place by
its _id, under the three conditions of ADR 0029, before the upsert by name."""

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import ANY, MagicMock, call, patch

import requests
from _ardoq_doubles import one_environment
from _fake_ardoq import BASE_URL, FakeArdoq, FakeArdoqAdapter, fake_session
from _testsupport import ConfigSandbox, FakeFlags, make_node

from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.field_model import WorkspaceFields
from ardoq_sync.models import CALM_UNIQUE_ID_FIELD, ELEMENT_NODE_ID_PREFIX, ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.batch_ops import to_batch_request
from ardoq_sync.sync.calm_identity import (
    Rename,
    plan_renames,
    rename_in_place,
    renames_planned,
)
from ardoq_sync.sync.client import ArdoqClient, owner_of, resource_type_of
from ardoq_sync.sync.cut_name_rename import (
    ARRIVED_FIELD,
    FORMER_NAME_FIELD,
    LAST_PUSHED_NAME_FIELD,
)
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.utils.exceptions import APIError

SOURCE = "ArchitectureAsCode"
FIELD = "CALM_Unique_ID"
TYPE_ID = "ct-general"
NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)
WRITABLE = WorkspaceFields({TYPE_ID: frozenset({FIELD})})
PROD_URL, UAT_URL = "https://prod.ardoq.test", "https://uat.ardoq.test"
CLIENT = "ardoq_sync.sync.client"


def calm_node(unique_id: str, name: str) -> ResourceNode:
    return make_node(
        f"{ELEMENT_NODE_ID_PREFIX}{unique_id}",
        name,
        source=SOURCE,
        extra_fields={CALM_UNIQUE_ID_FIELD: unique_id},
    )


def carrier(
    component_id: str, name: str, unique_id: Optional[str], source: Optional[str] = SOURCE
) -> Dict[str, Any]:
    description = f"Old.\n\nSource: {source} | Type: Service" if source else "Made by hand."
    return {
        "_id": component_id,
        "name": name,
        "typeId": TYPE_ID,
        "description": description,
        "customFields": {FIELD: unique_id} if unique_id else {},
    }


class RecordingTarget:
    """One environment whose components and field model the test sets."""

    def __init__(
        self,
        components: List[Dict[str, Any]],
        fields: Optional[WorkspaceFields] = WRITABLE,
        registry: Optional[Dict[str, str]] = None,
    ) -> None:
        self.components = components
        self.fields = fields
        self._settings = EngineSettings(
            attribute_registry={CALM_UNIQUE_ID_FIELD: FIELD} if registry is None else registry
        )
        self.batches: List[List[Dict[str, Any]]] = []
        self.atomic_flags: List[bool] = []
        self.reads = 0
        # The index of the one batch that is refused.
        self.fail_at: Optional[int] = None

    @property
    def settings(self) -> EngineSettings:
        return self._settings

    @property
    def host(self) -> str:
        return "ardoq.example.com"

    @property
    def place(self) -> str:
        return self.host

    def fetch_components(self, workspace_id: str) -> List[Dict[str, Any]]:
        self.reads += 1
        return self.components

    def fetch_workspace_fields(self, workspace_id: str) -> Optional[WorkspaceFields]:
        return self.fields

    def push_batch(
        self,
        operations: List[Dict[str, Any]],
        workspace_id: Optional[str] = None,
        atomic: bool = False,
    ) -> None:
        if len(self.batches) == self.fail_at:
            self.fail_at = None
            raise APIError("the batch was refused")
        self.batches.append(operations)
        self.atomic_flags.append(atomic)
        by_id = {component["_id"]: component for component in self.components}
        for operation in operations:
            renamed_component = by_id.get(operation["match"]["where"]["_id"])
            if renamed_component is not None:
                renamed_component["name"] = operation["data"]["name"]


def renamed(
    nodes: Sequence[ResourceNode], components: List[Dict[str, Any]]
) -> List[Tuple[str, str, str]]:
    plan = plan_renames(nodes, components, WRITABLE, FIELD, owner_of)
    return [(r.component_id, r.old_name, r.new_name) for r in plan.renames]


class PlanTest(ConfigSandbox):
    def test_the_one_carrier_of_the_source_is_renamed_by_its_id(self) -> None:
        self.assertEqual(
            renamed([calm_node("api", "Card API")], [carrier("c1", "Payments API", "api")]),
            [("c1", "Payments API", "Card API")],
        )

    def test_nothing_is_renamed_unless_every_condition_holds(self) -> None:
        node = calm_node("api", "Card API")
        cases: Dict[str, List[Dict[str, Any]]] = {
            "two carriers": [carrier("c1", "A", "api"), carrier("c2", "B", "api")],
            "the name is taken": [carrier("c1", "A", "api"), {"_id": "c2", "name": "Card API"}],
            "the name is unchanged": [carrier("c1", "Card API", "api")],
            "no carrier": [carrier("c1", "A", "other")],
            "no _id": [{**carrier("c1", "A", "api"), "_id": None}],
            "another type": [{**carrier("c1", "A", "api"), "typeId": "ct-other"}],
            "fields not an object": [{**carrier("c1", "A", "api"), "customFields": "api"}],
        }
        for why, components in cases.items():
            with self.subTest(why=why):
                self.assertEqual(renamed([node], components), [])

    def test_a_unique_id_on_a_node_of_another_id_is_not_trusted(self) -> None:
        # A manifest element may declare the field; it names no element but its own.
        claimed = make_node(
            f"{ELEMENT_NODE_ID_PREFIX}other",
            "Card API",
            source=SOURCE,
            extra_fields={CALM_UNIQUE_ID_FIELD: "api"},
        )
        self.assertEqual(renamed([claimed], [carrier("c1", "Payments API", "api")]), [])

    def test_a_chain_of_renames_keeps_every_component(self) -> None:
        nodes = [calm_node("a", "Y"), calm_node("b", "Z")]
        components = [carrier("c1", "X", "a"), carrier("c2", "Y", "b")]
        self.assertEqual(renamed(nodes, components), [("c2", "Y", "Z"), ("c1", "X", "Y")])

    def test_a_three_hop_chain_orders_target_first_and_chunks_keep_swaps_together(self) -> None:
        nodes = [
            calm_node("a", "B"),
            calm_node("b", "C"),
            calm_node("c", "D"),
            calm_node("x", "N"),
            calm_node("y", "M"),
        ]
        components = [
            carrier("c1", "A", "a"),
            carrier("c2", "B", "b"),
            carrier("c3", "C", "c"),
            carrier("c4", "M", "x"),
            carrier("c5", "N", "y"),
        ]
        plan = plan_renames(nodes, components, WRITABLE, FIELD, owner_of)
        self.assertEqual(
            [(r.component_id, r.old_name, r.new_name) for r in plan.renames],
            [
                ("c3", "C", "D"),
                ("c2", "B", "C"),
                ("c1", "A", "B"),
                ("c4", "M", "N"),
                ("c5", "N", "M"),
            ],
        )
        batches = plan.operation_batches(max_operations=2)
        batch_ids = [[op["match"]["where"]["_id"] for op in batch] for batch in batches]
        self.assertEqual(batch_ids, [["c3", "c2"], ["c1"], ["c4", "c5"]])

    def test_a_cycle_larger_than_a_batch_is_refused_whole(self) -> None:
        nodes = [calm_node("a", "B"), calm_node("b", "C"), calm_node("c", "A")]
        components = [carrier("c1", "A", "a"), carrier("c2", "B", "b"), carrier("c3", "C", "c")]
        plan = plan_renames(nodes, components, WRITABLE, FIELD, owner_of)
        self.assertEqual(len(plan.renames), 3)
        with self.assertRaisesRegex(APIError, "3 CALM components exchange names in one cycle"):
            plan.operation_batches(max_operations=2)
        self.assertEqual(len(plan.operation_batches(max_operations=3)), 1)

    def test_two_elements_swapping_names_keep_their_components(self) -> None:
        nodes = [calm_node("a", "Y"), calm_node("b", "X")]
        components = [carrier("c1", "X", "a"), carrier("c2", "Y", "b")]
        self.assertEqual(renamed(nodes, components), [("c1", "X", "Y"), ("c2", "Y", "X")])

    def test_a_blocked_rename_blocks_the_one_waiting_for_its_name(self) -> None:
        nodes = [calm_node("a", "Y"), calm_node("b", "Z")]
        components = [
            carrier("c1", "X", "a"),
            carrier("c2", "Y", "b"),
            {"_id": "c3", "name": "Z", "description": "Made by hand."},
        ]
        self.assertEqual(renamed(nodes, components), [])

    def test_a_retired_elements_component_gives_its_name_up_in_exchange(self) -> None:
        # v1 is retired and v2 takes its name: v2 keeps its component, and v1's
        # takes v2's old name, under which it ages out as an orphan.
        nodes = [calm_node("v2", "Payments API")]
        components = [
            carrier("c2", "Payments API", "v1"),
            carrier("c3", "Payments API Next", "v2"),
        ]
        self.assertEqual(
            renamed(nodes, components),
            [
                ("c2", "Payments API", "Payments API Next"),
                ("c3", "Payments API Next", "Payments API"),
            ],
        )

    def test_no_exchange_when_the_holder_is_not_a_retired_component_of_the_source(self) -> None:
        nodes = [calm_node("v2", "Payments API")]
        for why, holder in {
            "another source": carrier("c2", "Payments API", "v1", source="ServiceNow"),
            "no unique-id": carrier("c2", "Payments API", None),
            "a live element": carrier("c2", "Payments API", "v3"),
        }.items():
            extra = [calm_node("v3", "Payments API")] if why == "a live element" else []
            with self.subTest(why=why):
                self.assertEqual(
                    renamed(nodes + extra, [holder, carrier("c3", "Payments API Next", "v2")]),
                    [],
                )

    def test_no_exchange_when_the_old_name_is_wanted_by_another_node(self) -> None:
        nodes = [calm_node("v2", "Payments API"), make_node("n9", "Payments API Next")]
        components = [
            carrier("c2", "Payments API", "v1"),
            carrier("c3", "Payments API Next", "v2"),
        ]
        self.assertEqual(renamed(nodes, components), [])

    def test_a_name_another_unique_id_keeps_is_reported_as_taken_over(self) -> None:
        nodes = [calm_node("v2", "Payments API")]
        plan = plan_renames(nodes, [carrier("c2", "Payments API", "v1")], WRITABLE, FIELD, owner_of)
        self.assertEqual((plan.renames, plan.taken_over), ([], ["v2"]))
        unclaimed = plan_renames(
            nodes, [carrier("c2", "Payments API", None)], WRITABLE, FIELD, owner_of
        )
        self.assertEqual(unclaimed.taken_over, [])

    def test_a_foreign_carrier_is_listed_and_never_renamed(self) -> None:
        components = [
            carrier("c1", "Payments API", "api", source="ServiceNow"),
            carrier("c2", "By hand", "db", source=None),
        ]
        nodes = [calm_node("api", "Card API"), calm_node("db", "Card DB")]
        plan = plan_renames(nodes, components, WRITABLE, FIELD, owner_of)
        self.assertEqual((plan.renames, plan.foreign), ([], ["api", "db"]))

    def test_nodes_without_a_unique_id_plan_nothing(self) -> None:
        plain = make_node("n1", "Plain", source=SOURCE)
        self.assertEqual(renamed([plain], [carrier("c1", "Plain", "n1")]), [])

    def test_the_update_names_its_record_by_id_and_changes_only_the_name(self) -> None:
        plan = plan_renames(
            [calm_node("api", "Card API")], [carrier("c1", "A", "api")], WRITABLE, FIELD, owner_of
        )
        (operation,) = plan.operations()
        self.assertEqual(operation["data"], {"name": "Card API"})
        self.assertEqual(
            to_batch_request([operation]),
            {
                "components": {
                    "update": [
                        {"id": "c1", "ifVersionMatch": "latest", "body": {"name": "Card API"}}
                    ]
                }
            },
        )


class RenameInPlaceTest(ConfigSandbox):
    def test_one_batch_renames_and_is_audited(self) -> None:
        target = RecordingTarget([carrier("c1", "Payments API", "api")])
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            renames = rename_in_place(target, "ws-1", [calm_node("api", "Card API")], owner_of)
        self.assertEqual(renames, [Rename("c1", "Payments API", "Card API")])
        (batch,) = target.batches
        self.assertEqual(target.atomic_flags, [True])
        self.assertEqual(batch[0]["match"]["where"], {"_id": "c1"})
        (record,) = audit.records
        logged = json.loads(record.getMessage())
        self.assertEqual(
            {k: logged[k] for k in ("event", "environment", "item", "name")},
            {
                "event": "ardoq.calm.renamed",
                "environment": "ardoq.example.com",
                "item": "c1",
                "name": "Card API",
            },
        )

    def test_a_refused_second_batch_keeps_the_first_and_the_next_run_finishes(self) -> None:
        nodes = [calm_node("a", "B"), calm_node("b", "C"), calm_node("c", "D")]
        target = RecordingTarget(
            [carrier("c1", "A", "a"), carrier("c2", "B", "b"), carrier("c3", "C", "c")]
        )
        target.fail_at = 1
        with (
            patch("ardoq_sync.sync.calm_identity.MAX_ATOMIC_RESTORE_OPERATIONS", 2),
            self.assertRaisesRegex(APIError, "refused"),
        ):
            rename_in_place(target, "ws-1", nodes, owner_of)
        names = [component["name"] for component in target.components]
        self.assertEqual(names, ["A", "C", "D"])
        self.assertEqual(len(set(names)), 3)
        with patch("ardoq_sync.sync.calm_identity.MAX_ATOMIC_RESTORE_OPERATIONS", 2):
            renames = rename_in_place(target, "ws-1", nodes, owner_of)
        self.assertEqual(renames, [Rename("c1", "A", "B")])
        self.assertEqual([c["name"] for c in target.components], ["B", "C", "D"])
        self.assertEqual(target.atomic_flags, [True, True])

    def test_a_cycle_over_the_cap_renames_nothing(self) -> None:
        nodes = [calm_node("a", "B"), calm_node("b", "C"), calm_node("c", "A")]
        target = RecordingTarget(
            [carrier("c1", "A", "a"), carrier("c2", "B", "b"), carrier("c3", "C", "c")]
        )
        with (
            patch("ardoq_sync.sync.calm_identity.MAX_ATOMIC_RESTORE_OPERATIONS", 2),
            self.assertRaisesRegex(APIError, "one cycle"),
        ):
            rename_in_place(target, "ws-1", nodes, owner_of)
        self.assertEqual(target.batches, [])

    def test_what_would_be_renamed_is_said_with_nothing_sent(self) -> None:
        nodes = [calm_node("api", "Card API")]
        target = RecordingTarget([carrier("c1", "A", "api")])
        planned = renames_planned(target, "ws-1", nodes, owner_of, target.components)
        self.assertEqual(planned, [Rename("c1", "A", "Card API")])
        self.assertEqual((target.batches, target.reads), ([], 0))
        self.assertEqual(rename_in_place(target, "ws-1", nodes, owner_of), planned)
        # Where the rename itself would make none, or raise: nothing.
        for other in (
            RecordingTarget([carrier("c1", "A", "api")], registry={}),
            RecordingTarget([carrier("c1", "A", "api")], fields=WorkspaceFields({})),
            RecordingTarget([carrier("c1", "A", "api")], fields=None),
        ):
            self.assertEqual(renames_planned(other, "ws-1", nodes, owner_of, other.components), [])
        plain = [make_node("n1", "Plain", source=SOURCE)]
        fields = MagicMock(wraps=target.fetch_workspace_fields)
        with patch.object(target, "fetch_workspace_fields", fields):
            self.assertEqual(renames_planned(target, "ws-1", plain, owner_of, []), [])
        fields.assert_not_called()

    def test_an_unmapped_or_unwritable_field_renames_nothing_and_reads_nothing(self) -> None:
        for target in (
            RecordingTarget([carrier("c1", "A", "api")], registry={}),
            RecordingTarget([carrier("c1", "A", "api")], fields=WorkspaceFields({})),
        ):
            with self.subTest(
                fields=target.fields, registry=dict(target.settings.attribute_registry)
            ):
                self.assertEqual(
                    rename_in_place(target, "ws-1", [calm_node("api", "Card API")], owner_of),
                    [],
                )
                self.assertEqual((target.batches, target.reads), ([], 0))

    def test_an_unreadable_field_model_holds_a_rename_it_cannot_plan(self) -> None:
        # Pushing by name now would make a second component for "api".
        target = RecordingTarget([carrier("c1", "Payments API", "api")], fields=None)
        with self.assertRaisesRegex(APIError, r"cannot be read.*1 CALM element.*'api'"):
            rename_in_place(target, "ws-1", [calm_node("api", "Card API")], owner_of)
        self.assertEqual(target.batches, [])

    def test_an_unreadable_field_model_with_nothing_to_rename_lets_the_push_go_on(self) -> None:
        for components in (
            [carrier("c1", "Card API", "api")],
            [carrier("c1", "Payments API", "api", source="ServiceNow")],
            [carrier("c1", "Payments API", None)],
        ):
            with self.subTest(components=components):
                target = RecordingTarget(components, fields=None)
                self.assertEqual(
                    rename_in_place(target, "ws-1", [calm_node("api", "Card API")], owner_of),
                    [],
                )
                self.assertEqual((target.batches, target.reads), ([], 1))

    def test_components_the_caller_read_are_not_read_again(self) -> None:
        target = RecordingTarget([])
        renames = rename_in_place(
            target,
            "ws-1",
            [calm_node("api", "Card API")],
            owner_of,
            [carrier("c1", "Payments API", "api")],
        )
        self.assertEqual(renames, [Rename("c1", "Payments API", "Card API")])
        self.assertEqual(target.reads, 0)

    def test_nothing_is_read_when_no_node_carries_a_unique_id(self) -> None:
        target = RecordingTarget([])
        self.assertEqual(rename_in_place(target, "ws-1", [make_node()], owner_of), [])
        self.assertEqual(target.reads, 0)

    def test_a_foreign_carrier_is_logged_and_audited(self) -> None:
        target = RecordingTarget([carrier("c1", "A", "api", source="ServiceNow")])
        with self.assertLogs("ardoq_sync.sync.calm_identity", "WARNING") as logs:
            with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
                rename_in_place(target, "ws-1", [calm_node("api", "Card API")], owner_of)
        self.assertIn("left alone", "".join(logs.output))
        self.assertIn("ardoq.calm.foreign_carrier", "".join(audit.output))
        self.assertEqual(target.batches, [])

    def test_a_name_taken_over_is_logged_and_audited(self) -> None:
        target = RecordingTarget([carrier("c2", "Payments API", "v1")])
        with self.assertLogs("ardoq_sync.sync.calm_identity", "WARNING") as logs:
            with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
                rename_in_place(target, "ws-1", [calm_node("v2", "Payments API")], owner_of)
        self.assertIn("takes it over", "".join(logs.output))
        logged = json.loads(audit.records[0].getMessage())
        self.assertEqual((logged["event"], logged["count"]), ("ardoq.calm.name_taken_over", "1"))


class NameRenamesOfOneEnvironmentTest(ConfigSandbox):
    """The plan by former name of one environment is told which components a
    plan by key renames, whichever of the two is sent first."""

    def client(self) -> Tuple[ArdoqClient, MagicMock]:
        client = ArdoqClient.__new__(ArdoqClient)
        read = MagicMock(return_value=[carrier("c1", "A", "a")])
        client.fetch_components = read  # type: ignore[method-assign]
        return client, read

    def cut(self) -> ResourceNode:
        node = calm_node("a", "Card API")
        node.extra_fields[FORMER_NAME_FIELD] = "Card AP"
        return node

    def test_the_renames_by_key_are_sent_first_and_passed_over(self) -> None:
        client, _ = self.client()
        nodes, held, journal, remark = (
            [self.cut()],
            [carrier("c1", "A", "a")],
            MagicMock(),
            MagicMock(),
        )
        owned = [calm_node("z", "as its owner's")]
        with (
            patch(f"{CLIENT}.rename_in_place", return_value=[Rename("c1", "A", "B")]) as elements,
            patch(f"{CLIENT}.rename_identities_in_place", return_value=[Rename("c2", "C", "D")]),
            patch(f"{CLIENT}.under_their_owners", return_value=owned) as owners,
            patch(f"{CLIENT}.begin_renames_in_place") as begin,
            patch(f"{CLIENT}.renames_planned") as planned,
        ):
            begin.return_value.send.return_value = [Rename("c3", "E", "F")]
            renames = client.rename_calm_components("ws-1", nodes, held, journal, remark)
        self.assertEqual(
            renames, [Rename("c1", "A", "B"), Rename("c2", "C", "D"), Rename("c3", "E", "F")]
        )
        elements.assert_called_once_with(client, "ws-1", nodes, owner_of, held)
        owners.assert_called_once_with(nodes)
        begin.assert_called_once_with(
            client, "ws-1", owned, owner_of, held, {"c1", "c2"}, journal, remark
        )
        # What was sent is known: nothing is planned a second time.
        planned.assert_not_called()

    def test_a_plan_made_before_them_works_out_what_they_will_rename(self) -> None:
        client, read = self.client()
        nodes = [self.cut()]
        with (
            patch(f"{CLIENT}.begin_renames_in_place") as begin,
            patch(f"{CLIENT}.renames_planned", return_value=[Rename("c1", "A", "B")]) as elements,
            patch(
                f"{CLIENT}.plan_identity_renames", return_value=[Rename("c2", "C", "D")]
            ) as people,
        ):
            begun = client.begin_name_renames("ws-1", nodes, None, None)
        self.assertIs(begun, begin.return_value)
        # Read once, and handed on so that the plan reads nothing again.
        read.assert_called_once_with("ws-1")
        held = read.return_value
        elements.assert_called_once_with(client, "ws-1", nodes, owner_of, held)
        people.assert_called_once_with(nodes, held, owner_of, resource_type_of)
        begin.assert_called_once_with(
            client, "ws-1", nodes, owner_of, held, {"c1", "c2"}, None, None
        )
        # The components the caller has just read are the ones planned from.
        read.reset_mock()
        given = [carrier("c9", "Z", "z")]
        with (
            patch(f"{CLIENT}.begin_renames_in_place") as begin,
            patch(f"{CLIENT}.renames_planned", return_value=[]) as elements,
            patch(f"{CLIENT}.plan_identity_renames", return_value=[]),
        ):
            client.begin_name_renames("ws-1", nodes, given)
        read.assert_not_called()
        elements.assert_called_once_with(client, "ws-1", nodes, owner_of, given)
        begin.assert_called_once_with(client, "ws-1", nodes, owner_of, given, set(), None, None)

    def test_nothing_is_read_where_the_two_plans_cannot_meet(self) -> None:
        plain = make_node("n1", "Plain", source=SOURCE)
        renamed = make_node(
            "n2", "Card API", source=SOURCE, extra_fields={FORMER_NAME_FIELD: "Card AP"}
        )
        for nodes in ([calm_node("a", "Card API")], [plain, renamed]):
            with self.subTest(nodes=[node.id for node in nodes]):
                client, read = self.client()
                with (
                    patch(f"{CLIENT}.begin_renames_in_place") as begin,
                    patch(f"{CLIENT}.renames_planned") as elements,
                    patch(f"{CLIENT}.plan_identity_renames") as people,
                ):
                    client.begin_name_renames("ws-1", nodes)
                read.assert_not_called()
                elements.assert_not_called()
                people.assert_not_called()
                begin.assert_called_once_with(
                    client, "ws-1", nodes, owner_of, None, set(), None, None
                )


class AlignerTest(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.ardoq = MagicMock()
        self.aligner = ModelAligner(one_environment(self.ardoq))

    def test_a_failed_rename_is_audited_and_the_tree_waits_for_the_next_run(self) -> None:
        self.ardoq.fetch_components.return_value = []
        self.ardoq.rename_calm_components.side_effect = APIError("boom")
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            marks = self.aligner.align_workspace(
                "ws-1", [calm_node("api", "Card API")], SOURCE, {"x": "y"}, NOW
            )
        self.assertIn("aligner.calm_rename.failed", "".join(audit.output))
        self.ardoq.push_model_tree.assert_not_called()
        self.assertFalse(self.aligner.last_push_succeeded)
        self.assertEqual(marks, {"x": "y"})

    def test_renamed_components_are_compared_under_their_new_names_without_a_read(self) -> None:
        existing = [carrier("c1", "Payments API", "api")]
        self.ardoq.fetch_components.return_value = existing
        self.ardoq.rename_calm_components.return_value = [Rename("c1", "Payments API", "Card API")]
        tree = [calm_node("api", "Card API")]
        marks = self.aligner.align_workspace("ws-1", tree, SOURCE, {}, NOW)
        self.assertEqual(self.ardoq.fetch_components.call_count, 1)
        # Its own components, and the journal of the renames it begins.
        self.ardoq.rename_calm_components.assert_called_once_with("ws-1", tree, existing, ANY)
        # The old name is gone here, but is marked for the environments that kept it.
        self.assertEqual(marks, {"Payments API": NOW.isoformat()})
        self.ardoq.push_model_tree.assert_called_once()

    def test_a_failed_push_after_a_rename_still_marks_the_old_name(self) -> None:
        self.ardoq.fetch_components.return_value = [carrier("c1", "Payments API", "api")]
        self.ardoq.rename_calm_components.return_value = [Rename("c1", "Payments API", "Card API")]
        self.ardoq.push_model_tree.side_effect = APIError("push failed")
        marks = self.aligner.align_workspace(
            "ws-1",
            [calm_node("api", "Card API")],
            SOURCE,
            {"Old": "2026-12-01T00:00:00+00:00"},
            NOW,
        )
        self.assertFalse(self.aligner.last_push_succeeded)
        self.assertEqual(
            marks, {"Old": "2026-12-01T00:00:00+00:00", "Payments API": NOW.isoformat()}
        )

    def test_a_failed_push_without_a_rename_returns_the_marks_given(self) -> None:
        self.ardoq.fetch_components.return_value = []
        self.ardoq.rename_calm_components.return_value = []
        self.ardoq.push_model_tree.side_effect = APIError("push failed")
        given = {"x": "y"}
        marks = self.aligner.align_workspace(
            "ws-1", [calm_node("api", "Card API")], SOURCE, given, NOW
        )
        self.assertIs(marks, given)

    def test_a_tripped_breaker_after_a_rename_still_marks_the_old_name(self) -> None:
        gone = [carrier(f"g{n}", f"Gone {n}", f"gone{n}") for n in range(3)]
        self.ardoq.fetch_components.return_value = [carrier("c1", "Payments API", "api"), *gone]
        self.ardoq.rename_calm_components.return_value = [Rename("c1", "Payments API", "Card API")]
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            marks = self.aligner.align_workspace(
                "ws-1", [calm_node("api", "Card API")], SOURCE, {}, NOW
            )
        self.assertIn("aligner.deletion_breaker.tripped", "".join(audit.output))
        # The renamed-away name never counts towards the breaker, and is still marked.
        self.assertEqual(self.aligner.last_withheld, ["Gone 0", "Gone 1", "Gone 2"])
        self.assertEqual(marks, {"Payments API": NOW.isoformat()})
        self.ardoq.delete_owned_components.assert_not_called()

    def test_with_deletion_switched_off_the_old_name_alone_is_marked(self) -> None:
        # Another environment may hold the old name still, and this one will not
        # tell the next run of it. What is missing is not judged.
        self.ardoq.fetch_components.return_value = [
            carrier("c1", "Payments API", "api"),
            carrier("g1", "Gone", "gone"),
        ]
        self.ardoq.rename_calm_components.return_value = [Rename("c1", "Payments API", "Card API")]
        aligner = ModelAligner(self.ardoq, judges=False)
        since = (NOW - timedelta(days=30)).isoformat()
        given = {"Card API": since, "Long gone": since}
        marks = aligner.align_workspace("ws-1", [calm_node("api", "Card API")], SOURCE, given, NOW)
        self.assertEqual(marks, {"Long gone": since, "Payments API": NOW.isoformat()})
        self.assertEqual(aligner.last_withheld, [])
        self.ardoq.delete_owned_components.assert_not_called()

    def test_a_renamed_away_name_stays_marked_until_it_is_deleted_everywhere(self) -> None:
        self.ardoq.fetch_components.return_value = [carrier("c1", "Card API", "api")]
        self.ardoq.rename_calm_components.return_value = []
        tree = [calm_node("api", "Card API")]
        six_days = (NOW - timedelta(days=6)).isoformat()
        kept = self.aligner.align_workspace("ws-1", tree, SOURCE, {"Payments API": six_days}, NOW)
        self.assertEqual(kept, {"Payments API": six_days})
        self.ardoq.delete_owned_components.assert_not_called()
        later = self.aligner.align_workspace(
            "ws-1", tree, SOURCE, {"Payments API": six_days}, NOW + timedelta(days=1)
        )
        self.assertEqual(later, {})
        self.ardoq.delete_owned_components.assert_called_once_with(
            "ws-1", ["Payments API"], [SOURCE, "ThreatEngine"]
        )

    def test_a_mark_without_a_time_is_dropped_once_the_name_is_gone(self) -> None:
        self.ardoq.fetch_components.return_value = []
        marks = self.aligner.align_workspace("ws-1", [make_node()], SOURCE, {"x": "y"}, NOW)
        self.assertEqual(marks, {})

    def test_a_tree_without_unique_ids_is_not_renamed(self) -> None:
        self.ardoq.fetch_components.return_value = []
        self.aligner.align_workspace("ws-1", [make_node()], SOURCE, {}, NOW)
        self.ardoq.rename_calm_components.assert_not_called()
        self.assertTrue(self.aligner.last_push_succeeded)


class FakeArdoqCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {CALM_UNIQUE_ID_FIELD: FIELD}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        patcher = patch("ardoq_sync.sync.client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def with_field(server: FakeArdoq, workspace_id: str) -> None:
        server.contexts[workspace_id] = {
            "customFields": [{"apiKey": FIELD, "calculated": False, "readOnly": False}],
            "componentTypes": [{"typeId": TYPE_ID, "name": "General", "customFields": [FIELD]}],
        }

    @staticmethod
    def names(server: FakeArdoq, workspace_id: str) -> List[Tuple[str, str]]:
        return sorted((c["_id"], c["name"]) for c in server.components_in(workspace_id))


class FakeArdoqRenameTest(FakeArdoqCase):
    """Through the fake Ardoq: the component keeps its _id and nothing is created."""

    def setUp(self) -> None:
        super().setUp()
        self.server = FakeArdoq()
        self.ws = self.server.create_workspace("Architecture")
        self.with_field(self.server, self.ws)

    def client(self) -> ArdoqClient:
        return ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )

    def test_a_renamed_element_keeps_its_component(self) -> None:
        client = self.client()
        client.push_model_tree([calm_node("api", "Payments API")], self.ws)
        (first,) = self.server.components_in(self.ws)
        self.assertEqual(first["customFields"][FIELD], "api")
        self.server.batch_requests.clear()

        aligner = ModelAligner(client)
        aligner.align_workspace(self.ws, [calm_node("api", "Card API")], SOURCE, {}, NOW)
        (after,) = self.server.components_in(self.ws)
        self.assertEqual((after["_id"], after["name"]), (first["_id"], "Card API"))
        rename = self.server.batch_requests[0]["components"]
        self.assertEqual(
            rename,
            {
                "update": [
                    {"id": first["_id"], "ifVersionMatch": "latest", "body": {"name": "Card API"}}
                ]
            },
        )

    def test_a_retired_elements_name_reused_keeps_both_identities(self) -> None:
        client = self.client()
        tree = [calm_node("v1", "Payments API"), calm_node("v2", "Payments API Next")]
        client.push_model_tree(tree, self.ws)
        ids = {c["customFields"][FIELD]: c["_id"] for c in self.server.components_in(self.ws)}

        ModelAligner(client).align_workspace(
            self.ws, [calm_node("v2", "Payments API")], SOURCE, {}, NOW
        )
        by_id = {c["_id"]: c for c in self.server.components_in(self.ws)}
        self.assertEqual(by_id[ids["v2"]]["name"], "Payments API")
        self.assertEqual(by_id[ids["v1"]]["name"], "Payments API Next")
        self.assertEqual(by_id[ids["v1"]]["customFields"][FIELD], "v1")
        self.assertEqual(len(by_id), 2)

    def test_an_unreadable_field_model_holds_the_push_and_keeps_the_component(self) -> None:
        self.client().push_model_tree([calm_node("api", "Payments API")], self.ws)
        (first,) = self.server.components_in(self.ws)
        context = self.server.contexts.pop(self.ws)
        aligner = ModelAligner(self.client())
        tree = [calm_node("api", "Card API")]
        with self.assertLogs("ardoq_sync.audit", "INFO") as audit:
            marks = aligner.align_workspace(self.ws, tree, SOURCE, {}, NOW)
        self.assertIn("aligner.calm_rename.failed", "".join(audit.output))
        self.assertEqual((marks, aligner.last_push_succeeded), ({}, False))
        self.assertEqual(self.names(self.server, self.ws), [(first["_id"], "Payments API")])
        # Once the field model can be read again, the rename is made in place.
        self.server.contexts[self.ws] = context
        ModelAligner(self.client()).align_workspace(self.ws, tree, SOURCE, {}, NOW)
        self.assertEqual(self.names(self.server, self.ws), [(first["_id"], "Card API")])

    def test_the_default_registry_maps_the_unique_id_to_its_field(self) -> None:
        self.assertEqual(
            RegistryManager.DEFAULT_ATTRIBUTE_REGISTRY[CALM_UNIQUE_ID_FIELD], "CALM_Unique_ID"
        )

    def test_a_swap_is_sent_in_one_atomic_batch_even_when_batch_size_is_one(self) -> None:
        Config.ARDOQ_BATCH_SIZE = 1
        client = self.client()
        client.push_model_tree([calm_node("a", "Alpha"), calm_node("b", "Beta")], self.ws)
        ids = {c["customFields"][FIELD]: c["_id"] for c in self.server.components_in(self.ws)}
        self.server.batch_requests.clear()

        ModelAligner(client).align_workspace(
            self.ws, [calm_node("a", "Beta"), calm_node("b", "Alpha")], SOURCE, {}, NOW
        )
        self.assertEqual(len(self.server.batch_requests[0]["components"]["update"]), 2)
        by_id = {c["_id"]: c["name"] for c in self.server.components_in(self.ws)}
        self.assertEqual(by_id, {ids["a"]: "Beta", ids["b"]: "Alpha"})

    def test_a_torn_duplicate_name_swap_self_heals_on_the_next_run(self) -> None:
        unchanged = [calm_node(f"keep{n}", f"Keep {n}") for n in range(9)]
        client = self.client()
        client.push_model_tree([calm_node("v1", "Payments API"), *unchanged], self.ws)
        retired_comp = next(
            c for c in self.server.components_in(self.ws) if c["name"] == "Payments API"
        )
        # Simulate a prior torn batch leaving both v1 (retired) and v2 (live) named "Payments API".
        self.server._apply_batch(
            {
                "components": {
                    "create": [
                        {
                            "body": {
                                "rootWorkspace": self.ws,
                                "name": "Payments API",
                                "typeId": TYPE_ID,
                                "description": f"Source: {SOURCE} | Type: Service",
                                "customFields": {FIELD: "v2"},
                            }
                        }
                    ]
                }
            }
        )
        self.assertEqual(len(self.server.components_in(self.ws)), 11)

        aligner = ModelAligner(client)
        marks = aligner.align_workspace(
            self.ws, [calm_node("v2", "Payments API"), *unchanged], SOURCE, {}, NOW
        )
        self.assertTrue(aligner.last_push_succeeded)
        self.assertEqual(marks, {"Payments API (v1)": NOW.isoformat()})
        by_uid = {c["customFields"][FIELD]: c for c in self.server.components_in(self.ws)}
        self.assertEqual(by_uid["v2"]["name"], "Payments API")
        self.assertEqual(by_uid["v1"]["_id"], retired_comp["_id"])
        self.assertEqual(by_uid["v1"]["name"], "Payments API (v1)")


class TwoEnvironmentTest(FakeArdoqCase):
    """Production can rename in place and UAT cannot: UAT's old component still goes
    after the grace period, and neither environment is recorded as pushed by a rename."""

    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": PROD_URL, "token": "t", "org_label": None},
            3: {"url": UAT_URL, "token": "t", "org_label": None},
        }
        self.prod, self.uat = FakeArdoq(), FakeArdoq()
        for server in (self.prod, self.uat):
            server.workspaces["ws"] = {"_id": "ws", "name": "arch", "componentModel": "m"}
        self.with_field(self.prod, "ws")
        self.uat.contexts["ws"] = {"customFields": [], "componentTypes": []}
        session = requests.Session()
        session.mount(PROD_URL, FakeArdoqAdapter(self.prod))
        session.mount(UAT_URL, FakeArdoqAdapter(self.uat))
        flags = FakeFlags()
        self.multi = ArdoqMultiClient(flags, session=session)

    def test_the_environment_that_could_not_rename_ages_its_old_component_out(self) -> None:
        unchanged = [calm_node(f"keep{n}", f"Keep {n}") for n in range(9)]
        self.multi.push_model_tree([calm_node("api", "Payments API"), *unchanged], "ws")
        aligner = ModelAligner(self.multi)
        tree = [calm_node("api", "Card API"), *unchanged]
        marks = aligner.align_workspace("ws", tree, SOURCE, {}, NOW)
        self.assertEqual(marks, {"Payments API": NOW.isoformat()})
        self.assertIn("Payments API", [name for _, name in self.names(self.uat, "ws")])
        assert marks is not None
        marks = aligner.align_workspace("ws", tree, SOURCE, marks, NOW + timedelta(days=7))
        self.assertEqual(marks, {})
        for server in (self.prod, self.uat):
            with self.subTest(server=server):
                names = [name for _, name in self.names(server, "ws")]
                self.assertEqual(sorted(names), sorted(n.name for n in tree))

    def test_a_rename_records_no_push_and_a_failed_secondary_drifts(self) -> None:
        prod, uat = MagicMock(), MagicMock()
        prod.rename_calm_components.return_value = [Rename("c1", "A", "B")]
        uat.rename_calm_components.side_effect = APIError("down")
        flags = FakeFlags()
        with (
            patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[prod, uat]),
            patch("ardoq_sync.sync.multi_client.time.sleep"),
        ):
            multi = ArdoqMultiClient(flags)
            nodes = [calm_node("api", "Card API")]
            self.assertEqual(multi.rename_calm_components("ws-1", nodes), [Rename("c1", "A", "B")])
        prod_status, uat_status = multi.environment_statuses()
        self.assertEqual((prod_status.attempted, prod_status.last_push_at), (False, None))
        self.assertTrue(uat_status.drifted)

    def test_a_failed_primary_rename_leaves_the_secondaries_alone_and_drifted(self) -> None:
        prod, uat = MagicMock(), MagicMock()
        prod.rename_calm_components.side_effect = APIError("timeout")
        flags = FakeFlags()
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[prod, uat]):
            multi = ArdoqMultiClient(flags)
        with self.assertRaises(APIError):
            multi.rename_calm_components("ws-1", [calm_node("api", "Card API")])
        uat.rename_calm_components.assert_not_called()
        self.assertEqual(multi.drifted_environments(full_run=True), [3])

    def two_environments(self) -> Tuple[ArdoqMultiClient, MagicMock, MagicMock]:
        prod, uat = MagicMock(place="prod-place"), MagicMock(place="uat-place")
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[prod, uat]):
            return ArdoqMultiClient(FakeFlags()), prod, uat

    def test_the_one_environment_that_is_read_and_primary_says_what_it_holds(self) -> None:
        multi, prod, uat = self.two_environments()
        journal = MagicMock()
        multi.settle_renames("ws-1", journal)
        prod.settle_renames.assert_called_once_with("ws-1", journal)
        # No other is renamed because a namesake came or went, so none is asked.
        uat.settle_renames.assert_not_called()
        self.assertEqual(multi.record_places(), ("prod-place",))
        # Reading is no push.
        self.assertEqual([s.attempted for s in multi.environment_statuses()], [False, False])

    def test_the_environment_the_run_reads_must_say_what_it_holds(self) -> None:
        multi, prod, _ = self.two_environments()
        prod.settle_renames.side_effect = APIError("timeout")
        with self.assertRaises(APIError):
            multi.settle_renames("ws-1", MagicMock())

    def test_the_primary_says_what_it_holds_before_the_one_the_run_reads(self) -> None:
        multi, prod, uat = self.two_environments()
        asked = MagicMock()
        asked.attach_mock(prod.settle_renames, "primary")
        asked.attach_mock(uat.settle_renames, "read")
        with patch.object(multi, "_reader", return_value=3):
            journal = MagicMock()
            multi.settle_renames("ws-1", journal)
            self.assertEqual(
                asked.mock_calls, [call.primary("ws-1", journal), call.read("ws-1", journal)]
            )
            # The one the run reads first, as the record's own.
            self.assertEqual(multi.record_places(), ("uat-place", "prod-place"))
            prod.settle_renames.side_effect = APIError("timeout")
            with self.assertRaises(APIError):
                multi.settle_renames("ws-1", MagicMock())

    def namesake_nodes(self) -> List[ResourceNode]:
        apart = calm_node("a", "Payments (Retail)")
        apart.extra_fields[LAST_PUSHED_NAME_FIELD] = "Payments"
        cut = calm_node("b", "Card API")
        cut.extra_fields[FORMER_NAME_FIELD] = "Card AP"
        new = calm_node("c", "Payments (Wholesale)")
        new.extra_fields[ARRIVED_FIELD] = True
        return [apart, cut, new, calm_node("d", "Ledger")]

    def test_a_secondary_is_handed_no_name_of_the_last_push_and_no_journal(self) -> None:
        multi, prod, uat = self.two_environments()
        prod.rename_calm_components.return_value = []
        uat.rename_calm_components.return_value = []
        nodes, journal = self.namesake_nodes(), MagicMock()
        multi.rename_calm_components("ws-1", nodes, None, journal)
        prod.rename_calm_components.assert_called_once_with("ws-1", nodes, None, journal)
        ((workspace, handed), named) = uat.rename_calm_components.call_args
        self.assertEqual((workspace, named), ("ws-1", {}))
        self.assertEqual([node.name for node in handed], [node.name for node in nodes])
        # The name an earlier release cut inside a word is renamed from as before.
        ours = (FORMER_NAME_FIELD, LAST_PUSHED_NAME_FIELD, ARRIVED_FIELD)
        self.assertEqual(
            [{k: v for k, v in node.extra_fields.items() if k in ours} for node in handed],
            [{}, {FORMER_NAME_FIELD: "Card AP"}, {}, {}],
        )
        self.assertEqual([len(node.extra_fields) for node in handed], [1, 2, 1, 1])
        self.assertIs(handed[3], nodes[3])
        # And the nodes of the run are as they were.
        self.assertEqual(nodes[0].extra_fields[LAST_PUSHED_NAME_FIELD], "Payments")
        self.assertIs(nodes[2].extra_fields[ARRIVED_FIELD], True)

    def test_the_primary_is_renamed_before_the_environment_the_run_reads(self) -> None:
        multi, prod, uat = self.two_environments()
        done: List[str] = []
        begun = MagicMock()

        def step(name: str, answer: object) -> Any:
            def taken(*_: object) -> object:
                done.append(name)
                return answer

            return taken

        begun.send.side_effect = step("read sent", [Rename("u1", "A", "B")])
        uat.begin_name_renames.side_effect = step("read planned", begun)
        prod.rename_calm_components.side_effect = step("primary", [])
        uat.rename_elements_and_people.return_value = [Rename("u2", "C", "D")]
        nodes, journal, held = self.namesake_nodes(), MagicMock(), [{"_id": "u1"}]
        with patch.object(multi, "_reader", return_value=3):
            made = multi.rename_calm_components("ws-1", nodes, held, journal)
        self.assertEqual(done, ["read planned", "primary", "read sent"])
        uat.begin_name_renames.assert_called_once_with("ws-1", nodes, held, journal)
        # The components handed in are those of the one the run reads alone.
        prod.rename_calm_components.assert_called_once_with("ws-1", nodes, None, journal)
        uat.rename_elements_and_people.assert_called_once_with("ws-1", nodes, held)
        uat.rename_calm_components.assert_not_called()
        self.assertEqual([r.component_id for r in made], ["u2", "u1"])

    def test_a_primary_that_fails_leaves_the_one_the_run_reads_unsent(self) -> None:
        multi, prod, uat = self.two_environments()
        prod.rename_calm_components.side_effect = APIError("timeout")
        with patch.object(multi, "_reader", return_value=3), self.assertRaises(APIError):
            multi.rename_calm_components("ws-1", self.namesake_nodes(), None, MagicMock())
        uat.begin_name_renames.return_value.send.assert_not_called()

    def test_a_secondary_that_failed_calm_rename_is_skipped_by_tree_push(self) -> None:
        self.with_field(self.uat, "ws")
        self.multi.push_model_tree([calm_node("api", "Payments API")], "ws")
        (uat_before,) = self.uat.components_in("ws")
        # Break UAT's field-model endpoint so rename_calm_components fails on UAT.
        uat_context = self.uat.contexts.pop("ws")
        session = requests.Session()
        session.mount(PROD_URL, FakeArdoqAdapter(self.prod))
        session.mount(UAT_URL, FakeArdoqAdapter(self.uat))
        flags = FakeFlags()
        with patch("ardoq_sync.sync.multi_client.time.sleep"):
            run1 = ArdoqMultiClient(flags, session=session)
            marks = ModelAligner(run1).align_workspace(
                "ws", [calm_node("api", "Card API")], SOURCE, {}, NOW
            )
        self.assertEqual([name for _, name in self.names(self.prod, "ws")], ["Card API"])
        # UAT was skipped by push_model_tree, so no duplicate "Card API" was created.
        self.assertEqual(self.names(self.uat, "ws"), [(uat_before["_id"], "Payments API")])
        self.assertEqual(run1.drifted_environments(full_run=True), [3])

        # Once UAT's context endpoint recovers on the next run, it renames in place keeping _id.
        self.uat.contexts["ws"] = uat_context
        run2 = ArdoqMultiClient(flags, session=session)
        run2.carry_drift([3])
        ModelAligner(run2).align_workspace(
            "ws", [calm_node("api", "Card API")], SOURCE, marks, NOW + timedelta(days=1)
        )
        self.assertEqual(self.names(self.uat, "ws"), [(uat_before["_id"], "Card API")])
        self.assertEqual(run2.drifted_environments(full_run=True), [])
