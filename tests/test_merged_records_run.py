"""One component for the records of several sources that are one thing, over
several runs through the real tree stage, the aligner, the link steps and the
Ardoq client against the fake Ardoq (ADR 0086).

Every run takes up the state the one before it left, as JSON, and nothing else.
"""

import copy
import json
import logging
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, cast
from unittest.mock import MagicMock, patch

from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, make_node
from test_manager import TreeStub, bare_manager
from test_unread_kinds import Memory

from ardoq_sync.config import Config
from ardoq_sync.connectors.contract import ReadReport
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY, LIFECYCLE_POSTURE
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync import posture
from ardoq_sync.sync.aligner import ORPHAN_STATE_KEY
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.fold_plan import RecordKey, SettledRecord
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, LinkSet
from ardoq_sync.sync.link_steps import LINK_STEPS_BY_NAME, LinkStep, link_reconciler
from ardoq_sync.sync.merged_memory import MERGED_STATE_KEY
from ardoq_sync.sync.merged_model import MergedModel, MergedValue, ModelRead
from ardoq_sync.sync.merged_records import MergedRecords
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.run_switches import orphans_judged
from ardoq_sync.sync.tree_references import merged_description
from ardoq_sync.sync.tree_step import TreeRun
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ALIGNER_ORPHAN_DELETION,
    FF_FEATURE_MODEL_ALIGNER,
)

DAY = datetime(2026, 12, 1, 8, tzinfo=timezone.utc)
CONTAINS, CONNECTS, DEPENDS = 1, 2, 7
# A type a tree may state a relationship with is a setting: this is one's default.
DEPENDS_ON = "Depends On"
SYNC, PERSON = "the-sync", "an-architect"
ALIGNER_SWITCHES = (FF_FEATURE_MODEL_ALIGNER, FF_FEATURE_ALIGNER_ORPHAN_DELETION)

VM: RecordKey = ("Azure", "vm-1")
HOST: RecordKey = ("Ansible", "host-1")
ITEM: RecordKey = ("ServiceNow", "ci-1")
ONE_THING = {"ENT-1": (VM, HOST, ITEM)}

Trees = Dict[str, List[ResourceNode]]
Things = Mapping[str, Sequence[RecordKey]]


def azure(*more: ResourceNode, vm: bool = True) -> List[ResourceNode]:
    machine = make_node(
        "vm-1",
        "vm-web-01",
        1,
        "Azure",
        parent_id="sub",
        resource_type="Azure Virtual Machine",
        extra_fields={"owner_email": "cloud@example.com", "region": "eastus"},
        technologies=[{"name": "linux"}],
    )
    rest = [
        make_node(f"net-{n}", f"network {n}", 1, "Azure", parent_id="sub", resource_type="VNet")
        for n in range(12)
    ]
    root = make_node("sub", "Subscription", 0, "Azure", resource_type="Subscription")
    return [root, *([machine] if vm else []), *rest, *more]


def ansible(*more: ResourceNode) -> List[ResourceNode]:
    root = make_node("inv", "Inventory", 0, "Ansible", resource_type="Ansible Inventory")
    rest = [
        make_node(f"h-{n}", f"other host {n}", 1, "Ansible", parent_id="inv", resource_type="Host")
        for n in range(12)
    ]
    host = make_node(
        "host-1",
        "web-01.example.com",
        1,
        "Ansible",
        parent_id="inv",
        resource_type="Host",
        extra_fields={"playbook": "web.yml", "region": "said by Ansible"},
        technologies=[{"name": "nginx"}],
    )
    return [root, host, *rest, *more]


def servicenow(*more: ResourceNode) -> List[ResourceNode]:
    root = make_node("cmdb", "CMDB", 0, "ServiceNow", resource_type="CMDB")
    rest = [
        make_node(f"app-{n}", f"app {n}", 1, "ServiceNow", parent_id="cmdb", resource_type="App")
        for n in range(12)
    ]
    payments = make_node(
        "app",
        "Payments",
        1,
        "ServiceNow",
        parent_id="cmdb",
        resource_type="App",
        relationships=[("ci-1", DEPENDS_ON)],
    )
    item = make_node(
        "ci-1",
        "web-01",
        1,
        "ServiceNow",
        parent_id="cmdb",
        resource_type="Server",
        extra_fields={"owner_email": "team@example.com", "support_group": "Web"},
    )
    return [root, payments, item, *rest, *more]


def model(
    things: Things = ONE_THING, values: Optional[Mapping[str, Tuple[Any, str]]] = None
) -> ModelRead:
    """What the model settled: ``things``, and each other record of the three trees
    as a thing of its own."""
    held = values if values is not None else {"owner_email": ("team@example.com", "ServiceNow")}
    named = [SettledRecord(key, entity) for entity, keys in things.items() for key in keys]
    seen = {record.key for record in named}
    rest = [(n.source, n.id) for n in (*azure(), *ansible(), *servicenow())]
    return ModelRead(
        [*named, *(SettledRecord(key, f"OWN-{key}") for key in rest if key not in seen)],
        {
            entity: {name: MergedValue(*value) for name, value in held.items()}
            for entity, keys in things.items()
            if len(keys) > 1
        },
    )


def refusing(client: ArdoqClient, place: str) -> Any:
    """The client's push of a tree, which fails for the workspace ``place``."""
    push = client.push_model_tree

    def push_model_tree(nodes: Any, workspace_id: str, *args: Any, **kwargs: Any) -> Any:
        if workspace_id == place:
            raise RuntimeError("refused")
        return push(nodes, workspace_id, *args, **kwargs)

    return push_model_tree


class Runs(ConfigSandbox):
    # The switches of the aligner a test turns off, for the runs that follow.
    switches: Mapping[str, bool] = {}

    """Three sources of one machine, each pushed to a workspace of its own."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {
            "region": "Region",
            "support_group": "Support_Group",
            "playbook": "Playbook",
            "merged_from": "Merged_From",
            "merged_value_sources": "Merged_Value_Sources",
        }
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = CONTAINS
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = CONNECTS
        self.server = FakeArdoq()
        self.server.reference_types = [
            {"id": CONTAINS, "name": "Contains"},
            {"id": CONNECTS, "name": "Connects"},
            {"id": DEPENDS, "name": DEPENDS_ON},
        ]
        self.server.user = SYNC
        self.places = {
            source: self.server.create_workspace(source)
            for source in ("Azure", "Ansible", "ServiceNow", "Repository")
        }
        self.fields_readable(True)
        patcher = patch("ardoq_sync.sync.client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.disk: Dict[str, Any] = {}
        self.bronze = Memory()

    def fields_readable(self, readable: bool) -> None:
        """Whether the workspaces say which fields their types have."""
        keys = [*Config.ATTRIBUTE_REGISTRY.values(), "Survey_Owner_Email"]
        context = {
            "customFields": [
                {"apiKey": key, "calculated": False, "readOnly": False} for key in keys
            ],
            "componentTypes": [{"typeId": "ct-general", "name": "General", "customFields": keys}],
        }
        self.server.contexts = (
            {place: context for place in self.places.values()} if readable else {}
        )

    def trees(self) -> Trees:
        return {"Azure": azure(), "Ansible": ansible(), "ServiceNow": servicenow()}

    def client(self) -> Any:
        """What a run pushes to: one environment, which never drifts."""
        client = ArdoqClient(
            base_url_override=BASE_URL,
            token_override="t",
            session=fake_session(self.server),
            delete_stale_links=orphans_judged(FakeFlags(**self.switches)),
        )
        client.drifted_environments = lambda full_run: []  # type: ignore[attr-defined]
        return client

    def go(
        self,
        day: int,
        settled: Optional[ModelRead],
        trees: Optional[Trees] = None,
        on: bool = True,
        partial: Sequence[str] = (),
        failed: Sequence[str] = (),
        links: Optional[LinkStep] = None,
        refuses: Optional[str] = None,
    ) -> Any:
        """One run on ``day``. ``partial`` names sources that could not list every
        kind, ``failed`` those whose read raises; and ``refuses`` one whose tree Ardoq
        refuses."""
        # A run has a client of its own: nothing it read is known to the next.
        client = self.client()
        if refuses is not None:
            client.push_model_tree = refusing(client, self.places[refuses])  # type: ignore[method-assign]
        connectors: List[Any] = []
        for source, nodes in (trees or self.trees()).items():
            read: Any = RuntimeError("unreachable") if source in failed else copy.deepcopy(nodes)
            stub = TreeStub(read, name=source, workspace=self.places[source])
            if source in partial:
                stub.report = ReadReport(unread_resource_types=frozenset({"Some Kind"}))
            connectors.append(stub)
        manager = bare_manager(connectors, FakeFlags(**self.switches))
        state = manager.state
        state.ardoq = client
        state.audit = MagicMock()
        state.canonical = MagicMock()
        manager.handoff.keep_canonical = MagicMock()  # type: ignore[method-assign]
        self.bronze.attach(manager)
        held = copy.deepcopy(self.disk)
        state.unread_kinds = held.setdefault("unread", {})
        state.orphan_marks = held.setdefault(ORPHAN_STATE_KEY, {})
        state.tree_copies = held.setdefault("copies", {})
        state.pushed_names = held.setdefault("names", {})
        reader = MagicMock(spec=MergedModel)
        reader.read.return_value = settled
        state.merged = MergedRecords(reader if on else None)
        state.merged.recall(held)
        now = DAY + timedelta(days=day)
        steps = [*([links] if links else []), LINK_STEPS_BY_NAME["merged_record"]]
        with (
            patch("ardoq_sync.sync.manager_trees.utc_now", return_value=now),
            patch("ardoq_sync.sync.merged_steps.utc_now", return_value=now),
            patch("ardoq_sync.sync.manager_trees.LINK_STEPS", steps),
            self.assertLogs(level=logging.INFO) as logged,
        ):
            manager.trees.push_model_trees()
            manager.trees.reconcile_links()
        self.assertEqual(state.push_failures, {refuses} if refuses else set())
        state.merged.keep(held)
        self.logged = "\n".join(logged.output)
        self.disk = json.loads(json.dumps(held))
        self.counts = state.merged.run.counts
        return state

    def names(self, source: str) -> Set[str]:
        return {str(c["name"]) for c in self.server.components_in(self.places[source])}

    def shown(self, source: str, name: str) -> Dict[str, Any]:
        component = self.server.component_named(self.places[source], name)
        if component is None:
            self.fail(f"{source} has no component {name!r}")
        return component

    def fields(self, source: str, name: str) -> Dict[str, Any]:
        """The custom fields of a component that hold something."""
        fields: Dict[str, Any] = self.shown(source, name).get("customFields") or {}
        return {key: value for key, value in fields.items() if value is not None}

    def links(self) -> List[Tuple[str, str, Any, str]]:
        named = {key: str(held["name"]) for key, held in self.server.components.items()}
        return sorted(
            (named[r["source"]], named[r["target"]], r["type"], str(r.get("description")))
            for r in self.server.references.values()
            if r["type"] != CONTAINS
        )

    def of_kind(self, kind: int) -> List[Dict[str, Any]]:
        return [r for r in self.server.references.values() if r["type"] == kind]

    def draw(self, source: str, target: str, text: str = "Backs up", kind: int = CONNECTS) -> str:
        """A reference somebody made by hand between two components."""
        key = f"by-hand-{len(self.server.references)}"
        self.server.references[key] = {
            "_id": key,
            "source": source,
            "target": target,
            "type": kind,
            "description": text,
            "rootWorkspace": self.server.components[source]["rootWorkspace"],
            "_meta": {"createdBy": PERSON},
        }
        return key


class TestOneComponent(Runs):
    def test_three_records_of_one_machine_are_one_component_in_its_cloud(self) -> None:
        self.go(0, model())
        self.assertIn("vm-web-01", self.names("Azure"))
        self.assertNotIn("web-01.example.com", self.names("Ansible"))
        self.assertNotIn("web-01", self.names("ServiceNow"))
        shown = self.fields("Azure", "vm-web-01")
        # The merged value, before the cloud's own; what the merged record says
        # nothing of, the home's own; and what only the others hold.
        self.assertEqual(shown["Survey_Owner_Email"], "team@example.com")
        self.assertEqual(shown["Region"], "eastus")
        self.assertEqual(shown["Support_Group"], "Web")
        self.assertEqual(shown["Playbook"], "web.yml")
        self.assertEqual(shown["Merged_From"], "Ansible, Azure, ServiceNow")
        self.assertEqual(shown["Merged_Value_Sources"], "Survey_Owner_Email: ServiceNow")
        self.assertEqual(self.counts and self.counts["folded"], 2)

    def test_what_one_source_said_of_a_folded_record_is_said_of_its_home(self) -> None:
        self.go(0, model())
        self.assertEqual(
            self.links(),
            [("Payments", "vm-web-01", DEPENDS, merged_description(DEPENDS_ON, "ServiceNow"))],
        )

    def test_what_was_read_and_copied_holds_every_record_as_its_source_gave_it(self) -> None:
        self.go(0, model())
        for source, record in (VM, HOST, ITEM):
            held = {str(r["id"]): r for r in self.bronze.bronze[f"{source}_tree"]}
            read = next(n for n in self.trees()[source] if n.id == record)
            with self.subTest(source=source):
                self.assertEqual(held[record]["extra_fields"], read.extra_fields)

    def test_the_second_run_changes_nothing(self) -> None:
        self.go(0, model())
        before, references = copy.deepcopy(self.server.components), len(self.server.references)
        self.go(1, model())
        self.assertEqual(self.server.components, before)
        self.assertEqual(len(self.server.references), references)

    def test_a_link_drawn_by_hand_to_a_home_is_never_the_sync_s_to_remove(self) -> None:
        self.go(0, None, on=False)
        home = self.shown("Azure", "vm-web-01")["_id"]
        # One beside the link that is moved there, and one in its place.
        beside = self.draw(self.shown("ServiceNow", "app 3")["_id"], home, kind=DEPENDS)
        instead = self.draw(self.shown("ServiceNow", "Payments")["_id"], home, kind=DEPENDS)
        for day in (1, 2):
            self.go(day, model())
        stated = {**self.trees()}
        stated["ServiceNow"] = [replace(node, relationships=[]) for node in stated["ServiceNow"]]
        for day in (3, 4):
            self.go(day, model(), stated)
        to_home = {r["_id"] for r in self.of_kind(DEPENDS) if r["target"] == home}
        self.assertEqual(to_home, {beside, instead})

    def test_a_home_that_was_never_pushed_takes_no_duplicate_from_ardoq(self) -> None:
        self.go(0, None, {"Ansible": ansible(), "ServiceNow": servicenow()}, on=False)
        for day in range(1, 11):
            self.go(day, model(), refuses="Azure")
        self.assertIn("web-01", self.names("ServiceNow"))
        self.assertIn("web-01.example.com", self.names("Ansible"))
        self.assertEqual(self.counts and self.counts["apart"], 2)
        # The push works again: the home comes first, and then the others go.
        for day in range(11, 20):
            self.go(day, model())
        self.assertIn("vm-web-01", self.names("Azure"))
        self.assertNotIn("web-01", self.names("ServiceNow"))
        self.assertNotIn("web-01.example.com", self.names("Ansible"))


class TestTurnedOnLater(Runs):
    """An organisation that pushed three components for one machine before."""

    def setUp(self) -> None:
        super().setUp()
        self.go(0, None, on=False)
        self.assertNotIn(MERGED_STATE_KEY, self.disk)
        self.home = self.shown("Azure", "vm-web-01")["_id"]

    def test_the_home_stays_and_the_duplicates_go_after_the_days_of_grace(self) -> None:
        for day in range(1, 8):
            self.go(day, model())
            self.assertIn("web-01", self.names("ServiceNow"))
            self.assertIn("web-01.example.com", self.names("Ansible"))
        self.go(8, model())
        self.assertNotIn("web-01", self.names("ServiceNow"))
        self.assertNotIn("web-01.example.com", self.names("Ansible"))
        self.assertEqual(self.shown("Azure", "vm-web-01")["_id"], self.home)
        self.assertEqual(len(self.names("ServiceNow")), 14)
        # Nothing of them is remembered as still to go.
        self.go(9, model())
        self.assertEqual(self.disk[MERGED_STATE_KEY]["duplicates"], {})

    def test_every_link_made_by_hand_is_there_after_ten_runs(self) -> None:
        duplicate = self.shown("ServiceNow", "web-01")["_id"]
        app = self.shown("ServiceNow", "app 3")["_id"]
        drawn = [
            self.draw(app, duplicate),
            self.draw(self.home, app),
            # In the words of the sync, and made by a person.
            self.draw(app, duplicate, "Contains"),
        ]
        for day in range(1, 11):
            self.go(day, model())
        for key in drawn:
            self.assertIn(key, self.server.references)
        self.assertIn(duplicate, self.server.components)
        self.assertNotIn("web-01.example.com", self.names("Ansible"))
        self.assertEqual(self.counts and self.counts["keptForLinks"], 1)
        self.assertIn("web-01", self.logged)

    def test_a_link_made_by_hand_from_another_workspace_keeps_the_duplicate(self) -> None:
        duplicate = self.shown("Ansible", "web-01.example.com")["_id"]
        network = self.shown("Azure", "network 1")["_id"]
        drawn = self.draw(network, duplicate)
        for day in range(1, 11):
            self.go(day, model())
        self.assertIn(duplicate, self.server.components)
        self.assertIn(drawn, self.server.references)
        # Once the person has moved it, the duplicate goes.
        del self.server.references[drawn]
        self.go(11, model())
        self.assertNotIn(duplicate, self.server.components)

    def test_turned_off_again_each_source_has_its_component(self) -> None:
        first = copy.deepcopy(self.server.components)
        for day in range(1, 10):
            self.go(day, model())
        # The fields of the workspaces cannot be read when it is turned off.
        self.fields_readable(False)
        self.go(10, None, on=False)
        self.assertEqual(self.fields("Azure", "vm-web-01")["Support_Group"], "Web")
        self.fields_readable(True)
        for day in (11, 12):
            self.go(day, None, on=False)
        self.assertIn("web-01", self.names("ServiceNow"))
        self.assertIn("web-01.example.com", self.names("Ansible"))
        shown = self.fields("Azure", "vm-web-01")
        self.assertEqual(shown["Survey_Owner_Email"], "cloud@example.com")
        for gone in ("Merged_From", "Merged_Value_Sources", "Support_Group", "Playbook"):
            self.assertNotIn(gone, shown)
        self.assertEqual(self.links(), [("Payments", "web-01", DEPENDS, DEPENDS_ON)])
        self.assertNotIn(MERGED_STATE_KEY, self.disk)
        self.assertEqual(self.server.components[self.home]["name"], first[self.home]["name"])

    def test_more_duplicates_than_the_breaker_allows_stay(self) -> None:
        many = [
            make_node(
                f"many-{n}", f"cmdb {n}", 1, "ServiceNow", parent_id="cmdb", resource_type="Server"
            )
            for n in range(8)
        ]
        machines = [
            make_node(f"m-{n}", f"vm {n}", 1, "Azure", parent_id="sub", resource_type="VM")
            for n in range(8)
        ]
        trees = {"Azure": azure(*machines), "ServiceNow": servicenow(*many)}
        things = {f"ENT-{n}": (("Azure", f"m-{n}"), ("ServiceNow", f"many-{n}")) for n in range(8)}
        self.go(1, None, trees, on=False)
        for day in range(2, 13):
            self.go(day, model(things), trees)
        self.assertTrue({f"cmdb {n}" for n in range(8)} <= self.names("ServiceNow"))


class TestADoubt(Runs):
    def setUp(self) -> None:
        super().setUp()
        self.go(0, model())
        self.before = copy.deepcopy(self.server.components)

    def test_without_the_model_nothing_changes(self) -> None:
        for day in range(1, 12):
            self.go(day, None)
        self.assertEqual(self.server.components, self.before)
        self.assertEqual(self.counts and self.counts["modelUsed"], False)

    def test_without_the_model_nothing_is_newly_folded(self) -> None:
        new = make_node("ci-2", "db", 1, "ServiceNow", parent_id="cmdb", resource_type="Database")
        vm = make_node("vm-2", "vm-db", 1, "Azure", parent_id="sub", resource_type="VM")
        trees = {**self.trees(), "Azure": azure(vm), "ServiceNow": servicenow(new)}
        self.go(1, None, trees)
        self.assertIn("db", self.names("ServiceNow"))
        self.assertIn("vm-db", self.names("Azure"))

    def test_a_source_that_fails_takes_nothing_from_the_home(self) -> None:
        self.go(1, model(), failed=("ServiceNow",))
        self.assertEqual(self.fields("Azure", "vm-web-01")["Support_Group"], "Web")
        self.assertEqual(self.server.components, self.before)
        self.assertEqual(
            self.links(),
            [("Payments", "vm-web-01", DEPENDS, merged_description(DEPENDS_ON, "ServiceNow"))],
        )

    def test_a_source_that_could_not_list_every_kind_has_lost_nothing(self) -> None:
        trees = {**self.trees(), "Azure": azure(vm=False)}
        for day in range(1, 12):
            self.go(day, model(), trees, partial=("Azure",))
        self.assertNotIn("web-01", self.names("ServiceNow"))
        self.assertNotIn("web-01.example.com", self.names("Ansible"))
        self.assertEqual(self.disk[MERGED_STATE_KEY]["homes"]["ENT-1"], [*VM, None])

    def test_a_field_another_source_alone_fills_is_emptied_when_it_says_no_more(self) -> None:
        # One of the built-in fields, which the sync empties for its sources alone.
        Config.ATTRIBUTE_REGISTRY = {**Config.ATTRIBUTE_REGISTRY, "asset_tag": "Asset_Tag"}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset({"asset_tag"})
        self.fields_readable(True)
        for day, extra, shown in ((1, {"asset_tag": "A-1"}, "A-1"), (2, {}, None)):
            items = [
                replace(node, extra_fields=extra) if node.id == "ci-1" else node
                for node in servicenow()
            ]
            self.go(day, model(), {**self.trees(), "ServiceNow": items})
            self.assertEqual(self.fields("Azure", "vm-web-01").get("Asset_Tag"), shown)

    def test_the_home_s_source_that_fails_brings_no_duplicate_back(self) -> None:
        for day in range(1, 12):
            self.go(day, model(), failed=("Azure",))
        self.assertEqual(self.server.components, self.before)

    def test_a_new_record_waits_for_the_model_and_is_then_pushed_alone(self) -> None:
        new = make_node("ci-2", "db-01", 1, "ServiceNow", parent_id="cmdb", resource_type="Server")
        trees = {**self.trees(), "ServiceNow": servicenow(new)}
        for day in (1, 2, 3):
            self.go(day, model(), trees)
            self.assertNotIn("db-01", self.names("ServiceNow"))
            self.assertEqual(self.counts and self.counts["waiting"], 1)
        self.go(4, model(), trees)
        self.assertIn("db-01", self.names("ServiceNow"))
        self.assertEqual(self.counts and self.counts["overdue"], 1)

    def test_a_new_record_the_model_settles_alone_is_pushed(self) -> None:
        new = make_node("ci-2", "db-01", 1, "ServiceNow", parent_id="cmdb", resource_type="Server")
        trees = {**self.trees(), "ServiceNow": servicenow(new)}
        self.go(1, model(), trees)
        self.go(2, model({**ONE_THING, "ENT-2": (("ServiceNow", "ci-2"),)}), trees)
        self.assertIn("db-01", self.names("ServiceNow"))


class TestAMatchThatChanges(Runs):
    def test_a_record_that_is_separated_has_a_component_again(self) -> None:
        self.go(0, model())
        home = self.shown("Azure", "vm-web-01")["_id"]
        self.go(1, model({"ENT-1": (VM, HOST), "ENT-2": (ITEM,)}, {}))
        self.assertIn("web-01", self.names("ServiceNow"))
        shown = self.fields("Azure", "vm-web-01")
        self.assertEqual(self.shown("Azure", "vm-web-01")["_id"], home)
        self.assertNotIn("Support_Group", shown)
        self.assertEqual(shown["Survey_Owner_Email"], "cloud@example.com")
        self.assertEqual(shown["Merged_From"], "Ansible, Azure")
        self.assertEqual(self.links(), [("Payments", "web-01", DEPENDS, DEPENDS_ON)])
        # And folded again: the same home, and no second component of it.
        self.go(2, model())
        self.assertEqual(self.shown("Azure", "vm-web-01")["_id"], home)
        self.assertEqual(self.fields("Azure", "vm-web-01")["Support_Group"], "Web")

    def test_a_home_its_source_no_longer_holds_gives_way_after_the_days_of_grace(self) -> None:
        self.go(0, model())
        trees = {**self.trees(), "Azure": azure(vm=False)}
        for day in range(1, 8):
            self.go(day, model(), trees)
            self.assertNotIn("web-01.example.com", self.names("Ansible"))
            self.assertIn("vm-web-01", self.names("Azure"))
        self.go(8, model(), trees)
        self.assertIn("web-01.example.com", self.names("Ansible"))
        self.assertNotIn("vm-web-01", self.names("Azure"))
        self.assertNotIn("web-01", self.names("ServiceNow"))
        self.assertEqual(self.counts and self.counts["homesMoved"], 1)
        self.assertEqual(self.fields("Ansible", "web-01.example.com")["Support_Group"], "Web")


class TestTurnedOnWhileASwitchIsOff(Runs):
    """What stands behind a home is folded in runs that mark nothing as missing.
    It is protected as any other duplicate once both switches are on (ADR 0088)."""

    def setUp(self) -> None:
        super().setUp()
        self.go(0, None, on=False)

    def test_a_link_made_by_hand_keeps_the_duplicate(self) -> None:
        for switch in ALIGNER_SWITCHES:
            with self.subTest(switch):
                self.switches = {}
                self.setUp()
                duplicate = self.shown("ServiceNow", "web-01")["_id"]
                drawn = self.draw(self.shown("ServiceNow", "app 3")["_id"], duplicate)
                self.switches = {switch: False}
                for day in (1, 2, 3):
                    self.go(day, model())
                self.switches = {}
                for day in range(4, 16):
                    self.go(day, model())
                self.assertIn(duplicate, self.server.components)
                self.assertIn(drawn, self.server.references)
                self.assertNotIn("web-01.example.com", self.names("Ansible"))

    def test_another_thing_never_takes_the_name_of_a_duplicate(self) -> None:
        namesake = make_node(
            "ci-9", "web-01", 1, "ServiceNow", parent_id="cmdb", resource_type="Printer"
        )
        things = model({**ONE_THING, "E9": (("ServiceNow", "ci-9"),)})
        for switch in ALIGNER_SWITCHES:
            with self.subTest(switch):
                self.switches = {}
                self.setUp()
                duplicate = self.shown("ServiceNow", "web-01")["_id"]
                self.switches = {switch: False}
                for day in (1, 2):
                    self.go(day, model())
                self.go(3, things, {**self.trees(), "ServiceNow": servicenow(namesake)})
                self.assertIn("Type: Server", self.server.components[duplicate]["description"])
                self.assertIn("web-01 (ServiceNow)", self.names("ServiceNow"))


class TestLinksBetweenTrees(Runs):
    """A link one step asks for of a record that stands behind a home."""

    ELEMENT = ("Repository", "node-1")

    def trees(self) -> Trees:
        element = make_node("node-1", "Web tier", 0, "Repository", resource_type="Element")
        return {**super().trees(), "Repository": [element]}

    def step(self, targets: Sequence[RecordKey], known_unresolved: Sequence[str] = ()) -> LinkStep:
        """A step that asks for one kind of link, from the element to ``targets``."""

        def links(run: TreeRun) -> int:
            pushed = {
                (node.source, node.id): node
                for nodes in run.state.pushed_trees.values()
                for node in nodes
            }
            by_place: Dict[str, List[CrossWorkspaceLink]] = {
                self.places[source]: [] for source in ("Azure", "Ansible", "ServiceNow")
            }
            for key in targets:
                if key in pushed and self.ELEMENT in pushed:
                    by_place[self.places[key[0]]].append(
                        CrossWorkspaceLink(pushed[self.ELEMENT], pushed[key])
                    )
            return link_reconciler(run.state).push_link_targets(
                "Links failed",
                self.places["Repository"],
                [
                    (
                        place,
                        [
                            LinkSet(
                                found,
                                CONNECTS,
                                "Realized by runtime resource",
                                known_unresolved=known_unresolved,
                            )
                        ],
                    )
                    for place, found in by_place.items()
                ],
            )

        return LinkStep("repository", links)

    MERGED = merged_description("Realized by runtime resource", "Repository")

    def of_the_element(self) -> List[Tuple[str, str]]:
        return [(target, text) for source, target, _, text in self.links() if source == "Web tier"]

    def test_a_link_to_a_folded_record_is_made_to_its_home(self) -> None:
        self.go(0, model(), links=self.step([ITEM]))
        self.assertEqual(self.of_the_element(), [("vm-web-01", self.MERGED)])

    def test_links_to_two_records_of_one_thing_are_one_link(self) -> None:
        self.go(0, model(), links=self.step([ITEM, HOST]))
        self.assertEqual(self.of_the_element(), [("vm-web-01", self.MERGED)])

    def test_a_link_made_before_moves_from_the_duplicate_to_the_home(self) -> None:
        self.go(0, None, on=False, links=self.step([ITEM]))
        self.assertEqual(self.of_the_element(), [("web-01", "Realized by runtime resource")])
        self.go(1, model(), links=self.step([ITEM]))
        self.assertEqual(self.of_the_element(), [("vm-web-01", self.MERGED)])

    def test_a_link_that_is_no_longer_stated_goes(self) -> None:
        self.go(0, model(), links=self.step([ITEM]))
        self.go(1, model(), links=self.step([]))
        self.assertEqual(self.of_the_element(), [])
        self.assertEqual(
            [entry for entry in self.disk[MERGED_STATE_KEY]["moved"] if not entry[-1]], []
        )

    def test_with_a_switch_off_a_link_no_longer_stated_stays_and_goes_later(self) -> None:
        """ADR 0088: links are removed as components are, by a run that may."""
        for folded in (True, False):
            for switch in ALIGNER_SWITCHES:
                with self.subTest(folded=folded, switch=switch):
                    self.switches = {}
                    self.setUp()
                    settled = model() if folded else None
                    self.go(0, settled, on=folded, links=self.step([ITEM]))
                    before = self.of_the_element()
                    self.assertEqual(len(before), 1)
                    self.switches = {switch: False}
                    for day in (1, 2):
                        with self.assertLogs("ardoq_sync.sync.client", "INFO") as logged:
                            self.go(day, settled, on=folded, links=self.step([]))
                        self.assertEqual(self.of_the_element(), before)
                        self.assertIn(": 1 no longer stated and kept", "\n".join(logged.output))
                    self.switches = {}
                    self.go(3, settled, on=folded, links=self.step([]))
                    self.assertEqual(self.of_the_element(), [])

    def test_a_link_that_could_not_be_told_stays(self) -> None:
        for name, again in (
            ("the step did not run", {"links": None}),
            ("a declaration did not resolve", {"links": self.step([], ["one is unknown"])}),
            ("a source failed", {"links": self.step([]), "failed": ("ServiceNow",)}),
        ):
            with self.subTest(doubt=name):
                self.go(0, model(), links=self.step([ITEM]))
                self.go(1, model(), **cast(Any, again))
                self.assertEqual(self.of_the_element(), [("vm-web-01", self.MERGED)])

    def test_a_link_goes_back_to_the_record_when_it_stands_alone_again(self) -> None:
        for case, settled, on in (
            ("turned off", None, False),
            ("taken apart", model({"E1": (VM,), "E2": (HOST,), "E3": (ITEM,)}, {}), True),
        ):
            with self.subTest(case=case):
                self.go(0, model(), links=self.step([ITEM]))
                for day in range(1, 5):
                    self.go(day, settled, on=on, links=self.step([ITEM]))
                self.assertEqual(
                    self.of_the_element(), [("web-01", "Realized by runtime resource")]
                )
                self.assertNotIn(MERGED_STATE_KEY, self.disk)


class TestNoComponentIsLost(Runs):
    """A thing keeps a component whatever fails between one run and the next."""

    def there(self) -> List[bool]:
        """Whether the thing has its component of ServiceNow, Ansible and Azure."""
        return [
            "web-01" in self.names("ServiceNow"),
            "web-01.example.com" in self.names("Ansible"),
            "vm-web-01" in self.names("Azure"),
        ]

    def linked_by_hand(self) -> str:
        """The three components, and a person's link to ServiceNow's."""
        self.go(0, None, on=False)
        duplicate = str(self.shown("ServiceNow", "web-01")["_id"])
        self.draw(self.shown("ServiceNow", "app 3")["_id"], duplicate)
        return duplicate

    def test_the_one_component_a_thing_has_stays_while_its_home_is_refused(self) -> None:
        self.go(0, None, {"ServiceNow": servicenow()}, on=False)
        for day in range(1, 12):
            self.go(day, model(), refuses="Azure")
            self.assertEqual(self.there(), [True, False, False])
        for day in range(12, 22):
            self.go(day, model())
        self.assertEqual(self.there(), [False, False, True])

    def test_a_better_home_takes_over_only_once_it_has_its_component(self) -> None:
        before = {**self.trees(), "Azure": azure(vm=False)}
        self.go(0, None, before, on=False)
        for day in range(1, 10):
            self.go(day, model(), before)
        self.assertEqual(self.there(), [False, True, False])
        for day in range(10, 21):
            self.go(day, model(), refuses="Azure")
            self.assertEqual(self.there(), [False, True, False])
        moved: List[object] = []
        for day in range(21, 31):
            self.go(day, model())
            moved.append(self.counts and self.counts["homesMoved"])
            # What was folded is at no time a component of its own again.
            self.assertNotIn("web-01", self.names("ServiceNow"))
        self.assertEqual(moved, [0, 1, *[0] * 8])
        self.assertEqual(self.there(), [False, False, True])
        self.assertEqual([target for _, target, _, _ in self.links()], ["vm-web-01"])

    def test_a_new_thing_whose_home_is_refused_has_the_others_from_the_next_run(self) -> None:
        for day in range(3):
            self.go(day, model(), refuses="Azure")
            self.assertEqual(self.there(), [day > 0, day > 0, False])
        for day in range(3, 13):
            self.go(day, model())
        self.assertEqual(self.there(), [False, False, True])

    def test_a_thing_whose_one_component_goes_while_its_home_is_refused_has_another(self) -> None:
        before = {**self.trees(), "Azure": azure(vm=False)}
        self.go(0, None, before, on=False)
        for day in range(1, 10):
            self.go(day, model(), before)
        self.assertEqual(self.there(), [False, True, False])
        # The host leaves its inventory as the machine is first read of its cloud.
        after = {**self.trees(), "Ansible": [n for n in ansible() if n.id != HOST[1]]}
        for day in range(10, 20):
            self.go(day, model({"ENT-1": (VM, ITEM)}), after, refuses="Azure")
            self.assertIn(True, self.there())
        self.assertEqual(self.there(), [True, False, False])

    def test_a_former_home_is_no_component_of_its_own_when_the_home_changes(self) -> None:
        before = {**self.trees(), "Azure": azure(vm=False)}
        self.go(0, None, before, on=False)
        for day in range(1, 10):
            self.go(day, model(), before)
        for day in range(10, 22):
            self.go(day, model())
        self.assertEqual(self.there(), [False, False, True])
        self.assertEqual(set(self.disk[MERGED_STATE_KEY]["given"]), {"Azure"})
        machine = next(node for node in azure() if node.id == VM[1])
        trees = {
            **self.trees(),
            "Azure": azure(replace(machine, id="vm-9", name="vm-web-02"), vm=False),
        }
        self.go(22, model({"ENT-1": (("Azure", "vm-9"), HOST, ITEM)}), trees)
        self.assertEqual(self.there()[:2], [False, False])

    def test_a_machine_that_replaces_one_is_the_home_at_once(self) -> None:
        self.go(0, model())
        machine = next(node for node in azure() if node.id == "vm-1")
        trees = {
            **self.trees(),
            "Azure": azure(replace(machine, id="vm-9", name="vm-web-02"), vm=False),
        }
        self.go(1, model({"ENT-1": (("Azure", "vm-9"), HOST, ITEM)}), trees)
        shown = self.fields("Azure", "vm-web-02")
        self.assertEqual(shown["Merged_From"], "Ansible, Azure, ServiceNow")
        self.assertEqual([target for _, target, _, _ in self.links()], ["vm-web-02"])
        self.assertEqual(self.there()[:2], [False, False])

    def test_a_duplicate_has_its_component_until_a_new_home_has_one(self) -> None:
        self.go(0, None, on=False)
        self.go(1, model())
        machine = next(node for node in azure() if node.id == "vm-1")
        new = replace(machine, id="vm-9", name="vm-web-02")
        trees = {**self.trees(), "Azure": azure(new, vm=False)}
        settled = model({"ENT-1": (("Azure", "vm-9"), HOST, ITEM)})
        counts: List[Tuple[int, int]] = []
        for day in (2, 3):
            self.go(day, settled, trees)
            assert self.counts is not None
            counts.append((self.counts["apart"], self.counts["folded"]))
        self.assertEqual(counts, [(2, 0), (0, 2)])

    def test_a_home_whose_source_is_not_read_still_takes_a_record_in(self) -> None:
        self.go(0, model({"ENT-1": (VM, ITEM), "ENT-2": (HOST,)}))
        self.assertEqual(self.there(), [False, True, True])
        self.go(1, model(), failed=("Azure",))
        self.assertEqual(self.counts and self.counts["folded"], 2)

    def test_another_thing_never_takes_the_name_of_a_duplicate_that_is_kept(self) -> None:
        duplicate = self.linked_by_hand()
        for day in range(1, 10):
            self.go(day, model())
        namesake = make_node(
            "ci-9", "web-01", 1, "ServiceNow", parent_id="cmdb", resource_type="Printer"
        )
        trees = {**self.trees(), "ServiceNow": servicenow(namesake)}
        for day in (10, 11):
            self.go(day, model({**ONE_THING, "E9": (("ServiceNow", "ci-9"),)}), trees)
        self.assertIn("Type: Server", self.server.components[duplicate]["description"])
        self.assertIn("web-01 (ServiceNow)", self.names("ServiceNow"))

    def test_a_name_told_apart_is_no_kept_duplicate_s_either(self) -> None:
        # The machine's record had the name the sync would give its namesake.
        items = [
            replace(node, name="web-01 (ServiceNow)") if node.id == ITEM[1] else node
            for node in servicenow()
        ]
        self.go(0, None, {**self.trees(), "ServiceNow": items}, on=False)
        self.go(1, model(), {**self.trees(), "ServiceNow": items})
        # And so had one that is gone here, and may be there in another environment.
        place = f"{self.places['ServiceNow']}|ServiceNow"
        self.disk[MERGED_STATE_KEY]["duplicates"][place]["web-01"] = "gone-1"
        namesake = make_node(
            "ci-9", "web-01", 1, "ServiceNow", parent_id="cmdb", resource_type="Printer"
        )
        settled = model({**ONE_THING, "E9": (("ServiceNow", "ci-9"),)})
        self.go(2, settled, {**self.trees(), "ServiceNow": [*items, namesake]})
        kept = self.shown("ServiceNow", "web-01 (ServiceNow)")
        self.assertIn("Type: Server", kept["description"])
        self.assertEqual(len([n for n in self.names("ServiceNow") if n.startswith("web-01")]), 2)

    def test_a_link_by_hand_outlives_a_state_that_cannot_be_read(self) -> None:
        duplicate = self.linked_by_hand()
        for day in range(1, 5):
            self.go(day, model())
        self.disk[MERGED_STATE_KEY] = "not what was written"
        for day in range(5, 15):
            self.go(day, model())
        self.assertIn(duplicate, self.server.components)
        self.assertNotIn("web-01.example.com", self.names("Ansible"))

    def test_nothing_is_remembered_of_a_thing_that_is_gone(self) -> None:
        self.go(0, model())
        trees = {
            "Azure": azure(vm=False),
            "Ansible": [node for node in ansible() if node.id != HOST[1]],
            "ServiceNow": [
                replace(node, relationships=[]) for node in servicenow() if node.id != ITEM[1]
            ],
        }
        rest = model({"OTHER": (("Azure", "sub"),)}, {})
        for day in range(1, 12):
            self.go(day, rest, trees)
        self.assertNotIn(MERGED_STATE_KEY, self.disk)
        self.assertFalse(self.go(12, None, trees, on=False).merged.active)

    def test_a_reference_to_what_no_tree_holds_keeps_no_other_reference(self) -> None:
        def stated(by_app: Sequence[str]) -> Trees:
            peers = {"ci-1": ["not-in-the-tree"], "app-3": list(by_app)}
            items = [
                replace(node, connections=peers.get(node.id, node.connections))
                for node in servicenow()
            ]
            return {**self.trees(), "ServiceNow": items}

        self.go(0, model(), stated(["ci-1"]))
        self.assertIn("app 3", [source for source, _, _, _ in self.links()])
        for day in (1, 2):
            self.go(day, model(), stated([]))
        self.assertNotIn("app 3", [source for source, _, _, _ in self.links()])


class TestTheFieldsOfAHome(Runs):
    """With the fields a deployment has, all of which the sync may empty."""

    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = dict(DEFAULT_ATTRIBUTE_REGISTRY)
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset(DEFAULT_ATTRIBUTE_REGISTRY)
        self.fields_readable(True)

    def with_item(self, **extra: Any) -> Trees:
        items = [
            replace(node, extra_fields={**node.extra_fields, **extra})
            if node.id == ITEM[1]
            else node
            for node in servicenow()
        ]
        return {**self.trees(), "ServiceNow": items}

    def test_what_a_person_typed_on_a_home_stays(self) -> None:
        self.go(0, None, on=False)
        typed = {"Vendor": "typed", "Assignment_Group": "typed", "Asset_Tag": "typed"}
        self.shown("Azure", "vm-web-01").setdefault("customFields", {}).update(typed)
        for day in (1, 2):
            self.go(day, model())
        for day in (3, 4, 5, 6):
            self.go(day, None, on=False)
        shown = self.fields("Azure", "vm-web-01")
        self.assertEqual({name: shown.get(name) for name in typed}, typed)

    def test_a_field_a_source_gives_no_more_is_a_person_s_after_three_runs(self) -> None:
        self.go(0, model(), self.with_item(vendor="Dell"))
        self.assertEqual(self.fields("Azure", "vm-web-01")["Vendor"], "Dell")
        # A run without the model, or without the source, does not count.
        self.go(1, None)
        self.go(2, model(), failed=("ServiceNow",))
        self.assertEqual(self.given("Vendor"), 0)
        for day in (3, 4, 5):
            self.assertIsNotNone(self.given("Vendor"))
            self.go(day, model())
            self.assertNotIn("Vendor", self.fields("Azure", "vm-web-01"))
        self.assertIsNone(self.given("Vendor"))
        self.shown("Azure", "vm-web-01")["customFields"]["Vendor"] = "typed"
        for day in (6, 7):
            self.go(day, model())
        self.assertEqual(self.fields("Azure", "vm-web-01")["Vendor"], "typed")

    def given(self, name: str) -> Optional[int]:
        """The runs that emptied a field of the home, None where it was given none."""
        runs: Optional[int] = self.disk[MERGED_STATE_KEY]["given"]["Azure"]["vm-1"][2].get(name)
        return runs

    def test_a_former_home_set_apart_before_it_goes_loses_what_it_was_given(self) -> None:
        before = {**self.with_item(vendor="Dell"), "Azure": azure(vm=False)}
        self.go(0, None, before, on=False)
        for day in range(1, 10):
            self.go(day, model(), before)
        for day in range(10, 14):
            self.go(day, model(), self.with_item(vendor="Dell"))
        host = "web-01.example.com"
        self.assertEqual(self.fields("Ansible", host)["Vendor"], "Dell")
        apart = model({"E1": (VM, ITEM), "E2": (HOST,)})
        self.go(14, apart, self.with_item(vendor="Dell"))
        self.assertFalse({"Vendor", "Merged_From"} & set(self.fields("Ansible", host)))

    def test_what_a_home_was_given_is_emptied_when_it_is_turned_off(self) -> None:
        self.go(0, model())
        given = {"Merged_From", "Merged_Value_Sources", "Support_Group"}
        self.assertLessEqual(given, set(self.fields("Azure", "vm-web-01")))
        for day in (1, 2, 3):
            self.go(day, None, on=False)
        self.assertFalse(given & set(self.fields("Azure", "vm-web-01")))
        self.assertNotIn(MERGED_STATE_KEY, self.disk)

    def test_a_posture_is_that_of_the_merged_record(self) -> None:
        group = make_node("rg", "rg", 1, "Azure", parent_id="sub", resource_type="Resource Group")
        machines = [
            replace(node, depth=2, parent_id="rg") if node.id == VM[1] else node
            for node in azure(group)
        ]
        trees = {**self.with_item(dog_tag_apm="APM0012345"), "Azure": machines}
        self.go(0, None, trees, on=False)
        self.assertEqual(self.fields("Azure", "vm-web-01")["Dog_Tag_Status"], "Missing")
        settled = model(values={"dog_tag_apm": ("APM0012345", "ServiceNow")})
        self.go(1, settled, trees)
        self.assertEqual(self.fields("Azure", "vm-web-01")["Dog_Tag_Status"], "Valid")
        # Without the model the value is not known, nor what follows from it.
        self.go(2, None, trees)
        self.assertEqual(self.fields("Azure", "vm-web-01")["Dog_Tag_Status"], "Valid")

    def test_a_posture_follows_from_what_another_source_says_before_the_model_does(self) -> None:
        said = {"vr_remediation_status": "PAST_DUE_TTR", "vr_critical_vit_count": 2}
        # Only with both, the cloud's date and the CMDB's findings, it is the worst.
        old = [
            replace(node, extra_fields={**node.extra_fields, "end_of_life_date": "2020-01-01"})
            if node.id == VM[1]
            else node
            for node in azure()
        ]
        trees = {**self.with_item(**said), "Azure": old}
        shown: List[object] = []
        for day, values in enumerate(
            (None, {name: (value, "ServiceNow") for name, value in said.items()})
        ):
            self.go(day, model(values=values), trees)
            shown.append(self.fields("Azure", "vm-web-01").get("VR_Exposure_Posture"))
        self.assertEqual(shown, ["Critical Unpatched Exposure"] * 2)

    def test_a_posture_a_folded_record_s_run_could_not_work_out_stays(self) -> None:
        past = self.with_item(end_of_life_date="2020-01-01", asset_lifecycle_state="In use")
        self.go(0, model(), past)
        shown = self.fields("Azure", "vm-web-01")["Lifecycle_Posture"]
        self.assertEqual(shown, "Past End of Life")
        judge = posture._each

        def failing(nodes: Any, name: str, judged: Any) -> Any:
            if name == LIFECYCLE_POSTURE and nodes[0].source == "ServiceNow":
                raise RuntimeError("no answer")
            return judge(nodes, name, judged)

        with patch.object(posture, "_each", failing):
            self.go(1, model(), past)
        self.assertEqual(self.fields("Azure", "vm-web-01")["Lifecycle_Posture"], shown)


class TestEveryEnvironment(Runs):
    """Production and one more, each judged by what it holds."""

    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.example.com", "token": "t1", "org_label": "prod"},
            3: {"url": "https://uat.example.com", "token": "t2", "org_label": "uat"},
        }
        self.other = FakeArdoq()
        self.other.user = SYNC
        self.other.reference_types = self.server.reference_types
        self.other.contexts = self.server.contexts
        for source in self.places:
            self.other.create_workspace(source)
        self.drifted: List[int] = []
        self.refused: Set[str] = set()
        self.multi: Optional[ArdoqMultiClient] = None
        patcher = patch("ardoq_sync.sync.multi_client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def client(self) -> Any:
        both = [
            ArdoqClient(base_url_override=BASE_URL, token_override="t", session=fake_session(held))
            for held in (self.server, self.other)
        ]
        push = both[1].push_qualified_tree

        def pushed(nodes: Any, workspace_id: str, *args: Any, **kwargs: Any) -> Any:
            if workspace_id in self.refused:
                raise RuntimeError("refused")
            return push(nodes, workspace_id, *args, **kwargs)

        both[1].push_qualified_tree = pushed  # type: ignore[method-assign]
        if len(self.refused) == len(self.places):
            both[1].delete_owned_components = MagicMock(  # type: ignore[method-assign]
                side_effect=RuntimeError("down")
            )
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=both):
            self.multi = ArdoqMultiClient(FakeFlags())
        self.multi.carry_drift(self.drifted)
        return self.multi

    def day(
        self,
        day: int,
        settled: Optional[ModelRead],
        trees: Optional[Trees] = None,
        on: bool = True,
    ) -> None:
        self.go(day, settled, trees, on=on)
        assert self.multi is not None
        self.drifted = self.multi.drifted_environments(full_run=True)

    def held(self, source: str) -> Set[str]:
        return {str(c["name"]) for c in self.other.components_in(self.places[source])}

    def test_a_duplicate_stays_where_the_component_that_stands_for_it_is_not(self) -> None:
        self.refused = {self.places["Azure"]}
        self.day(0, None, on=False)
        for day in range(1, 12):
            self.day(day, model())
        self.assertNotIn("web-01", self.names("ServiceNow"))
        self.assertNotIn("vm-web-01", self.held("Azure"))
        self.assertIn("web-01", self.held("ServiceNow"))
        # Once the home is there, the duplicate goes.
        self.refused = set()
        for day in range(12, 22):
            self.day(day, model())
        self.assertIn("vm-web-01", self.held("Azure"))
        self.assertNotIn("web-01", self.held("ServiceNow"))

    def linked_by_hand(self, *held: FakeArdoq) -> List[str]:
        """A person's link to ServiceNow's component of the machine in each of
        ``held``. Returns those components."""
        place, found = self.places["ServiceNow"], list[str]()
        for server in held:
            app, duplicate = [
                str(cast(Dict[str, Any], server.component_named(place, name))["_id"])
                for name in ("app 3", "web-01")
            ]
            server.references["by-hand"] = {
                "_id": "by-hand",
                "source": app,
                "target": duplicate,
                "type": CONNECTS,
                "description": "Backs up",
                "rootWorkspace": place,
                "_meta": {"createdBy": PERSON},
            }
            found.append(duplicate)
        return found

    def test_a_duplicate_one_environment_alone_keeps_is_no_other_thing_s(self) -> None:
        self.day(0, None, on=False)
        duplicate = self.linked_by_hand(self.server, self.other)[1]
        for day in range(1, 10):
            self.day(day, model())
        namesake = make_node(
            "ci-9", "web-01", 1, "ServiceNow", parent_id="cmdb", resource_type="Printer"
        )
        trees = {**self.trees(), "ServiceNow": servicenow(namesake)}
        settled = model({**ONE_THING, "E9": (("ServiceNow", "ci-9"),)})
        self.day(10, settled, trees)
        # The person takes the link away in production: only there the duplicate goes.
        del self.server.references["by-hand"]
        for day in range(11, 14):
            self.day(day, settled, trees)
        self.assertNotIn("web-01", self.names("ServiceNow"))
        self.assertIn("Type: Server", self.other.components[duplicate]["description"])
        self.assertIn("by-hand", self.other.references)
        for names in (self.names("ServiceNow"), self.held("ServiceNow")):
            self.assertIn("web-01 (ServiceNow)", names)

    def test_a_duplicate_kept_for_want_of_its_home_is_no_other_thing_s(self) -> None:
        self.refused = {self.places["Azure"]}
        self.day(0, None, on=False)
        for day in range(1, 12):
            self.day(day, model())
        self.assertNotIn("web-01", self.names("ServiceNow"))
        namesake = make_node(
            "ci-9", "web-01", 1, "ServiceNow", parent_id="cmdb", resource_type="Printer"
        )
        trees = {**self.trees(), "ServiceNow": servicenow(namesake)}
        self.day(12, model({**ONE_THING, "E9": (("ServiceNow", "ci-9"),)}), trees)
        kept = self.other.component_named(self.places["ServiceNow"], "web-01")
        self.assertIn("Type: Server", str(kept and kept["description"]))

    def test_the_catch_up_of_an_environment_leaves_a_link_made_by_hand(self) -> None:
        self.day(0, None, on=False)
        duplicate = self.linked_by_hand(self.other)[0]
        for day in range(1, 8):
            self.day(day, model())
        self.refused = set(self.places.values())
        self.day(8, model())
        self.assertEqual(self.drifted, [3])
        self.assertNotIn("web-01", self.names("ServiceNow"))
        self.refused = set()
        for day in (9, 10):
            self.day(day, model())
        self.assertIn(duplicate, self.other.components)
        self.assertIn("by-hand", self.other.references)
        self.assertNotIn("web-01.example.com", self.held("Ansible"))
