"""What a masked environment keeps of a source's components (ADR 0061), over
runs through the fake Ardoq: a due orphan an environment leaves because it
holds a component that stays there, a component that holds one of a kind that
was not read, what the catch-up of drift must leave, and a root whose reading
was not made, with production beside DEV and with DEV alone. Each is kept with
its mark as an unmasked environment keeps it, and where the tree hides its
names no real name is logged or audited. Every name is a seeded fake."""

import json
import unittest
from datetime import timedelta
from typing import Any, Callable, ContextManager, Dict, List, Mapping, Optional
from unittest.mock import patch

from _testsupport import make_node
from test_masked_client import (
    DEPARTED_STATE_KEY,
    DEV,
    MASKING_ON,
    PROD,
    UAT,
    URLS_OF,
    WS,
    Deployment,
    fleet,
)

from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.masking.policy import MASKING_STATE_KEY
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.aligner import NAMES_HIDDEN_STATE_KEY, ModelAligner, _may_hide
from ardoq_sync.sync.client import ArdoqClient, owner_of
from ardoq_sync.sync.multi_client import ArdoqMultiClient, label_for
from ardoq_sync.sync.unread_kinds import not_read_line
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.identity_names import (
    MAY_BE_TYPE_FIELD,
    NAMES_HIDDEN_FIELD,
    description_key,
    keyed_description,
)

GONE = "vm-prod-08"
OTHER = "vm-prod-03"
DUE = 1 + GC_STALE_DAYS_LIMIT
CAUSE = "Red Hat's cluster manager was not read"


def hidden(nodes: List[ResourceNode]) -> List[ResourceNode]:
    """``nodes`` as a source that hides its names reads them, the leaving
    host keyed as a person's component is."""
    for node in nodes:
        node.extra_fields[NAMES_HIDDEN_FIELD] = True
        if node.name == GONE:
            node.description = keyed_description("Instance", "person-8")
    return nodes


class MaskedRuns(Deployment):
    """Runs that carry the sync state, the orphan marks and the drifted
    environments from one to the next, as jobs do."""

    def setUp(self) -> None:
        super().setUp()
        self.state: Dict[str, Any] = {}
        self.drifted: List[int] = []
        self.said = ""

    def multi(self, flags: Optional[Mapping[str, bool]] = None) -> ArdoqMultiClient:
        multi = super().multi(flags)
        multi.carry_drift(self.drifted)
        self.fanout = multi
        return multi

    flags: Optional[Mapping[str, bool]] = MASKING_ON

    def align(
        self, nodes: List[ResourceNode], marks: Dict[str, str], day: int, **unread: Any
    ) -> Dict[str, str]:
        with self.assertLogs("ardoq_sync", level="INFO") as logs:
            marks = self.run_once(self.flags, nodes, marks, self.state, days=day, **unread)
        self.said = "\n".join(logs.output)
        self.drifted = self.fanout.drifted_environments(full_run=True)
        return marks

    def note_under(self, priority: int, held_name: str) -> None:
        """A person's note, made by hand under the component held as
        ``held_name`` in that environment alone."""
        server = self.servers[priority]
        parent = server.component_named(WS, held_name)
        assert parent is not None
        server.components["note"] = {
            "_id": "note",
            "name": "Note",
            "typeId": "ct-general",
            "parent": parent["_id"],
            "description": "A person's note",
            "rootWorkspace": WS,
        }

    def day(self, days: int) -> str:
        return (self.NOW + timedelta(days=days)).isoformat()


class TestADueOrphanAMaskedEnvironmentLeaves(MaskedRuns):
    """Ardoq deletes no component that holds one it keeps. A masked
    environment answers by the names it holds; the run reads that answer by
    the names it asked for, so the name keeps its mark and its day."""

    def test_dev_beside_production_keeps_the_mark_until_the_note_goes(self) -> None:
        self.deploy(PROD, DEV)
        gone = self.pseudonyms[DEV].name(GONE)
        marks = self.align(fleet(8), {}, 0)
        self.note_under(DEV, gone)
        marks = self.align(fleet(7), marks, 1)
        self.assertEqual(marks, {GONE: self.day(1)})
        marks = self.align(fleet(7), marks, DUE)
        self.assertEqual(marks, {GONE: self.day(1)})
        self.assertIn(
            f"1 AWS orphan(s) due are left where each holds a component that stays, in "
            f"{label_for(DEV)}; they keep their mark until it goes: {GONE} ({label_for(DEV)})",
            self.said,
        )
        self.assertNotIn("orphan(s) missing for", self.said)
        self.assertEqual(self.aligner.last_deleted, {})
        self.assertNotIn(GONE, self.held(PROD))
        self.assertIn(gone, self.held(DEV))
        marks = self.align(fleet(7), marks, DUE + 5)
        self.assertEqual(marks, {GONE: self.day(1)})
        del self.servers[DEV].components["note"]
        marks = self.align(fleet(7), marks, DUE + 6)
        self.assertEqual(marks, {})
        self.assertNotIn(gone, self.held(DEV))

    def test_dev_alone_keeps_the_mark_of_the_name_it_holds(self) -> None:
        self.deploy(DEV)
        gone = self.pseudonyms[DEV].name(GONE)
        marks = self.align(fleet(8), {}, 0)
        self.note_under(DEV, gone)
        marks = self.align(fleet(7), marks, 1)
        self.assertEqual(marks, {gone: self.day(1)})
        marks = self.align(fleet(7), marks, DUE)
        self.assertEqual(marks, {gone: self.day(1)})
        self.assertNotIn("orphan(s) missing for", self.said)
        self.assertIn(gone, self.held(DEV))
        del self.servers[DEV].components["note"]
        marks = self.align(fleet(7), marks, DUE + 1)
        self.assertEqual(marks, {})
        self.assertNotIn(gone, self.held(DEV))

    def test_a_tree_that_hides_its_names_has_what_is_left_counted_and_never_named(
        self,
    ) -> None:
        self.deploy(PROD, DEV)
        gone = self.pseudonyms[DEV].name(GONE)
        said: List[str] = []
        marks = self.align(hidden(fleet(8)), {}, 0)
        said.append(self.said)
        self.note_under(DEV, gone)
        for day in (1, DUE, DUE + 1):
            marks = self.align(hidden(fleet(7)), marks, day)
            said.append(self.said)
        self.assertEqual(marks, {GONE: self.day(1)})
        self.assertIn(
            f"1 AWS orphan(s) due are left where each holds a component that stays, in "
            f"{label_for(DEV)}; they keep their mark until it goes.",
            said[-1],
        )
        self.assertIn(gone, self.held(DEV))
        for day, text in zip((0, 1, DUE, DUE + 1), said, strict=True):
            self.assertNotIn(GONE, text, day)
            self.assertNotIn(gone, text, day)


class TestAnEmptyTreeOfHiddenNames(MaskedRuns):
    """A source that hides its names returns no tree; the breaker holds its
    components back, the operator accepts, and a person's note keeps the host
    keyed as a person's in one environment. Run after run, once production no
    longer holds the source's components, what is left is still counted and
    never named, in a masked environment or not, in a log line or an event."""

    def leave(
        self, left_in: int, *priorities: int, build: Optional[List[ResourceNode]] = None
    ) -> List[str]:
        self.deploy(*priorities)
        held_as = self.pseudonyms[DEV].name(GONE) if left_in == DEV else GONE
        marks = self.align(hidden(fleet(8)) if build is None else build, {}, 0)
        self.align([], marks, 1)
        marks = {name: self.day(1) for name in self.aligner.last_withheld}
        self.assertEqual(len(marks), 9)
        self.note_under(left_in, held_as)
        said: List[str] = []
        for day in (DUE, DUE + 1, DUE + 2):
            marks = self.align([], marks, day)
            said.append(self.said)
            # Production is the primary: the mark is the real name.
            self.assertIn(GONE, marks, day)
            self.assertIn(held_as, self.held(left_in), day)
        return said

    def assert_counted(self, said: List[str], left_in: int) -> None:
        gone = self.pseudonyms[DEV].name(GONE)
        for day, text in zip((DUE, DUE + 1, DUE + 2), said, strict=True):
            with self.subTest(day=day):
                self.assertIn(
                    f"orphan(s) due are left where each holds a component that stays, in "
                    f"{label_for(left_in)}; they keep their mark until it goes.",
                    text,
                )
                self.assertIn('"names": ""', text)
                self.assertNotIn(GONE, text)
                self.assertNotIn(gone, text)
                self.assertNotIn("Payments Account (", text)

    def test_production_beside_a_masked_dev(self) -> None:
        self.assert_counted(self.leave(DEV, PROD, DEV), DEV)

    def test_production_beside_uat_with_nothing_masked(self) -> None:
        self.flags = {}
        self.assert_counted(self.leave(UAT, PROD, UAT), UAT)

    def runs_left_in_production(self, build: List[ResourceNode], forget: bool = False) -> List[str]:
        """The source's last tree is ``build``, then it returns none; production
        holds every name left, none keyed, and a person's note keeps one host
        there. ``forget`` stands for a state that records the last tree of
        another source alone, as one saved before the record was kept does of
        none."""
        self.deploy(PROD, DEV)
        marks = self.align(build, {}, 0)
        if forget:
            self.state[NAMES_HIDDEN_STATE_KEY] = {f"{WS}|GCP": False}
        self.align([], marks, 1)
        marks = {name: self.day(1) for name in self.aligner.last_withheld}
        self.note_under(PROD, OTHER)
        said: List[str] = []
        for day in (DUE, DUE + 1):
            marks = self.align([], marks, day)
            said.append(self.said)
            self.assertIn(OTHER, marks, day)
        return said

    def test_a_source_whose_last_tree_hid_its_names_is_counted_where_nothing_is_keyed(
        self,
    ) -> None:
        build = hidden(fleet(8))
        build[-1].description = ""
        self.assertFalse(any(description_key(node.description) for node in build))
        for text in self.runs_left_in_production(build):
            self.assertIn('"names": ""', text)
            self.assertNotIn(OTHER, text)
            self.assertNotIn("Payments Account", text)

    def test_a_source_of_no_known_last_tree_is_counted(self) -> None:
        for text in self.runs_left_in_production(fleet(8), forget=True):
            self.assertIn('"names": ""', text)
            self.assertNotIn(OTHER, text)

    def test_a_source_whose_last_tree_showed_its_names_has_them_named(self) -> None:
        self.assertEqual(self.state, {})
        for text in self.runs_left_in_production(fleet(8)):
            self.assertIn(f"{OTHER} ({label_for(PROD)})", text)
        self.assertEqual(self.state[NAMES_HIDDEN_STATE_KEY], {f"{WS}|AWS": False})

    def test_a_source_that_showed_its_names_is_counted_once_production_lost_one(self) -> None:
        # Production holds every name left on the first day due, which names
        # it; then it no longer holds the host DEV keeps, whose component can
        # no longer be judged a person's or not.
        said = self.leave(DEV, PROD, DEV, build=fleet(8))
        self.assertEqual(self.state[NAMES_HIDDEN_STATE_KEY], {f"{WS}|AWS": False})
        self.assertIn(f"{GONE} ({label_for(DEV)})", said[0])
        gone = self.pseudonyms[DEV].name(GONE)
        for text in said[1:]:
            self.assertIn('"names": ""', text)
            self.assertNotIn(GONE, text)
            self.assertNotIn(gone, text)


class TestTheRecordOfOneTree(MaskedRuns):
    """What the aligner says of the names of the latest tree it was given is
    of that tree alone: a call that pushed none says nothing."""

    def test_a_call_with_no_tree_says_nothing_of_the_tree_before(self) -> None:
        self.deploy(PROD, DEV)
        aligner = ModelAligner(self.multi(self.flags))
        with self.assertLogs("ardoq_sync", level="INFO"):
            aligner.align_workspace(WS, hidden(fleet(8)), source="AWS", marks={}, now=self.NOW)
            self.assertIs(aligner.last_names_hidden, True)
            aligner.align_workspace(WS, [], source="GCP", marks={}, now=self.NOW)
            self.assertIsNone(aligner.last_names_hidden)
            aligner.align_workspace(WS, fleet(8), source="AWS", marks={}, now=self.NOW)
            self.assertIs(aligner.last_names_hidden, False)
            aligner.align_workspace(WS, [], source="AWS", marks={}, now=self.NOW)
            self.assertIsNone(aligner.last_names_hidden)


class TestAKeyAmongNamesakes(unittest.TestCase):
    """With no tree to say whether its source hides its names, what is left is
    counted when any component of the source carries a person's key, however
    many share its name and in whatever order the workspace lists them."""

    def test_two_components_of_one_name_in_either_order(self) -> None:
        stamp = "Source: AWS | Type: Instance"
        keyed = {
            "name": "X",
            "description": f"{keyed_description('Instance', 'person-1')}\n{stamp}",
        }
        plain = {"name": "X", "description": stamp}
        self.assertEqual(owner_of(keyed["description"]), "AWS")
        self.assertEqual(owner_of(plain["description"]), "AWS")
        for existing in ([keyed, plain], [plain, keyed]):
            with self.subTest(first=existing[0] is keyed):
                self.assertTrue(_may_hide(existing, {"AWS"}, ["X"]))
        self.assertFalse(_may_hide([plain, dict(plain)], {"AWS"}, ["X"]))


class TestWhatHoldsAComponentOfAKindNotRead(MaskedRuns):
    """A component the tree lacks that holds one of a kind the source could not
    list is kept with it, in a masked environment as in any, and the spared
    ones say why their kind was not read."""

    def keep_the_account(self, *priorities: int) -> None:
        self.deploy(*priorities)
        marks = self.align(fleet(8), {}, 0)
        other = [make_node("other", "Other Account", source="AWS", resource_type="Account")]
        line = not_read_line("2026-12-19", CAUSE)
        for day in (1, DUE, DUE + 20):
            marks = self.align(
                other, marks, day, unread_types=("Instance",), unread_lines={"Instance": line}
            )
            self.assertEqual(marks, {}, day)
            self.assertEqual(len(self.aligner.last_spared), 8, day)
            self.assertIn("1 AWS component(s) that hold a spared one are kept with it", self.said)
        for priority in priorities:
            with self.subTest(priority=priority):
                self.assertEqual(self.deletes(priority), [])
                held = list(self.held(priority).values())
                self.assertEqual(len(held), 10)
                hosts = [c for c in held if "Type: Instance" in str(c.get("description"))]
                self.assertEqual(len(hosts), 8)
                for host in hosts:
                    self.assertEqual(owner_of(host["description"]), "AWS")
                    self.assertIn(
                        f": {CAUSE}, and this is what was last read.", host["description"]
                    )

    def test_dev_beside_production(self) -> None:
        self.keep_the_account(PROD, DEV)

    def test_dev_alone(self) -> None:
        self.keep_the_account(DEV)


class TestWhatTheCatchUpOfDriftMustLeave(MaskedRuns):
    """A masked environment that could not be reached on the day an orphan
    was due is caught up by the names it holds; what it must leave keeps it
    drifted until it goes, and its line names no real name."""

    def catch_up(self, nodes: Callable[[int], List[ResourceNode]]) -> List[str]:
        self.deploy(PROD, DEV)
        gone = self.pseudonyms[DEV].name(GONE)
        marks = self.align(nodes(8), {}, 0)
        self.note_under(DEV, gone)
        marks = self.align(nodes(7), marks, 1)
        real = ArdoqClient.delete_owned_components

        def down(client: ArdoqClient, *args: Any, **kwargs: Any) -> Any:
            if client.base_url == URLS_OF[DEV].rstrip("/"):
                raise APIError("down")
            return real(client, *args, **kwargs)

        with self.patched(down):
            marks = self.align(nodes(7), marks, DUE)
        self.assertEqual(marks, {})
        self.assertEqual(self.drifted, [DEV])
        lines: List[str] = []
        for day in (DUE + 1, DUE + 2):
            marks = self.align(nodes(7), marks, day)
            drift = [line for line in self.said.splitlines() if "catch-up could not" in line]
            self.assertEqual(len(drift), 1, day)
            self.assertIn(
                f"{label_for(DEV)} keeps 1 orphan(s) in workspace '{WS}' that its catch-up "
                "could not delete, as each holds a component that stays there or is a "
                "duplicate that is kept; it stays drifted and is caught up again next run",
                drift[0],
            )
            self.assertNotIn(GONE, self.said)
            self.assertIn(gone, self.held(DEV))
            self.assertEqual(self.drifted, [DEV], day)
            lines.append(drift[0])
        del self.servers[DEV].components["note"]
        self.align(nodes(7), marks, DUE + 3)
        self.assertNotIn(gone, self.held(DEV))
        self.assertEqual(self.drifted, [])
        return lines

    @staticmethod
    def patched(down: Callable[..., Any]) -> ContextManager[Any]:
        return patch.object(ArdoqClient, "delete_owned_components", down)

    def test_the_line_names_the_name_the_environment_holds(self) -> None:
        gone = self.pseudonyms[DEV].name(GONE)
        for line in self.catch_up(fleet):
            self.assertTrue(line.endswith(f"next run: {gone}"), line)

    def test_a_person_the_catch_up_must_leave_is_counted_and_never_named(self) -> None:
        gone = self.pseudonyms[DEV].name(GONE)
        for line in self.catch_up(lambda hosts: hidden(fleet(hosts))):
            self.assertTrue(line.endswith("caught up again next run."), line)
            self.assertNotIn(gone, line)


class TestTheCatchUpOfTwoWorkspaces(MaskedRuns):
    """One run caught up in two workspaces of a masked environment, each of
    which holds the same pseudonym under a person's note: what each must leave
    is said for that workspace, though the two names are one."""

    OTHER = "ws-other"

    def setUp(self) -> None:
        super().setUp()
        self.marks: Dict[str, Dict[str, str]] = {WS: {}, self.OTHER: {}}

    def run_both(self, hosts: int, day: int) -> None:
        """One run that aligns both workspaces, as a job aligns each source's."""
        multi = self.multi(MASKING_ON)
        self.state[MASKING_STATE_KEY] = multi.masking_states(self.state.get(MASKING_STATE_KEY))

        def save(record: Dict[str, Any]) -> None:
            self.state[DEPARTED_STATE_KEY] = self.departed = json.loads(json.dumps(record))

        today = (self.NOW + timedelta(days=day)).date()
        multi.read_departed_names(self.state.get(DEPARTED_STATE_KEY, self.departed), today, save)
        aligner = ModelAligner(multi)
        with self.assertLogs("ardoq_sync", level="INFO") as logs:
            for workspace in (WS, self.OTHER):
                updated = aligner.align_workspace(
                    workspace,
                    fleet(hosts),
                    source="AWS",
                    marks=self.marks[workspace],
                    now=self.NOW + timedelta(days=day),
                )
                assert updated is not None
                self.marks[workspace] = updated
        self.state[MASKING_STATE_KEY] = multi.settled_masking_states(True)
        multi.keep_departed_names(False)
        self.said = "\n".join(logs.output)
        self.drifted = multi.drifted_environments(full_run=True)

    def note_in(self, workspace: str, held_name: str) -> None:
        server = self.servers[DEV]
        parent = server.component_named(workspace, held_name)
        assert parent is not None
        server.components[f"note-{workspace}"] = {
            "_id": f"note-{workspace}",
            "name": "Note",
            "typeId": "ct-general",
            "parent": parent["_id"],
            "description": "A person's note",
            "rootWorkspace": workspace,
        }

    def test_each_workspace_says_what_it_must_leave(self) -> None:
        self.deploy(PROD, DEV)
        for server in self.servers.values():
            server.workspaces[self.OTHER] = {"_id": self.OTHER, "name": "w2", "componentModel": "m"}
        gone = self.pseudonyms[DEV].name(GONE)
        self.run_both(8, 0)
        for workspace in (WS, self.OTHER):
            self.note_in(workspace, gone)
        self.run_both(7, 1)
        real = ArdoqClient.delete_owned_components

        def down(client: ArdoqClient, *args: Any, **kwargs: Any) -> Any:
            if client.base_url == URLS_OF[DEV].rstrip("/"):
                raise APIError("down")
            return real(client, *args, **kwargs)

        with patch.object(ArdoqClient, "delete_owned_components", down):
            self.run_both(7, DUE)
        self.assertEqual(self.drifted, [DEV])
        for day in (DUE + 1, DUE + 2):
            self.run_both(7, day)
            drift = [line for line in self.said.splitlines() if "catch-up could not" in line]
            self.assertEqual(len(drift), 2, day)
            for workspace, line in zip((WS, self.OTHER), drift, strict=True):
                self.assertIn(f"keeps 1 orphan(s) in workspace '{workspace}'", line)
                self.assertTrue(line.endswith(f"next run: {gone}"), line)
            self.assertNotIn(GONE, self.said)
            self.assertEqual(self.drifted, [DEV], day)
        for workspace in (WS, self.OTHER):
            self.assertIn(gone, [c["name"] for c in self.servers[DEV].components_in(workspace)])
            del self.servers[DEV].components[f"note-{workspace}"]
        self.run_both(7, DUE + 3)
        for workspace in (WS, self.OTHER):
            self.assertNotIn(gone, [c["name"] for c in self.servers[DEV].components_in(workspace)])
        self.assertEqual(self.drifted, [])


class TestARootWhoseReadingWasNotMade(MaskedRuns):
    """A root that may be a component its source holds under another name
    is given the key its component carries, which a masked environment holds
    under the root's pseudonym, and is held back beside one of the type it
    may be, as with real names."""

    KEY_RECORD = "acct-record-1"

    def tree(self, may_be: bool, *extra: ResourceNode) -> List[ResourceNode]:
        nodes = fleet(8)
        account = nodes[0]
        if may_be:
            account.extra_fields[MAY_BE_TYPE_FIELD] = "Listed account"
            account.description = "Account"
        else:
            account.description = keyed_description("Account", self.KEY_RECORD)
        return [*nodes, *extra]

    def account_key(self, priority: int, name: str) -> Optional[str]:
        held = self.servers[priority].component_named(WS, name)
        assert held is not None
        return description_key(held.get("description"))

    def test_the_root_keeps_its_key_and_its_component(self) -> None:
        for priorities in ((DEV,), (PROD, DEV)):
            with self.subTest(priorities=priorities):
                self.setUp()
                self.deploy(*priorities)
                account = self.pseudonyms[DEV].name("Payments Account")
                marks = self.align(self.tree(False), {}, 0)
                key = self.account_key(DEV, account)
                self.assertIsNotNone(key)
                ids = self.ids(DEV)
                marks = self.align(self.tree(True), marks, 1)
                self.assertEqual(marks, {})
                self.assertEqual(self.account_key(DEV, account), key)
                self.assertEqual(self.ids(DEV), ids)

    def test_a_new_root_beside_one_of_the_type_it_may_be_is_held_back(self) -> None:
        self.deploy(DEV)
        marks = self.align(self.tree(False), {}, 0)
        self.servers[DEV].components["listed"] = {
            "_id": "listed",
            "name": "Listed 1",
            "typeId": "ct-general",
            "parent": None,
            "description": "Source: AWS | Type: Listed account",
            "rootWorkspace": WS,
        }
        second = make_node("second", "Second Account", source="AWS", resource_type="Account")
        second.extra_fields[MAY_BE_TYPE_FIELD] = "Listed account"
        before = self.ids(DEV)
        marks = self.align(self.tree(False, second), marks, 1)
        self.assertIn(
            "1 new root(s) and what is beneath them, 1 node(s), are not pushed", self.said
        )
        self.assertEqual(self.ids(DEV), before)
        self.assertIsNone(
            self.servers[DEV].component_named(WS, self.pseudonyms[DEV].name("Second Account"))
        )
