"""What a masked environment keeps of a source's components (ADR 0061), over
runs through the fake Ardoq: a due orphan an environment leaves because it
holds a component that stays there, a component that holds one of a kind that
was not read, what the catch-up of drift must leave, and a root whose reading
was not made, with production beside DEV and with DEV alone. Each is kept with
its mark as an unmasked environment keeps it, and where the tree hides its
names no real name is logged or audited. Every name is a seeded fake."""

from datetime import timedelta
from typing import Any, Callable, ContextManager, Dict, List, Mapping, Optional
from unittest.mock import patch

from _testsupport import make_node
from test_masked_client import DEV, MASKING_ON, PROD, URLS_OF, WS, Deployment, fleet

from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.client import ArdoqClient, owner_of
from ardoq_sync.sync.lifecycle import GC_STALE_DAYS_LIMIT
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

    def align(
        self, nodes: List[ResourceNode], marks: Dict[str, str], day: int, **unread: Any
    ) -> Dict[str, str]:
        with self.assertLogs("ardoq_sync", level="INFO") as logs:
            marks = self.run_once(MASKING_ON, nodes, marks, self.state, days=day, **unread)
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
                "could not delete, as each holds a component that stays there; it stays "
                "drifted and is caught up again next run",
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
