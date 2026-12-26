"""What every source whose name is cut anew is held to (ADR 0068): a tree
pushed under the names an earlier release cut inside a word is renamed by the
next run where it stands, in each kind of environment."""

import dataclasses
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import patch

from test_cut_name_rename import parts_in, renames_sent, text_held
from test_masked_client import DEV, WS, Deployment

from ardoq_sync.models import ResourceNode, digest_cut_inside_a_word

# What a source read: its nodes, the former name of each renamed one by node
# ID, and the source the tree is pushed for.
Read = Callable[[], Tuple[List[ResourceNode], Dict[str, str], str]]


class RenamedInPlace(Deployment):
    """A component pushed under a name cut inside a word is renamed by the
    next run where it stands: same ``_id``, what people added kept, nothing
    deleted, and a run after that renames nothing."""

    def as_earlier(
        self, nodes: List[ResourceNode], former: Mapping[str, str]
    ) -> List[ResourceNode]:
        return [dataclasses.replace(n, name=former.get(n.id, n.name)) for n in nodes]

    def run_earlier(
        self,
        flags: Optional[Mapping[str, bool]],
        nodes: List[ResourceNode],
        former: Mapping[str, str],
        marks: Dict[str, str],
        **more: Any,
    ) -> Dict[str, str]:
        """One run of a release that cut inside a word: ``nodes`` under their
        former names, and two namesakes told apart by the digest that release
        cut inside a word too (ADR 0069)."""
        with patch("ardoq_sync.models.with_digest", digest_cut_inside_a_word):
            return self.run_once(flags, self.as_earlier(nodes, former), marks, **more)

    def by_hand(self, priority: int) -> None:
        server = self.servers[priority]
        first, second = sorted(self.ids(priority))[:2]
        server.references[f"r-hand-{priority}"] = {
            "_id": f"r-hand-{priority}",
            "rootWorkspace": WS,
            "source": first,
            "target": second,
            "type": 2,
        }
        for component in server.components_in(WS):
            component.setdefault("customFields", {})["Owner_Note"] = "kept by hand"

    def links(self, priority: int) -> List[Tuple[str, str, str]]:
        return sorted(
            (str(r.get("source")), str(r.get("target")), str(r.get("type")))
            for r in self.servers[priority].references.values()
        )

    def renamed_in_place(
        self,
        read: Read,
        flags: Optional[Mapping[str, bool]],
        *priorities: int,
        renamed: int = 3,
        values: Sequence[str] = (),
        **more: Any,
    ) -> None:
        """Pushes what ``read`` gives under its former names, then as it is
        now on three more days. ``more`` is what each run is also told."""
        self.deploy(*priorities)
        nodes, former, source = read()
        self.assertEqual(len(former), renamed)
        marks = self.run_earlier(flags, nodes, former, {}, source=source, **more)
        before = {priority: self.ids(priority) for priority in priorities}
        names_before = {priority: set(self.held(priority)) for priority in priorities}
        for priority in priorities:
            self.assertEqual(len(before[priority]), len(nodes))
            self.by_hand(priority)
            self.servers[priority].batch_requests.clear()
        links = {priority: self.links(priority) for priority in priorities}

        marks = self.run_once(
            flags, nodes, marks, days=1, source=source, former_names=dict(former), **more
        )
        self.assertEqual(marks, {})
        after_names: Dict[int, set[str]] = {}
        for priority in priorities:
            server = self.servers[priority]
            with self.subTest(environment=priority):
                self.assertEqual(self.ids(priority), before[priority])
                self.assertEqual(self.deletes(priority), [])
                self.assertEqual(len(renames_sent(server)), renamed)
                # Every reference stands between the components it stood between.
                self.assertEqual(self.links(priority), links[priority])
                for component in server.components_in(WS):
                    self.assertEqual(component["customFields"]["Owner_Note"], "kept by hand")
                after_names[priority] = set(self.held(priority))
                self.assertEqual(len(names_before[priority] - after_names[priority]), renamed)
                held = text_held(server.components_in(WS))
                if priority == DEV and flags:
                    for value in values:
                        self.assertEqual(parts_in(value, held), [])
                else:
                    self.assertLessEqual({n.name for n in nodes}, after_names[priority])
            server.batch_requests.clear()

        sent: Dict[int, Tuple[List[Tuple[str, str]], List[Dict[str, Any]]]] = {}
        for day in (2, 3):
            for priority in priorities:
                self.servers[priority].request_log.clear()
            marks = self.run_once(
                flags, nodes, marks, days=day, source=source, former_names=dict(former), **more
            )
            self.assertEqual(marks, {})
            for priority in priorities:
                server = self.servers[priority]
                with self.subTest(environment=priority, day=day):
                    self.assertEqual(renames_sent(server), [])
                    self.assertEqual(self.deletes(priority), [])
                    self.assertEqual(self.ids(priority), before[priority])
                    self.assertEqual(set(self.held(priority)), after_names[priority])
                    now = (list(server.request_log), list(server.batch_requests))
                    self.assertEqual(sent.setdefault(priority, now), now)
                    self.assertTrue(now[0])
                server.batch_requests.clear()
