"""The record of the names of the masked trees as runs keep it (ADR 0061):
written before a tree is sent, never short of a name a tree holds, read from
what is sent, carried with a source that moves, and kept through a run that
stops.

Every name, address and identifier here is a made-up one.
"""

import copy
import datetime
import errno
import json
import logging
import os
import shutil
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import patch

from _testsupport import FakeFlags, as_mock, make_node
from test_manager import TreeStub, bare_manager
from test_masked_client import DEPARTED_STATE_KEY, DEV, MASKING_ON, PROD, UNMASK_DEV, WS
from test_masked_runs import ACE
from test_masking_departed import MASKER, PRINT, SERVER, Runs, edge, first_line

from ardoq_sync import main
from ardoq_sync.config import Config
from ardoq_sync.masking import departed
from ardoq_sync.masking.departed import KEY_FIELD, digest_of, names_in
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.state_file import MASKING_NAMES_FILE, MASKING_NAMES_GENERATION_KEY
from ardoq_sync.sync import masked_departed
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.multi_client import SECONDARY_SYNC_ATTEMPTS
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.logging import AUDIT_LOG_NAME

CLIENT_LOG = "ardoq_sync.sync.masked_client.MaskedEnvironmentClient"
MULTI_LOG = "ardoq_sync.sync.multi_client.ArdoqMultiClient"
TEXT = f"Talks to {SERVER} nightly"
SHOWN = MASKER.name(SERVER)


def app(node_id: str, name: str, **more: Any) -> ResourceNode:
    return make_node(
        node_id, name, depth=1, source=ACE, parent_id="s1", resource_type="ACEApplication", **more
    )


def server(name: str = SERVER, node_id: str = "s2", **more: Any) -> ResourceNode:
    return make_node(node_id, name, source=ACE, resource_type="ACEIntegrationServer", **more)


def audited(records: Sequence[logging.LogRecord], event: str) -> List[Dict[str, Any]]:
    events = [json.loads(record.getMessage()) for record in records]
    return [found for found in events if found.get("event") == event]


class TestTheTextThatIsSentIsTheTextThatIsRead(Runs):
    """A name that left is looked for in the text fields of the operations a
    push sends, whatever the mapper made them from."""

    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)
        Config.ATTRIBUTE_REGISTRY = {
            **Config.ATTRIBUTE_REGISTRY,
            "business_description": "Business_Description",
            "policy_violations": "Policy_Violations",
        }

    def left_and_still_named(self, talker: ResourceNode, field: str) -> Any:
        """The value of ``field`` DEV holds for ``talker`` once the server its
        text names has left the tree; nothing sent since names it."""
        nodes = [node for node in edge(False, "", "all") if node.id != "l11"]
        self.go(MASKING_ON, [*nodes, server(), talker], 0, whole=True)
        start = len(self.servers[DEV].batch_requests)
        for day in (1, 2):
            self.go(MASKING_ON, [*nodes, talker], day, whole=True)
        self.assertNotIn(SERVER, self.sent_since(start).casefold())
        # A whole run does not date a name a field still names.
        self.assertEqual(self.on_record()[digest_of(MASKER, SERVER)], f"{SHOWN} 1")
        return self.held(DEV)[talker.name]["customFields"][field]

    def test_a_field_the_mapper_builds_from_an_attribute_of_the_node(self) -> None:
        talker = app("l11", "ledger 11", policy_violations=[f"Must not reach {SERVER} directly"])
        self.assertEqual(
            self.left_and_still_named(talker, "Policy_Violations"),
            f"Must not reach {SHOWN} directly",
        )

    def test_a_text_one_level_down_in_the_fields_of_the_node(self) -> None:
        nested = {"tags": {"business_description": f"Owned with {SERVER.upper()}"}}
        talker = app("l11", "ledger 11", extra_fields=nested)
        self.assertEqual(
            self.left_and_still_named(talker, "Business_Description"), f"Owned with {SHOWN}"
        )

    def test_a_field_that_is_a_mapping_of_texts(self) -> None:
        notes = {"first": f"Fed by {SERVER}", "more": [f"and {SERVER} again", 7]}
        talker = app("l11", "ledger 11", extra_fields={"business_description": notes})
        held = self.left_and_still_named(talker, "Business_Description")
        self.assertEqual(held["first"], f"Fed by {SHOWN}")
        self.assertEqual(held["more"][0], f"and {SHOWN} again")

    def test_a_mapping_of_texts_loses_the_names_its_tree_holds_too(self) -> None:
        notes = {"business_description": {"first": f"Fed by {SERVER}"}}
        nodes = [*edge(True, "", "all"), app("t", "talker", extra_fields=notes)]
        self.go(MASKING_ON, nodes, 0)
        self.assertEqual(
            self.held(DEV)["talker"]["customFields"]["Business_Description"],
            {"first": f"Fed by {SHOWN}"},
        )
        self.assertNotIn(SERVER, self.sent(DEV))

    def test_a_text_field_the_mapper_gains_is_read_without_a_change_here(self) -> None:
        # As if the mapper took a field from somewhere it takes none today.
        real = ArdoqModelMapper._architecture_fields  # pyright: ignore[reportPrivateUsage]

        def gained(node: ResourceNode) -> Dict[str, Any]:
            fields = dict(real(node))
            if node.id == "l11":
                fields["business_description"] = f"Stands beside {SERVER}"
            return fields

        with patch.object(ArdoqModelMapper, "_architecture_fields", staticmethod(gained)):
            held = self.left_and_still_named(app("l11", "ledger 11"), "Business_Description")
        self.assertEqual(held, f"Stands beside {SHOWN}")

    def test_every_text_field_of_what_is_sent_is_read_whatever_it_is_called(self) -> None:
        # Each field the registry maps as text, added to an operation as it
        # is about to be sent: none is sent with the name that left.
        kinds = self.masked_client(self.multi(MASKING_ON), DEV)._kinds()  # pyright: ignore[reportPrivateUsage]
        texts = sorted(name for name, kind in kinds.items() if kind == "text")
        self.assertIn("Policy_Violations", texts)
        real = ArdoqClient.tree_operations

        def with_every_text(client: ArdoqClient, nodes: Any, workspace_id: str) -> Any:
            operations = real(client, nodes, workspace_id)
            for operation in operations:
                if operation["type"] == "component":
                    fields = operation["data"].setdefault("customFields", {})
                    fields.update({name: f"{name} names {SERVER}" for name in texts})
            return operations

        self.go(MASKING_ON, edge(True, "", "all"), 0)
        start = len(self.servers[DEV].batch_requests)
        with patch.object(ArdoqClient, "tree_operations", with_every_text):
            self.go(MASKING_ON, edge(False, "", "all"), 1)
        sent = self.sent_since(start)
        self.assertNotIn(SERVER, sent)
        for name in texts:
            self.assertIn(f"{name} names {SHOWN}", sent)

    def test_the_fields_are_read_once_a_push_and_not_at_all_while_nothing_left(self) -> None:
        fields = {"business_description": TEXT, "technology_owner": "Ada Fake"}
        talker = app("t", "talker", extra_fields=fields)
        self.go(MASKING_ON, [*edge(True, "", "all"), talker], 0)
        with patch.object(masked_departed, "names_in", wraps=names_in) as read:
            self.go(MASKING_ON, [*edge(True, "", "all"), talker], 1)
            read.assert_not_called()
            self.go(MASKING_ON, [*edge(False, "", "all"), talker], 2)
        # Once for the names and descriptions of the tree, once for its fields.
        self.assertEqual(read.call_count, 2)
        # Of the fields, those of the kind text and no other: a field of
        # another kind is masked whole, and reading it would cost a digest a
        # word for nothing.
        self.assertEqual(read.call_args_list[1].args[0], [TEXT])

    def test_each_text_of_a_list_and_of_a_mapping_is_one_to_read(self) -> None:
        strings = masked_departed.strings_of
        self.assertEqual(strings(TEXT), [TEXT])
        self.assertEqual(
            strings(["one", ["two", {"k": "three"}], 4, "", None]), ["one", "two", "three"]
        )
        self.assertEqual(strings({"a": "one", "b": ["two"], "c": 3}), ["one", "two"])
        self.assertEqual(strings(7), [])


class TestWhatANameWasBeforeItWasToldApart(Runs):
    """The names a node had before the sync told it apart from a namesake
    are names of its tree, and stay masked once it left."""

    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)

    def stays_masked(self, name: str) -> None:
        gone = edge(False, TEXT, "all")
        told_apart = make_node(
            "x", name, depth=1, source=ACE, parent_id="s1", resource_type="ACEIntegrationServer"
        )
        self.go(MASKING_ON, [*gone, told_apart], 0)
        self.assertIn(digest_of(MASKER, SERVER), self.on_record())
        start = len(self.servers[DEV].batch_requests)
        self.go(MASKING_ON, gone, 1)
        self.assertNotIn(SERVER, self.sent_since(start))
        self.assertEqual(first_line(self.held(DEV)["orders for all"]), f"Talks to {SHOWN} nightly")

    def test_without_the_name_of_its_parent_in_brackets(self) -> None:
        self.stays_masked(f"{SERVER} (ACEFAKE01)")

    def test_without_a_bracketed_part_its_source_wrote(self) -> None:
        self.stays_masked(f"{SERVER} (standby)")


class TestWhatAnEnvironmentHoldsUnmasked(Runs):
    def mixed(self, with_server: bool) -> List[ResourceNode]:
        nodes = edge(False, TEXT, "all")
        nodes.append(make_node("acct", "Payments Fake", source="AWS", resource_type="Account"))
        if with_server:
            nodes.append(
                make_node(
                    "vm",
                    SERVER,
                    depth=1,
                    source="AWS",
                    parent_id="acct",
                    resource_type="Instance",
                )
            )
        return nodes

    def test_its_name_is_noted_under_the_source_that_pushed_it(self) -> None:
        self.deploy(DEV)
        self.multi(None).push_model_tree(self.mixed(True), WS)
        multi = self.multi(MASKING_ON)
        multi.masking_states(None)
        multi.push_model_tree(self.mixed(False), WS)
        record = multi.departed_names()
        digest = digest_of(MASKER, SERVER)
        self.assertEqual(record[WS]["AWS"]["names"][digest], f"{SHOWN} 1")
        self.assertNotIn(digest, record[WS][ACE]["names"])
        self.assertEqual(record[WS]["AWS"][KEY_FIELD], PRINT)

    def test_the_name_noted_is_given_every_text_of_the_tree(self) -> None:
        # Where the record is full, no name these texts name makes the room.
        self.deploy(DEV)
        self.multi(None).push_model_tree(self.mixed(True), WS)
        multi = self.multi(MASKING_ON)
        multi.masking_states(None)
        real = masked_departed.LeftNames.note
        given: List[Optional[Callable[[], Sequence[str]]]] = []

        def note(
            left: masked_departed.LeftNames,
            workspace_id: str,
            source: str,
            name: str,
            masked: str,
            texts: Optional[Callable[[], Sequence[str]]] = None,
        ) -> None:
            given.append(texts)
            real(left, workspace_id, source, name, masked, texts)

        with patch.object(masked_departed.LeftNames, "note", note):
            multi.push_model_tree(self.mixed(False), WS)
        self.assertNotEqual(given, [])
        for texts in given:
            assert texts is not None
            self.assertIn(TEXT, texts())

    def test_an_unmasked_environment_masks_none_of_what_it_holds(self) -> None:
        self.deploy(DEV)
        self.go(MASKING_ON, edge(True, TEXT), 0)
        self.go(UNMASK_DEV, edge(True, TEXT), 1)
        self.assertIn(SERVER, self.held(DEV))
        # The server leaves while DEV is unmasked: it stays as it is held.
        for day in (2, 3):
            self.go(UNMASK_DEV, edge(False, TEXT), day)
            self.assertIn(SERVER, self.held(DEV))
            self.assertNotIn(SHOWN, self.held(DEV))


class Refusals(Runs):
    """A deployment whose record refuses a tree."""

    def refused(self, nodes: List[ResourceNode], reason: str, primary: int = DEV) -> None:
        """Pushes ``nodes`` and has the push to DEV refused for ``reason``:
        nothing is sent there, and the refusal is logged and audited."""
        multi = self.multi(MASKING_ON)
        multi.masking_states(None)
        self.arm(multi)
        start = len(self.servers[DEV].batch_requests)
        with (
            self.assertLogs(CLIENT_LOG, "ERROR") as logs,
            self.assertLogs(AUDIT_LOG_NAME, logging.INFO) as audit,
        ):
            if primary == DEV:
                with self.assertRaises(departed.MaskingRecordError):
                    multi.push_model_tree(nodes, WS)
            else:
                multi.push_model_tree(nodes, WS)
        self.assertEqual(self.servers[DEV].batch_requests[start:], [])
        refusals = [line for line in logs.output if "the tree is not pushed masked" in line]
        # Once for the primary; once for each time a secondary is tried.
        attempts = 1 if primary == DEV else SECONDARY_SYNC_ATTEMPTS
        self.assertEqual(len(refusals), attempts)
        self.assertNotIn(SERVER, "\n".join(logs.output))
        events = audited(audit.records, "ardoq.masking.withheld")
        self.assertEqual(len(events), attempts)
        for event in events:
            self.assertEqual(
                (event["environment"], event["workspace_id"], event["reason"]), ("DEV", WS, reason)
            )
        self.multi_used = multi

    def arm(self, multi: Any) -> None:
        raise NotImplementedError


class TestAFullRecordRefusesTheTree(Refusals):
    def arm(self, multi: Any) -> None:
        multi.read_departed_names(self.state.get(DEPARTED_STATE_KEY))

    def test_nothing_is_sent_with_a_record_that_lacks_a_name(self) -> None:
        self.deploy(DEV)
        self.go(MASKING_ON, edge(True, TEXT), 0)
        held = len(self.on_record())
        before = copy.deepcopy(self.state[DEPARTED_STATE_KEY])
        more = [*edge(True, TEXT), server("newfake02", "s3")]
        with patch.object(departed, "MAX_ENTRIES", held):
            self.refused(more, departed.REASON_FULL)
            self.assertEqual(self.multi_used.departed_names(), before)
            # The tree as it was is pushed: every name of it is on record.
            start = len(self.servers[DEV].batch_requests)
            self.go(MASKING_ON, edge(True, TEXT), 1)
            self.assertNotEqual(self.servers[DEV].batch_requests[start:], [])
        self.go(MASKING_ON, more, 2)
        self.assertIn(MASKER.name("newfake02"), self.held(DEV))

    def test_room_is_never_made_with_a_name_the_tree_being_pushed_names(self) -> None:
        self.deploy(DEV)
        gone = "oldfake03"
        self.go(MASKING_ON, [server("ACEFAKE01", "s1"), server(gone, "s3")], 0, whole=True)
        # It leaves, and the next whole run's text does not name it: dated.
        self.go(MASKING_ON, [server("ACEFAKE01", "s1")], 1, whole=True)
        self.assertEqual(self.on_record()[digest_of(MASKER, gone)].count(" "), 2)
        held = len(self.on_record())
        named = [
            server("ACEFAKE01", "s1", description=f"Fails over to {gone}"),
            server("newfake02", "s4"),
        ]
        with patch.object(departed, "MAX_ENTRIES", held):
            # The only dated name is the one the text names: nothing gives
            # room, and nothing is sent.
            self.refused(named, departed.REASON_FULL)
            self.assertIn(digest_of(MASKER, gone), self.on_record())
        with patch.object(departed, "MAX_ENTRIES", held + 1):
            start = len(self.servers[DEV].batch_requests)
            self.go(MASKING_ON, named, 2)
            sent = self.sent_since(start)
        self.assertNotIn(gone, sent)
        self.assertIn(f"Fails over to {MASKER.name(gone)}", sent)

    def spared(self, names: Callable[[str], Dict[str, Any]], as_text: bool = True) -> None:
        """Pushes, to a full record, a tree whose root ``names`` (given the
        name) one of two names dated the same day: of those, the one of the
        lower digest goes first, so the one named is made that one. With
        ``as_text``, what names it is sent, and sent masked."""
        Config.ATTRIBUTE_REGISTRY = {
            **Config.ATTRIBUTE_REGISTRY,
            "business_description": "Business_Description",
            "policy_violations": "Policy_Violations",
        }
        self.deploy(DEV)
        first, second = "oldfake03", "oldfake05"
        tree = [server("ACEFAKE01", "s1"), server(first, "s3"), server(second, "s5")]
        self.go(MASKING_ON, tree, 0, whole=True)
        self.go(MASKING_ON, [server("ACEFAKE01", "s1")], 1, whole=True)
        record = self.on_record()
        for name in (first, second):
            self.assertEqual(record[digest_of(MASKER, name)].count(" "), 2)
        kept, dropped = sorted((first, second), key=lambda name: digest_of(MASKER, name))
        named = [server("ACEFAKE01", "s1", **names(kept)), server("newfake02", "s4")]
        with patch.object(departed, "MAX_ENTRIES", len(record)):
            start = len(self.servers[DEV].batch_requests)
            with self.assertLogs("ardoq_sync.masking.departed", "WARNING"):
                self.go(MASKING_ON, named, 2)
            sent = self.sent_since(start)
        self.assertIn(digest_of(MASKER, kept), self.on_record())
        self.assertNotIn(digest_of(MASKER, dropped), self.on_record())
        self.assertNotIn(kept, sent)
        if as_text:
            self.assertIn(MASKER.name(kept), sent)

    def test_a_field_naming_a_dated_name_spares_it_too(self) -> None:
        self.spared(lambda name: {"extra_fields": {"business_description": f"Replaces {name}"}})

    def test_so_does_an_attribute_the_mapper_makes_a_field_of(self) -> None:
        self.spared(lambda name: {"policy_violations": [f"Must not reach {name}"]})

    def test_so_does_a_relationship_a_connector_writes_as_a_tuple(self) -> None:
        # The architecture repository's risks name their components so.
        self.spared(lambda name: {"relationships": [(name, "Connects")]}, as_text=False)

    def test_the_other_environments_are_pushed_and_the_masked_one_drifts(self) -> None:
        self.deploy(PROD, DEV)
        with patch.object(departed, "MAX_ENTRIES", 1):
            self.refused(edge(True, TEXT), departed.REASON_FULL, primary=PROD)
        self.assertIn(SERVER, self.held(PROD))
        self.assertEqual(self.held(DEV), {})

    def test_the_names_the_fields_hold_are_names_and_none_the_tree_holds_goes(self) -> None:
        Config.ATTRIBUTE_REGISTRY = {**Config.ATTRIBUTE_REGISTRY, "serial_number": "Serial"}
        self.deploy(DEV)
        count = 40

        def nodes(first: int) -> List[ResourceNode]:
            tree = [server("ACEFAKE01", "s1")]
            for number in range(first, count):
                tree.append(
                    server(
                        f"srvfake{number:03d}",
                        f"n{number}",
                        description=f"near srvfake{(number - 10) % count:03d}",
                        extra_fields={"serial_number": f"SNFAKE{number:05d}"},
                    )
                )
            return tree

        # Each node is two names: its own and the one its field holds.
        with patch.object(departed, "MAX_ENTRIES", 2 * count + 1):
            self.go(MASKING_ON, nodes(0), 0, whole=True)
            self.assertEqual(len(self.on_record()), 2 * count + 1)
            start = len(self.servers[DEV].batch_requests)
            self.go(MASKING_ON, nodes(10), 1, whole=True)
            sent = self.sent_since(start)
        for number in range(10):
            self.assertNotIn(f"srvfake{number:03d}", sent)
        # The ten that left are still named, so none is dated; the ten
        # serials no text names are.
        dated = [written for written in self.on_record().values() if written.count(" ") == 2]
        self.assertEqual(len(dated), 10)
        self.assertEqual(len(self.on_record()), 2 * count + 1)


class TestARecordThatCannotBeWrittenRefusesTheTree(Refusals):
    def arm(self, multi: Any) -> None:
        def failing(_: Dict[str, Any]) -> None:
            raise OSError("volume not writable")

        multi.read_departed_names(None, saver=failing)

    def test_nothing_is_sent_before_the_record_is_in_its_store(self) -> None:
        self.deploy(DEV)
        self.refused(edge(True, TEXT), departed.REASON_UNSAVED)

    def test_the_other_environments_are_pushed(self) -> None:
        self.deploy(PROD, DEV)
        self.refused(edge(True, TEXT), departed.REASON_UNSAVED, primary=PROD)
        self.assertIn(SERVER, self.held(PROD))


class TestTheRecordIsWrittenBeforeAnythingIsSent(Runs):
    def test_before_the_first_request_that_changes_the_masked_environment(self) -> None:
        self.deploy(DEV)
        events: List[str] = []
        real = ArdoqClient.push_batch

        def pushed(client: ArdoqClient, *args: Any, **kwargs: Any) -> Any:
            events.append("sent")
            return real(client, *args, **kwargs)

        saved: List[Dict[str, Any]] = []

        def save(record: Dict[str, Any]) -> None:
            events.append("saved")
            saved.append(record)

        with patch.object(ArdoqClient, "push_batch", pushed):
            # A component held unmasked, which the push renames first.
            self.multi(None).push_model_tree(edge(True, TEXT), WS)
            events.clear()
            multi = self.multi(MASKING_ON)
            multi.masking_states(None)
            multi.read_departed_names(None, saver=save)
            multi.push_model_tree(edge(False, TEXT), WS)
        self.assertEqual(events[0], "saved")
        self.assertGreater(events.count("sent"), 1)
        self.assertEqual(events.count("saved"), 1)
        names = saved[0][WS][ACE]["names"]
        self.assertEqual(names[digest_of(MASKER, SERVER)], f"{SHOWN} 1")
        self.assertEqual(names[digest_of(MASKER, "ACEFAKE01")], f"{MASKER.name('ACEFAKE01')} 1")

    def test_a_run_whose_names_are_in_the_store_writes_nothing_ahead(self) -> None:
        self.deploy(DEV)
        self.go(MASKING_ON, edge(True, TEXT), 0)
        saved: List[Dict[str, Any]] = []
        multi = self.multi(MASKING_ON)
        multi.masking_states(None)
        multi.read_departed_names(self.state[DEPARTED_STATE_KEY], saver=saved.append)
        multi.push_model_tree(edge(True, TEXT), WS)
        self.assertEqual(saved, [])


class ManagerRuns(Runs):
    """Whole runs of the sync manager, with the record in a store of its
    own that outlives a run that stops and a state that is not saved."""

    def setUp(self) -> None:
        super().setUp()
        self.names: Dict[str, Any] = {}
        self.day = self.NOW.date()
        self.deploy(DEV)
        self.servers[DEV].workspaces["ws2"] = {"_id": "ws2", "name": "w2", "componentModel": "m"}

    def run_sync(
        self,
        flags: Mapping[str, bool],
        connectors: List[Any],
        stops: bool = False,
        state_unsaved: bool = False,
        names_unread: bool = False,
        some_sources: bool = False,
    ) -> str:
        """One run; what it sent to DEV. ``stops`` ends it after its pushes,
        ``state_unsaved`` has the save of its state fail, ``names_unread``
        the read of the record; ``some_sources`` makes it a run that was
        asked for some of the sources only."""
        mgr = self.mgr = bare_manager(connectors, FakeFlags(**flags))
        if some_sources:
            mgr._source_filter = {ACE.lower()}  # pyright: ignore[reportPrivateUsage]
        mgr.state.ardoq = self.multi(flags)
        as_mock(mgr.state.store.load_state).return_value = copy.deepcopy(self.state)
        if names_unread:
            as_mock(mgr.state.store.load_masking_names).side_effect = IntegrationError("unreadable")
        else:
            as_mock(mgr.state.store.load_masking_names).side_effect = lambda: copy.deepcopy(
                self.names
            )

        def save(record: Dict[str, Any]) -> None:
            self.names = json.loads(json.dumps(record))

        as_mock(mgr.state.store.save_masking_names).side_effect = save
        if state_unsaved:
            as_mock(mgr.state.store.save_state).side_effect = OSError("volume not writable")
        start = len(self.servers[DEV].batch_requests)
        stopped = patch.object(
            type(mgr.trees), "reconcile_links", side_effect=RuntimeError("stopped")
        )
        with patch.object(departed, "today", return_value=self.day):
            if stops:
                with stopped, self.assertRaises(RuntimeError):
                    mgr.run()
            elif state_unsaved:
                with self.assertRaises(OSError):
                    mgr.run()
            else:
                mgr.run()
        saved = as_mock(mgr.state.store.save_state).call_args
        if saved is not None and not state_unsaved:
            self.assertNotIn(DEPARTED_STATE_KEY, saved.args[0])
            self.state = json.loads(json.dumps(saved.args[0]))
        self.failed = sorted(mgr.state.failed_trees)
        return self.sent_since(start)

    def ace(self, nodes: List[ResourceNode], workspace: str = WS) -> List[Any]:
        return [TreeStub(nodes, name=ACE, workspace=workspace)]

    def shown(self, workspace: str = WS) -> List[str]:
        held = self.servers[DEV].components_in(workspace)
        return [first_line(c) for c in held if first_line(c).startswith("Talks")]


class TestARunThatStopsHasLeftItsNamesOnRecord(ManagerRuns):
    def left_after(self, **how: bool) -> None:
        self.run_sync(MASKING_ON, self.ace(edge(False, TEXT, "all")))
        self.assertNotIn(digest_of(MASKER, SERVER), self.names[WS][ACE]["names"])
        state = copy.deepcopy(self.state)
        # The server appears, is pushed masked, and the run does not end well.
        sent = self.run_sync(MASKING_ON, self.ace(edge(True, TEXT, "all")), **how)
        self.assertIn(SHOWN, sent)
        self.assertEqual(self.state, state)
        self.assertEqual(self.names[WS][ACE]["names"][digest_of(MASKER, SERVER)], f"{SHOWN} 1")
        sent = self.run_sync(MASKING_ON, self.ace(edge(False, TEXT, "all")))
        self.assertNotIn(SERVER, sent)
        self.assertEqual(self.shown(), [f"Talks to {SHOWN} nightly"])

    def test_one_stopped_after_its_pushes(self) -> None:
        self.left_after(stops=True)

    def test_one_whose_state_could_not_be_saved(self) -> None:
        self.left_after(state_unsaved=True)

    def test_a_run_that_ends_well_keeps_it_too_and_dates_what_left(self) -> None:
        self.run_sync(MASKING_ON, self.ace(edge(True, "", "all")))
        self.day += datetime.timedelta(days=1)
        self.run_sync(MASKING_ON, self.ace(edge(False, "", "all")))
        self.assertEqual(
            self.names[WS][ACE]["names"][digest_of(MASKER, SERVER)], f"{SHOWN} 1 {self.day}"
        )

    def test_a_run_of_some_sources_dates_nothing(self) -> None:
        self.run_sync(MASKING_ON, self.ace(edge(True, "", "all")))
        self.day += datetime.timedelta(days=1)
        self.run_sync(MASKING_ON, self.ace(edge(False, "", "all")), some_sources=True)
        self.assertEqual(self.failed, [])
        self.assertEqual(self.names[WS][ACE]["names"][digest_of(MASKER, SERVER)], f"{SHOWN} 1")


class TestARecordTheStoreCannotRead(ManagerRuns):
    def test_no_tree_is_pushed_masked_and_the_rest_of_the_run_goes_on(self) -> None:
        self.deploy(PROD, DEV)
        self.servers[PROD].workspaces["ws2"] = {"_id": "ws2", "name": "w2", "componentModel": "m"}
        self.names = {WS: {ACE: {KEY_FIELD: PRINT, "names": {}}}}
        kept = copy.deepcopy(self.names)
        with (
            self.assertLogs(MULTI_LOG, "ERROR") as logs,
            self.assertLogs(AUDIT_LOG_NAME, logging.INFO) as audit,
        ):
            sent = self.run_sync(MASKING_ON, self.ace(edge(True, TEXT)), names_unread=True)
        unreadable = audited(audit.records, "ardoq.masking.record_unreadable")
        self.assertEqual([event["run_id"] for event in unreadable], [self.mgr.state.run_id])
        self.assertEqual(json.loads(sent), [])
        self.assertIn(SERVER, {c["name"] for c in self.servers[PROD].components_in(WS)})
        self.assertIn("No tree is pushed masked this run", "\n".join(logs.output))
        withheld = audited(audit.records, "ardoq.masking.withheld")
        self.assertEqual({event["reason"] for event in withheld}, {departed.REASON_UNREADABLE})
        # The record it could not read is not replaced by an empty one.
        self.assertEqual(self.names, kept)


class TestASourceMovedToAnotherWorkspaceThroughRuns(ManagerRuns):
    def test_the_names_that_left_it_are_masked_where_it_is_pushed_now(self) -> None:
        self.run_sync(MASKING_ON, self.ace(edge(True, TEXT, "all")))
        self.day += datetime.timedelta(days=1)
        self.run_sync(MASKING_ON, self.ace(edge(False, TEXT, "all")))
        self.assertEqual(self.shown(), [f"Talks to {SHOWN} nightly"])
        # The connector's workspace is changed: the server left before that.
        self.day += datetime.timedelta(days=1)
        sent = self.run_sync(MASKING_ON, self.ace(edge(False, TEXT, "all"), "ws2"))
        self.assertNotIn(SERVER, sent)
        self.assertEqual(self.shown("ws2"), [f"Talks to {SHOWN} nightly"])
        self.assertEqual(self.failed, [])
        digest = digest_of(MASKER, SERVER)
        # Nothing was copied: the name is known to the source wherever it
        # is pushed, and the part it left behind goes with no number of days.
        self.assertNotIn(digest, self.names["ws2"][ACE]["names"])
        self.day += datetime.timedelta(days=400)
        sent = self.run_sync(MASKING_ON, self.ace(edge(False, TEXT, "all"), "ws2"))
        self.assertNotIn(SERVER, sent)
        self.assertEqual(self.names[WS][ACE]["names"][digest], f"{SHOWN} 1")
        self.assertEqual(self.shown("ws2"), [f"Talks to {SHOWN} nightly"])

    def test_a_name_that_left_in_one_workspace_is_masked_in_the_other(self) -> None:
        """The source is pushed to two workspaces; the text that names what
        left the one comes with the tree of the other."""

        def trees(present: bool) -> List[Any]:
            first = [server("ACEFAKE01", "s1"), *([server()] if present else [])]
            second = [node for node in edge(False, TEXT, "all") if node.id != "s1"]
            second.insert(0, server("ACEFAKE02", "s1"))
            return [
                TreeStub(first, name=ACE, workspace=WS),
                TreeStub(second, name="ACE2", workspace="ws2"),
            ]

        self.run_sync(MASKING_ON, trees(True))
        self.assertEqual(self.shown("ws2"), [f"Talks to {SHOWN} nightly"])
        self.day += datetime.timedelta(days=1)
        sent = self.run_sync(MASKING_ON, trees(False))
        self.assertEqual(self.failed, [])
        self.assertNotIn(SERVER, sent)
        self.assertEqual(self.shown("ws2"), [f"Talks to {SHOWN} nightly"])
        # Named by a text of the run, so not dated by it.
        self.assertEqual(self.names[WS][ACE]["names"][digest_of(MASKER, SERVER)], f"{SHOWN} 1")


class StoreRuns(Runs):
    """Whole runs of the sync manager over a store on disk: the sync state
    and the record's file as runs leave them."""

    day: datetime.date

    def setUp(self) -> None:
        super().setUp()
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.state_file = os.path.join(self.base, "sync_state.json")
        self.file = os.path.join(self.base, MASKING_NAMES_FILE)
        self.day = self.NOW.date()
        self.deploy(DEV)

    def store(self) -> DatabricksStore:
        return DatabricksStore(self.base, self.state_file)

    def run_sync(
        self,
        flags: Optional[Mapping[str, bool]],
        nodes: List[ResourceNode],
        refused: bool = False,
        source: str = ACE,
    ) -> str:
        """One run, with a store of its own as a job has; what it sent to
        DEV. ``refused`` says the tree is not to be pushed."""
        mgr = self.mgr = bare_manager(
            [TreeStub(nodes, name=source, workspace=WS)], FakeFlags(**(flags or {}))
        )
        mgr.state.ardoq = self.unread(flags)
        real = self.store()
        for method in ("load_state", "save_state", "load_masking_names", "save_masking_names"):
            as_mock(getattr(mgr.state.store, method)).side_effect = getattr(real, method)
        start = len(self.servers[DEV].batch_requests)
        with patch.object(departed, "today", return_value=self.day):
            if refused:
                with self.assertRaisesRegex(APIError, "Not pushed to Ardoq"):
                    mgr.run()
            else:
                mgr.run()
        self.day += datetime.timedelta(days=1)
        return self.sent_since(start)

    def left_and_named(self) -> None:
        """The server was in the tree, left it, and a text still names it."""
        self.run_sync(MASKING_ON, edge(True, TEXT, "all"))
        self.assertNotIn(SERVER, self.run_sync(MASKING_ON, edge(False, TEXT, "all")))
        self.assertEqual(self.shown(), [f"Talks to {SHOWN} nightly"])

    def shown(self) -> List[str]:
        held = self.servers[DEV].components_in(WS)
        return [first_line(c) for c in held if first_line(c).startswith("Talks")]

    def written(self) -> str:
        with open(self.file, encoding="utf-8") as handle:
            return handle.read()

    def write(self, content: object) -> None:
        with open(self.file, "w", encoding="utf-8") as handle:
            handle.write(content if isinstance(content, str) else json.dumps(content))

    def refused_until_read(self) -> None:
        """No tree is pushed masked, the refusal is logged and audited, and
        nothing is written to the record's file."""
        before = self.written() if os.path.exists(self.file) else None
        with (
            self.assertLogs(MULTI_LOG, "ERROR") as logs,
            self.assertLogs(AUDIT_LOG_NAME, logging.INFO) as audit,
        ):
            sent = self.run_sync(MASKING_ON, edge(False, TEXT, "all"), refused=True)
        self.assertEqual(json.loads(sent), [])
        self.assertIn("No tree is pushed masked this run (Runbook 34)", "\n".join(logs.output))
        self.assertEqual(len(audited(audit.records, "ardoq.masking.record_unreadable")), 1)
        reasons = {event["reason"] for event in audited(audit.records, "ardoq.masking.withheld")}
        self.assertEqual(reasons, {departed.REASON_UNREADABLE})
        self.assertEqual(self.written() if os.path.exists(self.file) else None, before)
        self.assertEqual(self.shown(), [f"Talks to {SHOWN} nightly"])


class TestARecordThatIsNotProvablyWhole(StoreRuns):
    """Anything but a first run or a whole, well-formed record refuses the
    masked push: the names that left are in the record that is missing."""

    def test_a_file_that_is_gone_is_not_a_first_run(self) -> None:
        self.left_and_named()
        os.remove(self.file)
        self.refused_until_read()
        self.assertFalse(os.path.exists(self.file))

    def test_an_older_copy_put_back_is_not_the_record(self) -> None:
        self.run_sync(MASKING_ON, edge(False, TEXT, "all"))
        older = self.written()
        self.left_and_named()
        self.write(older)
        self.refused_until_read()

    def test_a_part_of_another_shape_is_not_an_empty_one(self) -> None:
        self.left_and_named()
        whole = json.loads(self.written())

        def without_key(part: Dict[str, Any]) -> None:
            del part[KEY_FIELD]

        def names_as_a_list(part: Dict[str, Any]) -> None:
            part["names"] = list(part["names"])

        def names_as_a_string(part: Dict[str, Any]) -> None:
            part["names"] = "x"

        for damage in (without_key, names_as_a_list, names_as_a_string):
            with self.subTest(damage.__name__):
                damaged = copy.deepcopy(whole)
                damage(damaged["names"][WS][ACE])
                self.write(damaged)
                self.refused_until_read()
        contents: Tuple[Dict[str, Any], ...] = ({}, whole["names"], {**whole, "names": {WS: []}})
        for content in contents:
            with self.subTest(content=str(content)[:40]):
                self.write(content)
                self.refused_until_read()
        # Put back whole, it is the record again.
        self.write(whole)
        self.assertNotIn(SERVER, self.run_sync(MASKING_ON, edge(False, TEXT, "all")))

    def test_a_file_the_volume_cannot_read_for_a_moment_is_not_absent(self) -> None:
        self.left_and_named()
        real_open: Any = open

        def failing(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path).endswith(MASKING_NAMES_FILE):
                raise OSError(errno.EIO, "Input/output error")
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", failing):
            before = os.path.getsize(self.file)
            with self.assertLogs(MULTI_LOG, "ERROR"):
                sent = self.run_sync(MASKING_ON, edge(False, TEXT, "all"), refused=True)
        self.assertEqual((json.loads(sent), os.path.getsize(self.file)), ([], before))
        # The run after reads it, and the name that left is still on record.
        self.assertNotIn(SERVER, self.run_sync(MASKING_ON, edge(False, TEXT, "all")))
        self.assertEqual(self.shown(), [f"Talks to {SHOWN} nightly"])

    def test_the_operator_accepts_the_loss_and_a_new_record_starts(self) -> None:
        self.left_and_named()
        os.remove(self.file)
        self.refused_until_read()
        self.assertEqual(self.store().reset_masking_names(), 1)
        sent = self.run_sync(MASKING_ON, edge(False, TEXT, "all"))
        # What is accepted: the name that left before is known to nothing.
        self.assertIn(SERVER, sent)
        record = json.loads(self.written())
        self.assertEqual(record["generation"], 1)
        self.assertNotIn(digest_of(MASKER, SERVER), record["names"][WS][ACE]["names"])
        self.assertEqual(self.store().load_state()[MASKING_NAMES_GENERATION_KEY], 1)

    def test_a_source_named_as_a_credential_is_keeps_its_names(self) -> None:
        for number, source in enumerate(("Secrets", "ApiKeys", "Tokens")):
            with self.subTest(source=source):

                def tree(present: bool, source: str = source, number: int = number) -> Any:
                    name = f"gonefake{number:02d}"
                    nodes = [make_node(f"r{number}", f"ROOTFAKE{number:02d}", source=source)]
                    if present:
                        nodes.append(make_node(f"g{number}", name, source=source))
                    nodes.append(
                        make_node(
                            f"t{number}",
                            f"talkerfake{number:02d}",
                            depth=1,
                            source=source,
                            parent_id=f"r{number}",
                            description=f"Talks to {name} nightly",
                        )
                    )
                    return nodes

                self.run_sync(MASKING_ON, tree(True), source=source)
                for _ in range(2):
                    sent = self.run_sync(MASKING_ON, tree(False), source=source)
                    self.assertNotIn(f"gonefake{number:02d}", sent)
                self.assertIn(source, json.loads(self.written())["names"][WS])


class TestTheRecordAnEarlierVersionKeptInTheState(StoreRuns):
    def earlier(self) -> Dict[str, Any]:
        """The state and no file, as a version that kept the record under a
        key of the sync state left them."""
        self.left_and_named()
        record = json.loads(self.written())["names"]
        os.remove(self.file)
        with open(self.state_file, encoding="utf-8") as handle:
            state: Dict[str, Any] = json.load(handle)
        del state[MASKING_NAMES_GENERATION_KEY]
        state[DEPARTED_STATE_KEY] = record
        with open(self.state_file, "w", encoding="utf-8") as handle:
            json.dump(state, handle)
        return record

    def test_it_is_moved_into_the_file_and_taken_out_of_the_state(self) -> None:
        record = self.earlier()
        sent = self.run_sync(MASKING_ON, edge(False, TEXT, "all"))
        self.assertNotIn(SERVER, sent)
        self.assertEqual(self.shown(), [f"Talks to {SHOWN} nightly"])
        self.assertEqual(json.loads(self.written())["names"], record)
        state = self.store().load_state()
        self.assertNotIn(DEPARTED_STATE_KEY, state)
        self.assertEqual(state[MASKING_NAMES_GENERATION_KEY], 1)

    def test_one_that_cannot_be_moved_refuses_and_stays_in_the_state(self) -> None:
        self.earlier()
        with (
            patch.object(DatabricksStore, "save_masking_names", side_effect=IntegrationError("x")),
            self.assertLogs(MULTI_LOG, "ERROR"),
        ):
            sent = self.run_sync(MASKING_ON, edge(False, TEXT, "all"), refused=True)
        self.assertEqual(json.loads(sent), [])
        self.assertIn(DEPARTED_STATE_KEY, self.store().load_state())
        self.assertNotIn(SERVER, self.run_sync(MASKING_ON, edge(False, TEXT, "all")))

    def test_one_that_is_not_wholly_a_record_refuses(self) -> None:
        self.earlier()
        state = self.store().load_state()
        state[DEPARTED_STATE_KEY][WS][ACE]["names"] = "x"
        self.store().save_state(state)
        with self.assertLogs(MULTI_LOG, "ERROR"):
            sent = self.run_sync(MASKING_ON, edge(False, TEXT, "all"), refused=True)
        self.assertEqual(json.loads(sent), [])
        self.assertFalse(os.path.exists(self.file))

    def test_with_the_feature_off_it_stays_where_it_is(self) -> None:
        record = self.earlier()
        self.run_sync(None, edge(False, TEXT, "all"))
        self.assertEqual(self.store().load_state()[DEPARTED_STATE_KEY], record)
        self.assertFalse(os.path.exists(self.file))


class TestWhileNoEnvironmentIsMasked(StoreRuns):
    def test_with_the_feature_off_there_is_no_file_and_no_count(self) -> None:
        for key in (Config.ARDOQ_MASKING_KEY, None):
            Config.ARDOQ_MASKING_KEY = key
            self.run_sync(None, edge(True, TEXT, "all"))
            self.assertEqual(sorted(os.listdir(self.base)), ["sync_state.json"])
            self.assertNotIn(MASKING_NAMES_GENERATION_KEY, self.store().load_state())

    def test_with_the_feature_off_a_record_is_left_as_it_is_with_its_count(self) -> None:
        self.left_and_named()
        before = self.written()
        for _ in range(2):
            self.run_sync(None, edge(False, TEXT, "all"))
        self.assertEqual(self.written(), before)
        self.assertEqual(self.store().load_state()[MASKING_NAMES_GENERATION_KEY], 1)
        # Sixty days on, masked again: the name that left is still one.
        self.day += datetime.timedelta(days=60)
        self.assertNotIn(SERVER, self.run_sync(MASKING_ON, edge(False, TEXT, "all")))

    def test_a_name_that_came_and_left_while_unmasked_is_known_once_masked(self) -> None:
        self.run_sync(UNMASK_DEV, edge(False, TEXT, "all"))
        self.assertIn(SERVER, self.run_sync(UNMASK_DEV, edge(True, TEXT, "all")))
        names = json.loads(self.written())["names"][WS][ACE]["names"]
        self.assertEqual(names[digest_of(MASKER, SERVER)], f"{SHOWN} 1")
        for _ in range(2):
            # Unmasked, it is sent as it is; a whole run dates nothing it
            # read no text for.
            self.assertIn(SERVER, self.run_sync(UNMASK_DEV, edge(False, TEXT, "all")))
        names = json.loads(self.written())["names"][WS][ACE]["names"]
        self.assertEqual(names[digest_of(MASKER, SERVER)], f"{SHOWN} 1")
        self.assertNotIn(SERVER, self.run_sync(MASKING_ON, edge(False, TEXT, "all")))
        self.assertEqual(self.shown(), [f"Talks to {SHOWN} nightly"])

    def test_an_environment_being_renamed_back_writes_nothing_down(self) -> None:
        self.left_and_named()
        before = self.written()
        with self.assertNoLogs(CLIENT_LOG, "ERROR"):
            self.run_sync(None, [*edge(False, TEXT, "all"), server("newfake02")])
        self.assertEqual(self.written(), before)

    def test_the_names_of_an_unmasked_push_are_in_the_store_before_its_run_ends(self) -> None:
        # A run that stops after the push has left them on record.
        multi = self.unread(UNMASK_DEV)
        with patch.object(departed, "today", return_value=self.day):
            main._open_masking_record(multi, self.store())  # pyright: ignore[reportPrivateUsage]
            multi.push_model_tree(edge(True, TEXT, "all"), WS)
        names = json.loads(self.written())["names"][WS][ACE]["names"]
        self.assertIn(digest_of(MASKER, SERVER), names)

    def test_an_unmasked_environment_is_pushed_beside_a_record_it_cannot_read(self) -> None:
        self.left_and_named()
        self.write("{not json")
        with (
            self.assertLogs(CLIENT_LOG, "ERROR") as logs,
            self.assertLogs(AUDIT_LOG_NAME, logging.INFO) as audit,
        ):
            sent = self.run_sync(UNMASK_DEV, [*edge(False, TEXT, "all"), server("newfake02")])
        self.assertIn("newfake02", sent)
        self.assertIn("were not written down while the environment is unmasked", logs.output[0])
        self.assertEqual(audited(audit.records, "ardoq.masking.withheld"), [])
        self.assertEqual(len(audited(audit.records, "ardoq.masking.record_unreadable")), 1)
        # And the file it could not read is not written over.
        self.assertEqual(self.written(), "{not json")


class TestAClientThatWasNeverHandedTheRecord(Runs):
    def test_it_pushes_no_tree_masked(self) -> None:
        self.deploy(PROD, DEV)
        multi = self.unread(MASKING_ON)
        with self.assertLogs(CLIENT_LOG, "ERROR") as logs:
            multi.push_model_tree(edge(True, TEXT), WS)
        self.assertIn("was not read", logs.output[0])
        self.assertEqual(self.servers[DEV].batch_requests, [])
        self.assertIn(SERVER, self.held(PROD))
        # With the feature off there is no record to be handed.
        self.unread(None).push_model_tree(edge(True, TEXT), WS)
        self.assertIn(SERVER, self.held(DEV))

    def test_the_comparison_reads_the_record_and_stops_there(self) -> None:
        # The environment a run reads is compared with the model through the
        # record too: one that was not read stops the tree before anything
        # is compared, and so before anything is sent.
        self.deploy(DEV)
        multi = self.unread(MASKING_ON)
        with (
            self.assertLogs(CLIENT_LOG, "ERROR") as logs,
            self.assertRaises(departed.MaskingRecordError) as refused,
        ):
            multi.held_as_modelled(WS, edge(True, TEXT))
        self.assertEqual(refused.exception.reason, departed.REASON_UNREADABLE)
        self.assertIn("was not read", logs.output[0])
        self.assertEqual(self.servers[DEV].batch_requests, [])
        # Handed the record, the comparison writes the tree's names down.
        handed = self.multi(MASKING_ON)
        handed.held_as_modelled(WS, edge(True, TEXT))
        self.assertEqual(handed.departed_names()[WS][ACE][departed.KEY_FIELD], PRINT)


class TestAPushOutsideASyncRun(StoreRuns):
    """The push of the threat library is no run of the sync: it reads the
    states and the record from the store itself before it pushes."""

    def pushed(self, nodes: List[ResourceNode]) -> str:
        multi = self.unread(MASKING_ON)
        start = len(self.servers[DEV].batch_requests)
        with patch.object(departed, "today", return_value=self.day):
            main._open_masking_record(multi, self.store())  # pyright: ignore[reportPrivateUsage]
            try:
                multi.push_model_tree(nodes, WS)
            except departed.MaskingRecordError:
                pass
        return self.sent_since(start)

    def test_a_name_that_left_is_masked_by_it_too(self) -> None:
        self.left_and_named()
        self.assertNotIn(SERVER, self.pushed(edge(False, TEXT, "all")))
        self.assertEqual(self.shown(), [f"Talks to {SHOWN} nightly"])
        # And the names it brings are on record before it sends them.
        self.pushed([*edge(False, TEXT, "all"), server("newfake02")])
        names = json.loads(self.written())["names"][WS][ACE]["names"]
        self.assertIn(digest_of(MASKER, "newfake02"), names)

    def test_it_pushes_nothing_masked_beside_a_record_it_cannot_read(self) -> None:
        self.left_and_named()
        self.write("{not json")
        with self.assertLogs(MULTI_LOG, "ERROR"):
            self.assertEqual(json.loads(self.pushed(edge(False, TEXT, "all"))), [])
        self.assertEqual(self.written(), "{not json")

    def test_a_record_the_state_held_is_moved_by_it(self) -> None:
        self.left_and_named()
        record = json.loads(self.written())["names"]
        os.remove(self.file)
        with open(self.state_file, encoding="utf-8") as handle:
            state: Dict[str, Any] = json.load(handle)
        del state[MASKING_NAMES_GENERATION_KEY]
        with open(self.state_file, "w", encoding="utf-8") as handle:
            json.dump({**state, DEPARTED_STATE_KEY: record}, handle)
        self.assertNotIn(SERVER, self.pushed(edge(False, TEXT, "all")))
        self.assertEqual(json.loads(self.written())["names"], record)
        self.assertNotIn(DEPARTED_STATE_KEY, self.store().load_state())
