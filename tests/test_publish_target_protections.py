"""What a deployment that publishes to no Ardoq environment must not lose or
get wrong where the Ardoq path used to decide it (ADR 0072).

Where a run pushes, Ardoq answers three questions the run with no target has
to answer from its own records, and each is held here on a run of the real
engine (``_review_run``):

- whether a source that returned no tree holds nothing: only when the last
  Bronze copy of its tree holds no record that was not found gone. A kind the
  run could not list, and a record the copy kept as not read, are held;
- what a copy that cannot be read says: nothing, so the source is held back,
  the state and the audit trail say so, and the ``accept_orphans`` operation
  sets the copy aside;
- whose the sync state is: every command that works in Ardoq refuses the
  state a run with no target wrote, a reset keeps the mark, and a state that
  records nothing is started over with its catalogues.

And of the run itself: every audit event written while it goes names the
target, the event of its failure included; no line says what Ardoq keeps; an
enrichment, a carried drift, a masking state, a source that builds no tree and
a source that owns reference types reach for no Ardoq client; and the API's
reason names the setting the API read.

Ardoq is a stand-in in all of it: nothing here is confirmed against a tenant.
"""

import ast
import contextlib
import dataclasses
import inspect
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Generator, List, Optional, Sequence, Set, Tuple
from unittest.mock import MagicMock, patch

import _calm_support
from _api_support import OPERATE, ApiTestCase, auth
from _review_run import FLAGS_ON, NetworkUsed, run_review
from test_publish_target import (
    EVERY_SOURCE,
    GITHUB_KEY,
    OLD,
    WS,
    Kept,
    audit_events,
    connector_named,
    reached,
    unpublished,
    unpublished_settings,
)

from ardoq_sync import main as cli
from ardoq_sync.api.settings import ApiSettings
from ardoq_sync.cli_arguments import RESET_MASKING_NAMES_CONFIRMATION
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.intel.enricher import ThreatIntelReport
from ardoq_sync.masking.policy import MASKING_STATE_KEY
from ardoq_sync.mcp.protocol import Caller, ToolError
from ardoq_sync.mcp.tools import ToolData, UseCaseReadiness
from ardoq_sync.publish_target import (
    API_PUBLISH_TARGET_SETTING,
    STATE_KEY,
    TARGET_ARDOQ,
    TARGET_NONE,
    OtherTargetStateError,
    PublishingOffError,
    check_state,
    refusal,
)
from ardoq_sync.store import raw_files
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.manager_handoff import SyncRunState
from ardoq_sync.sync.unread_kinds import NOT_READ_SINCE_FIELD, report_unread
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)
from ardoq_sync.utils.logging import AuditLogger

Hook = Callable[[SyncManager], None]
REQUEST = "job_" + "7" * 32
ARDOQ_HOST = "ardoq.test"


def _answering(answer: Callable[[], Any]) -> Callable[..., Any]:
    """A stand-in for a method, whatever it is called with."""

    def answers(*args: object, **kwargs: object) -> Any:
        return answer()

    return answers


def repositories(count: int = 10, not_read: bool = False) -> List[Dict[str, Any]]:
    """A last copy of GitHub's tree: ``count`` repositories, each said to be
    not read where ``not_read``."""
    extra = {"extra_fields": {NOT_READ_SINCE_FIELD: "2026-12-25"}} if not_read else {}
    return [
        {"id": f"repo-{number}", "resource_type": "Repository", "name": f"r{number}", **extra}
        for number in range(count)
    ]


def reading(manager: SyncManager, tree: Optional[List[Any]], unread: Sequence[str] = ()) -> None:
    """Has GitHub return ``tree`` (its own where None) and say it could not
    list the kinds of ``unread``."""
    connector = connector_named(manager, "GitHub")
    report = connector.read_report()
    kinds = type(report.unread_resource_types)(unread)
    said = dataclasses.replace(report, unread_resource_types=kinds)
    setattr(connector, "read_report", lambda: said)  # noqa: B010 - a seam of the test
    if tree is not None:
        setattr(connector, "fetch_resource_tree", _answering(lambda: list(tree)))  # noqa: B010


def copy_after(manager: SyncManager, kept: List[Any]) -> None:
    """Keeps in ``kept`` the Bronze copy of GitHub's tree as the run leaves it."""
    run = manager.run

    def run_and_read(*given: Any, **named: Any) -> None:
        try:
            run(*given, **named)
        finally:
            kept.append(manager.state.store.read_source_raw("GitHub_tree"))

    setattr(manager, "run", run_and_read)  # noqa: B010 - a seam of the test


@contextlib.contextmanager
def client_asks() -> Generator[List[str], None, None]:
    """Every time the run's Ardoq client is asked for while the block runs,
    refused or not, and whether or not the refusal was caught."""
    asked: List[str] = []
    own = SyncRunState.__dict__["ardoq"]

    def getter(state: SyncRunState) -> Any:
        asked.append("asked")
        return own.fget(state)

    with patch.object(SyncRunState, "ardoq", property(getter, own.fset)):
        yield asked


class EmptyReadTest(unittest.TestCase):
    """A source that returns no tree holds nothing only where its last copy
    holds nothing: passing the breaker does not say it."""

    def run_over(
        self,
        copy: Optional[List[Any]],
        unread: Sequence[str],
        state: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Any, Kept, List[Any]]:
        after: List[Any] = []

        def before(manager: SyncManager) -> None:
            store = manager.state.store
            if copy is not None:
                store.write_source_raw("GitHub_tree", copy)
            store.save_state({STATE_KEY: TARGET_NONE, **(state or {})})
            reading(manager, [], unread)
            copy_after(manager, after)

        run, kept = unpublished(before)
        return run, kept, after

    def test_a_kind_that_could_not_be_listed_is_not_emptied(self) -> None:
        before = repositories()
        with self.assertLogs("ardoq_sync", level="WARNING") as logged:
            run, kept, after = self.run_over(before, ["Repository"])
        # Bronze keeps the copy, and the curated data nothing new of the source.
        self.assertEqual(after, [before])
        self.assertNotIn("GitHub", reached(run))
        self.assertEqual(list(run.requests), [])
        # Nothing went missing that the run could have read: no trip, and
        # nothing for an operator to accept.
        self.assertNotIn(GITHUB_KEY, kept.state["aligner_withheld"])
        self.assertFalse([line for line in kept.audited if "deletion_breaker" in line])
        self.assertTrue([line for line in kept.audited if "sync.kind.unread" in line])
        text = "\n".join(logged.output)
        self.assertIn("Returned no tree", text)
        # And no line of the run says what Ardoq keeps.
        self.assertNotIn("in Ardoq", text)
        self.assertNotIn("Ardoq holds", text)
        self.assertNotIn("as Ardoq", text)

    def test_what_the_copy_kept_as_not_read_is_not_emptied(self) -> None:
        before = repositories(not_read=True)
        run, kept, after = self.run_over(before, [])
        self.assertEqual(after, [before])
        self.assertNotIn("GitHub", reached(run))
        # The kind is listed again and its records are missing: the breaker
        # names them, so the operator can accept a removal that is real.
        self.assertEqual(
            kept.state["aligner_withheld"][GITHUB_KEY]["names"],
            sorted(record["id"] for record in before),
        )
        self.assertTrue([line for line in kept.audited if "tree.deletion_breaker.tripped" in line])

    def test_a_source_that_held_nothing_reads_empty_and_whole(self) -> None:
        # The control: with no copy, and with one that holds nothing, an
        # empty read is the source's whole read.
        copies: Tuple[Optional[List[Dict[str, Any]]], ...] = (None, [])
        for copy in copies:
            with self.subTest(copy=copy):
                run, kept, after = self.run_over(copy, [])
                self.assertEqual(after, [[]])
                self.assertEqual(list(run.failed), [])
                self.assertNotIn(GITHUB_KEY, kept.state["aligner_withheld"])
                self.assertEqual(reached(run), [name for name in EVERY_SOURCE if name != "GitHub"])

    def test_an_accepted_removal_of_everything_is_then_whole(self) -> None:
        before = repositories()
        marks = {"aligner_orphans": {GITHUB_KEY: {record["id"]: OLD for record in before}}}
        _, kept, after = self.run_over(before, [], marks)
        self.assertEqual(after, [[]])
        self.assertNotIn(GITHUB_KEY, kept.state["aligner_withheld"])
        self.assertNotIn(GITHUB_KEY, kept.state["aligner_orphans"])

    def test_the_marks_of_a_source_held_back_are_kept(self) -> None:
        # What was accepted before stays accepted while the breaker holds the
        # source back: the copy was not written, so the marks have work to do.
        before = repositories()
        after: List[Any] = []

        def held_back(manager: SyncManager) -> None:
            store = manager.state.store
            store.write_source_raw("GitHub_tree", before)
            store.save_state(
                {STATE_KEY: TARGET_NONE, "aligner_orphans": {GITHUB_KEY: {"repo-0": OLD}}}
            )
            copy_after(manager, after)

        _, kept = unpublished(held_back)
        self.assertEqual(after, [before])
        self.assertEqual(len(kept.state["aligner_withheld"][GITHUB_KEY]["names"]), 9)
        self.assertEqual(kept.state["aligner_orphans"][GITHUB_KEY], {"repo-0": OLD})


class UnreadableCopyTest(unittest.TestCase):
    """A last copy that cannot be read: said, recorded, and released by the
    operator."""

    def test_a_run_holds_the_source_back_and_says_why(self) -> None:
        # A copy that is no list of records: the store answers None for it,
        # as it does for no copy at all.
        self.held_back({"not": "a list"}, None)

    def test_a_record_with_no_id_makes_the_copy_unreadable(self) -> None:
        # Nothing could name such a record as missing, and nothing could be
        # accepted for it: the source is released as any unreadable copy is.
        copy = [{"id": "r1", "resource_type": "Repository"}, {"resource_type": "Repository"}]
        self.held_back(copy, copy)

    def held_back(self, copy: Any, read_back: Any) -> None:
        after: List[Any] = []

        def damaged(manager: SyncManager) -> None:
            store = manager.state.store
            store.write_source_raw("GitHub_tree", copy)
            store.save_state({STATE_KEY: TARGET_NONE})
            copy_after(manager, after)

        run, kept = unpublished(damaged)
        self.assertEqual(after, [read_back])
        self.assertNotIn("GitHub", reached(run))
        entry = kept.state["aligner_withheld"][GITHUB_KEY]
        self.assertEqual((entry["names"], entry["copy"]), ([], "unreadable"))
        unreadable = [line for line in kept.audited if "tree.last_copy.unreadable" in line]
        self.assertEqual(len(unreadable), 1, kept.audited)
        self.assertIn('"publish_target": "none"', unreadable[0])


class CommandCase(unittest.TestCase):
    """The command line over a real store, with no client and no flag client."""

    TARGET = TARGET_NONE

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.settings: EngineSettings = dataclasses.replace(
            unpublished_settings(folder.name), publish_target=self.TARGET
        )
        self.store = DatabricksStore(self.settings.dbfs_base_path, self.settings.state_file)
        self.client = MagicMock(side_effect=AssertionError("a client was built"))
        for name, stand_in in (
            ("_load_config", MagicMock(side_effect=lambda: self.settings)),
            ("ArdoqMultiClient", self.client),
            ("_build_flags", MagicMock()),
        ):
            patcher = patch.object(cli, name, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.audited: List[str] = []
        events = audit_events(self.audited)
        events.__enter__()
        self.addCleanup(events.__exit__, None, None, None)

    def events(self) -> List[str]:
        return [json.loads(line)["event"] for line in self.audited]


class SetAsideTest(unittest.TestCase):
    """A copy set aside is never written over."""

    def test_two_in_one_second_are_both_kept(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            store = DatabricksStore(folder, "state.json")
            moment = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
            names: List[Optional[str]] = []
            with patch.object(raw_files, "_utc_now", return_value=moment):
                for held in ("first", "second", "third"):
                    store.write_source_raw("GitHub_tree", [{"id": held}])
                    names.append(store.set_source_raw_aside("GitHub_tree"))
                    self.assertFalse(store.holds_source_raw("GitHub_tree"))
                self.assertIsNone(store.set_source_raw_aside("GitHub_tree"))
            self.assertEqual(
                names,
                [
                    "github_tree_raw.set-aside-20261226T120000Z.json",
                    "github_tree_raw.set-aside-20261226T120000Z-2.json",
                    "github_tree_raw.set-aside-20261226T120000Z-3.json",
                ],
            )
            kept = [
                json.loads(Path(folder, str(name)).read_text(encoding="utf-8")) for name in names
            ]
            self.assertEqual(kept, [[{"id": "first"}], [{"id": "second"}], [{"id": "third"}]])

    def test_a_copy_that_fails_part_way_leaves_the_copy_and_no_other_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            store = DatabricksStore(folder, "state.json")
            store.write_source_raw("GitHub_tree", [{"id": "only"}])
            before = sorted(os.listdir(folder))
            with (
                patch("shutil.copyfileobj", side_effect=OSError("full")),
                self.assertRaises(IntegrationError),
            ):
                store.set_source_raw_aside("GitHub_tree")
            self.assertEqual(sorted(os.listdir(folder)), before)
            self.assertTrue(store.holds_source_raw("GitHub_tree"))


class AcceptUnreadableCopyTest(CommandCase):
    KEY = f"{WS}|GitHub"

    def test_accept_orphans_sets_the_copy_aside(self) -> None:
        path = os.path.join(self.folder, "github_tree_raw.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{ not json")
        self.store.save_state(
            {
                STATE_KEY: TARGET_NONE,
                "aligner_withheld": {
                    self.KEY: {"names": [], "at": OLD, "copy": "unreadable"},
                    "other|Azure": {"names": ["a"], "at": OLD},
                },
            }
        )
        with self.assertLogs("ardoq_sync.main", level="WARNING"):
            self.assertEqual(
                cli.main(
                    [
                        "--operation",
                        "accept_orphans",
                        "--workspace-id",
                        WS,
                        "--sources",
                        "GitHub",
                        "--confirm",
                        WS,
                    ]
                ),
                cli.EXIT_OK,
            )
        # Nothing of the copy is lost, and none is held for the source any more.
        self.assertFalse(os.path.exists(path))
        aside = [name for name in os.listdir(self.folder) if "github_tree_raw.set-aside-" in name]
        self.assertEqual(len(aside), 1)
        with open(os.path.join(self.folder, aside[0]), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "{ not json")
        self.assertFalse(self.store.holds_source_raw("GitHub_tree"))
        self.assertIsNone(self.store.read_source_raw("GitHub_tree"))
        state = self.store.load_state()
        self.assertEqual(list(state["aligner_withheld"]), ["other|Azure"])
        self.assertNotIn("aligner_orphans", state)
        self.assertIn("tree.last_copy.set_aside", self.events())

    def test_an_entry_of_the_breaker_is_accepted_as_before(self) -> None:
        self.store.write_source_raw("GitHub_tree", repositories(2))
        self.store.save_state(
            {STATE_KEY: TARGET_NONE, "aligner_withheld": {self.KEY: {"names": ["a"], "at": OLD}}}
        )
        self.assertEqual(cli.run_accept_orphans(WS, "GitHub", WS), cli.EXIT_OK)
        self.assertTrue(self.store.holds_source_raw("GitHub_tree"))
        self.assertEqual(list(self.store.load_state()["aligner_orphans"][self.KEY]), ["a"])
        self.assertNotIn("tree.last_copy.set_aside", self.events())


class StateOfTheOtherTargetTest(CommandCase):
    """An Ardoq target and the state a run with no target wrote."""

    TARGET = TARGET_ARDOQ
    HELD: Dict[str, Any] = {
        STATE_KEY: TARGET_NONE,
        "aligner_orphans": {"ws-1|GitHub": {"repo-a": OLD}},
        "aligner_withheld": {"ws-1|GitHub": {"names": ["x"], "at": OLD}},
        "stale_items": {"Entrio": {"e1": OLD}},
        "pending_deletes": {"Entrio": [{"name": "E1"}]},
        "unread_kinds": {"ws-1|GitHub": {"Repository": 1}},
        "pushed_names": {"ws-1|GitHub": {"seen": "0" * 12}},
    }

    def test_every_command_that_works_in_ardoq_refuses_it_before_a_client(self) -> None:
        self.store.save_state(json.loads(json.dumps(self.HELD)))
        self.store.save_catalog_stream(iter([{"id": "a", "name": "A"}]), "Azure")
        commands: List[Tuple[str, Callable[[], object]]] = [
            ("readiness", lambda: cli.run_ardoq_readiness(None)),
            ("backup", cli.run_backup),
            ("backup of one", lambda: cli.run_backup_workspace(WS, "auto")),
            ("restore", lambda: cli.restore(WS, None)),
            ("purge", lambda: cli.run_workspace_migration("purge", WS, WS, None)),
            ("delete", lambda: cli.run_workspace_migration("delete", WS, WS, None)),
            ("archive", lambda: cli.run_workspace_migration("archive", WS, WS, None)),
            ("wizard", cli.run_migration),
            ("IriusRisk migration", cli.migrate_iriusrisk),
            ("IriusRisk archive", cli.archive_iriusrisk),
        ]
        self.assertEqual(len(commands), len(self.CHECKED) + 2)  # one function, three actions
        # The library migration reads IriusRisk first; it must stop before
        # it writes the library's tree or builds a client.
        library = MagicMock()
        library.parse_libraries.return_value = ["node"]
        reads_a_library = patch(
            "ardoq_sync.connectors.iriusrisk.IriusRiskConnector.create", return_value=library
        )
        for what, command in commands:
            with (
                self.subTest(what=what),
                reads_a_library,
                self.assertRaises(OtherTargetStateError) as refused,
            ):
                command()
            self.assertIn("--adopt-publish-target ardoq", str(refused.exception))
        self.client.assert_not_called()
        self.assertEqual(self.store.load_state(), self.HELD)
        self.assertEqual(len(list(self.store.stream_catalog("Azure"))), 1)
        self.assertEqual([name for name in os.listdir(self.folder) if "irius" in name.lower()], [])

    # The functions of the command line the test above calls.
    CHECKED = frozenset(
        {
            "run_ardoq_readiness",
            "run_backup",
            "run_backup_workspace",
            "restore",
            "run_workspace_migration",
            "run_migration",
            "migrate_iriusrisk",
            "archive_iriusrisk",
        }
    )

    def test_no_command_that_builds_a_client_is_left_out(self) -> None:
        # Read from the code: a function of the command line that builds an
        # Ardoq client checks whose state it is, or is handed its store by
        # functions that do, and the test above calls every one that checks.
        called: Dict[str, Set[str]] = {}
        for node in ast.parse(Path(inspect.getfile(cli)).read_text(encoding="utf-8")).body:
            if isinstance(node, ast.FunctionDef):
                called[node.name] = {
                    inner.func.id
                    for inner in ast.walk(node)
                    if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
                }
        checks = {name for name, calls in called.items() if "_publishing_store" in calls}
        builds = {name for name, calls in called.items() if "ArdoqMultiClient" in calls}
        self.assertEqual(checks, set(self.CHECKED))
        handed = builds - checks
        self.assertEqual(handed, {"_backup_managers"})
        for helper in handed:
            callers = {name for name, calls in called.items() if helper in calls}
            self.assertTrue(callers and callers <= checks, callers)

    def test_the_state_of_its_own_target_is_gone_on_from(self) -> None:
        self.store.save_state({"stale_items": {}})
        self.assertTrue(self.store.require_state_of(self.settings))
        self.assertIs(cli._publishing_store(self.settings).require_state_of(self.settings), True)

    def test_a_reset_keeps_whose_the_state_is(self) -> None:
        # What a restore, a purge and a deletion call once Ardoq was changed.
        # Reached with the mark, it must not leave a state the Ardoq target
        # takes for its own, with the marks and deletions of the other.
        self.store.save_state(json.loads(json.dumps(self.HELD)))
        self.store.reset_state()
        after = self.store.load_state()
        self.assertEqual(after[STATE_KEY], TARGET_NONE)
        with self.assertRaises(OtherTargetStateError):
            check_state(self.settings, after)
        # And a state of the Ardoq target gains no mark by it.
        self.store.save_state({"stale_items": {"Entrio": {"e1": OLD}}})
        self.store.reset_state()
        self.assertEqual(self.store.load_state(), {"stale_items": {"Entrio": {"e1": OLD}}})

    def test_a_reset_of_some_sources_keeps_it_too(self) -> None:
        self.store.save_state(json.loads(json.dumps(self.HELD)))
        self.store.reset_sources(["GitHub"])
        self.assertEqual(self.store.load_state()[STATE_KEY], TARGET_NONE)


class AdoptionTest(CommandCase):
    """``--adopt-publish-target``: what it starts over, what it leaves, and
    what it records."""

    def catalogue(self) -> List[Dict[str, Any]]:
        return list(self.store.stream_catalog("Azure"))

    def test_a_state_that_records_nothing_is_started_over_with_its_catalogues(self) -> None:
        # A state file removed by hand leaves the catalogues of whichever
        # target wrote them: the items in them would never be found new.
        for target in (TARGET_NONE, TARGET_ARDOQ):
            self.settings = dataclasses.replace(self.settings, publish_target=target)
            self.store.save_state({})
            self.store.save_catalog_stream(iter([{"id": "a", "name": "A"}]), "Azure")
            del self.audited[:]
            with self.subTest(target=target), self.assertLogs("ardoq_sync.main", "WARNING"):
                self.assertEqual(cli.main(["--adopt-publish-target", target]), cli.EXIT_OK)
                self.assertEqual(self.catalogue(), [])
                marked = {STATE_KEY: TARGET_NONE} if target == TARGET_NONE else {}
                self.assertEqual(self.store.load_state(), marked)
                self.assertIn("sync.publish_target.adopted", self.events())

    def test_a_state_in_use_is_left_with_its_catalogues(self) -> None:
        for target, held in (
            (TARGET_NONE, {STATE_KEY: TARGET_NONE, "stale_items": {"Azure": {"a": OLD}}}),
            (TARGET_ARDOQ, {"stale_items": {"Azure": {"a": OLD}}, "pending_deletes": {}}),
        ):
            self.settings = dataclasses.replace(self.settings, publish_target=target)
            self.store.save_state(dict(held))
            self.store.save_catalog_stream(iter([{"id": "a", "name": "A"}]), "Azure")
            del self.audited[:]
            with self.subTest(target=target), self.assertLogs("ardoq_sync.main", "INFO") as logs:
                self.assertEqual(cli.main(["--adopt-publish-target", target]), cli.EXIT_OK)
                self.assertIn("nothing was changed", "\n".join(logs.output))
                self.assertEqual(self.store.load_state(), held)
                self.assertEqual(len(self.catalogue()), 1)
                self.assertNotIn("sync.publish_target.adopted", self.events())

    def test_the_move_is_audited_and_so_is_a_wrong_confirmation(self) -> None:
        self.store.save_state({"stale_items": {}, "last_ardoq_push_timestamp": OLD})
        with self.assertLogs("ardoq_sync.main", level="ERROR"):
            self.assertEqual(cli.main(["--adopt-publish-target", "ardoq"]), cli.EXIT_FAILURE)
        self.assertEqual(self.events(), ["sync.publish_target.adoption_cancelled"])
        with self.assertLogs("ardoq_sync.main", level="WARNING"):
            self.assertEqual(cli.main(["--adopt-publish-target", "none"]), cli.EXIT_OK)
        adopted = [json.loads(line) for line in self.audited if "publish_target.adopted" in line]
        self.assertEqual(len(adopted), 1)
        self.assertEqual(
            (adopted[0]["publish_target"], adopted[0]["trigger"]), ("none", "operator")
        )


class DisagreementTest(CommandCase):
    """The API and the sync each read a setting of their own; where the sync
    can tell that they name two targets, it says so."""

    def test_a_request_of_the_api_for_ardoq_shows_the_api_was_not_told(self) -> None:
        arguments = ["--operation", "backup", "--workspace-id", WS]
        with self.assertLogs("ardoq_sync.main", level="ERROR") as logged:
            self.assertEqual(cli.main([*arguments, "--request-id", REQUEST]), cli.EXIT_FAILURE)
        text = "\n".join(logged.output)
        self.assertIn("the two are set differently", text)
        self.assertIn(API_PUBLISH_TARGET_SETTING, text)
        found = [json.loads(line) for line in self.audited]
        self.assertEqual(
            [(event["event"], event["operation"], event["request_id"]) for event in found],
            [("sync.publish_target.disagreement", "backup", REQUEST)],
        )
        # An operator's own command is refused and shows nothing of the API.
        del self.audited[:]
        with self.assertLogs("ardoq_sync.main", level="ERROR") as logged:
            self.assertEqual(cli.main(arguments), cli.EXIT_FAILURE)
        self.assertNotIn("set differently", "\n".join(logged.output))
        self.assertEqual(self.audited, [])

    def test_a_state_of_the_other_target_is_no_disagreement(self) -> None:
        self.settings = dataclasses.replace(self.settings, publish_target=TARGET_ARDOQ)
        self.store.save_state({STATE_KEY: TARGET_NONE})
        with self.assertLogs("ardoq_sync.main", level="ERROR") as logged:
            self.assertEqual(
                cli.main(["--operation", "backup", "--workspace-id", WS, "--request-id", REQUEST]),
                cli.EXIT_FAILURE,
            )
        self.assertNotIn("set differently", "\n".join(logged.output))
        self.assertEqual(self.audited, [])

    def test_the_settings_check_says_the_api_must_agree(self) -> None:
        with patch("builtins.print") as printed, patch.object(cli, "_verified_settings") as rows:
            rows.return_value = []
            cli.verify_secrets()
        lines = [str(call.args[0]) for call in printed.call_args_list if call.args]
        self.assertIn(f"Publish target: none ({API_PUBLISH_TARGET_SETTING} must agree)", lines)

    def test_the_masking_record_is_not_reset_where_nothing_is_published(self) -> None:
        self.store.save_state({STATE_KEY: TARGET_NONE})
        with self.assertRaises(PublishingOffError):
            cli.run_reset_masking_names(RESET_MASKING_NAMES_CONFIRMATION)
        self.assertEqual(self.store.load_state(), {STATE_KEY: TARGET_NONE})


class WhatTheApiSaysTest(ApiTestCase):
    """The API's reason names the setting the API read, and nothing it cannot know."""

    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        self.container.settings = dataclasses.replace(
            self.container.settings, publish_target=TARGET_NONE
        )

    async def test_the_409_names_the_apis_own_setting(self) -> None:
        response = await self.client.post(
            f"/api/v1/workspaces/{WS}/backups", headers=auth(OPERATE, key="said-1"), json={}
        )
        self.assertEqual(response.status_code, 409, response.text)
        detail = response.json()["detail"]
        self.assertIn(f"({API_PUBLISH_TARGET_SETTING} is none)", detail)
        self.assertNotIn("(PUBLISH_TARGET is none)", detail)

    async def test_the_tool_names_it_too(self) -> None:
        tools = ToolData(None, None, publishing_off=True)
        with self.assertRaises(ToolError) as refused:
            await tools.get_ardoq_use_case_readiness(
                UseCaseReadiness(), Caller("subject", frozenset())
            )
        self.assertEqual(
            str(refused.exception), refusal("An Ardoq readiness result", API_PUBLISH_TARGET_SETTING)
        )

    def test_the_setting_is_named_where_the_api_starts(self) -> None:
        self.assertEqual(ApiSettings.__dataclass_fields__["publish_target"].default, TARGET_ARDOQ)
        self.assertIn(API_PUBLISH_TARGET_SETTING, refusal("x", API_PUBLISH_TARGET_SETTING))
        self.assertIn("(PUBLISH_TARGET is none)", refusal("x"))


class AuditOfARunTest(unittest.TestCase):
    """Every audit event written while a run with no target goes names the
    target, whichever part of the run writes it."""

    def test_every_event_of_the_run_carries_the_target(self) -> None:
        _, kept = unpublished()
        events = [json.loads(line) for line in kept.audited]
        names = [event["event"] for event in events]
        first, last = names.index("run.start"), names.index("run.complete")
        during = events[first : last + 1]
        # More than the manager's own: the store's and the publishers' too.
        self.assertGreater(len({event["source"] for event in during}), 2)
        self.assertGreater(len(during), 10)
        for event in during:
            with self.subTest(event=event["event"], source=event["source"]):
                self.assertEqual(event.get("publish_target"), TARGET_NONE)
        self.assertEqual(AuditLogger._bound, {})

    def test_the_event_of_its_failure_carries_it(self) -> None:
        def on_an_ardoq_state(manager: SyncManager) -> None:
            manager.state.store.save_state({"stale_items": {}, "last_ardoq_push_timestamp": OLD})

        kept = Kept()
        with audit_events(kept.audited), self.assertRaises(PublishingOffError):
            run_review(before_run=kept.watching(on_an_ardoq_state), publish_target=TARGET_NONE)
        failed = [json.loads(line) for line in kept.audited if '"run.failure"' in line]
        self.assertEqual(len(failed), 1, kept.audited)
        self.assertEqual(failed[0]["publish_target"], TARGET_NONE)
        self.assertEqual(AuditLogger._bound, {})

    def test_what_is_bound_is_put_back_and_a_record_s_own_value_wins(self) -> None:
        kept: List[str] = []
        audit = AuditLogger("test")
        with audit_events(kept):
            audit.log("a.first")
            with AuditLogger.bound(publish_target="none", other="x"):
                audit.log("a.second", other="y")
                with self.assertRaises(RuntimeError), AuditLogger.bound(third="z"):
                    AuditLogger("another").log("a.third")
                    raise RuntimeError("the block failed")
                audit.log("a.fourth")
            audit.log("a.fifth")
        first, second, third, fourth, fifth = (json.loads(line) for line in kept)
        self.assertEqual(sorted(first), ["event", "source", "ts"])
        self.assertEqual((second["publish_target"], second["other"]), ("none", "y"))
        self.assertEqual((third["publish_target"], third["third"]), ("none", "z"))
        self.assertNotIn("third", fourth)
        self.assertEqual(sorted(fifth), ["event", "source", "ts"])

    def test_no_line_of_the_unread_report_says_what_ardoq_keeps(self) -> None:
        unread = {
            "ws|Source": {
                "kinds": {
                    "Pod": {"unread_since": "2026-12-01", "state": "withheld", "count": 3},
                    "Node": {"unread_since": "2026-12-01", "state": "spared", "count": 2},
                }
            }
        }
        for publishes, said in ((True, True), (False, False)):
            log, audit = MagicMock(), MagicMock()
            report_unread(unread, {}, log, audit, publishes)
            text = " ".join(str(call.args[-1]) for call in log.warning.call_args_list)
            with self.subTest(publishes=publishes):
                self.assertEqual(log.warning.call_count, 2, unread)
                self.assertEqual("Ardoq" in text, said, text)
                self.assertIn("marked as not read", text)


class NoClientIsAskedForTest(unittest.TestCase):
    """The steps the review's estate does not reach on its own: each is run
    with no target and asks for no Ardoq client."""

    def unpublished(self, before: Hook) -> Tuple[Any, Kept]:
        with client_asks() as asked:
            run, kept = unpublished(before)
        self.assertEqual(asked, [])
        self.assertEqual(run.clients_built, 0)
        self.assertEqual(list(run.requests), [])
        return run, kept

    def test_a_drift_and_a_masking_state_carried_from_before(self) -> None:
        def carried(manager: SyncManager) -> None:
            manager.state.store.save_state(
                {
                    STATE_KEY: TARGET_NONE,
                    "drifted_environments": [2],
                    MASKING_STATE_KEY: {"2": "masked"},
                }
            )

        run, kept = self.unpublished(carried)
        self.assertEqual(list(run.failed), [])
        self.assertEqual(kept.state["drifted_environments"], [])
        # No environment exists to settle: the record is left as it was read.
        self.assertEqual(kept.state[MASKING_STATE_KEY], {"2": "masked"})

    def test_a_source_that_builds_no_tree_buffers_nothing_for_a_push(self) -> None:
        def flat(manager: SyncManager) -> None:
            setattr(manager.handoff, "flat_catalog", _answering(lambda: True))  # noqa: B010

        run, kept = self.unpublished(flat)
        self.assertEqual(list(run.failed), [])
        self.assertEqual(kept.state["pending_buffers"], {})
        self.assertEqual(kept.state["pending_deletes"], {})
        self.assertIsNone(kept.state["last_ardoq_push_timestamp"])

    def test_a_source_that_owns_reference_types_removes_none(self) -> None:
        def owning(manager: SyncManager) -> None:
            connector = connector_named(manager, "GitHub")
            report = dataclasses.replace(
                connector.read_report(), owned_reference_types=(MagicMock(name="Owned"),)
            )
            setattr(connector, "read_report", lambda: report)  # noqa: B010

        run, _ = self.unpublished(owning)
        self.assertEqual(list(run.failed), [])
        self.assertEqual(reached(run), EVERY_SOURCE)


def enriching(then: Optional[Hook] = None, providers: Sequence[str] = ()) -> Hook:
    """A hook that has the manager's run be an enrichment of its trees."""

    def before(manager: SyncManager) -> None:
        enricher = MagicMock(providers=["GTI"])

        def enrich(nodes: Sequence[Any]) -> Tuple[List[Any], ThreatIntelReport]:
            found = ThreatIntelReport(datetime.now(timezone.utc), ["GTI"])
            found.components_considered = len(nodes)
            return [], found

        enricher.enrich.side_effect = enrich
        manager.state.intel_enricher = enricher
        setattr(manager, "run", lambda: manager.enrich_model_trees(None, REQUEST))  # noqa: B010
        if then is not None:
            then(manager)

    return before


class EnrichmentTest(unittest.TestCase):
    """An enrichment re-reads every tree: with no target it pushes none."""

    def test_it_reads_and_signs_and_reaches_for_no_client(self) -> None:
        def drifted(manager: SyncManager) -> None:
            manager.state.store.save_state({STATE_KEY: TARGET_NONE, "drifted_environments": [2]})

        with client_asks() as asked:
            run, kept = unpublished(enriching(drifted))
        self.assertEqual(asked, [])
        self.assertEqual((run.clients_built, list(run.requests), list(run.failed)), (0, [], []))
        self.assertEqual(kept.state[STATE_KEY], TARGET_NONE)
        self.assertEqual(kept.state["drifted_environments"], [])
        signed = [content for category, _, content in kept.evidence if category == "threat_intel"]
        self.assertTrue(signed)
        for content in signed:
            self.assertEqual(content["publishTarget"], TARGET_NONE)
        events = {json.loads(line)["event"]: json.loads(line) for line in kept.audited}
        for name in ("intel_enrichment.start", "intel_enrichment.complete"):
            self.assertEqual(events[name]["publish_target"], TARGET_NONE)

    def test_it_marks_a_state_nothing_was_written_to_before_anything_else(self) -> None:
        _, kept = unpublished(enriching())
        self.assertEqual(kept.states[0], {STATE_KEY: TARGET_NONE})

    def test_it_refuses_the_state_of_the_other_target(self) -> None:
        def on_an_ardoq_state(manager: SyncManager) -> None:
            manager.state.store.save_state({"stale_items": {}, "last_ardoq_push_timestamp": OLD})

        read: List[str] = []

        def and_reads_nothing(manager: SyncManager) -> None:
            on_an_ardoq_state(manager)
            for connector in manager.state.connectors:
                setattr(connector, "fetch_resource_tree", _answering(lambda: read.append("r")))  # noqa: B010

        kept = Kept()
        with audit_events(kept.audited), self.assertRaises(OtherTargetStateError):
            run_review(
                before_run=kept.watching(enriching(and_reads_nothing)), publish_target=TARGET_NONE
            )
        self.assertEqual(read, [])
        self.assertEqual(len(kept.states), 1)
        failed = [json.loads(line) for line in kept.audited if "intel_enrichment.failure" in line]
        self.assertEqual([event["publish_target"] for event in failed], [TARGET_NONE])

    def test_a_tree_that_cannot_be_read_fails_it_and_names_no_push(self) -> None:
        def failing(manager: SyncManager) -> None:
            def refused(*_: Any, **__: Any) -> Any:
                raise RuntimeError("the source did not answer")

            setattr(connector_named(manager, "GitHub"), "fetch_resource_tree", refused)  # noqa: B010

        with self.assertRaises(APIError) as failed:
            unpublished(enriching(failing))
        self.assertIn("Not kept as read: GitHub", str(failed.exception))
        self.assertNotIn("Ardoq", str(failed.exception))


class FlagsOutsideTheReviewTest(unittest.TestCase):
    """Three flags whose sources the review's estate does not hold: with each
    on, a run with no target asks for no client and reaches for no address of
    Ardoq. Two of them reach for the Databricks workspace, which the guard
    refuses, as they do where the target is Ardoq."""

    def test_no_flag_reaches_for_ardoq(self) -> None:
        for flag in (
            FF_FEATURE_ENTRIO_NAME_NORMALISATION,
            FF_FEATURE_SITE_ROTATION_ATTESTATION,
            FF_FEATURE_KUBERNETES_OPENSHIFT,
        ):
            reached_for: List[str] = []

            def refuse(guard: Any, name: str, kept: List[str] = reached_for) -> Any:
                def refused(*given: Any, **_: Any) -> Any:
                    guard.attempts.append(name)
                    kept.append(str(given[:1]))
                    raise OSError(f"network access refused in a test: {name}")

                return refused

            with (
                self.subTest(flag=flag),
                patch.object(_calm_support.NetworkGuard, "_refuse", refuse),
                client_asks() as asked,
            ):
                try:
                    run = run_review(flags_on=(*FLAGS_ON, flag), publish_target=TARGET_NONE)
                except NetworkUsed:
                    self.assertTrue(reached_for)
                else:
                    self.assertEqual((run.clients_built, list(run.requests)), (0, []))
                self.assertEqual(asked, [])
                self.assertFalse([host for host in reached_for if ARDOQ_HOST in host])


if __name__ == "__main__":
    unittest.main()
