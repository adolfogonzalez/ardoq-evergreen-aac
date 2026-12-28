"""A deployment that publishes to no Ardoq environment (ADR 0072).

``PUBLISH_TARGET`` is ``ardoq`` unless it is set, and then nothing of a run
changes: ``test_offline_review`` holds every request the engine sends to the
Ardoq stand-in against the record made before the setting existed.

With ``none`` the tests here hold, on the offline review's run of the real
engine (``_review_run``):

- the settings need no Ardoq address and no token, and never read one;
- no Ardoq client is built and no request is sent, by the stand-in's own log
  and with every way to a network refused;
- the curated rows are the ones the Ardoq run builds from the same records,
  apart from the identifiers and times of the run, and the review's answers
  are the same;
- the evidence the run signs and its audit events say Ardoq was not updated;
- a read that failed stages nothing, a tree or a catalogue that lost more than
  a fifth at once is held back, and what left a catalogue waits its grace
  period;
- each target refuses the sync state of the other, until the operator starts
  it over;
- what is done in Ardoq is refused with the reason: by the command line, the
  API and the MCP server.

Ardoq is a stand-in in all of it: nothing here is confirmed against a tenant.
"""

import ast
import contextlib
import dataclasses
import functools
import io
import json
import logging
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Generator, List, Optional, Sequence, Tuple, cast
from unittest.mock import MagicMock, patch

import offline_review
from _api_support import ADMIN, OPERATE, READ, ApiTestCase, auth
from _review_run import NOT_PUBLISHED_NOTICE, STAND_IN_NOTICE, ReviewRun, run_review
from _testsupport import FakeFlags
from test_architecture_findings_run import with_a_comparison

from ardoq_sync import main as cli
from ardoq_sync import publish_target
from ardoq_sync.api.service.data import ServiceData
from ardoq_sync.api.settings import ApiSettings
from ardoq_sync.canonical import impact_coverage_sql as impact_sql
from ardoq_sync.canonical import impact_coverage_views as impact_views
from ardoq_sync.canonical.application_build_views import (
    VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT,
)
from ardoq_sync.canonical.architecture_findings_views import ARCHITECTURE_FINDINGS_VIEWS
from ardoq_sync.canonical.gold_reconciliation import VIEW_ENTITY_CURRENT
from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.masking.agreement import check_masking_agreement
from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.mcp import server as mcp_server
from ardoq_sync.mcp.protocol import Caller, ToolError
from ardoq_sync.mcp.tools import ToolData, UseCaseReadiness
from ardoq_sync.models import FOUND_GONE_FIELD
from ardoq_sync.publish_target import (
    NOT_UPDATED,
    STATE_KEY,
    TARGET_ARDOQ,
    TARGET_NONE,
    PublishingOffError,
    adopted_state,
    check_state,
    claim_state,
    parse_publish_target,
    publishing_off,
    require_publishing,
    unpublished_workspace,
)
from ardoq_sync.read_surface import DRIFT_CATEGORY
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.run_records import run_problem
from ardoq_sync.sync.unpublished_trees import UnpublishedTrees
from ardoq_sync.sync.unread_kinds import NOT_READ_SINCE_FIELD
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ENVIRONMENT_MASKING,
    FF_FEATURE_UNITY_CATALOG_PUBLISH,
)
from ardoq_sync.utils.logging import AUDIT_LOG_NAME

SRC = Path(__file__).resolve().parent.parent / "src" / "ardoq_sync"
EVERY_SOURCE = ["ArchitectureAsCode", "Azure", "Collibra", "GitHub", "Kubernetes", "ServiceNow"]
# What differs between two runs of the same records: the identifiers and the
# times of the run itself.
RUN_COLUMNS = frozenset({"run_id", "first_seen_at", "last_seen_batch_id"})
# When a batch of the run was read: a time of the run itself, as the batch's
# identifier is. The views of what the data answers of a review name it so, and
# the view of the records of each entity says when the batch was finished.
READ_AT_COLUMNS = frozenset({"last_read_at", "oldest_read_at", "finished_at"})
# The one column that says where the deployment publishes. It differs between
# the two runs because that is what it is for, and is held to its two words in
# a test of its own rather than passed over.
PUBLISHING_COLUMN = "ardoq_publishing"
# The envelope a run signs is that run's own: its ID is the time it was
# written, its digest covers the run's ID, and the engine evaluated when the run
# did. The views of ADR 0079 name it in these columns, which are left out for
# those views alone and held to their forms in a test of their own.
ENVELOPE_COLUMNS = frozenset({"evaluated_at", "evidence_id", "evidence_sha256"})
ENVELOPE_FORMS = {
    "evaluated_at": re.compile(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?\+00:00"
    ),
    "evidence_id": re.compile(r"[0-9]{8}T[0-9]{12}Z_[0-9a-f]{12}"),
    "evidence_sha256": re.compile(r"[0-9a-f]{64}"),
}
# A time as a view gives it: a day, a time of day and its fraction.
READ_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?")
# A batch is named by the time of its run and eight digits of its own.
BATCH_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")


def names_a_batch(column: str) -> bool:
    """Whether a column holds the identifier of a batch, which every view names
    ``batch_id`` or ends in ``_batch_id``."""
    return column == "batch_id" or column.endswith("_batch_id")


def names_the_run(column: str) -> bool:
    """Whether a column says which run a row is of: one of ``RUN_COLUMNS``,
    the identifier of a batch, or the time one was read.

    The walk of what a failure reaches is stamped with its run in its tables
    and in no column of a view: a view names that run only in ``walk_status``,
    and only of a walk older than the run, so the stamp is compared with
    everything else and left out by no rule here."""
    return column in RUN_COLUMNS or column in READ_AT_COLUMNS or names_a_batch(column)


def software_on_a_machine(manager: SyncManager) -> None:
    """Has the CMDB state what is installed on the one server it holds, as its
    software asset records would: the estate of the review holds none."""
    connector = connector_named(manager, "ServiceNow")
    fetch = connector.fetch_data

    def with_an_install(*args: Any, **kwargs: Any) -> List[Dict[str, Any]]:
        items = [dict(item) for item in fetch(*args, **kwargs)]
        for item in items:
            if item.get("name") == "pay-settlement-01":
                item["technologies"] = [
                    {
                        "name": "PostgreSQL",
                        "cpe": "cpe:2.3:a:postgresql:postgresql:16.2:*:*:*:*:*:*:*",
                        "version": "16.2",
                    }
                ]
        return items

    setattr(connector, "fetch_data", with_an_install)  # noqa: B010


GITHUB_KEY = f"{unpublished_workspace('GITHUB_ARDOQ_WORKSPACE_ID')}|GitHub"
OLD = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
WS = "ws-main-architecture"

Hook = Callable[[SyncManager], None]


@dataclasses.dataclass
class Kept:
    """What a run wrote that the review's result does not hold: each state it
    saved, the evidence it signed, and its audit events."""

    states: List[Dict[str, Any]] = dataclasses.field(default_factory=lambda: [])
    evidence: List[Tuple[str, str, Dict[str, Any]]] = dataclasses.field(default_factory=lambda: [])
    audited: List[str] = dataclasses.field(default_factory=lambda: [])

    def watching(self, then: Optional[Hook] = None) -> Hook:
        """A hook that keeps what the manager's store is handed, then runs ``then``."""

        def before(manager: SyncManager) -> None:
            store = manager.state.store
            save, sign = store.save_state, store.write_evidence

            def save_state(state: Dict[str, Any]) -> None:
                self.states.append(json.loads(json.dumps(state, default=str)))
                save(state)

            def write_evidence(
                category: str, source: str, content: Dict[str, Any], **given: Any
            ) -> str:
                self.evidence.append((category, source, content))
                return sign(category, source, content, **given)

            setattr(store, "save_state", save_state)  # noqa: B010 - a seam of the test
            setattr(store, "write_evidence", write_evidence)  # noqa: B010
            if then is not None:
                then(manager)

        return before

    @property
    def state(self) -> Dict[str, Any]:
        return self.states[-1]


@contextlib.contextmanager
def audit_events(kept: List[str]) -> Generator[None, None, None]:
    """Keeps each audit line written while the block runs."""

    class Keeping(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            kept.append(record.getMessage())

    handler = Keeping()
    audit = logging.getLogger(AUDIT_LOG_NAME)
    level = audit.level
    audit.addHandler(handler)
    audit.setLevel(logging.INFO)
    try:
        yield
    finally:
        audit.removeHandler(handler)
        audit.setLevel(level)


def unpublished(before: Optional[Hook] = None) -> Tuple[ReviewRun, Kept]:
    """One run with no publishing target, and what it wrote."""
    kept = Kept()
    with audit_events(kept.audited):
        run = run_review(before_run=kept.watching(before), publish_target=TARGET_NONE)
    return run, kept


@functools.cache
def the_unpublished_run() -> Tuple[ReviewRun, Kept]:
    """Both runs compared find a drift comparison in the store, so that the
    views of findings hold rows to compare."""
    return unpublished(with_a_comparison)


@functools.cache
def the_ardoq_run() -> Tuple[ReviewRun, Kept]:
    kept = Kept()
    with audit_events(kept.audited):
        run = run_review(before_run=kept.watching(with_a_comparison))
    return run, kept


def reached(run: ReviewRun) -> List[str]:
    """The sources whose records reached the curated entities."""
    rows = run.gold(VIEW_ENTITY_CURRENT)
    return sorted({source for row in rows for source in row["contributing_sources"]})


def names_the_envelope(view: str, column: str) -> bool:
    """Whether a column of a view names the envelope a run signed."""
    return view in ARCHITECTURE_FINDINGS_VIEWS and column in ENVELOPE_COLUMNS


def apart_from_the_run(run: ReviewRun) -> Dict[str, List[str]]:
    """Every Gold view of a run, each row as text without the columns that name
    the run, in an order that does not depend on them."""
    return {
        view: sorted(
            json.dumps(
                {
                    column: value
                    for column, value in row.items()
                    if not names_the_run(column)
                    and not names_the_envelope(view, column)
                    and column != PUBLISHING_COLUMN
                },
                sort_keys=True,
                default=str,
            )
            for row in run.gold(view)
        )
        for view in run.gold_views()
    }


def connector_named(manager: SyncManager, source: str) -> Any:
    return next(c for c in manager.state.connectors if c.source_name == source)


def secrets(**values: Any) -> MagicMock:
    """A settings source that holds ``values`` over what any deployment sets."""
    held: Dict[str, Any] = {
        "ENTRIO_API_KEY": "key",
        "ENTRIO_BASE_URL": "https://entrio.example.com",
        "DBFS_BASE_PATH": "/dbfs/ardoq",
        **values,
    }

    def get_secret(key: str, default: Any = None, **_: Any) -> Any:
        return held.get(key, default)

    def require_secret(key: str, default: Any = None) -> Any:
        # As the real source: a required setting that is missing stops the start.
        value = held.get(key, default)
        if not value:
            raise ConfigurationError(f"Missing required secret: {key}")
        return value

    source = MagicMock()
    source.get_secret.side_effect = get_secret
    source.require_secret.side_effect = require_secret
    source.service_name = "apim-test"
    source.resource_group = "rg-test"
    return source


def asked_for(source: MagicMock) -> List[str]:
    """Every setting the loader asked ``source`` for, by name."""
    calls = source.get_secret.call_args_list + source.require_secret.call_args_list
    return sorted({str(call.args[0]) for call in calls})


ARDOQ_SET = {
    "ARDOQ_BASE_URL": "https://ardoq.example.com",
    "ARDOQ_API_TOKEN": "token",
    "ARDOQ_WORKSPACE_ID": "ws-1",
    "ARDOQ_COMPONENT_TYPE_ID": "ct-1",
}


class SettingTest(unittest.TestCase):
    """The setting: two words, ``ardoq`` unless set, and never a fallback."""

    def setUp(self) -> None:
        before = Config.current()
        self.addCleanup(Config.bind, before)

    def test_the_target_is_ardoq_unless_it_is_set(self) -> None:
        for unset in (None, "", "  ", 0, MagicMock()):
            self.assertEqual(parse_publish_target(unset), TARGET_ARDOQ)
        self.assertEqual(parse_publish_target(" None "), TARGET_NONE)
        self.assertEqual(parse_publish_target("ARDOQ"), TARGET_ARDOQ)
        self.assertEqual(EngineSettings().publish_target, TARGET_ARDOQ)
        self.assertTrue(EngineSettings().publishes_to_ardoq)
        loaded = EngineSettings.from_sources(secrets(**ARDOQ_SET))
        self.assertEqual(loaded.publish_target, TARGET_ARDOQ)
        self.assertEqual(len(loaded.ardoq_environments), 1)
        self.assertEqual(loaded.github_ardoq_workspace_id or None, None)

    def test_a_word_that_is_neither_target_stops_the_start(self) -> None:
        for wrong in ("off", "nil", "ardoq,none", "no", "false", "databricks"):
            with self.subTest(wrong=wrong), self.assertRaises(ConfigurationError) as refused:
                EngineSettings.from_sources(secrets(**ARDOQ_SET, PUBLISH_TARGET=wrong))
            self.assertIn("PUBLISH_TARGET must be one of ardoq, none", str(refused.exception))

    def test_no_target_needs_no_ardoq_setting_and_reads_none(self) -> None:
        source = secrets(PUBLISH_TARGET="none")
        loaded = EngineSettings.from_sources(source)
        self.assertEqual(loaded.publish_target, TARGET_NONE)
        self.assertFalse(loaded.publishes_to_ardoq)
        self.assertEqual(loaded.ardoq_environments, {})
        self.assertFalse(loaded.ardoq_base_url)
        self.assertFalse(loaded.ardoq_api_token)
        asked = asked_for(source)
        self.assertIn("PUBLISH_TARGET", asked)
        secret_names = [
            name
            for name in asked
            if name.startswith(("ARDOQ_BASE_URL", "ARDOQ_API_TOKEN", "ARDOQ_ORG_LABEL"))
        ]
        self.assertEqual(secret_names, [])

    def test_no_target_holds_no_token_even_where_one_is_set(self) -> None:
        loaded = EngineSettings.from_sources(secrets(**ARDOQ_SET, PUBLISH_TARGET="none"))
        self.assertEqual(loaded.ardoq_environments, {})
        self.assertFalse(loaded.ardoq_api_token)
        # A workspace that is set is kept: it names the deployment's records.
        self.assertEqual(loaded.ardoq_workspace_id, "ws-1")

    def test_a_workspace_that_is_not_set_reads_as_a_name_of_the_deployments_own(self) -> None:
        loaded = EngineSettings.from_sources(secrets(PUBLISH_TARGET="none"))
        self.assertEqual(loaded.ardoq_workspace_id, "unpublished")
        self.assertEqual(loaded.github_ardoq_workspace_id, "unpublished-github")
        self.assertEqual(
            loaded.architecture_as_code_ardoq_workspace_id, "unpublished-architecture_as_code"
        )
        self.assertEqual(unpublished_workspace("ARDOQ_WORKSPACE_ID"), "unpublished")

    def test_a_missing_ardoq_address_still_stops_a_deployment_that_publishes(self) -> None:
        for missing in ("ARDOQ_BASE_URL", "ARDOQ_API_TOKEN", "ARDOQ_WORKSPACE_ID"):
            held = {key: value for key, value in ARDOQ_SET.items() if key != missing}
            for target in ({}, {"PUBLISH_TARGET": "ardoq"}):
                with self.subTest(missing=missing, target=target):
                    with self.assertRaises(ConfigurationError):
                        EngineSettings.from_sources(secrets(**held, **target))

    def test_the_facade_names_the_setting(self) -> None:
        Config.load(secrets_manager=secrets(PUBLISH_TARGET="none"))
        self.assertEqual(Config.PUBLISH_TARGET, TARGET_NONE)

    def test_settings_that_say_nothing_of_a_target_publish_to_ardoq(self) -> None:
        self.assertFalse(publishing_off(SimpleNamespace()))
        self.assertFalse(publishing_off(MagicMock()))
        self.assertTrue(publishing_off(SimpleNamespace(publish_target="none")))
        require_publishing(SimpleNamespace(), "A backup")
        with self.assertRaises(PublishingOffError) as refused:
            require_publishing(SimpleNamespace(publish_target="none"), "A backup")
        self.assertIn("A backup needs an Ardoq environment", str(refused.exception))
        self.assertIn("Nothing was read from or written to Ardoq", str(refused.exception))

    def test_the_rules_import_nothing_of_the_engine(self) -> None:
        # The API and the MCP server read the same words, and hold no engine setting.
        tree = ast.parse((SRC / "publish_target.py").read_text("ascii"))
        imported = sorted(
            node.module or ""
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("ardoq_sync")
        )
        self.assertEqual(imported, ["ardoq_sync.utils.exceptions"])


class NothingReachesArdoqTest(unittest.TestCase):
    """One run with no target: what it sent, built and left."""

    def test_no_client_is_built_and_no_request_is_sent(self) -> None:
        run, _ = the_unpublished_run()
        self.assertEqual(run.clients_built, 0)
        self.assertEqual(list(run.requests), [])
        self.assertEqual(run.server.unauthenticated_requests, [])
        for workspace in run.workspaces.values():
            self.assertEqual(run.server.components_in(workspace), [])
        # The same harness sees the Ardoq run's client and its requests.
        published, _ = the_ardoq_run()
        self.assertEqual(published.clients_built, 1)
        self.assertEqual(len(published.requests), 30)

    def test_asking_the_run_for_its_client_is_refused(self) -> None:
        found: List[SyncManager] = []
        unpublished(found.append)
        with self.assertRaises(PublishingOffError):
            _ = found[0].state.ardoq
        self.assertFalse(found[0].state.publishes)

    def test_every_source_is_read_and_reaches_the_curated_data(self) -> None:
        run, _ = the_unpublished_run()
        self.assertEqual(list(run.failed), [])
        self.assertEqual(reached(run), EVERY_SOURCE)

    def test_the_curated_rows_are_the_ardoq_runs_apart_from_the_run_itself(self) -> None:
        run, _ = the_unpublished_run()
        published, _ = the_ardoq_run()
        self.assertEqual(run.gold_views(), published.gold_views())
        ours, theirs = apart_from_the_run(run), apart_from_the_run(published)
        self.assertGreater(sum(len(rows) for rows in ours.values()), 100)
        for view in ours:
            with self.subTest(view=view):
                self.assertEqual(ours[view], theirs[view])
        # Two views that are empty agree whatever they would say of a finding.
        for view in ARCHITECTURE_FINDINGS_VIEWS:
            self.assertTrue(ours[view], view)

    def test_a_column_left_out_as_a_batch_holds_the_identifier_of_one_and_nothing_else(
        self,
    ) -> None:
        # A column is left out of the comparison by its name; what it holds is
        # checked here, so that no other value is passed over under such a name.
        run, _ = the_unpublished_run()
        published, _ = the_ardoq_run()
        held = 0
        for each in (run, published):
            for view in each.gold_views():
                for row in each.gold(view):
                    for column, value in row.items():
                        if not names_a_batch(column) or value is None:
                            continue
                        held += 1
                        with self.subTest(view=view, column=column):
                            self.assertIsInstance(value, str)
                            self.assertIsNotNone(BATCH_ID.fullmatch(str(value)), value)
        self.assertGreater(held, 100)

    def test_a_column_left_out_as_a_time_of_reading_holds_a_time_and_nothing_else(self) -> None:
        run, _ = the_unpublished_run()
        published, _ = the_ardoq_run()
        held = 0
        for each in (run, published):
            for view in each.gold_views():
                for row in each.gold(view):
                    for column in READ_AT_COLUMNS & set(row):
                        if row[column] is None:
                            continue
                        held += 1
                        with self.subTest(view=view, column=column):
                            self.assertIsNotNone(READ_AT.fullmatch(str(row[column])), row[column])
        self.assertGreater(held, 10)

    def test_a_column_left_out_as_an_envelope_s_holds_its_form_and_nothing_else(self) -> None:
        run, _ = the_unpublished_run()
        published, _ = the_ardoq_run()
        held = 0
        for each in (run, published):
            for view in ARCHITECTURE_FINDINGS_VIEWS:
                for row in each.gold(view):
                    for column in ENVELOPE_COLUMNS & set(row):
                        if row[column] is None:
                            continue
                        held += 1
                        with self.subTest(view=view, column=column):
                            form = ENVELOPE_FORMS[column]
                            self.assertIsNotNone(form.fullmatch(str(row[column])), row[column])
        # Of each run the two evaluations and every finding, in three columns.
        self.assertGreaterEqual(held, 2 * 3 * (2 + 5))

    def test_the_one_column_that_differs_says_where_each_run_publishes(self) -> None:
        said: Dict[str, List[str]] = {}
        for name, (each, _) in (("none", the_unpublished_run()), ("ardoq", the_ardoq_run())):
            for view in each.gold_views():
                rows = each.gold(view)
                if view != impact_views.VIEW_REVIEW_COVERAGE_CURRENT:
                    # No other view carries the column, so nothing else is
                    # passed over under its name.
                    self.assertFalse([row for row in rows if PUBLISHING_COLUMN in row], view)
                    continue
                self.assertTrue(rows)
                said[name] = sorted({str(row[PUBLISHING_COLUMN]) for row in rows})
        self.assertEqual(
            said, {"none": [impact_sql.PUBLISHES_NOWHERE], "ardoq": [impact_sql.PUBLISHES]}
        )

    def test_the_walk_each_run_serves_is_its_own(self) -> None:
        # The run of a walk is in no column: were a walk of another run
        # served, walk_status would name that run and the rows would differ.
        for each, _ in (the_unpublished_run(), the_ardoq_run()):
            reached_rows = each.gold(impact_views.VIEW_IMPACT_CURRENT)
            summed = each.gold(impact_views.VIEW_APPLICATION_IMPACT_CURRENT)
            self.assertTrue(reached_rows)
            self.assertTrue(summed)
            for row in (*reached_rows, *summed):
                status = str(row["walk_status"])
                self.assertFalse(status.startswith(impact_sql.WALK_OLDER), status)
                self.assertNotEqual(status, impact_sql.WALK_MISSING)
                self.assertIsNone(BATCH_ID.search(status), status)

    def test_software_installed_on_a_machine_reads_the_same_with_no_target(self) -> None:
        # The estate of the review states no installed software, so the view
        # of it is empty in the two runs above and equal for that reason
        # alone. Here the CMDB states one install, in both.
        run, _ = unpublished(software_on_a_machine)
        published = run_review(before_run=software_on_a_machine)
        view = VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT
        ours, theirs = apart_from_the_run(run), apart_from_the_run(published)
        self.assertEqual(len(ours[view]), 1)
        self.assertIn('"technology": "PostgreSQL"', ours[view][0])
        self.assertIn('"source_system": "ServiceNow"', ours[view][0])
        self.assertEqual(list(run.requests), [])
        for name in ours:
            with self.subTest(view=name):
                self.assertEqual(ours[name], theirs[name])

    def test_the_review_answers_the_same_and_names_no_stand_in(self) -> None:
        run, _ = the_unpublished_run()
        published, _ = the_ardoq_run()
        ours, found = offline_review.review(run)
        theirs, _ = offline_review.review(published)
        self.assertEqual(found, [], ours)
        self.assertIn(NOT_PUBLISHED_NOTICE, ours)
        self.assertNotIn(STAND_IN_NOTICE, ours)
        self.assertEqual(ours.replace(NOT_PUBLISHED_NOTICE, STAND_IN_NOTICE), theirs)

    def test_the_command_runs_the_review_with_no_target(self) -> None:
        printed = io.StringIO()
        with (
            patch.object(
                offline_review, "run_review", return_value=the_unpublished_run()[0]
            ) as ran,
            contextlib.redirect_stdout(printed),
        ):
            status = offline_review.main(["--publish-target", "none"])
        self.assertEqual(status, 0)
        ran.assert_called_once_with(publish_target=TARGET_NONE)
        self.assertIn(NOT_UPDATED, printed.getvalue())

    def test_the_evidence_the_run_signs_says_ardoq_was_not_updated(self) -> None:
        _, kept = the_unpublished_run()
        # The comparison is signed before the run, as the drift command does.
        signed = [held for held in kept.evidence if held[0] != DRIFT_CATEGORY]
        self.assertEqual(len(signed), len(kept.evidence) - 1)
        self.assertEqual(
            sorted(category for category, _, _ in signed),
            ["architecture_policy", "data_quality"],
        )
        for category, _, content in signed:
            with self.subTest(category=category):
                self.assertEqual(content["publishTarget"], TARGET_NONE)
                self.assertEqual(content["ardoq"], NOT_UPDATED)
        # The Ardoq run's evidence is what it was: neither key.
        _, published = the_ardoq_run()
        self.assertEqual(len(published.evidence), len(kept.evidence))
        for _, _, content in published.evidence:
            self.assertNotIn("publishTarget", content)
            self.assertNotIn("ardoq", content)

    def test_the_audit_events_of_the_run_name_the_target(self) -> None:
        _, kept = the_unpublished_run()
        for event in ("run.start", "run.complete"):
            lines = [line for line in kept.audited if f'"{event}"' in line or event in line]
            self.assertTrue(lines, event)
            self.assertTrue(all("publish_target" in line for line in lines), lines)
        _, published = the_ardoq_run()
        self.assertFalse([line for line in published.audited if "publish_target" in line])

    def test_the_state_says_which_target_wrote_it_from_its_first_save(self) -> None:
        _, kept = the_unpublished_run()
        self.assertEqual(kept.states[0], {STATE_KEY: TARGET_NONE})
        self.assertEqual(kept.state[STATE_KEY], TARGET_NONE)
        # Nothing is recorded as pushed, buffered for a push or waiting on one.
        self.assertIsNone(kept.state["last_ardoq_push_timestamp"])
        self.assertEqual(kept.state["pending_buffers"], {})
        self.assertEqual(kept.state["pending_deletes"], {})
        self.assertEqual(kept.state["drifted_environments"], [])
        self.assertNotIn("pushed_names", kept.state)
        self.assertNotIn("ardoq_masking", kept.state)
        _, published = the_ardoq_run()
        self.assertNotIn(STATE_KEY, published.state)
        self.assertIn("pushed_names", published.state)


class ProtectionsTest(unittest.TestCase):
    """What keeps a bad read out of the curated data holds with no target."""

    def test_a_read_that_fails_stages_nothing_of_its_source(self) -> None:
        def failing(manager: SyncManager) -> None:
            def refused(*_: Any, **__: Any) -> Any:
                raise RuntimeError("the source did not answer")

            setattr(connector_named(manager, "GitHub"), "fetch_resource_tree", refused)  # noqa: B010

        run, kept = unpublished(failing)
        self.assertEqual(list(run.failed), ["GitHub"])
        self.assertEqual(reached(run), [name for name in EVERY_SOURCE if name != "GitHub"])
        self.assertEqual(list(run.requests), [])
        self.assertNotIn(GITHUB_KEY, kept.state["aligner_withheld"])

    def test_a_tree_that_lost_more_than_a_fifth_at_once_is_held_back(self) -> None:
        before = [
            {"id": f"repo-{number}", "resource_type": "Repository", "name": f"r{number}"}
            for number in range(10)
        ]

        def with_a_larger_copy(manager: SyncManager) -> None:
            manager.state.store.write_source_raw("GitHub_tree", before)

        kept_copy: List[Any] = []

        def then_read_the_copy(manager: SyncManager) -> None:
            with_a_larger_copy(manager)
            run = manager.run

            def run_and_read() -> None:
                try:
                    run()
                finally:
                    kept_copy.append(manager.state.store.read_source_raw("GitHub_tree"))

            setattr(manager, "run", run_and_read)  # noqa: B010 - a seam of the test

        run, kept = unpublished(then_read_the_copy)
        self.assertEqual(reached(run), [name for name in EVERY_SOURCE if name != "GitHub"])
        self.assertEqual(
            kept.state["aligner_withheld"][GITHUB_KEY]["names"],
            sorted(record["id"] for record in before),
        )
        self.assertTrue([line for line in kept.audited if "tree.deletion_breaker.tripped" in line])
        # Bronze keeps the copy it had.
        self.assertEqual(kept_copy, [before])

    def test_an_accepted_removal_is_no_longer_counted_and_its_marks_go(self) -> None:
        before = [
            {"id": f"repo-{number}", "resource_type": "Repository", "name": f"r{number}"}
            for number in range(10)
        ]

        def accepted(manager: SyncManager) -> None:
            store = manager.state.store
            store.write_source_raw("GitHub_tree", before)
            store.save_state(
                {
                    STATE_KEY: TARGET_NONE,
                    "aligner_orphans": {GITHUB_KEY: {record["id"]: OLD for record in before}},
                }
            )

        run, kept = unpublished(accepted)
        self.assertEqual(reached(run), EVERY_SOURCE)
        self.assertNotIn(GITHUB_KEY, kept.state["aligner_withheld"])
        self.assertNotIn(GITHUB_KEY, kept.state["aligner_orphans"])

    def test_a_catalogue_that_lost_more_than_a_fifth_at_once_is_held_back(self) -> None:
        def with_a_larger_catalogue(manager: SyncManager) -> None:
            gone = [{"id": f"/gone/{number}", "name": f"gone-{number}"} for number in range(10)]
            manager.state.store.save_catalog_stream(iter(gone), "Azure")
            manager.state.store.save_state({STATE_KEY: TARGET_NONE, "stale_items": {}})

        run, kept = unpublished(with_a_larger_catalogue)
        self.assertEqual(reached(run), [name for name in EVERY_SOURCE if name != "Azure"])
        self.assertTrue(kept.state["lifecycle_withheld"])
        self.assertEqual(kept.state["pending_deletes"], {})
        self.assertEqual(list(run.requests), [])

    def test_what_left_a_catalogue_waits_its_grace_period(self) -> None:
        kept_catalogue: List[List[str]] = []

        def one_gone(marked: Optional[str]) -> Hook:
            def before(manager: SyncManager) -> None:
                store = manager.state.store
                connector = connector_named(manager, "Azure")
                held = [dict(item) for item in connector.fetch_data()]
                store.save_catalog_stream(
                    iter([*held, {"id": "/gone/1", "name": "gone", "_content_hash": "x"}]),
                    "Azure",
                )
                stale = {"Azure": {"/gone/1": marked}} if marked else {}
                store.save_state({STATE_KEY: TARGET_NONE, "stale_items": stale})
                run = manager.run

                def run_and_read() -> None:
                    try:
                        run()
                    finally:
                        kept_catalogue.append(
                            sorted(str(item.get("id")) for item in store.stream_catalog("Azure"))
                        )

                setattr(manager, "run", run_and_read)  # noqa: B010 - a seam of the test

            return before

        run, kept = unpublished(one_gone(None))
        self.assertEqual(reached(run), EVERY_SOURCE)
        self.assertEqual(list(kept.state["stale_items"]["Azure"]), ["/gone/1"])
        self.assertIn("/gone/1", kept_catalogue[-1])
        # Past the period it leaves the catalogue; nothing is kept to delete in Ardoq.
        run, kept = unpublished(one_gone(OLD))
        self.assertEqual(kept.state["stale_items"]["Azure"], {})
        self.assertNotIn("/gone/1", kept_catalogue[-1])
        self.assertEqual(kept.state["pending_deletes"], {})
        self.assertEqual(list(run.requests), [])


class Tree:
    """A source for the tree breaker: its name and workspace."""

    source_name = "Source"

    def get_ardoq_workspace_id(self) -> str:
        return "unpublished-source"

    def read_report(self) -> object:
        return SimpleNamespace(case_insensitive_types=False)


class TreeBreakerTest(unittest.TestCase):
    """The breaker of a tree with no target, against the last Bronze copy."""

    KEY = "unpublished-source|Source"
    NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)

    def breaker(self, copy: object, marks: Optional[Dict[str, Any]] = None) -> UnpublishedTrees:
        store = MagicMock()
        store.holds_source_raw.return_value = False
        if isinstance(copy, Exception):
            store.read_source_raw.side_effect = copy
        else:
            store.read_source_raw.return_value = copy
        self.state = SimpleNamespace(
            store=store, log=MagicMock(), audit=MagicMock(), withheld={}, orphan_marks=marks
        )
        return UnpublishedTrees(cast(Any, self.state))

    def holds_back(
        self,
        copy: object,
        read: Sequence[str],
        unread: Sequence[str] = (),
        marks: Optional[Dict[str, Any]] = None,
    ) -> bool:
        nodes = [SimpleNamespace(id=held) for held in read]
        breaker = self.breaker(copy, marks)
        return breaker.holds_back(cast(Any, Tree()), cast(Any, nodes), unread, self.NOW)

    @staticmethod
    def records(count: int, kind: str = "Thing") -> List[Dict[str, Any]]:
        return [{"id": f"n{number}", "resource_type": kind} for number in range(count)]

    def test_a_first_read_and_a_whole_read_pass(self) -> None:
        self.assertFalse(self.holds_back(None, ["n0"]))
        self.state.store.holds_source_raw.assert_called_once_with("Source_tree")
        self.assertFalse(self.holds_back([], ["n0"]))
        self.assertFalse(self.holds_back(self.records(10), [f"n{n}" for n in range(10)]))
        self.state.store.read_source_raw.assert_called_with("Source_tree")

    def test_a_fifth_passes_and_more_than_a_fifth_is_held_back(self) -> None:
        self.assertFalse(self.holds_back(self.records(10), [f"n{n}" for n in range(8)]))
        self.assertEqual(self.state.withheld, {})
        self.assertTrue(self.holds_back(self.records(10), [f"n{n}" for n in range(7)]))
        self.assertEqual(
            self.state.withheld[self.KEY], {"names": ["n7", "n8", "n9"], "at": self.NOW.isoformat()}
        )
        self.state.audit.log.assert_called_once()
        self.assertEqual(self.state.audit.log.call_args.args[0], "tree.deletion_breaker.tripped")

    def test_a_read_of_nothing_is_a_drop_of_everything(self) -> None:
        self.assertTrue(self.holds_back(self.records(3), []))

    def test_a_copy_that_cannot_be_read_holds_the_source_back_and_says_so(self) -> None:
        self.assertTrue(self.holds_back(OSError("no volume"), ["n0"]))
        self.assertEqual(
            self.state.withheld[self.KEY],
            {"names": [], "at": self.NOW.isoformat(), "copy": "unreadable"},
        )
        self.state.audit.log.assert_called_once_with(
            "tree.last_copy.unreadable", source="Source", error="OSError"
        )
        self.state.log.error.assert_called_once()

    def test_a_copy_that_is_no_list_of_records_is_not_taken_for_a_first_read(self) -> None:
        # The store answers None for no copy and for one that is not a list.
        breaker = self.breaker(None)
        self.state.store.holds_source_raw.return_value = True
        nodes = [SimpleNamespace(id="n0")]
        self.assertTrue(breaker.holds_back(cast(Any, Tree()), cast(Any, nodes), (), self.NOW))
        self.state.store.holds_source_raw.assert_called_once_with("Source_tree")
        self.assertEqual(self.state.withheld[self.KEY]["copy"], "unreadable")
        # Nor is a list that holds something that is no record.
        self.assertTrue(self.holds_back([*self.records(2), "not a record"], ["n0", "n1"]))
        self.assertEqual(self.state.withheld[self.KEY]["copy"], "unreadable")
        self.assertEqual(self.state.audit.log.call_args.args[0], "tree.last_copy.unreadable")

    def test_a_copy_that_reads_again_is_no_longer_said_to_be_unreadable(self) -> None:
        breaker = self.breaker(self.records(1))
        self.state.withheld[self.KEY] = {"names": [], "at": "t", "copy": "unreadable"}
        nodes = [SimpleNamespace(id="n0")]
        self.assertFalse(breaker.holds_back(cast(Any, Tree()), cast(Any, nodes), (), self.NOW))
        self.assertEqual(self.state.withheld, {})

    def test_what_was_found_gone_before_is_not_counted(self) -> None:
        kept: List[object] = [
            {"id": "gone", "resource_type": "Thing", "extra_fields": {FOUND_GONE_FIELD: "t"}},
            {"resource_type": "Thing", "extra_fields": {FOUND_GONE_FIELD: "t"}},
        ]
        # Of five records read before, one is missing: a fifth, whatever else
        # the copy keeps. Counted with it, what is kept would hold it back.
        copy = [*self.records(5), *kept]
        self.assertFalse(self.holds_back(copy, [f"n{n}" for n in range(4)]))
        self.assertTrue(self.holds_back(self.records(10), [f"n{n}" for n in range(4)]))

    def test_a_record_with_no_id_makes_the_copy_unreadable(self) -> None:
        # It could not be named as missing nor accepted as gone.
        for nameless in ({"id": "", "resource_type": "Thing"}, {"resource_type": "Thing"}):
            with self.subTest(nameless=nameless):
                self.assertTrue(self.holds_back([*self.records(2), nameless], ["n0", "n1"]))
                self.assertEqual(self.state.withheld[self.KEY]["copy"], "unreadable")

    def test_what_was_not_read_before_is_counted_once_its_kind_is_listed(self) -> None:
        # A record the last copy kept as not read is one the source held: the
        # run that lists its kind again and lacks it has lost it.
        old = [
            {"id": f"o{n}", "resource_type": "Pod", "extra_fields": {NOT_READ_SINCE_FIELD: "t"}}
            for n in range(3)
        ]
        copy = [*self.records(7), *old]
        self.assertTrue(self.holds_back(copy, [f"n{n}" for n in range(7)]))
        self.assertEqual(self.state.withheld[self.KEY]["names"], ["o0", "o1", "o2"])
        self.assertFalse(self.holds_back(copy, [f"n{n}" for n in range(7)], unread=["Pod"]))

    def whole(
        self, copy: object, unread: Sequence[str] = (), marks: Optional[Dict[str, Any]] = None
    ) -> bool:
        breaker = self.breaker(copy, marks)
        return breaker.empty_read_is_whole(cast(Any, Tree()), unread, self.NOW)

    def test_an_empty_read_is_whole_only_where_the_copy_holds_nothing(self) -> None:
        gone = {"id": "g", "resource_type": "Thing", "extra_fields": {FOUND_GONE_FIELD: "t"}}
        for nothing in (None, [], [gone]):
            with self.subTest(copy=nothing):
                self.assertTrue(self.whole(nothing))
                self.assertEqual(self.state.withheld, {})
        # What this run could have read and did not: the breaker trips.
        self.assertFalse(self.whole(self.records(3)))
        self.assertEqual(self.state.withheld[self.KEY]["names"], ["n0", "n1", "n2"])
        # Accepted as gone, it is held no more.
        marks = {self.KEY: {"n0": "t", "n1": "t", "n2": "t"}}
        self.assertTrue(self.whole(self.records(3), marks=marks))

    def test_an_empty_read_does_not_empty_a_kind_it_could_not_list(self) -> None:
        # Not tripping the breaker is not holding nothing: the records of a
        # kind the run could not list are held still, and nothing names them
        # as gone.
        self.assertFalse(self.whole(self.records(10, "Pod"), unread=["Pod"]))
        self.assertEqual(self.state.withheld, {})
        self.state.audit.log.assert_not_called()
        # A record with no ID is no less held.
        self.assertFalse(self.whole([{"resource_type": "Thing"}]))

    def test_an_empty_read_is_not_whole_over_a_copy_that_cannot_be_read(self) -> None:
        self.assertFalse(self.whole(OSError("no volume")))
        self.assertEqual(self.state.withheld[self.KEY]["copy"], "unreadable")

    def test_a_kind_the_run_could_not_list_is_not_taken_for_gone(self) -> None:
        copy = self.records(4) + [{"id": f"p{n}", "resource_type": "Pod"} for n in range(6)]
        self.assertTrue(self.holds_back(copy, [f"n{n}" for n in range(4)]))
        self.assertFalse(self.holds_back(copy, [f"n{n}" for n in range(4)], unread=["Pod"]))

    def test_what_the_operator_accepted_is_not_counted_and_the_marks_go(self) -> None:
        marks = {self.KEY: {"n7": "t", "n8": "t", "n9": "t"}, "other|Source": {"x": "t"}}
        self.assertFalse(
            self.holds_back(self.records(10), [f"n{n}" for n in range(7)], marks=marks)
        )
        UnpublishedTrees(cast(Any, self.state)).copy_written(cast(Any, Tree()))
        self.assertEqual(self.state.orphan_marks, {"other|Source": {"x": "t"}})

    def test_a_held_back_source_that_reads_whole_again_is_released(self) -> None:
        breaker = self.breaker(self.records(2))
        self.state.withheld[self.KEY] = {"names": ["n1"], "at": "t"}
        nodes = [SimpleNamespace(id="n0"), SimpleNamespace(id="n1")]
        self.assertFalse(breaker.holds_back(cast(Any, Tree()), cast(Any, nodes), (), self.NOW))
        self.assertEqual(self.state.withheld, {})


class StateTest(unittest.TestCase):
    """Each target refuses the sync state the other wrote."""

    ARDOQ = SimpleNamespace(publish_target="ardoq")
    NONE = SimpleNamespace(publish_target="none")
    WRITTEN: Dict[str, Any] = {
        "stale_items": {},
        "last_ardoq_push_timestamp": "2026-12-01T00:00:00+00:00",
    }

    def test_a_state_goes_on_under_the_target_that_wrote_it(self) -> None:
        self.assertTrue(check_state(self.ARDOQ, {}))
        self.assertTrue(check_state(self.ARDOQ, self.WRITTEN))
        self.assertTrue(check_state(SimpleNamespace(), self.WRITTEN))
        self.assertTrue(check_state(self.NONE, {STATE_KEY: "none", "stale_items": {}}))

    def test_a_state_nothing_was_written_to_is_marked_before_anything_else(self) -> None:
        fresh_states: Sequence[Dict[str, Any]] = ({}, {"masking_names_generation": 3})
        for fresh in fresh_states:
            saved: List[Dict[str, Any]] = []
            state = dict(fresh)
            self.assertFalse(check_state(self.NONE, state))
            claim_state(self.NONE, state, saved.append)
            self.assertEqual(saved, [{**fresh, STATE_KEY: "none"}])
            self.assertIs(saved[0], state)
        untouched: List[Dict[str, Any]] = []
        claim_state(self.ARDOQ, {}, untouched.append)
        claim_state(self.NONE, {STATE_KEY: "none"}, untouched.append)
        self.assertEqual(untouched, [])

    def test_each_target_refuses_the_state_of_the_other(self) -> None:
        saved: List[Dict[str, Any]] = []
        with self.assertRaises(PublishingOffError) as refused:
            claim_state(self.NONE, dict(self.WRITTEN), saved.append)
        self.assertIn("--adopt-publish-target none", str(refused.exception))
        with self.assertRaises(PublishingOffError) as refused:
            claim_state(self.ARDOQ, {STATE_KEY: "none"}, saved.append)
        self.assertIn("--adopt-publish-target ardoq", str(refused.exception))
        self.assertIn("nothing it records was ever pushed", str(refused.exception))
        with self.assertRaises(PublishingOffError):
            check_state(self.ARDOQ, {STATE_KEY: "elsewhere"})
        self.assertEqual(saved, [])

    def test_a_run_with_no_target_refuses_an_ardoq_state_and_reads_nothing(self) -> None:
        read: List[str] = []

        def on_an_ardoq_state(manager: SyncManager) -> None:
            manager.state.store.save_state(dict(self.WRITTEN))

            def reading(*_: Any, **__: Any) -> None:
                read.append("read")

            for connector in manager.state.connectors:
                setattr(connector, "fetch_resource_tree", reading)  # noqa: B010

        kept = Kept()
        with self.assertRaises(PublishingOffError):
            run_review(before_run=kept.watching(on_an_ardoq_state), publish_target=TARGET_NONE)
        self.assertEqual(read, [])
        # Nothing was saved after the state the run was started on.
        self.assertEqual(kept.states, [self.WRITTEN])

    def test_an_ardoq_run_refuses_a_state_with_no_target_and_sends_nothing(self) -> None:
        sent: List[Any] = []

        def on_an_unpublished_state(manager: SyncManager) -> None:
            manager.state.store.save_state({STATE_KEY: TARGET_NONE, "stale_items": {}})
            session = manager.state.ardoq.environments()[0].client.session
            send = session.send

            def sending(request: Any, **given: Any) -> Any:
                sent.append(request.url)
                return send(request, **given)

            setattr(session, "send", sending)  # noqa: B010 - a seam of the test

        kept = Kept()
        with self.assertRaises(PublishingOffError):
            run_review(before_run=kept.watching(on_an_unpublished_state))
        self.assertEqual(sent, [])
        self.assertEqual(kept.states, [{STATE_KEY: TARGET_NONE, "stale_items": {}}])

    def test_the_state_a_deployment_starts_over_with(self) -> None:
        archives = {"ws": ["a.zip"]}
        self.assertEqual(adopted_state("none", archives), {"archives": archives, STATE_KEY: "none"})
        self.assertEqual(adopted_state("ardoq", archives), {"archives": archives})
        self.assertEqual(adopted_state("ardoq", None), {})
        self.assertEqual(adopted_state("none", "not a record"), {STATE_KEY: "none"})


class MaskingTest(unittest.TestCase):
    """With no environment to be masked, the read model's masking settings are
    what the deployment declares."""

    VIEWS = ViewMasking("masking-scope", "masking-key", "ardoq-sync unmasked")

    def settings(self, views: Optional[ViewMasking], target: str = "none") -> EngineSettings:
        return cast(
            EngineSettings,
            SimpleNamespace(
                publish_target=target,
                databricks_host="https://adb.test",
                databricks_sql_warehouse_id="wh",
                unity_catalog_catalog="arch",
                unity_catalog_schema="ardoq",
                ardoq_environments={},
                read_model_masking=views,
                ardoq_masking_key=None,
                canonical_execution="sync",
                canonical_schemas=SimpleNamespace(gold="gold"),
            ),
        )

    def check(self, flags: Dict[str, bool], views: Optional[ViewMasking]) -> object:
        return check_masking_agreement(
            cast(Any, FakeFlags(**{FF_FEATURE_UNITY_CATALOG_PUBLISH: True, **flags})),
            self.settings(views),
            MagicMock(side_effect=AssertionError("no warehouse is asked")),
        )

    def test_masking_switched_on_without_a_masked_read_model_is_refused(self) -> None:
        with self.assertRaises(ConfigurationError) as refused:
            self.check({FF_FEATURE_ENVIRONMENT_MASKING: True}, None)
        self.assertIn("its read model is not masked", str(refused.exception))
        self.assertNotIn("pushes to", str(refused.exception))

    def test_an_unmasked_deployment_is_not_asked_for_a_key(self) -> None:
        setting = self.check({}, None)
        self.assertIsNotNone(setting)
        self.assertFalse(getattr(setting, "masked", True))

    def test_a_masked_read_model_still_needs_its_key(self) -> None:
        # The key the views read is checked as for any masked deployment,
        # whether or not the flag says the same as the settings.
        for flags in ({FF_FEATURE_ENVIRONMENT_MASKING: True}, {}):
            warehouse = MagicMock()
            with self.subTest(flags=flags), self.assertRaises(ConfigurationError) as refused:
                check_masking_agreement(
                    cast(Any, FakeFlags(**{FF_FEATURE_UNITY_CATALOG_PUBLISH: True, **flags})),
                    self.settings(self.VIEWS),
                    warehouse,
                )
            self.assertNotIn("pushes to", str(refused.exception))

    def test_a_run_writes_no_masking_state_of_an_environment(self) -> None:
        _, kept = the_unpublished_run()
        self.assertNotIn("ardoq_masking", kept.state)


def unpublished_settings(base_path: str) -> EngineSettings:
    return dataclasses.replace(
        EngineSettings(),
        publish_target=TARGET_NONE,
        dbfs_base_path=base_path,
        state_file=f"{base_path}/sync_state.json",
    )


class CommandLineTest(unittest.TestCase):
    """What is done in Ardoq is refused before a client is built."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.settings = unpublished_settings(folder.name)
        self.store = DatabricksStore(self.settings.dbfs_base_path, self.settings.state_file)
        for name, stand_in in (
            ("_load_config", MagicMock(side_effect=lambda: self.settings)),
            ("ArdoqMultiClient", MagicMock(side_effect=AssertionError("a client was built"))),
            ("_build_flags", MagicMock(side_effect=AssertionError("flags were read"))),
        ):
            patcher = patch.object(cli, name, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_each_ardoq_command_is_refused_with_the_reason(self) -> None:
        commands: List[Tuple[str, Callable[[], object]]] = [
            ("The Ardoq readiness check", lambda: cli.run_ardoq_readiness(None)),
            ("A workspace backup", cli.run_backup),
            ("A workspace backup", lambda: cli.run_backup_workspace(WS, "auto")),
            ("A workspace restore", lambda: cli.restore(WS, None)),
            ("A workspace restore", lambda: cli.run_restore(WS, WS, "latest")),
            ("A workspace purge", lambda: cli.run_workspace_migration("purge", WS, WS, None)),
            ("A workspace delete", lambda: cli.run_workspace_migration("delete", WS, WS, None)),
            ("A workspace archive", lambda: cli.run_workspace_migration("archive", WS, WS, None)),
            ("The workspace purge and delete wizard", cli.run_migration),
            ("The IriusRisk threat library migration", cli.migrate_iriusrisk),
            ("The IriusRisk archive", cli.archive_iriusrisk),
        ]
        for what, command in commands:
            with self.subTest(what=what), self.assertRaises(PublishingOffError) as refused:
                command()
            self.assertIn(f"{what} needs an Ardoq environment", str(refused.exception))
        self.assertEqual(self.store.load_state(), {})

    def test_the_commands_exit_1_and_log_the_reason(self) -> None:
        for arguments in (
            ["--backup"],
            ["--restore", WS, "latest"],
            ["--operation", "ardoq_readiness"],
            ["--operation", "purge", "--workspace-id", WS, "--confirm", WS],
            ["--operation", "backup", "--workspace-id", WS],
            ["--operation", "iriusrisk_migrate"],
        ):
            with self.subTest(arguments=arguments), self.assertLogs("ardoq_sync.main") as logged:
                self.assertEqual(cli.main(arguments), cli.EXIT_FAILURE)
            self.assertIn("needs an Ardoq environment", "\n".join(logged.output))

    def test_a_scheduled_cycle_makes_no_backup_and_still_syncs(self) -> None:
        with (
            patch.object(cli, "run_once") as sync,
            self.assertLogs("ardoq_sync.main", level="INFO") as logged,
        ):
            cli.run_scheduled()
        sync.assert_called_once_with()
        text = "\n".join(logged.output)
        self.assertIn("No backup was made: A workspace backup needs an Ardoq environment", text)
        self.assertNotIn("ERROR", text)

    def test_verify_secrets_asks_for_no_ardoq_setting(self) -> None:
        self.assertEqual(
            [name for name, _ in cli._verified_settings(self.settings)],
            ["ENTRIO_API_KEY", "ENTRIO_BASE_URL"],
        )
        published = dataclasses.replace(self.settings, publish_target=TARGET_ARDOQ)
        self.assertEqual(
            [name for name, _ in cli._verified_settings(published)],
            ["ENTRIO_API_KEY", "ENTRIO_BASE_URL", "ARDOQ_API_TOKEN", "ARDOQ_BASE_URL"],
        )

    def test_accept_orphans_answers_the_tree_breaker(self) -> None:
        key = f"{WS}|GitHub"
        self.store.save_state(
            {STATE_KEY: TARGET_NONE, "aligner_withheld": {key: {"names": ["a", "b"], "at": OLD}}}
        )
        self.assertEqual(cli.run_accept_orphans(WS, "GitHub", WS), cli.EXIT_OK)
        state = self.store.load_state()
        self.assertEqual(sorted(state["aligner_orphans"][key]), ["a", "b"])
        self.assertEqual(state["aligner_withheld"], {})
        self.assertEqual(state[STATE_KEY], TARGET_NONE)

    def test_accept_orphans_refuses_the_state_of_the_other_target(self) -> None:
        held = {"aligner_withheld": {f"{WS}|GitHub": {"names": ["a"], "at": OLD}}}
        self.store.save_state(dict(held))
        with self.assertRaises(PublishingOffError):
            cli.run_accept_orphans(WS, "GitHub", WS)
        self.assertEqual(self.store.load_state(), held)

    def test_adopting_starts_the_state_over_and_keeps_the_archives(self) -> None:
        self.store.save_catalog_stream(iter([{"id": "a", "name": "A"}]), "Azure")
        self.store.save_state(
            {
                "archives": {WS: ["one.zip"]},
                "stale_items": {"Azure": {"a": OLD}},
                "last_ardoq_push_timestamp": OLD,
                "pushed_names": {"k": ["n"]},
            }
        )
        with self.assertLogs("ardoq_sync.main", level="WARNING"):
            self.assertEqual(cli.main(["--adopt-publish-target", "none"]), cli.EXIT_OK)
        self.assertEqual(
            self.store.load_state(), {"archives": {WS: ["one.zip"]}, STATE_KEY: TARGET_NONE}
        )
        self.assertEqual(list(self.store.stream_catalog("Azure")), [])
        # And back: the state of the Ardoq target holds no mark and nothing pushed.
        self.settings = dataclasses.replace(self.settings, publish_target=TARGET_ARDOQ)
        with self.assertLogs("ardoq_sync.main", level="WARNING"):
            self.assertEqual(cli.main(["--adopt-publish-target", "ardoq"]), cli.EXIT_OK)
        self.assertEqual(self.store.load_state(), {"archives": {WS: ["one.zip"]}})

    def test_adopting_needs_the_target_the_setting_names(self) -> None:
        held: Dict[str, Any] = {"stale_items": {}, "last_ardoq_push_timestamp": OLD}
        self.store.save_state(dict(held))
        for wrong in ("ardoq", "", "NONE", "yes"):
            with self.subTest(wrong=wrong), self.assertLogs("ardoq_sync.main", level="ERROR"):
                self.assertEqual(cli.main(["--adopt-publish-target", wrong]), cli.EXIT_FAILURE)
            self.assertEqual(self.store.load_state(), held)

    def test_adopting_leaves_a_state_of_the_same_target_as_it_is(self) -> None:
        held: Dict[str, Any] = {STATE_KEY: TARGET_NONE, "stale_items": {"Azure": {"a": OLD}}}
        self.store.save_state(dict(held))
        with self.assertLogs("ardoq_sync.main", level="INFO") as logged:
            self.assertEqual(cli.main(["--adopt-publish-target", "none"]), cli.EXIT_OK)
        self.assertIn("nothing was changed", "\n".join(logged.output))
        self.assertEqual(self.store.load_state(), held)

    def test_adopting_is_a_mode_of_its_own(self) -> None:
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["--adopt-publish-target", "none", "--backup"])
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["--adopt-publish-target", "none", "--sources", "github"])


class RunProblemTest(unittest.TestCase):
    def test_a_source_that_was_not_kept_is_not_said_to_be_unpushed(self) -> None:
        with_ardoq = run_problem(["GitHub"], [], {"GitHub"}, False)
        without = run_problem(["GitHub"], [], {"GitHub"}, False, False)
        self.assertNotEqual(with_ardoq, without)
        self.assertIn("Not kept as read: GitHub", str(without))
        self.assertEqual(run_problem(["GitHub"], [], set(), False, False), None)


class ApiTest(ApiTestCase):
    """The API refuses what is done in Ardoq, and creates no job for it."""

    DESTRUCTIVE = {"confirm": WS, "reason": "a reason of ten characters or more"}

    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        self.container.settings = dataclasses.replace(self.settings, publish_target=TARGET_NONE)

    async def test_each_ardoq_operation_is_a_409_with_the_reason(self) -> None:
        cases: List[Tuple[str, str, Dict[str, Any]]] = [
            (f"/api/v1/workspaces/{WS}/backups", OPERATE, {}),
            (f"/api/v1/workspaces/{WS}/archives", OPERATE, {}),
            (f"/api/v1/workspaces/{WS}/restores", ADMIN, self.DESTRUCTIVE),
            (f"/api/v1/workspaces/{WS}/purges", ADMIN, self.DESTRUCTIVE),
            (f"/api/v1/workspaces/{WS}/deletions", ADMIN, self.DESTRUCTIVE),
            ("/api/v1/iriusrisk-library-migrations", ADMIN, {}),
        ]
        for number, (path, scope, body) in enumerate(cases):
            with self.subTest(path=path):
                answer = await self.client.post(
                    path, headers=auth(scope, key=f"off-{number}"), json=body
                )
                self.assertEqual(answer.status_code, 409, answer.text)
                problem = answer.json()
                self.assertEqual(problem["code"], "ardoq-publishing-off")
                self.assertIn("needs an Ardoq environment", problem["detail"])
                self.assertIn("PUBLISH_TARGET is none", problem["detail"])
        self.assertEqual(await self.container.jobs.active(), [])

    async def test_an_unknown_workspace_is_refused_the_same_way(self) -> None:
        # The answer does not depend on what the workspace list holds.
        answer = await self.client.post(
            "/api/v1/workspaces/ws-unknown/backups", headers=auth(OPERATE, key="off-x"), json={}
        )
        self.assertEqual(answer.status_code, 409, answer.text)
        self.assertEqual(answer.json()["code"], "ardoq-publishing-off")

    async def test_the_refusal_comes_after_the_scope_check(self) -> None:
        answer = await self.client.post(
            f"/api/v1/workspaces/{WS}/purges",
            headers=auth(READ, key="off-scope"),
            json=self.DESTRUCTIVE,
        )
        self.assertEqual(answer.status_code, 403, answer.text)

    async def test_the_readiness_result_is_refused(self) -> None:
        answer = await self.client.get("/api/v1/ardoq-readiness", headers=auth(READ))
        self.assertEqual(answer.status_code, 409, answer.text)
        self.assertEqual(answer.json()["code"], "ardoq-publishing-off")

    async def test_a_sync_and_the_reads_go_on(self) -> None:
        started = await self.client.post(
            "/api/v1/sync-runs", headers=auth(OPERATE, key="off-sync"), json={}
        )
        self.assertEqual(started.status_code, 202, started.text)
        for path in ("/api/v1/sources", "/api/v1/jobs"):
            read = await self.client.get(path, headers=auth(READ))
            self.assertEqual(read.status_code, 200, path)


class ApiSettingTest(unittest.TestCase):
    BASE = {
        "ARDOQ_API_JWT_ISSUER": "https://login.example.test/issuer",
        "ARDOQ_API_JWT_AUDIENCE": "api://ardoq-sync",
        "ARDOQ_API_JWKS_URL": "https://login.example.test/keys",
        "ARDOQ_API_CURSOR_SECRET": "c" * 32,
    }

    def test_the_api_reads_its_own_setting_and_holds_no_ardoq_secret(self) -> None:
        self.assertEqual(ApiSettings.from_env(self.BASE).publish_target, TARGET_ARDOQ)
        off = ApiSettings.from_env({**self.BASE, "ARDOQ_API_PUBLISH_TARGET": "none"})
        self.assertEqual(off.publish_target, TARGET_NONE)
        with self.assertRaises(ConfigurationError) as refused:
            ApiSettings.from_env({**self.BASE, "ARDOQ_API_PUBLISH_TARGET": "off"})
        self.assertIn("ARDOQ_API_PUBLISH_TARGET must be one of", str(refused.exception))
        names = {field.name for field in dataclasses.fields(ApiSettings)}
        self.assertEqual({name for name in names if "token" in name or "ardoq_" in name}, set())


class McpTest(unittest.IsolatedAsyncioTestCase):
    CALLER = Caller("reader", frozenset({"sync.read"}))

    async def test_the_readiness_tool_says_why_it_has_no_answer(self) -> None:
        data = MagicMock(spec=ServiceData)
        off = ToolData(data, None, publishing_off=True)
        with self.assertRaises(ToolError) as refused:
            await off.get_ardoq_use_case_readiness(UseCaseReadiness(), self.CALLER)
        self.assertIn(
            "An Ardoq readiness result needs an Ardoq environment", str(refused.exception)
        )
        data.ardoq_readiness.assert_not_called()

    async def test_the_tool_answers_where_the_deployment_publishes(self) -> None:
        answer = await ToolData(ServiceData.seeded(), None).get_ardoq_use_case_readiness(
            UseCaseReadiness(), self.CALLER
        )
        self.assertIn("use_cases", cast(Dict[str, Any], answer))

    def test_the_local_server_reads_the_api_setting(self) -> None:
        with patch.object(mcp_server, "build_server") as built:
            mcp_server.configured_server({"ARDOQ_API_PUBLISH_TARGET": "none"}, True, None)
        self.assertTrue(built.call_args.kwargs["publishing_off"])
        with patch.object(mcp_server, "build_server") as built:
            mcp_server.configured_server({}, True, None)
        self.assertFalse(built.call_args.kwargs["publishing_off"])
        with self.assertRaises(ConfigurationError):
            mcp_server.configured_server({"ARDOQ_API_PUBLISH_TARGET": "nil"}, True, None)

    def test_the_rules_module_is_all_the_servers_import_of_the_target(self) -> None:
        self.assertEqual(publish_target.API_PUBLISH_TARGET_SETTING, "ARDOQ_API_PUBLISH_TARGET")
        self.assertEqual(publish_target.PUBLISHING_OFF_CODE, "ardoq-publishing-off")


if __name__ == "__main__":
    unittest.main()
