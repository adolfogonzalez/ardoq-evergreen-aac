"""Identity resolution, stable IDs and the crosswalk."""

import hashlib
import itertools
import re
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock

from _testsupport import as_mock

from ardoq_sync.canonical.identity_clustering import (
    ACCEPTED,
    KEY_REMOVED,
    MERGE,
    SKIPPED_EXCLUSION,
    SKIPPED_SOURCE_CONFLICT,
    SOURCE_CONFLICT,
    SPLIT,
    STEWARD_EXCLUSION,
    Candidate,
    IdentityEvent,
    MintExhausted,
    Resolution,
    mint_enterprise_id,
    resolve_identities,
)
from ardoq_sync.canonical.identity_resolution import (
    CANDIDATE_PAGE,
    CANDIDATES_REFRESH,
    CANDIDATES_RETENTION,
    CREATE_CANDIDATES,
    CREATE_HISTORY,
    CREATE_SCOPE,
    CREATE_XREF,
    EXCLUSION_PAGE,
    GITHUB_REPOSITORY_PREFIX,
    HISTORY_APPEND,
    KEYS_REFRESH,
    MAX_PENDING_CANDIDATES,
    MINTED_COLLISIONS,
    OUTCOMES_MERGE,
    PENDING_COUNT,
    REANCHOR_RETIRED,
    RESOLVED_PAGE,
    SCOPE_REFRESH,
    XREF_MERGE,
    XREF_MERGE_SINGLETONS,
    IdentityResolver,
    event_id,
    rule_switch,
)
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.statements import CHANGE_DATA_FEED_CHECK, CHANGE_DATA_FEED_PROPERTY
from ardoq_sync.canonical.tombstone import MergeRecord, redirects
from ardoq_sync.connectors.github import repository_node
from ardoq_sync.registries import RegistryManager
from ardoq_sync.store.catalog_files import PUBLISH_DIRNAME
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.utils.exceptions import APIError, ValidationError

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
RUN = "20261120T120000Z-0123abcd"
VOLUME = "/Volumes/arch/inventory/sync"
PRIORITIES = {
    "EXACT_NATURAL_KEY": 1,
    "EXACT_CPE": 2,
    "EXACT_CLEANSED_NAME_TYPE": 3,
    "CROSS_WORKSPACE_LINK": 4,
    "FUZZY_NAME_REGION": 5,
}
AAC = "ArchitectureAsCode:aac-db"
AAC_2 = "ArchitectureAsCode:aac-db-replica"
AZURE = "Azure:/subscriptions/s/resourcegroups/rg/providers/microsoft.sql/servers/db"
ANSIBLE = "Ansible:host-db"
GITHUB = "GitHub:github-repo-acme/api"
_PARAMETER = re.compile(r"(?<![\w:]):([a-z_][a-z0-9_]*)")


def natural(a: str, b: str) -> Candidate:
    return Candidate(min(a, b), max(a, b), "EXACT_NATURAL_KEY")


def named(a: str, b: str) -> Candidate:
    return Candidate(min(a, b), max(a, b), "EXACT_CLEANSED_NAME_TYPE")


def resolve(
    candidates: Iterable[Candidate] = (),
    existing: Optional[Mapping[str, Optional[str]]] = None,
    exclusions: Iterable[Tuple[str, str]] = (),
    reserved: Iterable[str] = (),
) -> Resolution:
    return resolve_identities(
        list(candidates), list(exclusions), dict(existing or {}), PRIORITIES, frozenset(reserved)
    )


def ids(resolution: Resolution) -> Dict[str, str]:
    return {a.node: a.enterprise_id for a in resolution.assignments}


def carried(resolution: Resolution) -> Dict[str, Optional[str]]:
    """The crosswalk a run leaves behind, as the next run reads it."""
    return {node: enterprise for node, enterprise in ids(resolution).items()}


# The tables the stage creates beside each source's cleansed one.
OWN_TABLES = frozenset(
    {
        "`arch`.`02_silver_cleansed`.`canonical_batches_clean`",
        "`arch`.`02b_silver_identity`.`entity_match_candidates`",
        "`arch`.`02b_silver_identity`.`entity_match_exclusions`",
        "`arch`.`02b_silver_identity`.`entity_match_keys`",
        "`arch`.`02b_silver_identity`.`entity_match_scope`",
        "`arch`.`03_silver_canonical`.`entity_merge_history`",
        "`arch`.`03_silver_canonical`.`entity_xref`",
    }
)


class TestMinting(unittest.TestCase):
    def test_an_id_is_ent_and_16_hex_digits_of_the_records_key(self):
        expected = "ENT-" + hashlib.sha256(AZURE.encode("utf-8")).hexdigest()[:16]
        self.assertEqual(mint_enterprise_id(AZURE), expected)
        self.assertRegex(mint_enterprise_id(AZURE), r"^ENT-[0-9a-f]{16}$")
        self.assertNotEqual(mint_enterprise_id(AZURE, 1), expected)

    def test_the_sql_that_mints_singletons_hashes_the_same_key(self):
        self.assertIn(
            "concat('ENT-', substr(sha2(concat(r.source_system, ':', r.source_record_id), "
            "256), 1, 16))",
            XREF_MERGE,
        )

    def test_minting_skips_ids_held_outside_the_resolved_records(self):
        resolution = resolve(existing={AZURE: None}, reserved=[mint_enterprise_id(AZURE)])
        self.assertEqual(ids(resolution)[AZURE], mint_enterprise_id(AZURE, 1))

    def test_minting_refuses_to_guess_when_its_sequence_is_taken(self):
        taken = [mint_enterprise_id(AZURE, n) for n in range(9)]
        with self.assertRaises(MintExhausted):
            resolve(existing={AZURE: None}, reserved=taken)


class TestNewRecords(unittest.TestCase):
    def test_a_new_entity_mints_from_its_least_record_key(self):
        resolution = resolve([natural(AAC, AZURE)], {AAC: None, AZURE: None, ANSIBLE: None})
        self.assertEqual(
            ids(resolution),
            {
                AAC: mint_enterprise_id(AAC),
                AZURE: mint_enterprise_id(AAC),
                ANSIBLE: mint_enterprise_id(ANSIBLE),
            },
        )
        self.assertEqual(resolution.events, [])
        self.assertEqual(resolution.entities, 2)
        rules = {a.node: a.match_rule for a in resolution.assignments}
        self.assertEqual(
            rules, {AAC: "EXACT_NATURAL_KEY", AZURE: "EXACT_NATURAL_KEY", ANSIBLE: "SINGLETON"}
        )


class TestIdStability(unittest.TestCase):
    def test_ids_stay_the_same_across_runs_when_names_and_attributes_change(self):
        first = resolve(
            [natural(AAC, AZURE), named(AAC, AZURE)], {AAC: None, AZURE: None, ANSIBLE: None}
        )
        # A rename removes the name candidate; the natural key still holds them together,
        # and a renamed singleton keeps the ID the crosswalk gave it.
        second = resolve([natural(AAC, AZURE)], carried(first))
        third = resolve([natural(AAC, AZURE)], carried(second))
        self.assertEqual(ids(first), ids(second))
        self.assertEqual(ids(second), ids(third))
        self.assertEqual(second.events + third.events, [])
        self.assertEqual(second.minted | third.minted, set())

    def test_a_record_joining_an_entity_takes_its_id(self):
        first = resolve([natural(AAC, AZURE)], {AAC: None, AZURE: None})
        second = resolve(
            [natural(AAC, AZURE), named(AZURE, ANSIBLE)], {**carried(first), ANSIBLE: None}
        )
        self.assertEqual(ids(second)[ANSIBLE], ids(first)[AAC])
        self.assertEqual(second.events, [])

    def test_the_result_does_not_depend_on_the_order_rows_are_read(self):
        candidates = [
            natural(AAC, AZURE),
            named(AZURE, ANSIBLE),
            named(AAC_2, AZURE),
            Candidate(GITHUB, AAC, "CROSS_WORKSPACE_LINK"),
        ]
        existing = {AAC: "ENT-b", AZURE: "ENT-a", ANSIBLE: None, AAC_2: "ENT-c", GITHUB: None}
        exclusions = [(ANSIBLE, AAC)]
        expected = resolve(candidates, existing, exclusions)
        for shift in range(len(candidates)):
            reordered = candidates[shift:] + candidates[:shift]
            got = resolve(
                list(reversed(reordered)) if shift % 2 else reordered,
                dict(reversed(list(existing.items()))),
                [(b, a) for a, b in exclusions],
            )
            self.assertEqual(
                (got.assignments, got.events, got.outcomes),
                (expected.assignments, expected.events, expected.outcomes),
            )


class TestMerges(unittest.TestCase):
    def test_merging_two_entities_keeps_the_least_existing_id(self):
        resolution = resolve(
            [natural(AAC, AZURE)], {AAC: "ENT-0000000000000009", AZURE: "ENT-0000000000000002"}
        )
        self.assertEqual(set(ids(resolution).values()), {"ENT-0000000000000002"})
        self.assertEqual(
            resolution.events,
            [
                IdentityEvent(
                    MERGE,
                    "ENT-0000000000000009",
                    "ENT-0000000000000002",
                    "EXACT_NATURAL_KEY",
                )
            ],
        )
        self.assertEqual(resolution.outcomes[natural(AAC, AZURE).key], ACCEPTED)

    def test_merging_three_entities_retires_each_of_the_others(self):
        resolution = resolve(
            [natural(AAC, AZURE), named(AZURE, ANSIBLE)],
            {AAC: "ENT-c", AZURE: "ENT-b", ANSIBLE: "ENT-a"},
        )
        self.assertEqual(set(ids(resolution).values()), {"ENT-a"})
        self.assertEqual(
            [
                (e.event_type, e.retired_enterprise_id, e.surviving_enterprise_id)
                for e in resolution.events
            ],
            [(MERGE, "ENT-b", "ENT-a"), (MERGE, "ENT-c", "ENT-a")],
        )


class TestSplits(unittest.TestCase):
    def merged(self) -> Resolution:
        return resolve([named(AZURE, ANSIBLE)], {AZURE: None, ANSIBLE: None})

    def test_a_steward_exclusion_splits_an_entity_and_logs_a_split(self):
        merged = self.merged()
        unified = ids(merged)[AZURE]
        self.assertEqual(ids(merged)[ANSIBLE], unified)
        # The exclusion names the pair the other way round from the candidate.
        split = resolve([named(AZURE, ANSIBLE)], carried(merged), [(AZURE, ANSIBLE)])
        self.assertEqual(split.outcomes[named(AZURE, ANSIBLE).key], SKIPPED_EXCLUSION)
        # The record whose key minted the ID keeps it; the other side mints its own.
        self.assertEqual(ids(split)[ANSIBLE], unified)
        self.assertEqual(ids(split)[AZURE], mint_enterprise_id(AZURE))
        self.assertEqual(
            split.events,
            [
                IdentityEvent(
                    SPLIT,
                    unified,
                    mint_enterprise_id(AZURE),
                    STEWARD_EXCLUSION,
                )
            ],
        )

    def test_an_exclusion_splits_an_entity_whose_candidate_was_filtered_out(self):
        merged = self.merged()
        # SQL marks an excluded pair EXCLUDED, so the driver never sees its candidate.
        split = resolve([], carried(merged), [(ANSIBLE, AZURE)])
        self.assertNotEqual(ids(split)[AZURE], ids(split)[ANSIBLE])
        self.assertEqual([e.reason_rule for e in split.events], [STEWARD_EXCLUSION])

    def test_a_split_gives_back_the_ids_held_before_a_false_merge(self):
        before = resolve([], {AZURE: None, ANSIBLE: None})
        merged = resolve([named(AZURE, ANSIBLE)], carried(before))
        self.assertEqual(merged.count(MERGE), 1)
        split = resolve([], carried(merged), [(AZURE, ANSIBLE)])
        self.assertEqual(ids(split), ids(before))

    def test_an_exclusion_holds_through_a_third_record(self):
        resolution = resolve(
            [natural(AAC, AZURE), named(AZURE, ANSIBLE)],
            {AAC: None, AZURE: None, ANSIBLE: None},
            [(AAC, ANSIBLE)],
        )
        self.assertNotEqual(ids(resolution)[AAC], ids(resolution)[ANSIBLE])
        self.assertEqual(resolution.outcomes[named(AZURE, ANSIBLE).key], SKIPPED_EXCLUSION)

    def test_an_entity_never_holds_two_records_of_one_source(self):
        resolution = resolve(
            [natural(AAC, AZURE), natural(AAC_2, AZURE)], {AAC: None, AAC_2: None, AZURE: None}
        )
        self.assertNotEqual(ids(resolution)[AAC], ids(resolution)[AAC_2])
        self.assertEqual(resolution.outcomes[natural(AAC_2, AZURE).key], SKIPPED_SOURCE_CONFLICT)

    def test_a_split_names_why_the_records_left(self):
        shared = {AAC: "ENT-x", AAC_2: "ENT-x", AZURE: "ENT-x"}
        conflict = resolve([natural(AAC, AZURE), natural(AAC_2, AZURE)], shared)
        self.assertEqual([e.reason_rule for e in conflict.events], [SOURCE_CONFLICT])
        removed = resolve([], {AZURE: "ENT-x", ANSIBLE: "ENT-x"})
        self.assertEqual([e.reason_rule for e in removed.events], [KEY_REMOVED])

    def test_many_records_resolve_without_recursion(self):
        candidates = [named(f"Azure:vm-{n}", f"Ansible:host-{n}") for n in range(20_000)]
        resolution = resolve(candidates, {})
        self.assertEqual(resolution.entities, 20_000)
        self.assertEqual(len(resolution.assignments), 40_000)


class FakeStore(DatabricksStore):
    def __init__(self) -> None:
        self.dbfs_base_path = VOLUME
        self.written: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        self.removed: List[str] = []

    def write_publish_batch(
        self, run_id: str, source_name: str, rows: Iterable[Dict[str, Any]]
    ) -> str:
        self.written[(run_id, source_name)] = list(rows)
        return f"{VOLUME}/{PUBLISH_DIRNAME}/{run_id}/{source_name}.jsonl"

    def remove_publish_batch(self, run_id: str) -> None:
        self.removed.append(run_id)


class FakeWarehouse:
    """Answers the resolver's reads from fixed rows and records every statement."""

    def __init__(
        self,
        candidates: Sequence[Candidate] = (),
        exclusions: Sequence[Tuple[str, str]] = (),
        existing: Optional[Mapping[str, Optional[str]]] = None,
        collisions: Sequence[List[str]] = (),
        pending: Optional[int] = None,
    ) -> None:
        self.calls: List[Tuple[str, Dict[str, str]]] = []
        self._answers: Dict[str, Callable[[], List[List[Any]]]] = {
            PENDING_COUNT: lambda: [[str(len(candidates) if pending is None else pending)]],
            CANDIDATE_PAGE: lambda: [
                [c.node_a, c.node_b, c.rule, str(c.score)] for c in candidates
            ],
            EXCLUSION_PAGE: lambda: [[a, b] for a, b in exclusions],
            RESOLVED_PAGE: lambda: [[n, e] for n, e in sorted((existing or {}).items())],
        }
        self._collisions = list(collisions)
        self.fail_on: Optional[str] = None

    def execute(self, statement: str, params: Optional[Dict[str, str]] = None) -> List[List[Any]]:
        self.calls.append((statement, dict(params or {})))
        if statement == self.fail_on:
            raise APIError("SQL statement ended FAILED (X).")
        if statement == CHANGE_DATA_FEED_CHECK:
            return [[CHANGE_DATA_FEED_PROPERTY, "true"]]
        if statement == MINTED_COLLISIONS:
            return [[m] for m in (self._collisions.pop(0) if self._collisions else [])]
        answer = self._answers.get(statement)
        return answer() if answer else []

    def statements(self) -> List[str]:
        return [statement for statement, _ in self.calls]


class TestRetiredIdsFollowTheirRecord(unittest.TestCase):
    """An ID retired into an entity that later parts must lead to where its own
    record went, not to the side its last merge happened to name."""

    def scenario(self) -> Tuple[List[MergeRecord], Dict[str, str], str, str, str]:
        for first, second, third in itertools.permutations((AAC, AZURE, ANSIBLE)):
            alone = resolve(existing={first: None, second: None, third: None})
            pair = resolve([named(first, second)], carried(alone))
            merged = [e for e in pair.events if e.event_type == MERGE]
            everything = resolve(
                [named(first, second), named(second, third), named(first, third)], carried(pair)
            )
            chained = [e for e in everything.events if e.event_type == MERGE]
            if len(merged) != 1 or len(chained) != 1:
                continue
            if chained[0].retired_enterprise_id != merged[0].surviving_enterprise_id:
                continue
            retired_first, middle = (
                merged[0].retired_enterprise_id,
                chained[0].retired_enterprise_id,
            )
            last = chained[0].surviving_enterprise_id
            # The record whose key minted the middle ID is the one a steward parts
            # from both others; the record of the first retired ID stays.
            leaver = next(n for n in (first, second, third) if mint_enterprise_id(n) == middle)
            others = [n for n in (first, second, third) if n != leaver]
            parted = resolve(
                [named(first, second), named(second, third), named(first, third)],
                carried(everything),
                exclusions=[(leaver, others[0]), (leaver, others[1])],
            )
            records = [
                MergeRecord("e1", retired_first, middle, "run-1", False, True),
                MergeRecord("e2", middle, last, "run-2", True, True),
            ]
            return records, ids(parted), retired_first, middle, last
        raise AssertionError("no ordering of the three records chains two merges")

    def test_without_a_new_merge_the_redirect_ends_at_the_side_that_left(self) -> None:
        records, now, retired_first, middle, _ = self.scenario()
        self.assertIn(middle, now.values())
        self.assertEqual(redirects(records)[retired_first], middle)

    def test_a_split_names_the_ids_to_re_anchor_and_the_redirect_follows_the_record(self) -> None:
        records, now, retired_first, middle, last = self.scenario()
        owner = next(n for n in now if mint_enterprise_id(n) == retired_first)
        self.assertEqual(now[owner], last)
        first, second, third = sorted(now)
        parted = resolve(
            [named(first, second), named(second, third), named(first, third)],
            {n: last for n in now},
            exclusions=[
                (leaver, other)
                for leaver in now
                if mint_enterprise_id(leaver) == middle
                for other in now
                if other != leaver
            ],
        )
        self.assertIn((retired_first, last), [(own, entity) for own, entity, _ in parted.reanchors])
        # What the resolver writes for it: a merge of this run, which is the latest.
        records.append(MergeRecord("e3", retired_first, last, "run-3", False, True))
        self.assertEqual(redirects(records)[retired_first], last)

    def test_only_ids_history_names_as_retired_get_a_merge(self) -> None:
        store = FakeStore()
        resolver = IdentityResolver(
            MagicMock(),
            store,
            "arch",
            CanonicalSchemas(),
            RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY,
            clock=lambda: NOW,
        )
        resolution = Resolution()
        resolution.reanchors = [
            ("ENT-retired", "ENT-a", "EXACT_NATURAL_KEY"),
            ("ENT-never-existed", "ENT-a", "EXACT_NATURAL_KEY"),
        ]
        resolver._client = MagicMock()
        resolver._client.execute.return_value = [["ENT-retired"]]
        resolver._reanchor(resolver.tables(), "batch", resolution)
        self.assertEqual(
            [
                (e.event_type, e.retired_enterprise_id, e.surviving_enterprise_id)
                for e in resolution.events
            ],
            [(MERGE, "ENT-retired", "ENT-a")],
        )
        statement = resolver._client.execute.call_args.args[0]
        self.assertEqual(statement, REANCHOR_RETIRED)
        self.assertIn("NOT IN (SELECT enterprise_entity_id FROM IDENTIFIER(:xref))", statement)
        # Nothing to re-anchor: nothing is asked.
        resolver._client.execute.reset_mock()
        resolver._reanchor(resolver.tables(), "batch", Resolution())
        resolver._client.execute.assert_not_called()


class TestIdentityResolver(unittest.TestCase):
    def make(
        self, warehouse: FakeWarehouse, rules: Optional[Mapping[str, Mapping[str, Any]]] = None
    ) -> IdentityResolver:
        self.store = FakeStore()
        resolver = IdentityResolver(
            MagicMock(),
            self.store,
            "arch",
            CanonicalSchemas(),
            rules or RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY,
            clock=lambda: NOW,
        )
        resolver._client = warehouse  # type: ignore[assignment]
        resolver._audit = MagicMock()
        return resolver

    def written(self, name: str) -> List[Dict[str, Any]]:
        return self.store.written[(f"canonical-identity-{RUN}", name)]

    def test_tables_are_created_with_change_data_feed_on_the_canonical_ones(self):
        warehouse = FakeWarehouse()
        self.make(warehouse).resolve(RUN)
        created = {p["table"]: s for s, p in warehouse.calls if s.startswith("CREATE TABLE")}
        self.assertIn(CREATE_XREF, created.values())
        self.assertIn("delta.enableChangeDataFeed", CREATE_XREF)
        self.assertIn("delta.enableChangeDataFeed", CREATE_HISTORY)
        self.assertNotIn("delta.enableChangeDataFeed", CREATE_CANDIDATES)
        self.assertEqual(created["`arch`.`03_silver_canonical`.`entity_xref`"], CREATE_XREF)
        self.assertIn("`arch`.`02b_silver_identity`.`entity_match_exclusions`", created)
        self.assertIn("`arch`.`02_silver_cleansed`.`azure_clean`", created)
        self.assertNotIn("delta.enableChangeDataFeed", CREATE_SCOPE)
        # The six identity tables, the batch watermark log, and every source's cleansed table.
        self.assertTrue(SOURCE_TABLE_TOKENS)
        cleansed = {f"`arch`.`02_silver_cleansed`.`{t.lower()}_clean`" for t in SOURCE_TABLE_TOKENS}
        self.assertEqual(set(created) - cleansed, OWN_TABLES)
        self.assertLess(cleansed, set(created))
        names = [p["table"] for s, p in warehouse.calls if s.startswith("CREATE TABLE")]
        self.assertEqual(len(names), len(created))

    def test_the_candidates_of_runs_older_than_the_retention_are_removed(self):
        # Each run wrote its own and none was ever removed, the pending ones of a
        # run that stopped among them.
        warehouse = FakeWarehouse([natural(AAC, AZURE)], existing={AAC: None, AZURE: None})
        self.make(warehouse).resolve(RUN)
        statement, params = warehouse.calls[-1]
        self.assertEqual(statement, CANDIDATES_RETENTION)
        self.assertEqual(params["table"], "`arch`.`02b_silver_identity`.`entity_match_candidates`")
        cutoff = (NOW - timedelta(days=35)).strftime("%Y%m%dT%H%M%SZ")
        self.assertEqual(params["cutoff"], cutoff)
        self.assertLess(cutoff, RUN)

    def test_the_records_to_resolve_are_written_once_and_paged_from_one_table(self):
        # Each page re-ran a union over every cleansed table.
        warehouse = FakeWarehouse([natural(AAC, AZURE)], existing={AAC: None, AZURE: None})
        self.make(warehouse).resolve(RUN)
        statements = [s for s, _ in warehouse.calls]
        self.assertEqual(statements.count(SCOPE_REFRESH), 1)
        first_page = statements.index(RESOLVED_PAGE)
        self.assertLess(statements.index(SCOPE_REFRESH), first_page)
        self.assertEqual(re.findall(r"IDENTIFIER\(:(\w+)\)", RESOLVED_PAGE), ["scope"])
        self.assertIn("IDENTIFIER(:clean_azure)", SCOPE_REFRESH)
        scope = dict(warehouse.calls)[SCOPE_REFRESH]["scope"]
        self.assertEqual(scope, "`arch`.`02b_silver_identity`.`entity_match_scope`")

    def test_the_crosswalk_and_history_must_keep_their_change_feed(self):
        warehouse = FakeWarehouse()
        self.make(warehouse).resolve(RUN)
        checked = [p["table"] for s, p in warehouse.calls if s == CHANGE_DATA_FEED_CHECK]
        self.assertEqual(
            checked,
            [
                "`arch`.`03_silver_canonical`.`entity_xref`",
                "`arch`.`03_silver_canonical`.`entity_merge_history`",
            ],
        )
        bare = FakeWarehouse()
        bare.execute = MagicMock(return_value=[])  # type: ignore[method-assign]
        result = self.make(bare).resolve(RUN)
        self.assertEqual(result.failed_stage, "setup")

    def test_rule_switches_follow_the_match_registry(self):
        warehouse = FakeWarehouse()
        self.make(warehouse).resolve(RUN)
        params = next(p for s, p in warehouse.calls if s == KEYS_REFRESH)
        self.assertEqual(
            {rule: params[rule_switch(rule)] for rule in PRIORITIES},
            {
                "EXACT_NATURAL_KEY": "on",
                "EXACT_CPE": "off",
                "EXACT_CLEANSED_NAME_TYPE": "on",
                "CROSS_WORKSPACE_LINK": "off",
                "FUZZY_NAME_REGION": "off",
            },
        )
        rules = {r: dict(s) for r, s in RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY.items()}
        rules["FUZZY_NAME_REGION"]["enabled"] = True
        warehouse = FakeWarehouse()
        self.make(warehouse, rules).resolve(RUN)
        params = next(p for s, p in warehouse.calls if s == KEYS_REFRESH)
        self.assertEqual(params[rule_switch("FUZZY_NAME_REGION")], "on")

    def test_exclusions_are_filtered_in_either_direction_before_clustering(self):
        self.assertIn("least(node_id_a, node_id_b) AS node_id_a", CANDIDATES_REFRESH)
        self.assertIn("greatest(node_id_a, node_id_b) AS node_id_b", CANDIDATES_REFRESH)
        self.assertIn("ELSE 'EXCLUDED' END AS outcome", CANDIDATES_REFRESH)
        self.assertIn("outcome = 'PENDING'", CANDIDATE_PAGE)
        # Pairs within one source are never candidates.
        self.assertIn("a.source_system <> b.source_system", CANDIDATES_REFRESH)

    def test_a_merge_writes_outcomes_then_history_then_the_crosswalk(self):
        warehouse = FakeWarehouse(
            [natural(AAC, AZURE)],
            existing={AAC: "ENT-b", AZURE: "ENT-a"},
        )
        result = self.make(warehouse).resolve(RUN)
        self.assertTrue(result.ok)
        self.assertEqual((result.merges, result.splits, result.entities), (1, 0, 1))
        writes = [
            s for s in warehouse.statements() if s in (OUTCOMES_MERGE, HISTORY_APPEND, XREF_MERGE)
        ]
        self.assertEqual(writes, [OUTCOMES_MERGE, HISTORY_APPEND, XREF_MERGE])
        self.assertEqual(
            self.written("outcomes"),
            [
                {
                    "node_id_a": AAC,
                    "node_id_b": AZURE,
                    "match_rule": "EXACT_NATURAL_KEY",
                    "outcome": ACCEPTED,
                }
            ],
        )
        event = IdentityEvent(MERGE, "ENT-b", "ENT-a", "EXACT_NATURAL_KEY")
        self.assertEqual(
            self.written("events"),
            [
                {
                    "event_id": event_id(RUN, event),
                    "retired_enterprise_id": "ENT-b",
                    "surviving_enterprise_id": "ENT-a",
                    "event_type": MERGE,
                    "reason_rule": "EXACT_NATURAL_KEY",
                    "run_id": RUN,
                    "event_timestamp": NOW.isoformat(),
                }
            ],
        )
        self.assertEqual(
            [
                (a["source_system"], a["source_record_id"], a["enterprise_entity_id"])
                for a in self.written("assignments")
            ],
            [("ArchitectureAsCode", "aac-db", "ENT-a"), ("Azure", AZURE.split(":", 1)[1], "ENT-a")],
        )
        params = next(p for s, p in warehouse.calls if s == XREF_MERGE)
        self.assertEqual(params["updated_at"], NOW.isoformat())
        self.assertEqual(self.store.removed, [f"canonical-identity-{RUN}"])

    def test_the_crosswalk_merge_updates_ids_rules_and_sightings_and_never_deletes(self):
        for statement in (XREF_MERGE, XREF_MERGE_SINGLETONS):
            with self.subTest(statement=statement[:30]):
                self.assertIn(
                    "UPDATE SET enterprise_entity_id = s.enterprise_entity_id, "
                    "match_rule = s.match_rule, last_seen_batch_id = "
                    "s.last_seen_batch_id, source_updated_at = s.source_updated_at",
                    statement,
                )
                self.assertNotIn("DELETE", statement)
                # A record outside the resolved set keeps its crosswalk ID.
                self.assertIn(
                    "coalesce(a.enterprise_entity_id, x.enterprise_entity_id, ", statement
                )

    def test_a_steward_exclusion_writes_a_split_event(self):
        warehouse = FakeWarehouse(
            exclusions=[(ANSIBLE, AZURE)],
            existing={AZURE: mint_enterprise_id(ANSIBLE), ANSIBLE: mint_enterprise_id(ANSIBLE)},
        )
        result = self.make(warehouse).resolve(RUN)
        self.assertEqual((result.splits, result.minted), (1, 1))
        [event] = self.written("events")
        self.assertEqual(
            (
                event["event_type"],
                event["retired_enterprise_id"],
                event["surviving_enterprise_id"],
                event["reason_rule"],
            ),
            (SPLIT, mint_enterprise_id(ANSIBLE), mint_enterprise_id(AZURE), STEWARD_EXCLUSION),
        )

    def test_a_run_with_nothing_to_resolve_still_maintains_every_record(self):
        warehouse = FakeWarehouse()
        result = self.make(warehouse).resolve(RUN)
        self.assertTrue(result.ok)
        self.assertIn(XREF_MERGE_SINGLETONS, warehouse.statements())
        self.assertNotIn(HISTORY_APPEND, warehouse.statements())

    def test_a_minted_id_held_outside_the_set_is_minted_again(self):
        warehouse = FakeWarehouse(
            [natural(AAC, AZURE)],
            existing={AAC: None, AZURE: None},
            collisions=[[mint_enterprise_id(AAC)]],
        )
        resolver = self.make(warehouse)
        resolver.resolve(RUN)
        self.assertEqual(
            {a["enterprise_entity_id"] for a in self.written("assignments")},
            {mint_enterprise_id(AAC, 1)},
        )
        as_mock(resolver._audit.log).assert_any_call(
            "canonical.identity.id_collision",
            run_id=RUN,
            ids=1,
        )

    def test_too_many_candidates_fail_before_any_identity_write(self):
        warehouse = FakeWarehouse(pending=MAX_PENDING_CANDIDATES + 1)
        resolver = self.make(warehouse)
        result = resolver.resolve(RUN)
        self.assertEqual(result.failed_stage, "candidates")
        for statement in (HISTORY_APPEND, XREF_MERGE, XREF_MERGE_SINGLETONS):
            self.assertNotIn(statement, warehouse.statements())
        audit = as_mock(resolver._audit.log)
        audit.assert_any_call(
            "canonical.identity.bound_exceeded",
            run_id=RUN,
            what="pending candidates",
            bound=MAX_PENDING_CANDIDATES,
        )
        audit.assert_called_with(
            "canonical.identity.failure", run_id=RUN, stage="candidates", reason="_BoundExceeded"
        )

    def test_a_failed_crosswalk_merge_is_audited_and_never_raised(self):
        warehouse = FakeWarehouse([natural(AAC, AZURE)], existing={AAC: None, AZURE: None})
        warehouse.fail_on = XREF_MERGE
        resolver = self.make(warehouse)
        result = resolver.resolve(RUN)
        self.assertEqual(result.failed_stage, "write")
        self.assertEqual(self.store.removed, [f"canonical-identity-{RUN}"])

    def test_each_statement_gets_exactly_the_parameters_it_names(self):
        warehouse = FakeWarehouse(
            [natural(AAC, AZURE)], existing={AAC: None, AZURE: None}, exclusions=[(AAC, ANSIBLE)]
        )
        self.make(warehouse).resolve(RUN)
        for statement, params in warehouse.calls:
            with self.subTest(statement=statement[:40]):
                self.assertEqual(set(params), set(_PARAMETER.findall(statement)))

    def test_statements_hold_no_runtime_value(self):
        warehouse = FakeWarehouse([natural(AAC, AZURE)], existing={AAC: None, AZURE: None})
        self.make(warehouse).resolve(RUN)
        for statement, _ in warehouse.calls:
            for value in (RUN, "aac-db", "`arch`", VOLUME, "ENT-"):
                # The ID prefix is vocabulary: these statements mint first IDs.
                if value == "ENT-" and statement in (
                    XREF_MERGE,
                    XREF_MERGE_SINGLETONS,
                    SCOPE_REFRESH,
                ):
                    continue
                self.assertNotIn(value, statement)

    def test_an_invalid_run_or_registry_is_refused(self):
        result = self.make(FakeWarehouse()).resolve("run-1")
        self.assertEqual(result.failed_stage, "validate")
        incomplete = {"SINGLETON": {"priority": 6, "enabled": True}}
        with self.assertRaises(ValidationError):
            self.make(FakeWarehouse(), incomplete)

    def test_link_keys_follow_the_connectors_record_ids(self):
        self.assertTrue(repository_node("acme/api", "api").id.startswith(GITHUB_REPOSITORY_PREFIX))
        self.assertIn(
            f"substr(source_record_id, {len(GITHUB_REPOSITORY_PREFIX) + 1})", KEYS_REFRESH
        )
        # The knowledge base is never matched, and neither is work on the estate.
        self.assertNotIn("clean_iriusrisklibrary", KEYS_REFRESH)
        self.assertNotIn("clean_jira", KEYS_REFRESH)

    def test_event_ids_are_the_same_on_every_attempt(self):
        event = IdentityEvent(MERGE, "ENT-b", "ENT-a", "EXACT_NATURAL_KEY")
        self.assertEqual(event_id(RUN, event), event_id(RUN, event))
        self.assertNotEqual(event_id(RUN, event), event_id("20261120T180000Z-0123abcd", event))

    def test_unused_reexports_removed_and_fuzzy_score_evaluated_once(self) -> None:
        from ardoq_sync.canonical import identity_resolution as mod

        self.assertFalse(hasattr(mod, "CANDIDATE_COLUMNS"))
        self.assertFalse(hasattr(mod, "EXCLUSION_COLUMNS"))
        self.assertEqual(CANDIDATES_REFRESH.count("levenshtein("), 1)

    def test_dead_historical_records_over_max_key_block_never_split_live_entities(self) -> None:
        from typing import cast

        from _fakewarehouse import StatefulWarehouse
        from _fakewarehouse_state import FakeVolume

        from ardoq_sync.canonical.bronze_silver import BronzeSilverIngestor
        from ardoq_sync.store.sql_warehouse import SqlWarehouseClient

        warehouse = StatefulWarehouse()
        volume = FakeVolume()
        warehouse.volume = volume
        schemas = CanonicalSchemas()
        ingestor = BronzeSilverIngestor(
            cast(SqlWarehouseClient, warehouse),
            cast(DatabricksStore, volume),
            "arch",
            schemas,
            clock=lambda: NOW,
        )
        resolver = IdentityResolver(
            cast(SqlWarehouseClient, warehouse),
            cast(DatabricksStore, volume),
            "arch",
            schemas,
            dict(RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY),
            clock=lambda: NOW,
        )
        shared_key = "/subscriptions/s1/resourcegroups/rg/providers/microsoft.sql/servers/shared-db"
        new_key = "/subscriptions/s1/resourcegroups/rg/providers/microsoft.sql/servers/new-db"
        old_run = "20261001T000000Z-00000001"
        mid_run = "20261110T000000Z-00000002"

        # Seed >105 historical dead records on both natural keys in azure_clean.
        dead_records: List[Dict[str, Any]] = [
            {
                "id": f"az-dead-{i:03d}",
                "name": f"dead-{i:03d}",
                "resource_type": "database",
                "extra_fields": {"azure_id": shared_key},
            }
            for i in range(108)
        ] + [
            {
                "id": f"az-dead-new-{i:03d}",
                "name": f"dead-new-{i:03d}",
                "resource_type": "database",
                "extra_fields": {"azure_id": new_key},
            }
            for i in range(108)
        ]
        self.assertTrue(ingestor.ingest("Azure", old_run, dead_records).ok)

        # Mid run: live merged pair on shared_key (dead records are absent from mid_run).
        self.assertTrue(
            ingestor.ingest(
                "Azure",
                mid_run,
                [
                    {
                        "id": "az-live",
                        "name": "Orders SQL",
                        "resource_type": "database",
                        "extra_fields": {"azure_id": shared_key},
                    }
                ],
            ).ok
        )
        self.assertTrue(
            ingestor.ingest(
                "ArchitectureAsCode",
                mid_run,
                [
                    {
                        "id": "aac-live",
                        "name": "Orders DB",
                        "resource_type": "service",
                        "runtime": {"provider": "azure", "resourceId": shared_key},
                    }
                ],
            ).ok
        )
        r_mid = resolver.resolve(mid_run)
        self.assertTrue(r_mid.ok)
        self.assertEqual(r_mid.splits, 0)
        xref_table = f"`arch`.`{schemas.silver_canonical}`.`entity_xref`"
        by_rec = {
            (r["source_system"], r["source_record_id"]): r["enterprise_entity_id"]
            for r in warehouse.tables[xref_table]
        }
        merged_id = by_rec[("Azure", "az-live")]
        self.assertEqual(merged_id, by_rec[("ArchitectureAsCode", "aac-live")])

        # Current run: keep live pair AND add a brand-new pair on new_key (also with 108 dead rows).
        self.assertTrue(
            ingestor.ingest(
                "Azure",
                RUN,
                [
                    {
                        "id": "az-live",
                        "name": "Orders SQL",
                        "resource_type": "database",
                        "extra_fields": {"azure_id": shared_key},
                    },
                    {
                        "id": "az-new",
                        "name": "Billing SQL",
                        "resource_type": "database",
                        "extra_fields": {"azure_id": new_key},
                    },
                ],
            ).ok
        )
        self.assertTrue(
            ingestor.ingest(
                "ArchitectureAsCode",
                RUN,
                [
                    {
                        "id": "aac-live",
                        "name": "Orders DB",
                        "resource_type": "service",
                        "runtime": {"provider": "azure", "resourceId": shared_key},
                    },
                    {
                        "id": "aac-new",
                        "name": "Billing DB",
                        "resource_type": "service",
                        "runtime": {"provider": "azure", "resourceId": new_key},
                    },
                ],
            ).ok
        )
        r_now = resolver.resolve(RUN)
        self.assertTrue(r_now.ok)
        self.assertEqual(r_now.splits, 0)
        by_rec_now = {
            (r["source_system"], r["source_record_id"]): r["enterprise_entity_id"]
            for r in warehouse.tables[xref_table]
        }
        self.assertEqual(by_rec_now[("Azure", "az-live")], merged_id)
        self.assertEqual(by_rec_now[("ArchitectureAsCode", "aac-live")], merged_id)
        self.assertEqual(
            by_rec_now[("Azure", "az-new")],
            by_rec_now[("ArchitectureAsCode", "aac-new")],
        )
        history_table = f"`arch`.`{schemas.silver_canonical}`.`entity_merge_history`"
        self.assertEqual(
            [e for e in warehouse.tables[history_table] if e["event_type"] == SPLIT],
            [],
        )


if __name__ == "__main__":
    unittest.main()
