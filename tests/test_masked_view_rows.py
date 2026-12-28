"""What a reader outside the unmasked group is served, executed (ADR 0061).

The three publishers of views (the catalogue, the read model with its evidence
views, and the canonical model's Gold layer) publish masked on the stateful
warehouse, which runs each statement in DuckDB. Every view they publish is then
read as a member of the unmasked group and as anyone else:

- the Gold views over the rows the canonical pipeline wrote, and
- every view over rows that hold a recognisable value in every column: no
  value of a sensitive column is served to a reader outside the group, in that
  column or in another, and a member is served every one.

The table of a view's masked rows is what a copy of the view is made from, so
each view the API serves from a copy has one, whatever its columns.
"""

import json
import re
import unittest
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, cast

from _fakewarehouse import flat_relation_name
from _fakewarehouse_state import FakeVolume
from _masked_warehouse import MaskedWarehouse
from test_integration_canonical_pipeline import DEFAULTS, RUNS, SCHEMAS, batches, exposures

from ardoq_sync.api.core.serving_tables import LAYER_GOLD, served_tables
from ardoq_sync.canonical.data_quality import quarantine_summary_body
from ardoq_sync.canonical.identity_clustering import mint_enterprise_id
from ardoq_sync.canonical.layout import EXECUTION_SYNC
from ardoq_sync.canonical.orchestrator import canonical_orchestrator
from ardoq_sync.canonical.settings import CanonicalSettings
from ardoq_sync.canonical.stored_rows import BEGAN_COLUMN, RUN_COLUMN
from ardoq_sync.canonical.survivorship import SurvivorshipPlan
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.pseudonyms import (
    KIND_COST,
    KIND_EMAIL,
    KIND_ID,
    KIND_IP,
    KIND_NAME,
    KIND_PLAIN,
    KIND_TEXT,
    LIST_SUFFIX,
)
from ardoq_sync.masking.views import (
    MASKED_TABLE_SUFFIX,
    PREPARED_PREFIX,
    ViewMasking,
)
from ardoq_sync.read_surface import TABLE_BACKUPS, TABLE_EVIDENCE
from ardoq_sync.registries import RegistryManager
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.evidence import build_envelope
from ardoq_sync.store.read_model_tables import TABLES
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation, Semantics, UnityCatalogSemantics
from ardoq_sync.sync.read_model import ReadModelPublisher
from ardoq_sync.sync.unity_catalog import UnityCatalogPublisher
from ardoq_sync.utils.json_types import is_json_object

CATALOG = "arch"
READ_SCHEMA = "read_model"
SEED_SCHEMA = "seeded"
MASKING = ViewMasking("masking-scope", "masking-key", "data-stewards")
KNOWN = load_classification()
HOST = "esx-prod-07.corp.example"
PERSON = "Jane Q. Doe"
EMAIL = "jane.doe@corp.example"
ADDRESS = "192.168.44.17"
ACCOUNT = "123456789012"
TENANT = "4f2c1d9e-8a7b-4c6d-9e0f-1a2b3c4d5e6f"
COST = 98765


def masked_table(view: str) -> str:
    return f"{view[:-1]}{MASKED_TABLE_SUFFIX}`"


def published(
    more: Optional[Mapping[str, Sequence[object]]] = None,
    finops: Optional[Mapping[str, Sequence[object]]] = None,
) -> MaskedWarehouse:
    """A warehouse on which every publisher of views has published masked. The
    canonical pipeline is given ``more`` records of a source beside its own,
    and the cost rows of ``finops``, by source."""
    warehouse, volume = MaskedWarehouse(SurvivorshipPlan(DEFAULTS)), FakeVolume()
    warehouse.volume = volume
    client, store = cast(SqlWarehouseClient, warehouse), cast(DatabricksStore, volume)
    settings = CanonicalSettings(
        host="https://adb-1.2.azuredatabricks.net",
        warehouse_id="warehouse",
        catalog=CATALOG,
        schemas=SCHEMAS,
        execution=EXECUTION_SYNC,
        pipeline_id=None,
        survivorship_registry=dict(DEFAULTS),
        match_registry=dict(RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY),
        dbfs_base_path=volume.dbfs_base_path,
        view_masking=MASKING,
    )
    orchestrator = canonical_orchestrator(settings, store, client)
    for run in (1, 2):
        staged: Dict[str, List[object]] = {k: list(v) for k, v in batches(run).items()}
        for source, records in (more or {}).items():
            staged.setdefault(source, []).extend(records)
        costs = {source: list(rows) for source, rows in (finops or {}).items()}
        outcome = orchestrator.publish(RUNS[run][0], staged, exposures(), costs or None)
        assert outcome.ok, outcome
    read_model = ReadModelPublisher(
        client,
        store,
        f"{CATALOG}.{READ_SCHEMA}",
        masking=MASKING,
        pseudonymizer=warehouse.pseudonyms,
    )
    read_model._ensure_objects()  # pyright: ignore[reportPrivateUsage]
    read_model._ensure_scorecard_objects()  # pyright: ignore[reportPrivateUsage]
    UnityCatalogPublisher(client, store, CATALOG, READ_SCHEMA, masking=MASKING).ensure_objects()
    return warehouse


def seed(column: str, duck_type: str, row: int) -> Tuple[Any, Tuple[str, ...]]:
    """A value for one column of a seeded row, and what of it nobody outside
    the group may read: its own text for a name, the addresses and identifiers
    written into it for free text."""
    kind = KNOWN.column_kind(column)
    single = kind[: -len(LIST_SUFFIX)] if kind.endswith(LIST_SUFFIX) else kind
    plain = kind == KIND_PLAIN
    if duck_type.endswith("[]"):
        if duck_type != "VARCHAR[]":
            return None, ()
        values = [f"{column}-{row}-{HOST}", f"{PERSON} of {column} {row}"]
        return (values, ()) if plain else (values, tuple(values))
    if duck_type == "VARCHAR":
        if plain:
            return f"plain {column} {row}", ()
        if single == KIND_EMAIL:
            value = f"{column}.{row}.{EMAIL}"
            return value, (value,)
        if single == KIND_IP:
            value = f"192.168.{len(column)}.{row + 1}"
            return value, (value,)
        if single == KIND_ID:
            value = f"{TENANT[:-4]}{len(column):02d}{row:02d}"
            return value, (value,)
        if single == KIND_TEXT:
            secrets = (f"{column}.{row}.{EMAIL}", ADDRESS, ACCOUNT, TENANT)
            return (
                f"Owned by {secrets[0]} on {ADDRESS}, account {ACCOUNT}, tenant {TENANT}",
                secrets,
            )
        if single == KIND_COST:
            value = f"{COST + row}.{len(column):02d}"
            return value, (value,)
        value = f"{column}-{row}-{HOST}"
        return value, (value,)
    if duck_type == "BOOLEAN":
        return row % 2 == 0, ()
    if duck_type.startswith(("TIMESTAMP", "DATE")):
        moment = datetime(2026, 11, 1 + row)
        return (moment.date() if duck_type == "DATE" else moment), ()
    if re.match(r"^(TINYINT|SMALLINT|INTEGER|BIGINT|HUGEINT|DOUBLE|FLOAT|DECIMAL)", duck_type):
        if plain:
            return row + 1, ()
        figure = COST + 1000 * row + len(column)
        return figure, (str(figure),)
    # A map or a struct: nothing here seeds one, and none is sensitive.
    assert plain, f"{column} is {duck_type} and sensitive; seed it"
    return None, ()


def cells(value: Any) -> List[str]:
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, (list, tuple)):
        return [cell for item in cast(Sequence[Any], value) for cell in cells(item)]
    if is_json_object(value):
        return [cell for item in value.values() for cell in cells(item)]
    if isinstance(value, (float, Decimal)) and value == int(value):
        return [str(int(value))]
    if isinstance(value, (datetime, date)):
        return []
    return [str(value)]


def text_of(row: Sequence[Any]) -> str:
    return repr(cells(row))


def readable(rows: Sequence[Sequence[Any]]) -> str:
    """Everything a set of rows lets its reader read, as one text."""
    return "\n".join(cell for row in rows for value in row for cell in cells(value))


class MaskedViewRowsTest(unittest.TestCase):
    warehouse: MaskedWarehouse
    views: List[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.warehouse = published()
        cls.views = sorted(cls.warehouse.views)

    def setUp(self) -> None:
        self.warehouse.read_as(True)

    def tearDown(self) -> None:
        self.warehouse.read_as(True)

    def rows(self, relation: str, member: bool) -> List[List[Any]]:
        self.warehouse.read_as(member)
        return self.warehouse.table_rows(relation)

    def columns(self, relation: str) -> List[Tuple[str, str]]:
        described = self.warehouse.described(relation)
        self.assertTrue(described, relation)
        return described

    def test_the_publishers_published_every_view_the_platform_declares(self) -> None:
        names = {view.split("`")[-2] for view in self.views}
        for table in served_tables():
            with self.subTest(view=table.view):
                self.assertIn(table.view, names)
        self.assertGreater(len(self.views), 30)

    def test_every_view_has_the_table_a_copy_of_it_is_made_from(self) -> None:
        # Also a view with no sensitive column: a Lakebase copy of a masked
        # deployment is never made from a view, which answers by who reads it.
        for view in self.views:
            with self.subTest(view=view):
                self.assertIn(masked_table(view), self.warehouse.masked_tables)
        for table in served_tables():
            schema = SCHEMAS.gold if table.layer == LAYER_GOLD else READ_SCHEMA
            # As infra/terraform/lakebase.tf names the source of each copy.
            source = f"{CATALOG}.{schema}.{table.view}{MASKED_TABLE_SUFFIX}"
            quoted = "`" + "`.`".join(source.split(".")) + "`"
            with self.subTest(served=table.view):
                self.assertIn(quoted, self.warehouse.masked_tables)
                held = {name for name, _ in self.columns(quoted)}
                self.assertLessEqual(set(table.primary_key), held)

    def test_no_key_a_synced_table_is_copied_by_is_shown_in_part(self) -> None:
        # A key tells a copy's rows apart, and two identifiers shown by their
        # last four characters may read alike: every key is kept as it is,
        # is a name, or is an identifier of a shape the masked view replaces
        # whole: a digest, or the enterprise entity ID (ADR 0070).
        whole = {"quarantine_summary_id", "enterprise_entity_id"}
        for table in served_tables():
            for column in table.primary_key:
                kind = KNOWN.column_kind(column)
                with self.subTest(view=table.view, column=column):
                    self.assertIn(kind, (KIND_PLAIN, KIND_NAME, KIND_ID))
                    if kind == KIND_ID:
                        self.assertIn(column, whole)
        body = quarantine_summary_body("`cleanse`", "`survivorship`")
        self.assertIn(", 256) AS quarantine_summary_id", body)
        minted = mint_enterprise_id("servicenow:CI0000001")
        self.assertRegex(minted, r"^ENT-[0-9a-f]{16}$")
        self.assertFalse(self.warehouse.pseudonyms.shown_in_part(minted))

    def test_a_view_with_no_sensitive_column_is_not_guarded_and_any_other_is(self) -> None:
        guarded = 0
        for view in self.views:
            names = {name for name, _ in self.columns(view)}
            sensitive = any(
                KNOWN.column_kind(name) != KIND_PLAIN or f"{PREPARED_PREFIX}{name}" in names
                for name in names
            )
            with self.subTest(view=view):
                reads_table = masked_table(view) in self.warehouse.views[view]
                self.assertEqual(reads_table, sensitive)
                self.assertEqual(
                    "is_account_group_member(" in self.warehouse.views[view], sensitive
                )
            guarded += sensitive
        self.assertGreater(guarded, 15)

    def test_the_gold_views_serve_no_sensitive_value_of_the_pipeline_outside_the_group(
        self,
    ) -> None:
        checked = 0
        for view in self.views:
            if f"`{SCHEMAS.gold}`" not in view:
                continue
            columns = self.columns(view)
            real = self.rows(view, member=True)
            served = self.rows(view, member=False)
            self.assertEqual(len(served), len(real), view)
            # The table of a stored view also says which pass each row is of.
            held = [name for name, _ in self.columns(masked_table(view))]
            self.assertEqual(held[: len(columns)], [name for name, _ in columns], view)
            self.assertIn(held[len(columns) :], ([], [RUN_COLUMN, BEGAN_COLUMN]), view)
            copied = [row[: len(columns)] for row in self.rows(masked_table(view), member=True)]
            self.assertEqual(sorted(map(repr, copied)), sorted(map(repr, served)), view)
            shown = readable(served)
            for index, (name, duck_type) in enumerate(columns):
                if KNOWN.column_kind(name) == KIND_PLAIN or duck_type != "VARCHAR":
                    continue
                for row in real:
                    value = row[index]
                    if not value or KNOWN.column_kind(name) == KIND_TEXT:
                        continue
                    checked += 1
                    with self.subTest(view=view, column=name, value=value):
                        self.assertNotIn(str(value), shown)
        self.assertGreater(checked, 30)
        # What the sources of the pipeline reported, by name.
        entities = f"`{CATALOG}`.`{SCHEMAS.gold}`.`vw_canonical_entity_current`"
        inside, outside = (readable(self.rows(entities, member)) for member in (True, False))
        for reported in ("Payments API", "pay.team@example.com"):
            with self.subTest(reported=reported):
                self.assertIn(reported, inside)
                self.assertNotIn(reported, outside)

    def test_no_view_serves_a_seeded_sensitive_value_outside_the_group(self) -> None:
        client = cast(SqlWarehouseClient, self.warehouse)
        sensitive_columns = 0
        for view in self.views:
            columns = self.columns(view)
            name = view.split("`")[-2]
            rows_table = f"`{CATALOG}`.`{SEED_SCHEMA}`.`{name}_rows`"
            seeded: List[List[Any]] = []
            secrets: Dict[str, List[str]] = {}
            for row in range(2):
                values: List[Any] = []
                for column, duck_type in columns:
                    value, secret = seed(column, duck_type, row)
                    values.append(value)
                    secrets.setdefault(column, []).extend(secret)
                seeded.append(values)
            self.warehouse.seed(rows_table, view, seeded)
            relation = Relation(CATALOG, SEED_SCHEMA, name)
            semantics = Semantics("Seeded.", tuple((column, "Seeded.") for column, _ in columns))
            self.warehouse.read_as(True)
            UnityCatalogSemantics(client, MASKING).refresh_view(
                relation,
                f"SELECT * FROM {rows_table}",  # noqa: S608
                semantics,
            )
            # A member is served the rows as they are, every seeded value in them.
            member = self.rows(relation.quoted, member=True)
            self.assertEqual(sorted(map(text_of, member)), sorted(map(text_of, seeded)), view)
            prepared = {
                column[len(PREPARED_PREFIX) :]
                for column, _ in columns
                if column.startswith(PREPARED_PREFIX)
            }
            for reads in (relation.quoted, masked_table(relation.quoted)):
                served = self.rows(reads, member=False)
                self.assertEqual(len(served), len(seeded), reads)
                shown = readable(served)
                for column, values_of in secrets.items():
                    for hidden in values_of:
                        with self.subTest(reads=reads, column=column, hidden=hidden):
                            self.assertNotIn(hidden, shown)
                # What the publisher prepared is served in place of the column,
                # as the prepared column is itself: as it is when it is plain,
                # and masked as its own kind when it is not.
                names = [held for held, _ in columns]
                for column in prepared:
                    at, own = names.index(column), names.index(f"{PREPARED_PREFIX}{column}")
                    plain = KNOWN.column_kind(names[own]) == KIND_PLAIN
                    opening = f"plain {PREPARED_PREFIX}" if plain else "Owned by "
                    for served_row in served:
                        self.assertEqual(served_row[at], served_row[own])
                        self.assertTrue(str(served_row[at]).startswith(opening))
            sensitive_columns += sum(1 for values_of in secrets.values() if values_of)
        # Every kind of column was there to be masked, in a view of its own.
        self.assertGreater(sensitive_columns, 60)

    def test_every_sensitive_column_of_every_view_was_seeded(self) -> None:
        # A sensitive column of a type nothing here can seed would pass unseen.
        for view in self.views:
            for column, duck_type in self.columns(view):
                if KNOWN.column_kind(column) == KIND_PLAIN:
                    continue
                with self.subTest(view=view, column=column):
                    self.assertTrue(seed(column, duck_type, 0)[1], duck_type)

    def test_a_cost_is_scaled_outside_the_group_and_whole_inside_it(self) -> None:
        view = f"`{CATALOG}`.`{SCHEMAS.gold}`.`vw_fact_entity_finops_current`"
        relation = Relation(CATALOG, SEED_SCHEMA, "costs")
        rows_table = f"`{CATALOG}`.`{SEED_SCHEMA}`.`costs_rows`"
        columns = self.columns(view)
        costs = [
            index
            for index, (column, _) in enumerate(columns)
            if KNOWN.column_kind(column) == KIND_COST
        ]
        self.assertTrue(costs)
        row = [seed(column, duck_type, 0)[0] for column, duck_type in columns]
        self.warehouse.seed(rows_table, view, [row])
        UnityCatalogSemantics(cast(SqlWarehouseClient, self.warehouse), MASKING).refresh_view(
            relation,
            f"SELECT * FROM {rows_table}",  # noqa: S608
            Semantics("Seeded.", tuple((column, "Seeded.") for column, _ in columns)),
        )
        (member,) = self.rows(relation.quoted, member=True)
        (served,) = self.rows(relation.quoted, member=False)
        factor = self.warehouse.pseudonyms.cost_factor
        for index in costs:
            with self.subTest(column=columns[index][0]):
                self.assertEqual(float(member[index]), float(row[index]))
                self.assertAlmostEqual(float(served[index]), float(row[index]) * factor, delta=1)
                self.assertNotEqual(float(served[index]), float(row[index]))

    def test_a_broker_s_name_is_served_in_no_column_that_names_a_resource(self) -> None:
        # A view holds no tree, so text masking finds no broker's name, which
        # has no shape of its own: each column of the messaging view that may
        # hold one is masked whole (ADR 0062).
        view = f"`{CATALOG}`.`{SCHEMAS.gold}`.`vw_messaging_current`"
        named = {
            "messaging_parent": ("ns-parent", "ns-parent/eventhubs/orders"),
            "messaging_source": ("ns-source", "ns-source/topics/events"),
            "messaging_delivery_target": ("ns-target", "ns-target/queues/forwarded"),
            "messaging_dead_letter_target": ("ns-dlq", "ns-dlq/queues/failed"),
            "messaging_geo_pairing": ("ns-partner", "pair (Primary; ns-partner)"),
        }
        relation = Relation(CATALOG, SEED_SCHEMA, "messaging")
        rows_table = f"`{CATALOG}`.`{SEED_SCHEMA}`.`messaging_rows`"
        columns = self.columns(view)
        self.assertLessEqual(set(named), {column for column, _ in columns})
        row = [
            named[column][1] if column in named else seed(column, duck_type, 0)[0]
            for column, duck_type in columns
        ]
        self.warehouse.seed(rows_table, view, [row])
        UnityCatalogSemantics(cast(SqlWarehouseClient, self.warehouse), MASKING).refresh_view(
            relation,
            f"SELECT * FROM {rows_table}",  # noqa: S608
            Semantics("Seeded.", tuple((column, "Seeded.") for column, _ in columns)),
        )
        inside = readable(self.rows(relation.quoted, member=True))
        at = {column: index for index, (column, _) in enumerate(columns)}
        for reads in (relation.quoted, masked_table(relation.quoted)):
            (served,) = self.rows(reads, member=False)
            outside = readable([served])
            for column, (broker, value) in named.items():
                with self.subTest(reads=reads, column=column):
                    self.assertIn(broker, inside)
                    self.assertNotIn(broker, outside)
                    # Its pseudonym as a name, the one ``resource_name`` shows.
                    self.assertEqual(served[at[column]], self.warehouse.pseudonyms.name(value))


class QuietVolume(FakeVolume):
    """A volume on which no evidence was written since the last publication."""

    def list_evidence(self, since: Optional[datetime] = None) -> List[str]:
        return []


def backup(backup_id: str) -> Dict[str, Any]:
    return {
        "workspace_key": "applications",
        "backup_id": backup_id,
        "kind": "full",
        "created_at": "2026-11-02T11:00:00+00:00",
        "base_backup_id": None,
        "component_count": 3,
        "reference_count": 2,
    }


class RowsChangedWithoutANewRowTest(unittest.TestCase):
    """A publication that only takes rows away, or only writes to rows already
    there, still changes what its views serve: the table of masked rows, which
    the readers outside the group and the copies read, follows it."""

    def setUp(self) -> None:
        self.warehouse, volume = MaskedWarehouse(), QuietVolume()
        self.warehouse.volume = volume
        self.publisher = ReadModelPublisher(
            cast(SqlWarehouseClient, self.warehouse),
            cast(DatabricksStore, volume),
            f"{CATALOG}.{READ_SCHEMA}",
            masking=MASKING,
            pseudonymizer=self.warehouse.pseudonyms,
        )

    def relation(self, name: str) -> str:
        return f"`{CATALOG}`.`{READ_SCHEMA}`.`{name}`"

    def masked_rows(self, table: str) -> List[List[Any]]:
        self.warehouse.read_as(False)
        return self.warehouse.table_rows(masked_table(self.relation(TABLES[table][1])))

    def test_a_backup_that_retention_removed_leaves_the_masked_rows_too(self) -> None:
        def both(known: Set[str]) -> Tuple[List[Dict[str, Any]], Set[str]]:
            return [backup("first"), backup("second")], {"first", "second"}

        def one_left(known: Set[str]) -> Tuple[List[Dict[str, Any]], Set[str]]:
            return [], {"second"}

        self.assertEqual(self.publisher.publish_backups(both), 2)
        self.assertEqual(
            sorted(row[1] for row in self.masked_rows(TABLE_BACKUPS)), ["first", "second"]
        )
        # Nothing new was published, and one backup is gone from the volume.
        self.assertEqual(self.publisher.publish_backups(one_left), 0)
        self.assertEqual([row[1] for row in self.masked_rows(TABLE_BACKUPS)], ["second"])

    def test_an_earlier_envelope_is_served_masked_once_it_is_given_its_masked_form(self) -> None:
        envelope = build_envelope(
            "ardoq_readiness",
            "ArdoqReadiness",
            {"technologyOwner": PERSON, "checks": []},
            datetime(2026, 11, 2, 11, tzinfo=timezone.utc),
            None,
        )
        self.publisher._ensure_objects()  # pyright: ignore[reportPrivateUsage]
        self.warehouse.add_row(
            self.relation(TABLE_EVIDENCE),
            {
                "evidence_id": "earlier",
                "category": "ardoq_readiness",
                "source": "ArdoqReadiness",
                "created_at": datetime(2026, 11, 2, 11),
                "sha256": envelope["sha256"],
                "signed": False,
                "content": json.dumps(envelope),
                "published_at": datetime(2026, 11, 2, 12),
            },
        )
        # No evidence was written since, so the publication has no new row.
        self.assertEqual(self.publisher.publish_evidence(), 0)
        (served,) = self.masked_rows(TABLE_EVIDENCE)
        content = next(str(value) for value in served if str(value).startswith("{"))
        self.assertNotIn(PERSON, readable([served]))
        self.assertEqual(
            json.loads(content)["content"]["technologyOwner"],
            self.warehouse.pseudonyms.name(PERSON),
        )


def setUpModule() -> None:
    # The flat name the warehouse gives a relation is what the tests read by.
    assert flat_relation_name("`a`.`b`.`c`") == "b__c"


if __name__ == "__main__":
    unittest.main()
