"""Unity Catalog semantics: declarations are checked when made, and comments, keys
and metric views are applied only when their fingerprint changed, without ever
failing the publish they describe."""

import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from unittest import mock

import yaml

from ardoq_sync.store.uc_semantics import (
    COLUMN_COMMENTS_READ,
    CONSTRAINT_NAMES,
    KEYS_PROPERTY,
    KEYS_PROPERTY_READ,
    MAX_COMMENT_LENGTH,
    MAX_SYNONYMS,
    METRIC_VIEW_VERSION,
    PROPERTY_READ,
    SEMANTICS_PROPERTY,
    Dimension,
    ForeignKey,
    Measure,
    MetricView,
    PrimaryKey,
    Relation,
    Semantics,
    UnityCatalogSemantics,
    checked_comment,
    checked_name,
    fingerprint,
    semantics_for,
)
from ardoq_sync.utils.exceptions import APIError

Call = Tuple[str, Optional[Mapping[str, str]]]
RELATION = Relation("arch", "gold", "dim_entity")
IDENTIFIER = "`arch`.`gold`.`dim_entity`"
SEMANTICS = Semantics("Entities.", (("a", "First."), ("b", "Second.")))


def metric_view(**overrides: Any) -> MetricView:
    fields: Dict[str, Any] = {
        "name": "mv_things",
        "comment": "Things.",
        "source": RELATION,
        "dimensions": (Dimension("kind", "kind", "The kind.", "Kind", ("kind",), ("type",)),),
        "measures": (
            Measure("things", "COUNT(1)", "Things counted.", "Things"),
            Measure("big", "COUNT(1) FILTER (WHERE size > 9)", "Big ones.", "Big", ("size",)),
            Measure(
                "big_share",
                "MEASURE(big) / MEASURE(things)",
                "Share of big ones.",
                "Big Share",
                measures=("big", "things"),
            ),
        ),
        "filter": "active",
        "filter_columns": ("active",),
    }
    fields.update(overrides)
    return MetricView(**fields)


class ScriptedClient:
    """Records each statement; ``fail`` names a statement prefix that raises, and
    ``stored`` is the fingerprint the relation reports."""

    def __init__(
        self,
        stored: Optional[str] = None,
        fail: Optional[str] = None,
        constraints: Tuple[str, ...] = (),
        comments: Optional[Mapping[str, str]] = None,
        stored_keys: Optional[str] = None,
        of_a_view: bool = False,
    ) -> None:
        self.of_a_view = of_a_view
        self.calls: List[Call] = []
        self.stored = stored
        self.stored_keys = stored_keys
        self.fail = fail
        self.constraints = constraints
        # The comment each column holds, as the information schema reports it.
        self.comments = dict(comments or {})

    def execute(
        self, statement: str, parameters: Optional[Mapping[str, str]] = None
    ) -> List[List[Any]]:
        self.calls.append((statement, parameters))
        if self.fail and statement.startswith(self.fail):
            raise APIError("warehouse refused")
        if statement == PROPERTY_READ:
            value = self.stored or f"Table does not have property {SEMANTICS_PROPERTY}"
            # A SQL warehouse answers the value alone for a view.
            return [[value]] if self.of_a_view else [[SEMANTICS_PROPERTY, value]]
        if statement == KEYS_PROPERTY_READ:
            value = self.stored_keys or f"Table does not have property {KEYS_PROPERTY}"
            return [[KEYS_PROPERTY, value]]
        if statement == CONSTRAINT_NAMES:
            return [[name] for name in self.constraints]
        if statement == COLUMN_COMMENTS_READ:
            return [[column, text] for column, text in self.comments.items()]
        return []

    def statements(self, predicate: Callable[[str], bool] = lambda _: True) -> List[str]:
        return [s for s, _ in self.calls if predicate(s)]


def semantics(client: ScriptedClient) -> UnityCatalogSemantics:
    return UnityCatalogSemantics(client)  # type: ignore[arg-type]


class TestDeclarations(unittest.TestCase):
    def test_a_comment_must_be_a_safe_literal(self) -> None:
        self.assertEqual(checked_comment("Fine, (really): 100%."), "Fine, (really): 100%.")
        for bad in ("", "it's", "back\\slash", "two\nlines", "x" * (MAX_COMMENT_LENGTH + 1)):
            with self.subTest(text=bad[:20]), self.assertRaises(ValueError):
                checked_comment(bad)

    def test_a_name_part_is_letters_digits_and_underscores(self) -> None:
        self.assertEqual(checked_name("v_sync_runs2"), "v_sync_runs2")
        for bad in ("", "a.b", "a`b", "a b", "a-b", "x" * 256):
            with self.subTest(name=bad[:20]), self.assertRaises(ValueError):
                checked_name(bad)
        with self.assertRaises(ValueError):
            Relation("arch", "gold`; DROP", "t")

    def test_every_column_needs_a_comment(self) -> None:
        with self.assertRaisesRegex(KeyError, "b, c"):
            semantics_for("T.", ["a", "b", "c"], {"a": "A."})
        self.assertEqual(semantics_for("T.", ["a"], {"a": "A."}).columns, (("a", "A."),))

    def test_keys_are_checked_when_declared(self) -> None:
        self.assertEqual(PrimaryKey("t_pk", ("id",)).clause(), "PRIMARY KEY (id) RELY")
        parent = Relation("arch", "silver", "entity")
        self.assertEqual(
            ForeignKey("t_fk", ("entity_id",), parent, ("id",)).clause(),
            "FOREIGN KEY (entity_id) REFERENCES `arch`.`silver`.`entity` (id) NOT ENFORCED NORELY",
        )
        for build in (
            lambda: PrimaryKey("Bad-Name", ("id",)),
            lambda: PrimaryKey("t_pk", ()),
            lambda: PrimaryKey("t_pk", ("id; DROP",)),
            lambda: ForeignKey("t_fk", ("a", "b"), parent, ("id",)),
        ):
            with self.assertRaises(ValueError):
                build()


class TestMetricViewDeclaration(unittest.TestCase):
    def test_yaml_is_the_documented_shape(self) -> None:
        document = yaml.safe_load(metric_view().yaml())
        self.assertEqual(document["version"], METRIC_VIEW_VERSION)
        self.assertEqual(document["source"], RELATION.quoted)
        self.assertEqual(document["filter"], "active")
        self.assertEqual(
            list(document), ["version", "source", "comment", "filter", "dimensions", "measures"]
        )
        self.assertEqual(document["dimensions"][0]["synonyms"], ["type"])
        self.assertNotIn("synonyms", document["measures"][0])
        for field in (*document["dimensions"], *document["measures"]):
            self.assertTrue(field["comment"] and field["display_name"])

    def test_bad_declarations_are_refused(self) -> None:
        things = Measure("things", "COUNT(1)", "Things counted.", "Things")
        cases: Dict[str, Dict[str, Any]] = {
            "duplicate": {"measures": (things, things)},
            "unknown measure": {
                "measures": (Measure("rate", "MEASURE(nope)", "Rate.", "Rate", measures=("nope",)),)
            },
            "synonyms": {
                "measures": (
                    Measure(
                        "things",
                        "COUNT(1)",
                        "Things.",
                        "Things",
                        synonyms=tuple(f"s{i}" for i in range(MAX_SYNONYMS + 1)),
                    ),
                )
            },
            "comment": {"comment": "it's"},
            "field name": {
                "dimensions": (Dimension("a b", "kind", "The kind.", "Kind", ("kind",)),)
            },
        }
        for case, overrides in cases.items():
            with self.subTest(case=case), self.assertRaises(ValueError):
                metric_view(**overrides)

    def test_yaml_may_not_close_the_dollar_quote(self) -> None:
        view = metric_view(filter="name <> '$$'")
        with self.assertRaises(ValueError):
            view.yaml()


class TestRefreshView(unittest.TestCase):
    BODY = "SELECT a, b FROM `arch`.`gold`.`t`"

    def expected(self) -> str:
        return fingerprint("view", self.BODY, SEMANTICS.key())

    def test_an_unchanged_view_costs_one_read(self) -> None:
        client = ScriptedClient(stored=self.expected())
        self.assertFalse(semantics(client).refresh_view(RELATION, self.BODY, SEMANTICS))
        self.assertEqual(client.statements(), [PROPERTY_READ])

    def test_an_unchanged_view_is_known_by_the_one_cell_a_warehouse_answers(self) -> None:
        client = ScriptedClient(stored=self.expected(), of_a_view=True)
        self.assertFalse(semantics(client).refresh_view(RELATION, self.BODY, SEMANTICS))
        self.assertEqual(client.statements(), [PROPERTY_READ])
        # Without the property the one cell is a sentence, and the view is refreshed.
        self.assertTrue(
            semantics(ScriptedClient(of_a_view=True)).refresh_view(RELATION, self.BODY, SEMANTICS)
        )

    def test_what_a_view_is_served_through_is_part_of_what_it_is(self) -> None:
        def served(query: str) -> str:
            return f"SELECT a, b FROM ({query}) r"  # noqa: S608

        client = ScriptedClient(stored=self.expected())
        self.assertTrue(semantics(client).refresh_view(RELATION, self.BODY, SEMANTICS, served))
        self.assertIn(f"ALTER VIEW IDENTIFIER(:view) AS {served(self.BODY)}", client.statements())

    def test_a_view_is_changed_in_place_and_never_replaced(self) -> None:
        # CREATE OR REPLACE VIEW drops the view's grants on a warehouse without COPY *.
        client = ScriptedClient()
        semantics(client).refresh_view(RELATION, self.BODY, SEMANTICS)
        self.assertEqual(client.statements(lambda s: "OR REPLACE" in s), [])
        self.assertEqual(
            client.statements()[:3],
            [
                PROPERTY_READ,
                f"CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) AS {self.BODY}",
                f"ALTER VIEW IDENTIFIER(:view) AS {self.BODY}",
            ],
        )

    def test_only_a_changed_column_comment_is_written(self) -> None:
        client = ScriptedClient(stored="0" * 64, comments={"A": "First.", "b": "Old."})
        self.assertTrue(semantics(client).refresh_view(RELATION, self.BODY, SEMANTICS))
        self.assertEqual(
            client.statements(lambda s: s.startswith("COMMENT ON COLUMN")),
            [f"COMMENT ON COLUMN {RELATION.quoted}.`b` IS 'Second.'"],
        )
        self.assertEqual(
            dict(client.calls)[COLUMN_COMMENTS_READ],
            {
                "columns": "`arch`.`information_schema`.`columns`",
                "schema": "gold",
                "table": "dim_entity",
            },
        )

    def test_comments_that_cannot_be_read_are_all_written(self) -> None:
        client = ScriptedClient(stored="0" * 64, fail="SELECT column_name, comment")
        with self.assertLogs("ardoq_sync.store.uc_semantics.UnityCatalogSemantics", "WARNING"):
            self.assertTrue(semantics(client).refresh_view(RELATION, self.BODY, SEMANTICS))
        self.assertEqual(len(client.statements(lambda s: s.startswith("COMMENT ON COLUMN"))), 2)
        self.assertEqual(len(client.statements(lambda s: "SET TBLPROPERTIES" in s)), 1)

    def test_a_changed_view_is_refreshed_then_described_then_fingerprinted(self) -> None:
        client = ScriptedClient(stored="0" * 64)
        with mock.patch("ardoq_sync.store.uc_semantics.AuditLogger") as audit:
            changed = semantics(client).refresh_view(RELATION, self.BODY, SEMANTICS)
        self.assertTrue(changed)
        self.assertEqual(
            client.statements()[2:],
            [
                f"ALTER VIEW IDENTIFIER(:view) AS {self.BODY}",
                f"COMMENT ON TABLE {RELATION.quoted} IS 'Entities.'",
                COLUMN_COMMENTS_READ,
                f"COMMENT ON COLUMN {RELATION.quoted}.`a` IS 'First.'",
                f"COMMENT ON COLUMN {RELATION.quoted}.`b` IS 'Second.'",
                f"ALTER VIEW IDENTIFIER(:relation) SET TBLPROPERTIES "
                f"('{SEMANTICS_PROPERTY}' = '{self.expected()}')",
            ],
        )
        self.assertEqual(client.calls[-1][1], {"relation": IDENTIFIER})
        audit.return_value.log.assert_called_once_with(
            "unity_catalog.semantics.applied", relation=IDENTIFIER, kind="VIEW"
        )

    def test_a_property_the_warehouse_cannot_report_refreshes_the_view(self) -> None:
        client = ScriptedClient(fail="SHOW TBLPROPERTIES")
        self.assertTrue(semantics(client).refresh_view(RELATION, self.BODY, SEMANTICS))

    def test_a_failed_comment_leaves_the_fingerprint_unset_and_never_raises(self) -> None:
        client = ScriptedClient(fail="COMMENT ON COLUMN")
        with mock.patch("ardoq_sync.store.uc_semantics.AuditLogger") as audit:
            semantics(client).refresh_view(RELATION, self.BODY, SEMANTICS)
        self.assertEqual(client.statements(lambda s: "SET TBLPROPERTIES" in s), [])
        audit.return_value.log.assert_called_once_with(
            "unity_catalog.semantics.failure",
            relation=RELATION.quoted,
            what="comments",
            reason="APIError",
        )

    def test_a_failed_body_refresh_raises(self) -> None:
        client = ScriptedClient(fail="ALTER VIEW IDENTIFIER(:view) AS")
        with self.assertRaises(APIError):
            semantics(client).refresh_view(RELATION, self.BODY, SEMANTICS)


class TestDescribeTable(unittest.TestCase):
    PARENT = Relation("arch", "silver", "canonical_entity")
    KEYS = (
        PrimaryKey("dim_entity_pk", ("a",)),
        ForeignKey("dim_entity_b_fk", ("b",), PARENT, ("enterprise_entity_id",)),
    )

    def test_only_missing_keys_are_added_in_declared_order(self) -> None:
        client = ScriptedClient(constraints=("DIM_ENTITY_PK",))
        self.assertTrue(semantics(client).describe_table(RELATION, SEMANTICS, self.KEYS))
        lookup = next(p for s, p in client.calls if s == CONSTRAINT_NAMES)
        self.assertEqual(
            lookup,
            {
                "constraints": "`arch`.`information_schema`.`table_constraints`",
                "schema": "gold",
                "table": "dim_entity",
            },
        )
        added = client.statements(lambda s: "ADD CONSTRAINT" in s)
        self.assertEqual(
            added,
            [
                "ALTER TABLE IDENTIFIER(:relation) ADD CONSTRAINT dim_entity_b_fk "
                + self.KEYS[1].clause()
            ],
        )
        self.assertTrue(client.statements()[-1].startswith("ALTER TABLE IDENTIFIER(:relation) SET"))

    def test_an_unchanged_table_is_only_read(self) -> None:
        stored = fingerprint(
            "table", SEMANTICS.key(), *(f"{k.name}:{k.clause()}" for k in self.KEYS)
        )
        client = ScriptedClient(stored=stored)
        self.assertFalse(semantics(client).describe_table(RELATION, SEMANTICS, self.KEYS))
        self.assertEqual(client.statements(), [PROPERTY_READ])

    def test_a_changed_key_redescribes_the_table(self) -> None:
        stored = fingerprint("table", SEMANTICS.key(), f"x:{self.KEYS[0].clause()}")
        client = ScriptedClient(
            stored=stored,
            stored_keys=fingerprint("keys", f"x:{self.KEYS[0].clause()}"),
            constraints=("DIM_ENTITY_PK", "OLD_ORPHAN_FK"),
        )
        self.assertTrue(semantics(client).describe_table(RELATION, SEMANTICS, self.KEYS))
        ddl = client.statements(lambda s: "CONSTRAINT" in s and s != CONSTRAINT_NAMES)
        self.assertEqual(
            ddl,
            [
                "ALTER TABLE IDENTIFIER(:relation) DROP CONSTRAINT IF EXISTS old_orphan_fk",
                "ALTER TABLE IDENTIFIER(:relation) DROP CONSTRAINT IF EXISTS dim_entity_pk",
                "ALTER TABLE IDENTIFIER(:relation) ADD CONSTRAINT dim_entity_pk "
                + self.KEYS[0].clause(),
                "ALTER TABLE IDENTIFIER(:relation) ADD CONSTRAINT dim_entity_b_fk "
                + self.KEYS[1].clause(),
            ],
        )

    def test_a_table_without_a_keys_fingerprint_gains_missing_keys_and_loses_none(self) -> None:
        key_clauses = tuple(f"{k.name}:{k.clause()}" for k in self.KEYS)
        stored = fingerprint("table", SEMANTICS.key(), f"x:{self.KEYS[0].clause()}")
        client = ScriptedClient(stored=stored, constraints=("DIM_ENTITY_PK", "SOMEONE_ELSES_FK"))
        self.assertTrue(semantics(client).describe_table(RELATION, SEMANTICS, self.KEYS))
        self.assertEqual(
            client.statements(lambda s: "CONSTRAINT" in s and s != CONSTRAINT_NAMES),
            [
                "ALTER TABLE IDENTIFIER(:relation) ADD CONSTRAINT dim_entity_b_fk "
                + self.KEYS[1].clause()
            ],
        )
        (properties,) = client.statements(lambda s: "SET TBLPROPERTIES" in s)
        self.assertIn(f"'{KEYS_PROPERTY}' = '{fingerprint('keys', *key_clauses)}'", properties)

    def test_a_comment_change_preserves_existing_primary_and_foreign_keys(self) -> None:
        self.assertIn("PRIMARY KEY", CONSTRAINT_NAMES)
        self.assertIn("FOREIGN KEY", CONSTRAINT_NAMES)
        key_clauses = tuple(f"{k.name}:{k.clause()}" for k in self.KEYS)
        old_semantics = Semantics("Older comment.", (("a", "First."), ("b", "Second.")))
        stored = fingerprint("table", old_semantics.key(), *key_clauses)
        stored_keys = fingerprint("keys", *key_clauses)
        client = ScriptedClient(
            stored=stored,
            stored_keys=stored_keys,
            constraints=("DIM_ENTITY_PK", "DIM_ENTITY_B_FK"),
        )
        self.assertTrue(semantics(client).describe_table(RELATION, SEMANTICS, self.KEYS))
        self.assertEqual(client.statements(lambda s: "DROP CONSTRAINT" in s), [])

    def test_a_refused_key_never_raises(self) -> None:
        client = ScriptedClient(fail="ALTER TABLE IDENTIFIER(:relation) ADD CONSTRAINT")
        with mock.patch("ardoq_sync.store.uc_semantics.AuditLogger"):
            described = semantics(client).describe_table(RELATION, SEMANTICS, self.KEYS)
        self.assertFalse(described)
        self.assertEqual(client.statements(lambda s: "SET TBLPROPERTIES" in s), [])


class TestRefreshMetricView(unittest.TestCase):
    def test_a_changed_metric_view_is_altered_with_its_yaml(self) -> None:
        view = metric_view()
        client = ScriptedClient()
        self.assertTrue(semantics(client).refresh_metric_view(RELATION, view))
        body = view.yaml()
        self.assertEqual(
            client.statements(),
            [
                PROPERTY_READ,
                "CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) WITH METRICS LANGUAGE YAML "
                f"AS $$\n{body}$$",
                f"ALTER VIEW IDENTIFIER(:view) AS $$\n{body}$$",
                "ALTER VIEW IDENTIFIER(:relation) SET TBLPROPERTIES "
                f"('{SEMANTICS_PROPERTY}' = '{fingerprint('metric_view', body)}')",
            ],
        )

    def test_an_unchanged_metric_view_is_not_altered(self) -> None:
        view = metric_view()
        client = ScriptedClient(stored=fingerprint("metric_view", view.yaml()))
        self.assertFalse(semantics(client).refresh_metric_view(RELATION, view))
        self.assertEqual(client.statements(), [PROPERTY_READ])

    def test_a_warehouse_without_metric_views_never_fails_the_publish(self) -> None:
        client = ScriptedClient(fail="CREATE VIEW IF NOT EXISTS")
        with mock.patch("ardoq_sync.store.uc_semantics.AuditLogger") as audit:
            refreshed = semantics(client).refresh_metric_view(RELATION, metric_view())
        self.assertFalse(refreshed)
        audit.return_value.log.assert_called_once_with(
            "unity_catalog.semantics.failure",
            relation=RELATION.quoted,
            what="metric view",
            reason="APIError",
        )


if __name__ == "__main__":
    unittest.main()
