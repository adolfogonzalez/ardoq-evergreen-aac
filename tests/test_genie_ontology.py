"""The governed metric views and the Genie ontology: every column they read exists in
the relation they read it from, every word names one thing the platform publishes,
and every persona space is a serialized_space Genie accepts."""

import io
import json
import re
import sqlite3
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any, Dict, Iterable, List, Set, Tuple, cast

import yaml
from _fakewarehouse import connect, flat_relation_name, for_duckdb

from ardoq_sync.canonical.ai_governance import VIEW_AI_GOVERNANCE_CURRENT
from ardoq_sync.canonical.application_build_views import (
    APPLICATION_BUILD_DETAIL_VIEWS,
    APPLICATION_BUILD_SHARED_VIEWS,
    APPLICATION_BUILD_VIEWS,
    VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
    VIEW_APPLICATION_COMPONENTS_CURRENT,
    VIEW_APPLICATION_INTERFACES_CURRENT,
    VIEW_APPLICATION_REPOSITORIES_CURRENT,
    VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
)
from ardoq_sync.canonical.application_build_views import (
    VIEW_COLUMNS as APPLICATION_BUILD_VIEW_COLUMNS,
)
from ardoq_sync.canonical.application_build_views import (
    VIEW_SEMANTICS as APPLICATION_BUILD_VIEW_SEMANTICS,
)
from ardoq_sync.canonical.classification import (
    CLASS_RULES,
    PERSON,
    SOFTWARE_SYSTEM,
    TECHNOLOGY_STANDARD,
)
from ardoq_sync.canonical.data_flow_views import (
    DATA_FLOW_SHARED_VIEWS,
    DATA_FLOW_VIEWS,
    VIEW_APPLICATION_DATA_FLOWS_CURRENT,
    VIEW_APPLICATION_FLOW_COVERAGE_CURRENT,
    VIEW_DATA_FLOWS_CURRENT,
    VIEW_PERMITTED_ACCESS_CURRENT,
)
from ardoq_sync.canonical.data_flow_views import VIEW_COLUMNS as DATA_FLOW_VIEW_COLUMNS
from ardoq_sync.canonical.data_flow_views import VIEW_SEMANTICS as DATA_FLOW_VIEW_SEMANTICS
from ardoq_sync.canonical.data_quality import VIEW_DQ_DIMENSIONS
from ardoq_sync.canonical.dq_dimensions import DIMENSION_COLUMNS
from ardoq_sync.canonical.exposure_and_assets import (
    VIEW_IT_ASSET_LIFECYCLE_CURRENT,
    VIEW_VR_EXPOSURE_CURRENT,
)
from ardoq_sync.canonical.finops import VIEW_FINOPS_CURRENT
from ardoq_sync.canonical.genie_metric_views import (
    ACTIVE_EXPLOITATION_STATES,
    METRIC_VIEW_CONFORMANCE,
    METRIC_VIEW_ESTATE_HEALTH,
    METRIC_VIEW_IT_ASSET_LIFECYCLE,
    METRIC_VIEW_RISK_POSTURE,
    METRIC_VIEW_SITE_ROTATION,
    METRIC_VIEW_VR_EXPOSURE,
    METRIC_VIEWS,
    canonical_metric_views,
)
from ardoq_sync.canonical.genie_ontology import (
    C4_SYNONYMS,
    DRIFT_SYNONYMS,
    EXPLOITATION_SYNONYMS,
    MAX_SPACE_TABLES,
    MAX_TEXT_INSTRUCTIONS,
    PERSONAS,
    SERIALIZED_SPACE_VERSION,
    build_genie_ontology_spec,
    entity_class_filters,
    genie_space,
    main,
    metric_view_yaml,
)
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_COLUMNS,
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
    VIEW_SEMANTICS,
)
from ardoq_sync.canonical.hosting_exposure_views import (
    HOSTING_EXPOSURE_DETAIL_VIEWS,
    HOSTING_EXPOSURE_SHARED_VIEWS,
    HOSTING_EXPOSURE_VIEWS,
    VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT,
    VIEW_HOSTING_LINKS_CURRENT,
)
from ardoq_sync.canonical.hosting_exposure_views import (
    VIEW_COLUMNS as HOSTING_EXPOSURE_VIEW_COLUMNS,
)
from ardoq_sync.canonical.hosting_exposure_views import (
    VIEW_SEMANTICS as HOSTING_EXPOSURE_VIEW_SEMANTICS,
)
from ardoq_sync.canonical.impact_coverage_views import (
    IMPACT_COVERAGE_BOARD_VIEWS,
    IMPACT_COVERAGE_VIEWS,
    VIEW_IMPACT_CURRENT,
    VIEW_RECOVERY_OBJECTIVES_CURRENT,
    VIEW_REVIEW_COVERAGE_CURRENT,
)
from ardoq_sync.canonical.impact_coverage_views import (
    VIEW_COLUMNS as IMPACT_COVERAGE_VIEW_COLUMNS,
)
from ardoq_sync.canonical.impact_coverage_views import (
    VIEW_SEMANTICS as IMPACT_COVERAGE_VIEW_SEMANTICS,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.site_rotation import VIEW_SEMANTICS as ROTATION_VIEW_SEMANTICS
from ardoq_sync.canonical.site_rotation_views import VIEW_COMPLIANCE
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.intel.gti import EXPLOITATION_SEVERITY
from ardoq_sync.models import C4Level
from ardoq_sync.read_surface import VIEW_RUN_RESULTS
from ardoq_sync.store.evidence_views import DRIFT_FINDINGS_VIEW
from ardoq_sync.store.read_model_tables import RUN_RESULT_COLUMNS, platform_sync_slo
from ardoq_sync.store.uc_semantics import METRIC_VIEW_VERSION, MetricView
from ardoq_sync.utils.exceptions import ConfigurationError

CATALOG = "arch"
READ_SCHEMA = "inventory"
SCHEMAS = CanonicalSchemas()
HEX_ID = re.compile(r"^[0-9a-f]{32}$")
WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
LITERAL = re.compile(r"'[^']*'")
MEASURE_REF = re.compile(r"MEASURE\((\w+)\)")
RELATIONSHIP_TAG = re.compile(
    r"^--rt=FROM_RELATIONSHIP_TYPE_(MANY_TO_ONE|ONE_TO_MANY|ONE_TO_ONE)--$"
)


def all_metric_views() -> List[MetricView]:
    views = [view for _, view in canonical_metric_views(CATALOG, SCHEMAS)]
    return [*views, platform_sync_slo(CATALOG, READ_SCHEMA)]


def columns_read(view: MetricView) -> Set[str]:
    """Every source column a metric view declares it reads: its filter's and each
    dimension's and measure's."""
    read = set(view.filter_columns)
    for field in view.fields():
        read.update(field.columns)
    return read


def source_columns(view: MetricView) -> Set[str]:
    if view.source.name == VIEW_ENTITY_CURRENT:
        return set(VIEW_COLUMNS[VIEW_ENTITY_CURRENT])
    if view.source.name == VIEW_DQ_DIMENSIONS:
        return set(DIMENSION_COLUMNS)
    if view.source.name in (
        VIEW_FINOPS_CURRENT,
        VIEW_AI_GOVERNANCE_CURRENT,
        VIEW_IT_ASSET_LIFECYCLE_CURRENT,
        VIEW_VR_EXPOSURE_CURRENT,
    ):
        return set(VIEW_COLUMNS[view.source.name])
    if view.source.name == VIEW_COMPLIANCE:
        return {name for name, _ in ROTATION_VIEW_SEMANTICS[VIEW_COMPLIANCE].columns}
    if view.source.name == VIEW_RUN_RESULTS:
        # The view leaves out the table's publish time.
        return {name for name, _ in RUN_RESULT_COLUMNS if name != "published_at"}
    raise AssertionError(f"Unexpected metric view source {view.source.name}")


def space(persona: str) -> Dict[str, Any]:
    return genie_space(persona, CATALOG, SCHEMAS, READ_SCHEMA)


def ids_in(document: Any) -> List[str]:
    """Every ``id`` anywhere in a serialized space."""
    found: List[str] = []
    if isinstance(document, dict):
        mapping = cast(Dict[str, Any], document)
        if "id" in mapping:
            found.append(str(mapping["id"]))
        for value in mapping.values():
            found.extend(ids_in(value))
    elif isinstance(document, list):
        for item in cast(Iterable[Any], document):
            found.extend(ids_in(item))
    return found


METRIC_VIEW_NAMES = frozenset(
    {
        "mv_ai_governance_posture",
        "mv_app_site_rotation_posture",
        "mv_data_quality_six_dimensions",
        "mv_enterprise_risk_posture",
        "mv_estate_and_provenance_health",
        "mv_finops_tbm_posture",
        "mv_it_asset_lifecycle_posture",
        "mv_pattern_and_resiliency_conformance",
        "mv_platform_sync_slo",
        "mv_vr_exposure_posture",
    }
)


CERTIFIED_VIEWS = frozenset(
    {
        "v_environments",
        "v_evidence_ardoq_readiness",
        "v_evidence_data_quality",
        "v_evidence_drift_findings",
        "v_evidence_policy_violations",
        "v_evidence_site_rotations",
        "v_evidence_threat_exposures",
        "v_sync_run_results",
        "vw_app_site_rotation_compliance",
        "vw_application_build_coverage_current",
        "vw_application_components_current",
        "vw_application_data_flows_current",
        "vw_application_hosting_exposure_current",
        "vw_application_flow_coverage_current",
        "vw_application_interfaces_current",
        "vw_application_recovery_objectives_current",
        "vw_application_repositories_current",
        "vw_application_review_coverage_current",
        "vw_application_technologies_current",
        "vw_canonical_entity_current",
        "vw_data_quality_dimension_scores",
        "vw_data_quality_entity_scorecard",
        "vw_data_quality_exceptions",
        "vw_data_quality_quarantine_summary",
        "vw_fact_app_active_placement_current",
        "vw_fact_app_site_rotations_current",
        "vw_fact_entity_exposures_current",
        "vw_fact_entity_finops_current",
        "vw_fact_entity_relationships_current",
        "vw_hosting_links_current",
        "vw_impact_current",
        "vw_permitted_access_current",
    }
)


class TestMetricViews(unittest.TestCase):
    def test_no_measure_divides_without_tolerating_a_divisor_of_zero(self) -> None:
        # A SQL warehouse runs in ANSI mode: a rate over a view with no row, or a
        # share of a spend of zero, would fail the whole query (DIVIDE_BY_ZERO).
        rates = 0
        for view in all_metric_views():
            for measure in view.measures:
                with self.subTest(view=view.name, measure=measure.name):
                    self.assertNotRegex(measure.expr, r"\)\s*/")
                rates += measure.expr.startswith("try_divide(")
        self.assertGreater(rates, 5)

    def test_the_governed_views_are_declared(self) -> None:
        self.assertEqual(tuple(v.name for v in all_metric_views()), METRIC_VIEWS)
        sources: List[str] = []
        for relation, view in canonical_metric_views(CATALOG, SCHEMAS):
            self.assertEqual(relation.name, view.name)
            self.assertEqual(relation.schema, SCHEMAS.gold)
            sources.append(view.source.name)
        self.assertEqual(
            sources,
            [VIEW_ENTITY_CURRENT] * 3
            + [
                VIEW_DQ_DIMENSIONS,
                VIEW_FINOPS_CURRENT,
                VIEW_AI_GOVERNANCE_CURRENT,
                VIEW_IT_ASSET_LIFECYCLE_CURRENT,
                VIEW_VR_EXPOSURE_CURRENT,
                VIEW_COMPLIANCE,
            ],
        )

    def test_the_asset_view_is_in_four_spaces_and_the_exposure_view_in_two(self) -> None:
        def spaces_of(name: str) -> List[str]:
            return [
                persona
                for persona in PERSONAS
                if any(
                    m["identifier"].endswith(f".{name}")
                    for m in space(persona)["data_sources"]["metric_views"]
                )
            ]

        self.assertEqual(
            spaces_of(METRIC_VIEW_IT_ASSET_LIFECYCLE),
            ["arb", "product_owner", "business_owner", "c_suite"],
        )
        self.assertEqual(spaces_of(METRIC_VIEW_VR_EXPOSURE), ["product_owner", "c_suite"])
        self.assertIn(METRIC_VIEW_IT_ASSET_LIFECYCLE, METRIC_VIEWS)
        self.assertIn(METRIC_VIEW_VR_EXPOSURE, METRIC_VIEWS)

    def test_the_rotation_view_is_governed_and_in_every_space(self) -> None:
        self.assertIn(METRIC_VIEW_SITE_ROTATION, METRIC_VIEWS)
        self.assertEqual(sorted(METRIC_VIEWS), sorted(METRIC_VIEW_NAMES))
        view = dict((v.name, v) for v in all_metric_views())[METRIC_VIEW_SITE_ROTATION]
        self.assertEqual(
            [d.name for d in view.dimensions],
            ["rotation_compliance_status", "application_criticality", "active_site_kind"],
        )
        self.assertEqual(
            {m.name: m.expr for m in view.measures},
            {
                "applications": "COUNT(1)",
                "overdue_applications": (
                    "COUNT(1) FILTER (WHERE rotation_compliance_status = 'OVERDUE')"
                ),
                "compliant_applications": (
                    "COUNT(1) FILTER (WHERE rotation_compliance_status = 'COMPLIANT')"
                ),
                "never_rotated_applications": (
                    "COUNT(1) FILTER (WHERE rotation_compliance_status = 'NEVER_ROTATED')"
                ),
                "average_days_since_last_rotation": "AVG(days_since_last_rotation)",
            },
        )
        for persona in PERSONAS:
            sources = space(persona)["data_sources"]
            with self.subTest(persona=persona):
                self.assertTrue(
                    any(
                        m["identifier"].endswith(f".{METRIC_VIEW_SITE_ROTATION}")
                        for m in sources["metric_views"]
                    )
                )
                self.assertLessEqual(
                    len(sources["tables"]) + len(sources["metric_views"]), MAX_SPACE_TABLES
                )

    def test_every_column_a_view_reads_is_a_column_of_its_source(self) -> None:
        for view in all_metric_views():
            with self.subTest(view=view.name):
                self.assertEqual(sorted(columns_read(view) - source_columns(view)), [])

    def test_each_expression_reads_exactly_the_columns_it_declares(self) -> None:
        for view in all_metric_views():
            known = source_columns(view)
            expressions = [(f.name, f.expr, f.columns) for f in view.fields()]
            expressions.append(("filter", view.filter or "", view.filter_columns))
            for name, expr, declared in expressions:
                with self.subTest(view=view.name, field=name):
                    code = LITERAL.sub("''", expr)
                    read = {w for w in WORD.findall(code) if w in known}
                    self.assertEqual(read, set(declared))

    def test_a_composed_measure_names_the_measures_it_composes(self) -> None:
        for view in all_metric_views():
            for measure in view.measures:
                with self.subTest(view=view.name, measure=measure.name):
                    self.assertEqual(set(MEASURE_REF.findall(measure.expr)), set(measure.measures))

    def test_every_canonical_view_counts_one_row_per_current_entity(self) -> None:
        for view in all_metric_views()[:3]:
            with self.subTest(view=view.name):
                self.assertIn(
                    "enterprise_entity_id = current_enterprise_entity_id", view.filter or ""
                )
        conformance = dict((v.name, v) for v in all_metric_views())[METRIC_VIEW_CONFORMANCE]
        self.assertIn("pattern_id IS NOT NULL", conformance.filter or "")

    def test_the_yaml_is_complete_and_parses(self) -> None:
        for name in METRIC_VIEWS:
            with self.subTest(view=name):
                document = yaml.safe_load(metric_view_yaml(name, CATALOG, SCHEMAS, READ_SCHEMA))
                self.assertEqual(document["version"], METRIC_VIEW_VERSION)
                self.assertTrue(document["comment"])
                self.assertRegex(document["source"], r"^`arch`\.`[0-9a-z_]+`\.`v\w+`$")
                for field in (*document["dimensions"], *document["measures"]):
                    self.assertTrue(field["comment"] and field["display_name"], field["name"])

    def test_active_exploitation_is_the_two_most_severe_states(self) -> None:
        self.assertEqual(ACTIVE_EXPLOITATION_STATES, ("Confirmed", "Wide"))
        risk = dict((v.name, v) for v in all_metric_views())[METRIC_VIEW_RISK_POSTURE]
        exploited = next(m for m in risk.measures if m.name == "exploited_entities")
        self.assertIn("'Confirmed', 'Wide'", exploited.expr)

    def test_estate_health_reads_provenance_by_attribute(self) -> None:
        estate = dict((v.name, v) for v in all_metric_views())[METRIC_VIEW_ESTATE_HEALTH]
        exprs = {d.name: d.expr for d in estate.dimensions}
        self.assertEqual(exprs["owner_provenance"], "_attr_provenance['owner_email']")


class TestVocabulary(unittest.TestCase):
    def test_every_c4_level_has_synonyms(self) -> None:
        self.assertEqual(set(C4_SYNONYMS), {level.value for level in C4Level})

    def test_drift_words_name_the_kinds_the_typed_view_emits(self) -> None:
        kinds = {array.select["drift_kind"].strip("'") for array in DRIFT_FINDINGS_VIEW.arrays}
        self.assertEqual(set(DRIFT_SYNONYMS), kinds)

    def test_exploitation_words_name_every_reported_state(self) -> None:
        self.assertEqual(set(EXPLOITATION_SYNONYMS), set(EXPLOITATION_SEVERITY))

    def test_entity_classes_come_from_the_classification_rules(self) -> None:
        filters = entity_class_filters()
        named = {rule.entity_class for rules in CLASS_RULES.values() for rule in rules}
        self.assertLessEqual(set(filters), named)
        # A declared Context element, or a system Collibra registers.
        self.assertEqual(
            filters[SOFTWARE_SYSTEM],
            f"({VIEW_ENTITY_CURRENT}.c4_level = 'Context' "
            f"AND {VIEW_ENTITY_CURRENT}.csdm_class IS NOT NULL) OR "
            f"({VIEW_ENTITY_CURRENT}.entity_type IN ('collibrasystem'))",
        )
        self.assertIn("'technology standard'", filters[TECHNOLOGY_STANDARD])
        self.assertEqual(list(filters), sorted(filters))

    def test_every_filter_is_valid_sql_over_the_entity_view(self) -> None:
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        columns = ", ".join(VIEW_COLUMNS[VIEW_ENTITY_CURRENT])
        db.execute(f"CREATE TABLE {VIEW_ENTITY_CURRENT} ({columns})")
        db.execute(
            f"INSERT INTO {VIEW_ENTITY_CURRENT} (c4_level, entity_type, csdm_class) "  # noqa: S608
            f"VALUES ('Context', 'system', '{BUSINESS_APPLICATION}'), ('Context', 'person', NULL), "
            # A drawing states the kind of a shape, and its type is the shape's.
            "('Context', 'processblock', NULL), (NULL, 'technology standard', NULL)"
        )
        counts = {
            name: db.execute(
                f"SELECT count(*) FROM {VIEW_ENTITY_CURRENT} WHERE {condition}"  # noqa: S608
            ).fetchone()[0]
            for name, condition in entity_class_filters().items()
        }
        self.assertEqual(counts[SOFTWARE_SYSTEM], 1)
        self.assertEqual(counts[PERSON], 2)
        self.assertEqual(counts[TECHNOLOGY_STANDARD], 1)


class TestGenieSpaces(unittest.TestCase):
    def test_each_space_is_serialized_space_version_2(self) -> None:
        for persona in PERSONAS:
            document = space(persona)
            with self.subTest(persona=persona):
                self.assertEqual(document["version"], SERIALIZED_SPACE_VERSION)
                self.assertEqual(
                    set(document), {"version", "config", "data_sources", "instructions"}
                )
                ids = ids_in(document)
                self.assertTrue(all(HEX_ID.fullmatch(i) for i in ids))
                self.assertEqual(len(ids), len(set(ids)))

    def test_every_list_is_in_the_order_genie_requires(self) -> None:
        for persona in PERSONAS:
            document = space(persona)
            instructions = document["instructions"]
            with self.subTest(persona=persona):
                for items in (
                    document["config"]["sample_questions"],
                    instructions["text_instructions"],
                    instructions["example_question_sqls"],
                    instructions["join_specs"],
                    instructions["sql_snippets"]["measures"],
                    instructions["sql_snippets"]["filters"],
                ):
                    self.assertEqual([i["id"] for i in items], sorted(i["id"] for i in items))
                for kind in ("tables", "metric_views"):
                    names = [t["identifier"] for t in document["data_sources"][kind]]
                    self.assertEqual(names, sorted(names))
                for table in document["data_sources"]["tables"]:
                    columns = [c["column_name"] for c in table["column_configs"]]
                    self.assertEqual(columns, sorted(columns))

    def test_each_space_stays_within_genie_limits(self) -> None:
        for persona in PERSONAS:
            document = space(persona)
            sources = document["data_sources"]
            text = document["instructions"]["text_instructions"]
            with self.subTest(persona=persona):
                self.assertLessEqual(
                    len(sources["tables"]) + len(sources["metric_views"]), MAX_SPACE_TABLES
                )
                self.assertEqual(len(text), 1)
                self.assertLess(
                    sum(len(part) for part in text[0]["content"]), MAX_TEXT_INSTRUCTIONS
                )

    def test_every_source_is_certified(self) -> None:
        spec = build_genie_ontology_spec(CATALOG, SCHEMAS, READ_SCHEMA)
        certified = {o["identifier"]: o["kind"] for o in spec["certifiedObjects"]}
        for persona in PERSONAS:
            sources = space(persona)["data_sources"]
            with self.subTest(persona=persona):
                for table in sources["tables"]:
                    self.assertEqual(certified[table["identifier"]], "view")
                for view in sources["metric_views"]:
                    self.assertEqual(certified[view["identifier"]], "metric_view")

    def test_joins_name_tables_in_the_space_and_carry_one_relationship_tag(self) -> None:
        for persona in PERSONAS:
            document = space(persona)
            tables = {t["identifier"] for t in document["data_sources"]["tables"]}
            for join in document["instructions"]["join_specs"]:
                with self.subTest(persona=persona, join=join["sql"][0]):
                    self.assertIn(join["left"]["identifier"], tables)
                    self.assertIn(join["right"]["identifier"], tables)
                    condition, tag = join["sql"]
                    self.assertRegex(tag, RELATIONSHIP_TAG)
                    self.assertIn(f"`{join['left']['alias']}`.", condition)
                    self.assertIn(f"`{join['right']['alias']}`.", condition)
        product = space("product_owner")["instructions"]["join_specs"]
        # Exposures, both ends of a relationship, and the cost records.
        self.assertEqual(len(product), 4)
        # The board follows a relationship to both of its ends too (ADR 0071),
        # and each view of flows to the entities it names (ADR 0074).
        board = space("arb")["instructions"]["join_specs"]
        followed = [
            (VIEW_RELATIONSHIPS_CURRENT, "source", "source_entity"),
            (VIEW_RELATIONSHIPS_CURRENT, "target", "target_entity"),
            (VIEW_APPLICATION_DATA_FLOWS_CURRENT, "application", "flow_application"),
            (VIEW_APPLICATION_DATA_FLOWS_CURRENT, "counterpart", "flow_counterpart"),
            (VIEW_APPLICATION_FLOW_COVERAGE_CURRENT, "application", "coverage_application"),
            (VIEW_PERMITTED_ACCESS_CURRENT, "from", "permitted_from"),
            (VIEW_PERMITTED_ACCESS_CURRENT, "to", "permitted_to"),
            # And each view of how an application is built (ADR 0075).
            (VIEW_APPLICATION_COMPONENTS_CURRENT, "application", "component_application"),
            (VIEW_APPLICATION_COMPONENTS_CURRENT, "element", "component_element"),
            (VIEW_APPLICATION_COMPONENTS_CURRENT, "parent", "component_parent"),
            (VIEW_APPLICATION_TECHNOLOGIES_CURRENT, "application", "technology_application"),
            (VIEW_APPLICATION_TECHNOLOGIES_CURRENT, "element", "technology_element"),
            (VIEW_APPLICATION_INTERFACES_CURRENT, "application", "interface_application"),
            (VIEW_APPLICATION_INTERFACES_CURRENT, "element", "interface_element"),
            (VIEW_APPLICATION_REPOSITORIES_CURRENT, "application", "repository_application"),
            (VIEW_APPLICATION_REPOSITORIES_CURRENT, "element", "repository_element"),
            (VIEW_APPLICATION_REPOSITORIES_CURRENT, "repository", "repository_entity"),
            (VIEW_APPLICATION_BUILD_COVERAGE_CURRENT, "application", "build_application"),
            # And each view of hosting to the entities it names (ADR 0076).
            (VIEW_HOSTING_LINKS_CURRENT, "from", "link_from"),
            (VIEW_HOSTING_LINKS_CURRENT, "to", "link_to"),
            (VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT, "application", "hosting_application"),
            # And each view of impact and review coverage (ADR 0077).
            (VIEW_IMPACT_CURRENT, "failed", "impact_failed"),
            (VIEW_IMPACT_CURRENT, "affected", "impact_affected"),
            (VIEW_RECOVERY_OBJECTIVES_CURRENT, "application", "recovery_application"),
            (VIEW_RECOVERY_OBJECTIVES_CURRENT, "element", "recovery_element"),
            (VIEW_REVIEW_COVERAGE_CURRENT, "application", "review_application"),
        ]
        self.assertEqual(
            sorted(
                (join["right"]["alias"], join["left"]["alias"], join["sql"][0]) for join in board
            ),
            sorted(
                (
                    alias,
                    view,
                    f"`{view}`.`{end}_enterprise_entity_id` = `{alias}`.`enterprise_entity_id`",
                )
                for view, end, alias in followed
            ),
        )
        # An alias names one end of one view: no two joins share one.
        self.assertEqual(len({join["right"]["alias"] for join in board}), len(followed))
        for join in board:
            self.assertEqual(
                join["left"]["identifier"], f"{CATALOG}.{SCHEMAS.gold}.{join['left']['alias']}"
            )
            self.assertEqual(
                join["right"]["identifier"], f"{CATALOG}.{SCHEMAS.gold}.{VIEW_ENTITY_CURRENT}"
            )

    def test_the_board_reads_the_current_relationships_and_how_to_read_them(self) -> None:
        def holds_the_view(persona: str) -> bool:
            return any(
                table["identifier"].endswith(f".{VIEW_RELATIONSHIPS_CURRENT}")
                for table in space(persona)["data_sources"]["tables"]
            )

        self.assertEqual(
            [persona for persona in PERSONAS if holds_the_view(persona)], ["arb", "product_owner"]
        )
        board = space("arb")
        table = next(
            t
            for t in board["data_sources"]["tables"]
            if t["identifier"].endswith(f".{VIEW_RELATIONSHIPS_CURRENT}")
        )
        self.assertEqual(table["description"], [VIEW_SEMANTICS[VIEW_RELATIONSHIPS_CURRENT].comment])
        self.assertEqual(
            [config["column_name"] for config in table["column_configs"]],
            sorted(VIEW_COLUMNS[VIEW_RELATIONSHIPS_CURRENT]),
        )
        # A plain connection is not to be read as more than it says, and only the
        # board's space is told so: the other spaces are as they were.
        sentence = (
            "A relationship_type of CONNECTS, in any letter case, means connected, nature not "
            "recorded: never report it as a data flow, a dependency or a deployment."
        )
        told = [
            persona
            for persona in PERSONAS
            if sentence in space(persona)["instructions"]["text_instructions"][0]["content"][0]
        ]
        self.assertEqual(told, ["arb"])
        text = board["instructions"]["text_instructions"][0]["content"][0]
        self.assertIn(
            "- What an application is made of, runs on and depends on is in "
            f"{VIEW_RELATIONSHIPS_CURRENT}; name the contributing_sources of each answer. ",
            text,
        )
        self.assertEqual(text.count("\n- What an application is made of"), 1)
        asked = [q["question"][0] for q in board["config"]["sample_questions"]]
        for question in (
            "What is an application made of, and which repositories and resources realise it?",
            "Which applications depend on a given application, and which source says so?",
            "Which relationships of an application are recorded only as connected?",
        ):
            self.assertIn(question, asked)
        self.assertEqual(len(asked), 20)
        grants = build_genie_ontology_spec(CATALOG, SCHEMAS, READ_SCHEMA)["spaces"]["arb"]["grants"]
        self.assertIn(f"{CATALOG}.{SCHEMAS.gold}.{VIEW_RELATIONSHIPS_CURRENT}", grants["select"])
        self.assertEqual(grants["restricted"], [])

    def test_the_board_reads_the_flows_without_an_address_and_how_to_read_them(self) -> None:
        def held(persona: str) -> List[str]:
            return [
                name
                for name in DATA_FLOW_VIEWS
                if any(
                    table["identifier"].endswith(f".{name}")
                    for table in space(persona)["data_sources"]["tables"]
                )
            ]

        # The board alone, and never the view that holds addresses, ports and
        # processes: that one is for the exposure readers.
        self.assertEqual(
            {persona: held(persona) for persona in PERSONAS},
            {
                persona: list(DATA_FLOW_SHARED_VIEWS) if persona == "arb" else []
                for persona in PERSONAS
            },
        )
        self.assertNotIn(VIEW_DATA_FLOWS_CURRENT, DATA_FLOW_SHARED_VIEWS)
        board = space("arb")
        for name in DATA_FLOW_SHARED_VIEWS:
            table = next(
                t for t in board["data_sources"]["tables"] if t["identifier"].endswith(f".{name}")
            )
            self.assertEqual(table["description"], [DATA_FLOW_VIEW_SEMANTICS[name].comment])
            columns = [config["column_name"] for config in table["column_configs"]]
            self.assertEqual(columns, sorted(DATA_FLOW_VIEW_COLUMNS[name]))
            # A count of addresses is no address.
            self.assertFalse(
                {"destination_address", "destination_ports", "source_processes"} & set(columns)
            )
            self.assertFalse([c for c in columns if c.endswith("_processes")])
        text = board["instructions"]["text_instructions"][0]["content"][0]
        for words in (
            "An observed connection never says what data moved or which way",
            "suggested_sensitivity is a suggestion",
            "No row is no answer: read vw_application_flow_coverage_current",
            "vw_permitted_access_current lists grants, never data flows",
            "RECORDED AND SHARED SERVICE OBSERVED neither confirms nor denies a flow",
        ):
            self.assertIn(words, text)
        for persona in PERSONAS:
            if persona != "arb":
                other = space(persona)["instructions"]["text_instructions"][0]["content"][0]
                self.assertNotIn("vw_application_data_flows_current", other)
        asked = [q["question"][0] for q in board["config"]["sample_questions"]]
        for question in (
            "Which applications exchange data with a given application, and how is each known?",
            "Which connections between applications were observed and are recorded nowhere, and "
            "for each application, were its connections looked for?",
            "For which applications were connections never looked for?",
        ):
            self.assertIn(question, asked)
        grants = build_genie_ontology_spec(CATALOG, SCHEMAS, READ_SCHEMA)["spaces"]["arb"]["grants"]
        for name in DATA_FLOW_SHARED_VIEWS:
            self.assertIn(f"{CATALOG}.{SCHEMAS.gold}.{name}", grants["select"])
        self.assertNotIn(f"{CATALOG}.{SCHEMAS.gold}.{VIEW_DATA_FLOWS_CURRENT}", grants["select"])

    def test_the_board_reads_how_an_application_is_built_and_nothing_installed(self) -> None:
        def held(persona: str) -> List[str]:
            return [
                name
                for name in APPLICATION_BUILD_VIEWS
                if any(
                    table["identifier"].endswith(f".{name}")
                    for table in space(persona)["data_sources"]["tables"]
                )
            ]

        # The board alone, and never the view of what is installed on which
        # machine: that one is for the exposure readers (ADR 0075).
        self.assertEqual(
            {persona: held(persona) for persona in PERSONAS},
            {
                persona: list(APPLICATION_BUILD_SHARED_VIEWS) if persona == "arb" else []
                for persona in PERSONAS
            },
        )
        board = space("arb")
        for name in APPLICATION_BUILD_SHARED_VIEWS:
            table = next(
                t for t in board["data_sources"]["tables"] if t["identifier"].endswith(f".{name}")
            )
            self.assertEqual(table["description"], [APPLICATION_BUILD_VIEW_SEMANTICS[name].comment])
            columns = [config["column_name"] for config in table["column_configs"]]
            self.assertEqual(columns, sorted(APPLICATION_BUILD_VIEW_COLUMNS[name]))
        # The rule that a difference is reported and never resolved is in the
        # instruction of the space and in the description of the column.
        instruction = board["instructions"]["text_instructions"][0]["content"][0]
        self.assertIn(
            "What an application is built from is in vw_application_technologies_current. "
            "version_comparison alone says whether a declared and a discovered version "
            "differ: report both, neither is taken for the right one.",
            instruction,
        )
        described = {
            config["column_name"]: config["description"][0]
            for table in board["data_sources"]["tables"]
            if table["identifier"].endswith(f".{VIEW_APPLICATION_TECHNOLOGIES_CURRENT}")
            for config in table["column_configs"]
        }
        self.assertIn("neither row is taken for right", described["version_comparison"])
        self.assertIn("is no version", described["image_tag"])
        asked = [q["question"][0] for q in board["config"]["sample_questions"]]
        for question in (
            "Which technologies is an application built from, and where was each found?",
            "Where does a declared version differ from the one a source discovered?",
            "Which interfaces of an application do not report how a caller authenticates?",
        ):
            self.assertIn(question, asked)
        # Declared only is said of the sources read, and the question says so.
        self.assertTrue(
            any(
                "no discovering source read in the newest run" in question
                and VIEW_APPLICATION_BUILD_COVERAGE_CURRENT in question
                for question in asked
            )
        )
        grants = build_genie_ontology_spec(CATALOG, SCHEMAS, READ_SCHEMA)["spaces"]
        for name in APPLICATION_BUILD_SHARED_VIEWS:
            self.assertIn(f"{CATALOG}.{SCHEMAS.gold}.{name}", grants["arb"]["grants"]["select"])
        for persona in PERSONAS:
            for name in APPLICATION_BUILD_DETAIL_VIEWS:
                held_by = grants[persona]["grants"]
                self.assertNotIn(f"{CATALOG}.{SCHEMAS.gold}.{name}", held_by["select"])
                self.assertNotIn(f"{CATALOG}.{SCHEMAS.gold}.{name}", held_by["restricted"])

    def test_the_board_reads_hosting_and_exposure_without_an_address_or_an_account(self) -> None:
        def held(persona: str) -> List[str]:
            return [
                name
                for name in HOSTING_EXPOSURE_VIEWS
                if any(
                    table["identifier"].endswith(f".{name}")
                    for table in space(persona)["data_sources"]["tables"]
                )
            ]

        # The board alone, and never a view that holds an account, an address,
        # a host name or an identity: those are for the exposure readers.
        self.assertEqual(
            {persona: held(persona) for persona in PERSONAS},
            {
                persona: list(HOSTING_EXPOSURE_SHARED_VIEWS) if persona == "arb" else []
                for persona in PERSONAS
            },
        )
        self.assertFalse(set(HOSTING_EXPOSURE_DETAIL_VIEWS) & set(HOSTING_EXPOSURE_SHARED_VIEWS))
        board = space("arb")
        withheld = {
            "public_address",
            "host_names",
            "source_range",
            "open_ports",
            "exposure_path",
            "entry_points",
            "account_scope",
            "cluster_name",
            "namespace",
            "identity_enterprise_entity_id",
            "privilege_reason",
        }
        for name in HOSTING_EXPOSURE_SHARED_VIEWS:
            table = next(
                t for t in board["data_sources"]["tables"] if t["identifier"].endswith(f".{name}")
            )
            self.assertEqual(table["description"], [HOSTING_EXPOSURE_VIEW_SEMANTICS[name].comment])
            columns = [config["column_name"] for config in table["column_configs"]]
            self.assertEqual(columns, sorted(HOSTING_EXPOSURE_VIEW_COLUMNS[name]))
            self.assertFalse(withheld & set(columns))
        # How to read the three absences is said in the instruction of the space
        # and where Genie reads it with the view.
        instruction = board["instructions"]["text_instructions"][0]["content"][0]
        self.assertIn(
            "None found says every resource was assessed and found closed; Not reported "
            "and Not read say nothing was assessed: never call an application closed on "
            "either.",
            instruction,
        )
        for persona in PERSONAS:
            if persona != "arb":
                other = space(persona)["instructions"]["text_instructions"][0]["content"][0]
                self.assertNotIn(VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT, other)
        summary = next(
            t
            for t in board["data_sources"]["tables"]
            if t["identifier"].endswith(f".{VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT}")
        )
        for words in (
            "None found, Not reported and Not read are three different answers",
            "an application is never called closed because nothing was read",
        ):
            self.assertIn(words, summary["description"][0])
        status = next(
            config["description"][0]
            for config in summary["column_configs"]
            if config["column_name"] == "exposure_status"
        )
        self.assertIn("None found only when every one was assessed and found closed", status)
        asked = [q["question"][0] for q in board["config"]["sample_questions"]]
        for question in (
            "Where does a given application run, and is any of it reachable from the internet?",
            "For which applications was the exposure of a resource never read?",
        ):
            self.assertIn(question, asked)
        grants = build_genie_ontology_spec(CATALOG, SCHEMAS, READ_SCHEMA)["spaces"]["arb"]["grants"]
        for name in HOSTING_EXPOSURE_SHARED_VIEWS:
            self.assertIn(f"{CATALOG}.{SCHEMAS.gold}.{name}", grants["select"])
        for name in HOSTING_EXPOSURE_DETAIL_VIEWS:
            self.assertNotIn(f"{CATALOG}.{SCHEMAS.gold}.{name}", grants["select"])

    def test_the_board_reads_impact_and_what_the_data_answers_of_a_review(self) -> None:
        def held(persona: str) -> List[str]:
            return [
                name
                for name in IMPACT_COVERAGE_VIEWS
                if any(
                    table["identifier"].endswith(f".{name}")
                    for table in space(persona)["data_sources"]["tables"]
                )
            ]

        # The board alone, and the three a question is asked of: a space holds
        # thirty objects and the board's is then full.
        self.assertEqual(
            {persona: held(persona) for persona in PERSONAS},
            {
                persona: list(IMPACT_COVERAGE_BOARD_VIEWS) if persona == "arb" else []
                for persona in PERSONAS
            },
        )
        self.assertEqual(
            IMPACT_COVERAGE_BOARD_VIEWS,
            (VIEW_IMPACT_CURRENT, VIEW_RECOVERY_OBJECTIVES_CURRENT, VIEW_REVIEW_COVERAGE_CURRENT),
        )
        board = space("arb")
        sources = board["data_sources"]
        self.assertEqual(len(sources["tables"]) + len(sources["metric_views"]), MAX_SPACE_TABLES)
        for name in IMPACT_COVERAGE_BOARD_VIEWS:
            table = next(t for t in sources["tables"] if t["identifier"].endswith(f".{name}"))
            self.assertEqual(table["description"], [IMPACT_COVERAGE_VIEW_SEMANTICS[name].comment])
            columns = [config["column_name"] for config in table["column_configs"]]
            self.assertEqual(columns, sorted(IMPACT_COVERAGE_VIEW_COLUMNS[name]))
        instruction = board["instructions"]["text_instructions"][0]["content"][0]
        sentence = (
            "- Impact and review coverage: Not read and Not reported are never None found; "
            "Possibly affected is never Affected."
        )
        self.assertIn(sentence, instruction)
        for persona in PERSONAS:
            if persona != "arb":
                other = space(persona)["instructions"]["text_instructions"][0]["content"][0]
                self.assertNotIn(sentence, other)
        impact = next(
            t for t in sources["tables"] if t["identifier"].endswith(f".{VIEW_IMPACT_CURRENT}")
        )
        certainty = next(
            config["description"][0]
            for config in impact["column_configs"]
            if config["column_name"] == "impact_certainty"
        )
        self.assertIn("Possibly affected", certainty)
        coverage = next(
            t
            for t in sources["tables"]
            if t["identifier"].endswith(f".{VIEW_REVIEW_COVERAGE_CURRENT}")
        )
        status = next(
            config["description"][0]
            for config in coverage["column_configs"]
            if config["column_name"] == "coverage_status"
        )
        for word in ("Answered", "Partly answered", "None found", "Not reported", "Not read"):
            self.assertIn(word, status)
        asked = [q["question"][0] for q in board["config"]["sample_questions"]]
        for question in (
            "What is affected if a given application fails, and how sure is each answer?",
            "Which areas of a review does the data answer for a given application?",
        ):
            self.assertIn(question, asked)
        grants = build_genie_ontology_spec(CATALOG, SCHEMAS, READ_SCHEMA)["spaces"]["arb"]["grants"]
        for name in IMPACT_COVERAGE_BOARD_VIEWS:
            self.assertIn(f"{CATALOG}.{SCHEMAS.gold}.{name}", grants["select"])
        self.assertEqual(grants["restricted"], [])

    def test_snippets_qualify_columns_with_tables_in_the_space(self) -> None:
        for persona in PERSONAS:
            document = space(persona)
            short = {t["identifier"].rsplit(".", 1)[1] for t in document["data_sources"]["tables"]}
            snippets = document["instructions"]["sql_snippets"]
            for item in (*snippets["measures"], *snippets["filters"]):
                with self.subTest(persona=persona, snippet=item["display_name"]):
                    for sql in item["sql"]:
                        qualifiers = set(re.findall(r"\b(\w+)\.\w+", sql))
                        self.assertTrue(qualifiers)
                        self.assertLessEqual(qualifiers, short)

    def test_each_filter_has_one_condition_and_each_word_one_meaning(self) -> None:
        for persona in PERSONAS:
            filters = space(persona)["instructions"]["sql_snippets"]["filters"]
            conditions = [f["sql"][0] for f in filters]
            meaning: Dict[str, str] = {}
            with self.subTest(persona=persona):
                self.assertEqual(len(conditions), len(set(conditions)))
                for item in filters:
                    self.assertTrue(item["synonyms"], item["display_name"])
                    for word in item["synonyms"]:
                        self.assertEqual(
                            meaning.setdefault(word.lower(), item["sql"][0]), item["sql"][0]
                        )

    def test_the_guardrail_measure_counts_active_current_entities_once(self) -> None:
        for persona in PERSONAS:
            measures = space(persona)["instructions"]["sql_snippets"]["measures"]
            guardrail = next(m for m in measures if m["alias"] == "active_entities")
            self.assertIn("COUNT(DISTINCT", guardrail["sql"][0])
            self.assertIn(".current_enterprise_entity_id END", guardrail["sql"][0])

    def test_examples_query_a_measure_of_a_metric_view_in_the_space(self) -> None:
        views = {v.name: v for v in all_metric_views()}
        for persona in PERSONAS:
            document = space(persona)
            in_space = {m["identifier"] for m in document["data_sources"]["metric_views"]}
            for example in document["instructions"]["example_question_sqls"]:
                sql = example["sql"][0]
                if "MEASURE(" not in sql:
                    continue
                with self.subTest(persona=persona, sql=sql):
                    source = re.search(r" FROM (`\w+`\.`\w+`\.`\w+`) ", sql)
                    assert source is not None
                    identifier = source.group(1).replace("`", "")
                    self.assertIn(identifier, in_space)
                    view = views[identifier.rsplit(".", 1)[1]]
                    measure = re.search(r"MEASURE\((\w+)\)", sql)
                    assert measure is not None
                    self.assertIn(measure.group(1), {m.name for m in view.measures})
                    by = sql.split(" ", 2)[1].rstrip(",")
                    self.assertIn(by, {d.name for d in view.dimensions})

    def test_the_other_examples_read_only_views_of_the_space(self) -> None:
        counted = {}
        for persona in PERSONAS:
            document = space(persona)
            in_space = {t["identifier"] for t in document["data_sources"]["tables"]}
            queries = [
                example["sql"][0]
                for example in document["instructions"]["example_question_sqls"]
                if "MEASURE(" not in example["sql"][0]
            ]
            counted[persona] = len(queries)
            for sql in queries:
                with self.subTest(persona=persona, sql=sql):
                    read = re.findall(r"(?:FROM|JOIN) (`\w+`\.`\w+`\.`\w+`)", sql)
                    self.assertTrue(read)
                    self.assertLessEqual({name.replace("`", "") for name in read}, in_space)
                    self.assertNotRegex(sql, r"[{}]")
        self.assertEqual(
            counted, {"arb": 12, "product_owner": 0, "business_owner": 0, "c_suite": 0}
        )

    def test_a_sample_question_with_an_example_is_asked_in_its_words(self) -> None:
        board = space("arb")
        asked = {q["question"][0] for q in board["config"]["sample_questions"]}
        examples = {
            e["question"][0]
            for e in board["instructions"]["example_question_sqls"]
            if "MEASURE(" not in e["sql"][0]
        }
        about_one = {question for question in examples if "APM00042" in question}
        self.assertEqual(len(about_one), 6)
        self.assertLessEqual(examples - about_one, asked)

    def test_shadow_drift_is_told_without_an_element(self) -> None:
        # A live space asked for the elements of shadow drift and answered that
        # there was none, with 260 such findings in the report it had read.
        board = space("arb")
        (sql,) = (
            e["sql"][0]
            for e in board["instructions"]["example_question_sqls"]
            if "shadow drift" in e["question"][0]
        )
        (table,) = (
            t
            for t in board["data_sources"]["tables"]
            if t["identifier"].endswith(".v_evidence_drift_findings")
        )
        described = {c["column_name"]: c["description"][0] for c in table["column_configs"]}
        self.assertIn("Null for a shadow finding", described["element_id"])
        text = board["instructions"]["text_instructions"][0]["content"][0]
        self.assertIn("A shadow finding has no element_id: name its resource.", text)

        def envelope(evidence_id: str, **found: Any) -> Tuple[str, str, str, str, bool, str]:
            content = json.dumps({"content": found})
            return (evidence_id, "architecture_drift", evidence_id, "digest", True, content)

        shadow = {"provider": "aws", "resourceId": "i-1", "name": "web", "resourceType": "vm"}
        phantom = {"elementId": "db", "provider": "aws", "resourceId": "arn:1"}
        connection = connect()
        self.addCleanup(connection.close)
        connection.execute(
            "CREATE TABLE evidence (evidence_id VARCHAR, category VARCHAR, created_at VARCHAR, "
            "sha256 VARCHAR, signed BOOLEAN, content VARCHAR)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?)",
            [
                envelope("2026-12-01", shadow=[{**shadow, "resourceId": "i-old"}]),
                envelope("2026-12-02", shadow=[shadow], phantom=[phantom]),
            ],
        )
        view = f"`{CATALOG}`.`{READ_SCHEMA}`.`v_evidence_drift_findings`"
        connection.execute(
            f'CREATE VIEW "{flat_relation_name(view)}" AS '
            f"{for_duckdb(DRIFT_FINDINGS_VIEW.body('evidence'))}"
        )
        rows = connection.execute(for_duckdb(sql)).fetchall()
        self.assertEqual(
            [row[:6] for row in rows],
            [
                ("phantom", "db", "aws", None, None, "arn:1"),
                ("shadow", None, "aws", "vm", "web", "i-1"),
            ],
        )

    def test_an_answer_without_rows_is_never_told_as_none(self) -> None:
        for persona in PERSONAS:
            text = space(persona)["instructions"]["text_instructions"][0]["content"][0]
            with self.subTest(persona=persona):
                self.assertIn(
                    "- An answer without rows says that the data read holds none, never that "
                    "there is none.",
                    text,
                )
                self.assertIn("An envelope without a finding has no row", text)

    def test_the_drift_vocabulary_is_only_in_spaces_holding_drift_findings(self) -> None:
        for persona in PERSONAS:
            document = space(persona)
            tables = " ".join(t["identifier"] for t in document["data_sources"]["tables"])
            filters = document["instructions"]["sql_snippets"]["filters"]
            has_drift = any(f["display_name"].startswith("Drift ") for f in filters)
            with self.subTest(persona=persona):
                self.assertEqual(has_drift, "v_evidence_drift_findings" in tables)

    def test_each_space_fits_the_payload_limits(self) -> None:
        def strings(value: Any) -> List[str]:
            if isinstance(value, str):
                return [value]
            if isinstance(value, dict):
                return [t for v in cast(Dict[str, Any], value).values() for t in strings(v)]
            if isinstance(value, list):
                return [t for v in cast(Iterable[Any], value) for t in strings(v)]
            return []

        for persona in PERSONAS:
            document = space(persona)
            with self.subTest(persona=persona):
                self.assertLess(len(json.dumps(document).encode("utf-8")), 3_500_000)
                self.assertLessEqual(max(len(t) for t in strings(document)), 25_000)

    def test_an_unknown_persona_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            genie_space("cfo", CATALOG, SCHEMAS, READ_SCHEMA)


class TestOntologySpec(unittest.TestCase):
    def spec(self) -> Dict[str, Any]:
        return build_genie_ontology_spec(CATALOG, SCHEMAS, READ_SCHEMA)

    def test_it_certifies_every_view_and_metric_view_once(self) -> None:
        certified = self.spec()["certifiedObjects"]
        kinds = [o["kind"] for o in certified]
        self.assertEqual(kinds.count("metric_view"), len(METRIC_VIEWS))
        # The read model's views, v_evidence_ardoq_readiness (ADR 0031) and
        # v_evidence_site_rotations among them, and the three rotation views (ADR 0033).
        views = {o["identifier"].rsplit(".", 1)[1] for o in certified if o["kind"] == "view"}
        self.assertEqual(views, CERTIFIED_VIEWS)
        self.assertEqual(kinds.count("view"), len(views))
        identifiers = [o["identifier"] for o in certified]
        self.assertEqual(identifiers, sorted(set(identifiers)))
        self.assertTrue(all(o["description"] for o in certified))

    def test_every_space_carries_every_guardrail(self) -> None:
        spec = self.spec()
        self.assertEqual(list(spec["spaces"]), list(PERSONAS))
        for persona, entry in spec["spaces"].items():
            text = entry["serialized_space"]["instructions"]["text_instructions"][0]["content"][0]
            with self.subTest(persona=persona):
                self.assertTrue(entry["title"] and entry["description"])
                for rule in spec["guardrails"]:
                    self.assertIn(rule, text)

    def test_each_space_states_the_grants_its_readers_need(self) -> None:
        for persona, entry in self.spec()["spaces"].items():
            grants = entry["grants"]
            sources = entry["serialized_space"]["data_sources"]
            identifiers = sorted(s["identifier"] for k in sources.values() for s in k)
            with self.subTest(persona=persona):
                self.assertEqual(grants["select"], identifiers)
                self.assertEqual(grants["useCatalog"], [CATALOG])
                self.assertEqual(
                    grants["useSchema"], sorted({i.rsplit(".", 1)[0] for i in identifiers})
                )
        restricted = {p: e["grants"]["restricted"] for p, e in self.spec()["spaces"].items()}
        self.assertEqual(
            restricted["product_owner"],
            [
                f"{CATALOG}.{SCHEMAS.gold}.vw_fact_entity_exposures_current",
                f"{CATALOG}.{READ_SCHEMA}.v_evidence_threat_exposures",
            ],
        )
        for persona in ("arb", "business_owner", "c_suite"):
            self.assertEqual(restricted[persona], [])

    def test_it_is_deterministic_and_serializable(self) -> None:
        self.assertEqual(json.dumps(self.spec()), json.dumps(self.spec()))

    def test_unsafe_or_clashing_names_are_refused(self) -> None:
        for catalog, read_schema in (("arch`x", READ_SCHEMA), (CATALOG, "inv entory")):
            with self.subTest(catalog=catalog, read_schema=read_schema):
                with self.assertRaises(ValueError):
                    build_genie_ontology_spec(catalog, SCHEMAS, read_schema)
        with self.assertRaises(ConfigurationError):
            build_genie_ontology_spec(CATALOG, SCHEMAS, SCHEMAS.gold)


class TestCommandLine(unittest.TestCase):
    BASE = ["--catalog", CATALOG, "--read-schema", READ_SCHEMA]

    def run_main(self, *args: str) -> str:
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main([*self.BASE, *args]), 0)
        return out.getvalue()

    def test_it_prints_the_specification_by_default(self) -> None:
        self.assertEqual(
            json.loads(self.run_main()),
            json.loads(json.dumps(build_genie_ontology_spec(CATALOG, SCHEMAS, READ_SCHEMA))),
        )

    def test_it_prints_one_persona_space(self) -> None:
        self.assertEqual(json.loads(self.run_main("--persona", "c_suite")), space("c_suite"))

    def test_it_prints_one_metric_view_yaml(self) -> None:
        document = yaml.safe_load(self.run_main("--metric-view", METRIC_VIEW_RISK_POSTURE))
        self.assertEqual(document["version"], METRIC_VIEW_VERSION)

    def test_a_bad_name_or_two_choices_exit_with_usage(self) -> None:
        for args in (
            ["--catalog", "bad name", "--read-schema", READ_SCHEMA],
            [*self.BASE, "--persona", "arb", "--metric-view", METRIC_VIEW_RISK_POSTURE],
        ):
            with self.subTest(args=args), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    main(args)
                self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
