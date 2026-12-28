"""ServiceNow architecture decisions pushed run after run into the stand-in for
Ardoq (ADR 0084): one component for each decision and one Governs reference to
each application, capability and product it governs, nothing sent twice, a
relation taken away, a reference drawn by hand and the flag off."""

import copy
import dataclasses
import unittest
from typing import Any, Dict, List, Optional, Sequence, Tuple

from _servicenow_decision_rows import ARTIFACT, RELATED, decision_rows, related
from _testsupport import FakeFlags, every_gated_flag_on
from test_azure_migrate_runs import Runs
from test_connector_servicenow import INSTANCE, TABLES, field, row, session, table_rows
from test_connector_servicenow_business import BusinessApi

from ardoq_sync.architecture.ardoq_blueprint import build_blueprint
from ardoq_sync.architecture_decisions import (
    DECISION_ATTRIBUTE_FIELDS,
    GOVERNS_REFERENCE_KEY,
    GOVERNS_REFERENCE_NAME,
    PRODUCT_DECISIONS,
    STANDING_FIELDS,
)
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.csdm import ARCHITECTURE_DECISION, ARCHITECTURE_DECISION_TYPE
from ardoq_sync.default_registries import DEFAULT_TYPE_REGISTRY
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.field_model import WorkspaceFields
from ardoq_sync.registries import RegistryManager
from ardoq_sync.setting_parsers import ServiceNowDecisionMarker, ServiceNowDecisionRead
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.tree_references import owned_description, owned_types
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS

FLAG = FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS
READ = ServiceNowDecisionRead(
    ServiceNowDecisionMarker(False, "architectural_category.name", "Architecture Decision")
)
CAPABILITY = "cmdb_ci_business_capability"
SOURCE = "ServiceNow"
GOVERNED = [
    ("Keep orders in PostgreSQL", "Orders"),
    ("Keep orders in PostgreSQL", "PostgreSQL"),
    ("Use one event bus", "Orders"),
]


def with_capability() -> Dict[str, List[Dict[str, Any]]]:
    rows = decision_rows()
    rows[CAPABILITY] = [
        row(sys_id="b1", sys_class_name=field(CAPABILITY, "Business Capability"), name="Lending")
    ]
    rows[RELATED].append(related("e9", "d1", "b1", CAPABILITY))
    return rows


def crowded() -> Dict[str, List[Dict[str, Any]]]:
    """The rows among so many applications that the few decisions are no share of
    the workspace at which the sync withholds a deletion of its own accord."""
    rows = decision_rows()
    rows[TABLES.business_apps] = [
        *rows[TABLES.business_apps],
        *(
            row(
                sys_id=f"zapp{n:02d}",
                sys_class_name=field(TABLES.business_apps, "Business Application"),
                name=f"Application {n:02d}",
            )
            for n in range(40)
        ),
    ]
    return rows


class DecisionRuns(Runs):
    def day(
        self,
        day: int,
        rows: Optional[Dict[str, List[Dict[str, Any]]]] = None,
        how: ServiceNowDecisionRead = READ,
        on: bool = True,
        hidden: Sequence[str] = (),
    ) -> ServiceNowConnector:
        api = BusinessApi(rows or decision_rows())
        api.hidden_ids.update(hidden)
        tables = TABLES._replace(decisions=how, ci_classes=(*TABLES.ci_classes, CAPABILITY))
        flags = FakeFlags(**{FLAG: on})
        source = ServiceNowConnector(session(api), INSTANCE, tables, flags=flags)
        return self.run_once(source, day)

    def governs(self) -> List[Tuple[str, str]]:
        return self.references(GOVERNS_REFERENCE_NAME)

    def held(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """The components and references of the workspace, as they stand."""
        return copy.deepcopy(
            (
                self.server.components_in(self.workspace),
                self.server.references_in(self.workspace),
            )
        )

    def test_a_decision_is_a_component_that_governs_each_thing_once(self) -> None:
        self.day(0, with_capability())
        self.assertLessEqual(
            {"Use one event bus", "Keep orders in PostgreSQL", "Move the web tier"},
            self.names_held(),
        )
        self.assertEqual(self.governs(), sorted([*GOVERNED, ("Use one event bus", "Lending")]))
        self.assertEqual(
            set(self.described(GOVERNS_REFERENCE_NAME)),
            {owned_description(GOVERNS_REFERENCE_NAME, SOURCE)},
        )
        # The server the third one governs has no reference from it, of any type.
        named = {str(c["_id"]): str(c["name"]) for c in self.server.components_in(self.workspace)}
        ends = {
            named[str(r["target"])]
            for r in self.server.references_in(self.workspace)
            if named[str(r["source"])] == "Move the web tier"
        }
        self.assertEqual(ends, set())

    def test_the_same_instance_changes_nothing_a_second_time(self) -> None:
        self.day(0)
        held = self.held()
        first = self.server.batch_requests[-1]
        self.day(1)
        # The sync sends each source's tree again, as it does without the
        # feature: the same tree, which leaves everything as it was.
        self.assertEqual(self.server.batch_requests[-1]["components"], first["components"])
        self.assertEqual(self.held(), held)

    def test_a_value_nothing_carries_any_more_keeps_everything(self) -> None:
        """A category renamed in ServiceNow takes no decision out of Ardoq."""
        self.day(0, crowded())
        marker = ServiceNowDecisionMarker(False, "architectural_category.name", "Decision record")
        for day in (1, 2, 3):
            self.day(day, crowded(), how=ServiceNowDecisionRead(marker))
            self.assertEqual(self.governs(), GOVERNED)
            self.assertIn("Move the web tier", self.names_held())
            self.assertEqual(self.marked(), set())

    def test_a_relation_taken_away_goes_after_two_whole_reads(self) -> None:
        self.day(0)
        held = {str(c["name"]): str(c["_id"]) for c in self.server.components_in(self.workspace)}
        self.server.references["r-drawn"] = {
            "_id": "r-drawn",
            "source": held["Move the web tier"],
            "target": held["Orders"],
            "type": GOVERNS_REFERENCE_NAME,
            "rootWorkspace": self.workspace,
            "targetWorkspace": self.workspace,
            "description": "Drawn by an architect",
            "_version": 1,
        }
        rows = decision_rows()
        rows[RELATED] = [r for r in rows[RELATED] if r["document"]["value"] != "d1"]
        self.day(1, rows)
        self.assertIn(("Use one event bus", "Orders"), self.governs())
        self.day(2, rows)
        self.assertNotIn(("Use one event bus", "Orders"), self.governs())
        self.assertIn(("Move the web tier", "Orders"), self.governs())
        self.assertIn(("Keep orders in PostgreSQL", "Orders"), self.governs())

    def test_a_decision_gone_from_a_whole_read_is_marked(self) -> None:
        """So the runs above keep a decision for the reason they say."""
        self.day(0, crowded())
        rows = crowded()
        rows[ARTIFACT] = [r for r in rows[ARTIFACT] if r["sys_id"]["value"] != "d3"]
        self.day(1, rows)
        self.assertEqual(self.marked(), {"Move the web tier"})

    def test_decisions_that_were_not_read_keep_everything(self) -> None:
        self.day(0, crowded())
        for day in (1, 2, 3):
            self.day(day, crowded(), how=ServiceNowDecisionRead())
            self.assertEqual(self.governs(), GOVERNED)
            self.assertIn("Move the web tier", self.names_held())
            self.assertEqual(self.marked(), set())

    def test_a_decision_the_account_may_no_longer_read_keeps_its_component(self) -> None:
        self.day(0, crowded())
        for day in (1, 2, 3):
            self.day(day, crowded(), hidden=("d3",))
            self.assertEqual(self.governs(), GOVERNED)
            self.assertIn("Move the web tier", self.names_held())
            self.assertEqual(self.marked(), set())

    def test_off_what_is_sent_is_what_a_source_without_the_feature_sends(self) -> None:
        self.day(0, on=False)
        off = (list(self.server.request_log), self.server.components_in(self.workspace))
        self.setUp()
        self.day(0, table_rows(), how=ServiceNowDecisionRead(), on=False)
        self.assertEqual(
            (list(self.server.request_log), self.server.components_in(self.workspace)), off
        )


class TestArdoq(unittest.TestCase):
    """The type, its fields and its reference, and their gate."""

    FIELDS = frozenset(DECISION_ATTRIBUTE_FIELDS.values())

    def settings(self) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes({})
        return EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)

    def owned(self, settings: EngineSettings) -> set[str]:
        return {settings.attribute_registry[name] for name in settings.attribute_registry_defaults}

    def test_off_the_sync_neither_writes_nor_empties_the_fields(self) -> None:
        full = self.settings()
        self.assertLessEqual(self.FIELDS, self.owned(full))
        off = ardoq_settings(FakeFlags(**{**every_gated_flag_on(), FLAG: False}), full)
        self.assertEqual(self.owned(full) - self.owned(off), set(self.FIELDS))
        on = ardoq_settings(FakeFlags(**{FLAG: True}), full)
        self.assertLessEqual(self.FIELDS, self.owned(on))

    def custom_fields(self, *hidden: str) -> Dict[str, Dict[str, Any]]:
        """What a run sends of each decision to a workspace that has the fields,
        with the rows ``hidden`` held back."""
        rows = decision_rows()
        # As an instance answers of an artifact that names no approved version.
        rows[ARTIFACT][1]["approved_version"] = field("")
        api = BusinessApi(rows)
        api.hidden_ids.update(hidden)
        settings = self.settings()
        source = ServiceNowConnector(
            session(api),
            INSTANCE,
            TABLES._replace(decisions=READ),
            flags=FakeFlags(**{FLAG: True}),
            settings=settings,
        )
        nodes = [
            node
            for node in source.resource_tree_from(source.fetch_data())
            if node.resource_type == ARCHITECTURE_DECISION_TYPE
        ]
        mapper = ArdoqModelMapper(settings)
        mapper.set_workspace_fields(WorkspaceFields({mapper.type_id_for(nodes[0]): self.FIELDS}))
        ops = mapper.build_ops(nodes, "ws-servicenow")
        return {node.name: op["data"]["customFields"] for node, op in zip(nodes, ops, strict=True)}

    def test_a_version_held_back_leaves_in_ardoq_where_a_decision_stands(self) -> None:
        standing = {DECISION_ATTRIBUTE_FIELDS[name] for name in STANDING_FIELDS}
        given = self.custom_fields()["Keep orders in PostgreSQL"]
        self.assertEqual(given["Decision_State"], "Approved")
        self.assertEqual(given["Decision_Newer_State"], "Draft")
        # Of a diagram, and of the decision itself.
        for hidden in ("v9", "v2"):
            with self.subTest(hidden=hidden):
                said = self.custom_fields(hidden)
                self.assertEqual(set(said["Keep orders in PostgreSQL"]) & standing, set())
                self.assertEqual(
                    said["Keep orders in PostgreSQL"],
                    {k: v for k, v in given.items() if k not in standing},
                )
                self.assertEqual(said["Use one event bus"]["Decision_State"], "Approved")
        # Read whole, a decision without a version says so.
        self.assertIsNone(self.custom_fields()["Use one event bus"]["Decision_Newer_State"])

    def test_the_reference_type_is_the_source_s_only_with_the_flag(self) -> None:
        shared = dataclasses.replace(self.settings(), calm_reference_type_uses="Governs")
        off = ardoq_settings(FakeFlags(), shared)
        self.assertIsNone(off.servicenow_decision_reference_type)
        self.assertEqual(owned_types(off, SOURCE), frozenset())
        on = ardoq_settings(FakeFlags(**{FLAG: True}), self.settings())
        self.assertEqual(owned_types(on, SOURCE), frozenset({"Governs"}))
        with self.assertRaises(ConfigurationError) as refused:
            ardoq_settings(FakeFlags(**{FLAG: True}), shared)
        self.assertIn("SERVICENOW_DECISION_REFERENCE_TYPE", str(refused.exception))
        self.assertIn("CALM_REFERENCE_TYPE_USES", str(refused.exception))

    def test_a_reference_has_the_type_the_setting_names(self) -> None:
        settings = dataclasses.replace(
            self.settings(), servicenow_decision_reference_type="Is decided by"
        )
        source = ServiceNowConnector(
            session(BusinessApi(decision_rows())),
            INSTANCE,
            TABLES._replace(decisions=READ),
            flags=FakeFlags(**{FLAG: True}),
            settings=settings,
        )
        tree = source.resource_tree_from(source.fetch_data())
        types = {kind for node in tree for _, kind in node.relationships}
        self.assertEqual(types, {"Is decided by"})
        self.assertEqual(source.read_report().owned_reference_types, ("Is decided by",))

    def test_the_blueprint_holds_the_type_only_with_the_product(self) -> None:
        self.assertEqual(
            {
                name
                for key, name in DEFAULT_TYPE_REGISTRY.items()
                if ARCHITECTURE_DECISION_TYPE in key
            },
            {ARCHITECTURE_DECISION},
        )
        for products, held in (((), False), ((PRODUCT_DECISIONS,), True)):
            with self.subTest(products=products):
                workspace = build_blueprint(products=products)["workspaces"]["servicenow"]
                fields = {entry["name"] for entry in workspace["fields"]}
                self.assertEqual(self.FIELDS <= fields, held)
                self.assertEqual(bool(self.FIELDS & fields), held)
                self.assertEqual(ARCHITECTURE_DECISION in str(workspace["componentTypes"]), held)
                keys = {entry["key"] for entry in workspace["referenceTypes"]}
                self.assertEqual(GOVERNS_REFERENCE_KEY in keys, held)


if __name__ == "__main__":
    unittest.main()
