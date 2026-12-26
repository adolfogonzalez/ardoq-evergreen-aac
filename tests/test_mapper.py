import json
import unittest
from typing import Any, Dict, Optional, Tuple

from _testsupport import ConfigSandbox, make_node, stored

from ardoq_sync.architecture.network_exposure_catalogue import (
    EXPOSED,
    EXPOSURE_PUBLIC_ADDRESS,
    INTERNET_EXPOSURE,
)
from ardoq_sync.config import Config
from ardoq_sync.data_flows.rules import ACCESS_GRANTS_FIELD, CMDB_CANONICAL_ADDRESS_FIELD
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.mapper import (
    MAX_BATCH_ID_LENGTH,
    MAX_POLICY_VIOLATIONS_TEXT,
    SURVEY_ANSWER_FIELDS,
    ArdoqModelMapper,
    parents_first,
)


class MapperTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-fallback"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.mapper = ArdoqModelMapper()

    def payload(self, node: ResourceNode):
        return stored(self.mapper.build_ops([node], "ws-1")[0]["data"])


class TestTypeResolution(MapperTestCase):
    def setUp(self):
        super().setUp()
        self.mapper.set_metamodel(
            {
                "componentTypes": [
                    {"_id": "ct-1", "name": "Business Application"},
                    {"_id": "ct-2", "name": "Infrastructure CI"},
                ]
            }
        )

    def test_registry_names_resolve_to_metamodel_ids(self):
        Config.TYPE_REGISTRY = {"Source_Type_0": "Business Application"}
        node = make_node(source="Source", resource_type="Type", depth=0)
        self.assertEqual(self.mapper._get_type_id(node), "ct-1")

    def test_the_simple_registry_key_is_a_fallback(self):
        Config.TYPE_REGISTRY = {"Source_0": "Infrastructure CI"}
        node = make_node(source="Source", resource_type="Anything", depth=0)
        self.assertEqual(self.mapper._get_type_id(node), "ct-2")

    def test_the_specific_key_wins_over_the_simple_one(self):
        Config.TYPE_REGISTRY = {
            "Source_Type_0": "Business Application",
            "Source_0": "Infrastructure CI",
        }
        node = make_node(source="Source", resource_type="Type", depth=0)
        self.assertEqual(self.mapper._get_type_id(node), "ct-1")

    def test_a_key_whose_type_the_model_lacks_gives_way_to_the_next_that_resolves(self):
        # A more specific key that names a type the workspace has yet to be
        # given must not send the component to the fallback type.
        Config.TYPE_REGISTRY = {
            "Source_Type_0": "Not In Metamodel",
            "Source_0": "Infrastructure CI",
        }
        node = make_node(source="Source", resource_type="Type", depth=0)
        self.assertEqual(self.mapper._get_type_id(node), "ct-2")
        self.assertEqual(self.mapper._registry_entry(node), ("Source_0", "Infrastructure CI"))
        # With no model to ask, the most specific key is taken as it was.
        unasked = ArdoqModelMapper()
        self.assertEqual(unasked._registry_entry(node), ("Source_Type_0", "Not In Metamodel"))
        self.assertEqual(unasked._registry_entry(make_node(source="Other", depth=3)), ("", None))

    def test_a_type_passed_over_is_named_once_a_build(self):
        Config.TYPE_REGISTRY = {
            "Source_Type_0": "Not In Metamodel",
            "Source_0": "Infrastructure CI",
        }
        nodes = [
            make_node(f"n{n}", f"N{n}", source="Source", resource_type="Type", depth=0)
            for n in range(3)
        ]
        with self.assertLogs("ardoq_sync.sync.mapper", "WARNING") as logs:
            self.mapper.build_ops(nodes, "ws-1")
        said = [line for line in logs.output if "holds no component type" in line]
        self.assertEqual(len(said), 1)
        self.assertIn("'Not In Metamodel'", said[0])
        # A build in which every key resolves says nothing of it.
        Config.TYPE_REGISTRY = {"Source_0": "Infrastructure CI"}
        with self.assertNoLogs("ardoq_sync.sync.mapper", "WARNING"):
            self.mapper.build_ops(nodes, "ws-1")

    def test_unknown_types_fall_back_when_absent_from_the_metamodel(self):
        Config.TYPE_REGISTRY = {"Source_0": "Not In Metamodel"}
        node = make_node(source="Source", depth=0)
        self.assertEqual(self.mapper._get_type_id(node), "ct-fallback")

    def test_dict_shaped_metamodels_are_understood(self):
        mapper = ArdoqModelMapper()
        mapper.set_metamodel({"componentTypes": {"ct-9": {"name": "X"}}})
        Config.TYPE_REGISTRY = {"Source_0": "ct-9"}
        self.assertEqual(mapper._get_type_id(make_node(source="Source", depth=0)), "ct-9")

    def test_registry_names_resolve_in_every_metamodel_shape(self):
        # The object form used to index no names, so a registry that maps to a type
        # name sent every component to the fallback type.
        shapes = {
            "object of type objects": {"ct-9": {"name": "Business Application"}},
            "object of type objects with their own id": {
                "0": {"_id": "ct-9", "name": "Business Application"}
            },
            "object of names": {"ct-9": "Business Application"},
            "list keyed by _id": [{"_id": "ct-9", "name": "Business Application"}],
            "list keyed by typeId": [{"typeId": "ct-9", "name": "Business Application"}],
        }
        Config.TYPE_REGISTRY = {"Source_0": "Business Application"}
        for shape, component_types in shapes.items():
            with self.subTest(shape=shape):
                mapper = ArdoqModelMapper()
                mapper.set_metamodel({"componentTypes": component_types})
                self.assertEqual(mapper._get_type_id(make_node(source="Source", depth=0)), "ct-9")

    def test_without_a_metamodel_no_validation_occurs(self):
        mapper = ArdoqModelMapper()
        Config.TYPE_REGISTRY = {"Source_0": "anything-goes"}
        self.assertEqual(mapper._get_type_id(make_node(source="Source", depth=0)), "anything-goes")

    def test_without_a_model_a_default_type_name_is_not_sent_as_an_id(self):
        # A built-in default names a type; only a model that lists types gives its ID.
        Config.TYPE_REGISTRY = dict(RegistryManager.DEFAULT_TYPE_REGISTRY)
        shape = make_node(source="Lucidchart", resource_type="LucidchartShape", depth=2)
        models: Tuple[Optional[Dict[str, Any]], ...] = (None, {}, {"componentTypes": []})
        for model in models:
            with self.subTest(model=model):
                mapper = ArdoqModelMapper()
                if model is not None:
                    mapper.set_metamodel(model)
                self.assertEqual(mapper._get_type_id(shape), "ct-general")
                with self.assertLogs("ardoq_sync.sync.mapper", "WARNING") as logs:
                    mapper.build_ops([shape], "ws-1")
                self.assertIn("'Diagram Element'", "\n".join(logs.output))
                self.assertIn("ARDOQ_COMPONENT_TYPE_ID", "\n".join(logs.output))

    def test_without_a_model_a_published_entry_is_still_sent_as_given(self):
        # A published value may be an ID, as registries held before the defaults.
        Config.TYPE_REGISTRY = {
            **RegistryManager.DEFAULT_TYPE_REGISTRY,
            "Lucidchart_LucidchartShape": "ct-published",
        }
        shape = make_node(source="Lucidchart", resource_type="LucidchartShape", depth=2)
        self.assertEqual(ArdoqModelMapper()._get_type_id(shape), "ct-published")

    def test_malformed_metamodel_entries_are_ignored(self):
        mapper = ArdoqModelMapper()
        mapper.set_metamodel({"componentTypes": ["not a dict", {"name": "no id"}]})
        self.assertEqual(mapper._name_to_id, {})

    def test_an_empty_metamodel_is_accepted(self):
        mapper = ArdoqModelMapper()
        mapper.set_metamodel({})
        self.assertEqual(mapper._valid_component_types, set())


class TestC4LevelTypes(MapperTestCase):
    """A C4 element's level picks its component type, after its own type and before
    the depth-only key, so registries written before keep their meaning."""

    def setUp(self):
        super().setUp()
        Config.TYPE_REGISTRY = {}

    def node(self) -> ResourceNode:
        return make_node(
            source="ArchitectureAsCode", resource_type="API", depth=1, c4_level="Container"
        )

    def test_lookup_keys_run_from_most_to_least_specific(self):
        self.assertEqual(
            ArdoqModelMapper.type_registry_keys(self.node()),
            [
                "ArchitectureAsCode_API_1",
                "ArchitectureAsCode_Container_1",
                "ArchitectureAsCode_Container",
                "ArchitectureAsCode_1",
                "ArchitectureAsCode_API",
            ],
        )
        self.assertEqual(
            ArdoqModelMapper.type_registry_keys(make_node(source="AWS", resource_type="T")),
            ["AWS_T_0", "AWS_0", "AWS_T"],
        )
        self.assertEqual(
            ArdoqModelMapper.type_registry_keys(make_node(source="AWS", resource_type="")),
            ["AWS__0", "AWS_0"],
        )

    def test_a_type_alone_types_a_node_at_any_depth(self):
        # A drawing's shapes nest as deep as the model allows; no depth key is theirs.
        Config.TYPE_REGISTRY = dict(RegistryManager.DEFAULT_TYPE_REGISTRY)
        mapper = ArdoqModelMapper()
        mapper.set_metamodel(
            {
                "componentTypes": [
                    {"_id": "ct-element", "name": "Diagram Element"},
                    {"_id": "ct-third", "name": "Third Level"},
                    {"_id": "ct-container", "name": "Drawn Container"},
                ]
            }
        )
        for depth in (2, 12, 13, 100):
            for resource_type in ("LucidchartShape", "LucidchartGroup"):
                shape = make_node(source="Lucidchart", resource_type=resource_type, depth=depth)
                with self.subTest(depth=depth, resource_type=resource_type):
                    self.assertEqual(mapper.type_id_for(shape), "ct-element")
        Config.TYPE_REGISTRY = {
            **Config.TYPE_REGISTRY,
            "Lucidchart_3": "Third Level",
            "Lucidchart_Container": "Drawn Container",
        }
        third = make_node(source="Lucidchart", resource_type="LucidchartShape", depth=3)
        self.assertEqual(mapper.type_id_for(third), "ct-third")
        third.c4_level = "Container"
        self.assertEqual(mapper.type_id_for(third), "ct-container")

    def test_each_key_is_used_when_the_more_specific_ones_are_absent(self):
        registry = {
            "ArchitectureAsCode_API_1": "ct-type-depth",
            "ArchitectureAsCode_Container_1": "ct-level-depth",
            "ArchitectureAsCode_Container": "ct-level",
            "ArchitectureAsCode_1": "ct-depth",
        }
        for key in list(registry):
            with self.subTest(winner=key):
                Config.TYPE_REGISTRY = dict(registry)
                self.assertEqual(self.mapper._get_type_id(self.node()), registry[key])
                del registry[key]
        Config.TYPE_REGISTRY = {}
        self.assertEqual(self.mapper._get_type_id(self.node()), "ct-general")

    def test_a_level_key_resolves_through_the_metamodel(self):
        self.mapper.set_metamodel({"componentTypes": [{"_id": "ct-c", "name": "C4 Container"}]})
        Config.TYPE_REGISTRY = {"ArchitectureAsCode_Container": "C4 Container"}
        self.assertEqual(self.mapper._get_type_id(self.node()), "ct-c")

    def test_nodes_without_a_level_ignore_level_keys(self):
        Config.TYPE_REGISTRY = {"AWS_None": "ct-wrong", "AWS_2": "ct-right"}
        self.assertEqual(
            self.mapper._get_type_id(make_node(source="AWS", resource_type="X", depth=2)),
            "ct-right",
        )


class TestC4Fields(MapperTestCase):
    def test_level_and_technologies_are_registry_sources(self):
        Config.ATTRIBUTE_REGISTRY = {"c4_level": "C4_Level", "technologies": "Technology_Stack"}
        node = make_node(
            c4_level="Container",
            technologies=[
                {"name": "PostgreSQL"},
                {"name": "Java", "version": "21"},
                {"name": "Java"},
            ],
        )
        payload = self.payload(node)
        self.assertEqual(payload["C4_Level"], "Container")
        self.assertEqual(payload["Technology_Stack"], "Java, PostgreSQL")

    def test_an_extra_field_of_the_same_name_wins(self):
        Config.ATTRIBUTE_REGISTRY = {"c4_level": "C4_Level", "technologies": "Technology_Stack"}
        node = make_node(
            c4_level="Container",
            technologies=[{"name": "Java"}],
            extra_fields={"c4_level": "Declared", "technologies": "Declared stack"},
        )
        payload = self.payload(node)
        self.assertEqual(
            (payload["C4_Level"], payload["Technology_Stack"]), ("Declared", "Declared stack")
        )

    def test_without_a_registry_entry_nothing_is_published(self):
        payload = self.payload(make_node(c4_level="Component", technologies=[{"name": "Go"}]))
        self.assertNotIn("c4_level", payload)
        self.assertNotIn("technologies", payload)

    def test_nodes_without_a_level_or_technologies_publish_neither(self):
        Config.ATTRIBUTE_REGISTRY = {"c4_level": "C4_Level", "technologies": "Technology_Stack"}
        payload = self.payload(make_node(technologies=[{"name": ""}]))
        self.assertNotIn("C4_Level", payload)
        self.assertNotIn("Technology_Stack", payload)

    def test_the_provenance_line_is_unchanged(self):
        from ardoq_sync.sync.client import owner_of

        Config.ATTRIBUTE_REGISTRY = {"c4_level": "C4_Level"}
        node = make_node(source="ArchitectureAsCode", resource_type="API", c4_level="Container")
        description = self.payload(node)["description"]
        self.assertTrue(description.endswith("Source: ArchitectureAsCode | Type: API"))
        self.assertEqual(owner_of(description), "ArchitectureAsCode")


class TestFieldMapping(MapperTestCase):
    def test_registry_maps_source_attributes_to_ardoq_fields(self):
        Config.ATTRIBUTE_REGISTRY = {"sys_id": "ServiceNow_SysID"}
        payload = self.payload(make_node(extra_fields={"sys_id": "SN-1"}))
        self.assertEqual(payload["ServiceNow_SysID"], "SN-1")

    def test_what_only_the_curated_views_read_is_in_no_request(self):
        # A public address, a canonical address and the grants of an identity are
        # kept on a record for the views of the catalog (ADR 0074, ADR 0076). No
        # registry names them, so no payload holds them or their values.
        kept = {
            EXPOSURE_PUBLIC_ADDRESS: "203.0.113.77",
            CMDB_CANONICAL_ADDRESS_FIELD: "198.51.100.9",
            ACCESS_GRANTS_FIELD: ["entra-granted-api"],
        }
        Config.ATTRIBUTE_REGISTRY = dict(DEFAULT_ATTRIBUTE_REGISTRY)
        self.assertFalse(set(kept) & set(DEFAULT_ATTRIBUTE_REGISTRY))
        node = make_node(extra_fields={INTERNET_EXPOSURE: EXPOSED, **kept})
        ops = self.mapper.build_ops([node, make_node("n2", parent_id=node.id)], "ws-1")
        sent = json.dumps(ops)
        # The exposure state beside them is sent: the registry is the one in use.
        self.assertEqual(
            stored(ops[0]["data"])[DEFAULT_ATTRIBUTE_REGISTRY[INTERNET_EXPOSURE]], EXPOSED
        )
        for name, value in kept.items():
            self.assertNotIn(name, sent)
            for text in value if isinstance(value, list) else [value]:
                self.assertNotIn(text, sent)
        # Named by a registry of the deployment's own, a field is sent: nothing
        # else keeps these three out, and no default may ever name them.
        Config.ATTRIBUTE_REGISTRY = {EXPOSURE_PUBLIC_ADDRESS: "Public_Address"}
        self.assertEqual(
            ArdoqModelMapper().build_ops([node], "ws-1")[0]["data"]["customFields"][
                "Public_Address"
            ],
            "203.0.113.77",
        )

    def test_nested_attributes_are_addressable_both_ways(self):
        Config.ATTRIBUTE_REGISTRY = {"tags.sys_id": "A", "sys_id": "B"}
        payload = self.payload(make_node(extra_fields={"tags": {"sys_id": "SN-1"}}))
        self.assertEqual(payload["A"], "SN-1")
        self.assertEqual(payload["B"], "SN-1")

    def test_top_level_keys_win_over_nested_leaves(self):
        Config.ATTRIBUTE_REGISTRY = {"owner": "Owner"}
        payload = self.payload(
            make_node(extra_fields={"owner": "top", "tags": {"owner": "nested"}})
        )
        self.assertEqual(payload["Owner"], "top")

    def test_reserved_payload_keys_cannot_be_overwritten(self):
        # A hostile or careless registry entry must not retarget the upsert.
        Config.ATTRIBUTE_REGISTRY = {"evil": "rootWorkspace", "evil2": "typeId", "evil3": "name"}
        node = make_node(
            name="Real Name",
            extra_fields={"evil": "other-workspace", "evil2": "ct-hijack", "evil3": "Fake Name"},
        )
        payload = self.payload(node)
        self.assertEqual(payload["rootWorkspace"], "ws-1")
        self.assertEqual(payload["typeId"], "ct-general")
        self.assertEqual(payload["name"], "Real Name")

    def test_nodes_without_extra_fields_still_map(self):
        self.assertEqual(self.payload(make_node())["name"], "Node")


class TestOwnerValidation(MapperTestCase):
    def test_valid_email_is_published(self):
        payload = self.payload(make_node(extra_fields={"Owner": "valid@example.com"}))
        self.assertEqual(payload["Survey_Owner_Email"], "valid@example.com")

    def test_invalid_values_are_not_published(self):
        for value in ("invalid-email", "", "a@b", "<script>@x.com", "a b@c.com", 12345, None):
            payload = self.payload(make_node(extra_fields={"Owner": value}))
            self.assertNotIn("Survey_Owner_Email", payload, value)

    def test_alternative_owner_keys_are_considered(self):
        # ServiceNow sends owner_email, which was never read.
        for key in ("owner_email", "ownerEmail", "OwnerEmail", "tags.Owner", "tags.owner_email"):
            extra = {"tags": {key.split(".")[1]: "x@y.com"}} if "." in key else {key: "x@y.com"}
            self.assertEqual(
                self.payload(make_node(extra_fields=extra))["Survey_Owner_Email"], "x@y.com"
            )


class TestRiskScoring(MapperTestCase):
    def test_high_criticality_scores_high(self):
        payload = self.payload(make_node(extra_fields={"Application_Criticality": "High"}))
        self.assertEqual(payload["Inherent_Risk_Score"], 3)

    def test_high_sensitivity_scores_high(self):
        payload = self.payload(make_node(extra_fields={"Data_Sensitivity": "High"}))
        self.assertEqual(payload["Inherent_Risk_Score"], 3)

    def test_medium_scores_medium(self):
        payload = self.payload(make_node(extra_fields={"Application_Criticality": "Medium"}))
        self.assertEqual(payload["Inherent_Risk_Score"], 2)

    def test_every_spelling_the_sources_use_is_scored(self):
        # Unmapped, these scored Low while the data quality score read them.
        for fields, expected in (
            ({"application_criticality": "High"}, 3),
            ({"applicationCriticality": "tier 1"}, 3),
            ({"data_sensitivity": "Restricted"}, 3),
            ({"dataSensitivity": "Confidential"}, 2),
            ({"data_classification": "confidential"}, 2),
            ({"application_criticality": "  "}, 1),
        ):
            with self.subTest(fields=fields):
                payload = self.payload(make_node(extra_fields=fields))
                self.assertEqual(payload["Inherent_Risk_Score"], expected)

    def test_a_declared_tier_is_a_criticality_when_none_is_given(self):
        tiered = make_node(source="ArchitectureAsCode")
        tiered.nfr_requirements = {"tier": 1}
        self.assertEqual(self.payload(tiered)["Inherent_Risk_Score"], 3)
        tiered.nfr_requirements = {"tier": 2}
        self.assertEqual(self.payload(tiered)["Inherent_Risk_Score"], 2)
        tiered.extra_fields = {"application_criticality": "High"}
        self.assertEqual(self.payload(tiered)["Inherent_Risk_Score"], 3)

    def test_a_value_mapped_from_a_credential_named_field_is_not_published(self):
        Config.ATTRIBUTE_REGISTRY = {"api_token": "Api_Token", "Owner": "Owner_Name"}
        payload = self.payload(make_node(extra_fields={"api_token": "s3cr3t", "Owner": "Ada"}))
        self.assertEqual(payload["Api_Token"], "***REDACTED***")
        self.assertEqual(payload["Owner_Name"], "Ada")

    def test_absent_attributes_score_low(self):
        self.assertEqual(self.payload(make_node())["Inherent_Risk_Score"], 1)

    def test_scoring_is_case_insensitive(self):
        payload = self.payload(make_node(extra_fields={"Application_Criticality": "HIGH"}))
        self.assertEqual(payload["Inherent_Risk_Score"], 3)

    def test_registry_mapped_values_are_scored(self):
        Config.ATTRIBUTE_REGISTRY = {"crit": "Application_Criticality"}
        payload = self.payload(make_node(extra_fields={"crit": "High"}))
        self.assertEqual(payload["Inherent_Risk_Score"], 3)

    def test_residual_baseline_matches_inherent(self):
        payload = self.payload(make_node(extra_fields={"Application_Criticality": "High"}))
        self.assertEqual(payload["Residual_Risk_Score"], payload["Inherent_Risk_Score"])


class TestOperationBuilding(MapperTestCase):
    def test_a_root_node_produces_one_component_op(self):
        ops = self.mapper.build_ops([make_node()], "ws-1")
        self.assertEqual(len(ops), 1)
        self.assertEqual(ops[0]["op"], "upsert")
        self.assertEqual(ops[0]["type"], "component")

    def test_a_child_adds_a_containment_reference(self):
        ops = self.mapper.build_ops([make_node("p1"), make_node("n1", parent_id="p1")], "ws-1")
        reference = [op for op in ops if op["type"] == "reference"][0]
        self.assertEqual(reference["data"]["type"], "Contains")
        self.assertEqual(reference["data"]["source"], "p1")
        self.assertEqual(reference["data"]["target"], "n1")

    def test_peers_add_connection_references(self):
        ops = self.mapper.build_ops(
            [make_node("n1", connections=["a", "b"]), make_node("a"), make_node("b")], "ws-1"
        )
        connects = [op for op in ops if op["data"].get("type") == "Connects"]
        self.assertEqual(len(connects), 2)

    def test_a_node_held_twice_is_defined_once(self):
        nodes = [make_node("a", name="App"), make_node("a", name="App"), make_node("b")]
        with self.assertLogs("ardoq_sync.sync.mapper", "WARNING") as logs:
            ops = self.mapper.build_ops(nodes, "ws-1")
        components = [op["batchId"] for op in ops if op["type"] == "component"]
        self.assertEqual(sorted(components), ["a", "b"])
        self.assertIn("Skipped 1 node(s)", "\n".join(logs.output))

    def test_a_repeated_node_still_adds_the_references_only_it_declares(self):
        nodes = [make_node("a"), make_node("a", connections=["b"]), make_node("b")]
        with self.assertLogs("ardoq_sync.sync.mapper", "WARNING"):
            ops = self.mapper.build_ops(nodes, "ws-1")
        references = [op["data"] for op in ops if op["type"] == "reference"]
        self.assertEqual([(r["source"], r["target"]) for r in references], [("a", "b")])

    def test_each_source_target_and_type_is_sent_once(self):
        nodes = [
            make_node("n1", connections=["peer-1", "peer-1"], relationships=[("peer-1", 7)]),
            make_node("n2", connections=["peer-1"]),
            make_node("peer-1", connections=["peer-1"]),
        ]
        ops = self.mapper.build_ops(nodes, "ws-1")
        keys = [
            (op["data"]["source"], op["data"]["target"], op["data"]["type"])
            for op in ops
            if op["type"] == "reference"
        ]
        # One Connects per pair, the typed one kept apart, and no self-reference.
        self.assertEqual(
            sorted(keys, key=str),
            sorted(
                [
                    ("n1", "peer-1", "Connects"),
                    ("n1", "peer-1", 7),
                    ("n2", "peer-1", "Connects"),
                ],
                key=str,
            ),
        )

    def test_references_are_matched_by_their_endpoints(self):
        ops = self.mapper.build_ops([make_node("p1"), make_node("n1", parent_id="p1")], "ws-1")
        reference = [op for op in ops if op["type"] == "reference"][0]
        self.assertEqual(reference["match"]["uniqueBy"], ["source", "target", "type"])

    def test_components_are_matched_by_workspace_and_name(self):
        op = self.mapper.build_ops([make_node(name="App")], "ws-1")[0]
        self.assertEqual(op["match"]["where"], {"rootWorkspace": "ws-1", "name": "App"})

    def test_batch_ids_are_bounded_and_have_no_spaces(self):
        node = make_node("a b " + "x" * 300)
        batch_id = self.mapper.build_ops([node], "ws-1")[0]["batchId"]
        self.assertLessEqual(len(batch_id), MAX_BATCH_ID_LENGTH)
        self.assertNotIn(" ", batch_id)

    def test_parent_batch_id_is_normalised_consistently(self):
        ops = self.mapper.build_ops(
            [make_node("child", parent_id="parent id"), make_node("parent id", name="P")],
            "ws-1",
        )
        parent_batch_id = ops[0]["batchId"]
        self.assertRegex(parent_batch_id, r"^parent_id_[0-9a-f]{12}$")
        self.assertEqual(ops[1]["data"]["parent"], parent_batch_id)
        self.assertEqual(ops[2]["data"]["source"], parent_batch_id)

    def test_a_parent_is_always_defined_before_its_children(self):
        # Components were emitted in the tree's order, so a child
        # listed before its parent named a batchId not yet defined.
        nodes = [
            make_node("leaf", parent_id="mid"),
            make_node("mid", name="Mid", parent_id="root"),
            make_node("root", name="Root"),
            make_node("other", name="Other"),
        ]
        ops = self.mapper.build_ops(nodes, "ws-1")
        order = [op["batchId"] for op in ops if op["type"] == "component"]
        self.assertEqual(order, ["root", "other", "mid", "leaf"])
        cycle = parents_first([make_node("a", parent_id="b"), make_node("b", parent_id="a")])
        self.assertEqual(sorted(n.id for n in cycle), ["a", "b"])

    def test_an_id_within_the_limit_is_its_own_batch_id(self):
        for node_id in ("root#eu#i-1", "x" * MAX_BATCH_ID_LENGTH, "aws-eu#AWS-EC2-Instance#i-0a"):
            with self.subTest(node_id=node_id[:20]):
                self.assertEqual(ArdoqModelMapper._safe_batch_id(node_id), node_id)

    def test_long_ids_that_differ_only_at_the_end_keep_distinct_batch_ids(self):
        # IDs lead with what siblings share; cut at the limit they were all one batchId.
        shared = "ocid1.tenancy.oc1..aaaa" + "b" * 120 + "#phx-ad-1#"
        first, second = shared + "flow-node-in", shared + "flow-node-out"
        self.assertEqual(first[:MAX_BATCH_ID_LENGTH], second[:MAX_BATCH_ID_LENGTH])
        batch_ids = {ArdoqModelMapper._safe_batch_id(node_id) for node_id in (first, second)}
        self.assertEqual(len(batch_ids), 2)
        self.assertTrue(all(len(batch_id) == MAX_BATCH_ID_LENGTH for batch_id in batch_ids))

    def test_ids_that_differ_only_by_a_space_keep_distinct_batch_ids(self):
        self.assertNotEqual(
            ArdoqModelMapper._safe_batch_id("my vm"), ArdoqModelMapper._safe_batch_id("my_vm")
        )

    def test_an_id_shaped_like_a_digested_batch_id_cannot_take_another_ids(self):
        digested = ArdoqModelMapper._safe_batch_id("my vm")
        self.assertNotEqual(ArdoqModelMapper._safe_batch_id(digested), digested)

    def test_a_long_tree_keeps_its_parents_and_references_apart(self):
        prefix = "ace-server-" + "s" * 130
        nodes = [
            make_node(f"{prefix}-flow-a", name="Flow A"),
            make_node(f"{prefix}-flow-b", name="Flow B"),
            make_node(f"{prefix}-flow-a-node", name="In A", parent_id=f"{prefix}-flow-a"),
            make_node(f"{prefix}-flow-b-node", name="In B", parent_id=f"{prefix}-flow-b"),
        ]
        ops = self.mapper.build_ops(nodes, "ws-1")
        components = {op["data"]["name"]: op for op in ops if op["type"] == "component"}
        self.assertEqual(len({op["batchId"] for op in components.values()}), 4)
        self.assertEqual(components["In A"]["data"]["parent"], components["Flow A"]["batchId"])
        self.assertEqual(components["In B"]["data"]["parent"], components["Flow B"]["batchId"])

    def test_descriptions_contain_real_newlines(self):
        description = self.payload(make_node(description="Base"))["description"]
        self.assertNotIn("\\n", description)
        self.assertIn("Source: Source", description)
        self.assertNotIn("Maintained By", description)

    def test_no_nodes_produce_no_ops(self):
        self.assertEqual(self.mapper.build_ops([], "ws-1"), [])

    def test_numeric_reference_types_are_passed_through(self):
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = 1
        ops = self.mapper.build_ops([make_node("p1"), make_node("n1", parent_id="p1")], "ws-1")
        self.assertEqual(ops[2]["data"]["type"], 1)

    def test_references_to_nodes_outside_the_tree_are_pruned(self):
        # One unresolvable batchId would fail the whole transactional batch.
        nodes = [
            make_node("root"),
            make_node(
                "n1",
                parent_id="missing-parent",
                connections=["root", "ghost"],
                relationships=[("ghost-2", "Uses"), ("root", "Uses")],
            ),
        ]
        with self.assertLogs("ardoq_sync.sync.mapper", "WARNING") as logs:
            ops = self.mapper.build_ops(nodes, "ws-1")
        self.assertIn("Pruned 3 reference(s)", logs.output[0])
        child = next(op for op in ops if op.get("batchId") == "n1")
        self.assertNotIn("parent", child["data"])
        targets = sorted(
            (op["data"]["target"], op["data"]["type"]) for op in ops if op["type"] == "reference"
        )
        self.assertEqual(targets, [("root", "Connects"), ("root", "Uses")])


class TestSurveyAnswerFields(MapperTestCase):
    """People answer survey fields in Ardoq; no registry entry may overwrite them."""

    def test_a_registry_entry_cannot_map_onto_a_survey_answer(self) -> None:
        Config.ATTRIBUTE_REGISTRY = {
            "criticality": "Business_Criticality",
            "classification": "Data_Classification",
            "dr": "DR_Plan_Verified",
            "notes": "Architecture_Notes",
            "cost_center": "Cost_Center",
        }
        node = make_node(
            extra_fields={
                "criticality": "Tier 3",
                "classification": "Public",
                "dr": False,
                "notes": "from the source",
                "cost_center": "cc-1",
            }
        )
        with self.assertLogs("ardoq_sync.sync.mapper", "WARNING") as logs:
            ops = self.mapper.build_ops([node, make_node(node_id="n2", name="Two")], "ws-1")
        payload = stored(ops[0]["data"])
        for name in SURVEY_ANSWER_FIELDS:
            with self.subTest(field=name):
                self.assertNotIn(name, payload)
        self.assertEqual(payload["Cost_Center"], "cc-1")
        survey_warnings = [r for r in logs.records if "survey answer" in r.getMessage()]
        self.assertEqual(len(survey_warnings), 1)

    def test_the_survey_answer_fields_are_the_four_the_survey_asks(self) -> None:
        self.assertEqual(
            SURVEY_ANSWER_FIELDS,
            {
                "Business_Criticality",
                "Data_Classification",
                "DR_Plan_Verified",
                "Architecture_Notes",
            },
        )


class TestTierAndClassificationScoring(MapperTestCase):
    def score(self, **fields: str) -> int:
        return int(self.payload(make_node(extra_fields=fields))["Inherent_Risk_Score"])

    def test_tier_one_and_restricted_score_high(self) -> None:
        for fields in (
            {"Application_Criticality": "Tier 1 (Mission Critical)"},
            {"Application_Criticality": "TIER_1"},
            {"Data_Sensitivity": "Restricted / PII"},
        ):
            with self.subTest(fields=fields):
                self.assertEqual(self.score(**fields), 3)

    def test_tier_two_and_confidential_score_medium(self) -> None:
        for fields in (
            {"Application_Criticality": "Tier 2 (Business Critical)"},
            {"Data_Sensitivity": "Confidential"},
        ):
            with self.subTest(fields=fields):
                self.assertEqual(self.score(**fields), 2)

    def test_lookalikes_do_not_raise_the_score(self) -> None:
        for fields in (
            {"Application_Criticality": "Tier 10"},
            {"Application_Criticality": "Tier 3 (Operational)"},
            {"Data_Sensitivity": "Unrestricted"},
            {"Data_Sensitivity": "Non-confidential"},
        ):
            with self.subTest(fields=fields):
                self.assertEqual(self.score(**fields), 1)

    def test_the_higher_of_criticality_and_sensitivity_wins(self) -> None:
        self.assertEqual(
            self.score(Application_Criticality="Tier 2", Data_Sensitivity="Restricted"), 3
        )


class TestArchitectureFields(MapperTestCase):
    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = {
            name: name.upper()
            for name in (
                "nfr_tier",
                "nfr_rto_minutes",
                "nfr_rpo_minutes",
                "nfr_multi_zone",
                "technology_catalog_status",
                "policy_violation_count",
                "policy_violations",
            )
        }

    def test_nfrs_catalogue_status_and_findings_are_registry_sources(self) -> None:
        node = make_node(
            nfr_requirements={"tier": 1, "rtoMinutes": 60, "rpoMinutes": 15, "multiZone": True},
            technology_catalog_status="deprecated",
            policy_violations=["error approved-technology: x", "warning naming-standards: y"],
        )
        payload = self.payload(node)
        self.assertEqual(
            (payload["NFR_TIER"], payload["NFR_RTO_MINUTES"], payload["NFR_RPO_MINUTES"]),
            (1, 60, 15),
        )
        self.assertIs(payload["NFR_MULTI_ZONE"], True)
        self.assertEqual(payload["TECHNOLOGY_CATALOG_STATUS"], "deprecated")
        self.assertEqual(payload["POLICY_VIOLATION_COUNT"], 2)
        self.assertEqual(
            payload["POLICY_VIOLATIONS"],
            "error approved-technology: x; warning naming-standards: y",
        )

    def test_an_evaluated_element_without_findings_publishes_zero(self) -> None:
        payload = self.payload(make_node(policy_violations=[]))
        self.assertEqual((payload["POLICY_VIOLATION_COUNT"], payload["POLICY_VIOLATIONS"]), (0, ""))

    def test_nothing_is_published_for_what_is_not_set(self) -> None:
        payload = self.payload(make_node(nfr_requirements={"encryptionAtRest": True}))
        for name in Config.ATTRIBUTE_REGISTRY.values():
            with self.subTest(field=name):
                self.assertNotIn(name, payload)

    def test_long_findings_are_cut_short(self) -> None:
        node = make_node(policy_violations=["error rule: " + "x" * 3000])
        text = self.payload(node)["POLICY_VIOLATIONS"]
        # Cut between words: the word that crosses the bound is left out whole.
        self.assertEqual(text, "error rule: ...")
        node = make_node(policy_violations=["error rule: " + "x " * 1500])
        text = self.payload(node)["POLICY_VIOLATIONS"]
        self.assertLessEqual(len(text), MAX_POLICY_VIOLATIONS_TEXT)
        self.assertTrue(text.endswith(" x ..."))

    def test_an_extra_field_of_the_same_name_wins(self) -> None:
        node = make_node(nfr_requirements={"tier": 1}, extra_fields={"nfr_tier": 2})
        self.assertEqual(self.payload(node)["NFR_TIER"], 2)


if __name__ == "__main__":
    unittest.main()
