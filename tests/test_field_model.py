"""Custom fields are written in a component's customFields, checked against the fields
each component type of the workspace may carry, emptied when the source no longer
supplies one the sync owns, and the default attribute mappings sit under a published
registry, published only where a workspace model confirms them (ADR 0024)."""

import ast
import dataclasses
import inspect
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, every_gated_flag_on, make_node

from ardoq_sync import main
from ardoq_sync.config import Config
from ardoq_sync.connectors.iriusrisk import LIBRARY_SOURCE_NAME
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.feature_manifest import GATED_CARRIERS
from ardoq_sync.field_model import WorkspaceFields, workspace_fields
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.gated_defaults import GATED_DEFAULTS, ardoq_settings, withheld_carriers
from ardoq_sync.sync.mapper import MAPPER_FIELDS, SURVEY_ANSWER_FIELDS, ArdoqModelMapper
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ALIGNER_ORPHAN_DELETION,
    FF_FEATURE_CLEAR_UNSOURCED_FIELDS,
    FF_FEATURE_MODEL_ALIGNER,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

TYPE_ID = "ct-general"


def field(api_key: str, calculated: bool = False, read_only: bool = False) -> Dict[str, Any]:
    return {
        "apiKey": api_key,
        "label": api_key,
        "type": "Text",
        "defaultValue": None,
        "calculated": calculated,
        "readOnly": read_only,
        "description": None,
    }


def context(type_fields: List[str], *extra: Dict[str, Any]) -> Dict[str, Any]:
    """A workspace context, as Ardoq's OpenAPI document shapes it, whose one type
    carries ``type_fields``."""
    return {
        "rootWorkspace": "ws-1",
        "customFields": [field(name) for name in type_fields] + list(extra),
        "componentTypes": [
            {
                "typeId": TYPE_ID,
                "name": "General",
                "customFields": [*type_fields, *(e["apiKey"] for e in extra)],
                "color": "",
                "icon": "",
                "image": "",
                "shape": "",
                "instanceCount": 0,
            }
        ],
        "referenceTypes": [],
        "tags": [],
    }


class WorkspaceFieldsTest(ConfigSandbox):
    def test_each_type_carries_its_writable_fields_by_id_and_by_name(self) -> None:
        fields = workspace_fields(
            context(["cost_center"], field("total", calculated=True), field("key", read_only=True))
        )
        assert fields is not None
        self.assertEqual(fields.writable(TYPE_ID), {"cost_center"})
        self.assertEqual(fields.writable("General"), {"cost_center"})
        self.assertEqual(fields.writable("unknown"), frozenset())

    def test_a_context_without_the_documented_lists_gives_nothing(self) -> None:
        values: List[object] = [None, [], {"componentTypes": []}, {"customFields": []}, "x"]
        for value in values:
            with self.subTest(context=value):
                self.assertIsNone(workspace_fields(value))

    def test_malformed_entries_are_skipped(self) -> None:
        raw = context(["a"])
        raw["customFields"].extend(["not an object", {"apiKey": ""}, {"label": "no key"}])
        raw["componentTypes"].extend(
            ["x", {"typeId": True, "customFields": ["a"]}, {"typeId": "t2", "customFields": "a"}]
        )
        fields = workspace_fields(raw)
        assert fields is not None
        self.assertEqual(set(fields.by_type), {TYPE_ID, "General"})


class MapperFieldsCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {"cost": "Cost_Center", "sys_id": "SysID", "alt_id": "SysID"}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = TYPE_ID
        self.mapper = ArdoqModelMapper()

    def data(self, node: ResourceNode) -> Dict[str, Any]:
        return self.mapper.build_ops([node], "ws-1")[0]["data"]

    def with_fields(self, names: List[str], clear: bool = True, *extra: Dict[str, Any]) -> None:
        self.mapper.set_workspace_fields(workspace_fields(context(names, *extra)), clear)


class PlacementTest(MapperFieldsCase):
    def test_fields_travel_in_custom_fields_and_never_beside_the_name(self) -> None:
        data = self.data(make_node(extra_fields={"cost": "cc-1", "Owner": "o@example.com"}))
        self.assertEqual(
            sorted(data), ["customFields", "description", "name", "rootWorkspace", "typeId"]
        )
        self.assertEqual(data["customFields"]["Cost_Center"], "cc-1")
        self.assertEqual(data["customFields"]["Survey_Owner_Email"], "o@example.com")
        self.assertEqual(data["customFields"]["Inherent_Risk_Score"], 1)

    def test_without_the_workspace_fields_nothing_is_cleared(self) -> None:
        data = self.data(make_node())
        self.assertNotIn(None, data["customFields"].values())
        self.assertNotIn("Cost_Center", data["customFields"])


class ModelCheckTest(MapperFieldsCase):
    def test_a_field_the_type_does_not_hold_is_not_published_and_is_reported(self) -> None:
        self.with_fields(["Inherent_Risk_Score"])
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING") as logs:
            data = self.data(make_node(extra_fields={"cost": "cc-1"}))
        self.assertEqual(data["customFields"], {"Inherent_Risk_Score": 1})
        self.assertIn("Cost_Center", "".join(logs.output))
        self.assertIn("not writable fields of their component type", "".join(logs.output))

    def test_a_calculated_field_is_neither_published_nor_cleared(self) -> None:
        self.with_fields(["Inherent_Risk_Score"], True, field("Residual_Risk_Score", True))
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING"):
            data = self.data(make_node())
        self.assertNotIn("Residual_Risk_Score", data["customFields"])

    def test_a_type_the_model_lacks_carries_no_field(self) -> None:
        self.mapper.set_workspace_fields(WorkspaceFields({}))
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING"):
            data = self.data(make_node(extra_fields={"cost": "cc-1"}))
        self.assertNotIn("customFields", data)


class ClearingTest(MapperFieldsCase):
    def setUp(self) -> None:
        super().setUp()
        self.owned = ["Cost_Center", "SysID", *MAPPER_FIELDS]

    def test_an_owned_field_the_source_no_longer_supplies_is_emptied(self) -> None:
        self.with_fields(self.owned)
        fields = self.data(make_node(extra_fields={"sys_id": "SN-1"}))["customFields"]
        self.assertIsNone(fields["Cost_Center"])
        self.assertIsNone(fields["Survey_Owner_Email"])
        self.assertEqual(fields["SysID"], "SN-1")
        self.assertEqual(fields["Inherent_Risk_Score"], 1)

    def test_a_field_two_keys_map_is_kept_while_either_supplies_it(self) -> None:
        self.with_fields(self.owned)
        fields = self.data(make_node(extra_fields={"alt_id": "SN-2"}))["customFields"]
        self.assertEqual(fields["SysID"], "SN-2")

    def test_survey_answers_and_fields_the_sync_does_not_own_are_never_sent(self) -> None:
        self.with_fields([*self.owned, *SURVEY_ANSWER_FIELDS, "Hand_Kept_Note"])
        fields = self.data(make_node())["customFields"]
        for name in (*SURVEY_ANSWER_FIELDS, "Hand_Kept_Note"):
            with self.subTest(field=name):
                self.assertNotIn(name, fields)

    def test_clearing_can_be_switched_off(self) -> None:
        self.with_fields(self.owned, clear=False)
        fields = self.data(make_node())["customFields"]
        self.assertNotIn(None, fields.values())

    def test_the_owned_fields_leave_out_survey_answers_and_reserved_keys(self) -> None:
        Config.ATTRIBUTE_REGISTRY = {"a": "Business_Criticality", "b": "name", "c": "Cost_Center"}
        self.assertEqual(ArdoqModelMapper.owned_fields(), {"Cost_Center", *MAPPER_FIELDS})


class DefaultMappingsTest(MapperFieldsCase):
    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = {"dog_tag_apm": "Dog_Tag_APM", "cost": "Cost_Center"}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset({"dog_tag_apm"})
        self.node = make_node(extra_fields={"dog_tag_apm": "APM00421", "cost": "cc-1"})

    def test_a_default_mapping_waits_for_a_workspace_model(self) -> None:
        with self.assertLogs("ardoq_sync.sync.mapper.ArdoqModelMapper", "WARNING") as logs:
            fields = self.data(self.node)["customFields"]
        self.assertNotIn("Dog_Tag_APM", fields)
        self.assertEqual(fields["Cost_Center"], "cc-1")
        self.assertIn("default-mapped field(s) ['Dog_Tag_APM']", "".join(logs.output))

    def test_a_default_mapping_is_published_where_the_model_has_its_field(self) -> None:
        self.with_fields(["Dog_Tag_APM", "Cost_Center", *MAPPER_FIELDS])
        fields = self.data(self.node)["customFields"]
        self.assertEqual((fields["Dog_Tag_APM"], fields["Cost_Center"]), ("APM00421", "cc-1"))


class DefaultOwnershipTest(MapperFieldsCase):
    """A target only a built-in default maps to is emptied only on the components of
    a source that carries it; elsewhere a field of that common name is kept by hand."""

    HAND_KEPT = ["Location", "Department", "Vendor"]

    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = {
            "location": "Location",
            "department": "Department",
            "vendor": "Vendor",
            "cost": "Cost_Center",
        }
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset({"location", "department", "vendor"})
        self.with_fields([*self.HAND_KEPT, "Cost_Center", *MAPPER_FIELDS])

    def test_a_source_that_never_carries_a_default_field_leaves_it_alone(self) -> None:
        fields = self.data(make_node(source="Entrio", extra_fields={"vendor": "Dell"}))[
            "customFields"
        ]
        self.assertEqual(fields["Vendor"], "Dell")
        self.assertNotIn("Location", fields)
        self.assertNotIn("Department", fields)
        # A published mapping is the sync's on every component, as before.
        self.assertIsNone(fields["Cost_Center"])

    def test_a_source_that_carries_a_default_field_empties_it_when_it_goes(self) -> None:
        fields = self.data(make_node(source="ServiceNow"))["customFields"]
        for name in self.HAND_KEPT:
            with self.subTest(field=name):
                self.assertIsNone(fields[name])
        azure = self.data(make_node(source="Azure"))["customFields"]
        # Azure resources carry a location, and a department as a tag.
        self.assertIsNone(azure["Location"])
        self.assertIsNone(azure["Department"])
        self.assertNotIn("Vendor", azure)

    def test_a_source_no_row_names_for_a_field_leaves_it_alone(self) -> None:
        self.assertNotIn("Location", ArdoqModelMapper.default_owned_fields("GitHub"))
        self.assertNotIn("Location", self.data(make_node(source="GitHub"))["customFields"])

    def test_a_tag_that_is_removed_empties_its_field(self) -> None:
        Config.ATTRIBUTE_REGISTRY = {"cost_center": "Cost_Center", "vendor": "Vendor"}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset(Config.ATTRIBUTE_REGISTRY)
        tagged = make_node(source="AWS", extra_fields={"tags": {"cost_center": "cc-7"}})
        self.assertEqual(self.data(tagged)["customFields"]["Cost_Center"], "cc-7")
        untagged = self.data(make_node(source="AWS", extra_fields={"tags": {}}))["customFields"]
        self.assertIsNone(untagged["Cost_Center"])
        # A tag named for another key is written while it is there, never emptied.
        self.assertNotIn("Vendor", untagged)

    def test_only_published_targets_are_owned_everywhere(self) -> None:
        self.assertEqual(ArdoqModelMapper.owned_fields(), {"Cost_Center", *MAPPER_FIELDS})
        self.assertEqual(ArdoqModelMapper.default_owned_fields("Azure"), {"Location", "Department"})


ABSENT = "no key"


# The clouds that state a location only where the placement is read.
WITHHELD = {("AWS", "location"), ("OCI", "location")}


class LocationOnAwsFollowsTheFlagTest(ConfigSandbox):
    """An AWS resource states a location only while placement is read, so the
    sync owns ``Location`` on an AWS component only in a run with that flag on;
    with it off a value kept by hand there is left as it is. Azure, Google
    Cloud and ServiceNow always state one, and own it either way."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {"location": "Location"}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset({"location"})
        Config.ARDOQ_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        # One type for every source, as `Infrastructure CI` is in a workspace
        # the clouds share, and it holds the field for Azure's sake.
        self.shared = context(["Location", *MAPPER_FIELDS])

    def settings(self, placement: bool) -> EngineSettings:
        flags = FakeFlags(**{FF_FEATURE_SITE_ROTATION_ATTESTATION: placement})
        return ardoq_settings(flags, Config.current())

    def sent(self, placement: bool, source: str, location: Optional[str], clear: bool) -> Any:
        mapper = ArdoqModelMapper(self.settings(placement))
        mapper.set_workspace_fields(workspace_fields(self.shared), clear)
        extra = {} if location is None else {"location": location}
        fields = mapper.build_ops([make_node(source=source, extra_fields=extra)], "ws-1")[0][
            "data"
        ]["customFields"]
        return fields.get("Location", ABSENT)

    def test_the_four_cases_with_the_flag_off_and_with_it_on(self) -> None:
        # (placement read, a location on the node, clearing on) -> what is sent.
        table = {
            (False, None, True): ABSENT,
            (False, "eu-west-1", True): "eu-west-1",
            (False, None, False): ABSENT,
            (False, "eu-west-1", False): "eu-west-1",
            (True, None, True): None,
            (True, "eu-west-1", True): "eu-west-1",
            (True, None, False): ABSENT,
            (True, "eu-west-1", False): "eu-west-1",
        }
        for (placement, location, clear), expected in table.items():
            for source in ("AWS", "OCI"):
                with self.subTest(source, placement=placement, location=location, clear=clear):
                    self.assertEqual(self.sent(placement, source, location, clear), expected)

    def test_the_sources_that_always_state_a_location_own_it_either_way(self) -> None:
        for source in ("Azure", "GCP", "ServiceNow"):
            for placement in (False, True):
                with self.subTest(source=source, placement=placement):
                    self.assertIsNone(self.sent(placement, source, None, True))
                    self.assertEqual(self.sent(placement, source, "x", True), "x")
                    self.assertEqual(self.sent(placement, source, None, False), ABSENT)
                    self.assertIn(
                        "Location",
                        ArdoqModelMapper.default_owned_fields(source, self.settings(placement)),
                    )

    def test_ownership_follows_the_flag_for_aws_and_oracle_cloud_alone(self) -> None:
        owned = ArdoqModelMapper.default_owned_fields
        for source in ("AWS", "OCI"):
            with self.subTest(source):
                self.assertNotIn("Location", owned(source, self.settings(False)))
                self.assertIn("Location", owned(source, self.settings(True)))
        self.assertEqual(self.settings(False).attribute_carriers_withheld, WITHHELD)
        self.assertEqual(self.settings(True).attribute_carriers_withheld, frozenset())
        # The registry itself is as it was: the attribute is still a default.
        for placement in (False, True):
            self.assertEqual(self.settings(placement).attribute_registry, {"location": "Location"})

    def test_the_decision_the_run_made_is_followed_and_the_flag_not_read_again(self) -> None:
        flag = FF_FEATURE_SITE_ROTATION_ATTESTATION
        off = FakeFlags()
        self.assertEqual(withheld_carriers(off, {flag: True}), frozenset())
        self.assertNotIn(flag, off.calls)
        on = FakeFlags(**{flag: True})
        self.assertEqual(withheld_carriers(on, {flag: False}), WITHHELD)
        self.assertEqual(withheld_carriers(on), frozenset())
        self.assertEqual(withheld_carriers(off), WITHHELD)

    def test_the_clients_settings_follow_the_run_s_decision_too(self) -> None:
        flag = FF_FEATURE_SITE_ROTATION_ATTESTATION
        decided = ardoq_settings(FakeFlags(), Config.current(), {flag: True})
        self.assertEqual(decided.attribute_carriers_withheld, frozenset())
        undecided = ardoq_settings(FakeFlags(**{flag: True}), Config.current(), {flag: False})
        self.assertEqual(undecided.attribute_carriers_withheld, WITHHELD)

    def test_a_location_an_operator_published_is_theirs_on_every_source(self) -> None:
        # The entry is in the registry and is no default: nothing is withheld,
        # and the field is emptied on an AWS component as on any other.
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        self.assertEqual(self.settings(False).attribute_carriers_withheld, frozenset())
        self.assertIsNone(self.sent(False, "AWS", None, True))

    def test_settings_nothing_is_withheld_from_are_handed_back_as_they_came(self) -> None:
        active = Config.current()
        every = {flag: True for flag, _ in GATED_DEFAULTS}
        self.assertIs(ardoq_settings(FakeFlags(**every), active), active)
        once = self.settings(False)
        flags = FakeFlags(**{flag: flag != FF_FEATURE_SITE_ROTATION_ATTESTATION for flag in every})
        self.assertIs(ardoq_settings(flags, once), once)

    def pushed(self, placement: bool) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """What the stand-in holds of an AWS and an Azure component of the shared
        type, each with a location a person set after the first push."""
        server = FakeArdoq()
        workspace = server.create_workspace("Estate")
        server.contexts[workspace] = self.shared
        trees = [
            [make_node("aws-1", "Bucket", source="AWS")],
            [make_node("azure-1", "Vault", source="Azure")],
        ]
        held: List[Dict[str, Any]] = []
        with patch("ardoq_sync.sync.client.time.sleep"):
            for run in range(2):
                client = ArdoqClient(
                    base_url_override=BASE_URL,
                    token_override="t",
                    session=fake_session(server),
                    settings=self.settings(placement),
                )
                for tree in trees:
                    client.push_model_tree(tree, workspace)
                held = []
                for name in ("Bucket", "Vault"):
                    component = server.component_named(workspace, name)
                    assert component is not None
                    held.append(component.setdefault("customFields", {}))
                    if run == 0:
                        held[-1]["Location"] = "Kept by hand"
        return held[0], held[1]

    def test_a_location_kept_by_hand_on_an_aws_component_stays_with_the_flag_off(self) -> None:
        aws, azure = self.pushed(placement=False)
        self.assertEqual(aws["Location"], "Kept by hand")
        # Azure states a location or none: the field is the sync's, as before.
        self.assertIsNone(azure["Location"])

    def test_with_the_flag_on_the_field_is_the_sync_s_on_both(self) -> None:
        aws, azure = self.pushed(placement=True)
        self.assertIsNone(aws["Location"])
        self.assertIsNone(azure["Location"])


class OperatorCommandsPushWhatTheGateLeavesTest(unittest.TestCase):
    """The run's clients are built from gated settings; an operator command
    builds its own from the settings as loaded. That is the same thing only
    while no such command pushes a tree of a source the gate changes."""

    PUSHED_BY_COMMANDS = {"migrate_iriusrisk": LIBRARY_SOURCE_NAME}

    def test_one_command_pushes_a_tree_and_it_is_the_threat_library(self) -> None:
        tree = ast.parse(inspect.getsource(main))
        pushing = {
            function.name
            for function in ast.walk(tree)
            if isinstance(function, ast.FunctionDef)
            for call in ast.walk(function)
            if isinstance(call, ast.Attribute)
            and call.attr in ("push_model_tree", "align_workspace")
        }
        self.assertEqual(pushing, set(self.PUSHED_BY_COMMANDS))

    def test_no_source_a_command_pushes_is_a_carrier_the_gate_withholds(self) -> None:
        self.assertFalse(
            set(self.PUSHED_BY_COMMANDS.values()) & {source for _, _, source, _ in GATED_CARRIERS}
        )

    def test_what_a_command_s_source_owns_is_the_same_gated_or_as_loaded(self) -> None:
        loaded = dataclasses.replace(
            EngineSettings(),
            attribute_registry=dict(DEFAULT_ATTRIBUTE_REGISTRY),
            attribute_registry_defaults=frozenset(DEFAULT_ATTRIBUTE_REGISTRY),
        )
        for source in self.PUSHED_BY_COMMANDS.values():
            owned = ArdoqModelMapper.default_owned_fields(source, loaded)
            self.assertTrue(owned)
            for flags in (FakeFlags(), FakeFlags(**every_gated_flag_on())):
                gated = ardoq_settings(flags, loaded)
                self.assertEqual(ArdoqModelMapper.default_owned_fields(source, gated), owned)


class RegistryMergeTest(ConfigSandbox):
    def test_published_entries_sit_over_the_defaults(self) -> None:
        merged, defaulted = RegistryManager.merged_attributes(
            {"sys_id": "SN_ID", "tags.cost": "Cost"}
        )
        self.assertEqual(merged["sys_id"], "SN_ID")
        self.assertEqual(merged["tags.cost"], "Cost")
        self.assertEqual(merged["dog_tag_apm"], "Dog_Tag_APM")
        self.assertNotIn("sys_id", defaulted)
        self.assertIn("dog_tag_apm", defaulted)
        self.assertEqual(defaulted, set(RegistryManager.DEFAULT_ATTRIBUTE_REGISTRY) - {"sys_id"})

    def test_a_loaded_registry_keeps_the_defaults_it_does_not_restate(self) -> None:
        def get_secret(key: str, default: Optional[str] = None) -> Optional[str]:
            return '{"tags.cost": "Cost"}' if key == "ATTRIBUTE_REGISTRY" else default

        secrets = MagicMock()
        secrets.get_secret.side_effect = get_secret
        registry = RegistryManager(secrets)
        self.assertEqual(registry.attribute_registry["tags.cost"], "Cost")
        self.assertEqual(registry.attribute_registry["csdm_class"], "CSDM_Class")
        self.assertEqual(
            registry.attribute_defaults, frozenset(RegistryManager.DEFAULT_ATTRIBUTE_REGISTRY)
        )


class ClientFieldsTest(ConfigSandbox):
    """Pushes through the fake Ardoq, whose upserts merge customFields field by field."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {"cost": "Cost_Center"}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = TYPE_ID
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.server = FakeArdoq()
        self.ws = self.server.create_workspace("Estate")
        patcher = patch("ardoq_sync.sync.client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def client(self, clear: bool = True) -> ArdoqClient:
        return ArdoqClient(
            base_url_override=BASE_URL,
            token_override="t",
            session=fake_session(self.server),
            clear_unsourced_fields=clear,
        )

    def stored_fields(self) -> Dict[str, Any]:
        component = self.server.component_named(self.ws, "Billing")
        assert component is not None
        fields: Dict[str, Any] = component.get("customFields") or {}
        return fields

    def push(self, client: ArdoqClient, extra: Optional[Dict[str, Any]] = None) -> None:
        client.push_model_tree([make_node(name="Billing", extra_fields=extra or {})], self.ws)

    def test_a_dropped_value_is_emptied_and_a_survey_answer_is_kept(self) -> None:
        self.server.contexts[self.ws] = context(
            ["Cost_Center", *MAPPER_FIELDS, "Business_Criticality"]
        )
        self.push(self.client(), {"cost": "cc-1"})
        self.assertEqual(self.stored_fields()["Cost_Center"], "cc-1")
        self.stored_fields()["Business_Criticality"] = "Tier 1"

        self.push(self.client())
        self.assertIsNone(self.stored_fields()["Cost_Center"])
        self.assertEqual(self.stored_fields()["Business_Criticality"], "Tier 1")

    def test_without_a_context_fields_are_sent_unchecked_and_kept(self) -> None:
        with self.assertLogs("ardoq_sync.sync.client.ArdoqClient", "WARNING") as logs:
            self.push(self.client(), {"cost": "cc-1"})
            self.push(self.client())
        self.assertEqual(self.stored_fields()["Cost_Center"], "cc-1")
        self.assertIn("Could not read the fields of workspace", "".join(logs.output))

    def test_the_fields_are_read_once_per_workspace(self) -> None:
        self.server.contexts[self.ws] = context(["Cost_Center"])
        client = self.client()
        first = client.fetch_workspace_fields(self.ws)
        self.server.contexts[self.ws] = context(["Other"])
        self.assertIs(client.fetch_workspace_fields(self.ws), first)

    def test_a_context_without_fields_is_reported(self) -> None:
        self.server.contexts[self.ws] = {"componentTypes": []}
        with self.assertLogs("ardoq_sync.sync.client.ArdoqClient", "WARNING") as logs:
            self.assertIsNone(self.client().fetch_workspace_fields(self.ws))
        self.assertIn("lists no fields", "".join(logs.output))


class MultiClientFlagTest(ConfigSandbox):
    def test_the_flag_reaches_every_environment_client(self) -> None:
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": BASE_URL, "token": "t", "org_label": None},
            3: {"url": "https://uat.ardoq.test", "token": "t", "org_label": None},
        }
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                flags = FakeFlags(**{FF_FEATURE_CLEAR_UNSOURCED_FIELDS: enabled})
                multi = ArdoqMultiClient(flags, session=MagicMock())
                self.assertEqual(
                    {env.client._clear_unsourced_fields for env in multi.environments()},
                    {enabled},
                )

    def test_no_environment_client_removes_a_link_while_a_switch_of_the_aligner_is_off(
        self,
    ) -> None:
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": BASE_URL, "token": "t", "org_label": None},
            3: {"url": "https://uat.ardoq.test", "token": "t", "org_label": None},
        }
        for aligner, deletion in ((True, True), (True, False), (False, True)):
            with self.subTest(aligner=aligner, deletion=deletion):
                switches = {
                    FF_FEATURE_MODEL_ALIGNER: aligner,
                    FF_FEATURE_ALIGNER_ORPHAN_DELETION: deletion,
                }
                multi = ArdoqMultiClient(FakeFlags(**switches), session=MagicMock())
                self.assertEqual(
                    {env.client._delete_stale_links for env in multi.environments()},
                    {aligner and deletion},
                )
