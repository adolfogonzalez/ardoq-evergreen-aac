"""What the runners ask for in place of a source's name (ADR 0066): the run's
switches, the push of one tree as a value, the owners a source's description
names, what the mapper is told of single fields, and the reference types a
feature's sources own."""

import dataclasses
import unittest
from datetime import datetime, timezone
from typing import Any, List, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import FakeFlags, make_node
from test_manager import StubConnector

from ardoq_sync.architecture.cloud_network_catalogue import NETWORK_KIND, network_type_key
from ardoq_sync.architecture_decisions import (
    GOVERNS_REFERENCE_SETTING,
    STANDING_FIELDS,
    STANDING_UNREAD_FIELD,
)
from ardoq_sync.azure_migrate_fields import DEPENDENCY_REFERENCE_SETTING
from ardoq_sync.connectors import iriusrisk
from ardoq_sync.connectors.entrio import EntrioConnector
from ardoq_sync.default_registries import (
    KEPT_WHILE_UNREAD,
    KIND_TYPE_KEYS,
    PATH_ONLY_FIELDS,
    STRUCTURED_PATH_PREFIXES,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.feature_manifest import FEATURES, OWNED_REFERENCES, OwnedReference
from ardoq_sync.kubernetes_attributes import STRUCTURED_PATH_PREFIX
from ardoq_sync.lucid_design_attributes import (
    CONSISTENCY_OWNER,
    CONSISTENCY_RESOURCE_TYPES,
)
from ardoq_sync.lucid_design_attributes import SOURCE as DESIGN_SOURCE
from ardoq_sync.openshift_attributes import (
    PLATFORM_FIELD,
    PLATFORM_PATH_PREFIX,
    RECORD_KEPT_ATTRIBUTES,
    RECORD_UNREAD_FIELD,
)
from ardoq_sync.security_findings.catalog import FINDING_TYPE, findings_owner
from ardoq_sync.source_descriptors import (
    SOURCE_NAMES,
    SOURCES,
    THREAT_INTEL_SOURCE,
    OwnedApart,
    apart_owner,
    reads_native_delta,
)
from ardoq_sync.sync import run_switches
from ardoq_sync.sync.client import node_owner
from ardoq_sync.sync.design_workspace import decided_flags
from ardoq_sync.sync.entrio_enrichment import cleansed_trees
from ardoq_sync.sync.gated_defaults import refuse_shared_reference_type
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.native_delta import native_delta_source
from ardoq_sync.sync.tree_alignment import TreePush
from ardoq_sync.sync.tree_references import NETWORK_SOURCES, OWNED_REFERENCE_SETTINGS
from ardoq_sync.sync.tree_threats import TreeThreats
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ALIGNER_ORPHAN_DELETION,
    FF_FEATURE_CLEANSING,
    FF_FEATURE_CLEAR_UNSOURCED_FIELDS,
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
    FF_FEATURE_MODEL_ALIGNER,
    FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS,
    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
)

SWITCHES = (
    (run_switches.aligner_on, FF_FEATURE_MODEL_ALIGNER),
    (run_switches.orphan_deletion_on, FF_FEATURE_ALIGNER_ORPHAN_DELETION),
    (run_switches.clear_unsourced_on, FF_FEATURE_CLEAR_UNSOURCED_FIELDS),
)


class TestTheSwitches(unittest.TestCase):
    def test_each_switch_reads_its_own_flag_and_is_on_unless_turned_off(self) -> None:
        for switch, flag in SWITCHES:
            with self.subTest(flag=flag):
                unset = FakeFlags()
                self.assertTrue(switch(unset))
                self.assertEqual(unset.calls, [flag])
                self.assertFalse(switch(FakeFlags(**{flag: False})))
                others = {other: False for _, other in SWITCHES if other != flag}
                self.assertTrue(switch(FakeFlags(**others)))

    def test_what_is_missing_is_judged_only_with_both_switches_on(self) -> None:
        self.assertTrue(run_switches.orphans_judged(FakeFlags()))
        for flag in (FF_FEATURE_MODEL_ALIGNER, FF_FEATURE_ALIGNER_ORPHAN_DELETION):
            self.assertFalse(run_switches.orphans_judged(FakeFlags(**{flag: False})), flag)


class TestCleansing(unittest.TestCase):
    def test_the_roots_are_cleansed_unless_cleansing_is_switched_off(self) -> None:
        nodes = [make_node("a", "A")]
        cleansed = [make_node("b", "B")]
        enrichment = MagicMock()
        with patch(
            "ardoq_sync.sync.entrio_enrichment.cleansed_roots", return_value=cleansed
        ) as roots:
            self.assertIs(cleansed_trees(FakeFlags(), nodes, enrichment), cleansed)
            roots.assert_called_once_with(nodes, enrichment)
            off = FakeFlags(**{FF_FEATURE_CLEANSING: False})
            self.assertIs(cleansed_trees(off, nodes, enrichment), nodes)
            self.assertEqual(off.calls, [FF_FEATURE_CLEANSING])
            roots.assert_called_once()


class TestOneTreesPush(unittest.TestCase):
    def test_a_push_says_nothing_it_was_not_given_and_cannot_be_changed(self) -> None:
        now = datetime(2026, 12, 22, tzinfo=timezone.utc)
        nodes = [make_node("a", "A")]
        push = TreePush(now=now, workspace_id="ws", source="AWS", nodes=nodes)
        self.assertEqual(
            dataclasses.asdict(push),
            {
                "now": now,
                "workspace_id": "ws",
                "source": "AWS",
                "nodes": [dataclasses.asdict(nodes[0])],
                "also_owned": (),
                "replaced": (),
                "unread_types": (),
                "unread_lines": None,
                "listed_whole": None,
                "every_type": False,
                "fold": False,
                "rewritten": (),
                "former_names": None,
                "names_as_read": None,
                "untold_types": None,
                "stood_for": None,
            },
        )
        self.assertIs(push.nodes, nodes)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            push.source = "Azure"  # type: ignore[misc]

    def test_threat_intelligence_is_owned_only_by_a_tree_that_holds_all_of_it(self) -> None:
        self.assertEqual(TreeThreats.owners(True), (THREAT_INTEL_SOURCE,))
        self.assertEqual(TreeThreats.owners(False), ())


class Designs(StubConnector):
    """The designs' connector, built to read the designs or not."""

    design_kits_skipped = 0

    def __init__(self, on: bool) -> None:
        super().__init__(DESIGN_SOURCE)
        self.design_workspace = on


class TestWhatTheManagerAsks(unittest.TestCase):
    def test_the_designs_flag_is_decided_by_the_connector_that_was_built(self) -> None:
        aws = StubConnector("AWS")
        self.assertEqual(
            decided_flags([aws, Designs(True)]), {FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: True}
        )
        self.assertEqual(
            decided_flags([aws, Designs(False)]), {FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: False}
        )
        self.assertEqual(decided_flags([aws]), {FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: False})

    def test_only_a_source_read_as_changes_is_one_by_its_description(self) -> None:
        self.assertEqual([name for name in SOURCE_NAMES if reads_native_delta(name)], ["Entrio"])
        self.assertFalse(reads_native_delta("NoSuchSource"))

    def test_only_a_connector_with_the_whole_interface_is_read_as_changes(self) -> None:
        class Partial:
            def fetch_full_catalog(self) -> List[Any]:
                return []

        self.assertIsNone(native_delta_source(Partial()))
        self.assertIsNone(native_delta_source(StubConnector("Entrio")))
        whole = EntrioConnector.__new__(EntrioConnector)
        self.assertIs(native_delta_source(whole), whole)


class TestWhoOwnsWhatASourcePushes(unittest.TestCase):
    def test_the_descriptions_name_the_owners_the_sources_write_under(self) -> None:
        apart = {source.name: source.owned_apart for source in SOURCES if source.owned_apart}
        self.assertEqual(
            apart,
            {
                iriusrisk.SOURCE_NAME: (
                    OwnedApart(iriusrisk.LIBRARY_SOURCE_NAME, iriusrisk.LIBRARY_RESOURCE_TYPES),
                ),
                DESIGN_SOURCE: (OwnedApart(CONSISTENCY_OWNER, CONSISTENCY_RESOURCE_TYPES),),
            },
        )

    def test_a_type_pushed_for_another_owner_is_that_owner_s(self) -> None:
        cases: Tuple[Tuple[str, Any, str], ...] = (
            ("IriusRisk", "Threat", "IriusRiskLibrary"),
            ("IriusRisk", "Weakness", "IriusRiskLibrary"),
            ("IriusRisk", "Countermeasure", "IriusRiskLibrary"),
            ("IriusRisk", "IriusRiskComponent", "IriusRisk"),
            ("IriusRisk", None, "IriusRisk"),
            ("AWS", "Threat", "AWS"),
            ("Lucidchart", "LucidDesignConsistency", "Lucidchart design consistency"),
            ("Lucidchart", "LucidDesignFinding", "Lucidchart design consistency"),
            ("Lucidchart", "Shape", "Lucidchart"),
            ("Azure", "LucidDesignFinding", "Azure"),
            ("AWS", FINDING_TYPE, findings_owner("AWS")),
            ("Lucidchart", FINDING_TYPE, findings_owner("Lucidchart")),
            ("NoSuchSource", "Threat", "NoSuchSource"),
        )
        for source, resource_type, owner in cases:
            with self.subTest(source=source, resource_type=resource_type):
                self.assertEqual(node_owner(source, resource_type), owner)
        self.assertIsNone(apart_owner("AWS", "Threat"))
        self.assertIsNone(apart_owner("IriusRisk", None))
        self.assertIsNone(apart_owner("NoSuchSource", "Threat"))
        self.assertEqual(apart_owner("IriusRisk", "Threat"), "IriusRiskLibrary")


class TestWhatTheMapperIsTold(unittest.TestCase):
    def test_the_tables_hold_the_fields_of_the_modules_that_define_them(self) -> None:
        self.assertEqual(STRUCTURED_PATH_PREFIXES, (STRUCTURED_PATH_PREFIX, PLATFORM_PATH_PREFIX))
        self.assertEqual(PATH_ONLY_FIELDS, {PLATFORM_FIELD})
        self.assertEqual(
            KEPT_WHILE_UNREAD,
            {
                RECORD_UNREAD_FIELD: RECORD_KEPT_ATTRIBUTES,
                STANDING_UNREAD_FIELD: STANDING_FIELDS,
            },
        )
        self.assertEqual(KIND_TYPE_KEYS, ((NETWORK_KIND, network_type_key),))

    def test_a_mark_for_an_unread_record_is_no_field_of_the_component(self) -> None:
        marked = make_node("n", "N", extra_fields={RECORD_UNREAD_FIELD: True, "region": "eu"})
        flat = ArdoqModelMapper._flat_extras(marked)
        self.assertNotIn(RECORD_UNREAD_FIELD, flat)
        self.assertEqual(flat["region"], "eu")

    def test_a_kind_a_model_states_comes_before_what_the_source_calls_it(self) -> None:
        plain = make_node("n", "N", source="AWS", resource_type="vpc", depth=2)
        self.assertEqual(ArdoqModelMapper.type_registry_keys(plain)[0], "AWS_vpc_2")
        stated = make_node(
            "n",
            "N",
            source="AWS",
            resource_type="vpc",
            depth=2,
            extra_fields={NETWORK_KIND: "Network"},
        )
        self.assertEqual(
            ArdoqModelMapper.type_registry_keys(stated)[:2],
            [network_type_key("AWS", "Network"), "AWS_vpc_2"],
        )
        for unusable in ("", 7, None):
            with self.subTest(kind=unusable):
                node = make_node(
                    "n",
                    "N",
                    source="AWS",
                    resource_type="vpc",
                    depth=2,
                    extra_fields={NETWORK_KIND: unusable},
                )
                self.assertEqual(ArdoqModelMapper.type_registry_keys(node)[0], "AWS_vpc_2")


class TestTheReferencesAFeatureOwns(unittest.TestCase):
    def test_the_manifest_names_the_features_that_own_a_reference_type(self) -> None:
        self.assertEqual(
            OWNED_REFERENCES,
            (
                (
                    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
                    OwnedReference(DEPENDENCY_REFERENCE_SETTING, ("VMware",)),
                ),
                (
                    FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS,
                    OwnedReference(GOVERNS_REFERENCE_SETTING, ("ServiceNow",)),
                ),
            ),
        )
        self.assertEqual(
            [feature.flag for feature in FEATURES if feature.owned_reference is not None],
            [
                FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
                FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS,
            ],
        )

    def test_a_shared_type_is_refused_in_these_words(self) -> None:
        owned = OwnedReference("vmware_dependency_reference_type", ("VMware",))
        settings = dataclasses.replace(
            EngineSettings(),
            vmware_dependency_reference_type="Depends On",
            calm_reference_type_uses="Depends On",
        )
        with self.assertRaises(ConfigurationError) as refused:
            refuse_shared_reference_type(settings, "feature.x.enabled", owned)
        self.assertEqual(
            str(refused.exception),
            "VMWARE_DEPENDENCY_REFERENCE_TYPE must not be the reference type of "
            "CALM_REFERENCE_TYPE_USES while feature.x.enabled is on: the VMware source "
            "removes its own references of that type when its tree no longer states them, "
            "and would take the others for them. Give one of the two a type of its own.",
        )
        # A type no other setting holds, and a setting that holds none, are let be.
        alone = dataclasses.replace(settings, calm_reference_type_uses="Uses")
        refuse_shared_reference_type(alone, "feature.x.enabled", owned)
        unset = dataclasses.replace(settings, vmware_dependency_reference_type=None)
        refuse_shared_reference_type(unset, "feature.x.enabled", owned)

    def test_the_settings_a_source_may_own_are_the_network_s_and_the_manifest_s(self) -> None:
        self.assertEqual(OWNED_REFERENCE_SETTINGS[DEPENDENCY_REFERENCE_SETTING], ("VMware",))
        self.assertEqual(OWNED_REFERENCE_SETTINGS[GOVERNS_REFERENCE_SETTING], ("ServiceNow",))
        others = {
            setting: sources
            for setting, sources in OWNED_REFERENCE_SETTINGS.items()
            if setting not in (DEPENDENCY_REFERENCE_SETTING, GOVERNS_REFERENCE_SETTING)
        }
        self.assertEqual(len(others), 5)
        self.assertEqual(set(others.values()), {NETWORK_SOURCES})


if __name__ == "__main__":
    unittest.main()
