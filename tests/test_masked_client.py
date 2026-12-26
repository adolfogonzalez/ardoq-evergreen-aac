"""What goes to a development or test Ardoq environment is masked, and what goes
to UAT and production never is (ADR 0061).

Through the fake Ardoq: production, QA and DEV side by side, one model fanned
out to the three. Ardoq itself was not written to; see ``docs/testing.md``."""

import copy
import hashlib
import json
import logging
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import patch

import requests
from _catalog_doubles import scripted
from _fake_ardoq import FakeArdoq, FakeArdoqAdapter
from _masked_warehouse import scrubbed
from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node
from test_manager import StubConnector, bare_manager

from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.config import Config
from ardoq_sync.masking.classification import Classification
from ardoq_sync.masking.names import NamesInText, base_names
from ardoq_sync.masking.policy import (
    KEY_FINGERPRINT_STATE,
    MASKED_SOURCES_STATE,
    MASKING_STATE_KEY,
    STATE_MASKED,
    STATE_OFF,
    STATE_REVERTING,
    STATE_UNMASKED,
    environment_masking,
    key_fingerprint,
    maskable,
    masking_key,
    masks_primary,
    recorded_fingerprint,
    recorded_sources,
    recorded_states,
    state_changes,
)
from ardoq_sync.masking.pseudonyms import (
    KEY_SETTING,
    KIND_NAME,
    KIND_TEXT,
    NAME_PREFIX,
    Pseudonymizer,
)
from ardoq_sync.models import ResourceNode, source_qualified_names
from ardoq_sync.sync.aligner import NAMES_HIDDEN_STATE_KEY, ModelAligner
from ardoq_sync.sync.catalog_ops import delete_operations, upsert_operations
from ardoq_sync.sync.client import ArdoqClient, provenance_of
from ardoq_sync.sync.link_sets import CrossWorkspaceLink
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.masked_client import BATCH_ID_PREFIX, MaskedEnvironmentClient
from ardoq_sync.sync.masked_forms import TREE_MARK_LABEL
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.pushed_names import PUSHED_NAMES_STATE_KEY
from ardoq_sync.sync.tree_references import TreeReferences
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ENVIRONMENT_MASKING,
    FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV,
    FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_QA,
)
from ardoq_sync.utils.logging import AUDIT_LOG_NAME

PROD, UAT, QA, DEV = 4, 3, 2, 1
URLS = {
    PROD: "https://prod.ardoq.test",
    QA: "https://qa.ardoq.test",
    DEV: "https://dev.ardoq.test",
}
# Every environment a test deploys, by priority.
URLS_OF: Dict[int, str] = dict(URLS)
KEY = "11" * 32
FINGERPRINT = key_fingerprint(Pseudonymizer(bytes.fromhex(KEY)))
WS = "ws"
ACCOUNT_ID = "acct-123456789012"
HOST_ID = "arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc"
OWNER = "Ada Lovelace"
ADDRESS = "ada.lovelace@example.com"
# Every value of the model below that a masked environment must never be sent.
REAL = (
    "Payments Account",
    "vm-prod-01",
    OWNER,
    ADDRESS,
    "10.1.2.3",
    "123456789012",
    "i-0abc",
    "launch-code",
)
MASKING_ON = {FF_FEATURE_ENVIRONMENT_MASKING: True}
UNMASK_DEV = {**MASKING_ON, FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV: True}


def estate() -> List[ResourceNode]:
    return [
        make_node(
            ACCOUNT_ID,
            "Payments Account",
            source="AWS",
            resource_type="Account",
            extra_fields={"active_state": "active"},
        ),
        make_node(
            HOST_ID,
            "vm-prod-01",
            depth=1,
            source="AWS",
            parent_id=ACCOUNT_ID,
            resource_type="Instance",
            description=f"Host 10.1.2.3 of {ADDRESS}",
            extra_fields={
                "technology_owner": OWNER,
                "ip_address": "10.1.2.3",
                "active_state": "active",
                "tbm_actual_cost": 120.5,
                "not_classified": "launch-code",
            },
        ),
    ]


class Source:
    def __init__(self, **values: str) -> None:
        self._values = values

    def get_secret(self, name: str) -> Optional[str]:
        return self._values.get(name)


class TestPolicy(unittest.TestCase):
    def test_nothing_is_masked_without_a_key_while_the_feature_is_off(self) -> None:
        self.assertEqual(environment_masking(FakeFlags(), None, [PROD, QA, DEV]), {})
        self.assertEqual(environment_masking(FakeFlags(**MASKING_ON), KEY, []), {})
        self.assertEqual(environment_masking(FakeFlags(), KEY, [PROD, UAT]), {})
        self.assertEqual(environment_masking(FakeFlags(), None, [PROD]), {})

    def test_the_feature_on_with_nothing_it_can_mask_is_refused_and_audited(self) -> None:
        # A single tenant configured without a number is production: with the
        # feature on it went on being sent real values, and nothing said so.
        for priorities, key in (([PROD], KEY), ([PROD], None), ([PROD, UAT], KEY)):
            with (
                self.subTest(priorities=priorities, key=bool(key)),
                self.assertLogs(AUDIT_LOG_NAME, level=logging.INFO) as audit,
                self.assertRaises(ConfigurationError) as raised,
            ):
                environment_masking(FakeFlags(**MASKING_ON), key, priorities)
            message = str(raised.exception)
            for named in (FF_FEATURE_ENVIRONMENT_MASKING, "ARDOQ_BASE_URL_1", "ARDOQ_BASE_URL"):
                self.assertIn(named, message)
            self.assertNotIn(KEY, message)
            (event,) = [json.loads(record.getMessage()) for record in audit.records]
            self.assertEqual(
                (event["event"], event["reason"]),
                ("masking.environment.refused", "no_maskable_environment"),
            )

    def test_a_missing_key_is_audited_too(self) -> None:
        with (
            self.assertLogs(AUDIT_LOG_NAME, level=logging.INFO) as audit,
            self.assertRaises(ConfigurationError),
        ):
            environment_masking(FakeFlags(**MASKING_ON), None, [PROD, DEV])
        (event,) = [json.loads(record.getMessage()) for record in audit.records]
        self.assertEqual(
            (event["event"], event["reason"]), ("masking.environment.refused", "no_key")
        )

    def test_public_domains_left_out_are_refused_only_with_the_feature_on(self) -> None:
        # The settings leave a value masking cannot use out and say why
        # (test_config); with the feature off nothing is masked and the run
        # goes on, with it on the hosts the operator listed would be masked.
        fault = "ARDOQ_MASKING_PUBLIC_DOMAINS is a comma-separated list of domain names."
        held = environment_masking(FakeFlags(), KEY, [PROD, DEV], (), fault)
        self.assertEqual({entry.state for entry in held.values()}, {STATE_REVERTING})
        with (
            self.assertLogs(AUDIT_LOG_NAME, level=logging.INFO) as audit,
            self.assertRaisesRegex(ConfigurationError, "^ARDOQ_MASKING_PUBLIC_DOMAINS is a"),
        ):
            environment_masking(FakeFlags(**MASKING_ON), KEY, [PROD, DEV], (), fault)
        (event,) = [json.loads(record.getMessage()) for record in audit.records]
        self.assertEqual(
            (event["event"], event["reason"]), ("masking.environment.refused", "public_domains")
        )

    def test_with_the_feature_off_an_environment_is_only_renamed_back(self) -> None:
        held = environment_masking(FakeFlags(), KEY, [PROD, QA, DEV])
        self.assertEqual(sorted(held), [DEV, QA])
        self.assertEqual({entry.state for entry in held.values()}, {STATE_REVERTING})
        self.assertFalse(any(entry.masked for entry in held.values()))

    def test_dev_and_qa_are_masked_and_uat_and_production_never_are(self) -> None:
        masked = environment_masking(FakeFlags(**MASKING_ON), KEY, [PROD, UAT, QA, DEV])
        self.assertEqual(sorted(masked), [DEV, QA])
        self.assertTrue(all(entry.masked for entry in masked.values()))
        # No flag reaches UAT or production: there is none to set.
        every_flag = {
            **MASKING_ON,
            FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV: False,
            FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_QA: False,
        }
        self.assertEqual(
            sorted(environment_masking(FakeFlags(**every_flag), KEY, [PROD, UAT, QA, DEV])),
            [DEV, QA],
        )

    def test_each_switch_unmasks_its_own_environment(self) -> None:
        masked = environment_masking(FakeFlags(**UNMASK_DEV), KEY, [PROD, QA, DEV])
        self.assertEqual(
            {priority: entry.state for priority, entry in masked.items()},
            {DEV: STATE_UNMASKED, QA: STATE_MASKED},
        )
        flags = FakeFlags(**MASKING_ON, **{FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_QA: True})
        masked = environment_masking(flags, KEY, [PROD, QA, DEV])
        self.assertEqual((masked[DEV].masked, masked[QA].masked), (True, False))

    def test_a_masked_environment_may_be_the_only_one_or_the_authoritative_one(self) -> None:
        for priorities in ([DEV], [QA, DEV], [PROD, 5], [UAT, 10], [7]):
            with self.subTest(priorities=priorities):
                masked = environment_masking(FakeFlags(**MASKING_ON), KEY, priorities)
                self.assertEqual(sorted(masked), maskable(priorities))
                self.assertTrue(all(entry.masked for entry in masked.values()))
        self.assertTrue(masks_primary(FakeFlags(**MASKING_ON), [QA, DEV]))
        self.assertTrue(masks_primary(FakeFlags(**UNMASK_DEV), [DEV]))
        self.assertFalse(masks_primary(FakeFlags(**MASKING_ON), [PROD, DEV]))
        self.assertFalse(masks_primary(FakeFlags(), [DEV]))
        self.assertFalse(masks_primary(FakeFlags(**MASKING_ON), []))

    def test_an_environment_without_a_name_has_no_switch_and_stays_masked(self) -> None:
        every_switch = {**UNMASK_DEV, FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_QA: True}
        masked = environment_masking(FakeFlags(**every_switch), KEY, [PROD, 5, 10])
        self.assertEqual({p: entry.masked for p, entry in masked.items()}, {5: True, 10: True})

    def test_masking_without_the_key_is_refused(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, KEY_SETTING):
            environment_masking(FakeFlags(**MASKING_ON), None, [PROD, QA, DEV])
        # Unmasked for now or not: the key is needed to find what it holds masked.
        with self.assertRaisesRegex(ConfigurationError, KEY_SETTING):
            environment_masking(FakeFlags(**UNMASK_DEV), "", [DEV])

    def test_the_public_domains_reach_the_pseudonyms_of_every_masked_environment(self) -> None:
        masked = environment_masking(
            FakeFlags(**MASKING_ON), KEY, [QA, DEV], ("vendorfake.example",)
        )
        for priority in (QA, DEV):
            pseudonyms = masked[priority].pseudonymizer
            self.assertEqual(pseudonyms.public_domains, ("vendorfake.example",))
            self.assertEqual(
                pseudonyms.text("see a.vendorfake.example"), "see a.vendorfake.example"
            )
        plain = environment_masking(FakeFlags(**MASKING_ON), KEY, [DEV])[DEV].pseudonymizer
        self.assertNotEqual(plain.text("see a.vendorfake.example"), "see a.vendorfake.example")

    def test_every_masked_environment_of_a_deployment_shares_its_pseudonyms(self) -> None:
        masked = environment_masking(FakeFlags(**MASKING_ON), KEY, [QA, DEV])
        self.assertEqual(
            masked[DEV].pseudonymizer.name("vm-prod-01"),
            masked[QA].pseudonymizer.name("vm-prod-01"),
        )

    def test_the_key_is_read_checked_and_never_repeated(self) -> None:
        self.assertEqual(masking_key(Source(**{KEY_SETTING: f" {KEY.upper()} "})), KEY)  # type: ignore[arg-type]
        self.assertIsNone(masking_key(Source()))  # type: ignore[arg-type]
        with self.assertRaises(ConfigurationError) as raised:
            masking_key(Source(**{KEY_SETTING: "not-a-key"}))  # type: ignore[arg-type]
        self.assertIn(KEY_SETTING, str(raised.exception))
        self.assertNotIn("not-a-key", str(raised.exception))

    def test_a_fingerprint_tells_two_keys_apart_and_gives_neither_away(self) -> None:
        first = key_fingerprint(Pseudonymizer(bytes.fromhex(KEY)))
        second = key_fingerprint(Pseudonymizer(bytes.fromhex("22" * 32)))
        self.assertRegex(first, r"^[0-9a-f]{16}$")
        self.assertNotEqual(first, second)
        self.assertEqual(first, key_fingerprint(Pseudonymizer(bytes.fromhex(KEY))))
        self.assertNotIn(first, KEY)
        # The same digits no pseudonym starts with.
        self.assertNotIn(first, Pseudonymizer(bytes.fromhex(KEY)).name("fingerprint"))

    def test_a_change_of_state_is_found_once(self) -> None:
        both = {DEV: STATE_MASKED, QA: STATE_MASKED}
        self.assertEqual(
            state_changes({}, both), [(DEV, None, STATE_MASKED), (QA, None, STATE_MASKED)]
        )
        self.assertEqual(state_changes(both, both), [])
        self.assertEqual(
            state_changes(both, {DEV: STATE_UNMASKED, QA: STATE_MASKED}),
            [(DEV, STATE_MASKED, STATE_UNMASKED)],
        )
        # The feature switched off and the renaming back done: said once.
        self.assertEqual(
            state_changes(both, {}), [(DEV, STATE_MASKED, STATE_OFF), (QA, STATE_MASKED, STATE_OFF)]
        )
        self.assertEqual(state_changes({}, {}), [])

    def test_a_state_of_any_type_is_read_without_failing(self) -> None:
        # A list is not hashable: looked up in a set, it stopped the run.
        held = {"1": ["masked"], "2": {"state": "masked"}, "5": STATE_MASKED, "6": 7, "x": None}
        self.assertEqual(recorded_states(held), {5: STATE_MASKED})
        self.assertEqual(recorded_sources({"sources": ["b", "a", 3, "", "a"]}), ["a", "b"])
        self.assertEqual(recorded_sources({"sources": "AWS"}), [])
        self.assertEqual(recorded_sources(None), [])

    def test_what_a_run_kept_is_read_back_and_nonsense_is_not(self) -> None:
        kept = {"1": STATE_MASKED, "2": STATE_REVERTING, "3": "nonsense", "x": STATE_MASKED}
        self.assertEqual(recorded_states(kept), {DEV: STATE_MASKED, QA: STATE_REVERTING})
        self.assertEqual(recorded_states(None), {})
        self.assertEqual(recorded_states([STATE_MASKED]), {})
        self.assertEqual(recorded_fingerprint({**kept, "key": "ab" * 8}), "ab" * 8)
        self.assertIsNone(recorded_fingerprint(kept))
        self.assertIsNone(recorded_fingerprint({"key": 7}))


class TestWhatARunWorksOutFromItsModel(unittest.TestCase):
    def test_a_component_says_who_pushed_it_as_what(self) -> None:
        self.assertEqual(provenance_of("Host\nSource: AWS | Type: Instance"), ("AWS", "Instance"))
        # The last line counts: a component taken over says so below the first.
        self.assertEqual(
            provenance_of("Source: AWS | Type: Instance\nSource: VMware | Type: VirtualMachine"),
            ("VMware", "VirtualMachine"),
        )
        for description in ("no provenance here", "", None, 7):
            self.assertIsNone(provenance_of(description))

    def test_the_names_a_node_takes_beside_another_sources_are_its_models_too(self) -> None:
        node = make_node(HOST_ID, "vm-prod-01", source="AWS", resource_type="Instance")
        qualified, digested = source_qualified_names(node)
        self.assertEqual(qualified, "vm-prod-01 (AWS)")
        self.assertTrue(digested.startswith("vm-prod-01 (AWS)"))
        self.assertNotEqual(digested, qualified)
        self.assertEqual(source_qualified_names(node), (qualified, digested))


class ThreeEnvironments(ConfigSandbox):
    """Production, QA and DEV, each a fake Ardoq holding one workspace."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {
            "technology_owner": "Technology_Owner",
            "ip_address": "IP_Address",
            "active_state": "Active_State",
            "tbm_actual_cost": "TBM_Actual_Cost",
            "not_classified": "Mystery",
        }
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        Config.ARDOQ_ENVIRONMENTS = {
            priority: {"url": url, "token": "t", "org_label": None}
            for priority, url in URLS.items()
        }
        Config.ARDOQ_MASKING_KEY = KEY
        self.servers = {priority: FakeArdoq() for priority in URLS}
        self.session = requests.Session()
        for priority, url in URLS.items():
            self.servers[priority].workspaces[WS] = {"_id": WS, "name": "w", "componentModel": "m"}
            self.session.mount(url, FakeArdoqAdapter(self.servers[priority]))
        for target in (
            "ardoq_sync.sync.client.time.sleep",
            "ardoq_sync.sync.multi_client.time.sleep",
        ):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)
        # One key for the deployment: DEV and QA are sent the same pseudonyms.
        self.pseudonyms = {priority: Pseudonymizer(bytes.fromhex(KEY)) for priority in (DEV, QA)}

    def unread(self, flags: Optional[Mapping[str, bool]] = None) -> ArdoqMultiClient:
        """The fan-out as it is built: not yet handed the record of the names
        of the masked trees, without which it pushes no tree masked."""
        return ArdoqMultiClient(FakeFlags(**(flags or {})), session=self.session)

    def multi(self, flags: Optional[Mapping[str, bool]] = None) -> ArdoqMultiClient:
        """The fan-out of a first run: the record it is handed is empty. A
        test of a record hands it its own."""
        multi = self.unread(flags)
        multi.read_departed_names(None)
        return multi

    def masked_client(self, multi: ArdoqMultiClient, priority: int) -> MaskedEnvironmentClient:
        return multi._masked[priority]  # pyright: ignore[reportPrivateUsage]

    def push(
        self,
        flags: Optional[Mapping[str, bool]] = None,
        nodes: Optional[List[ResourceNode]] = None,
    ) -> ArdoqMultiClient:
        multi = self.multi(flags)
        multi.push_model_tree(estate() if nodes is None else nodes, WS)
        return multi

    def held(self, priority: int) -> Dict[str, Dict[str, Any]]:
        return {c["name"]: c for c in self.servers[priority].components_in(WS)}

    def ids(self, priority: int) -> List[str]:
        return sorted(c["_id"] for c in self.servers[priority].components_in(WS))

    def sent(self, priority: int) -> str:
        return json.dumps(self.servers[priority].batch_requests)

    def deletes(self, priority: int) -> List[Any]:
        return [
            entry
            for request in self.servers[priority].batch_requests
            for entry in request.get("components", {}).get("delete", [])
        ]


class TestMaskedPush(ThreeEnvironments):
    def test_with_the_feature_off_every_environment_holds_the_model(self) -> None:
        multi = self.push()
        for priority in URLS:
            self.assertEqual(sorted(self.held(priority)), ["Payments Account", "vm-prod-01"])
        self.assertEqual(multi.masking_states(None), {})

    def test_the_references_a_tree_no_longer_states_are_looked_for_by_the_names_held(
        self,
    ) -> None:
        # Each environment matches the tree's nodes to its own components by
        # name: a masked one is given the nodes under the names it holds, or it
        # would match none and remove nothing, and production the model's.
        multi = self.push(MASKING_ON)
        given: Dict[str, List[str]] = {}

        def reconcile(client: ArdoqClient, *args: Any) -> TreeReferences:
            given[client.base_url] = sorted(node.name for node in args[1])
            return TreeReferences(deleted=1 if client.base_url == URLS[PROD] else 0)

        with patch.object(
            ArdoqClient, "reconcile_tree_references", autospec=True, side_effect=reconcile
        ):
            result = multi.reconcile_tree_references(WS, estate(), "AWS", ("Peers With",), 9, "d")
        self.assertEqual(result.deleted, 1)
        self.assertEqual(given[URLS[PROD]], ["Payments Account", "vm-prod-01"])
        for priority in (QA, DEV):
            with self.subTest(priority=priority):
                self.assertEqual(given[URLS[priority]], sorted(self.held(priority)))
                self.assertNotIn("vm-prod-01", given[URLS[priority]])

    def test_production_holds_the_model_and_dev_and_qa_hold_pseudonyms(self) -> None:
        self.push(MASKING_ON)
        host = self.held(PROD)["vm-prod-01"]
        self.assertEqual(host["customFields"]["Technology_Owner"], OWNER)
        self.assertEqual(host["customFields"]["TBM_Actual_Cost"], 120.5)
        self.assertIn(ADDRESS, host["description"])
        for priority in (QA, DEV):
            masker = self.pseudonyms[priority]
            with self.subTest(priority=priority):
                held = self.held(priority)
                self.assertEqual(
                    sorted(held),
                    sorted([masker.name("Payments Account"), masker.name("vm-prod-01")]),
                )
                fields = held[masker.name("vm-prod-01")]["customFields"]
                self.assertEqual(fields["Technology_Owner"], masker.name(OWNER))
                self.assertEqual(fields["IP_Address"], masker.address("10.1.2.3"))
                self.assertTrue(fields["IP_Address"].startswith("10."))
                self.assertEqual(fields["Active_State"], "active")
                self.assertEqual(fields["TBM_Actual_Cost"], masker.cost(120.5))
                self.assertNotEqual(fields["TBM_Actual_Cost"], 120.5)
                # The mapper's own field, by the classification's mapper_fields.
                self.assertEqual(fields["Inherent_Risk_Score"], 1)
        # One key for the deployment: a name is one pseudonym in both.
        self.assertEqual(sorted(self.held(QA)), sorted(self.held(DEV)))

    def test_an_account_under_a_domain_of_the_estate_is_found_in_small_letters(self) -> None:
        # The tree names a host under corpfake, so an account written with
        # that domain in small letters is one; a backslash between two other
        # words stays, and so does one after a cloud's name the tree's hosts
        # are under (web01.aws.corpfake.example), which is no estate's.
        text = "runs as corpfake\\svc_fake, either\\or bin\\Release, aws\\pipelines"
        nodes = estate()
        nodes.append(
            make_node(
                "host-2",
                "web01.aws.corpfake.example",
                depth=1,
                source="AWS",
                parent_id=ACCOUNT_ID,
                resource_type="Instance",
                description=text,
            )
        )
        self.push(MASKING_ON, nodes)
        masker = self.pseudonyms[DEV]
        description = self.held(DEV)[masker.name("web01.aws.corpfake.example")]["description"]
        self.assertIn(
            f"runs as {masker.name('corpfake')}\\{masker.name('svc_fake')}, either\\or "
            "bin\\Release, aws\\pipelines",
            description,
        )
        self.assertNotIn("svc_fake", self.sent(DEV))
        self.assertIn("corpfake\\\\svc_fake", self.sent(PROD))
        # A view knows no tree: it finds neither (ADR 0061).
        self.assertEqual(scrubbed(text), text)

    def test_public_domains_the_settings_left_out_stop_only_a_masked_run(self) -> None:
        # The fan-out hands the settings' fault on to the rules (TestPolicy).
        Config.ARDOQ_MASKING_PUBLIC_DOMAINS_FAULT = (
            "ARDOQ_MASKING_PUBLIC_DOMAINS is a comma-separated list of domain names."
        )
        self.unread()
        with self.assertRaisesRegex(ConfigurationError, "^ARDOQ_MASKING_PUBLIC_DOMAINS is a"):
            self.unread(MASKING_ON)

    def test_a_host_under_a_public_domain_the_operator_adds_is_kept(self) -> None:
        nodes = estate()
        nodes[1].description = "docs at wiki.vendorfake.example, served by db01.corpfake.example"
        Config.ARDOQ_MASKING_PUBLIC_DOMAINS = ("vendorfake.example",)
        self.push(MASKING_ON, nodes)
        masker = Pseudonymizer(bytes.fromhex(KEY), ("vendorfake.example",))
        description = self.held(DEV)[masker.name("vm-prod-01")]["description"]
        self.assertIn(
            f"docs at wiki.vendorfake.example, served by {masker.name('db01.corpfake.example')}",
            description,
        )
        self.assertNotIn("db01.corpfake.example", self.sent(DEV))

    def test_a_field_nobody_classified_is_masked(self) -> None:
        self.push(MASKING_ON)
        masker = self.pseudonyms[DEV]
        fields = self.held(DEV)[masker.name("vm-prod-01")]["customFields"]
        self.assertEqual(fields["Mystery"], masker.name("launch-code"))
        self.assertEqual(self.held(PROD)["vm-prod-01"]["customFields"]["Mystery"], "launch-code")

    def test_a_description_keeps_its_provenance_and_loses_its_addresses(self) -> None:
        self.push(MASKING_ON)
        masker = self.pseudonyms[DEV]
        description = self.held(DEV)[masker.name("vm-prod-01")]["description"]
        self.assertTrue(description.endswith("Source: AWS | Type: Instance"))
        self.assertIn(masker.address("10.1.2.3"), description)
        self.assertIn(masker.email(ADDRESS), description)

    def test_nothing_real_is_sent_to_a_masked_environment(self) -> None:
        # Everything the environment was sent, the identifiers a batch names its
        # own components by included: those are cloud resource IDs.
        self.push(MASKING_ON)
        for priority in (QA, DEV):
            sent = self.sent(priority)
            self.assertIn(BATCH_ID_PREFIX, sent)
            for value in REAL:
                with self.subTest(priority=priority, value=value):
                    self.assertNotIn(value, sent)
        self.assertIn(HOST_ID, self.sent(PROD))

    def test_the_tree_keeps_its_shape(self) -> None:
        self.push(MASKING_ON)
        masker = self.pseudonyms[DEV]
        held = self.held(DEV)
        self.assertEqual(
            held[masker.name("vm-prod-01")]["parent"], held[masker.name("Payments Account")]["_id"]
        )

    def test_a_second_run_changes_nothing(self) -> None:
        self.push(MASKING_ON)
        before = {priority: self.ids(priority) for priority in URLS}
        names = sorted(self.held(DEV))
        self.push(MASKING_ON)
        self.assertEqual({priority: self.ids(priority) for priority in URLS}, before)
        self.assertEqual(sorted(self.held(DEV)), names)
        self.assertEqual(self.deletes(DEV), [])

    def test_the_nodes_of_the_model_are_never_changed(self) -> None:
        nodes = estate()
        self.push(MASKING_ON, nodes)
        self.assertEqual([node.name for node in nodes], ["Payments Account", "vm-prod-01"])
        self.assertEqual(nodes[1].extra_fields["technology_owner"], OWNER)

    def test_a_name_the_classification_keeps_is_sent_as_it_is(self) -> None:
        region = make_node("r1", "West Europe", source="Azure", resource_type="Region")
        finding = make_node(
            "f1",
            f"Open port on 10.1.2.3 reported by {ADDRESS}",
            source="AWS",
            resource_type="SecurityFinding",
        )
        self.push(MASKING_ON, [region, finding])
        masker = self.pseudonyms[DEV]
        self.assertEqual(
            sorted(self.held(DEV)),
            sorted(
                [
                    "West Europe",
                    f"Open port on {masker.address('10.1.2.3')} "
                    f"reported by {masker.email(ADDRESS)}",
                ]
            ),
        )


def vmware_tree() -> List[ResourceNode]:
    """A datacenter, a host and two machines, described as the connector
    describes them: by their names."""
    return [
        make_node(
            "dc",
            "DC-East",
            source="VMware",
            resource_type="Datacenter",
            description="VMware datacenter: DC-East",
        ),
        make_node(
            "h9",
            "esx01.corp.example.com",
            depth=1,
            source="VMware",
            parent_id="dc",
            resource_type="HostSystem",
            description="VMware host: esx01.corp.example.com",
            extra_fields={"drift_summary": "esx01.corp.example.com left DC-East for dc-east"},
        ),
        make_node(
            "v1",
            "web (DC-East)",
            depth=2,
            source="VMware",
            parent_id="h9",
            resource_type="VirtualMachine",
            description="VMware vm: web on esx01.corp.example.com, beside webserver",
        ),
        make_node(
            "v2",
            "web (esx01.corp.example.com)",
            depth=2,
            source="VMware",
            parent_id="h9",
            resource_type="VirtualMachine",
            description="VMware vm: web",
        ),
    ]


class TestTheNamesOfATreeInItsText(ThreeEnvironments):
    """A connector writes a component's name into its description, and into
    the description of what runs on it. Free text is searched for addresses by
    their shape; these were sent as they were."""

    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = {**Config.ATTRIBUTE_REGISTRY, "drift_summary": "Drift_Summary"}
        self.push(MASKING_ON, vmware_tree())
        self.masker = self.pseudonyms[DEV]
        self.host = self.masker.name("esx01.corp.example.com")
        self.site = self.masker.name("DC-East")

    def described(self, name: str) -> str:
        description: str = self.held(DEV)[self.masker.name(name)]["description"]
        return description.split("\n")[0]

    def test_a_component_is_described_by_its_pseudonym(self) -> None:
        self.assertEqual(self.described("DC-East"), f"VMware datacenter: {self.site}")
        self.assertEqual(self.described("esx01.corp.example.com"), f"VMware host: {self.host}")

    def test_another_component_of_the_tree_is_named_by_the_pseudonym_it_is_held_under(self) -> None:
        described = self.described("web (DC-East)")
        self.assertIn(f"on {self.host}", described)
        self.assertIn(self.host, self.held(DEV))

    def test_a_name_told_apart_from_a_namesake_is_found_as_the_connector_wrote_it(self) -> None:
        web = self.masker.name("web")
        self.assertEqual(self.described("web (esx01.corp.example.com)"), f"VMware vm: {web}")
        self.assertTrue(self.described("web (DC-East)").startswith(f"VMware vm: {web} on "))

    def test_a_word_that_only_holds_a_name_is_left(self) -> None:
        self.assertTrue(self.described("web (DC-East)").endswith("beside webserver"))

    def test_free_text_in_a_field_loses_the_names_too_however_they_are_cased(self) -> None:
        fields = self.held(DEV)[self.host]["customFields"]
        self.assertEqual(fields["Drift_Summary"], f"{self.host} left {self.site} for {self.site}")

    def test_no_name_of_the_tree_is_sent_anywhere(self) -> None:
        for priority in (QA, DEV):
            sent = self.sent(priority)
            for name in ("esx01", "corp.example.com", "DC-East", "web ", 'web"', "web)"):
                with self.subTest(priority=priority, name=name):
                    self.assertNotIn(name, sent)
        self.assertIn("VMware host: esx01.corp.example.com", self.sent(PROD))

    def test_production_and_the_model_are_as_they_were(self) -> None:
        held = self.held(PROD)["esx01.corp.example.com"]
        self.assertTrue(held["description"].startswith("VMware host: esx01.corp.example.com"))


class TestNamesInText(unittest.TestCase):
    def names(self) -> NamesInText:
        return NamesInText(
            {
                "db": "M1",
                "db primary": "M2",
                "[edge] gw": "M3",
                "10.0.0.1": "M4",
                "same": "same",
                "--": "M5",
            }
        )

    def test_the_longest_name_is_taken_and_each_only_as_whole_words(self) -> None:
        names = self.names()
        self.assertEqual(names.replaced("db primary and db, dbx, xdb"), "M2 and M1, dbx, xdb")
        self.assertEqual(names.replaced("(db)/db:db"), "(M1)/M1:M1")
        self.assertEqual(
            names.replaced("on 10.0.0.1, not 110.0.0.1 or 10.0.0.10"),
            "on M4, not 110.0.0.1 or 10.0.0.10",
        )

    def test_a_name_in_brackets_is_found_by_what_stands_between_them(self) -> None:
        self.assertEqual(self.names().replaced("via edge] gw."), "via M3.")
        self.assertEqual(self.names().replaced("[edge] gw"), "M3")

    def test_a_name_kept_as_it_is_and_a_name_without_a_letter_replace_nothing(self) -> None:
        self.assertEqual(self.names().replaced("same -- same"), "same -- same")
        self.assertFalse(NamesInText({"same": "same", "--": "x"}))
        self.assertEqual(NamesInText({}).replaced("db"), "db")
        self.assertEqual(self.names().replaced(""), "")

    def test_a_long_text_is_searched_once(self) -> None:
        names = NamesInText({f"host-{n}": f"M{n}" for n in range(5000)})
        text = " ".join(f"host-{n} runs host-{n}x" for n in range(2000))
        replaced = names.replaced(text)
        self.assertIn("M1999 runs host-1999x", replaced)
        self.assertNotIn(" host-7 ", replaced)

    def test_what_a_name_was_before_it_was_told_apart(self) -> None:
        self.assertEqual(base_names("web (Prod)"), ["web"])
        self.assertEqual(base_names("web (Prod) (VMware)"), ["web (Prod)", "web"])
        self.assertEqual(base_names("web"), [])
        self.assertEqual(base_names("(x)"), [])


class TestSwitching(ThreeEnvironments):
    def test_unmasking_renames_in_place_and_masking_again_does_too(self) -> None:
        self.push(MASKING_ON)
        dev, qa = self.ids(DEV), self.ids(QA)
        masked_names = sorted(self.held(DEV))

        with self.assertLogs(AUDIT_LOG_NAME, level=logging.INFO) as audit:
            self.push(UNMASK_DEV)
        self.assertEqual(sorted(self.held(DEV)), ["Payments Account", "vm-prod-01"])
        self.assertEqual(self.ids(DEV), dev)
        self.assertEqual(self.held(DEV)["vm-prod-01"]["customFields"]["Technology_Owner"], OWNER)
        self.assertIn(ADDRESS, self.held(DEV)["vm-prod-01"]["description"])
        renamed = [json.loads(r.getMessage()) for r in audit.records]
        renamed = [r for r in renamed if r["event"] == "ardoq.masking.renamed"]
        self.assertEqual(
            [(r["environment"], r["state"], r["count"]) for r in renamed],
            [("DEV", STATE_UNMASKED, "2")],
        )
        # QA has its own switch and stays as it was.
        self.assertEqual(self.ids(QA), qa)
        self.assertNotIn("vm-prod-01", self.held(QA))

        self.push(MASKING_ON)
        self.assertEqual(sorted(self.held(DEV)), masked_names)
        self.assertEqual(self.ids(DEV), dev)
        self.assertEqual(self.deletes(DEV), [])
        masker = self.pseudonyms[DEV]
        fields = self.held(DEV)[masker.name("vm-prod-01")]["customFields"]
        self.assertEqual(fields["Technology_Owner"], masker.name(OWNER))

    def test_an_environment_first_masked_after_it_held_real_names_is_renamed(self) -> None:
        self.push()
        dev = self.ids(DEV)
        self.push(MASKING_ON)
        masker = self.pseudonyms[DEV]
        self.assertEqual(
            sorted(self.held(DEV)),
            sorted([masker.name("Payments Account"), masker.name("vm-prod-01")]),
        )
        self.assertEqual(self.ids(DEV), dev)
        self.assertEqual(self.deletes(DEV), [])

    def test_what_a_person_added_to_a_component_survives_the_switch(self) -> None:
        self.push(MASKING_ON)
        masker = self.pseudonyms[DEV]
        component = self.held(DEV)[masker.name("vm-prod-01")]
        component.setdefault("customFields", {})["Dashboard_Note"] = "keep me"
        self.push(UNMASK_DEV)
        self.assertEqual(self.held(DEV)["vm-prod-01"]["customFields"]["Dashboard_Note"], "keep me")

    def test_a_component_held_under_both_forms_is_left_once(self) -> None:
        # A run that stopped half way, or a person, left both forms behind.
        self.push(MASKING_ON)
        self.push(UNMASK_DEV, [estate()[0]])
        masker = self.pseudonyms[DEV]
        server = self.servers[DEV]
        account = self.held(DEV)["Payments Account"]["_id"]
        twin = "c-twin"
        server.components[twin] = {
            "_id": twin,
            "name": "vm-prod-01",
            "rootWorkspace": WS,
            "parent": account,
            "description": "Left behind\n\nSource: AWS | Type: Instance",
        }
        self.assertIn(masker.name("vm-prod-01"), self.held(DEV))
        self.push(UNMASK_DEV)
        self.assertEqual(sorted(self.held(DEV)), ["Payments Account", "vm-prod-01"])
        self.assertEqual(self.held(DEV)["vm-prod-01"]["_id"], twin)

    def test_another_owners_component_of_the_same_name_is_not_renamed(self) -> None:
        self.push(MASKING_ON)
        server = self.servers[DEV]
        server.components["c-manual"] = {
            "_id": "c-manual",
            "name": "Somebody's sketch",
            "rootWorkspace": WS,
            "description": "Drawn by hand",
        }
        server.components["c-other"] = {
            "_id": "c-other",
            "name": "vm-prod-01",
            "rootWorkspace": WS,
            "description": "Another tool's\n\nSource: VMware | Type: VirtualMachine",
        }
        self.push(MASKING_ON)
        held = {c["_id"]: c["name"] for c in server.components_in(WS)}
        self.assertEqual(held["c-manual"], "Somebody's sketch")
        self.assertEqual(held["c-other"], "vm-prod-01")
        self.assertEqual(len(held), 4)


class TestFlatItems(ThreeEnvironments):
    ITEMS = [{"name": "vm-prod-01", "type": "VirtualMachine"}, {"name": "vm-prod-02"}]

    def upserts(self, source: str = "VMware") -> List[Dict[str, Any]]:
        return upsert_operations(self.ITEMS, WS, source=source)

    def test_flat_items_are_upserted_under_their_pseudonyms(self) -> None:
        self.multi(MASKING_ON).push_batch(self.upserts(), WS)
        masker = self.pseudonyms[DEV]
        self.assertEqual(sorted(self.held(PROD)), ["vm-prod-01", "vm-prod-02"])
        self.assertEqual(
            sorted(self.held(DEV)), sorted([masker.name("vm-prod-01"), masker.name("vm-prod-02")])
        )
        self.assertNotIn("vm-prod", self.sent(DEV))

    def test_a_source_whose_names_are_kept_is_sent_as_it_is(self) -> None:
        self.multi(MASKING_ON).push_batch(self.upserts("Collibra"), WS)
        self.assertEqual(sorted(self.held(DEV)), ["vm-prod-01", "vm-prod-02"])

    def test_flat_items_switch_in_place_both_ways(self) -> None:
        self.multi(MASKING_ON).push_batch(self.upserts(), WS)
        ids, names = self.ids(DEV), sorted(self.held(DEV))
        self.multi(UNMASK_DEV).push_batch(self.upserts(), WS)
        self.assertEqual(sorted(self.held(DEV)), ["vm-prod-01", "vm-prod-02"])
        self.assertEqual(self.ids(DEV), ids)
        self.multi(MASKING_ON).push_batch(self.upserts(), WS)
        self.assertEqual(sorted(self.held(DEV)), names)
        self.assertEqual(self.ids(DEV), ids)
        self.assertEqual(self.deletes(DEV), [])

    def test_a_delete_by_name_finds_the_pseudonym(self) -> None:
        multi = self.multi(MASKING_ON)
        multi.push_batch(self.upserts(), WS)
        multi.push_batch(delete_operations([self.ITEMS[0]], WS), WS, deletion_reason="catalog_gc")
        masker = self.pseudonyms[DEV]
        self.assertEqual(sorted(self.held(PROD)), ["vm-prod-02"])
        self.assertEqual(sorted(self.held(DEV)), [masker.name("vm-prod-02")])
        self.assertNotIn("vm-prod", self.sent(DEV))

    def test_a_delete_by_name_that_names_no_workspace_is_not_sent(self) -> None:
        multi = self.multi(MASKING_ON)
        multi.push_batch(self.upserts(), WS)
        operation = {
            "op": "delete",
            "type": "component",
            "match": {"type": "component", "where": {"name": "vm-prod-01"}},
        }
        sent_before = len(self.servers[DEV].batch_requests)
        with self.assertLogs("ardoq_sync.sync.masked_client", level=logging.WARNING) as logs:
            self.masked_client(multi, DEV).push_batch([operation])
        self.assertEqual(len(self.servers[DEV].batch_requests), sent_before)
        self.assertNotIn("vm-prod-01", "\n".join(logs.output))

    def test_an_operation_by_id_goes_as_it_is(self) -> None:
        multi = self.multi(MASKING_ON)
        multi.push_batch(self.upserts(), WS)
        masker = self.pseudonyms[DEV]
        component_id = self.held(DEV)[masker.name("vm-prod-01")]["_id"]
        operation = {
            "op": "delete",
            "type": "component",
            "match": {"type": "component", "where": {"_id": component_id}},
        }
        self.masked_client(multi, DEV).push_batch([operation], WS, deletion_reason="orphan")
        self.assertEqual(sorted(self.held(DEV)), [masker.name("vm-prod-02")])


class TestTheRestOfTheFanOut(ThreeEnvironments):
    def test_orphans_are_deleted_under_the_names_each_environment_holds(self) -> None:
        multi = self.push(MASKING_ON)
        multi.delete_owned_components(WS, ["vm-prod-01"], ["AWS"])
        masker = self.pseudonyms[DEV]
        self.assertEqual(sorted(self.held(PROD)), ["Payments Account"])
        self.assertEqual(sorted(self.held(DEV)), [masker.name("Payments Account")])
        self.assertEqual(len(self.held(QA)), 1)

    def test_unread_components_are_marked_under_the_names_each_environment_holds(self) -> None:
        multi = self.push(MASKING_ON)
        changed = multi.mark_unread_components(
            WS, ["vm-prod-01"], "AWS", {"Instance": "Not read on the last run."}
        )
        self.assertEqual(changed, 1)
        masker = self.pseudonyms[DEV]
        self.assertIn(
            "Not read on the last run.", self.held(DEV)[masker.name("vm-prod-01")]["description"]
        )
        self.assertNotIn("vm-prod-01", self.sent(DEV))

    def test_the_names_an_environment_may_hold_are_every_form_of_each(self) -> None:
        multi = self.multi(UNMASK_DEV)
        masker = self.pseudonyms[DEV]
        name = f"db of {ADDRESS}"
        long_name = f"{NAME_PREFIX}{masker.digest('longer', name)[:24]}"
        long_text = f"{masker.text(name)} ~{masker.digest('qualifier', name)[:8]}"
        self.assertEqual(
            self.masked_client(multi, DEV).stored_names([name]),
            sorted({name, masker.name(name), masker.text(name), long_name, long_text}),
        )
        # A kept name an earlier version pushed with the digest of a node's ID
        # it ends with as it was: its account keyed, never shown in part.
        peer = "Peering to 777788883333 [0123abcd]"
        stored = self.masked_client(multi, DEV).stored_names([peer])
        self.assertIn(masker.text(peer, identity=True), stored)
        self.assertNotIn(masker.text(peer), stored)

    def test_a_link_between_workspaces_joins_the_pseudonyms(self) -> None:
        for server in self.servers.values():
            server.workspaces["repos"] = {"_id": "repos", "name": "r", "componentModel": "m"}
        multi = self.push(MASKING_ON)
        repository = make_node("repo-1", "payments-api", source="VMware", resource_type="Repo")
        multi.push_model_tree([repository], "repos")
        link = CrossWorkspaceLink(estate()[1], repository)
        result = multi.reconcile_cross_workspace_links([link], WS, "repos", 2, None)
        self.assertEqual(result.created, 1)
        masker = self.pseudonyms[DEV]
        server = self.servers[DEV]
        ends = {c["_id"]: c["name"] for c in server.components.values()}
        linked = [
            (ends[r["source"]], ends[r["target"]])
            for r in server.references.values()
            if r.get("type") == 2
        ]
        self.assertEqual(linked, [(masker.name("vm-prod-01"), masker.name("payments-api"))])
        self.assertNotIn("payments-api", self.sent(DEV))

    def test_the_environments_are_handed_out_as_they_are_held(self) -> None:
        # Backup, restore and the readiness checks read and write what an
        # environment holds, and are not given the masking client.
        multi = self.multi(MASKING_ON)
        self.assertEqual([env.priority for env in multi.environments()], [PROD, QA, DEV])
        for env in multi.environments():
            self.assertNotIsInstance(env.client, MaskedEnvironmentClient)

    def test_a_configuration_that_cannot_be_masked_builds_no_client(self) -> None:
        Config.ARDOQ_MASKING_KEY = None
        with self.assertRaisesRegex(ConfigurationError, KEY_SETTING):
            self.multi(MASKING_ON)
        # With the feature off the same configuration is what it always was.
        self.multi().close()


class TestCatchUp(ThreeEnvironments):
    def test_an_environment_that_missed_a_delete_keeps_what_the_model_still_names(self) -> None:
        multi = self.push(MASKING_ON)
        masker = self.pseudonyms[DEV]
        multi.carry_drift([DEV])
        # The model still names both: nothing the environment holds is an orphan,
        # though it holds neither under the model's name.
        multi.reconcile_carried_orphans(WS, ["Payments Account", "vm-prod-01"], ["AWS"])
        self.assertEqual(len(self.held(DEV)), 2)
        multi.carry_drift([DEV])
        multi.reconcile_carried_orphans(WS, ["Payments Account"], ["AWS"])
        self.assertEqual(sorted(self.held(DEV)), [masker.name("Payments Account")])

    def test_flat_items_an_environment_missed_deleting_are_found_by_what_it_holds(self) -> None:
        items = [{"name": f"vm-prod-{number:02d}"} for number in range(1, 7)]
        multi = self.multi(MASKING_ON)
        multi.push_batch(upsert_operations(items, WS, source="VMware"), WS)
        masker = self.pseudonyms[DEV]
        kept = [str(item["name"]) for item in items[1:]]
        multi.carry_drift([DEV])
        multi.reconcile_carried_flat_items(WS, kept, "VMware")
        self.assertEqual(sorted(self.held(DEV)), sorted(masker.name(name) for name in kept))


class TestStates(ThreeEnvironments):
    def events(self, multi: ArdoqMultiClient, previous: object) -> List[Dict[str, Any]]:
        with self.assertLogs(AUDIT_LOG_NAME, level=logging.INFO) as audit:
            multi.masking_states(previous)
        return [json.loads(record.getMessage()) for record in audit.records]

    def test_each_change_of_state_is_audited_by_the_environment_and_no_value(self) -> None:
        multi = self.multi(MASKING_ON)
        events = self.events(multi, None)
        self.assertEqual(
            [(e["event"], e["environment"], e["previous"], e["state"]) for e in events],
            [
                ("ardoq.masking.state_changed", "DEV", "none", STATE_MASKED),
                ("ardoq.masking.state_changed", "QA", "none", STATE_MASKED),
            ],
        )
        for event in events:
            self.assertEqual(
                sorted(event), ["environment", "event", "previous", "source", "state", "ts"]
            )
        states = multi.masking_states(None)
        # The key is on record by its fingerprint, and by nothing else.
        self.assertEqual(
            states, {"1": STATE_MASKED, "2": STATE_MASKED, KEY_FINGERPRINT_STATE: FINGERPRINT}
        )
        self.assertNotIn(KEY, json.dumps(states))

        unmasked = self.events(self.multi(UNMASK_DEV), states)
        self.assertEqual(
            [(e["environment"], e["previous"], e["state"]) for e in unmasked],
            [("DEV", STATE_MASKED, STATE_UNMASKED)],
        )
        off = self.events(self.multi(), states)
        self.assertEqual(
            [(e["environment"], e["state"]) for e in off],
            [("DEV", STATE_REVERTING), ("QA", STATE_REVERTING)],
        )

    def test_a_run_that_sees_no_change_says_nothing(self) -> None:
        multi = self.multi(MASKING_ON)
        states = multi.masking_states(None)
        with self.assertNoLogs(AUDIT_LOG_NAME, level=logging.INFO):
            self.assertEqual(multi.masking_states(states), states)

    def test_no_key_reaches_a_log_line(self) -> None:
        with self.assertLogs(level=logging.DEBUG) as logs:
            multi = self.push(MASKING_ON)
            states = multi.masking_states(None)
            self.push(UNMASK_DEV)
            off = self.multi()
            off.masking_states(states)
            off.push_model_tree(estate(), WS)
        text = "\n".join(logs.output)
        self.assertNotIn(KEY, text)
        for pseudonym in (self.pseudonyms[DEV].name("vm-prod-01"), NAME_PREFIX):
            self.assertNotIn(pseudonym, text)

    def test_the_sync_keeps_the_states_with_its_state(self) -> None:
        record = SyncManager._record_masking  # pyright: ignore[reportPrivateUsage]

        def recorded(states: Mapping[str, str], state: Dict[str, Any]) -> Dict[str, Any]:
            def masking_states(previous: object) -> Mapping[str, str]:
                self.assertEqual(previous, state.get(MASKING_STATE_KEY))
                return states

            opened: List[Any] = []

            def opens(*given: object, opened: List[Any] = opened) -> None:
                opened.append(given)

            manager = SimpleNamespace(
                state=SimpleNamespace(
                    ardoq=SimpleNamespace(
                        masking_states=masking_states,
                        open_departed_names=opens,
                    ),
                    store="the store",
                    flags=FakeFlags(),
                    settings=Config.current(),
                    run_id="run-1",
                    publishes=True,
                ),
                _shared_warehouse=lambda: self.fail("no warehouse is asked for"),
            )
            record(manager, state)  # type: ignore[arg-type]
            # The record of the names is read from the store, for this run.
            self.assertEqual(opened, [("the store", state, "run-1")])
            return state

        # A deployment that never masked keeps nothing.
        self.assertEqual(recorded({}, {"other": 1}), {"other": 1})
        self.assertEqual(
            recorded({"1": STATE_MASKED}, {}), {MASKING_STATE_KEY: {"1": STATE_MASKED}}
        )
        # Switched off and renamed back: the key stays, empty, so it is said once.
        self.assertEqual(
            recorded({}, {MASKING_STATE_KEY: {"1": STATE_MASKED}}), {MASKING_STATE_KEY: {}}
        )


def fleet(hosts: int = 8) -> List[ResourceNode]:
    """An account and its hosts: enough of them that one going missing is far
    from the share that trips the deletion breaker."""
    nodes = [make_node(ACCOUNT_ID, "Payments Account", source="AWS", resource_type="Account")]
    nodes.extend(
        make_node(
            f"{HOST_ID}-{number}",
            f"vm-prod-{number:02d}",
            depth=1,
            source="AWS",
            parent_id=ACCOUNT_ID,
            resource_type="Instance",
            extra_fields={"technology_owner": OWNER},
        )
        for number in range(1, hosts + 1)
    )
    return nodes


# Where the runs of a test keep the record of the names of the masked trees:
# the store keeps it in a file of this name.
DEPARTED_STATE_KEY = "masking_departed_names"


class Stopped(BaseException):
    """A run stopped where it stood: nothing after it is done, as when its
    process is killed."""


class Deployment(ThreeEnvironments):
    """A deployment of the environments a test names, aligned as a run aligns.
    The record of the names that left a masked tree is kept from run to run
    of a test, as the sync state keeps it from job to job."""

    NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)

    def setUp(self) -> None:
        super().setUp()
        self.departed: object = None
        # How often a record of the names of a push was written ahead of a
        # run's end, the write before or after which the run is stopped, and
        # whether such a write fails.
        self.written_ahead = 0
        self.stop_before_ahead = 0
        self.stop_after_ahead = 0
        self.ahead_fails = False

    def deploy(self, *priorities: int) -> None:
        for priority in priorities:
            if priority not in self.servers:
                url = f"https://env{priority}.ardoq.test"
                self.servers[priority] = FakeArdoq()
                self.servers[priority].workspaces[WS] = {
                    "_id": WS,
                    "name": "w",
                    "componentModel": "m",
                }
                self.session.mount(url, FakeArdoqAdapter(self.servers[priority]))
                URLS_OF[priority] = url
        Config.ARDOQ_ENVIRONMENTS = {
            priority: {"url": URLS_OF[priority], "token": "t", "org_label": None}
            for priority in priorities
        }

    def run_once(
        self,
        flags: Optional[Mapping[str, bool]],
        nodes: List[ResourceNode],
        marks: Dict[str, str],
        state: Optional[Dict[str, Any]] = None,
        days: int = 0,
        full_run: bool = True,
        source: str = "AWS",
        whole: bool = False,
        **unread: Any,
    ) -> Dict[str, str]:
        """One run: the states read, the tree aligned, the states settled.
        ``state`` is the sync state the runs share, which here holds the
        record of the names of the masked trees too; ``marks`` the orphan
        marks. A ``whole`` run dates what left. ``unread`` is what the run
        says it did not read, as the aligner is told it; the aligner is kept
        in ``self.aligner``."""
        multi = self.multi(flags)
        kept = state if state is not None else {}
        kept[MASKING_STATE_KEY] = multi.masking_states(kept.get(MASKING_STATE_KEY))
        today = (self.NOW + timedelta(days=days)).date()

        def save(record: Dict[str, Any]) -> None:
            # As the store does: what is written is what the next run reads.
            kept[DEPARTED_STATE_KEY] = self.departed = json.loads(json.dumps(record))

        multi.read_departed_names(kept.get(DEPARTED_STATE_KEY, self.departed), today, save)
        # As the run keeps it: whether the source's last tree hid its names.
        names_hidden: Dict[str, bool] = kept.setdefault(NAMES_HIDDEN_STATE_KEY, {})
        # And what the last push named each node, for the runs that share a state.
        # The saved state holds it; the run works on what it read of it.
        disk: Dict[str, Any] = kept.setdefault(PUSHED_NAMES_STATE_KEY, {})
        pushed: Dict[str, Any] = json.loads(json.dumps(disk))

        def ahead(key: str, record: Optional[Dict[str, Any]]) -> bool:
            # As the store does, before the run ends.
            if self.ahead_fails:
                return False
            if self.stop_before_ahead == self.written_ahead + 1:
                raise Stopped
            if record is None:
                kept[PUSHED_NAMES_STATE_KEY].pop(key, None)
            else:
                kept[PUSHED_NAMES_STATE_KEY][key] = json.loads(json.dumps(record))
            self.written_ahead += 1
            if self.stop_after_ahead == self.written_ahead:
                raise Stopped
            return True

        self.aligner = ModelAligner(multi, names_hidden, pushed, ahead)
        try:
            updated = self.aligner.align_workspace(
                WS, nodes, source=source, marks=marks, now=self.NOW + timedelta(days=days), **unread
            )
        except Stopped:
            # The run's end never came: the saved state is what was written ahead.
            raise
        except BaseException:
            kept[PUSHED_NAMES_STATE_KEY] = json.loads(json.dumps(pushed))
            raise
        # As the store does: what is written is what the next run reads.
        kept[PUSHED_NAMES_STATE_KEY] = json.loads(json.dumps(pushed))
        if self.aligner.last_names_hidden is not None:
            names_hidden[f"{WS}|{source}"] = self.aligner.last_names_hidden
        kept[MASKING_STATE_KEY] = multi.settled_masking_states(full_run)
        multi.keep_departed_names(full_run and whole)
        assert updated is not None
        return updated


class TestAMaskedPrimary(Deployment):
    """A masked environment as the only one a deployment pushes to, or the one
    of the highest priority: what a run compares, it works out from its model."""

    def test_a_dev_only_deployment_is_masked_and_a_second_run_changes_nothing(self) -> None:
        self.deploy(DEV)
        masker = self.pseudonyms[DEV]
        marks = self.run_once(MASKING_ON, fleet(), {})
        self.assertEqual(marks, {})
        ids = self.ids(DEV)
        self.assertEqual(sorted(self.held(DEV)), sorted(masker.name(n.name) for n in fleet()))
        # Every component is found again under its pseudonym: none is made twice,
        # and none is taken for an orphan.
        marks = self.run_once(MASKING_ON, fleet(), marks)
        self.assertEqual((marks, self.ids(DEV)), ({}, ids))
        sent = self.sent(DEV)
        for real in ("Payments Account", "vm-prod-01", OWNER):
            self.assertNotIn(real, sent)

    def test_a_name_its_type_now_reads_as_text_keeps_the_pseudonym_it_is_held_under(
        self,
    ) -> None:
        # A type the classification file came to read as text (ADR 0062): the
        # component pushed before is found under its whole pseudonym and keeps
        # it, and nothing is pushed twice; a component pushed anew reads as text.
        self.deploy(DEV)
        classified = Classification.name_kind

        def hosts_as(kind: str) -> Callable[[Classification, str, str], str]:
            def name_kind(known: Classification, source: str, resource_type: str) -> str:
                if resource_type == "Instance":
                    return kind
                return classified(known, source, resource_type)

            return name_kind

        with patch.object(Classification, "name_kind", hosts_as(KIND_NAME)):
            marks = self.run_once(MASKING_ON, fleet(7), {})
        held, ids = sorted(self.held(DEV)), self.ids(DEV)
        self.assertIn(self.pseudonyms[DEV].name("vm-prod-01"), held)
        with patch.object(Classification, "name_kind", hosts_as(KIND_TEXT)):
            marks = self.run_once(MASKING_ON, fleet(), marks)
        self.assertEqual(marks, {})
        self.assertEqual(sorted(self.held(DEV)), sorted([*held, "vm-prod-08"]))
        self.assertEqual((len(self.ids(DEV)), set(ids) - set(self.ids(DEV))), (len(ids) + 1, set()))

    def test_a_component_the_model_drops_is_marked_and_deleted_under_its_pseudonym(self) -> None:
        self.deploy(DEV)
        masker = self.pseudonyms[DEV]
        marks = self.run_once(MASKING_ON, fleet(), {})
        gone = masker.name("vm-prod-08")
        marks = self.run_once(MASKING_ON, fleet(7), marks)
        # The run cannot know the name it had: it is marked as it is held.
        self.assertEqual(list(marks), [gone])
        self.assertIn(gone, self.held(DEV))
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=GC_STALE_DAYS_LIMIT)
        self.assertEqual(marks, {})
        self.assertNotIn(gone, self.held(DEV))
        self.assertEqual(len(self.held(DEV)), 8)
        self.assertNotIn("vm-prod-08", json.dumps(self.deletes(DEV)))

    def test_the_switch_renames_a_dev_only_deployment_both_ways_in_place(self) -> None:
        self.deploy(DEV)
        masker = self.pseudonyms[DEV]
        marks = self.run_once(MASKING_ON, fleet(), {})
        ids = self.ids(DEV)
        marks = self.run_once(UNMASK_DEV, fleet(), marks)
        self.assertEqual(sorted(self.held(DEV)), sorted(n.name for n in fleet()))
        marks = self.run_once(UNMASK_DEV, fleet(), marks)
        marks = self.run_once(MASKING_ON, fleet(), marks)
        self.assertEqual(sorted(self.held(DEV)), sorted(masker.name(n.name) for n in fleet()))
        self.assertEqual((marks, self.ids(DEV)), ({}, ids))

    def test_a_name_another_source_holds_is_qualified_the_same_way_every_run(self) -> None:
        self.deploy(DEV)
        masker = self.pseudonyms[DEV]
        # Another source's component, held under the pseudonym a host would take.
        self.servers[DEV].components["c-other"] = {
            "_id": "c-other",
            "name": masker.name("vm-prod-01"),
            "rootWorkspace": WS,
            "parent": None,
            "typeId": "ct-general",
            "description": "Source: VMware | Type: VirtualMachine",
        }
        marks = self.run_once(MASKING_ON, fleet(), {})
        qualified = masker.name("vm-prod-01 (AWS)")
        self.assertIn(qualified, self.held(DEV))
        ids = self.ids(DEV)
        marks = self.run_once(MASKING_ON, fleet(), marks)
        # The qualified name is the model's too: found again, and no orphan.
        self.assertEqual((marks, self.ids(DEV)), ({}, ids))
        other = self.held(DEV)[masker.name("vm-prod-01")]
        self.assertEqual(other["description"], "Source: VMware | Type: VirtualMachine")

    def test_two_masked_environments_share_the_names_a_run_can_no_longer_work_out(self) -> None:
        self.deploy(QA, DEV)
        masker = self.pseudonyms[QA]
        marks = self.run_once(MASKING_ON, fleet(), {})
        marks = self.run_once(MASKING_ON, fleet(7), marks)
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=GC_STALE_DAYS_LIMIT)
        for priority in (QA, DEV):
            with self.subTest(priority=priority):
                self.assertNotIn(masker.name("vm-prod-08"), self.held(priority))
                self.assertEqual(len(self.held(priority)), 8)
        self.assertEqual(marks, {})

    def test_a_run_reads_the_environment_that_holds_real_names_when_one_does(self) -> None:
        # QA masked and of the higher priority, DEV unmasked by its switch.
        self.deploy(QA, DEV)
        masker = self.pseudonyms[QA]
        marks = self.run_once(UNMASK_DEV, fleet(), {})
        self.assertIn("vm-prod-08", self.held(DEV))
        marks = self.run_once(UNMASK_DEV, fleet(7), marks)
        # Read from DEV, the orphan has its name, which QA finds its own form of.
        self.assertEqual(list(marks), ["vm-prod-08"])
        marks = self.run_once(UNMASK_DEV, fleet(7), marks, days=GC_STALE_DAYS_LIMIT)
        self.assertNotIn("vm-prod-08", self.held(DEV))
        self.assertNotIn(masker.name("vm-prod-08"), self.held(QA))
        self.assertEqual((len(self.held(DEV)), len(self.held(QA))), (8, 8))

    def test_an_environment_beyond_production_is_masked_and_production_is_read(self) -> None:
        self.deploy(5, PROD)
        masker = self.pseudonyms[DEV]
        marks = self.run_once(MASKING_ON, fleet(), {})
        self.assertEqual(sorted(self.held(5)), sorted(masker.name(n.name) for n in fleet()))
        self.assertEqual(sorted(self.held(PROD)), sorted(n.name for n in fleet()))
        ids = (self.ids(5), self.ids(PROD))
        marks = self.run_once(MASKING_ON, fleet(), marks)
        self.assertEqual((marks, (self.ids(5), self.ids(PROD))), ({}, ids))

    def test_a_backup_reads_a_masked_primary_as_it_is_held(self) -> None:
        self.deploy(DEV)
        self.run_once(MASKING_ON, fleet(), {})
        multi = self.multi(MASKING_ON)
        masker = self.pseudonyms[DEV]
        self.assertEqual(
            sorted(c["name"] for c in multi.fetch_components(WS)),
            sorted(masker.name(n.name) for n in fleet()),
        )
        self.assertEqual(
            sorted(c["name"] for c in multi.held_as_modelled(WS, fleet())),
            sorted(n.name for n in fleet()),
        )

    def test_a_component_left_under_its_real_name_is_masked_with_the_rest(self) -> None:
        self.deploy(DEV)
        masker = self.pseudonyms[DEV]
        marks = self.run_once(None, fleet(), {})
        # The model drops a host while the deployment is not masked yet.
        marks = self.run_once(None, fleet(7), marks)
        self.assertEqual(list(marks), ["vm-prod-08"])
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=1)
        self.assertNotIn("vm-prod-08", self.held(DEV))
        self.assertIn(masker.name("vm-prod-08"), self.held(DEV))
        # Its mark, made under its real name, still finds it when it is due.
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=GC_STALE_DAYS_LIMIT)
        self.assertNotIn(masker.name("vm-prod-08"), self.held(DEV))
        self.assertEqual(len(self.held(DEV)), 8)


class TestAMaskedPrimaryAfterARunThatDidNotReadAll(Deployment):
    """A run that could not list a kind, or held every kind back because it
    read something it could not type, keeps what it lacks of it in a masked
    environment as in any other: the component is found under its pseudonym,
    and one known to have stood in a tree that listed its kind whole is
    found gone, and said gone, by the name the tree knows."""

    def test_a_kind_that_was_not_read_keeps_its_components_under_their_pseudonyms(
        self,
    ) -> None:
        self.deploy(DEV)
        gone = self.pseudonyms[DEV].name("vm-prod-08")
        cases: Tuple[Tuple[Dict[str, Any], str], ...] = (
            ({"unread_types": ["Instance"]}, "Instance"),
            # A source that names its types in no set case, naming it otherwise.
            ({"unread_types": ["INSTANCE"], "case_insensitive_types": True}, "INSTANCE"),
            # Held back: something it read had no type.
            ({"every_type_unread": True}, "Instance"),
        )
        for unread, counted in cases:
            with self.subTest(unread=unread):
                marks = self.run_once(MASKING_ON, fleet(), {})
                for days in (0, GC_STALE_DAYS_LIMIT):
                    marks = self.run_once(MASKING_ON, fleet(7), marks, days=days, **unread)
                    self.assertEqual(marks, {})
                    self.assertEqual(self.aligner.last_spared, [gone])
                    self.assertEqual(self.aligner.last_spared_kinds, {counted: 1})
                    self.assertIn(gone, self.held(DEV))
                self.assertNotIn("vm-prod-08", self.sent(DEV))

    def test_one_a_tree_listed_whole_is_said_gone_by_its_name_in_any_case(self) -> None:
        self.deploy(DEV)
        gone = self.pseudonyms[DEV].name("vm-prod-08")
        for stated, fold in (("Instance", False), ("INSTANCE", True)):
            unread: Dict[str, Any] = {
                "unread_types": [stated],
                "case_insensitive_types": fold,
                "listed_whole": {stated: ["vm-prod-08"]},
            }
            with self.subTest(stated=stated):
                marks = self.run_once(MASKING_ON, fleet(), {})
                marks = self.run_once(MASKING_ON, fleet(7), marks, **unread)
                self.assertEqual(self.aligner.last_listed_gone, {stated: ["vm-prod-08"]})
                self.assertEqual((self.aligner.last_spared, list(marks)), ([], [gone]))
                marks = self.run_once(
                    MASKING_ON, fleet(7), marks, days=GC_STALE_DAYS_LIMIT, **unread
                )
                self.assertNotIn(gone, self.held(DEV))
                # Deleted under its pseudonym, and said deleted by its name.
                self.assertEqual(self.aligner.last_deleted, {"Instance": ["vm-prod-08"]})
                self.assertNotIn("vm-prod-08", self.sent(DEV))

    def test_a_hold_keeps_the_mark_of_a_name_still_missing_and_drops_one_held_again(
        self,
    ) -> None:
        # A run held back judges nothing gone, so a mark it already holds keeps
        # its day; a name the tree holds again is no longer missing, as the
        # workspace holds it, under its pseudonym.
        self.deploy(DEV)
        gone = self.pseudonyms[DEV].name("vm-prod-08")
        held: Dict[str, Any] = {"every_type_unread": True}
        marks = self.run_once(MASKING_ON, fleet(), {})
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=1)
        self.assertEqual(list(marks), [gone])
        since = marks[gone]
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=GC_STALE_DAYS_LIMIT + 3, **held)
        self.assertEqual(marks, {gone: since})
        self.assertIn(gone, self.held(DEV))
        marks = self.run_once(MASKING_ON, fleet(), marks, days=GC_STALE_DAYS_LIMIT + 4, **held)
        self.assertEqual(marks, {})
        # Missing again, it is marked anew, not deleted on the old mark's day.
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=GC_STALE_DAYS_LIMIT + 5)
        self.assertEqual((list(marks), self.aligner.last_deleted), ([gone], {}))
        self.assertIn(gone, self.held(DEV))

    def test_a_channel_named_after_its_masked_broker_is_found_gone(self) -> None:
        # A queue is named after its namespace, whose name is masked whole, so
        # the name it is held under holds the namespace's pseudonym: only the
        # mark its component carries says whose it is.
        self.deploy(DEV)
        named = f"{NAMESPACE}/queues/q-08"
        held_as = f"{self.pseudonyms[DEV].name(NAMESPACE)}/queues/q-08"
        unread: Dict[str, Any] = {
            "source": "Azure",
            "unread_types": [QUEUE],
            "listed_whole": {QUEUE: [named]},
        }
        marks = self.run_once(MASKING_ON, service_bus(), {}, source="Azure")
        self.assertIn(held_as, self.held(DEV))
        marks = self.run_once(MASKING_ON, service_bus(7), marks, **unread)
        self.assertEqual(self.aligner.last_listed_gone, {QUEUE: [named]})
        self.assertEqual((self.aligner.last_spared, list(marks)), ([], [held_as]))
        marks = self.run_once(MASKING_ON, service_bus(7), marks, days=GC_STALE_DAYS_LIMIT, **unread)
        self.assertNotIn(held_as, self.held(DEV))
        self.assertEqual(self.aligner.last_deleted, {QUEUE: [named]})
        self.assertNotIn(NAMESPACE, self.sent(DEV))


NAMESPACE = "ns-bus"
QUEUE = "microsoft.servicebus/namespaces/queues"


def service_bus(queues: int = 8) -> List[ResourceNode]:
    """A Service Bus namespace, a broker's host name and masked whole, and its
    queues, each named after it and read as named (ADR 0062)."""
    nodes = [
        make_node("sub", "Payments Subscription", source="Azure", resource_type="Subscription"),
        make_node(
            "ns",
            NAMESPACE,
            depth=1,
            source="Azure",
            parent_id="sub",
            resource_type="microsoft.servicebus/namespaces",
        ),
    ]
    nodes.extend(
        make_node(
            f"ns/queues/q-{number:02d}",
            f"{NAMESPACE}/queues/q-{number:02d}",
            depth=2,
            source="Azure",
            parent_id="ns",
            resource_type=QUEUE,
        )
        for number in range(1, queues + 1)
    )
    return nodes


ACE = "IBM_ACE"
SERVER = "ACEQA02"
BILLING = f"Billing ({SERVER})"
ORDERS = f"{SERVER}/orders"
EDGE = "orders for edge01"
FILLERS = tuple(f"Ledger {number}" for number in range(1, 7))


def integration(
    *more: ResourceNode, keep: Sequence[str] = (BILLING, ORDERS, EDGE)
) -> List[ResourceNode]:
    """A server, whose name is masked whole, and under it what is named after
    it and kept as text: a duplicate told apart by its parent's name, and a
    name its connector builds from the server's, as a namespace is named by
    its cluster. One more names a server the tree does not hold. With
    ``keep`` shortened, enough others stay that one going missing is far from
    the share that trips the deletion breaker."""
    nodes = [make_node("s1", SERVER, source=ACE, resource_type="ACEIntegrationServer")]
    nodes.extend(
        make_node(
            f"a-{name}",
            name,
            depth=1,
            source=ACE,
            parent_id="s1",
            resource_type="ACEApplication",
            description=f"Deployed to {SERVER} at 10.1.2.3",
            extra_fields={"ip_address": "10.1.2.3"},
        )
        for name in (*keep, *FILLERS)
    )
    return [*nodes, *more]


class TestANameKeptAsTextInItsTree(Deployment):
    """A name kept as text carried the real name of a masked component of its
    own tree: a namespace its cluster's, a duplicate its parent's."""

    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)
        self.masker = self.pseudonyms[DEV]
        self.server = self.masker.name(SERVER)

    def run_tree(
        self,
        flags: Optional[Mapping[str, bool]],
        nodes: List[ResourceNode],
        marks: Dict[str, str],
        days: int = 0,
    ) -> Dict[str, str]:
        return self.run_once(flags, nodes, marks, days=days, source=ACE)

    def ids_by_mark(self) -> Dict[str, str]:
        """Mark -> ``_id`` of each component that carries one."""
        found: Dict[str, str] = {}
        for component in self.servers[DEV].components_in(WS):
            for line in str(component.get("description") or "").splitlines():
                if line.startswith(TREE_MARK_LABEL):
                    found[line] = str(component["_id"])
        return found

    def test_the_name_a_run_pushed_is_one_it_is_held_under_without_its_mark(self) -> None:
        # Nothing outside the tree gives the server's pseudonym inside the
        # name, so a component whose mark a person cut from its description is
        # found, in the run that pushed it, by the name it was pushed as.
        multi = self.push(MASKING_ON, integration())
        held_as = f"{self.server}/orders"
        for component in self.servers[DEV].components_in(WS):
            lines = str(component.get("description") or "").splitlines()
            component["description"] = "\n".join(
                line for line in lines if not line.startswith(TREE_MARK_LABEL)
            )
        self.assertEqual(self.ids_by_mark(), {})
        self.assertIn(held_as, self.masked_client(multi, DEV).stored_names([ORDERS], WS))
        # A run that did not push it has its mark alone to find it by.
        later = self.masked_client(self.multi(MASKING_ON), DEV)
        self.assertNotIn(held_as, later.stored_names([ORDERS], WS))

    def test_each_is_sent_with_the_pseudonym_of_the_name_inside_it(self) -> None:
        self.run_tree(MASKING_ON, integration(), {})
        self.assertEqual(
            sorted(self.held(DEV)),
            sorted(
                [self.server, f"Billing ({self.server})", f"{self.server}/orders", EDGE, *FILLERS]
            ),
        )
        self.assertNotIn(SERVER, self.sent(DEV))
        self.assertNotIn("10.1.2.3", self.sent(DEV))
        # Each says, by a mark and nothing else, whose component it is.
        self.assertEqual(len(self.ids_by_mark()), 3 + len(FILLERS))
        description = self.held(DEV)[f"{self.server}/orders"]["description"]
        self.assertRegex(
            description,
            rf"\n\n{TREE_MARK_LABEL}{NAME_PREFIX}[0-9a-f]{{24}}\n\nSource: {ACE} \| Type: "
            "ACEApplication$",
        )
        self.assertEqual(provenance_of(description), (ACE, "ACEApplication"))

    def test_masking_unmasking_masking_again_and_a_delete_keep_every_component(self) -> None:
        marks = self.run_tree(MASKING_ON, integration(), {})
        ids = self.ids(DEV)
        masked = sorted(self.held(DEV))
        marks = self.run_tree(MASKING_ON, integration(), marks)
        self.assertEqual((marks, self.ids(DEV), sorted(self.held(DEV))), ({}, ids, masked))
        marks = self.run_tree(UNMASK_DEV, integration(), marks)
        self.assertEqual(sorted(self.held(DEV)), sorted(n.name for n in integration()))
        self.assertEqual((marks, self.ids(DEV)), ({}, ids))
        self.assertEqual(self.ids_by_mark(), {})
        marks = self.run_tree(UNMASK_DEV, integration(), marks)
        marks = self.run_tree(MASKING_ON, integration(), marks)
        self.assertEqual((marks, self.ids(DEV), sorted(self.held(DEV))), ({}, ids, masked))
        # The model drops one: it is marked and deleted as it is held.
        kept = integration(keep=(BILLING, EDGE))
        gone = f"{self.server}/orders"
        marks = self.run_tree(MASKING_ON, kept, marks)
        self.assertEqual(list(marks), [gone])
        marks = self.run_tree(MASKING_ON, kept, marks, days=GC_STALE_DAYS_LIMIT)
        self.assertEqual(marks, {})
        self.assertNotIn(gone, self.held(DEV))
        self.assertEqual(sorted(set(ids) & set(self.ids(DEV))), self.ids(DEV))
        self.assertEqual(len(self.ids(DEV)), len(ids) - 1)
        self.assertNotIn(SERVER, json.dumps(self.deletes(DEV)))

    def test_a_name_is_found_by_its_mark_when_its_tree_changes(self) -> None:
        marks = self.run_tree(MASKING_ON, integration(), {})
        before = self.held(DEV)[EDGE]["_id"]
        by_mark = self.ids_by_mark()
        # A server is added whose name another component's name holds.
        edge = make_node("s2", "edge01", source=ACE, resource_type="ACEIntegrationServer")
        marks = self.run_tree(MASKING_ON, integration(edge), marks)
        shown = f"orders for {self.masker.name('edge01')}"
        self.assertEqual(self.held(DEV)[shown]["_id"], before)
        self.assertEqual((marks, self.ids_by_mark()), ({}, by_mark))
        self.assertEqual(len(self.held(DEV)), 5 + len(FILLERS))
        # A run that only reads finds it under the name the model gives it.
        read = self.multi(MASKING_ON).held_as_modelled(WS, integration(edge))
        self.assertEqual(sorted(c["name"] for c in read), sorted(n.name for n in integration(edge)))
        # Unmasked, it is given its name back from whatever it was held under.
        marks = self.run_tree(UNMASK_DEV, integration(edge), marks)
        self.assertEqual(self.held(DEV)[EDGE]["_id"], before)
        self.assertEqual(marks, {})

    def test_a_name_held_under_an_earlier_form_is_kept_from_a_catch_up(self) -> None:
        multi = self.multi(MASKING_ON)
        multi.push_model_tree(integration(), WS)
        ids = self.ids(DEV)
        names = [node.name for node in integration()]
        # Another process, which pushed nothing, works out what to keep.
        other = self.masked_client(self.multi(MASKING_ON), DEV)
        self.assertLessEqual(set(self.held(DEV)), set(other.stored_names(names, WS)))
        other.delete_owned_components(WS, [ORDERS], [ACE])
        self.assertEqual(len(set(ids) & set(self.ids(DEV))), len(ids) - 1)
        self.assertNotIn(f"{self.server}/orders", self.held(DEV))
        self.assertNotIn(SERVER, self.sent(DEV))

    def test_a_link_finds_a_component_whose_name_depends_on_its_tree(self) -> None:
        self.servers[DEV].workspaces["repos"] = {"_id": "repos", "name": "r", "componentModel": "m"}
        repository = make_node("repo-1", "payments-api", source="VMware", resource_type="Repo")
        application = integration()[1]
        for pushed_by_this_run in (True, False):
            multi = self.multi(MASKING_ON)
            if pushed_by_this_run:
                multi.push_model_tree(integration(), WS)
                multi.push_model_tree([repository], "repos")
            link = CrossWorkspaceLink(application, repository)
            result = multi.reconcile_cross_workspace_links([link], WS, "repos", 2, None)
            with self.subTest(pushed_by_this_run=pushed_by_this_run):
                self.assertEqual(result.created, 1 if pushed_by_this_run else 0)
                server = self.servers[DEV]
                ends = {c["_id"]: c["name"] for c in server.components.values()}
                linked = [
                    (ends[r["source"]], ends[r["target"]])
                    for r in server.references.values()
                    if r.get("type") == 2
                ]
                self.assertEqual(
                    linked, [(f"Billing ({self.server})", self.masker.name("payments-api"))]
                )
        self.assertNotIn(SERVER, self.sent(DEV))

    def test_a_component_pushed_unmasked_that_the_model_dropped_is_masked_whole(self) -> None:
        marks = self.run_tree(None, integration(), {})
        marks = self.run_tree(None, integration(keep=(BILLING, EDGE)), marks)
        self.assertEqual(list(marks), [ORDERS])
        left = self.held(DEV)[ORDERS]["_id"]
        marks = self.run_tree(MASKING_ON, integration(keep=(BILLING, EDGE)), marks, days=1)
        held = {c["_id"]: c for c in self.servers[DEV].components_in(WS)}[left]
        # Whole: a name it holds may be of a component that left the tree too.
        self.assertEqual(held["name"], self.masker.name(ORDERS))
        self.assertNotIn(SERVER, json.dumps(held))
        self.assertNotIn("10.1.2.3", json.dumps(held))
        self.assertIn(TREE_MARK_LABEL, held["description"])
        self.assertEqual(provenance_of(held["description"]), (ACE, "ACEApplication"))
        # Once masked it is left alone, and still deleted when it is due.
        sent = len(self.servers[DEV].batch_requests)
        again = self.multi(MASKING_ON)
        again.push_model_tree(integration(keep=(BILLING, EDGE)), WS)
        updates = [
            entry
            for request in self.servers[DEV].batch_requests[sent:]
            for entry in request.get("components", {}).get("update", [])
        ]
        self.assertEqual(updates, [])
        marks = self.run_tree(
            MASKING_ON, integration(keep=(BILLING, EDGE)), marks, days=GC_STALE_DAYS_LIMIT + 1
        )
        self.assertNotIn(left, self.ids(DEV))

    def test_a_name_too_long_with_its_pseudonyms_is_masked_whole(self) -> None:
        long = f"{SERVER} " * 30 + "queue"
        nodes = integration(keep=(long,))
        self.run_tree(MASKING_ON, nodes, {})
        ids = self.ids(DEV)
        self.assertIn(self.masker.name(long), self.held(DEV))
        marks = self.run_tree(MASKING_ON, nodes, {})
        self.assertEqual((marks, self.ids(DEV)), ({}, ids))
        self.run_tree(UNMASK_DEV, nodes, marks)
        self.assertEqual(
            (sorted(self.held(DEV)), self.ids(DEV)), (sorted([SERVER, long, *FILLERS]), ids)
        )


def namesakes(*, third_billing: bool = True) -> List[ResourceNode]:
    """Three servers, each named by one word that has no shape, each with an
    application called Billing, and two flows called Orders under one of
    them: the sync tells the applications apart by their parents' names, and
    the flows by those and a digest of their IDs. Built afresh each time, as a
    run reads them: the sync renames its nodes in place."""
    nodes = [
        make_node(f"s{number}", name, source=ACE, resource_type="ACEIntegrationServer")
        for number, name in enumerate(SERVERS, start=1)
    ]
    children = [("b1", "Billing", "s1"), ("o1", "Orders", "s1"), ("o2", "Orders", "s1")]
    children.append(("b2", "Billing", "s2"))
    if third_billing:
        children.append(("b3", "Billing", "s3"))
    children.extend((f"f{index}", name, "s2") for index, name in enumerate(FILLERS))
    nodes.extend(
        make_node(
            node_id,
            name,
            depth=1,
            source=ACE,
            parent_id=parent,
            resource_type="ACEApplication",
            description=f"Deployed to {SERVER}",
        )
        for node_id, name, parent in children
    )
    return nodes


OTHER_SERVER = "ACEPROD01"
SERVERS = (SERVER, OTHER_SERVER, "ACEDR03")


class TestNamesakesToldApartByTheSync(Deployment):
    """The sync tells two components of one name apart by their parent's name
    and, under one parent, by a digest of their IDs. In a masked environment
    the parent is named by its pseudonym, and the digest is taken under the
    key: a digest of an ID under no key is what a guessed ID can be tested
    against."""

    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)
        self.masker = self.pseudonyms[DEV]

    def run_tree(
        self, flags: Optional[Mapping[str, bool]], nodes: List[ResourceNode], marks: Dict[str, str]
    ) -> Dict[str, str]:
        return self.run_once(flags, nodes, marks, source=ACE)

    def test_each_is_told_apart_by_what_a_masked_environment_may_hold(self) -> None:
        self.run_tree(MASKING_ON, namesakes(), {})
        server, other = self.masker.name(SERVER), self.masker.name(OTHER_SERVER)
        held = set(self.held(DEV))
        self.assertLessEqual({server, other, f"Billing ({server})", f"Billing ({other})"}, held)
        orders = sorted(name for name in held if name.startswith(f"Orders ({server}) ["))
        self.assertEqual(len(orders), 2)
        unkeyed = [hashlib.sha256(node_id.encode()).hexdigest()[:8] for node_id in ("o1", "o2")]
        sent = self.sent(DEV)
        for real in (*SERVERS, *unkeyed):
            self.assertNotIn(real, sent)
        self.assertEqual(len(held), 3 + 5 + len(FILLERS))

    def test_masking_unmasking_masking_again_and_a_delete_keep_every_component(self) -> None:
        marks = self.run_tree(None, namesakes(), {})
        real, ids = sorted(self.held(DEV)), self.ids(DEV)
        self.assertIn(f"Billing ({OTHER_SERVER})", real)
        marks = self.run_tree(MASKING_ON, namesakes(), marks)
        masked = sorted(self.held(DEV))
        self.assertEqual((marks, self.ids(DEV)), ({}, ids))
        self.assertNotEqual(masked, real)
        marks = self.run_tree(UNMASK_DEV, namesakes(), marks)
        self.assertEqual((marks, sorted(self.held(DEV)), self.ids(DEV)), ({}, real, ids))
        marks = self.run_tree(MASKING_ON, namesakes(), marks)
        self.assertEqual((marks, sorted(self.held(DEV)), self.ids(DEV)), ({}, masked, ids))
        # One Billing goes; the other two are still told apart.
        gone = f"Billing ({self.masker.name(SERVERS[2])})"
        gone_id = self.held(DEV)[gone]["_id"]
        marks = self.run_tree(MASKING_ON, namesakes(third_billing=False), marks)
        self.assertEqual(list(marks), [gone])
        marks = self.run_once(
            MASKING_ON,
            namesakes(third_billing=False),
            marks,
            days=GC_STALE_DAYS_LIMIT,
            source=ACE,
        )
        self.assertEqual(marks, {})
        self.assertEqual(sorted(self.held(DEV)), sorted(set(masked) - {gone}))
        self.assertEqual(self.ids(DEV), sorted(set(ids) - {gone_id}))
        sent_deletes = json.dumps(self.deletes(DEV))
        for server in SERVERS:
            self.assertNotIn(server, sent_deletes)

    def test_a_name_kept_as_it_is_is_told_apart_by_its_parents_pseudonym(self) -> None:
        def regions() -> List[ResourceNode]:
            return [
                make_node("sub-a", "Payments Prod", source="Azure", resource_type="Subscription"),
                make_node("sub-b", "Payments Dev", source="Azure", resource_type="Subscription"),
                *(
                    make_node(
                        f"{parent}#westeurope",
                        "westeurope",
                        depth=1,
                        source="Azure",
                        parent_id=parent,
                        resource_type="Region",
                    )
                    for parent in ("sub-a", "sub-b")
                ),
                make_node(
                    "eastus",
                    "eastus",
                    depth=1,
                    source="Azure",
                    parent_id="sub-a",
                    resource_type="Region",
                ),
            ]

        marks = self.run_once(MASKING_ON, regions(), {}, source="Azure")
        prod, dev = self.masker.name("Payments Prod"), self.masker.name("Payments Dev")
        self.assertEqual(
            sorted(self.held(DEV)),
            sorted([prod, dev, f"westeurope ({prod})", f"westeurope ({dev})", "eastus"]),
        )
        self.assertNotIn("Payments", self.sent(DEV))
        ids = self.ids(DEV)
        marks = self.run_once(UNMASK_DEV, regions(), marks, source="Azure")
        self.assertIn("westeurope (Payments Dev)", self.held(DEV))
        marks = self.run_once(MASKING_ON, regions(), marks, source="Azure")
        self.assertEqual((marks, self.ids(DEV)), ({}, ids))
        self.assertIn(f"westeurope ({dev})", self.held(DEV))


def cluster(*, cart: bool = True) -> List[ResourceNode]:
    """A cluster named by one word, its namespaces and workloads, named as
    the Kubernetes connector names them (``<cluster>/<namespace>`` and
    ``<cluster>/<namespace>/<name> (<kind>)``), with a namespace and a
    workload that share the cluster's word."""
    nodes = [make_node("k", "shop", source="Kubernetes", resource_type="KubernetesCluster")]
    nodes.extend(
        make_node(
            f"k-ns-{namespace}",
            f"shop/{namespace}",
            depth=1,
            source="Kubernetes",
            parent_id="k",
            resource_type="KubernetesNamespace",
        )
        for namespace in ("default", "shop", *(f"team{n}" for n in range(1, 7)))
    )
    workloads = [("default", "shop"), ("shop", "orders")] + ([("shop", "cart")] if cart else [])
    nodes.extend(
        make_node(
            f"k-deployment-{namespace}/{name}",
            f"shop/{namespace}/{name} (Deployment)",
            depth=2,
            source="Kubernetes",
            parent_id=f"k-ns-{namespace}",
            resource_type="KubernetesDeployment",
            description=f"Deployment {name} in namespace {namespace} of cluster shop",
        )
        for namespace, name in workloads
    )
    return nodes


class TestKubernetesNames(Deployment):
    """A namespace is named by its cluster, and a workload by both: the
    cluster's pseudonym stands in each, in every run, whatever word the
    namespace and the workload share with it."""

    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)
        self.shop = self.pseudonyms[DEV].name("shop")

    def run_cluster(
        self, flags: Optional[Mapping[str, bool]], nodes: List[ResourceNode], marks: Dict[str, str]
    ) -> Dict[str, str]:
        return self.run_once(flags, nodes, marks, source="Kubernetes")

    def test_the_cluster_is_named_by_its_pseudonym_in_every_name(self) -> None:
        marks = self.run_cluster(None, cluster(), {})
        ids = self.ids(DEV)
        marks = self.run_cluster(MASKING_ON, cluster(), marks)
        shop = self.shop
        self.assertLessEqual(
            {
                shop,
                f"{shop}/default",
                f"{shop}/{shop}",
                f"{shop}/default/{shop} (Deployment)",
                f"{shop}/{shop}/orders (Deployment)",
                f"{shop}/{shop}/cart (Deployment)",
            },
            set(self.held(DEV)),
        )
        self.assertNotRegex(json.dumps(self.held(DEV)), r"(?<![A-Za-z0-9])shop(?![A-Za-z0-9])")
        self.assertEqual((marks, self.ids(DEV)), ({}, ids))
        marks = self.run_cluster(UNMASK_DEV, cluster(), marks)
        self.assertIn("shop/shop/cart (Deployment)", self.held(DEV))
        marks = self.run_cluster(MASKING_ON, cluster(), marks)
        self.assertEqual((marks, self.ids(DEV)), ({}, ids))
        # A workload goes, under its masked name.
        gone = f"{shop}/{shop}/cart (Deployment)"
        gone_id = self.held(DEV)[gone]["_id"]
        marks = self.run_cluster(MASKING_ON, cluster(cart=False), marks)
        self.assertEqual(list(marks), [gone])
        marks = self.run_once(
            MASKING_ON, cluster(cart=False), marks, days=GC_STALE_DAYS_LIMIT, source="Kubernetes"
        )
        self.assertEqual((marks, self.ids(DEV)), ({}, sorted(set(ids) - {gone_id})))
        self.assertNotIn('"shop', json.dumps(self.deletes(DEV)))


class TestTheFeatureSwitchedOff(Deployment):
    """Off after it was on: the state says what an environment holds, so the
    next run renames it back in place and makes nothing twice."""

    def test_off_on_off_keeps_every_component_and_says_each_change(self) -> None:
        state: Dict[str, Any] = {}
        masker = self.pseudonyms[DEV]
        real = sorted(n.name for n in fleet())
        masked = sorted(masker.name(n.name) for n in fleet())
        marks = self.run_once(None, fleet(), {}, state)
        ids = {priority: self.ids(priority) for priority in URLS}
        self.assertEqual(state[MASKING_STATE_KEY], {})

        marks = self.run_once(MASKING_ON, fleet(), marks, state)
        self.assertEqual((sorted(self.held(DEV)), sorted(self.held(QA))), (masked, masked))
        self.assertEqual(
            state[MASKING_STATE_KEY],
            {
                "1": STATE_MASKED,
                "2": STATE_MASKED,
                KEY_FINGERPRINT_STATE: FINGERPRINT,
                MASKED_SOURCES_STATE: ["AWS"],
            },
        )

        with self.assertLogs(AUDIT_LOG_NAME, level=logging.INFO) as audit:
            marks = self.run_once(None, fleet(), marks, state)
        events = [json.loads(record.getMessage()) for record in audit.records]
        changes = [
            (e["environment"], e["previous"], e["state"])
            for e in events
            if e["event"] == "ardoq.masking.state_changed"
        ]
        self.assertEqual(
            changes,
            [
                ("DEV", STATE_MASKED, STATE_REVERTING),
                ("QA", STATE_MASKED, STATE_REVERTING),
                ("DEV", STATE_REVERTING, STATE_OFF),
                ("QA", STATE_REVERTING, STATE_OFF),
            ],
        )
        renamed = [e for e in events if e["event"] == "ardoq.masking.renamed"]
        self.assertEqual(sorted(e["environment"] for e in renamed), ["DEV", "QA"])
        self.assertEqual({int(e["count"]) for e in renamed}, {len(real)})
        for priority in URLS:
            with self.subTest(priority=priority):
                self.assertEqual(sorted(self.held(priority)), real)
                self.assertEqual(self.ids(priority), ids[priority])
        self.assertEqual((marks, state[MASKING_STATE_KEY]), ({}, {}))

        marks = self.run_once(MASKING_ON, fleet(), marks, state)
        self.assertEqual(sorted(self.held(DEV)), masked)
        marks = self.run_once(None, fleet(), marks, state)
        for priority in URLS:
            with self.subTest(priority=priority, again=True):
                self.assertEqual(sorted(self.held(priority)), real)
                self.assertEqual(self.ids(priority), ids[priority])
        self.assertEqual(marks, {})

    def test_a_run_that_did_not_reach_everything_goes_on_renaming_back(self) -> None:
        state: Dict[str, Any] = {}
        marks = self.run_once(MASKING_ON, fleet(), {}, state)
        marks = self.run_once(None, fleet(), marks, state, full_run=False)
        self.assertEqual(
            state[MASKING_STATE_KEY],
            {"1": STATE_REVERTING, "2": STATE_REVERTING, KEY_FINGERPRINT_STATE: FINGERPRINT},
        )
        self.run_once(None, fleet(), marks, state)
        self.assertEqual(state[MASKING_STATE_KEY], {})

    def test_a_source_switched_off_meanwhile_keeps_the_environment_renaming_back(self) -> None:
        # Two sources were masked. The feature goes off while one of them is
        # disabled: its components still hold pseudonyms, so the environment is
        # not done. Declared done, the run that enabled the source again made
        # each of its components a second time under its real name.
        state: Dict[str, Any] = {}
        other = [
            make_node("vc", "vcenter-01", source="VMware", resource_type="VCenter"),
            make_node(
                "h1", "esx01", depth=1, source="VMware", parent_id="vc", resource_type="Host"
            ),
        ]
        self.servers[DEV].workspaces["ws2"] = {"_id": "ws2", "name": "v", "componentModel": "m"}
        self.servers[QA].workspaces["ws2"] = {"_id": "ws2", "name": "v", "componentModel": "m"}
        self.servers[PROD].workspaces["ws2"] = {"_id": "ws2", "name": "v", "componentModel": "m"}

        def run(flags: Optional[Mapping[str, bool]], vmware: bool) -> ArdoqMultiClient:
            multi = self.multi(flags)
            state[MASKING_STATE_KEY] = multi.masking_states(state.get(MASKING_STATE_KEY))
            multi.push_model_tree(fleet(), WS)
            if vmware:
                multi.push_model_tree(list(other), "ws2")
            state[MASKING_STATE_KEY] = multi.settled_masking_states(True)
            return multi

        run(MASKING_ON, vmware=True)
        self.assertEqual(state[MASKING_STATE_KEY][MASKED_SOURCES_STATE], ["AWS", "VMware"])
        masker = self.pseudonyms[DEV]
        ids = sorted(c["_id"] for c in self.servers[DEV].components_in("ws2"))
        with self.assertLogs("ardoq_sync.sync.multi_client", level=logging.WARNING) as logged:
            run(None, vmware=False)
        self.assertIn("VMware", "\n".join(logged.output))
        self.assertEqual(
            state[MASKING_STATE_KEY],
            {
                "1": STATE_REVERTING,
                "2": STATE_REVERTING,
                KEY_FINGERPRINT_STATE: FINGERPRINT,
                MASKED_SOURCES_STATE: ["VMware"],
            },
        )
        held = sorted(c["name"] for c in self.servers[DEV].components_in("ws2"))
        self.assertEqual(held, sorted(masker.name(node.name) for node in other))
        # Enabled again, the source is renamed in place and the revert is over.
        run(None, vmware=True)
        self.assertEqual(state[MASKING_STATE_KEY], {})
        self.assertEqual(
            sorted(c["name"] for c in self.servers[DEV].components_in("ws2")),
            ["esx01", "vcenter-01"],
        )
        self.assertEqual(sorted(c["_id"] for c in self.servers[DEV].components_in("ws2")), ids)

    def test_once_renamed_back_an_environment_is_pushed_as_it_always_was(self) -> None:
        state: Dict[str, Any] = {}
        marks = self.run_once(MASKING_ON, fleet(), {}, state)
        marks = self.run_once(None, fleet(), marks, state)
        multi = self.multi()
        self.assertEqual(multi.masking_states(state[MASKING_STATE_KEY]), {})
        self.assertIsNone(multi._boundary(DEV))  # pyright: ignore[reportPrivateUsage]

    def test_without_the_key_an_environment_that_holds_pseudonyms_stops_the_run(self) -> None:
        state: Dict[str, Any] = {}
        self.run_once(MASKING_ON, fleet(), {}, state)
        ids = self.ids(DEV)
        Config.ARDOQ_MASKING_KEY = None
        with self.assertRaisesRegex(ConfigurationError, KEY_SETTING):
            self.multi().masking_states(state[MASKING_STATE_KEY])
        self.assertEqual(self.ids(DEV), ids)

    def test_another_key_than_the_one_the_pseudonyms_were_made_with_stops_the_run(self) -> None:
        state: Dict[str, Any] = {}
        self.run_once(MASKING_ON, fleet(), {}, state)
        Config.ARDOQ_MASKING_KEY = "22" * 32
        for flags in (MASKING_ON, None):
            with self.subTest(flags=flags), self.assertRaises(ConfigurationError) as raised:
                self.multi(flags).masking_states(state[MASKING_STATE_KEY])
            self.assertNotIn("22" * 32, str(raised.exception))
        # Renamed back with the old key, the deployment takes the new one.
        Config.ARDOQ_MASKING_KEY = KEY
        marks = self.run_once(None, fleet(), {}, state)
        ids = self.ids(DEV)
        Config.ARDOQ_MASKING_KEY = "22" * 32
        self.run_once(MASKING_ON, fleet(), marks, state)
        other = Pseudonymizer(bytes.fromhex("22" * 32))
        self.assertEqual(sorted(self.held(DEV)), sorted(other.name(n.name) for n in fleet()))
        self.assertEqual(self.ids(DEV), ids)


def colliding_names(*shared: str) -> Any:
    """``Pseudonymizer.name`` giving ``shared`` one pseudonym: what twelve digits
    of a digest do to two names of 2^48, here on demand."""
    real = Pseudonymizer.name

    def name(self: Pseudonymizer, value: str) -> str:
        return f"{NAME_PREFIX}000000000000" if value in shared else real(self, value)

    return patch.object(Pseudonymizer, "name", name)


def two_hosts() -> List[ResourceNode]:
    return [
        make_node(ACCOUNT_ID, "Payments Account", source="AWS", resource_type="Account"),
        *(
            make_node(
                f"{HOST_ID}-{name}",
                name,
                depth=1,
                source="AWS",
                parent_id=ACCOUNT_ID,
                resource_type="Instance",
                extra_fields={"ip_address": address},
            )
            for name, address in (("host-a", "10.0.0.1"), ("host-b", "10.0.0.2"))
        ),
    ]


class TestAFlatCatalogueAcrossAChangeOfState(Deployment):
    """A flat source sends Ardoq only what changed, so an item nothing changed
    kept the name the state before gave it: its real name in an environment
    masking was turned on for, its pseudonym in one turned off. Each change of
    an environment's state sends it, and no other, the whole catalogue once."""

    ITEMS = ({"id": "1", "name": "vm-prod-01"}, {"id": "2", "name": "vm-prod-02"})

    def setUp(self) -> None:
        super().setUp()
        self.state: Dict[str, Any] = {}
        self.masker = self.pseudonyms[DEV]

    def run_sync(
        self, flags: Optional[Mapping[str, bool]], changed: Sequence[int]
    ) -> Tuple[int, int, int, int]:
        """One run of the sync whose flat source reads both items and finds
        those ``changed`` new; returns how many items it sent PROD, QA and DEV,
        and how many it left in the buffer for a later run to send."""
        items = [dict(item) for item in self.ITEMS]
        mgr = bare_manager(
            [StubConnector(name="VMware", data=items, workspace=WS)], FakeFlags(**(flags or {}))
        )
        mgr.state.ardoq = self.multi(flags)
        scripted(mgr.state.lifecycle).diff = (
            [items[index] for index in changed],
            [],
            {},
        )
        as_mock(mgr.state.store.load_state).return_value = copy.deepcopy(self.state)
        before = {priority: len(self.servers[priority].batch_requests) for priority in self.servers}
        mgr.run()
        self.state = as_mock(mgr.state.store.save_state).call_args.args[0]

        def sent(priority: int) -> int:
            return sum(
                len(request.get("components", {}).get("upsert", []))
                for request in self.servers[priority].batch_requests[before[priority] :]
            )

        buffered = len(self.state["pending_buffers"].get("VMware", []))
        return sent(PROD), sent(QA), sent(DEV), buffered

    def test_each_change_of_state_sends_the_whole_catalogue_there_and_nowhere_else(self) -> None:
        real = sorted(str(item["name"]) for item in self.ITEMS)
        masked = sorted(self.masker.name(name) for name in real)
        self.assertEqual(self.run_sync(None, (0, 1)), (2, 2, 2, 0))
        ids = self.ids(DEV)
        self.assertEqual(sorted(self.held(DEV)), real)
        # Masked, with one item changed: QA and DEV are sent both, masked;
        # production nothing until the change is due, as without masking.
        self.assertEqual(self.run_sync(MASKING_ON, (0,)), (0, 2, 2, 1))
        self.assertEqual((sorted(self.held(DEV)), self.ids(DEV)), (masked, ids))
        self.assertEqual(sorted(self.held(QA)), masked)
        self.assertEqual(sorted(self.held(PROD)), real)
        # In the same state again nothing is sent again; the change still waits.
        self.assertEqual(self.run_sync(MASKING_ON, ()), (0, 0, 0, 1))
        # DEV unmasked by its switch: renamed back, and QA, still masked, is
        # sent nothing.
        self.assertEqual(self.run_sync(UNMASK_DEV, ()), (0, 0, 2, 1))
        self.assertEqual((sorted(self.held(DEV)), self.ids(DEV)), (real, ids))
        self.assertEqual(sorted(self.held(QA)), masked)
        self.assertEqual(self.run_sync(MASKING_ON, ()), (0, 0, 2, 1))
        self.assertEqual((sorted(self.held(DEV)), self.ids(DEV)), (masked, ids))
        # The feature switched off: renamed back, what waited pushed with the
        # revert, and off the record once done.
        self.assertEqual(self.run_sync(None, ()), (1, 3, 3, 0))
        self.assertEqual((sorted(self.held(DEV)), self.ids(DEV)), (real, ids))
        self.assertEqual(sorted(self.held(QA)), real)
        self.assertEqual(self.state[MASKING_STATE_KEY], {})
        self.assertEqual(self.deletes(DEV), [])
        self.assertEqual(sorted(self.held(PROD)), real)

    def test_an_environment_that_did_not_take_the_catalogue_is_sent_it_next_run(self) -> None:
        self.run_sync(None, (0, 1))
        with (
            patch.object(MaskedEnvironmentClient, "push_batch", side_effect=APIError("down")),
            patch("ardoq_sync.sync.multi_client.time.sleep"),
        ):
            self.assertEqual(self.run_sync(MASKING_ON, ())[:3], (0, 0, 0))
        self.assertEqual(sorted(self.held(DEV)), sorted(str(i["name"]) for i in self.ITEMS))
        # The drift sends every environment the whole catalogue, as after any
        # drift; QA and DEV, which did not take it masked, are sent it again.
        self.assertEqual(self.run_sync(MASKING_ON, ()), (2, 4, 4, 0))
        self.assertEqual(
            sorted(self.held(DEV)), sorted(self.masker.name(str(i["name"])) for i in self.ITEMS)
        )
        self.assertEqual(self.run_sync(MASKING_ON, ()), (0, 0, 0, 0))

    def test_a_deployment_that_never_masked_sends_only_what_changed(self) -> None:
        self.run_sync(None, (0, 1))
        self.assertEqual(self.run_sync(None, ()), (0, 0, 0, 0))
        self.assertEqual(self.run_sync(None, (1,))[3], 1)
        self.assertNotIn(MASKING_STATE_KEY, self.state)


class TestTwoNamesOnePseudonym(Deployment):
    """Ardoq finds a component by its name, so two names with one pseudonym
    were written to one component, and nothing said so."""

    def long(self, name: str) -> str:
        return f"{NAME_PREFIX}{self.pseudonyms[DEV].digest('longer', name)[:24]}"

    def test_each_is_pushed_as_its_own_component_and_the_collision_is_audited(self) -> None:
        with colliding_names("host-a", "host-b"), self.assertLogs(AUDIT_LOG_NAME) as audit:
            self.push(MASKING_ON, two_hosts())
        held = self.held(DEV)
        self.assertEqual(len(held), 3)
        self.assertEqual({self.long("host-a"), self.long("host-b")} - set(held), set())
        addresses = {
            held[self.long(name)]["customFields"]["IP_Address"] for name in ("host-a", "host-b")
        }
        self.assertEqual(len(addresses), 2)
        events = [json.loads(record.getMessage()) for record in audit.records]
        found = [e for e in events if e["event"] == "ardoq.masking.qualified"]
        self.assertEqual(
            {(e["environment"], int(e["count"])) for e in found}, {("DEV", 2), ("QA", 2)}
        )
        self.assertNotIn("host-a", json.dumps(found))
        self.assertEqual(sorted(self.held(PROD)), ["Payments Account", "host-a", "host-b"])

    def test_the_longer_name_is_the_same_every_run_and_is_read_back(self) -> None:
        self.deploy(DEV)
        with colliding_names("host-a", "host-b"):
            marks = self.run_once(MASKING_ON, two_hosts(), {})
            ids = self.ids(DEV)
            before = len(self.servers[DEV].batch_requests)
            marks = self.run_once(MASKING_ON, two_hosts(), marks)
            self.assertEqual((marks, self.ids(DEV)), ({}, ids))
            self.assertEqual(len(self.held(DEV)), 3)
            multi = self.multi(MASKING_ON)
            read = multi.held_as_modelled(WS, two_hosts())
        self.assertEqual(sorted(c["name"] for c in read), ["Payments Account", "host-a", "host-b"])
        self.assertGreaterEqual(len(self.servers[DEV].batch_requests), before)

    def test_unmasked_each_is_renamed_back_in_place(self) -> None:
        with colliding_names("host-a", "host-b"):
            self.push(MASKING_ON, two_hosts())
            ids = self.ids(DEV)
            self.push(UNMASK_DEV, two_hosts())
        self.assertEqual(sorted(self.held(DEV)), ["Payments Account", "host-a", "host-b"])
        self.assertEqual(self.ids(DEV), ids)

    def flat(self, *names: str) -> List[Dict[str, Any]]:
        return upsert_operations([{"name": name} for name in names], WS, source="VMware")

    def short(self) -> str:
        return f"{NAME_PREFIX}000000000000"

    def named(self, priority: int) -> Dict[str, str]:
        return {name: str(held["_id"]) for name, held in self.held(priority).items()}

    def test_two_names_of_a_flat_catalogue_are_pushed_apart_and_audited(self) -> None:
        with colliding_names("host-a", "host-b"), self.assertLogs(AUDIT_LOG_NAME) as audit:
            self.multi(MASKING_ON).push_batch(self.flat("host-a", "host-b", "host-c"), WS)
        held = self.held(DEV)
        # The first to take the pseudonym keeps it; the other has a longer one.
        self.assertEqual(
            sorted(held),
            sorted([self.short(), self.long("host-b"), self.pseudonyms[DEV].name("host-c")]),
        )
        events = [json.loads(record.getMessage()) for record in audit.records]
        found = [e for e in events if e["event"] == "ardoq.masking.qualified"]
        self.assertEqual(
            {(e["environment"], int(e["count"])) for e in found}, {("DEV", 1), ("QA", 1)}
        )
        self.assertNotIn("host-", json.dumps(found))
        self.assertNotIn("host-", self.sent(DEV))
        self.assertEqual(sorted(self.held(PROD)), ["host-a", "host-b", "host-c"])
        # Each says, by a digest, which name it stands for; production says nothing.
        flat_mark = f"{NAME_PREFIX}{self.pseudonyms[DEV].digest('flatmark', 'host-a')[:24]}"
        self.assertTrue(held[self.short()]["description"].endswith(f" ({flat_mark})"))
        self.assertNotIn(NAME_PREFIX, self.held(PROD)["host-a"]["description"])

    def test_a_flat_name_is_told_from_one_another_run_pushed_under_its_pseudonym(self) -> None:
        # A flat push holds only what changed: the second name arrives alone,
        # in a process that never saw the first.
        with colliding_names("host-a", "host-b"):
            self.multi(MASKING_ON).push_batch(self.flat("host-a"), WS)
            first = self.named(DEV)
            self.multi(MASKING_ON).push_batch(self.flat("host-b"), WS)
            held = self.held(DEV)
            self.assertEqual(sorted(held), sorted([self.short(), self.long("host-b")]))
            self.assertEqual(first.items() - self.named(DEV).items(), set())
            ids = self.named(DEV)
            # Pushed again, alone or together and in either order, each is
            # found under the name it has.
            for names in (("host-b",), ("host-a",), ("host-b", "host-a"), ("host-a", "host-b")):
                self.multi(MASKING_ON).push_batch(self.flat(*names), WS)
                self.assertEqual(self.named(DEV), ids, names)

    def test_colliding_flat_names_are_renamed_back_in_place_and_deleted_alone(self) -> None:
        with colliding_names("host-a", "host-b"):
            self.multi(MASKING_ON).push_batch(self.flat("host-a", "host-b"), WS)
            ids = self.named(DEV)
            self.multi(UNMASK_DEV).push_batch(self.flat("host-b", "host-a"), WS)
            self.assertEqual(
                self.named(DEV),
                {"host-a": ids[self.short()], "host-b": ids[self.long("host-b")]},
            )
            multi = self.multi(MASKING_ON)
            multi.push_batch(self.flat("host-a", "host-b"), WS)
            self.assertEqual(self.named(DEV), ids)
            # The delete of the one leaves the other, whose pseudonym it shares.
            multi.push_batch(delete_operations([{"name": "host-b"}], WS), WS)
            self.assertEqual(sorted(self.held(DEV)), [self.short()])
            multi.push_batch(self.flat("host-b"), WS)
            multi.push_batch(delete_operations([{"name": "host-a"}], WS), WS)
        self.assertEqual(sorted(self.held(DEV)), [self.long("host-b")])
        self.assertEqual(sorted(self.held(PROD)), ["host-b"])

    def test_two_records_sent_to_one_component_are_refused_by_the_fake(self) -> None:
        # What the tests above rest on: the fake would otherwise have kept the
        # second record and lost the first, as it did before.
        server = self.servers[DEV]
        entry = {
            "uniqueBy": ["name", "rootWorkspace"],
            "body": {"rootWorkspace": WS, "name": "one", "typeId": "ct-general"},
        }
        request = {"components": {"upsert": [{**entry, "batchId": "a"}, {**entry, "batchId": "b"}]}}
        with self.assertRaisesRegex(ValueError, "A17"):
            server._apply_batch(request)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(server.components_in(WS), [])
        server._apply_batch(  # pyright: ignore[reportPrivateUsage]
            {"components": {"upsert": [{**entry, "batchId": "a"}, {**entry, "batchId": "a"}]}}
        )
        self.assertEqual(len(server.components_in(WS)), 1)


if __name__ == "__main__":
    unittest.main()
