"""Identity resolution and survivorship over several runs: records that go away,
blank values, minted-ID collisions, and the link and fuzzy rules. Each scenario
runs the real tasks on the stateful warehouse of ``_fakewarehouse``."""

import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, cast

from _fakewarehouse import StatefulWarehouse
from _fakewarehouse_state import FakeVolume

from ardoq_sync.canonical.bronze_silver import BronzeSilverIngestor
from ardoq_sync.canonical.gold_reconciliation import GoldReconciler
from ardoq_sync.canonical.identity_clustering import SPLIT, mint_enterprise_id
from ardoq_sync.canonical.identity_resolution import (
    CROSS_WORKSPACE_LINK,
    EXACT_CLEANSED_NAME_TYPE,
    EXACT_NATURAL_KEY,
    FUZZY_NAME_REGION,
    HISTORY_TABLE,
    MAX_FUZZY_BLOCK,
    XREF_TABLE,
    IdentityResolver,
)
from ardoq_sync.canonical.layout import EXECUTION_SYNC, CanonicalSchemas
from ardoq_sync.canonical.orchestrator import CanonicalPipelineOrchestrator
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.canonical.survivorship import (
    CANONICAL_ENTITY_TABLE,
    CanonicalSurvivorship,
    SurvivorshipPlan,
)
from ardoq_sync.canonical.tombstone import CanonicalTombstoneSynchronizer
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient

SCHEMAS = CanonicalSchemas()
DEFAULTS = RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY
START = datetime(2026, 11, 1, 6, 0, tzinfo=timezone.utc)
ALL_RULES_ON = RegistryManager.merged_match(
    {
        CROSS_WORKSPACE_LINK: {"enabled": True},
        FUZZY_NAME_REGION: {"enabled": True},
    }
)
Records = Mapping[str, Sequence[object]]


def run_id(run: int) -> str:
    return (START + timedelta(days=run)).strftime("%Y%m%dT%H%M%SZ") + "-0123abcd"


def azure(record: str, name: str, kind: str = "database", **extra: Any) -> ResourceNode:
    return ResourceNode(
        id=record, name=name, depth=2, source="Azure", resource_type=kind, extra_fields=dict(extra)
    )


class Scenario:
    """The five tasks run inside the sync, on fresh task objects every run."""

    def __init__(self, match_registry: Optional[Mapping[str, Any]] = None) -> None:
        self.volume = FakeVolume()
        self.warehouse = StatefulWarehouse(SurvivorshipPlan(DEFAULTS))
        self.warehouse.volume = self.volume
        self.match_registry = dict(
            match_registry or RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY
        )
        self.now = START
        self.resolver: Optional[IdentityResolver] = None

    def clock(self) -> datetime:
        return self.now

    def sync(self, run: int, batches: Records, finops: Optional[Records] = None) -> None:
        self.now = START + timedelta(days=run)
        client = cast(SqlWarehouseClient, self.warehouse)
        store = cast(DatabricksStore, self.volume)
        self.resolver = IdentityResolver(
            client, store, "arch", SCHEMAS, self.match_registry, clock=self.clock
        )
        orchestrator = CanonicalPipelineOrchestrator(
            client,
            store,
            "arch",
            SCHEMAS,
            ingestor=BronzeSilverIngestor(client, store, "arch", SCHEMAS, clock=self.clock),
            resolver=self.resolver,
            tombstones=CanonicalTombstoneSynchronizer(
                client, store, "arch", SCHEMAS, clock=self.clock
            ),
            survivorship=CanonicalSurvivorship(client, "arch", SCHEMAS, DEFAULTS, clock=self.clock),
            gold=GoldReconciler(client, "arch", SCHEMAS, clock=self.clock),
            execution=EXECUTION_SYNC,
        )
        outcome = orchestrator.publish(run_id(run), batches, finops=finops)
        assert outcome.ok, outcome

    def table(self, schema: str, name: str) -> List[Dict[str, Any]]:
        return self.warehouse.rows(quoted("arch", schema, name))

    def xref(self) -> Dict[Tuple[str, str], Dict[str, Any]]:
        return {
            (r["source_system"], r["source_record_id"]): r
            for r in self.table(SCHEMAS.silver_canonical, XREF_TABLE)
        }

    def entity(self, source: str, record: str) -> str:
        return str(self.xref()[(source, record)]["enterprise_entity_id"])

    def canonical(self, source: str, record: str) -> Dict[str, Any]:
        rows = {
            r["enterprise_entity_id"]: r
            for r in self.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        }
        return rows[self.entity(source, record)]

    def history(self) -> List[Dict[str, Any]]:
        return self.table(SCHEMAS.silver_canonical, HISTORY_TABLE)


class TestAGoneRecord(unittest.TestCase):
    """A record its source no longer holds keeps its entity, but neither joins new
    records nor supplies values while the entity has a present record."""

    scenario: Scenario
    joined: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = Scenario()
        ledger = azure("az-ledger", "Ledger", region="eastus", azure_id="/subscriptions/1/ledger")
        keep = azure("az-cache", "Cache", kind="redis cache")
        element = {"id": "aac-ledger", "name": "Ledger", "resource_type": "database"}
        cls.scenario.sync(1, {"Azure": [ledger, keep], "ArchitectureAsCode": [element]})
        cls.joined = cls.scenario.entity("Azure", "az-ledger")
        # The Azure resource is deleted; a new element names it as its runtime.
        bound = {
            "id": "aac-new",
            "name": "Ledger Replica",
            "resource_type": "database",
            "runtime": {"provider": "azure", "resourceId": "/subscriptions/1/ledger"},
        }
        cls.scenario.sync(2, {"Azure": [keep], "ArchitectureAsCode": [element, bound]})

    def test_it_keeps_its_entity_and_no_split_is_recorded(self) -> None:
        self.assertEqual(self.scenario.entity("ArchitectureAsCode", "aac-ledger"), self.joined)
        self.assertEqual(self.scenario.entity("Azure", "az-ledger"), self.joined)
        self.assertFalse([e for e in self.scenario.history() if e["event_type"] == SPLIT])

    def test_it_attracts_no_new_match(self) -> None:
        self.assertNotEqual(self.scenario.entity("ArchitectureAsCode", "aac-new"), self.joined)
        self.assertEqual(
            self.scenario.xref()[("ArchitectureAsCode", "aac-new")]["match_rule"], "SINGLETON"
        )

    def test_its_values_give_way_to_the_present_records(self) -> None:
        entity = self.scenario.canonical("ArchitectureAsCode", "aac-ledger")
        self.assertEqual(entity["contributing_sources"], ["ArchitectureAsCode"])
        # The region was the deleted resource's.
        self.assertIsNone(entity["region"])

    def test_an_entity_with_no_present_record_keeps_its_last_values(self) -> None:
        scenario = Scenario()
        scenario.sync(
            1, {"Azure": [azure("az-a", "Alpha", region="westeurope"), azure("az-b", "Beta")]}
        )
        scenario.sync(2, {"Azure": [azure("az-b", "Beta")]})
        self.assertEqual(scenario.canonical("Azure", "az-a")["region"], "westeurope")


class TestBlankValues(unittest.TestCase):
    """A blank value is no value: it forms no key and wins no attribute."""

    scenario: Scenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = Scenario()
        cls.scenario.sync(
            1,
            {
                "Azure": [azure("az-blank", "Orders", kind="service", azure_id="  ")],
                "ArchitectureAsCode": [
                    {
                        "id": "aac-blank",
                        "name": "Billing",
                        "resource_type": "batch job",
                        "runtime": {"provider": "azure", "resourceId": ""},
                        "owner_email": "   ",
                        "nfr_requirements": {"tier": " "},
                    },
                ],
                "Entrio": [
                    {
                        "id": "ent-billing",
                        "name": "Billing",
                        "resource_type": "batch job",
                        "ownerEmail": "Billing.Team@Example.com",
                        "application_criticality": "tier_2",
                    }
                ],
            },
        )

    def test_blank_provider_ids_join_nothing(self) -> None:
        self.assertNotEqual(
            self.scenario.entity("Azure", "az-blank"),
            self.scenario.entity("ArchitectureAsCode", "aac-blank"),
        )
        keys = self.scenario.table(SCHEMAS.silver_identity, "entity_match_keys")
        self.assertFalse([k for k in keys if k["match_rule"] == EXACT_NATURAL_KEY])

    def test_a_blank_value_never_beats_a_lower_ranked_one(self) -> None:
        entity = self.scenario.canonical("ArchitectureAsCode", "aac-blank")
        self.assertEqual(entity["contributing_sources"], ["ArchitectureAsCode", "Entrio"])
        self.assertEqual(entity["owner_email"], "billing.team@example.com")
        self.assertEqual(entity["_attr_provenance"]["owner_email"], "Entrio")
        # A blank tier is no criticality, not "TIER_".
        self.assertEqual(entity["application_criticality"], "TIER_2")


class TestOwnerContract(unittest.TestCase):
    def test_a_cloud_owner_tag_names_the_owner_only_when_it_is_an_address(self) -> None:
        scenario = Scenario()
        scenario.sync(
            1,
            {
                "Azure": [
                    azure("az-owned", "Owned", tags={"Owner": "Ops.Team@Example.com"}),
                    azure("az-named", "Named", tags={"Owner": "Team Payments"}),
                ]
            },
        )
        owned = scenario.canonical("Azure", "az-owned")
        self.assertEqual(
            (owned["owner_email"], owned["_attr_provenance"]["owner_email"]),
            ("ops.team@example.com", "Azure"),
        )
        named = scenario.canonical("Azure", "az-named")
        self.assertNotEqual(named["owner_email"], "team payments")
        self.assertNotEqual(named["_attr_provenance"]["owner_email"], "Azure")


class TestMintedCollisions(unittest.TestCase):
    """A new record whose first minted ID is taken gets another."""

    def test_an_id_another_record_holds_is_never_shared(self) -> None:
        scenario = Scenario()
        scenario.sync(1, {"Azure": [azure("az-old", "Old")]})
        taken = mint_enterprise_id("Azure:az-new")
        # Model a digest collision: an unrelated record already holds the ID.
        scenario.xref()[("Azure", "az-old")]["enterprise_entity_id"] = taken
        scenario.sync(2, {"Azure": [azure("az-old", "Old"), azure("az-new", "New")]})
        self.assertEqual(scenario.entity("Azure", "az-old"), taken)
        self.assertEqual(scenario.entity("Azure", "az-new"), mint_enterprise_id("Azure:az-new", 1))

    def test_a_retired_id_is_never_brought_back_by_a_new_record(self) -> None:
        scenario = Scenario()
        scenario.sync(1, {"Azure": [azure("az-old", "Old")]})
        retired = mint_enterprise_id("Azure:az-new")
        scenario.history().append(
            {
                "event_id": "e-1",
                "retired_enterprise_id": retired,
                "surviving_enterprise_id": scenario.entity("Azure", "az-old"),
                "event_type": "MERGE",
                "reason_rule": EXACT_CLEANSED_NAME_TYPE,
                "run_id": run_id(1),
                "event_timestamp": START.isoformat(),
            }
        )
        scenario.sync(2, {"Azure": [azure("az-old", "Old"), azure("az-new", "New")]})
        self.assertEqual(scenario.entity("Azure", "az-new"), mint_enterprise_id("Azure:az-new", 1))


class TestLinkAndFuzzyRules(unittest.TestCase):
    """The rules that are off by default, once a registry turns them on."""

    scenario: Scenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = Scenario(ALL_RULES_ON)
        cls.scenario.sync(
            1,
            {
                "ArchitectureAsCode": [
                    {
                        "id": "aac-pay",
                        "name": "Payments",
                        "resource_type": "web app",
                        "repositories": ["Acme/Payments", "acme/payments", " "],
                    }
                ],
                "GitHub": [
                    ResourceNode(
                        id="github-repo-acme/payments",
                        name="payments",
                        depth=1,
                        source="GitHub",
                        resource_type="GitHubRepository",
                    )
                ],
                "Azure": [azure("az-gw", "Payments Gateway", kind="web app", region="eastus")],
                "Collibra": [
                    {
                        "id": "col-gw",
                        "name": "Payments Gatewy",
                        "resource_type": "web app",
                        "region": "East US",
                    }
                ],
            },
        )

    def test_an_element_joins_the_repository_it_declares(self) -> None:
        xref = self.scenario.xref()
        element, repository = (
            xref[("ArchitectureAsCode", "aac-pay")],
            xref[("GitHub", "github-repo-acme/payments")],
        )
        self.assertEqual(element["enterprise_entity_id"], repository["enterprise_entity_id"])
        self.assertEqual(element["match_rule"], CROSS_WORKSPACE_LINK)

    def test_near_names_of_one_type_and_region_join(self) -> None:
        xref = self.scenario.xref()
        self.assertEqual(
            xref[("Azure", "az-gw")]["enterprise_entity_id"],
            xref[("Collibra", "col-gw")]["enterprise_entity_id"],
        )
        self.assertEqual(xref[("Collibra", "col-gw")]["match_rule"], FUZZY_NAME_REGION)

    def test_two_shared_keys_are_one_candidate(self) -> None:
        candidates = [
            c
            for c in self.scenario.table(SCHEMAS.silver_identity, "entity_match_candidates")
            if c["match_rule"] == CROSS_WORKSPACE_LINK
        ]
        self.assertEqual(len(candidates), 1)

    def test_the_identity_audit_counts_exclusions(self) -> None:
        resolver = self.scenario.resolver
        assert resolver is not None
        result = resolver.resolve(run_id(1))
        self.assertEqual(result.exclusions, 0)


class TestAnOversizedFuzzyBlock(unittest.TestCase):
    """A type and region shared by more records than the fuzzy
    block limit compared none of them; the name-prefix key still compares the names
    that start alike."""

    scenario: Scenario

    @classmethod
    def setUpClass(cls) -> None:
        filler = [
            azure(f"az-app-{i:03}", f"app-{i:03}", kind="web app", region="eastus")
            for i in range(MAX_FUZZY_BLOCK + 5)
        ]
        cls.scenario = Scenario(ALL_RULES_ON)
        cls.scenario.sync(
            1,
            {
                "Azure": [
                    *filler,
                    azure("az-gw", "Payments Gateway", kind="web app", region="eastus"),
                ],
                "Collibra": [
                    {
                        "id": "col-gw",
                        "name": "Payments Gatewy",
                        "resource_type": "web app",
                        "region": "East US",
                    }
                ],
            },
        )

    def test_near_names_in_an_oversized_block_still_join(self) -> None:
        xref = self.scenario.xref()
        self.assertEqual(
            xref[("Azure", "az-gw")]["enterprise_entity_id"],
            xref[("Collibra", "col-gw")]["enterprise_entity_id"],
        )
        self.assertEqual(xref[("Collibra", "col-gw")]["match_rule"], FUZZY_NAME_REGION)

    def test_the_type_and_region_block_is_still_reported_as_skipped(self) -> None:
        keys = self.scenario.table(SCHEMAS.silver_identity, "entity_match_keys")
        fuzzy = [k["match_key"] for k in keys if k["match_rule"] == FUZZY_NAME_REGION]
        coarse = [k for k in fuzzy if not k.startswith("name|")]
        self.assertGreater(max(coarse.count(k) for k in set(coarse)), MAX_FUZZY_BLOCK)
        self.assertIn("name|web app|eastus|pay", fuzzy)


class TestAwsArnNaturalKeys(unittest.TestCase):
    """AWS resources expose $.extra_fields.properties.Arn and arn_tail so
    ArchitectureAsCode runtime bindings join by EXACT_NATURAL_KEY."""

    def test_aws_arn_and_arn_tail_join_architecture_bindings(self) -> None:
        scenario = Scenario()
        rds_arn = "arn:aws:rds:us-east-1:123456789012:db:orders-prod"
        s3_arn = "arn:aws:s3:::acme-ledger-archive"
        scenario.sync(
            1,
            {
                "AWS": [
                    {
                        "id": "aws-rds-node-1",
                        "name": "orders-prod-instance",
                        "resource_type": "rds_instance",
                        "extra_fields": {"properties": {"Arn": rds_arn}},
                    },
                    {
                        "id": "aws-s3-node-1",
                        "name": "ledger-bucket",
                        "resource_type": "s3_bucket",
                        "extra_fields": {"properties": {"Arn": s3_arn}},
                    },
                ],
                "ArchitectureAsCode": [
                    {
                        "id": "aac-orders-rds",
                        "name": "Orders Database",
                        "resource_type": "database",
                        "runtime": {"provider": "aws", "resourceId": rds_arn},
                    },
                    {
                        "id": "aac-ledger-s3",
                        "name": "Ledger Archive",
                        "resource_type": "storage",
                        "runtime": {"provider": "aws", "resourceId": "acme-ledger-archive"},
                    },
                ],
            },
        )
        xref = scenario.xref()
        self.assertEqual(
            xref[("AWS", "aws-rds-node-1")]["enterprise_entity_id"],
            xref[("ArchitectureAsCode", "aac-orders-rds")]["enterprise_entity_id"],
        )
        self.assertEqual(xref[("AWS", "aws-rds-node-1")]["match_rule"], EXACT_NATURAL_KEY)
        self.assertEqual(
            xref[("AWS", "aws-s3-node-1")]["enterprise_entity_id"],
            xref[("ArchitectureAsCode", "aac-ledger-s3")]["enterprise_entity_id"],
        )
        self.assertEqual(xref[("AWS", "aws-s3-node-1")]["match_rule"], EXACT_NATURAL_KEY)

    def test_a_tail_two_regions_share_joins_no_element_to_the_wrong_one(self) -> None:
        scenario = Scenario()
        east = "arn:aws:rds:us-east-1:123456789012:db:orders-prod"
        west = "arn:aws:rds:us-west-2:123456789012:db:orders-prod"

        def instance(node_id: str, arn: str) -> Dict[str, Any]:
            return {
                "id": node_id,
                "name": node_id,
                "resource_type": "rds_instance",
                "extra_fields": {"properties": {"Arn": arn}},
            }

        scenario.sync(
            1,
            {
                # The western record sorts first: it took the eastern element's join.
                "AWS": [instance("aws-1-west", west), instance("aws-2-east", east)],
                "ArchitectureAsCode": [
                    {
                        "id": "aac-orders-east",
                        "name": "Orders Database",
                        "resource_type": "database",
                        "runtime": {"provider": "aws", "resourceId": east},
                    },
                    {
                        "id": "aac-orders-by-name",
                        "name": "Orders By Name",
                        "resource_type": "database",
                        "runtime": {"provider": "aws", "resourceId": "orders-prod"},
                    },
                ],
            },
        )
        xref = scenario.xref()
        entity = {key: row["enterprise_entity_id"] for key, row in xref.items()}
        self.assertEqual(
            entity[("AWS", "aws-2-east")], entity[("ArchitectureAsCode", "aac-orders-east")]
        )
        self.assertNotEqual(entity[("AWS", "aws-1-west")], entity[("AWS", "aws-2-east")])
        # A bare name two resources answer to names neither.
        self.assertNotIn(
            entity[("ArchitectureAsCode", "aac-orders-by-name")],
            {entity[("AWS", "aws-1-west")], entity[("AWS", "aws-2-east")]},
        )

    def test_an_element_bound_to_an_unscanned_arn_joins_no_resource_of_the_same_name(self) -> None:
        # The eastern account is not scanned. The element's short key matched the
        # one western record that ended in the same name.
        scenario = Scenario()
        east = "arn:aws:rds:us-east-1:123456789012:db:orders-prod"
        west = "arn:aws:rds:us-west-2:123456789012:db:orders-prod"
        scenario.sync(
            1,
            {
                "AWS": [
                    {
                        "id": "aws-west",
                        "name": "aws-west",
                        "resource_type": "rds_instance",
                        "extra_fields": {"properties": {"Arn": west}},
                    },
                    # No ARN, only a name: the short key is how it is found.
                    {
                        "id": "ledger-archive",
                        "name": "ledger-archive",
                        "resource_type": "s3_bucket",
                        "extra_fields": {"identifier": "ledger-archive"},
                    },
                ],
                "ArchitectureAsCode": [
                    {
                        "id": "aac-orders-east",
                        "name": "Orders Database",
                        "resource_type": "database",
                        "runtime": {"provider": "aws", "resourceId": east},
                    },
                    {
                        "id": "aac-ledger",
                        "name": "Ledger Archive",
                        "resource_type": "storage",
                        "runtime": {"provider": "aws", "resourceId": "arn:aws:s3:::ledger-archive"},
                    },
                ],
            },
        )
        entity = {key: row["enterprise_entity_id"] for key, row in scenario.xref().items()}
        self.assertNotEqual(
            entity[("ArchitectureAsCode", "aac-orders-east")], entity[("AWS", "aws-west")]
        )
        self.assertEqual(
            entity[("ArchitectureAsCode", "aac-ledger")], entity[("AWS", "ledger-archive")]
        )


if __name__ == "__main__":
    unittest.main()
