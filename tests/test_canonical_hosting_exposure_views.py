"""The Gold views of hosting and exposure, run on the five tasks (ADR 0076).

The records are nodes as the sources stage them (``_hosting_records``), with
the fields the run stamps on them, loaded by the real tasks into DuckDB and
read back through the views' own SQL: where each application runs, what the
internet reaches and why, and of everything else whether none was found, the
source did not say or nothing read it.
"""

import dataclasses
import unittest
from typing import Any, ClassVar, Dict, List, Mapping, Sequence, Tuple

import _hosting_records as records
from test_canonical_data_flow_views import FlowScenario, Row, one
from test_canonical_resolution_scenarios import SCHEMAS, run_id

from ardoq_sync.canonical import hosting_exposure_sql as sql
from ardoq_sync.canonical import hosting_exposure_views as views
from ardoq_sync.canonical.data_flow_views import VIEW_PERMITTED_ACCESS_CURRENT
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.hosting_exposure import rules as hosting_rules
from ardoq_sync.hosting_exposure.rules import (
    ADDRESS_HOST_NAME,
    ADDRESS_INTERNAL,
    ADDRESS_LIMITED,
    ADDRESS_NOT_STATED,
    BASIS_DECLARED,
    BASIS_OBSERVED,
    INFERRED,
    SERVICE_ADDRESS_FIELD,
    STATED,
    HostingRules,
    HostingRulesError,
)
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.pseudonyms import (
    KIND_ID,
    KIND_IP,
    KIND_NAME,
    KIND_PLAIN,
    KIND_TEXT,
    KIND_UNCLASSIFIED,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync import kubernetes_links, terraform_links
from ardoq_sync.sync.runtime_resources import PROVIDER_SOURCES
from ardoq_sync.utils.exceptions import ValidationError

PAYMENTS = "Payments Platform"
NOT_REPORTED, NOT_READ, NONE_FOUND = views.NOT_REPORTED, views.NOT_READ, views.NONE_FOUND
EXPOSED = views.EXPOSED
TENANCY = "ocid1.tenancy.oc1..aaaaaaaaba3pv6wkcr4jqae5f44n2b2m2yt2j6rx32uzr4h25vqstifsfdsq"


class HostingScenario(FlowScenario):
    def load(self, batches: Mapping[str, Sequence[object]], run: int = 0) -> "HostingScenario":
        super().load(batches, run)
        return self

    def names(self) -> Dict[str, str]:
        """Each entity's name, and the record of an entity the Gold layer names
        none for, as an identity is."""
        known = {
            str(row["enterprise_entity_id"]): str(row["source_record_id"])
            for row in self.warehouse.view_rows(
                quoted("arch", SCHEMAS.silver_canonical, XREF_TABLE)
            )
        }
        return {**known, **super().names()}

    def hosting(self) -> List[Row]:
        return self.named(views.VIEW_HOSTING_CURRENT)

    def links(self) -> List[Row]:
        return self.named(views.VIEW_HOSTING_LINKS_CURRENT)

    def exposure(self) -> Dict[str, Row]:
        return {
            str(row["resource_enterprise_entity_id"]): row
            for row in self.named(views.VIEW_INTERNET_EXPOSURE_CURRENT)
        }

    def privilege(self) -> List[Row]:
        return self.named(views.VIEW_IDENTITY_PRIVILEGE_CURRENT)

    def summary(self) -> Dict[str, Row]:
        return {
            str(row["application_enterprise_entity_id"]): row
            for row in self.named(views.VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT)
        }


def rebuilt(scenario: HostingScenario, rules: HostingRules) -> HostingScenario:
    """The scenario with the five views built from other rules."""
    for name, body in views.view_bodies("arch", SCHEMAS, rules).items():
        scenario.warehouse.views[quoted("arch", SCHEMAS.gold, name)] = body
    # The stand-in rebuilds a view when it is read, and the summary reads two.
    scenario.view(views.VIEW_HOSTING_CURRENT)
    scenario.view(views.VIEW_INTERNET_EXPOSURE_CURRENT)
    return scenario


def tagged(key: str, *nodes: Any) -> Dict[str, List[object]]:
    """One application of the CMDB with the Azure resources tagged for it."""
    return {
        "ServiceNow": [records.application("app", key, "Solo")],
        "Azure": [*records.azure_estate()[:2], *nodes],
    }


def resource(name: str, key: str, **extra: Any) -> Any:
    return records.azure(name, "Microsoft.Compute/virtualMachines", dog_tag_apm=key, **extra)


class TestTheEstate(unittest.TestCase):
    """One estate with a row of every kind, read through each view."""

    scenario: ClassVar[HostingScenario]
    hosting: ClassVar[List[Row]]
    exposure: ClassVar[Dict[str, Row]]
    summary: ClassVar[Dict[str, Row]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = HostingScenario().load(records.estate())
        cls.hosting = cls.scenario.hosting()
        cls.exposure = cls.scenario.exposure()
        cls.summary = cls.scenario.summary()

    def test_each_row_has_the_columns_of_its_view_in_order(self) -> None:
        for name in views.HOSTING_EXPOSURE_VIEWS:
            rows = self.scenario.view(name)
            self.assertTrue(rows, name)
            self.assertEqual(tuple(rows[0]), views.VIEW_COLUMNS[name], name)

    def test_a_tagged_cloud_resource_is_where_its_application_runs(self) -> None:
        row = one(self.hosting, resource_enterprise_entity_id="pay-web")
        self.assertEqual(
            row,
            {
                "application_enterprise_entity_id": PAYMENTS,
                "hosted_enterprise_entity_id": PAYMENTS,
                "resource_enterprise_entity_id": "pay-web",
                "hosting_relation": "SUPPORTED_BY",
                "basis": BASIS_OBSERVED,
                "resource_type": "microsoft.compute/virtualmachines",
                "provider": "Azure",
                "account_scope_kind": "Subscription",
                "account_scope": records.SUBSCRIPTION,
                "region": "westeurope",
                "hosting_site": NOT_REPORTED,
                "hosting_unit": NOT_REPORTED,
                "active_state": NOT_REPORTED,
                "cluster_name": None,
                "namespace": None,
                "managed_by_code": "Managed by code",
                "contributing_sources": ["Azure"],
                "last_seen_batch_id": run_id(0),
            },
        )

    def test_each_cloud_gives_the_account_in_its_own_word(self) -> None:
        found = {
            row["provider"]: (row["account_scope_kind"], row["account_scope"])
            for row in self.hosting
            if row["account_scope_kind"] is not None
        }
        self.assertEqual(
            found,
            {
                "Azure": ("Subscription", records.SUBSCRIPTION),
                "AWS": ("Account", records.ACCOUNT),
                "GCP": ("Project", records.PROJECT),
                "OCI": ("Compartment", records.COMPARTMENT),
            },
        )

    def test_a_workload_names_its_cluster_and_namespace(self) -> None:
        row = one(self.hosting, resource_enterprise_entity_id="pay-api")
        self.assertEqual(
            (row["provider"], row["cluster_name"], row["namespace"]),
            ("Kubernetes", "aks-pay", "payments"),
        )
        self.assertEqual(row["resource_type"], "kubernetesdeployment")
        # A cluster is in no account of its own: the cloud resource it is holds one.
        self.assertIsNone(row["account_scope_kind"])
        self.assertIsNone(row["account_scope"])

    def test_what_the_cmdb_records_is_declared(self) -> None:
        row = one(self.hosting, hosting_relation="RUNS_ON")
        self.assertEqual(row["resource_enterprise_entity_id"], "pay-batch-01")
        self.assertEqual((row["basis"], row["provider"]), (BASIS_DECLARED, "ServiceNow"))
        self.assertEqual(row["contributing_sources"], ["ServiceNow"])

    def test_a_deployment_is_a_typed_fact_of_the_part_and_its_application(self) -> None:
        row = one(self.hosting, hosted_enterprise_entity_id="Payments API")
        self.assertEqual(row["hosting_relation"], views.DEPLOYED_IN)
        self.assertEqual(row["resource_enterprise_entity_id"], "Payments Cluster")
        self.assertEqual(row["application_enterprise_entity_id"], PAYMENTS)
        self.assertEqual(row["basis"], BASIS_DECLARED)
        self.assertEqual(row["contributing_sources"], ["ArchitectureAsCode"])
        self.assertEqual(row["last_seen_batch_id"], run_id(0))
        # No running source reports the node: nothing of it is made up.
        self.assertEqual(row["provider"], NOT_REPORTED)
        self.assertEqual(row["resource_type"], "deploymentnode")
        for column in ("region", "hosting_site", "managed_by_code"):
            self.assertEqual(row[column], NOT_REPORTED, column)

    def test_a_deployment_of_no_application_is_kept_without_one(self) -> None:
        row = one(self.hosting, hosted_enterprise_entity_id="Lone Worker")
        self.assertIsNone(row["application_enterprise_entity_id"])
        self.assertEqual(row["hosting_relation"], views.DEPLOYED_IN)

    def test_an_identity_is_no_place_an_application_runs(self) -> None:
        places = {
            row["resource_enterprise_entity_id"]
            for row in self.scenario.view(views.VIEW_HOSTING_CURRENT)
        }
        tagged_identities = {
            row["identity_enterprise_entity_id"]
            for row in self.scenario.view(views.VIEW_IDENTITY_PRIVILEGE_CURRENT)
            if row["identity_link"] == sql.LINK_TAGGED
        }
        self.assertEqual(len(tagged_identities), 2)
        self.assertFalse(tagged_identities & places)
        self.assertNotIn("EntraID", {row["provider"] for row in self.hosting})

    def test_the_run_s_links_are_carried_with_what_it_concluded(self) -> None:
        links = self.scenario.links()
        self.assertEqual(len(links), 4)
        self.assertEqual({row["basis"] for row in links}, {BASIS_OBSERVED})
        is_resource = one(links, link_type=sql.LINK_CLUSTER_IS, link_status=kubernetes_links.LINKED)
        # Both ends are named aks-pay: the cluster and the managed cluster of Azure.
        self.assertEqual(is_resource["to_enterprise_entity_id"], "aks-pay")
        raw = one(
            self.scenario.view(views.VIEW_HOSTING_LINKS_CURRENT),
            link_type=sql.LINK_CLUSTER_IS,
            link_status=kubernetes_links.LINKED,
        )
        self.assertNotEqual(raw["from_enterprise_entity_id"], raw["to_enterprise_entity_id"])
        self.assertEqual(is_resource["source_system"], "Kubernetes")
        self.assertEqual(is_resource["batch_id"], run_id(0))
        runs_on = one(links, link_type=sql.LINK_CLUSTER_RUNS_ON)
        self.assertEqual(runs_on["to_enterprise_entity_id"], "aks-nodes")
        managed = one(links, link_type=sql.LINK_MANAGED_AS)
        # The state file writes the ID in another case than the inventory.
        self.assertEqual(managed["to_enterprise_entity_id"], "pay-web")
        self.assertEqual(managed["link_status"], terraform_links.LINKED)
        self.assertEqual(managed["source_system"], "TerraformCloud")

    def test_a_cluster_the_run_never_compared_is_listed_as_not_read(self) -> None:
        row = one(self.scenario.links(), from_enterprise_entity_id="edge-lab")
        self.assertEqual(row["link_type"], sql.LINK_CLUSTER_IS)
        self.assertEqual(row["link_status"], NOT_READ)
        self.assertIsNone(row["to_enterprise_entity_id"])

    def test_a_managed_resource_the_inventory_lacks_is_no_link(self) -> None:
        managed = [row for row in self.scenario.links() if row["link_type"] == sql.LINK_MANAGED_AS]
        self.assertEqual(len(managed), 1)

    def test_each_reachable_resource_has_its_reason_and_one_evidence_word(self) -> None:
        found = {
            name: (row["exposure_role"], row["exposure_reason"], row["evidence_word"])
            for name, row in self.exposure.items()
            if row["exposure_status"] == EXPOSED
        }
        self.assertEqual(
            found,
            {
                "pip-pay": ("Public address", "Public address", STATED),
                "edge-apim": ("Entry point", "API gateway", STATED),
                "ledger-lb": ("Entry point", "Rule open to any source", INFERRED),
                "ledger-gw": ("Entry point", "Public entry point", STATED),
                "pay-web": ("Resource", "Rule open to any source", INFERRED),
                "led-app": ("Resource", "Behind a public entry point", INFERRED),
                "led-public": ("Resource", "Public network access", STATED),
                "pay-ing": ("Entry point", "Ingress with a public host name", INFERRED),
                "pay-lb-public": ("Entry point", "Load balancer service", STATED),
            },
        )

    def test_the_detail_keeps_the_address_the_rule_and_the_path(self) -> None:
        address = self.exposure["pip-pay"]
        self.assertEqual(address["public_address"], records.PUBLIC_ADDRESS)
        self.assertIsNone(address["application_enterprise_entity_id"])
        web = self.exposure["pay-web"]
        self.assertEqual(
            {name: web[name] for name in views.INTERNET_EXPOSURE_COLUMNS[8:]},
            {
                "public_address": None,
                "host_names": None,
                "open_ports": "443",
                "source_range": "0.0.0.0/0",
                "exposure_path": "Internet > pip-pay > pay-web",
                "entry_points": "pip-pay",
                "basis": BASIS_OBSERVED,
                "source_system": "Azure",
                "batch_id": run_id(0),
            },
        )
        self.assertEqual(web["application_enterprise_entity_id"], PAYMENTS)

    def test_the_three_absences_are_three_answers(self) -> None:
        found = {
            name: (row["exposure_status"], row["exposure_role"])
            for name, row in self.exposure.items()
            if row["exposure_status"] != EXPOSED and row["provider"] != "Kubernetes"
        }
        self.assertEqual(
            found,
            {
                # Assessed, and nothing lets the internet in.
                "pay-db": (NONE_FOUND, "Resource"),
                "ord-api": (NONE_FOUND, "Resource"),
                # Assessed, and the source's answer does not say.
                "ord-store": (NOT_REPORTED, "Resource"),
                # Nothing assessed it.
                "ord-func": (NOT_READ, None),
                "ord-vm": (NOT_READ, None),
                "led-vm": (NOT_READ, None),
                "aks-pay": (NOT_READ, None),
                "aks-nodes": (NOT_READ, None),
            },
        )
        for name in found:
            self.assertIsNone(self.exposure[name]["exposure_reason"], name)
            self.assertIsNone(self.exposure[name]["evidence_word"], name)

    def test_an_account_or_a_grouping_is_no_row(self) -> None:
        for grouping in ("Subscription", "rg-pay", "Account", "eu-west-1", "payments"):
            self.assertNotIn(grouping, self.exposure)

    def test_an_ingress_is_judged_by_its_host_names(self) -> None:
        public = self.exposure["pay-ing"]
        self.assertEqual(public["host_names"], "pay.corp, pay.example.com")
        internal = self.exposure["pay-internal"]
        self.assertEqual(internal["host_names"], "localhost, pay.svc.cluster.local")
        # Internal names alone say nothing of the internet either way.
        self.assertEqual(internal["exposure_status"], NOT_REPORTED)
        self.assertIsNone(internal["exposure_reason"])
        self.assertIsNone(internal["evidence_word"])

    def test_a_load_balancer_service_is_judged_by_the_address_its_status_states(self) -> None:
        self.assertEqual(
            {
                name: tuple(
                    self.exposure[name][column]
                    for column in ("exposure_status", "exposure_reason", "evidence_word")
                )
                for name in ("pay-lb", "pay-lb-public", "pay-lb-internal")
            },
            {
                "pay-lb": (NOT_REPORTED, None, None),
                "pay-lb-public": (EXPOSED, "Load balancer service", STATED),
                "pay-lb-internal": (NONE_FOUND, None, None),
            },
        )
        # Whether it is public is kept of the address, and not the address.
        self.assertIsNone(self.exposure["pay-lb-public"]["public_address"])
        self.assertNotIn("pay-svc", self.exposure)
        self.assertNotIn("pay-api", self.exposure)

    def test_privilege_is_a_list_of_its_own(self) -> None:
        rows = self.scenario.privilege()
        found = {
            (
                row["application_enterprise_entity_id"],
                row["identity_link"],
                row["identity_kind"],
                row["identity_privilege"],
                row["high_privilege"],
                row["source_system"],
            )
            for row in rows
        }
        self.assertEqual(
            found,
            {
                (
                    PAYMENTS,
                    sql.LINK_TAGGED,
                    "Service principal",
                    "High privilege",
                    "Yes",
                    "EntraID",
                ),
                (
                    "Ledger",
                    sql.LINK_TAGGED,
                    "Managed identity, user assigned",
                    "Standard",
                    "No",
                    "EntraID",
                ),
                # Its permissions were not read: neither high nor not.
                (
                    "Ledger",
                    sql.LINK_MAY_REACH,
                    "Service principal",
                    NOT_REPORTED,
                    NOT_REPORTED,
                    "EntraID",
                ),
                (
                    "Ledger",
                    sql.LINK_RUNS_AS,
                    "Service account, user managed",
                    "No permissions",
                    "No",
                    "GCPIdentity",
                ),
                ("Orders", sql.LINK_RUNS_AS, "IAM role", "Broad read", "No", "AwsIam"),
            },
        )
        high = one(rows, high_privilege="Yes")
        self.assertEqual(high["privilege_reason"], "Owner of a subscription")
        self.assertEqual((high["basis"], high["batch_id"]), (BASIS_OBSERVED, run_id(0)))
        runner = one(rows, source_system="GCPIdentity")
        self.assertEqual(runner["resource_enterprise_entity_id"], "led-vm")
        # No identity is a row of exposure, and no privilege a reason of one.
        identities = {
            row["identity_enterprise_entity_id"]
            for row in self.scenario.view(views.VIEW_IDENTITY_PRIVILEGE_CURRENT)
        }
        exposed = {
            row["resource_enterprise_entity_id"]
            for row in self.scenario.view(views.VIEW_INTERNET_EXPOSURE_CURRENT)
        }
        self.assertFalse(identities & exposed)

    def test_the_summary_counts_each_resource_once_by_what_is_known(self) -> None:
        self.assertEqual(sorted(self.summary), ["Archive", "Ledger", "Orders", PAYMENTS])
        payments = self.summary[PAYMENTS]
        self.assertEqual(
            payments,
            {
                "application_enterprise_entity_id": PAYMENTS,
                "hosting_status": views.FOUND,
                "hosting_sources_read": ["AWS", "Azure", "GCP", "Kubernetes", "OCI", "ServiceNow"],
                "running_resources": 6,
                "declared_resources": 2,
                "providers": ["Azure", "Kubernetes", "ServiceNow"],
                "regions": ["westeurope"],
                "exposure_status": EXPOSED,
                "exposed_resources": 2,
                "none_found_resources": 1,
                "not_reported_resources": 0,
                "not_read_resources": 3,
                "exposure_reasons": ["Ingress with a public host name", "Rule open to any source"],
                "evidence_words": [INFERRED],
                "basis": BASIS_OBSERVED,
                "contributing_sources": ["ArchitectureAsCode", "Azure", "Kubernetes", "ServiceNow"],
                "last_seen_batch_id": run_id(0),
            },
        )
        ledger = self.summary["Ledger"]
        self.assertEqual(ledger["evidence_words"], [INFERRED, STATED])
        self.assertEqual((ledger["exposed_resources"], ledger["not_read_resources"]), (5, 1))

    def test_a_service_says_nothing_known_until_its_status_states_a_public_address(self) -> None:
        states: Sequence[Tuple[Dict[str, Any], str]] = (
            # A record staged before the field was read, and each word that settles nothing.
            ({}, NOT_REPORTED),
            ({SERVICE_ADDRESS_FIELD: ADDRESS_NOT_STATED}, NOT_REPORTED),
            ({SERVICE_ADDRESS_FIELD: ADDRESS_HOST_NAME}, NOT_REPORTED),
            ({SERVICE_ADDRESS_FIELD: ADDRESS_LIMITED}, NOT_REPORTED),
            ({SERVICE_ADDRESS_FIELD: ADDRESS_INTERNAL}, NONE_FOUND),
        )
        for said, status in states:
            with self.subTest(said=said):
                service = records.workload(
                    "k8s-lb",
                    "pay-lb",
                    "KubernetesService",
                    namespace="payments",
                    service_type="LoadBalancer",
                    dog_tag_apm=records.ORDERS,
                    **said,
                )
                scenario = HostingScenario().load(
                    {
                        "ServiceNow": [*records.cmdb()],
                        "Kubernetes": [*records.cluster_estate()[:2], service],
                    }
                )
                self.assertEqual(scenario.exposure()["pay-lb"]["exposure_status"], status)
                row = scenario.summary()["Orders"]
                self.assertEqual(row["exposure_status"], status)
                self.assertEqual((row["exposure_reasons"], row["evidence_words"]), ([], []))

    def test_one_unread_resource_keeps_an_application_from_none_found(self) -> None:
        orders = self.summary["Orders"]
        self.assertEqual(
            [orders[f"{name}_resources"] for name in ("none_found", "not_reported", "not_read")],
            [1, 1, 2],
        )
        self.assertEqual(orders["exposure_status"], NOT_READ)
        self.assertEqual(orders["exposure_reasons"], [])

    def test_an_application_that_runs_nowhere_known_is_not_called_closed(self) -> None:
        archive = self.summary["Archive"]
        self.assertEqual(archive["hosting_status"], NONE_FOUND)
        self.assertEqual(archive["exposure_status"], NOT_READ)
        self.assertEqual(archive["running_resources"], 0)
        self.assertEqual(archive["basis"], NOT_REPORTED)
        self.assertEqual(archive["providers"], [])
        self.assertIsNone(archive["last_seen_batch_id"])

    def test_the_summary_holds_no_address_host_account_or_identity(self) -> None:
        kept = (
            records.PUBLIC_ADDRESS,
            "example.com",
            "pay.corp",
            records.SUBSCRIPTION,
            records.ACCOUNT,
            records.PROJECT,
            records.COMPARTMENT,
            "payments-deployer",
            "orders-runner",
            "0.0.0.0/0",
            "pip-pay",
        )
        for row in self.scenario.view(views.VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT):
            text = repr(row)
            for value in kept:
                self.assertNotIn(value, text)
        held = set(views.APPLICATION_HOSTING_EXPOSURE_COLUMNS)
        for column in (
            "public_address",
            "host_names",
            "account_scope",
            "source_range",
            "exposure_path",
            "entry_points",
            "cluster_name",
            "namespace",
            "identity_enterprise_entity_id",
            "resource_enterprise_entity_id",
        ):
            self.assertNotIn(column, held)


class TestTheAbsences(unittest.TestCase):
    def status(self, *nodes: Any) -> Row:
        scenario = HostingScenario().load(tagged("APM00900", *nodes))
        return scenario.summary()["Solo"]

    def test_every_resource_found_closed_is_none_found(self) -> None:
        row = self.status(
            resource("a", "APM00900", **records.assessed(records.CLOSED)),
            resource("b", "APM00900", **records.assessed(records.CLOSED)),
        )
        self.assertEqual(row["exposure_status"], NONE_FOUND)
        self.assertEqual(row["none_found_resources"], 2)

    def test_one_the_source_did_not_say_of_is_not_reported(self) -> None:
        row = self.status(
            resource("a", "APM00900", **records.assessed(records.CLOSED)),
            resource("b", "APM00900", **records.assessed(records.UNKNOWN)),
        )
        self.assertEqual(row["exposure_status"], NOT_REPORTED)

    def test_one_nothing_assessed_is_not_read(self) -> None:
        row = self.status(
            resource("a", "APM00900", **records.assessed(records.CLOSED)),
            resource("b", "APM00900", **records.assessed(records.UNKNOWN)),
            resource("c", "APM00900"),
        )
        self.assertEqual(row["exposure_status"], NOT_READ)

    def test_one_reachable_resource_is_exposed_whatever_the_rest(self) -> None:
        row = self.status(
            resource("a", "APM00900", **records.assessed(records.EXPOSED)),
            resource("b", "APM00900"),
        )
        self.assertEqual(row["exposure_status"], EXPOSED)
        self.assertEqual((row["exposed_resources"], row["not_read_resources"]), (1, 1))

    def test_a_state_the_assessment_never_writes_is_not_reported(self) -> None:
        scenario = HostingScenario().load(
            tagged("APM00900", resource("a", "APM00900", **records.assessed("Probably fine")))
        )
        self.assertEqual(scenario.exposure()["a"]["exposure_status"], NOT_REPORTED)

    def test_without_a_batch_of_a_running_source_hosting_was_not_read(self) -> None:
        scenario = HostingScenario().load({"Collibra": [], "EntraID": [*records.entra_estate()]})
        self.assertEqual(scenario.hosting(), [])
        self.assertEqual(scenario.summary(), {})
        cmdb_only = HostingScenario().load({"ServiceNow": [*records.cmdb()]})
        row = cmdb_only.summary()["Archive"]
        # The CMDB was read, holds a server and nothing the application runs on.
        self.assertEqual(row["hosting_status"], NONE_FOUND)
        self.assertEqual(row["hosting_sources_read"], ["ServiceNow"])
        self.assertEqual(row["exposure_status"], NOT_READ)
        # A CMDB that holds the applications and nothing they could run on was
        # not read for running resources: no source of them was.
        applications_only = HostingScenario().load(
            {"ServiceNow": [records.application("app", "APM00900", "Solo")]}
        )
        row = applications_only.summary()["Solo"]
        self.assertEqual(row["hosting_status"], NOT_READ)
        self.assertEqual(row["hosting_sources_read"], [])
        self.assertEqual(row["exposure_status"], NOT_READ)
        # An application only an architecture file states: no source of running
        # resources was read, which is not the same as none found.
        declared_only = HostingScenario().load({"ArchitectureAsCode": records.design("Solo")[:1]})
        row = declared_only.summary()["Solo"]
        self.assertEqual(row["hosting_status"], NOT_READ)
        self.assertEqual(row["hosting_sources_read"], [])
        self.assertEqual(row["exposure_status"], NOT_READ)
        self.assertEqual(row["running_resources"], 0)

    def test_none_found_is_said_only_when_every_running_source_in_use_was_read(self) -> None:
        both = {"ServiceNow": [*records.cmdb()], "Azure": [*records.azure_estate()]}
        scenario = HostingScenario().load(both)
        row = scenario.summary()["Archive"]
        self.assertEqual(
            (row["hosting_status"], row["hosting_sources_read"]),
            (NONE_FOUND, ["Azure", "ServiceNow"]),
        )
        # The next run reads the CMDB alone: the cloud was not read, so nothing
        # says the application runs nowhere in it.
        scenario.load({"ServiceNow": [*records.cmdb()]}, run=1)
        row = scenario.summary()["Archive"]
        self.assertEqual(
            (row["hosting_status"], row["hosting_sources_read"]),
            (sql.PARTLY_READ, ["ServiceNow"]),
        )
        self.assertEqual(row["exposure_status"], NOT_READ)
        # And a run that reads the applications alone read no running source.
        scenario.load({"ServiceNow": [*records.cmdb()[:4]]}, run=2)
        row = scenario.summary()["Archive"]
        self.assertEqual((row["hosting_status"], row["hosting_sources_read"]), (NOT_READ, []))
        # What is found stays found: the status is of what is not.
        scenario.load(both, run=3)
        self.assertEqual(scenario.summary()["Payments"]["hosting_status"], views.FOUND)
        self.assertEqual(scenario.summary()["Archive"]["hosting_status"], NONE_FOUND)

    def twice_reported(self, azure: Mapping[str, Any], aws: Mapping[str, Any]) -> Row:
        """One machine two clouds report, one entity by its name and type, with
        what each cloud's assessment said of it."""
        kind = "Microsoft.Compute/virtualMachines"
        batches = tagged("APM00900", resource("dual", "APM00900", **azure))
        batches["AWS"] = [
            *records.aws_estate()[:2],
            records.cloud("AWS", "aws-dual", "dual", kind, dog_tag_apm="APM00900", **aws),
        ]
        scenario = HostingScenario().load(batches)
        rows = scenario.view(views.VIEW_INTERNET_EXPOSURE_CURRENT)
        self.assertEqual(len({row["resource_enterprise_entity_id"] for row in rows}), 1)
        self.assertEqual(len(rows), 2)
        return scenario.summary()["Solo"]

    def test_a_resource_one_source_found_reachable_is_never_none_found(self) -> None:
        for azure, aws in (
            (records.assessed(records.EXPOSED), records.assessed(records.CLOSED)),
            (records.assessed(records.CLOSED), records.assessed(records.EXPOSED)),
        ):
            row = self.twice_reported(azure, aws)
            self.assertEqual(row["running_resources"], 1)
            self.assertEqual(row["exposure_status"], EXPOSED)
            self.assertEqual((row["exposed_resources"], row["none_found_resources"]), (1, 0))

    def test_a_resource_is_counted_by_the_most_that_is_unknown_of_it(self) -> None:
        counts = ("none_found_resources", "not_reported_resources", "not_read_resources")
        # Found closed by one source and not said of by the other: not reported.
        row = self.twice_reported(
            records.assessed(records.CLOSED), records.assessed(records.UNKNOWN)
        )
        self.assertEqual([row[name] for name in counts], [0, 1, 0])
        self.assertEqual(row["exposure_status"], NOT_REPORTED)
        # Not said of by one and not assessed by the other: not read.
        row = self.twice_reported(records.assessed(records.UNKNOWN), {})
        self.assertEqual([row[name] for name in counts], [0, 0, 1])
        self.assertEqual(row["exposure_status"], NOT_READ)
        row = self.twice_reported({}, records.assessed(records.CLOSED))
        self.assertEqual([row[name] for name in counts], [0, 0, 1])

    def test_a_resource_gone_from_the_newest_batch_is_no_row_of_exposure(self) -> None:
        closed = resource("a", "APM00900", **records.assessed(records.CLOSED))
        scenario = HostingScenario().load(
            tagged(
                "APM00900", closed, resource("b", "APM00900", **records.assessed(records.EXPOSED))
            )
        )
        self.assertEqual(scenario.exposure()["b"]["exposure_status"], EXPOSED)
        scenario.load(tagged("APM00900", closed), run=1)
        rows = scenario.named(views.VIEW_INTERNET_EXPOSURE_CURRENT)
        self.assertEqual(
            [(row["resource_enterprise_entity_id"], row["batch_id"]) for row in rows],
            [("a", run_id(1))],
        )
        row = scenario.summary()["Solo"]
        self.assertEqual((row["exposure_status"], row["exposed_resources"]), (NONE_FOUND, 0))

    def test_an_older_batch_s_answer_is_not_today_s(self) -> None:
        scenario = HostingScenario().load(
            tagged("APM00900", resource("a", "APM00900", **records.assessed(records.EXPOSED)))
        )
        self.assertEqual(scenario.summary()["Solo"]["exposure_status"], EXPOSED)
        scenario.load(
            tagged("APM00900", resource("a", "APM00900", **records.assessed(records.CLOSED))),
            run=1,
        )
        self.assertEqual(scenario.exposure()["a"]["exposure_status"], NONE_FOUND)
        self.assertEqual(scenario.exposure()["a"]["batch_id"], run_id(1))
        self.assertEqual(scenario.summary()["Solo"]["exposure_status"], NONE_FOUND)


class TestTheLinks(unittest.TestCase):
    def clusters(self, status: str, name: Any = "aks-pay", twice: bool = False) -> List[Row]:
        cluster = records.cluster_estate()[0]
        cluster.extra_fields.update(records.footing(status, name))
        azure = [*records.azure_estate()]
        if twice:
            other = records.azure("aks-pay", "Microsoft.ContainerService/managedClusters")
            other.id = "azure-aks-pay-2"
            other.extra_fields["azure_id"] = other.extra_fields["azure_id"].replace(
                "rg-pay", "rg-other"
            )
            azure.append(other)
        scenario = HostingScenario().load({"Azure": azure, "Kubernetes": [cluster]})
        return scenario.links()

    def test_each_status_carries_only_what_the_run_found(self) -> None:
        cases: Mapping[str, Sequence[str]] = {
            kubernetes_links.LINKED: (sql.LINK_CLUSTER_IS, sql.LINK_CLUSTER_RUNS_ON),
            kubernetes_links.PARTLY_LINKED: (sql.LINK_CLUSTER_IS, sql.LINK_CLUSTER_RUNS_ON),
            kubernetes_links.FOUND_NOT_LINKED: (sql.LINK_CLUSTER_IS, sql.LINK_CLUSTER_RUNS_ON),
            kubernetes_links.NOT_CONFIRMED: (sql.LINK_CLUSTER_IS,),
            kubernetes_links.NOT_IN_INVENTORY: (sql.LINK_CLUSTER_IS,),
            kubernetes_links.PROVIDER_NOT_READ: (sql.LINK_CLUSTER_IS,),
        }
        for status, kinds in cases.items():
            with self.subTest(status=status):
                named = status not in sql.CLUSTER_NOTHING_FOUND
                rows = self.clusters(status, "aks-pay" if named else None)
                self.assertEqual(sorted(row["link_type"] for row in rows), sorted(kinds))
                self.assertEqual({row["link_status"] for row in rows}, {status})
                is_resource = one(rows, link_type=sql.LINK_CLUSTER_IS)
                self.assertEqual(is_resource["to_enterprise_entity_id"] is not None, named, status)

    def test_nodes_taken_on_their_word_name_no_managed_cluster(self) -> None:
        # With a name beside it too: the run confirmed no managed cluster.
        for name in (None, "aks-pay"):
            rows = self.clusters(kubernetes_links.LINKED_ON_WORD, name)
            is_resource = one(rows, link_type=sql.LINK_CLUSTER_IS)
            self.assertIsNone(is_resource["to_enterprise_entity_id"])
            # The run's word, without the mark no statement can quote.
            self.assertEqual(is_resource["link_status"], sql.CLUSTER_ON_WORD)
            self.assertEqual(
                one(rows, link_type=sql.LINK_CLUSTER_RUNS_ON)["to_enterprise_entity_id"],
                "aks-nodes",
            )

    def test_a_name_beside_a_status_that_confirms_nothing_is_not_taken(self) -> None:
        for status in sql.CLUSTER_NOTHING_FOUND:
            rows = self.clusters(status, "aks-pay")
            self.assertEqual([row["link_type"] for row in rows], [sql.LINK_CLUSTER_IS], status)
            self.assertIsNone(rows[0]["to_enterprise_entity_id"], status)
            self.assertEqual(rows[0]["link_status"], status)

    def test_a_status_that_is_none_of_the_run_s_words_is_never_shown(self) -> None:
        for said in (
            "Linked to 203.0.113.42 in a subscription by jo@example.com",
            "linked",
            "Linked on the nodes word",
            "Linked'",
        ):
            rows = self.clusters(said, "aks-pay")
            # No end is taken on a word the run does not write.
            self.assertEqual(
                [(row["link_type"], row["to_enterprise_entity_id"]) for row in rows],
                [(sql.LINK_CLUSTER_IS, None)],
                said,
            )
            self.assertEqual(rows[0]["link_status"], sql.NOT_RECOGNISED, said)

    def test_of_two_managed_clusters_of_one_name_neither_is_taken(self) -> None:
        rows = self.clusters(kubernetes_links.LINKED, twice=True)
        self.assertIsNone(one(rows, link_type=sql.LINK_CLUSTER_IS)["to_enterprise_entity_id"])

    def test_an_id_no_provider_writes_names_no_managed_cluster(self) -> None:
        # An ID with a line break or a letter outside ASCII has no last part: where
        # a text ends is not one place to both back ends when a line break ends it.
        for name in ("pay-\u00e4ks", "aks\npay", "aks-pay\n"):
            cluster = records.cluster_estate()[0]
            cluster.extra_fields.update(records.footing(kubernetes_links.LINKED, name))
            managed = records.azure("odd", "Microsoft.ContainerService/managedClusters")
            managed.extra_fields["azure_id"] = records.azure_id(
                "Microsoft.ContainerService/managedClusters", name
            )
            scenario = HostingScenario().load(
                {"Azure": [*records.azure_estate()[:2], managed], "Kubernetes": [cluster]}
            )
            row = one(scenario.links(), link_type=sql.LINK_CLUSTER_IS)
            self.assertIsNone(row["to_enterprise_entity_id"], repr(name))
            self.assertEqual(row["link_status"], kubernetes_links.LINKED)
        # The same record under a name of printable ASCII is taken.
        cluster = records.cluster_estate()[0]
        cluster.extra_fields.update(records.footing(kubernetes_links.LINKED, "odd"))
        managed = records.azure("odd", "Microsoft.ContainerService/managedClusters")
        scenario = HostingScenario().load(
            {"Azure": [*records.azure_estate()[:2], managed], "Kubernetes": [cluster]}
        )
        self.assertEqual(
            one(scenario.links(), link_type=sql.LINK_CLUSTER_IS)["to_enterprise_entity_id"], "odd"
        )

    def test_a_cluster_of_oracle_cloud_is_found_by_its_id(self) -> None:
        # The run keeps the ID beside the name, which two clusters may share.
        ids = {n: f"ocid1.cluster.oc1.iad.example{n}" for n in ("one", "two")}
        managed = [
            records.cloud("OCI", f"oke-{n}", f"oke-{n}", "ClustersCluster", oci_id=ocid)
            for n, ocid in ids.items()
        ]
        cluster = records.cluster_estate()[0]
        cluster.extra_fields.update(records.footing(kubernetes_links.LINKED, "pay"))
        cluster.extra_fields["kubernetes_cluster"].update(
            cloud_provider="oci", cloud_node_ids=[], cloud_cluster_id=ids["two"]
        )
        scenario = HostingScenario().load(
            {"OCI": [*records.oci_estate(), *managed], "Kubernetes": [cluster]}
        )
        row = one(scenario.links(), link_type=sql.LINK_CLUSTER_IS)
        self.assertEqual(row["to_enterprise_entity_id"], "oke-two")

    def test_a_resource_of_the_name_that_is_no_managed_cluster_is_not_taken(self) -> None:
        cluster = records.cluster_estate()[0]
        cluster.extra_fields.update(records.footing(kubernetes_links.LINKED, "aks-nodes"))
        scenario = HostingScenario().load(
            {"Azure": [*records.azure_estate()], "Kubernetes": [cluster]}
        )
        row = one(scenario.links(), link_type=sql.LINK_CLUSTER_IS)
        self.assertIsNone(row["to_enterprise_entity_id"])

    def test_the_words_are_the_run_s_own(self) -> None:
        self.assertEqual(
            sql.CLUSTER_NOTHING_FOUND,
            (
                kubernetes_links.NOT_CONFIRMED,
                kubernetes_links.NOT_IN_INVENTORY,
                kubernetes_links.PROVIDER_NOT_READ,
            ),
        )
        self.assertEqual(
            sql.CLUSTER_CONFIRMED,
            (
                kubernetes_links.LINKED,
                kubernetes_links.PARTLY_LINKED,
                kubernetes_links.FOUND_NOT_LINKED,
            ),
        )
        self.assertEqual("'".join(sql.CLUSTER_ON_WORD_PARTS), kubernetes_links.LINKED_ON_WORD)
        self.assertNotIn("'", sql.CLUSTER_ON_WORD)
        self.assertEqual(sql.MANAGED_LINKED, terraform_links.LINKED)
        self.assertEqual(sql.CLUSTER_TYPE, kubernetes_links.CLUSTER_TYPE.casefold())
        clouds = {
            provider: source
            for provider, source in PROVIDER_SOURCES.items()
            if source in {scope.source for scope in hosting_rules.load_rules().account_scopes}
        }
        self.assertEqual(dict(sql.PROVIDER_SOURCES), clouds)
        for provider, kinds in sql.MANAGED_CLUSTER_TYPES.items():
            service = kubernetes_links.MANAGED_SERVICES[provider]
            self.assertEqual(kinds, (service.cluster_type, *service.more_cluster_types))
        self.assertEqual(set(sql.MANAGED_CLUSTER_TYPES), set(kubernetes_links.MANAGED_SERVICES))

    def test_a_word_with_a_quote_is_never_put_in_a_statement(self) -> None:
        with self.assertRaises(HostingRulesError):
            sql._literals((kubernetes_links.LINKED_ON_WORD,))  # pyright: ignore[reportPrivateUsage]
        with self.assertRaises(HostingRulesError):
            sql._literals(("back\\slash",))  # pyright: ignore[reportPrivateUsage]


class TestTheAccounts(unittest.TestCase):
    """The account a record is in is read from an ID of its provider's form, and
    from nothing else."""

    KEY = "APM00900"
    hosting: ClassVar[Dict[str, Row]]

    AZURE: ClassVar[Mapping[str, object]] = {
        "az-ok": f"/subscriptions/{records.SUBSCRIPTION}/resourceGroups/rg/providers/a/b/c",
        "az-upper": f"/SUBSCRIPTIONS/{records.SUBSCRIPTION.upper()}/resourceGroups/rg",
        # The subscription is where an ID begins, not somewhere in it.
        "az-inside": f"evil/subscriptions/{records.SUBSCRIPTION}/x",
        "az-later-line": f"x\n/subscriptions/{records.SUBSCRIPTION}/x",
        "az-management": "/providers/Microsoft.Management/managementGroups/mg1",
        "az-empty": "/subscriptions//resourceGroups/x",
        "az-number": 5,
    }
    AWS: ClassVar[Mapping[str, object]] = {
        "aws-ok": "arn:aws:ecs:eu-west-1:123456789012:service/c/s",
        "aws-no-region": "arn:aws:iam::123456789012:role/x",
        "aws-china": "arn:aws-cn:lambda:cn-north-1:123456789012:function:f",
        # An account is twelve digits: no more and no fewer.
        "aws-eleven": "arn:aws:ecs:eu-west-1:12345678901:service/c/s",
        "aws-thirteen": "arn:aws:ecs:eu-west-1:1234567890123:service/c/s",
        # A bucket's ARN names no account, and an instance has no ARN.
        "aws-bucket": "arn:aws:s3:::bucket",
        "aws-instance": None,
        "aws-managed": "arn:aws:iam::aws:policy/ReadOnlyAccess",
        "aws-inside": "x arn:aws:ecs:eu-west-1:123456789012:service/c/s",
        "aws-in-a-name": "arn:aws:s3:::b/arn:aws:ecs:eu-west-1:123456789012:x",
        "aws-other-digits": "arn:aws:ecs:r:\u0661\u0662\u0663\u0664\u0665\u0666"
        "\u0667\u0668\u0669\u0660\u0661\u0662:x",
    }
    GCP: ClassVar[Mapping[str, object]] = {
        "gcp-ok": "//compute.googleapis.com/projects/demo-ledger/zones/z/instances/i",
        "gcp-number": "//compute.googleapis.com/projects/123456789/zones/z/instances/i",
        "gcp-domain": "//compute.googleapis.com/projects/example.com:shop/zones/z/instances/i",
        # The wildcard of a name is no project.
        "gcp-wildcard": "//iam.googleapis.com/projects/-/serviceAccounts/x",
        # The project is what follows the service, not a part of a later name.
        "gcp-in-a-name": "//storage.googleapis.com/bkt/objects/projects/evil/x",
        "gcp-billing": "//cloudbilling.googleapis.com/billingAccounts/B/projects/p9/x",
        "gcp-bucket": "//storage.googleapis.com/bucket",
        "gcp-folder": "//cloudresourcemanager.googleapis.com/folders/123",
    }
    OCI: ClassVar[Mapping[str, object]] = {
        "oci-ok": records.COMPARTMENT,
        "oci-tenancy": TENANCY,
        "oci-government": "ocid1.compartment.oc2..aaaaaaaaexample",
        # Text that is no OCID is never shown as an account.
        "oci-text": "not an ocid; drop table",
        "oci-instance": "ocid1.instance.oc1.phx.abuw4ljrlsfiqw6vzzxb43vyypt4pkodawglp3wq",
        "oci-more": f"{records.COMPARTMENT} and more",
        "oci-later-line": f"{records.COMPARTMENT}\nmore",
        "oci-upper": records.COMPARTMENT.upper(),
        "oci-none": None,
        "oci-list": [records.COMPARTMENT],
    }
    EXPECTED: ClassVar[Mapping[str, str]] = {
        "az-ok": records.SUBSCRIPTION,
        "az-upper": records.SUBSCRIPTION,
        "aws-ok": "123456789012",
        "aws-no-region": "123456789012",
        "aws-china": "123456789012",
        "gcp-ok": "demo-ledger",
        "gcp-number": "123456789",
        "gcp-domain": "example.com:shop",
        "oci-ok": records.COMPARTMENT,
        "oci-tenancy": TENANCY,
        "oci-government": "ocid1.compartment.oc2..aaaaaaaaexample",
    }

    @classmethod
    def setUpClass(cls) -> None:
        key = cls.KEY
        azure = [*records.azure_estate()[:2]]
        for name, held in cls.AZURE.items():
            node = resource(name, key)
            node.extra_fields["azure_id"] = held
            azure.append(node)
        aws = [
            records.cloud(
                "AWS",
                f"aws-{name}",
                name,
                "AWS-ECS-Service",
                properties={} if held is None else {"Arn": held},
                dog_tag_apm=key,
            )
            for name, held in cls.AWS.items()
        ]
        gcp = [
            records.cloud(
                "GCP",
                f"gcp-{name}",
                name,
                "compute.googleapis.com/Instance",
                full_name=held,
                dog_tag_apm=key,
            )
            for name, held in cls.GCP.items()
        ]
        oci: List[ResourceNode] = []
        for name, held in cls.OCI.items():
            node = records.cloud("OCI", f"oci-{name}", name, "Instance", dog_tag_apm=key)
            if held is not None:
                node.extra_fields["compartment_id"] = held
            oci.append(node)
        scenario = HostingScenario().load(
            {
                "ServiceNow": [records.application("app", key, "Solo")],
                "Azure": azure,
                "AWS": [*records.aws_estate()[:2], *aws],
                "GCP": [*records.gcp_estate()[:2], *gcp],
                "OCI": [*records.oci_estate()[:2], *oci],
            }
        )
        cls.hosting = {str(row["resource_enterprise_entity_id"]): row for row in scenario.hosting()}

    def test_every_record_is_a_row_whatever_its_id(self) -> None:
        named = {*self.AZURE, *self.AWS, *self.GCP, *self.OCI}
        self.assertEqual(set(self.hosting), named)

    def test_an_id_of_its_provider_s_form_gives_the_account(self) -> None:
        for name, account in self.EXPECTED.items():
            self.assertEqual(self.hosting[name]["account_scope"], account, name)

    def test_an_id_of_another_form_gives_no_account(self) -> None:
        for name, row in self.hosting.items():
            if name not in self.EXPECTED:
                self.assertEqual(row["account_scope"], NOT_REPORTED, name)
                # The kind is the provider's whatever the ID holds.
                self.assertIsNotNone(row["account_scope_kind"], name)

    def test_no_text_of_an_id_that_is_no_account_is_shown(self) -> None:
        shown = {str(row["account_scope"]) for row in self.hosting.values()}
        self.assertEqual(shown, {NOT_REPORTED, *self.EXPECTED.values()})


class TestTheHosts(unittest.TestCase):
    """An ingress is judged by the end of its host names, and a host that holds
    what no name holds is never judged internal."""

    PUBLIC: ClassVar[Sequence[Sequence[object]]] = (
        ["shop.example.com"],
        # An internal ending inside a name is not the end of it.
        ["corp.example.com.attacker.net"],
        ["pay.corp.attacker.net"],
        ["x.internal.example.com"],
        ["a.local.", "b.local.example.com."],
        ["local.example.com"],
        # An ending is a whole label: a full stop and the word.
        ["x.notlocal"],
        ["evil-internal.example.com"],
        ["shop.example.com\n"],
        ["SHOP.EXAMPLE.COM"],
        ["x.corp", "y.example.com"],
        ["*.example.com"],
        # With what is no part of a name taken out, each of these would end as
        # an internal name it is not: none is judged internal.
        ["attacker.com .corp"],
        ["attacker.com\u00a0.corp"],
        ["x.co\u00adrp"],
        ["shop.example\u200b.corp"],
        ["x.corp\t."],
        ["x.c\u00f6rp.local"],
        # A space or the end of a line around a name is the same: the cautious
        # answer, and one answer on either back end.
        ["x.local\n"],
        ["x.local\r\n"],
        [" x.local"],
        ["x.local "],
        ["x.local\t"],
        ["corp\n"],
    )
    INTERNAL: ClassVar[Sequence[Sequence[object]]] = (
        ["a.corp"],
        # In whatever case it is written.
        ["A.CORP"],
        ["x.Internal"],
        # With the full stop that ends a whole name.
        ["a.corp."],
        ["a.b.svc.cluster.local"],
        ["localhost"],
        ["svc"],
        [""],
        # Nothing of a name is left of these.
        [" "],
        ["\n"],
        ["\u00a0\t"],
        [None],
        [],
    )

    def test_a_host_is_public_unless_it_ends_as_an_internal_one(self) -> None:
        cases = [*self.PUBLIC, *self.INTERNAL]
        ingresses = [
            records.workload(f"k8s-i{place}", f"ing-{place}", "KubernetesIngress", hosts=hosts)
            for place, hosts in enumerate(cases)
        ]
        scenario = HostingScenario().load(
            {"Kubernetes": [*records.cluster_estate()[:2], *ingresses]}
        )
        found = scenario.exposure()
        for place, hosts in enumerate(cases):
            expected = EXPOSED if place < len(self.PUBLIC) else NOT_REPORTED
            self.assertEqual(found[f"ing-{place}"]["exposure_status"], expected, repr(hosts))

    def test_the_names_shown_are_the_names_the_ingress_gave(self) -> None:
        scenario = HostingScenario().load(
            {
                "Kubernetes": [
                    *records.cluster_estate()[:2],
                    records.workload(
                        "k8s-i", "ing", "KubernetesIngress", hosts=["Shop.Example.com", "A.CORP"]
                    ),
                ]
            }
        )
        self.assertEqual(scenario.exposure()["ing"]["host_names"], "A.CORP, Shop.Example.com")


class TestTheGrants(unittest.TestCase):
    """An identity is tied to an application by what its source grants it, and a
    record of an identity source is not an identity for being one."""

    KEY = "APM00900"

    def scenario(self) -> HostingScenario:
        key = self.KEY
        # A registration tagged for the application: the API the others name.
        api = records.identity("EntraID", "entra-api", "solo-api", "App registration")
        api.extra_fields["dog_tag_apm"] = key
        # A policy scoped to it, with no kind of identity.
        policy = ResourceNode(
            id="entra-policy",
            name="Require MFA",
            depth=2,
            source="EntraID",
            resource_type="EntraConditionalAccessPolicy",
            extra_fields={"entra_policy_state": "enabled", "dog_tag_apm": key},
            connections=["entra-api"],
        )
        # A registration that asks for a permission of it: asked, not granted.
        asking = records.identity("EntraID", "entra-asking", "asking-app", "App registration")
        asking.connections = ["entra-api"]
        # A principal connected to it for which the source lists no grant.
        connected = records.identity(
            "EntraID", "entra-connected", "connected-sp", "Service principal"
        )
        connected.connections = ["entra-api"]
        # A principal the source lists a grant for, and one more it is connected to.
        granted = records.identity(
            "EntraID",
            "entra-granted",
            "granted-sp",
            "Service principal",
            identity_privilege="High privilege",
            identity_high_privilege="Owner",
            access_grants=["entra-api"],
        )
        granted.connections = ["entra-api", "entra-connected"]
        # A role that may assume a role tagged for the application.
        target = records.identity("AwsIam", "awsiam-target", "solo-role", "IAM role")
        target.extra_fields["dog_tag_apm"] = key
        assumes = records.identity(
            "AwsIam", "awsiam-assumes", "deploy-role", "IAM role", access_grants=["awsiam-target"]
        )
        assumes.connections = ["awsiam-target"]
        # A group of Oracle Cloud connected to a tagged one: its source lists no grants.
        tagged_group = records.identity("OCIIdentity", "oci-tagged", "solo-group", "OCI group")
        tagged_group.extra_fields["dog_tag_apm"] = key
        member = records.identity("OCIIdentity", "oci-member", "member", "OCI user")
        member.connections = ["oci-tagged"]
        rule = records.identity("OCIIdentity", "oci-policy", "solo-policy", "OCI policy")
        rule.extra_fields["dog_tag_apm"] = key
        return HostingScenario().load(
            {
                "ServiceNow": [records.application("app", key, "Solo")],
                "EntraID": [api, policy, asking, connected, granted],
                "AwsIam": [target, assumes],
                "OCIIdentity": [tagged_group, member, rule],
            }
        )

    def test_only_a_grant_its_source_lists_ties_an_identity_to_a_resource(self) -> None:
        rows = self.scenario().privilege()
        found = sorted(
            (
                str(row["identity_enterprise_entity_id"]),
                str(row["identity_link"]),
                row["resource_enterprise_entity_id"],
                str(row["identity_kind"]),
            )
            for row in rows
        )
        self.assertEqual(
            found,
            [
                ("awsiam-assumes", sql.LINK_MAY_REACH, "awsiam-target", "IAM role"),
                # Tagged with the key, and identities.
                ("awsiam-target", sql.LINK_TAGGED, None, "IAM role"),
                ("entra-granted", sql.LINK_MAY_REACH, "entra-api", "Service principal"),
                ("oci-tagged", sql.LINK_TAGGED, None, "OCI group"),
            ],
        )
        self.assertEqual(
            one(rows, identity_enterprise_entity_id="entra-granted")["high_privilege"], "Yes"
        )

    def test_a_policy_or_a_registration_is_never_an_identity(self) -> None:
        scenario = self.scenario()
        shown = {str(row["identity_enterprise_entity_id"]) for row in scenario.privilege()}
        for name in ("entra-policy", "entra-api", "entra-asking", "oci-policy", "entra-connected"):
            self.assertNotIn(name, shown)
        self.assertNotIn(NOT_REPORTED, {row["identity_kind"] for row in scenario.privilege()})
        # With no kind left out, a registration and a policy with a kind are rows again.
        every = rebuilt(
            scenario, dataclasses.replace(hosting_rules.load_rules(), not_identity_kinds=())
        )
        shown = {str(row["identity_enterprise_entity_id"]) for row in every.privilege()}
        self.assertLessEqual({"entra-api", "oci-policy"}, shown)
        # A record its source gave no kind is none whatever the rules say.
        self.assertNotIn("entra-policy", shown)

    def test_a_grant_is_what_the_permitted_access_view_lists(self) -> None:
        scenario = self.scenario()
        listed = {
            (row["from_enterprise_entity_id"], row["to_enterprise_entity_id"])
            for row in scenario.named(VIEW_PERMITTED_ACCESS_CURRENT)
        }
        granted = {
            (row["identity_enterprise_entity_id"], row["resource_enterprise_entity_id"])
            for row in scenario.privilege()
            if row["identity_link"] == sql.LINK_MAY_REACH
        }
        self.assertEqual(granted, listed)
        self.assertEqual(len(granted), 2)


class TestTheRules(unittest.TestCase):
    """The views follow the file: a rule taken out or turned round changes the rows."""

    scenario: ClassVar[HostingScenario]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = HostingScenario().load(records.estate())

    def tearDown(self) -> None:
        rebuilt(self.scenario, hosting_rules.load_rules())

    def with_rules(self, **changes: Any) -> HostingScenario:
        return rebuilt(self.scenario, dataclasses.replace(hosting_rules.load_rules(), **changes))

    def test_the_first_rule_that_fits_gives_the_reason(self) -> None:
        shipped = hosting_rules.load_rules()
        without_ports = tuple(rule for rule in shipped.reasons if not rule.requires)
        exposure = self.with_rules(reasons=without_ports).exposure()
        self.assertEqual(exposure["pay-web"]["exposure_reason"], "Public network access")
        self.assertEqual(exposure["pay-web"]["evidence_word"], STATED)
        self.assertEqual(exposure["ledger-lb"]["exposure_reason"], "Public entry point")
        self.assertEqual(exposure["led-app"]["exposure_reason"], "Public network access")
        turned = tuple(reversed(shipped.reasons))
        exposure = self.with_rules(reasons=turned).exposure()
        self.assertEqual(exposure["edge-apim"]["exposure_reason"], "Public entry point")
        self.assertEqual(exposure["pay-web"]["exposure_reason"], "Public network access")

    def test_a_gateway_is_one_by_its_type_alone(self) -> None:
        shipped = hosting_rules.load_rules()
        other = tuple(
            dataclasses.replace(rule, resource_types=("microsoft.network/applicationgateways",))
            if rule.resource_types
            else rule
            for rule in shipped.reasons
        )
        exposure = self.with_rules(reasons=other).exposure()
        self.assertEqual(exposure["ledger-gw"]["exposure_reason"], "API gateway")
        self.assertEqual(exposure["edge-apim"]["exposure_reason"], "Public entry point")

    def test_a_reason_is_given_to_a_reachable_resource_only(self) -> None:
        exposure = self.with_rules().exposure()
        for name, row in exposure.items():
            if row["provider"] == "Kubernetes":
                continue
            self.assertEqual(
                row["exposure_reason"] is not None, row["exposure_status"] == EXPOSED, name
            )

    def test_an_internal_suffix_decides_what_an_ingress_says(self) -> None:
        shipped = hosting_rules.load_rules()
        wider = dataclasses.replace(
            shipped.ingress, internal_suffixes=(*shipped.ingress.internal_suffixes, ".com")
        )
        self.assertEqual(
            self.with_rules(ingress=wider).exposure()["pay-ing"]["exposure_status"], NOT_REPORTED
        )
        none = dataclasses.replace(shipped.ingress, internal_suffixes=())
        exposure = self.with_rules(ingress=none).exposure()
        self.assertEqual(exposure["pay-internal"]["exposure_status"], EXPOSED)
        # A name without a dot is never a public one.
        scenario = HostingScenario().load(
            {
                "Kubernetes": [
                    *records.cluster_estate()[:2],
                    records.workload("k8s-one", "bare", "KubernetesIngress", hosts=["localhost"]),
                    records.workload("k8s-none", "hostless", "KubernetesIngress"),
                    records.workload(
                        "k8s-dot", "dotted", "KubernetesIngress", hosts=["shop.example.com.local"]
                    ),
                ]
            }
        )
        found = rebuilt(scenario, dataclasses.replace(shipped, ingress=none)).exposure()
        self.assertEqual(found["bare"]["exposure_status"], NOT_REPORTED)
        self.assertEqual(found["hostless"]["exposure_status"], NOT_REPORTED)
        self.assertIsNone(found["hostless"]["host_names"])
        self.assertEqual(found["dotted"]["exposure_status"], EXPOSED)
        again = rebuilt(scenario, shipped).exposure()
        # The suffix is the end of the name, not a part of it.
        self.assertEqual(again["dotted"]["exposure_status"], NOT_REPORTED)

    def test_a_relation_taken_out_is_no_hosting(self) -> None:
        shipped = hosting_rules.load_rules()
        tagged_only = tuple(r for r in shipped.relations if r.relationship_type == "SUPPORTED_BY")
        scenario = self.with_rules(relations=tagged_only)
        relations = {row["hosting_relation"] for row in scenario.hosting()}
        self.assertEqual(relations, {"SUPPORTED_BY", views.DEPLOYED_IN})
        self.assertEqual(scenario.summary()[PAYMENTS]["running_resources"], 5)

    def test_the_first_running_source_named_is_the_provider(self) -> None:
        both = {
            "ServiceNow": [
                records.application("app", "APM00900", "Solo"),
            ],
            # One machine two sources report, resolved to one entity by its
            # name and type.
            "Azure": [*records.azure_estate()[:2], resource("shared-vm", "APM00900")],
            "VMware": [
                records.cloud("VMware", "vmware-parent-0", "dc", "Datacenter", depth=0),
                records.cloud("VMware", "vmware-parent-1", "group", "Cluster", depth=1),
                records.cloud(
                    "VMware",
                    "vm-shared",
                    "shared-vm",
                    "Microsoft.Compute/virtualMachines",
                    dog_tag_apm="APM00900",
                ),
            ],
        }
        scenario = HostingScenario().load(both)
        rows = scenario.view(views.VIEW_HOSTING_CURRENT)
        self.assertEqual(len({row["resource_enterprise_entity_id"] for row in rows}), 1)
        self.assertEqual({row["provider"] for row in rows}, {"Azure"})
        shipped = hosting_rules.load_rules()
        turned = tuple(reversed(shipped.running_sources))
        rows = rebuilt(scenario, dataclasses.replace(shipped, running_sources=turned)).hosting()
        self.assertEqual({row["provider"] for row in rows}, {"VMware"})
        # A machine outside a cloud is in no account.
        self.assertEqual({row["account_scope_kind"] for row in rows}, {None})

    def test_a_source_that_does_not_run_things_places_nothing(self) -> None:
        shipped = hosting_rules.load_rules()
        clouds = tuple(s for s in shipped.running_sources if s != "Kubernetes")
        scenario = self.with_rules(running_sources=clouds)
        self.assertNotIn("Kubernetes", {row["provider"] for row in scenario.hosting()})
        self.assertEqual(scenario.summary()[PAYMENTS]["running_resources"], 4)

    def test_the_level_counted_as_high_is_the_file_s(self) -> None:
        scenario = self.with_rules(high_privilege="Broad read")
        found = {row["identity_privilege"]: row["high_privilege"] for row in scenario.privilege()}
        self.assertEqual(
            found,
            {
                "High privilege": "No",
                "Standard": "No",
                "No permissions": "No",
                "Broad read": "Yes",
                NOT_REPORTED: NOT_REPORTED,
            },
        )

    def test_an_identity_source_taken_out_gives_no_row(self) -> None:
        scenario = self.with_rules(identity_sources=("EntraID",))
        self.assertEqual({row["source_system"] for row in scenario.privilege()}, {"EntraID"})
        self.assertEqual(self.with_rules(identity_sources=()).privilege(), [])

    def test_rules_that_name_what_the_views_cannot_read_are_refused(self) -> None:
        shipped = hosting_rules.load_rules()
        for changes in (
            {"running_sources": (*shipped.running_sources, "Nowhere")},
            {"identity_sources": ("Nobody",)},
            {
                "account_scopes": (
                    *shipped.account_scopes,
                    hosting_rules.AccountScope("VMware", "Datacenter"),
                )
            },
        ):
            with self.subTest(changes=changes), self.assertRaises(HostingRulesError):
                views.view_bodies("arch", SCHEMAS, dataclasses.replace(shipped, **changes))


# What a masked reader is served instead of the value, by column.
MASKED_COLUMNS: Mapping[str, str] = {
    "application_enterprise_entity_id": KIND_ID,
    "hosted_enterprise_entity_id": KIND_ID,
    "resource_enterprise_entity_id": KIND_ID,
    "identity_enterprise_entity_id": KIND_ID,
    "from_enterprise_entity_id": KIND_ID,
    "to_enterprise_entity_id": KIND_ID,
    "account_scope": KIND_ID,
    "hosting_site": KIND_NAME,
    "hosting_unit": KIND_NAME,
    "cluster_name": KIND_NAME,
    "namespace": KIND_NAME,
    "public_address": KIND_IP,
    "source_range": KIND_IP,
    "host_names": KIND_NAME,
    "entry_points": KIND_NAME,
    # Whole, as a name: the path is made of the names its neighbours mask.
    "exposure_path": KIND_NAME,
    "privilege_reason": KIND_TEXT,
}


class TestTheStatements(unittest.TestCase):
    def test_every_column_is_classified_and_masked_as_its_kind(self) -> None:
        known = load_classification()
        for name, columns in views.VIEW_COLUMNS.items():
            kinds = {column: known.column_kind(column) for column in columns}
            self.assertNotIn(KIND_UNCLASSIFIED, kinds.values(), name)
            masked = {column: kind for column, kind in kinds.items() if kind != KIND_PLAIN}
            self.assertEqual(
                masked, {c: k for c, k in MASKED_COLUMNS.items() if c in columns}, name
            )

    def test_the_summary_shows_an_application_and_nothing_else_that_is_masked(self) -> None:
        known = load_classification()
        masked = {
            column
            for column in views.APPLICATION_HOSTING_EXPOSURE_COLUMNS
            if known.column_kind(column) != KIND_PLAIN
        }
        self.assertEqual(masked, {"application_enterprise_entity_id"})

    def test_the_views_are_the_five_named_and_own_no_table(self) -> None:
        derived = views.HostingExposureViews("arch", SCHEMAS)
        self.assertEqual(derived.tables(), ())
        made = derived.views()
        self.assertEqual(
            tuple(relation.name for relation, _, _ in made), views.HOSTING_EXPOSURE_VIEWS
        )
        # The summary is made last: it reads the two details.
        self.assertEqual(
            views.HOSTING_EXPOSURE_VIEWS[-1], views.VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT
        )
        self.assertEqual(
            views.HOSTING_EXPOSURE_DETAIL_VIEWS,
            (
                views.VIEW_HOSTING_CURRENT,
                views.VIEW_INTERNET_EXPOSURE_CURRENT,
                views.VIEW_IDENTITY_PRIVILEGE_CURRENT,
            ),
        )
        self.assertEqual(
            views.HOSTING_EXPOSURE_SHARED_VIEWS,
            (views.VIEW_HOSTING_LINKS_CURRENT, views.VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT),
        )
        for relation, body, semantics in made:
            self.assertEqual(relation.schema, SCHEMAS.gold)
            self.assertTrue(body.startswith(("WITH ", "SELECT ")))
            self.assertTrue(semantics.comment)
        derived.materialise()
        derived.evaluate(run_id(0))

    def test_every_column_is_described(self) -> None:
        for name, columns in views.VIEW_COLUMNS.items():
            described = dict(views.VIEW_SEMANTICS[name].columns)
            self.assertEqual(tuple(described), columns)
            for column in columns:
                self.assertTrue(described[column], column)

    def test_the_comments_name_the_rules_as_the_file_holds_them(self) -> None:
        rules = hosting_rules.load_rules()
        hosting = dict(views.VIEW_SEMANTICS[views.VIEW_HOSTING_CURRENT].columns)
        for relation in rules.relations:
            self.assertIn(relation.relationship_type, hosting["hosting_relation"])
        for scope in rules.account_scopes:
            self.assertIn(scope.kind, hosting["account_scope_kind"])
        exposure = dict(views.VIEW_SEMANTICS[views.VIEW_INTERNET_EXPOSURE_CURRENT].columns)
        for word in rules.reason_words:
            self.assertIn(word, exposure["exposure_reason"])
        for status in views.EXPOSURE_STATUSES:
            self.assertIn(status, exposure["exposure_status"])
        privilege = views.VIEW_SEMANTICS[views.VIEW_IDENTITY_PRIVILEGE_CURRENT]
        for source in rules.identity_sources:
            self.assertIn(source, privilege.comment)
        for level in rules.privilege_levels:
            self.assertIn(level, dict(privilege.columns)["identity_privilege"])
        summary = dict(
            views.VIEW_SEMANTICS[views.VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT].columns
        )
        for status in views.HOSTING_STATUSES:
            self.assertIn(status, summary["hosting_status"])

    def test_what_is_not_read_outranks_what_was_not_said(self) -> None:
        ranked = sorted(sql.STATUS_RANK, key=lambda status: sql.STATUS_RANK[status])
        self.assertEqual(ranked, [NONE_FOUND, NOT_REPORTED, NOT_READ, EXPOSED])

    def test_a_name_that_is_not_one_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.HostingExposureViews("arch; DROP", SCHEMAS)
        with self.assertRaises(ValidationError):
            views.view_bodies("arch", CanonicalSchemas(gold="gold x"))

    def test_a_statement_holds_only_words_of_the_checked_rules(self) -> None:
        for body in views.view_bodies("arch", SCHEMAS).values():
            self.assertNotIn("\\", body)
            self.assertNotIn(";", body)
            self.assertNotIn("--", body)


if __name__ == "__main__":
    unittest.main()
