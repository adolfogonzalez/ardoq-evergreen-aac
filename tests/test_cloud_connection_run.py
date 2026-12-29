"""Whole runs of the sync with the logs of four clouds (ADR 0080, ADR 0087).

The offline review's own run (``_review_run``), over its invented estate with
two virtual machines, a monitored application and two instances of each other
cloud more, read once with the switch off and once with it on and logs that answer. What the
logs show reaches the curated data; Ardoq, a stand-in here, is sent the same
bytes. With the switch on and no log named, the requests are the ones recorded
for the review.
"""

import copy
import functools
import json
import time
import unittest
from dataclasses import replace
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping
from unittest.mock import MagicMock, patch

import _review_sources as sources
from _connection_logs import (
    CALLS,
    FLOWS,
    TELEMETRY,
    TRAFFIC,
    Credential,
    Ec2,
    Flow,
    Insights,
    Workspaces,
    interface,
    table,
    totals,
)
from _flow_log_clouds import (
    PROJECT,
    BigQuery,
    GoogleCredential,
    Listings,
    LogSearch,
    VcnFlow,
    VpcFlow,
    attachment,
    bigquery_answer,
    private_ip,
    subnet,
    vpc_totals,
)
from _review_answers import Curated
from _review_run import FLAGS_ON, ReviewRun, run_review
from test_offline_review import RECORDED, sent, views

from ardoq_sync.canonical.data_flow_views import VIEW_DATA_FLOWS_CURRENT
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.aws_connections import FlowLogReader
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.azure_connections import AzureConnectionReader
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.gcp import INTERFACES_RECORD, GCPConnector
from ardoq_sync.connectors.gcp_connections import GcpConnectionReader
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.connectors.oci_connections import OciFlowLogReader
from ardoq_sync.data_flows.log_names import Dataset, OciLog
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.utils import bigquery
from ardoq_sync.utils.bigquery import BigQueryClient
from ardoq_sync.utils.flag_keys import FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS
from ardoq_sync.utils.log_analytics import LogAnalyticsClient

SWITCHED_ON = (*FLAGS_ON, FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS)
SUBSCRIPTION = "00000000-0000-0000-0000-000000000000"
GROUP = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-payments-prod/providers"
PARTNER = "partner.example.com"
DATABASE_ADDRESS = "10.40.0.9"
OUTSIDE_ADDRESS = "203.0.113.77"
GCP_ADDRESS, OCI_ADDRESS = "10.50.0.9", "10.60.0.9"
ZONE = "europe-west1-b"
COMPARTMENT = "ocid1.compartment.oc1..payments"
LOG = OciLog(COMPARTMENT, "ocid1.loggroup.oc1.iad.g", "ocid1.log.oc1.iad.flows")


def resource(kind: str, name: str) -> Dict[str, Any]:
    return {
        "id": f"{GROUP}/{kind}/{name}",
        "name": name,
        "type": kind.lower(),
        "location": "westeurope",
        "resourceGroup": "rg-payments-prod",
        "subscriptionId": SUBSCRIPTION,
        "tags": {"dog-tag": sources.APPLICATION_KEY},
        "properties": {},
    }


def estate(source: str) -> Dict[str, Any]:
    held = copy.deepcopy(_recorded(source))
    if source == "azure":
        held["resources"].extend(
            [
                resource("Microsoft.Compute/virtualMachines", "vm-payments-batch"),
                resource("Microsoft.Compute/virtualMachines", "vm-payments-files"),
                resource("Microsoft.Insights/components", "appi-payments"),
            ]
        )
    return held


_recorded = sources.recorded
_azure = sources.azure
_connectors = sources.connectors


def machine(name: str) -> str:
    return f"{SUBSCRIPTION}/rg-payments-prod/{name}"


def azure_logs() -> AzureConnectionReader:
    session = Workspaces(
        {
            (TELEMETRY, CALLS): table(
                CALLS,
                [
                    (
                        f"{GROUP}/Microsoft.Insights/components/appi-payments".lower(),
                        PARTNER,
                        "443",
                        "HTTP",
                        7,
                        23,
                    )
                ],
            ),
            (TRAFFIC, FLOWS): table(
                FLOWS,
                [
                    (
                        machine("vm-payments-batch"),
                        machine("vm-payments-files"),
                        "O",
                        "",
                        "",
                        "10.40.1.9",
                        445,
                        "T",
                        5,
                        23,
                    )
                ],
            ),
        }
    )
    credential = Credential()
    return AzureConnectionReader(
        [LogAnalyticsClient(TELEMETRY, credential, session)],
        [LogAnalyticsClient(TRAFFIC, credential, session)],
        24,
        session,
    )


def aws_logs() -> FlowLogReader:
    return FlowLogReader(
        Insights(
            {
                "flow": totals(
                    Flow("eni-1", "10.40.0.4", DATABASE_ADDRESS, 40000, 5432),
                    Flow("eni-1", "10.40.0.4", OUTSIDE_ADDRESS, 40001, 443),
                )
            }
        ),
        Ec2(
            [
                interface("eni-1", "vpc-1", ["10.40.0.4"], "i-reports"),
                interface("eni-2", "vpc-1", [DATABASE_ADDRESS], "i-reports-db"),
            ]
        ),
        ["flow"],
        24,
        sleep=lambda seconds: None,
    )


def azure(flags: Any, settings: EngineSettings) -> SourceConnector:
    connector = _azure(flags, settings)
    assert isinstance(connector, AzureConnector)
    if connector.connections_on():
        connector.connection_reader = azure_logs()
    return connector


class ListedInstances(AWSConnector):
    """The AWS source over two instances, as Cloud Control lists them."""

    def fetch_data(self) -> List[Dict[str, Any]]:
        return [
            {
                "TypeName": "AWS::EC2::Instance",
                "Identifier": identifier,
                "Properties": {"Tags": [{"Key": "dog-tag", "Value": sources.APPLICATION_KEY}]},
            }
            for identifier in ("i-reports", "i-reports-db")
        ]


def aws(flags: Any, settings: EngineSettings) -> SourceConnector:
    connector = ListedInstances(MagicMock(), "us-east-1", flags=flags, settings=settings)
    if connector.connections_on():
        connector.flow_log_readers = {"us-east-1": aws_logs()}
    return connector


class ListedMachines(GCPConnector):
    """The Google Cloud source over two instances, as it keeps a page of assets."""

    def fetch_data(self) -> List[Dict[str, Any]]:
        zone = f"//compute.googleapis.com/projects/{PROJECT}/zones/{ZONE}"
        return [
            {
                "name": f"{zone}/instances/{name}",
                "assetType": "compute.googleapis.com/Instance",
                "displayName": name,
                "location": ZONE,
                "labels": {"dog-tag": sources.APPLICATION_KEY.lower()},
                INTERFACES_RECORD: [[f"10.50.0.{place}"]],
            }
            for place, name in enumerate(("gce-ledger", "gce-ledger-db"), 4)
        ]


def gcp(flags: Any, settings: EngineSettings) -> SourceConnector:
    connector = ListedMachines(MagicMock(), PROJECT, flags=flags, settings=settings)
    if connector.connections_on():
        flow = VpcFlow(
            f"{PROJECT}/{ZONE}/gce-ledger",
            f"{PROJECT}/{ZONE}/gce-ledger-db",
            "10.50.0.4",
            GCP_ADDRESS,
            40000,
            5432,
        )
        session = BigQuery({"flows": bigquery_answer(vpc_totals(flow))})
        connector.connection_reader = GcpConnectionReader(
            BigQueryClient(PROJECT, GoogleCredential(), session), [Dataset(PROJECT, "flows")], 24
        )
    return connector


class ListedCompute(OCIConnector):
    """The Oracle Cloud source over two instances and their subnet."""

    def fetch_data(self) -> List[Dict[str, Any]]:
        return [
            {
                "identifier": f"ocid1.{kind.lower()}.oc1.iad.{name}",
                "resource_type": kind,
                "display_name": name,
                "compartment_id": COMPARTMENT,
                "freeform_tags": {"dog-tag": sources.APPLICATION_KEY},
            }
            for name, kind in (
                ("oci-settle", "Instance"),
                ("oci-settle-db", "Instance"),
                ("oci-settle-net", "Subnet"),
            )
        ]


def oci(flags: Any, settings: EngineSettings) -> SourceConnector:
    connector = ListedCompute(MagicMock(), "ocid1.tenancy.oc1..t", flags=flags, settings=settings)
    if connector.connections_on():
        network = "ocid1.subnet.oc1.iad.oci-settle-net"
        api = Listings(
            {
                ("attachments", COMPARTMENT): [
                    attachment("vnic-1", "ocid1.instance.oc1.iad.oci-settle"),
                    attachment("vnic-2", "ocid1.instance.oc1.iad.oci-settle-db"),
                ],
                ("subnets", COMPARTMENT): [subnet(network, "vcn")],
                ("addresses", network): [
                    private_ip("10.60.0.4", "vnic-1"),
                    private_ip(OCI_ADDRESS, "vnic-2"),
                ],
            }
        )
        flow = VcnFlow("vnic-1", "10.60.0.4", OCI_ADDRESS, 40000, 1521)
        connector.flow_log_reader = OciFlowLogReader(
            LogSearch({"/".join(LOG): [flow]}, time.time()), api, api, [LOG], 24, SimpleNamespace
        )
    return connector


def connectors(flags: Any, settings: EngineSettings, workspace: str) -> List[SourceConnector]:
    more = [build(flags, settings) for build in (aws, gcp, oci)]
    return [*_connectors(flags, settings, workspace), *more]


@functools.cache
def the_run(on: bool) -> ReviewRun:
    """The same estate, with the logs of every cloud read or not."""

    def configured(settings: EngineSettings) -> EngineSettings:
        workspace = settings.azure_ardoq_workspace_id
        return replace(
            settings,
            aws_ardoq_workspace_id=workspace,
            gcp_ardoq_workspace_id=workspace,
            oci_ardoq_workspace_id=workspace,
        )

    with (
        patch.object(sources, "recorded", estate),
        patch.object(sources, "azure", azure),
        patch.object(sources, "connectors", connectors),
        patch.object(bigquery, "google_transport"),
    ):
        return run_review(flags_on=SWITCHED_ON if on else FLAGS_ON, configure=configured)


class TestTheRun(unittest.TestCase):
    def observed(self, run: ReviewRun) -> List[Mapping[str, Any]]:
        return [
            row
            for row in run.gold(VIEW_DATA_FLOWS_CURRENT)
            if row["evidence_grade"] == "OBSERVED CONNECTION"
        ]

    def test_what_the_logs_show_reaches_the_curated_data(self) -> None:
        self.assertEqual(list(the_run(True).failed), [])
        self.assertEqual(self.observed(the_run(False)), [])
        curated = Curated(views(the_run(True)))
        for row in (
            ["vm-payments-batch", "vm-payments-files", "10.40.1.9", "Source record"],
            ["appi-payments", PARTNER, "Unidentified target"],
            ["i-reports", "i-reports-db", DATABASE_ADDRESS, "Source record"],
            ["i-reports", OUTSIDE_ADDRESS, "Unidentified address"],
            ["gce-ledger", "gce-ledger-db", GCP_ADDRESS, "Source record"],
            ["oci-settle", "oci-settle-db", OCI_ADDRESS, "Source record"],
        ):
            with self.subTest(row=row):
                self.assertTrue(curated.find({"row": row, "in": VIEW_DATA_FLOWS_CURRENT}).held)
        self.assertEqual(len(self.observed(the_run(True))), 6)

    def test_ardoq_is_sent_the_same_bytes_with_the_switch_on_and_off(self) -> None:
        read, unread = the_run(True), the_run(False)
        self.assertTrue(any("vm-payments-batch".encode() in body for _, _, body in read.requests))
        for name in ("i-reports", "gce-ledger", "oci-settle"):
            self.assertTrue(any(name.encode() in body for _, _, body in read.requests), name)
        self.assertEqual(sent(read), sent(unread))
        self.assertEqual(read.request_digest(), unread.request_digest())
        for _, _, body in read.requests:
            for word in (
                PARTNER,
                DATABASE_ADDRESS,
                OUTSIDE_ADDRESS,
                GCP_ADDRESS,
                OCI_ADDRESS,
                "observed_connection",
            ):
                self.assertNotIn(word.encode(), body)

    def test_switched_on_with_no_log_named_the_requests_are_the_recorded_ones(self) -> None:
        recorded: Dict[str, List[str]] = json.loads(RECORDED.read_text("ascii"))
        self.assertEqual(
            sent(run_review(flags_on=SWITCHED_ON)), recorded["canonical data model on"]
        )


if __name__ == "__main__":
    unittest.main()
