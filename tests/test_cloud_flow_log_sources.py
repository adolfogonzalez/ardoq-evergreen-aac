"""The Google Cloud and Oracle Cloud sources with their flow logs (ADR 0087):
what each setting may hold, what is built with the flag off and on, which
record gets which fields, and that a failure of the logs is no failure of the
source. The AWS and Azure sources are in ``test_cloud_connection_sources``."""

import json
import unittest
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from unittest.mock import MagicMock, patch

import requests
from _flow_log_clouds import (
    PROJECT,
    BigQuery,
    GoogleCredential,
    Listings,
    LogSearch,
    ServiceError,
    VcnFlow,
    VpcFlow,
    attachment,
    bigquery_answer,
    bigquery_refusal,
    private_ip,
    subnet,
    vpc_totals,
)
from _testsupport import ConfigSandbox, FakeFlags
from test_cloud_connection_sources import observed

from ardoq_sync.connectors import gcp as gcp_module
from ardoq_sync.connectors import oci as oci_module
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.gcp_connections import GcpConnectionReader
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.connectors.oci_connections import OciFlowLogReader
from ardoq_sync.data_flows.log_names import Dataset, OciLog
from ardoq_sync.data_flows.observed import CONNECTIONS_FIELD, STATUS_FIELD
from ardoq_sync.engine_settings import SETTING_NAMES, EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.setting_parsers import (
    MAX_NAMED_LOGS,
    parse_gcp_flow_logs,
    parse_oci_flow_logs,
)
from ardoq_sync.utils import bigquery
from ardoq_sync.utils.bigquery import BigQueryClient
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_GCP,
    FF_CONNECTOR_OCI,
    FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS,
)

NOW = 1_800_000_000.0
DATASET = Dataset(PROJECT, "flows")
LOG = OciLog(
    "ocid1.compartment.oc1..aaaa",
    "ocid1.loggroup.oc1.iad.bbbb",
    "ocid1.log.oc1.iad.cccc",
)
NAMED = "/".join(LOG)


def flags(on: bool = True) -> FakeFlags:
    return FakeFlags(
        **{
            FF_CONNECTOR_GCP: True,
            FF_CONNECTOR_OCI: True,
            FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS: on,
        }
    )


class TestTheSettings(unittest.TestCase):
    def test_a_dataset_is_a_project_and_a_name(self) -> None:
        key = "GCP_FLOW_LOG_DATASETS"
        self.assertEqual(parse_gcp_flow_logs(None, key), ())
        self.assertEqual(
            parse_gcp_flow_logs(f" {PROJECT}.flows, other-project.Logs_2,{PROJECT}.flows,", key),
            (DATASET, Dataset("other-project", "Logs_2")),
        )
        most = [f"{PROJECT}.d{number}" for number in range(MAX_NAMED_LOGS)]
        self.assertEqual(len(parse_gcp_flow_logs(",".join(most), key)), MAX_NAMED_LOGS)
        for value in (
            "flows",
            f"{PROJECT}.",
            f"{PROJECT}.flows.table",
            f"{PROJECT}.flows`; DROP",
            f"{PROJECT}:flows",
            "example.com:project.flows",
            f"{PROJECT}.flows\n",
            ",".join([*most, f"{PROJECT}.one_more"]),
        ):
            # A line break at the end is no part of a name: it is trimmed.
            if value.endswith("\n"):
                self.assertEqual(parse_gcp_flow_logs(value, key), (DATASET,))
                continue
            with self.subTest(value=value), self.assertRaisesRegex(ConfigurationError, key):
                parse_gcp_flow_logs(value, key)

    def test_a_log_is_three_ocids(self) -> None:
        key = "OCI_FLOW_LOGS"
        self.assertEqual(parse_oci_flow_logs(" ", key), ())
        tenancy = NAMED.replace("ocid1.compartment.", "ocid1.tenancy.")
        self.assertEqual(
            parse_oci_flow_logs(f"{NAMED}, {tenancy},{NAMED}", key),
            (LOG, OciLog("ocid1.tenancy.oc1..aaaa", LOG.group, LOG.log)),
        )
        for value in (
            LOG.log,
            f"{LOG.group}/{LOG.log}",
            f"{LOG.compartment}/{LOG.log}/{LOG.group}",
            f'{NAMED}" | summarize count()',
            f"{NAMED}/more",
            ",".join(f"{NAMED}{number}" for number in range(MAX_NAMED_LOGS + 1)),
        ):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigurationError, key):
                parse_oci_flow_logs(value, key)

    def test_a_refused_name_is_not_repeated(self) -> None:
        with self.assertRaises(ConfigurationError) as refused:
            parse_oci_flow_logs("ocid1.secret-looking", "OCI_FLOW_LOGS")
        self.assertNotIn("secret-looking", str(refused.exception))

    def test_each_is_a_setting_of_the_engine_and_empty_by_default(self) -> None:
        self.assertLessEqual({"GCP_FLOW_LOG_DATASETS", "OCI_FLOW_LOGS"}, set(SETTING_NAMES))
        settings = EngineSettings()
        self.assertEqual((settings.gcp_flow_log_datasets, settings.oci_flow_logs), ((), ()))


ONE_INTERFACE = [["10.0.0.5"]]


def instance(name: str, interfaces: Optional[List[List[str]]] = ONE_INTERFACE) -> Dict[str, Any]:
    """An instance as the source keeps it of the page it read."""
    path = f"projects/{PROJECT}/zones/us-central1-a/instances/{name}"
    return {
        "name": f"//compute.googleapis.com/{path}",
        "assetType": "compute.googleapis.com/Instance",
        "displayName": name,
        "location": "us-central1-a",
        gcp_module.INTERFACES_RECORD: interfaces,
    }


BUCKET = {"name": "//storage.googleapis.com/b", "assetType": "storage.googleapis.com/Bucket"}


def gcp_reader(answer: Union[Dict[str, Any], Exception]) -> Tuple[GcpConnectionReader, BigQuery]:
    session = BigQuery({"flows": answer})
    client = BigQueryClient(PROJECT, GoogleCredential(), session)
    return GcpConnectionReader(client, [DATASET], 24), session


class TestTheGcpConnector(ConfigSandbox):
    LOGGER = "ardoq_sync.connectors.gcp.GCPConnector"

    def created(
        self, datasets: Sequence[Dataset], on: bool = True, project: str = PROJECT
    ) -> GCPConnector:
        held = json.dumps({"project_id": project})
        settings = EngineSettings(
            gcp_ardoq_workspace_id="ws", gcp_flow_log_datasets=tuple(datasets)
        )
        with (
            patch.object(gcp_module, "asset_v1", MagicMock()),
            patch.object(gcp_module, "gcp_service_account", MagicMock()),
            patch.object(EngineSettings, "get", return_value=held),
        ):
            connector = GCPConnector.create(flags(on), settings=settings)
        assert isinstance(connector, GCPConnector)
        self.addCleanup(connector.close)
        return connector

    def tree(
        self,
        reader: Optional[GcpConnectionReader],
        listed: Optional[Sequence[Mapping[str, Any]]] = None,
    ) -> List[ResourceNode]:
        connector = GCPConnector(MagicMock(), PROJECT, flags=flags())
        connector.connection_reader = reader
        records = listed or [instance("web"), instance("data"), BUCKET]
        with (
            patch.object(connector, "fetch_data", return_value=records),
            patch.object(bigquery, "google_transport"),
        ):
            return connector.fetch_resource_tree()

    def test_off_no_reader_is_built_whatever_is_named(self) -> None:
        with self.assertNoLogs(self.LOGGER, "WARNING"):
            self.assertIsNone(self.created([DATASET], on=False).connection_reader)

    def test_on_a_dataset_named_builds_the_reader(self) -> None:
        self.assertIsNotNone(self.created([DATASET]).connection_reader)

    def test_on_with_nothing_to_read_is_said(self) -> None:
        old_form: Tuple[Tuple[Sequence[Dataset], str], ...] = (
            ((), PROJECT),
            ([DATASET], "example.com:payments"),
        )
        for datasets, project in old_form:
            with self.subTest(project=project), self.assertLogs(self.LOGGER, "WARNING") as said:
                self.assertIsNone(self.created(datasets, project=project).connection_reader)
            self.assertIn("none is read for Google Cloud", said.output[0])

    def test_an_instance_says_what_it_called_and_nothing_else_does(self) -> None:
        flow = VpcFlow(
            f"{PROJECT}/us-central1-a/web",
            f"{PROJECT}/us-central1-a/data",
            "10.0.0.5",
            "10.0.0.9",
            41000,
            5432,
        )
        nodes = self.tree(gcp_reader(bigquery_answer(vpc_totals(flow)))[0])
        said = observed(nodes)
        self.assertEqual(sorted(said), ["data", "web"])
        (connection,) = said["web"][CONNECTIONS_FIELD]
        data = next(node for node in nodes if node.name == "data")
        self.assertEqual(connection["destination_record_id"], data.id)

    def test_a_machine_of_several_networks_or_of_no_document_is_said_to_be(self) -> None:
        # A flow log says which instance logged a flow and not through which of
        # its interfaces, so only one with a single interface is whole.
        flow = VpcFlow(f"{PROJECT}/us-central1-a/web", None, "10.0.0.5", "10.8.0.1", 41000, 443)
        answer = bigquery_answer(vpc_totals(flow))
        cases: Tuple[Tuple[Optional[List[List[str]]], bool], ...] = (
            (ONE_INTERFACE, True),
            ([["10.0.0.5"], ["10.8.0.5"]], False),
            (None, False),
            ([], False),
        )
        for interfaces, whole in cases:
            with self.subTest(interfaces=interfaces):
                nodes = self.tree(gcp_reader(answer)[0], [instance("web", interfaces)])
                status = observed(nodes)["web"][STATUS_FIELD]
                self.assertEqual(status == "Reported", whole, status)

    def test_logs_that_fail_leave_the_tree_whole(self) -> None:
        without = self.tree(None)
        self.assertEqual(observed(without), {})
        failures: Tuple[Exception, ...] = (
            bigquery_refusal(403, "accessDenied"),
            requests.ConnectionError("SECRET"),
        )
        for failure in failures:
            nodes = self.tree(gcp_reader(failure)[0])
            self.assertEqual([node.id for node in nodes], [node.id for node in without])
            for fields in observed(nodes).values():
                self.assertTrue(fields[STATUS_FIELD].startswith("Not read: "))
                self.assertNotIn("SECRET", fields[STATUS_FIELD])

    def test_the_reader_is_closed_with_the_connector(self) -> None:
        reader, session = gcp_reader({})
        connector = GCPConnector(MagicMock(), PROJECT, flags=flags())
        connector.connection_reader = reader
        connector.close()
        self.assertEqual(session.closed, 1)


def resource(name: str, kind: str = "Instance") -> Dict[str, Any]:
    return {
        "identifier": f"ocid1.{kind.lower()}.oc1.iad.{name}",
        "resource_type": kind,
        "display_name": name,
        "compartment_id": "machines",
    }


WEB, DATA = "ocid1.instance.oc1.iad.web", "ocid1.instance.oc1.iad.data"
NETWORK: Mapping[Tuple[str, str], Union[Sequence[Any], Exception]] = {
    ("attachments", "machines"): [attachment("vnic-web", WEB), attachment("vnic-data", DATA)],
    ("subnets", "machines"): [subnet("sub", "vcn")],
    ("addresses", "sub"): [private_ip("10.0.0.5", "vnic-web"), private_ip("10.0.0.9", "vnic-data")],
}


def oci_reader(
    held: Union[Sequence[VcnFlow], Exception],
    network: Mapping[Tuple[str, str], Union[Sequence[Any], Exception]] = NETWORK,
) -> OciFlowLogReader:
    api = Listings(network)
    return OciFlowLogReader(
        LogSearch({NAMED: held}, NOW), api, api, [LOG], 24, SimpleNamespace, now=lambda: NOW
    )


class TestTheOciConnector(ConfigSandbox):
    LOGGER = "ardoq_sync.connectors.oci.OCIConnector"

    def created(
        self, logs: Sequence[OciLog], on: bool = True, search: bool = True
    ) -> Tuple[OCIConnector, MagicMock]:
        sdk = MagicMock()
        if not search:
            del sdk.loggingsearch
        settings = EngineSettings(oci_ardoq_workspace_id="ws", oci_flow_logs=tuple(logs))
        with (
            patch.multiple(oci_module, oci=sdk, OciSigner=MagicMock()),
            patch.object(EngineSettings, "get", return_value="value"),
        ):
            connector = OCIConnector.create(flags(on), settings=settings)
        assert isinstance(connector, OCIConnector)
        return connector, sdk

    def tree(self, reader: Optional[OciFlowLogReader]) -> List[ResourceNode]:
        connector = OCIConnector(MagicMock(), "ocid1.tenancy.oc1..t", flags=flags())
        connector.flow_log_reader = reader
        listed = [
            resource("web"),
            resource("data"),
            resource("sub", "Subnet"),
            resource("b", "Bucket"),
        ]
        with patch.object(connector, "fetch_data", return_value=listed):
            return connector.fetch_resource_tree()

    def test_off_no_client_is_built_whatever_is_named(self) -> None:
        connector, sdk = self.created([LOG], on=False)
        self.assertIsNone(connector.flow_log_reader)
        sdk.loggingsearch.LogSearchClient.assert_not_called()
        sdk.core.ComputeClient.assert_not_called()

    def test_on_a_log_named_builds_clients_that_do_not_wait_for_ever(self) -> None:
        connector, sdk = self.created([LOG])
        self.assertIsNotNone(connector.flow_log_reader)
        for client in (
            sdk.loggingsearch.LogSearchClient,
            sdk.core.ComputeClient,
            sdk.core.VirtualNetworkClient,
        ):
            client.assert_called_once()
            connect, answer = client.call_args.kwargs["timeout"]
            self.assertGreater(connect, 0)
            self.assertGreater(answer, 0)

    def test_on_with_nothing_to_read_or_no_client_is_said(self) -> None:
        for logs, search in (((), True), ((LOG,), False)):
            with self.subTest(search=search), self.assertLogs(self.LOGGER, "WARNING") as said:
                connector, _ = self.created(logs, search=search)
            self.assertIsNone(connector.flow_log_reader)
            self.assertIn("none is read for OCI", said.output[0])

    def test_an_instance_says_what_it_called_and_nothing_else_does(self) -> None:
        nodes = self.tree(oci_reader([VcnFlow("vnic-web", "10.0.0.5", "10.0.0.9", 41000, 5432)]))
        said = observed(nodes)
        self.assertEqual(sorted(said), ["data", "web"])
        (connection,) = said["web"][CONNECTIONS_FIELD]
        data = next(node for node in nodes if node.name == "data")
        self.assertEqual(connection["destination_record_id"], data.id)

    def test_logs_that_fail_leave_the_tree_whole(self) -> None:
        without = self.tree(None)
        self.assertEqual(observed(without), {})
        refused = {**NETWORK, ("attachments", "machines"): ServiceError(404)}
        for reader in (oci_reader(ServiceError(404)), oci_reader([], refused)):
            nodes = self.tree(reader)
            self.assertEqual([node.id for node in nodes], [node.id for node in without])
            for fields in observed(nodes).values():
                self.assertTrue(fields[STATUS_FIELD].startswith("Not read: "), fields)
                self.assertNotIn("SECRET", fields[STATUS_FIELD])

    def test_the_clients_are_closed_with_the_connector(self) -> None:
        connector, _ = self.created([LOG])
        assert connector.flow_log_reader is not None
        clients = connector.flow_log_reader.clients
        self.assertEqual(len(clients), 3)
        connector.close()
        for client in clients:
            client.base_client.session.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
