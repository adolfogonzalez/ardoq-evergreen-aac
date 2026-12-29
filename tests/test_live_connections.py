"""Opt-in: the connections of cloud workloads, read from real logs (ADR 0080,
ADR 0087).

Each class runs one reader as shipped, with the queries as shipped, against the
logs its variables name, and is skipped without them. The variables also name a
workload that is known to have called another inside the last day, so the test
finds out what no recorded answer can: that the service accepts each query,
that each column holds what its documentation says, and that the tie holds. A
log that does not exist is asked for too, and must read as not read.

The test signs in as whoever runs it, reads only, turns no log on and prints no
address, name or ID of what it read. ``docs/testing.md`` says what to set up.
"""

import importlib
import unittest
import uuid
from typing import Any, Dict, Mapping

from _live import (
    AWS_FLOW_LOG_GROUP,
    AWS_FLOW_LOG_REGION,
    AWS_INSTANCE,
    AWS_INSTANCE_CALLED,
    AZURE_COMPONENT,
    AZURE_COMPONENT_CALLED,
    AZURE_MACHINE,
    AZURE_MACHINE_CALLED,
    AZURE_TELEMETRY_WORKSPACE,
    AZURE_TRAFFIC_WORKSPACE,
    GCP_FLOW_LOG_DATASET,
    GCP_INSTANCE,
    GCP_INSTANCE_CALLED,
    OCI_COMPARTMENT,
    OCI_FLOW_LOG,
    OCI_INSTANCE,
    OCI_INSTANCE_CALLED,
    have,
    setting,
)

from ardoq_sync.connectors.aws_connections import FlowLogReader
from ardoq_sync.connectors.azure_connections import (
    COMPONENT_TYPE,
    MACHINE_TYPE,
    AzureConnectionReader,
)
from ardoq_sync.connectors.gcp_connections import GcpConnectionReader
from ardoq_sync.connectors.oci_connections import (
    INSTANCE_TYPE,
    SUBNET_TYPE,
    OciFlowLogReader,
)
from ardoq_sync.data_flows.observed import (
    CONNECTIONS_FIELD,
    DEFAULT_WINDOW_HOURS,
    NAME_KEY,
    PROTOCOLS_KEY,
    RECORD_KEY,
    STATUS_FIELD,
)
from ardoq_sync.setting_parsers import parse_gcp_flow_logs, parse_oci_flow_logs

CALLER, CALLED = "caller", "called"
Fields = Mapping[str, Dict[str, Any]]


class ConnectionCase(unittest.TestCase):
    def assert_seen(self, fields: Fields, key: str, wanted: str) -> Dict[str, Any]:
        """The one connection of the caller whose ``key`` is ``wanted``. A failure
        gives the state and the number of connections, and no value of one."""
        state = str(fields[CALLER][STATUS_FIELD])
        held = fields[CALLER].get(CONNECTIONS_FIELD, [])
        found = [connection for connection in held if connection.get(key) == wanted]
        self.assertEqual(len(found), 1, f"{state}; {len(held)} connection(s) of the caller")
        self.assertTrue(state.startswith(("Reported", "Partly read: ")), state)
        connection: Dict[str, Any] = found[0]
        self.assertGreater(connection["observations"], 0)
        return connection


class AzureCase(ConnectionCase):
    def reader(self, telemetry: str = "", traffic: str = "") -> AzureConnectionReader:
        identity = importlib.import_module("azure.identity")
        credential = identity.DefaultAzureCredential()
        self.addCleanup(credential.close)
        reader = AzureConnectionReader.create(
            credential,
            [telemetry] if telemetry else [],
            [traffic] if traffic else [],
            DEFAULT_WINDOW_HOURS,
        )
        self.addCleanup(reader.close)
        return reader


@unittest.skipUnless(
    have(AZURE_TELEMETRY_WORKSPACE, AZURE_COMPONENT, AZURE_COMPONENT_CALLED),
    "set the variables of the Application Insights workspace",
)
class LiveApplicationTelemetry(AzureCase):
    def test_what_an_application_called_is_read(self) -> None:
        component = setting(AZURE_COMPONENT).lower()
        fields = self.reader(telemetry=setting(AZURE_TELEMETRY_WORKSPACE)).fields(
            {component: COMPONENT_TYPE}, {component: CALLER}
        )
        connection = self.assert_seen(fields, NAME_KEY, setting(AZURE_COMPONENT_CALLED).lower())
        self.assertTrue(connection[PROTOCOLS_KEY])

    def test_a_workspace_that_does_not_exist_is_not_read(self) -> None:
        component = setting(AZURE_COMPONENT).lower()
        fields = self.reader(telemetry=str(uuid.uuid4())).fields(
            {component: COMPONENT_TYPE}, {component: CALLER}
        )
        self.assertTrue(str(fields[CALLER][STATUS_FIELD]).startswith("Not read: "))


@unittest.skipUnless(
    have(AZURE_TRAFFIC_WORKSPACE, AZURE_MACHINE, AZURE_MACHINE_CALLED),
    "set the variables of the traffic analytics workspace",
)
class LiveTrafficAnalytics(AzureCase):
    def test_which_machine_a_machine_called_is_read(self) -> None:
        caller, called = setting(AZURE_MACHINE).lower(), setting(AZURE_MACHINE_CALLED).lower()
        fields = self.reader(traffic=setting(AZURE_TRAFFIC_WORKSPACE)).fields(
            {caller: MACHINE_TYPE, called: MACHINE_TYPE}, {caller: CALLER, called: CALLED}
        )
        connection = self.assert_seen(fields, RECORD_KEY, CALLED)
        self.assertIn(connection[PROTOCOLS_KEY], ("TCP", "UDP", "TCP, UDP"))


@unittest.skipUnless(
    have(AWS_FLOW_LOG_REGION, AWS_FLOW_LOG_GROUP, AWS_INSTANCE, AWS_INSTANCE_CALLED),
    "set the variables of the VPC flow logs",
)
class LiveFlowLogs(ConnectionCase):
    def read(self, group: str) -> Fields:
        boto3 = importlib.import_module("boto3")
        region = setting(AWS_FLOW_LOG_REGION)
        reader = FlowLogReader(
            boto3.client("logs", region_name=region),
            boto3.client("ec2", region_name=region),
            [group],
            DEFAULT_WINDOW_HOURS,
        )
        self.addCleanup(reader.close)
        return reader.fields({setting(AWS_INSTANCE): CALLER, setting(AWS_INSTANCE_CALLED): CALLED})

    def test_which_instance_an_instance_called_is_read(self) -> None:
        connection = self.assert_seen(self.read(setting(AWS_FLOW_LOG_GROUP)), RECORD_KEY, CALLED)
        self.assertIn(connection[PROTOCOLS_KEY], ("TCP", "UDP", "TCP, UDP"))

    def test_a_log_group_that_does_not_exist_is_not_read(self) -> None:
        fields = self.read(f"no-such-log-group-{uuid.uuid4().hex}")
        # A reader whose policy names its log groups is refused any other, there or not.
        self.assertIn(
            fields[CALLER][STATUS_FIELD],
            (
                "Not read: a log group was not found",
                "Not read: permission to query a log group is refused",
            ),
        )


@unittest.skipUnless(
    have(GCP_FLOW_LOG_DATASET, GCP_INSTANCE, GCP_INSTANCE_CALLED),
    "set the variables of the Google Cloud flow logs",
)
class LiveGoogleFlowLogs(ConnectionCase):
    def read(self, dataset: str) -> Fields:
        credentials, _ = importlib.import_module("google.auth").default()
        datasets = parse_gcp_flow_logs(dataset, GCP_FLOW_LOG_DATASET)
        reader = GcpConnectionReader.create(
            datasets[0].project, credentials, datasets, DEFAULT_WINDOW_HOURS
        )
        self.addCleanup(reader.close)
        instances = {setting(GCP_INSTANCE): CALLER, setting(GCP_INSTANCE_CALLED): CALLED}
        # Each of the test machines has one interface.
        return reader.fields(instances, {path: [[]] for path in instances})

    def test_which_instance_an_instance_called_is_read(self) -> None:
        connection = self.assert_seen(self.read(setting(GCP_FLOW_LOG_DATASET)), RECORD_KEY, CALLED)
        self.assertIn(connection[PROTOCOLS_KEY], ("TCP", "UDP", "TCP, UDP"))

    def test_a_dataset_that_does_not_exist_is_not_read(self) -> None:
        project = setting(GCP_FLOW_LOG_DATASET).partition(".")[0]
        fields = self.read(f"{project}.no_such_dataset_{uuid.uuid4().hex}")
        self.assertTrue(str(fields[CALLER][STATUS_FIELD]).startswith("Not read: "))


@unittest.skipUnless(
    have(OCI_FLOW_LOG, OCI_COMPARTMENT, OCI_INSTANCE, OCI_INSTANCE_CALLED),
    "set the variables of the Oracle Cloud flow logs",
)
class LiveOracleFlowLogs(ConnectionCase):
    def read(self, log: str) -> Fields:
        oci = importlib.import_module("oci")
        search = importlib.import_module("oci.loggingsearch")
        config = oci.config.from_file()
        reader = OciFlowLogReader(
            search.LogSearchClient(config),
            oci.core.ComputeClient(config),
            oci.core.VirtualNetworkClient(config),
            parse_oci_flow_logs(log, OCI_FLOW_LOG),
            DEFAULT_WINDOW_HOURS,
            search.models.SearchLogsDetails,
        )
        place = [setting(OCI_COMPARTMENT)]
        return reader.fields(
            {setting(OCI_INSTANCE): CALLER, setting(OCI_INSTANCE_CALLED): CALLED},
            {INSTANCE_TYPE: place, SUBNET_TYPE: place},
        )

    def test_which_instance_an_instance_called_is_read(self) -> None:
        connection = self.assert_seen(self.read(setting(OCI_FLOW_LOG)), RECORD_KEY, CALLED)
        self.assertIn(connection[PROTOCOLS_KEY], ("TCP", "UDP", "TCP, UDP"))

    def test_a_log_that_does_not_exist_is_not_read(self) -> None:
        fields = self.read(f"{setting(OCI_FLOW_LOG)}x")
        self.assertTrue(str(fields[CALLER][STATUS_FIELD]).startswith("Not read: "))


if __name__ == "__main__":
    unittest.main()
