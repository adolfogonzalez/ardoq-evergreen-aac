"""The switch, the settings and the two connectors of observed connections
(ADR 0080): what is asked with the flag off, what each setting may hold, which
record gets which fields, and that a failure of the logs is no failure of the
source."""

import json
import unittest
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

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
    component,
    in_flow_log,
    interface,
    machine_id,
    table,
    totals,
)
from _testsupport import ConfigSandbox, FakeFlags

from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.aws_connections import REQUIRED_ACTIONS, FlowLogReader
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.azure_connections import AzureConnectionReader
from ardoq_sync.data_flows.observed import CONNECTIONS_FIELD, STATUS_FIELD, WINDOW_FIELD
from ardoq_sync.engine_settings import SETTING_NAMES, EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.setting_parsers import (
    MAX_CONNECTION_WORKSPACES,
    MAX_FLOW_LOG_GROUPS,
    FlowLogGroup,
    parse_flow_log_groups,
    parse_window_hours,
    parse_workspace_ids,
)
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_AWS,
    FF_CONNECTOR_AZURE,
    FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS,
)
from ardoq_sync.utils.log_analytics import LogAnalyticsClient

FIELDS = frozenset({CONNECTIONS_FIELD, STATUS_FIELD, WINDOW_FIELD})
AWS_LOGGER = "ardoq_sync.connectors.aws.AWSConnector"


def flags(on: bool = True) -> FakeFlags:
    return FakeFlags(
        **{
            FF_CONNECTOR_AWS: True,
            FF_CONNECTOR_AZURE: True,
            FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS: on,
        }
    )


def observed(nodes: List[ResourceNode]) -> Dict[str, Dict[str, Any]]:
    """What each node says of its connections, by name; one that says nothing
    is left out."""
    said = {
        node.name: {name: value for name, value in node.extra_fields.items() if name in FIELDS}
        for node in nodes
    }
    return {name: fields for name, fields in said.items() if fields}


class TestTheSettings(unittest.TestCase):
    def test_a_workspace_is_a_guid_and_nothing_else(self) -> None:
        key = "AZURE_TELEMETRY_WORKSPACE_IDS"
        self.assertEqual(parse_workspace_ids(None, key), ())
        self.assertEqual(
            parse_workspace_ids(f" {TELEMETRY.upper()} ,{TRAFFIC},{TELEMETRY},", key),
            (TELEMETRY, TRAFFIC),
        )
        most = [f"{TELEMETRY[:-1]}{number}" for number in range(MAX_CONNECTION_WORKSPACES)]
        self.assertEqual(len(parse_workspace_ids(",".join(most), key)), MAX_CONNECTION_WORKSPACES)
        for value in (
            "law-prod",
            f"{TELEMETRY}/query?x=",
            f"{TELEMETRY}' | union AppRequests",
            f"{TELEMETRY}\n| take 1",
            ",".join([*most, f"{TELEMETRY[:-1]}9"]),
        ):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigurationError, key):
                parse_workspace_ids(value, key)

    def test_a_log_group_is_a_name_alone_or_after_its_region(self) -> None:
        key = "AWS_FLOW_LOG_GROUPS"
        self.assertEqual(parse_flow_log_groups(" ", key), ())
        self.assertEqual(
            parse_flow_log_groups("/vpc/flow_logs-1.a#b, us-gov-west-1:flow,flow,flow", key),
            (
                FlowLogGroup("", "/vpc/flow_logs-1.a#b"),
                FlowLogGroup("us-gov-west-1", "flow"),
                FlowLogGroup("", "flow"),
            ),
        )
        most = [f"group-{number}" for number in range(MAX_FLOW_LOG_GROUPS)]
        self.assertEqual(len(parse_flow_log_groups(",".join(most), key)), MAX_FLOW_LOG_GROUPS)
        self.assertEqual(len(parse_flow_log_groups("g" * 512, key)), 1)
        for value in (
            "vpc flow",
            'flow" | fields @message',
            "flow | limit 1",
            "US-EAST-1:flow",
            "us-east-1:",
            "arn:aws:logs:us-east-1:1:log-group:flow",
            "g" * 513,
            ",".join([*most, "one-more"]),
        ):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigurationError, key):
                parse_flow_log_groups(value, key)

    def test_the_window_is_whole_days_within_bounds(self) -> None:
        key = "CLOUD_CONNECTIONS_WINDOW_HOURS"
        self.assertEqual(
            [parse_window_hours(value, key) for value in (None, "24", "48", "720")],
            [24, 24, 48, 720],
        )
        for value in ("0", "23", "25", "36", "721", "744", "-24", "a day", "24h"):
            with self.subTest(value=value), self.assertRaisesRegex(ConfigurationError, key):
                parse_window_hours(value, key)

    def test_each_is_a_setting_of_the_engine_and_off_by_default(self) -> None:
        for key in (
            "AZURE_TELEMETRY_WORKSPACE_IDS",
            "AZURE_TRAFFIC_WORKSPACE_IDS",
            "AWS_FLOW_LOG_GROUPS",
            "CLOUD_CONNECTIONS_WINDOW_HOURS",
        ):
            self.assertIn(key, SETTING_NAMES)
        settings = EngineSettings()
        self.assertEqual(settings.azure_telemetry_workspace_ids, ())
        self.assertEqual(settings.azure_traffic_workspace_ids, ())
        self.assertEqual(settings.aws_flow_log_groups, ())
        self.assertEqual(settings.cloud_connections_window_hours, 24)


class TestTheAwsConnector(ConfigSandbox):
    WEB: ClassVar[Dict[str, Any]] = {
        "TypeName": "AWS::EC2::Instance",
        "Identifier": "i-web",
        "Properties": {},
    }
    DATA: ClassVar[Dict[str, Any]] = {
        "TypeName": "AWS::EC2::Instance",
        "Identifier": "i-data",
        "Properties": {},
    }
    BUCKET: ClassVar[Dict[str, Any]] = {
        "TypeName": "AWS::S3::Bucket",
        "Identifier": "bucket",
        "Properties": {},
    }

    def created(
        self, groups: Tuple[FlowLogGroup, ...], on: bool = True, regions: Tuple[str, ...] = ()
    ) -> Tuple[Any, MagicMock]:
        boto3 = MagicMock()
        values = {
            "AWS_ACCESS_KEY_ID": "id",
            "AWS_SECRET_ACCESS_KEY": "key",
            "AWS_REGION": "us-east-1",
        }

        def get(name: str, default: Optional[str] = None, *_: Any) -> Optional[str]:
            return values.get(name, default)

        settings = EngineSettings(
            aws_ardoq_workspace_id="ws", aws_flow_log_groups=groups, aws_additional_regions=regions
        )
        with (
            patch("ardoq_sync.connectors.aws.boto3", boto3),
            patch.object(EngineSettings, "get", side_effect=get),
        ):
            connector = AWSConnector.create(flags(on), settings=settings)
        return connector, boto3.Session.return_value.client

    def asked(self, client: MagicMock) -> List[Tuple[str, Optional[str]]]:
        return [
            (call.args[0], call.kwargs.get("region_name"))
            for call in client.call_args_list
            if call.args[0] != "cloudcontrol"
        ]

    def tree(self, reader: Optional[FlowLogReader]) -> List[ResourceNode]:
        connector = AWSConnector(MagicMock(), "us-east-1", flags=flags())
        if reader is not None:
            connector.flow_log_readers = {"us-east-1": reader}
        listed = [self.WEB, self.DATA, self.BUCKET]
        with patch.object(connector, "fetch_data", return_value=listed):
            return connector.fetch_resource_tree()

    def test_off_no_client_is_built_whatever_is_named(self) -> None:
        connector, client = self.created((FlowLogGroup("", "flow"),), on=False)
        self.assertEqual(connector.flow_log_readers, {})
        self.assertEqual(self.asked(client), [])

    def test_on_each_region_of_a_group_has_its_own_clients(self) -> None:
        groups = (
            FlowLogGroup("", "flow"),
            FlowLogGroup("us-east-1", "more"),
            FlowLogGroup("us-west-2", "flow"),
        )
        connector, client = self.created(groups, regions=("us-west-2", "eu-west-1"))
        self.assertEqual(sorted(connector.flow_log_readers), ["us-east-1", "us-west-2"])
        self.assertEqual(
            self.asked(client),
            [
                ("logs", "us-east-1"),
                ("ec2", "us-east-1"),
                ("logs", "us-west-2"),
                ("ec2", "us-west-2"),
            ],
        )

    def test_on_a_group_of_a_region_the_source_does_not_read_is_said(self) -> None:
        with self.assertLogs(AWS_LOGGER, "WARNING") as logs:
            connector, client = self.created((FlowLogGroup("eu-west-1", "flow"),))
        self.assertEqual(connector.flow_log_readers, {})
        self.assertEqual(self.asked(client), [])
        self.assertIn("eu-west-1 is not read", logs.output[0])
        self.assertIn("no flow log group is named", logs.output[1])

    def test_an_instance_says_what_it_called_and_nothing_else_does(self) -> None:
        reader = FlowLogReader(
            Insights({"flow": totals(Flow("eni-1", "10.0.0.4", "10.0.0.9", 40000, 5432))}),
            Ec2(
                [
                    interface("eni-1", "vpc-1", ["10.0.0.4"], "i-web"),
                    interface("eni-2", "vpc-1", ["10.0.0.9"], "i-data"),
                ]
            ),
            ["flow"],
            24,
            sleep=lambda seconds: None,
        )
        nodes = self.tree(reader)
        said = observed(nodes)
        self.assertEqual(sorted(said), ["i-data", "i-web"])
        (connection,) = said["i-web"][CONNECTIONS_FIELD]
        data = next(node for node in nodes if node.name == "i-data")
        self.assertEqual(connection["destination_record_id"], data.id)

    def test_logs_that_fail_leave_the_tree_whole(self) -> None:
        without = self.tree(None)
        self.assertEqual(observed(without), {})
        failing = FlowLogReader(Insights({"flow": OSError("x")}), Ec2([]), ["flow"], 24)
        nodes = self.tree(failing)
        self.assertEqual([node.id for node in nodes], [node.id for node in without])
        for fields in observed(nodes).values():
            self.assertTrue(fields[STATUS_FIELD].startswith("Not read: "))

    def test_an_instance_of_a_region_without_a_group_says_so(self) -> None:
        connector = AWSConnector(MagicMock(), "us-east-1", flags=flags())
        connector.flow_log_readers = {"eu-west-1": FlowLogReader(Insights({}), Ec2([]), [], 24)}
        with patch.object(connector, "fetch_data", return_value=[self.WEB]):
            said = observed(connector.fetch_resource_tree())
        self.assertEqual(
            said["i-web"][STATUS_FIELD], "Not read: no flow log group is named for the region"
        )

    def test_the_readers_are_closed_with_the_connector(self) -> None:
        logs, ec2 = Insights({}), Ec2()
        connector = AWSConnector(MagicMock(), "us-east-1", flags=flags())
        connector.flow_log_readers = {"us-east-1": FlowLogReader(logs, ec2, [], 24)}
        connector.close()
        self.assertEqual((logs.closed, ec2.closed), (1, 1))

    def test_the_shipped_policy_allows_what_the_reader_asks(self) -> None:
        path = Path(__file__).resolve().parent.parent / "examples/sample-estate/aws"
        policy: Dict[str, Any] = json.loads((path / "reader-policy.json").read_text("utf-8"))
        held = {
            action: statement["Resource"]
            for statement in policy["Statement"]
            for action in statement["Action"]
        }
        self.assertLessEqual(set(REQUIRED_ACTIONS), set(held))
        # The two actions that take a log group are allowed on log groups alone.
        for action in ("logs:StartQuery", "logs:GetQueryResults"):
            self.assertIn(":log-group:", held[action])


class TestTheAzureConnector(ConfigSandbox):
    LISTED: ClassVar[List[Dict[str, Any]]] = [
        {"id": component("shop"), "name": "shop", "type": "microsoft.insights/components"},
        {"id": machine_id("vm-web"), "name": "web", "type": "Microsoft.Compute/virtualMachines"},
        {"id": machine_id("vm-data"), "name": "data", "type": "microsoft.compute/virtualmachines"},
        {"id": machine_id("disk"), "name": "disk", "type": "microsoft.compute/disks"},
    ]

    def created(self, on: bool, /, **settings: Any) -> Any:
        with (
            patch("azure.identity.DefaultAzureCredential", Credential),
            patch("ardoq_sync.connectors.azure.ResourceGraphClient", MagicMock()),
            patch.object(EngineSettings, "get", return_value="sub"),
        ):
            return AzureConnector.create(
                flags(on), settings=EngineSettings(azure_ardoq_workspace_id="ws", **settings)
            )

    def tree(self, reader: Optional[AzureConnectionReader]) -> List[ResourceNode]:
        connector = AzureConnector(MagicMock(), "sub", flags=flags())
        connector.connection_reader = reader
        return connector.resource_tree_from([dict(row) for row in self.LISTED])

    def test_off_no_reader_is_built_whatever_is_named(self) -> None:
        connector = self.created(False, azure_telemetry_workspace_ids=(TELEMETRY,))
        self.assertIsNone(connector.connection_reader)

    def test_on_a_workspace_of_either_kind_builds_the_reader(self) -> None:
        for name in ("azure_telemetry_workspace_ids", "azure_traffic_workspace_ids"):
            with self.subTest(setting=name):
                connector = self.created(True, **{name: (TELEMETRY,)})
                self.assertIsNotNone(connector.connection_reader)
                connector.close()

    def test_on_with_no_workspace_named_is_said_and_reads_nothing(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.azure", "WARNING") as logs:
            self.assertIsNone(self.created(True).connection_reader)
        self.assertIn("no Log Analytics workspace is named", "".join(logs.output))

    def test_a_record_is_found_whatever_the_case_of_its_id(self) -> None:
        session = Workspaces(
            {
                (TELEMETRY, CALLS): table(
                    CALLS, [(component("shop").lower(), "h", "", "HTTP", 1, 23)]
                ),
                (TRAFFIC, FLOWS): table(
                    FLOWS,
                    [
                        (
                            in_flow_log("vm-web"),
                            in_flow_log("vm-data"),
                            "O",
                            "",
                            "",
                            "10.0.0.9",
                            1433,
                            "T",
                            2,
                            23,
                        )
                    ],
                ),
            }
        )
        credential = Credential()
        reader = AzureConnectionReader(
            [LogAnalyticsClient(TELEMETRY, credential, session)],
            [LogAnalyticsClient(TRAFFIC, credential, session)],
            24,
        )
        nodes = self.tree(reader)
        said = observed(nodes)
        self.assertEqual(sorted(said), ["data", "shop", "web"])
        data = next(node for node in nodes if node.name == "data")
        self.assertEqual(said["web"][CONNECTIONS_FIELD][0]["destination_record_id"], data.id)
        self.assertEqual(said["shop"][CONNECTIONS_FIELD][0]["destination_name"], "h")

    def test_logs_that_fail_leave_the_tree_whole(self) -> None:
        without = self.tree(None)
        self.assertEqual(observed(without), {})
        client = LogAnalyticsClient(TRAFFIC, Credential(), Workspaces())
        nodes = self.tree(AzureConnectionReader([], [client], 24))
        self.assertEqual([node.id for node in nodes], [node.id for node in without])
        self.assertTrue(observed(nodes)["web"][STATUS_FIELD].startswith("Not read: "))


if __name__ == "__main__":
    unittest.main()
