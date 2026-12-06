import unittest
from typing import List

from _testsupport import ConfigSandbox, make_node

from ardoq_sync.config import Config
from ardoq_sync.sync.threat_engine import ThreatEngine, ThreatMatch


class ThreatEngineTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.THREAT_REGISTRY = {"s3": "threat_s3_misconfig", "sql": "threat_sql_injection"}
        self.engine = ThreatEngine()

    @staticmethod
    def pairs(matches: List[ThreatMatch]):
        return [(m.resource.id, m.threat_id) for m in matches]


class TestThreatMatching(ThreatEngineTestCase):
    def test_matching_resources_are_paired_with_their_threat(self):
        nodes = [
            make_node(
                "bucket-1", "Data Bucket", depth=2, source="AWS", resource_type="AWS::S3::Bucket"
            ),
            make_node(
                "db-1", "Prod DB", depth=2, source="Azure", resource_type="Microsoft.Sql/servers"
            ),
            make_node(
                "nic-1",
                "NIC",
                depth=2,
                source="Azure",
                resource_type="Microsoft.Network/networkInterfaces",
            ),
        ]
        self.assertEqual(
            self.pairs(self.engine.process(nodes)),
            [
                ("bucket-1", "threat_s3_misconfig"),
                ("db-1", "threat_sql_injection"),
            ],
        )

    def test_no_node_is_added_or_changed(self):
        nodes = [make_node("bucket-1", "B", depth=2, source="AWS", resource_type="s3")]
        before = list(nodes)
        matches = self.engine.process(nodes)
        self.assertEqual(nodes, before)
        self.assertIs(matches[0].resource, nodes[0])

    def test_only_cloud_sources_are_evaluated(self):
        for source in ("GitHub", "Collibra", "Entrio", "IBM_ACE"):
            nodes = [make_node("x", "X", depth=2, source=source, resource_type="AWS::S3::Bucket")]
            self.assertEqual(self.engine.process(nodes), [], source)
        for source in ("AWS", "Azure", "GCP", "OCI"):
            nodes = [make_node("x", "X", depth=2, source=source, resource_type="s3-thing")]
            self.assertEqual(len(self.engine.process(nodes)), 1, source)

    def test_grouping_levels_never_match(self):
        # The AWS type folder "AWS-EC2-Instance" matched the ec2
        # threat itself, so a threat pointed at a folder, not a resource.
        Config.THREAT_REGISTRY = {"ec2": "threat-ec2"}
        nodes = [
            make_node("acct", "AWS (eu-west-1)", depth=0, source="AWS", resource_type="AWSAccount"),
            make_node(
                "folder",
                "AWS-EC2-Instance",
                depth=1,
                source="AWS",
                resource_type="AWS-EC2-Instance",
            ),
            make_node("i-1", "web", depth=2, source="AWS", resource_type="AWS-EC2-Instance"),
        ]
        self.assertEqual([m.resource.id for m in ThreatEngine().process(nodes)], ["i-1"])

    def test_matching_is_case_insensitive(self):
        nodes = [make_node("x", "X", depth=2, source="AWS", resource_type="AWS::S3::BUCKET")]
        self.assertEqual(len(self.engine.process(nodes)), 1)

    def test_a_resource_can_match_several_threats_but_each_threat_once(self):
        Config.THREAT_REGISTRY = {"sql": "threat_a", "server": "threat_b", "sql/": "threat_a"}
        nodes = [
            make_node("db", "DB", depth=2, source="Azure", resource_type="Microsoft.Sql/servers")
        ]
        self.assertEqual(
            self.pairs(self.engine.process(nodes)), [("db", "threat_a"), ("db", "threat_b")]
        )

    def test_an_empty_registry_untyped_resources_and_no_nodes_match_nothing(self):
        self.assertEqual(self.engine.process([]), [])
        self.assertEqual(self.engine.process([make_node("x", "X", depth=2, source="AWS")]), [])
        Config.THREAT_REGISTRY = {}
        nodes = [make_node("x", "X", depth=2, source="AWS", resource_type="s3")]
        self.assertEqual(self.engine.process(nodes), [])


if __name__ == "__main__":
    unittest.main()
