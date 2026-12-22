"""The Gold view of the cloud network model, run on the five tasks (ADR 0060).

The records are the ones the sync stages: a tree the network model stamped,
loaded by the real tasks into DuckDB, and read back through the view's own SQL.
"""

import unittest
from typing import Any, Dict, List, Mapping, Optional

from _testsupport import make_node
from test_canonical_resolution_scenarios import SCHEMAS
from test_canonical_security_findings_views import FindingsScenario

from ardoq_sync.architecture import cloud_network_catalogue as names
from ardoq_sync.canonical import cloud_network_views as views
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.connectors.cloud_network import Model
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import ValidationError

VIEW = quoted("arch", SCHEMAS.gold, views.VIEW_CLOUD_NETWORK_CURRENT)
ROOT = "aws-us-east-1"

Leaves = Dict[str, Any]

NETWORK: Dict[str, Leaves] = {
    "vpc-a": {"kind": names.KIND_NETWORK, "ranges": ["10.1.0.0/16"]},
    "subnet-app": {"kind": names.KIND_SUBNET, "network": "vpc-a", "ranges": ["10.1.1.0/24"]},
    "i-web": {"subnets": ["subnet-app"]},
}


def tree(
    parts: Mapping[str, Leaves],
    on: bool = True,
    tags: Optional[Mapping[str, Mapping[str, str]]] = None,
) -> List[ResourceNode]:
    """An AWS tree of a root, one resource for each of ``parts``, with the
    ``tags`` named for it, and one the model says nothing of, stamped as the
    connector stamps it."""
    nodes = [make_node(ROOT, "AWS (us-east-1)", 0, "AWS", resource_type="AWSAccount")]
    model = Model(on)
    for key, leaves in parts.items():
        tagged: Dict[str, Any] = {"tags": dict(tags[key])} if tags and key in tags else {}
        nodes.append(
            make_node(
                f"arn:aws:ec2:us-east-1:000000000000:{key}",
                key,
                2,
                "AWS",
                parent_id=ROOT,
                resource_type="AWS-EC2",
                extra_fields={"dog_tag_apm": "APM00042", **tagged},
            )
        )
        model.note(nodes[-1].id, leaves, key)
    nodes.append(make_node("bucket", "bucket", 2, "AWS", parent_id=ROOT, resource_type="AWS-S3"))
    model.finish(nodes, ROOT)
    return nodes


def rows(scenario: FindingsScenario) -> Dict[str, Dict[str, Any]]:
    return {str(r["resource_name"]): r for r in scenario.warehouse.view_rows(VIEW)}


class TestTheViewOverOneRead(unittest.TestCase):
    scenario: FindingsScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = FindingsScenario()
        cls.scenario.sync(0, {"AWS": tree(NETWORK)})

    def test_each_resource_the_model_said_something_of_is_a_row(self) -> None:
        found = rows(self.scenario)
        self.assertEqual(set(found), {"AWS (us-east-1)", "vpc-a", "subnet-app", "i-web"})
        self.assertEqual(set(found["vpc-a"]), set(views.VIEW_CLOUD_NETWORK_COLUMNS))

    def test_a_network_carries_its_ranges_and_its_counts_as_numbers(self) -> None:
        network = rows(self.scenario)["vpc-a"]
        self.assertEqual(network["provider"], "AWS")
        self.assertEqual(network[names.NETWORK_KIND], names.KIND_NETWORK)
        self.assertEqual(network[names.ADDRESS_RANGES], "10.1.0.0/16")
        self.assertEqual(network[names.SUBNET_COUNT], 1)
        self.assertEqual(network[names.WORKLOAD_COUNT], 1)

    def test_a_workload_says_the_subnet_and_the_network_it_sits_in(self) -> None:
        workload = rows(self.scenario)["i-web"]
        self.assertIsNone(workload[names.NETWORK_KIND])
        self.assertEqual(workload[names.SUBNETS], "subnet-app")
        self.assertEqual(workload[names.NETWORK_NAME], "vpc-a")
        self.assertEqual(workload["dog_tag_apm"], "APM00042")

    def test_the_root_says_how_much_of_the_network_was_read(self) -> None:
        self.assertEqual(
            rows(self.scenario)["AWS (us-east-1)"][names.READ_STATUS], names.READ_REPORTED
        )

    def test_the_view_states_what_each_column_means(self) -> None:
        semantics = views.VIEW_SEMANTICS[views.VIEW_CLOUD_NETWORK_CURRENT]
        self.assertEqual(
            {column for column, _ in semantics.columns}, set(views.VIEW_CLOUD_NETWORK_COLUMNS)
        )


class TestOnlyTheNewestWholeRead(unittest.TestCase):
    def test_a_subnet_that_went_leaves_the_view(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"AWS": tree(NETWORK)})
        scenario.sync(1, {"AWS": tree({"vpc-a": NETWORK["vpc-a"]})})
        found = rows(scenario)
        self.assertEqual(set(found), {"AWS (us-east-1)", "vpc-a"})
        self.assertEqual(found["vpc-a"][names.SUBNET_COUNT], 0)

    def test_a_run_that_stages_no_tree_of_the_cloud_leaves_its_last_whole_read(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"AWS": tree(NETWORK)})
        scenario.sync(1, {"VMware": [make_node("vm", "vm-1", 2, "VMware", resource_type="vm")]})
        self.assertIn("subnet-app", rows(scenario))


class TestTheFlagOff(unittest.TestCase):
    def test_the_view_is_made_and_returns_no_row(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"AWS": tree(NETWORK, on=False)})
        self.assertIn(VIEW, scenario.warehouse.views)
        self.assertEqual(rows(scenario), {})

    def test_the_view_is_empty_before_any_cloud_is_read(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"VMware": [make_node("vm", "vm-1", 2, "VMware", resource_type="vm")]})
        self.assertEqual(rows(scenario), {})


class TestTheStatementText(unittest.TestCase):
    def test_a_name_that_is_no_identifier_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.CloudNetworkViews("arch; DROP", SCHEMAS)

    def test_the_view_owns_no_table(self) -> None:
        derived = views.CloudNetworkViews("arch", SCHEMAS)
        self.assertEqual(derived.tables(), ())
        derived.materialise()
        derived.evaluate("run-0")
        self.assertEqual(
            [relation.name for relation, _, _ in derived.views()], ["vw_cloud_network_current"]
        )
