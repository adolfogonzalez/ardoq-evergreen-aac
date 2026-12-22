import concurrent.futures
import json
import shutil
import tempfile
import threading
from dataclasses import asdict
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Set
from unittest.mock import DEFAULT, MagicMock, patch
from urllib.parse import unquote

import requests
from _fakewarehouse import eval_cleansed_sql
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse, setting
from requests.auth import HTTPBasicAuth

from ardoq_sync.architecture.drift import detect_drift, load_inventory
from ardoq_sync.architecture.product_capabilities import CAPABILITIES_FIELD
from ardoq_sync.canonical.classification import (
    CLOUD_ACCOUNT,
    CLOUD_GROUPING,
    CLOUD_RESOURCE,
    class_sql,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors import vmware
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.connectors.vmware import (
    SESSION_HEADER,
    STANDALONE_TYPE,
    VMwareConnector,
    standalone_id,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.threat_engine import ThreatEngine
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_VMWARE
from ardoq_sync.utils.security import PostRetry

BASE_URL = "https://vcenter.example.com"
PRODUCT_LIBRARY = str(
    Path(__file__).resolve().parents[1] / "examples" / "product-reference-architectures"
)
NOW = datetime(2026, 11, 20, tzinfo=timezone.utc)

DATACENTERS = [{"datacenter": "datacenter-1", "name": "DC1"}]
CLUSTERS = [{"cluster": "domain-c8", "name": "Prod", "ha_enabled": True, "drs_enabled": False}]
DATASTORES = [
    {"datastore": "datastore-20", "name": "ds1", "type": "VMFS", "free_space": 100, "capacity": 400}
]
NETWORKS = [{"network": "network-30", "name": "VM Network", "type": "STANDARD_PORTGROUP"}]
HOSTS = [
    {
        "host": "host-10",
        "name": "esx1",
        "connection_state": "CONNECTED",
        "power_state": "POWERED_ON",
    },
    {
        "host": "host-11",
        "name": "esx2",
        "connection_state": "CONNECTED",
        "power_state": "POWERED_ON",
    },
]
VMS = [
    {
        "vm": "vm-101",
        "name": "web",
        "power_state": "POWERED_ON",
        "cpu_count": 2,
        "memory_size_MiB": 4096,
    }
]
VM_DETAIL = {
    "guest_OS": "UBUNTU_64",
    "identity": {"instance_uuid": "5004a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4"},
    "nics": {"4000": {"backing": {"network": "network-30", "type": "STANDARD_PORTGROUP"}}},
    "disks": {
        "2000": {"backing": {"vmdk_file": "[ds1] web/web.vmdk"}},
        "2001": {"backing": {"vmdk_file": "[elsewhere] web/data.vmdk"}},
    },
}


def vcenter_routes() -> Dict[str, Any]:
    """The answer to each inventory request, keyed ``path?filter=value``."""
    return {
        "datacenter": DATACENTERS,
        "cluster?datacenters=datacenter-1": CLUSTERS,
        "host?clusters=domain-c8": [{"host": "host-10"}],
        "datastore?datacenters=datacenter-1": DATASTORES,
        "network?datacenters=datacenter-1": NETWORKS,
        "host?datacenters=datacenter-1": HOSTS,
        "vm?hosts=host-10": VMS,
        "vm?hosts=host-11": [],
        "vm/vm-101": VM_DETAIL,
    }


# The node of ``vm-101`` when Azure Migrate's discovery is read as well: only
# then is a machine keyed by its instance UUID (ADR 0064).
VM_101 = "vmware-vm-5004a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4"
TAGGING = "/api/cis/tagging/"


class FakeVCenter:
    """Answers the connector's GETs from ``routes`` and records each request. Tagging
    requests are answered from ``tags`` (object ID to tag IDs), ``tag_names`` (tag ID to
    name and category ID) and ``categories``; by default no item has a tag."""

    def __init__(self, routes: Mapping[str, Any]) -> None:
        self.routes = dict(routes)
        self.requested: List[str] = []
        self.tags: Dict[str, List[str]] = {}
        self.tag_names: Dict[str, Any] = {}
        self.categories: Dict[str, str] = {}
        self.tagging_status = 200
        # What vCenter says of itself on its other API; None for a vCenter that
        # does not serve it, which answers 404.
        self.about: Optional[Dict[str, Any]] = None

    def post(self, url: str, *args: Any, **kwargs: Any) -> Any:
        if TAGGING not in url:
            return DEFAULT
        if self.tagging_status != 200:
            return FakeResponse(status_code=self.tagging_status)
        body: Dict[str, List[Dict[str, str]]] = kwargs.get("json") or {}
        objects = body.get("object_ids", [])
        return FakeResponse(
            payload=[
                {"object_id": item, "tag_ids": self.tags[item["id"]]}
                for item in objects
                if item["id"] in self.tags
            ]
        )

    def get(
        self,
        url: str,
        params: Optional[Dict[str, List[str]]] = None,
        timeout: Optional[float] = None,
    ) -> FakeResponse:
        if TAGGING in url:
            kind, quoted = url.split(TAGGING, 1)[1].split("/", 1)
            identifier = unquote(quoted)
            if kind == "tag":
                name, category = self.tag_names[identifier]
                return FakeResponse(payload={"name": name, "category_id": category})
            return FakeResponse(payload={"name": self.categories[identifier]})
        if "/sdk/vim25/" in url:
            self.requested.append(url.split("/sdk/vim25/", 1)[1])
            if self.about is None:
                return FakeResponse(status_code=404)
            return FakeResponse(payload={"about": self.about})
        path = url.split("/api/vcenter/", 1)[1]
        query = "&".join(f"{name}={values[0]}" for name, values in sorted((params or {}).items()))
        key = f"{path}?{query}" if query else path
        self.requested.append(key)
        if key not in self.routes:
            raise AssertionError(f"unexpected vCenter request {key}")
        return FakeResponse(payload=self.routes[key])


def http_session(routes: Optional[Mapping[str, Any]] = None) -> MagicMock:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    fake = FakeVCenter(routes if routes is not None else vcenter_routes())
    session.fake = fake
    session.get.side_effect = fake.get
    # A session request returns whatever a test configured as session.post's value.
    session.post.side_effect = fake.post
    return session


def session_requests(session: MagicMock) -> List[Any]:
    """The POSTs that asked vCenter for a session, without the tagging reads."""
    return [call for call in session.post.call_args_list if TAGGING not in call.args[0]]


def connector(session: MagicMock, **kwargs: Any) -> VMwareConnector:
    kwargs.setdefault("token", "configured-token")
    return VMwareConnector(session, BASE_URL, **kwargs)


def records_by_id(records: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {record["id"]: record for record in records}


class VMwareTestCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.VMWARE_VCENTER_URL = BASE_URL
        Config.VMWARE_ARDOQ_WORKSPACE_ID = "ws-vmware"
        Config.VMWARE_API_USER = None
        Config.VMWARE_API_PASSWORD = None
        Config.VMWARE_API_TOKEN = None


class TestCreate(VMwareTestCase):
    def enabled(self) -> FakeFlags:
        return FakeFlags(**{FF_CONNECTOR_VMWARE: True})

    def test_the_connector_is_off_by_default(self) -> None:
        Config.VMWARE_API_TOKEN = "token"
        self.assertIsNone(VMwareConnector.create(FakeFlags(), session=MagicMock()))

    def test_an_unconfigured_vcenter_or_workspace_skips_the_source(self) -> None:
        Config.VMWARE_API_TOKEN = "token"
        for name in ("VMWARE_VCENTER_URL", "VMWARE_ARDOQ_WORKSPACE_ID"):
            with self.subTest(setting=name), setting(name, None):
                self.assertIsNone(VMwareConnector.create(self.enabled(), session=MagicMock()))

    def test_without_a_token_or_a_whole_user_and_password_the_source_is_skipped(self) -> None:
        Config.VMWARE_API_USER = "svc-ardoq"
        with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING"):
            self.assertIsNone(VMwareConnector.create(self.enabled(), session=MagicMock()))

    def test_a_token_is_used_as_the_session(self) -> None:
        Config.VMWARE_API_TOKEN = "token"
        created = VMwareConnector.create(self.enabled(), session=http_session())
        assert isinstance(created, VMwareConnector)
        self.assertEqual(created.source_name, "VMware")
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-vmware")
        self.assertEqual(created.session.headers["Accept"], "application/json")

    def test_its_own_session_retries_the_session_request(self) -> None:
        Config.VMWARE_API_TOKEN = "token"
        with patch.object(
            vmware, "create_session_with_retries", return_value=http_session()
        ) as factory:
            VMwareConnector.create(self.enabled())
        factory.assert_called_once_with(post_retry=PostRetry.IDEMPOTENT)

    def test_a_user_and_password_are_kept_for_a_session_request(self) -> None:
        Config.VMWARE_API_USER, Config.VMWARE_API_PASSWORD = "svc-ardoq", "secret"
        session = http_session()
        session.post.return_value = FakeResponse(status_code=201, payload="issued-token")
        created = VMwareConnector.create(self.enabled(), session=session)
        assert isinstance(created, VMwareConnector)
        created.fetch_data()
        (request,) = session_requests(session)
        self.assertEqual(request.kwargs["auth"], HTTPBasicAuth("svc-ardoq", "secret"))


class TestAuthentication(VMwareTestCase):
    def test_a_configured_token_is_sent_without_creating_a_session(self) -> None:
        session = http_session()
        connector(session).fetch_data()
        self.assertEqual(session.headers[SESSION_HEADER], "configured-token")
        self.assertEqual(session_requests(session), [])

    def test_a_session_is_created_with_basic_auth_and_closed_afterwards(self) -> None:
        session = http_session()
        session.post.return_value = FakeResponse(status_code=201, payload="issued-token")
        vcenter = connector(session, token=None, credentials=("svc-ardoq", "secret"))
        vcenter.fetch_data()
        self.assertEqual(session_requests(session)[0].args[0], f"{BASE_URL}/api/session")
        self.assertEqual(session.headers[SESSION_HEADER], "issued-token")

        vcenter.close()
        session.delete.assert_called_once()
        self.assertEqual(session.delete.call_args.args[0], f"{BASE_URL}/api/session")
        session.close.assert_called_once()

    def test_a_configured_token_is_not_ended_on_close(self) -> None:
        session = http_session()
        vcenter = connector(session)
        vcenter.fetch_data()
        vcenter.close()
        session.delete.assert_not_called()
        session.close.assert_called_once()

    def test_a_failed_session_close_is_logged_and_the_pool_still_released(self) -> None:
        session = http_session()
        session.post.return_value = FakeResponse(status_code=201, payload="issued-token")
        session.delete.side_effect = requests.ConnectionError("gone")
        vcenter = connector(session, token=None, credentials=("svc-ardoq", "secret"))
        vcenter.fetch_data()
        with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING"):
            vcenter.close()
        session.close.assert_called_once()

    def test_a_refused_or_empty_session_fails_the_source(self) -> None:
        refused = FakeResponse(
            status_code=401, raise_for_status=requests.HTTPError("401 Unauthorized")
        )
        for response in (
            refused,
            FakeResponse(status_code=201, payload=""),
            FakeResponse(status_code=201, payload={"value": "token"}),
        ):
            with self.subTest(payload=response.text):
                session = http_session()
                session.post.return_value = response
                vcenter = connector(session, token=None, credentials=("svc-ardoq", "secret"))
                with self.assertRaisesRegex(APIError, "VMware Fetch Failed"):
                    vcenter.fetch_data()
                session.get.assert_not_called()

    def test_close_drops_the_session_header_even_when_ending_the_session_fails(self) -> None:
        for token, delete_error in ((None, requests.ConnectionError("gone")), ("tok", None)):
            with self.subTest(token=token):
                session = http_session()
                session.post.return_value = FakeResponse(status_code=201, payload="issued")
                session.delete.side_effect = delete_error
                vcenter = connector(session, token=token, credentials=("svc-ardoq", "secret"))
                vcenter.fetch_data()
                self.assertIn(SESSION_HEADER, session.headers)
                if delete_error is not None:
                    with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING"):
                        vcenter.close()
                else:
                    vcenter.close()
                self.assertNotIn(SESSION_HEADER, session.headers)
                session.close.assert_called_once()

    def test_no_credentials_fails_the_source(self) -> None:
        with self.assertRaisesRegex(APIError, "no vCenter credentials"):
            connector(http_session(), token=None).fetch_data()


class TestFetchData(VMwareTestCase):
    def test_every_kind_is_read_and_placed(self) -> None:
        records = records_by_id(connector(http_session()).fetch_data())
        self.assertEqual(
            sorted((r["kind"], r["id"]) for r in records.values()),
            [
                ("cluster", "domain-c8"),
                ("datacenter", "datacenter-1"),
                ("datastore", "datastore-20"),
                ("host", "host-10"),
                ("host", "host-11"),
                ("network", "network-30"),
                ("vm", "vm-101"),
            ],
        )
        self.assertEqual(records["host-10"]["cluster"], "domain-c8")
        self.assertEqual(records["host-10"]["cluster_name"], "Prod")
        self.assertIsNone(records["host-11"]["cluster"])
        self.assertEqual(records["domain-c8"]["ha_enabled"], True)
        self.assertEqual(records["datastore-20"]["capacity_bytes"], 400)
        for record in records.values():
            self.assertEqual(record["datacenter"], "datacenter-1")
            self.assertEqual(record["datacenter_name"], "DC1")

    def test_a_virtual_machine_carries_its_host_disks_and_networks(self) -> None:
        vm = records_by_id(connector(http_session()).fetch_data())["vm-101"]
        self.assertEqual(vm["type"], "VMwareVirtualMachine")
        self.assertEqual(vm["host"], "host-10")
        self.assertEqual(vm["cluster"], "domain-c8")
        self.assertEqual(vm["memory_size_mib"], 4096)
        self.assertEqual(vm["guest_os"], "UBUNTU_64")
        self.assertEqual(vm["instance_uuid"], "5004a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4")
        # A disk on a datastore outside the datacenter's list names no datastore node.
        self.assertEqual(vm["datastores"], ["datastore-20"])
        self.assertEqual(vm["networks"], ["network-30"])

    def test_lists_are_scoped_below_vcenter_s_limits(self) -> None:
        session = http_session()
        connector(session).fetch_data()
        params = [call.kwargs["params"] for call in session.get.call_args_list]
        self.assertIn({"hosts": ["host-10"]}, params)
        self.assertIn({"hosts": ["host-11"]}, params)
        self.assertNotIn({}, params[1:])
        for call in session.get.call_args_list:
            self.assertEqual(call.kwargs["timeout"], vmware.HTTP_TIMEOUT_LONG)

    def test_an_unreadable_list_or_detail_fails_the_source(self) -> None:
        failures: Dict[str, Any] = {
            "malformed list": {"datacenter": {"value": DATACENTERS}},
            "list of non-objects": {"network?datacenters=datacenter-1": ["network-30"]},
            "malformed detail": {"vm/vm-101": [VM_DETAIL]},
            "missing identifier": {"host?datacenters=datacenter-1": [{"name": "esx1"}]},
            "unsafe identifier": {"vm?hosts=host-10": [{"vm": "../session", "name": "x"}]},
        }
        for label, overrides in failures.items():
            with self.subTest(label):
                with self.assertRaisesRegex(APIError, "VMware Fetch Failed"):
                    connector(http_session({**vcenter_routes(), **overrides})).fetch_data()

    def test_a_failed_request_fails_the_source_without_leaking_the_url_query(self) -> None:
        session = http_session()
        session.get.side_effect = requests.ConnectionError("connection reset")
        with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "ERROR"):
            with self.assertRaisesRegex(APIError, "VMware Fetch Failed: connection reset"):
                connector(session).fetch_data()

    def test_more_items_of_a_kind_than_the_cap_fails_the_source(self) -> None:
        with patch.object(vmware, "MAX_VMWARE_ITEMS_PER_KIND", 1):
            with self.assertRaisesRegex(APIError, "more than 1 host items"):
                connector(http_session()).fetch_data()

    def test_a_list_as_long_as_vcenter_allows_fails_the_source(self) -> None:
        with patch.object(VMwareConnector, "MAX_ITEMS_PER_QUERY", 2):
            with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "ERROR"):
                with self.assertRaisesRegex(APIError, r"query limit \(2\) reached for host"):
                    connector(http_session()).fetch_data()

    def test_datastores_that_share_a_name_are_kept_but_not_linked(self) -> None:
        twin = {"datastore": "datastore-21", "name": "ds1", "type": "NFS"}
        routes = {**vcenter_routes(), "datastore?datacenters=datacenter-1": [*DATASTORES, twin]}
        with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING") as logs:
            records = records_by_id(connector(http_session(routes)).fetch_data())
        self.assertIn("datastore-20", records)
        self.assertIn("datastore-21", records)
        self.assertEqual(records["vm-101"]["datastores"], [])
        self.assertIn("share the name ds1", "\n".join(logs.output))

    def test_cluster_membership_lookups_do_not_count_to_the_cap(self) -> None:
        with patch.object(vmware, "MAX_VMWARE_ITEMS_PER_KIND", 2):
            self.assertEqual(len(connector(http_session()).fetch_data()), 7)


class TestCapabilities(VMwareTestCase):
    """What vCenter's documents show in use, read with the example library."""

    DATASTORE_DETAIL = "datastore/datastore-20"

    def routes(self) -> Dict[str, Any]:
        detail = {
            **VM_DETAIL,
            "hardware": {"version": "VMX_19", "upgrade_policy": "NEVER"},
            "boot": {"type": "EFI", "efi_legacy_boot": False},
            "cpu": {"count": 2, "hot_add_enabled": True, "hot_remove_enabled": False},
            "memory": {"size_MiB": 4096, "hot_add_enabled": False},
        }
        datastore = {
            "name": "ds1",
            "type": "VMFS",
            "accessible": True,
            "multiple_host_access": False,
            "thin_provisioning_supported": True,
        }
        return {**vcenter_routes(), "vm/vm-101": detail, self.DATASTORE_DETAIL: datastore}

    def read(self, library: Optional[str]) -> Any:
        Config.PRODUCT_REFERENCE_PATH = library
        session = http_session(self.routes())
        return session, records_by_id(connector(session).fetch_data())

    def test_without_a_library_nothing_is_said_and_no_datastore_detail_is_read(self) -> None:
        session, records = self.read(None)
        self.assertTrue(all(CAPABILITIES_FIELD not in record for record in records.values()))
        self.assertNotIn(self.DATASTORE_DETAIL, session.fake.requested)

    def test_each_described_product_carries_what_its_document_shows(self) -> None:
        session, records = self.read(PRODUCT_LIBRARY)
        self.assertEqual(records["domain-c8"][CAPABILITIES_FIELD], ["high-availability"])
        self.assertEqual(records["vm-101"][CAPABILITIES_FIELD], ["uefi-firmware", "cpu-hot-add"])
        self.assertEqual(records["datastore-20"][CAPABILITIES_FIELD], ["thin-provisioning"])
        self.assertEqual(session.fake.requested.count(self.DATASTORE_DETAIL), 1)
        # A host and a network are products the library does not describe.
        for bare in ("host-10", "network-30", "datacenter-1"):
            self.assertNotIn(CAPABILITIES_FIELD, records[bare])

    def test_a_document_that_shows_nothing_in_use_says_so(self) -> None:
        Config.PRODUCT_REFERENCE_PATH = PRODUCT_LIBRARY
        routes = {**vcenter_routes(), self.DATASTORE_DETAIL: {"name": "ds1"}}
        records = records_by_id(connector(http_session(routes)).fetch_data())
        self.assertEqual(records["vm-101"][CAPABILITIES_FIELD], [])
        self.assertEqual(records["datastore-20"][CAPABILITIES_FIELD], [])

    def test_a_malformed_datastore_detail_fails_the_source(self) -> None:
        Config.PRODUCT_REFERENCE_PATH = PRODUCT_LIBRARY
        routes = {**vcenter_routes(), self.DATASTORE_DETAIL: ["not", "a", "document"]}
        with self.assertRaises(APIError), self.assertLogs("ardoq_sync", "ERROR"):
            connector(http_session(routes)).fetch_data()

    def test_a_node_carries_its_capabilities_and_its_hardware_version(self) -> None:
        Config.PRODUCT_REFERENCE_PATH = PRODUCT_LIBRARY
        source = connector(http_session(self.routes()))
        nodes = {node.id: node for node in source.fetch_resource_tree()}
        machine = nodes["vmware-vm-vm-101"].extra_fields
        self.assertEqual(machine["hardware_version"], "VMX_19")
        self.assertEqual(machine[CAPABILITIES_FIELD], ["uefi-firmware", "cpu-hot-add"])
        cluster = nodes["vmware-cluster-domain-c8"].extra_fields
        self.assertEqual(cluster[CAPABILITIES_FIELD], ["high-availability"])


class TestResourceTree(VMwareTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.vcenter = connector(http_session())
        self.nodes = {node.id: node for node in self.vcenter.fetch_resource_tree()}

    def test_datacenter_cluster_and_resources_form_three_tiers(self) -> None:
        standalone = standalone_id("datacenter-1")
        expected = {
            "vmware-dc-datacenter-1": (0, None, "DeploymentNode"),
            "vmware-cluster-domain-c8": (1, "vmware-dc-datacenter-1", "DeploymentNode"),
            standalone: (1, "vmware-dc-datacenter-1", "DeploymentNode"),
            "vmware-host-host-10": (2, "vmware-cluster-domain-c8", "InfrastructureNode"),
            "vmware-vm-vm-101": (2, "vmware-cluster-domain-c8", "InfrastructureNode"),
            "vmware-host-host-11": (2, standalone, "InfrastructureNode"),
            "vmware-datastore-datastore-20": (2, standalone, "InfrastructureNode"),
            "vmware-network-network-30": (2, standalone, "InfrastructureNode"),
        }
        self.assertEqual(
            {node_id: (n.depth, n.parent_id, n.c4_level) for node_id, n in self.nodes.items()},
            expected,
        )
        self.assertEqual(self.nodes[standalone].resource_type, STANDALONE_TYPE)
        self.assertEqual({n.source for n in self.nodes.values()}, {"VMware"})

    def test_a_virtual_machine_connects_to_its_host_datastores_and_networks(self) -> None:
        self.assertEqual(
            self.nodes["vmware-vm-vm-101"].connections,
            [
                "vmware-host-host-10",
                "vmware-datastore-datastore-20",
                "vmware-network-network-30",
            ],
        )
        self.assertEqual(self.nodes["vmware-host-host-10"].connections, [])

    def test_extra_fields_carry_the_vcenter_identifier_and_placement(self) -> None:
        extra = self.nodes["vmware-vm-vm-101"].extra_fields
        self.assertEqual(extra["vmware_id"], "vm-101")
        self.assertEqual(extra["datacenter"], "DC1")
        self.assertEqual(extra["cluster"], "Prod")
        self.assertEqual(extra["cpu_count"], 2)
        self.assertEqual(extra["guest_os"], "UBUNTU_64")
        for internal in ("id", "kind", "type", "name", "host", "datastores", "networks"):
            self.assertNotIn(internal, extra)
        self.assertEqual(self.nodes["vmware-host-host-11"].extra_fields["cluster"], "")

    def test_the_tree_is_the_same_whatever_order_vcenter_lists_in(self) -> None:
        records = self.vcenter.fetch_data()
        forward = self.vcenter.resource_tree_from(records)
        backward = self.vcenter.resource_tree_from(list(reversed(records)))
        self.assertEqual([asdict(n) for n in forward], [asdict(n) for n in backward])

    def test_no_records_give_no_tree(self) -> None:
        self.assertEqual(self.vcenter.resource_tree_from([]), [])

    def test_a_malformed_record_is_skipped_rather_than_failing_the_tree(self) -> None:
        records = self.vcenter.fetch_data()
        malformed: List[Dict[str, Any]] = [
            {"kind": "vm", "id": "vm-9", "name": "no-host", "datacenter": "datacenter-1"},
            {"kind": "cluster", "id": "domain-c9", "name": "no-dc"},
            {"kind": "host", "name": "no-id", "datacenter": "datacenter-1"},
            {"kind": "network", "id": "network-9", "name": " ", "datacenter": "datacenter-1"},
            {"kind": "folder", "id": "group-1", "name": "f", "datacenter": "datacenter-1"},
        ]
        with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING") as logs:
            nodes = self.vcenter.resource_tree_from([*records, *malformed])
        self.assertEqual({n.id for n in nodes}, set(self.nodes))
        self.assertEqual(sum("Skipping a VMware" in line for line in logs.output), 5)


class TestDownstream(VMwareTestCase):
    """The tree as classification, drift and the threat engine read it."""

    def setUp(self) -> None:
        super().setUp()
        self.nodes = connector(http_session()).fetch_resource_tree()

    def test_tiers_classify_as_cloud_account_grouping_and_resource(self) -> None:
        evaluated = eval_cleansed_sql(
            class_sql("vmware"),
            [{"attributes_json": json.dumps(asdict(node))} for node in self.nodes],
        )
        classes = {node.id: str(cls) for node, cls in zip(self.nodes, evaluated, strict=True)}
        self.assertEqual(classes["vmware-dc-datacenter-1"], CLOUD_ACCOUNT)
        self.assertEqual(classes["vmware-cluster-domain-c8"], CLOUD_GROUPING)
        self.assertEqual(classes["vmware-vm-vm-101"], CLOUD_RESOURCE)

    def test_a_runtime_binding_finds_its_virtual_machine_and_the_rest_is_shadow(self) -> None:
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        aac = ArchitectureAsCodeConnector("unused.json", "ws", today=date(2026, 11, 20))
        manifest = {
            "schemaVersion": 2,
            "components": [
                {"id": "prod", "name": "Prod", "type": "Env", "c4Level": "DeploymentNode"},
                {
                    "id": "web",
                    "name": "Web",
                    "type": "Infra",
                    "parentId": "prod",
                    "c4Level": "InfrastructureNode",
                    "runtime": {
                        "provider": "vmware",
                        "resourceId": "VM-101",
                        "resourceType": "VMwareVirtualMachine",
                    },
                },
            ],
        }
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        (directory / "vmware_tree_raw.json").write_text(
            json.dumps([asdict(node) for node in self.nodes]),
            encoding="utf-8",
        )
        inventory = load_inventory(str(directory))
        report = detect_drift(aac.parse_manifest(manifest), inventory, NOW)

        self.assertEqual(report.providers_evaluated, ["vmware"])
        self.assertEqual(report.phantom, [])
        self.assertEqual(report.configuration, [])
        self.assertNotIn("vm-101", {s["resourceId"] for s in report.shadow})
        self.assertIn("host-10", {s["resourceId"] for s in report.shadow})

    def test_the_default_registry_matches_virtual_machines_only(self) -> None:
        Config.THREAT_REGISTRY = {"vmwarevirtualmachine": "iriusrisk_threat_unpatched_vm"}
        matches = ThreatEngine().process(self.nodes)
        self.assertEqual(
            [(m.resource.id, m.threat_id) for m in matches],
            [("vmware-vm-vm-101", "iriusrisk_threat_unpatched_vm")],
        )

    def test_a_node_from_another_source_is_not_matched(self) -> None:
        Config.THREAT_REGISTRY = {"vmwarevirtualmachine": "iriusrisk_threat_unpatched_vm"}
        other = ResourceNode(
            id="x", name="x", depth=2, source="Ansible", resource_type="VMwareVirtualMachine"
        )
        self.assertEqual(ThreatEngine().process([other]), [])


class TestTags(VMwareTestCase):
    """vSphere tags reach each item's node, and a dog-tag becomes its fields."""

    def tagged(self) -> MagicMock:
        session = http_session()
        session.fake.tags = {"vm-101": ["urn:tag:1", "urn:tag:2"], "host-10": ["urn:tag:3"]}
        session.fake.tag_names = {
            "urn:tag:1": ("APM12345", "urn:cat:dog"),
            "urn:tag:2": ("TRMP67890", "urn:cat:dog"),
            "urn:tag:3": ("Production", "urn:cat:env"),
        }
        session.fake.categories = {"urn:cat:dog": "dog-tag", "urn:cat:env": "environment"}
        return session

    def nodes(self, session: MagicMock) -> Dict[str, ResourceNode]:
        vcenter = connector(session)
        return {node.id: node for node in vcenter.resource_tree_from(vcenter.fetch_data())}

    def test_a_dog_tag_category_stamps_the_virtual_machine(self) -> None:
        vm = self.nodes(self.tagged())["vmware-vm-vm-101"]
        self.assertEqual(vm.extra_fields["tags"], {"dog-tag": "APM12345, TRMP67890"})
        self.assertEqual(vm.extra_fields["dog_tag_apm"], "APM12345")
        self.assertEqual(vm.extra_fields["dog_tag_trmp"], "TRMP67890")
        self.assertEqual(vm.extra_fields["instance_uuid"], "5004a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4")

    def test_other_categories_are_tags_but_no_dog_tag(self) -> None:
        host = self.nodes(self.tagged())["vmware-host-host-10"]
        self.assertEqual(host.extra_fields["tags"], {"environment": "Production"})
        self.assertNotIn("dog_tag_raw", host.extra_fields)

    def test_a_refused_tagging_privilege_keeps_the_inventory_without_tags(self) -> None:
        for status in (401, 403):
            with self.subTest(status=status):
                session = self.tagged()
                session.fake.tagging_status = status
                with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING"):
                    nodes = self.nodes(session)
                self.assertNotIn("tags", nodes["vmware-vm-vm-101"].extra_fields)

    def test_tag_details_are_read_at_once(self) -> None:
        session = self.tagged()
        # One party a tag: it passes only while all three details are being read.
        barrier = threading.Barrier(3, timeout=5)
        threads: set[int] = set()
        answer = session.fake.get

        def get(url: str, **kwargs: Any) -> FakeResponse:
            if f"{TAGGING}tag/" in url:
                threads.add(threading.get_ident())
                barrier.wait()
            return answer(url, **kwargs)

        session.get.side_effect = get
        vm = self.nodes(session)["vmware-vm-vm-101"]
        self.assertEqual(vm.extra_fields["tags"], {"dog-tag": "APM12345, TRMP67890"})
        self.assertEqual(len(threads), 3)

    def test_a_refusal_met_on_a_pooled_thread_still_keeps_the_inventory(self) -> None:
        session = self.tagged()
        answer = session.fake.get

        def get(url: str, **kwargs: Any) -> FakeResponse:
            if f"{TAGGING}tag/" in url:
                return FakeResponse(status_code=403)
            return answer(url, **kwargs)

        session.get.side_effect = get
        with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING"):
            nodes = self.nodes(session)
        self.assertNotIn("tags", nodes["vmware-vm-vm-101"].extra_fields)

    def test_a_tagging_failure_fails_the_source(self) -> None:
        session = self.tagged()
        session.fake.tag_names["urn:tag:1"] = ("APM12345", "")
        with self.assertRaisesRegex(APIError, "malformed tag"):
            connector(session).fetch_data()


class TestVirtualMachineWorkers(VMwareTestCase):
    """The workers that read virtual machines serve every host of one read."""

    HOSTS = ("host-10", "host-11", "host-12")

    def large_vcenter(self) -> MagicMock:
        routes = vcenter_routes()
        routes["host?datacenters=datacenter-1"] = [
            {**HOSTS[0], "host": host, "name": host} for host in self.HOSTS
        ]
        for host in self.HOSTS:
            vms = [
                {**VMS[0], "vm": f"vm-{host}-{n}", "name": f"{host}-{n}"}
                for n in range(vmware.MAX_VM_DETAIL_WORKERS + 2)
            ]
            routes[f"vm?hosts={host}"] = vms
            for vm in vms:
                routes[f"vm/{vm['vm']}"] = VM_DETAIL
        return http_session(routes)

    def test_one_pool_and_its_sessions_read_every_host(self) -> None:
        reader = connector(self.large_vcenter())
        workers: Set[int] = set()
        sessions: Set[int] = set()
        read = reader._vm_detail

        def recorded(vm_id: str) -> Dict[str, Any]:
            workers.add(threading.get_ident())
            sessions.add(id(reader._http_session()))
            return read(vm_id)

        with (
            patch.object(reader, "_vm_detail", side_effect=recorded),
            patch(
                "ardoq_sync.connectors.vmware.concurrent.futures.ThreadPoolExecutor",
                wraps=concurrent.futures.ThreadPoolExecutor,
            ) as pools,
            patch.object(
                reader, "_close_worker_sessions", wraps=reader._close_worker_sessions
            ) as closed,
        ):
            records = reader.fetch_data()
        machines = [r for r in records if r["kind"] == "vm"]
        self.assertEqual(len(machines), len(self.HOSTS) * (vmware.MAX_VM_DETAIL_WORKERS + 2))
        # A pool was made, and its workers' sessions closed, once for each host.
        self.assertEqual(pools.call_count, 1)
        self.assertLessEqual(len(workers), vmware.MAX_VM_DETAIL_WORKERS)
        self.assertLessEqual(len(sessions), vmware.MAX_VM_DETAIL_WORKERS)
        self.assertNotIn(threading.get_ident(), workers)
        closed.assert_called_once_with()
        self.assertIsNone(reader._detail_pool)

    def test_a_failed_read_still_stops_the_workers_and_closes_their_sessions(self) -> None:
        session = self.large_vcenter()
        reader = connector(session)
        with (
            patch.object(reader, "_vm_detail", side_effect=APIError("down")),
            patch.object(
                reader, "_close_worker_sessions", wraps=reader._close_worker_sessions
            ) as closed,
            self.assertRaises(APIError),
        ):
            reader.fetch_data()
        closed.assert_called_once_with()
        self.assertIsNone(reader._detail_pool)
        self.assertEqual(reader._sessions._by_thread, {})

    def test_a_small_host_is_read_without_workers(self) -> None:
        reader = connector(http_session())
        with patch("ardoq_sync.connectors.vmware.concurrent.futures.ThreadPoolExecutor") as pools:
            reader.fetch_data()
        pools.assert_not_called()


class TestWorkerSessions(ConfigSandbox):
    """Pooled workers read through sessions configured like the connector's own."""

    def worker_session(self, connector: Any) -> requests.Session:
        import threading

        found: List[requests.Session] = []
        thread = threading.Thread(target=lambda: found.append(connector._http_session()))
        thread.start()
        thread.join(timeout=5)
        return found[0]

    def test_a_worker_keeps_the_tls_proxy_and_header_settings(self) -> None:
        from ardoq_sync.connectors.github import GitHubConnector
        from ardoq_sync.utils.security import BoundedSession, create_session_with_retries

        def configured() -> requests.Session:
            own = create_session_with_retries(max_response_bytes=1024)
            self.addCleanup(own.close)
            own.headers["X-Key"] = "k"
            own.verify = "/etc/ssl/corporate-ca.pem"
            own.cert = "/etc/ssl/client.pem"
            own.proxies = {"https": "https://proxy.example.com:8443"}
            return own

        first, second = configured(), configured()
        connectors: List[Any] = [
            VMwareConnector(first, "https://vcenter.example.com", token="t"),
            GitHubConnector(second, "acme"),
        ]
        for connector, own in zip(connectors, (first, second), strict=True):
            with self.subTest(connector=type(connector).__name__):
                self.assertIs(connector._http_session(), own)
                worker = self.worker_session(connector)
                self.assertIsNot(worker, own)
                self.assertEqual(worker.verify, "/etc/ssl/corporate-ca.pem")
                self.assertEqual(worker.cert, "/etc/ssl/client.pem")
                self.assertEqual(worker.proxies, own.proxies)
                self.assertEqual(worker.headers["X-Key"], "k")
                self.assertEqual(worker.max_redirects, 0)
                assert isinstance(worker, BoundedSession)
                self.assertEqual(worker.max_response_bytes, 1024)
                self.assertNotIn("http://", worker.adapters)
                connector._close_worker_sessions()
                self.assertEqual(connector._sessions._by_thread, {})
                with patch.object(own, "close") as close:
                    connector._close_worker_sessions()
                close.assert_not_called()
