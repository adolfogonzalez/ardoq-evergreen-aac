"""vCenter's platform properties through its Virtual Infrastructure JSON API, and
vCenter objects as resources that code manages (ADR 0053).

No vCenter was available: every answer here is built from VMware's published
API reference and the type definitions of its Python bindings, not recorded
from a live system. ``FakePropertyCollector`` and the answers beside it are to
be replaced by an answer captured from a vCenter once one can be reached.
"""

import json
import logging
import unittest
from dataclasses import asdict
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple
from unittest.mock import DEFAULT, MagicMock, patch

import requests
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse, every_gated_flag_on, make_node
from requests.adapters import BaseAdapter
from test_connector_vmware import (
    BASE_URL,
    VM_DETAIL,
    VMwareTestCase,
    connector,
    http_session,
    vcenter_routes,
)
from test_kubernetes_links import cluster as kubernetes_cluster
from test_kubernetes_links import inventory as kubernetes_inventory
from test_kubernetes_links import own_fields as kubernetes_fields
from test_manager import TreeStub, bare_manager

from ardoq_sync.architecture.ardoq_blueprint import (
    build_blueprint,
    render_guide,
    requirement_for,
)
from ardoq_sync.architecture.ardoq_use_cases import expected_report_names
from ardoq_sync.architecture.drift import resource_keys
from ardoq_sync.architecture.scorecard import packaged_rule_book
from ardoq_sync.azure_migrate_fields import (
    PRODUCT_AZURE_MIGRATE,
    PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
    SHARED_PLATFORM_FIELDS,
)
from ardoq_sync.connectors import vmware_properties
from ardoq_sync.connectors.terraform_state import VSPHERE_TYPES, cloud_identities, provider_of
from ardoq_sync.connectors.vmware_properties import (
    CONTINUE_PATH,
    FIRMWARE,
    KEY_ID,
    MAINTENANCE,
    PRODUCT_BUILD,
    PRODUCT_VERSION,
    PROPERTY_PATHS,
    RETRIEVE_PATH,
    SECURE_BOOT,
    TPM_PRESENT,
    VSAN_ENABLED,
    ObjectProperties,
    PropertyValue,
    VSpherePropertyReader,
    stamp_properties,
)
from ardoq_sync.declared_sources import enrichments
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY, PRODUCT_ATTRIBUTES
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.ardoq_readiness import PRODUCT_FLAGS, products_switched_on
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.kubernetes_links import NOT_IN_INVENTORY, cloud_link_plans, stamp_cloud_footing
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.runtime_resources import RuntimeResourceIndex
from ardoq_sync.sync.terraform_links import (
    MANAGED,
    NOT_MANAGED,
    ManagedByCode,
    managed_link_plans,
    stamp_cloud_links,
    stamp_managed_by_code,
)
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_TERRAFORM_STATE_LINKS,
    FF_FEATURE_VMWARE_AZURE_MIGRATE,
    FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
)
from ardoq_sync.utils.security import PerThreadSession, PostRetry
from ardoq_sync.vmware_property_fields import (
    ABSENT,
    BEHIND,
    DISABLED,
    ENABLED,
    ENCRYPTED,
    IN_MAINTENANCE,
    IN_SERVICE,
    NEWEST,
    NOT_ENCRYPTED,
    NOT_REPORTED,
    PRESENT,
    PRODUCT_VMWARE_PLATFORM,
    VMWARE_COVERAGE_FIELDS,
    VMWARE_PLATFORM_BROADCASTS,
    VMWARE_PLATFORM_NAME,
    VMWARE_PROPERTY_ATTRIBUTES,
    VMWARE_PROPERTY_FIELD_TYPES,
    VMWARE_PROPERTY_FIELDS,
    VMWARE_SECURITY_WIDGETS,
    VMWARE_UPKEEP_WIDGETS,
)

BIOS_UUID = "4210A1B2-C3D4-E5F6-A7B8-C9D0E1F2A3B4"
KEY = {"_typeName": "CryptoKeyId", "keyId": "key-held-by-the-provider", "providerId": {"id": "kms"}}


def boxed(type_name: str, value: object) -> Dict[str, object]:
    """A simple value where any type may stand, as the API reference writes it."""
    return {"_typeName": type_name, "_value": value}


def content(
    object_type: str,
    item: str,
    values: Mapping[str, object],
    missing: Optional[List[str]] = None,
) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "_typeName": "ObjectContent",
        "obj": {"_typeName": "ManagedObjectReference", "type": object_type, "value": item},
        "propSet": [
            {"_typeName": "DynamicProperty", "name": name, "val": value}
            for name, value in values.items()
        ],
    }
    if missing:
        entry["missingSet"] = [
            {"_typeName": "MissingProperty", "path": path, "fault": {"fault": {}}}
            for path in missing
        ]
    return entry


VM_ANSWER = content(
    "VirtualMachine",
    "vm-101",
    {
        "config.firmware": boxed("string", "efi"),
        SECURE_BOOT: boxed("boolean", True),
        TPM_PRESENT: boxed("boolean", True),
        KEY_ID: KEY,
    },
)
HOST_ANSWERS = [
    content(
        "HostSystem",
        "host-10",
        {
            MAINTENANCE: boxed("boolean", False),
            PRODUCT_VERSION: boxed("string", "8.0.3"),
            PRODUCT_BUILD: boxed("string", "24022510"),
            VSAN_ENABLED: boxed("boolean", True),
        },
    ),
    content(
        "HostSystem",
        "host-11",
        {
            MAINTENANCE: boxed("boolean", True),
            PRODUCT_VERSION: boxed("string", "8.0.2"),
            PRODUCT_BUILD: boxed("string", "22380479"),
        },
    ),
]


def result(*objects: Dict[str, Any], token: Optional[str] = None) -> Dict[str, Any]:
    answer: Dict[str, Any] = {"_typeName": "RetrieveResult", "objects": list(objects)}
    if token is not None:
        answer["token"] = token
    return answer


class FakePropertyCollector:
    """Answers the property collector's requests: the objects of ``answers`` a
    request names, or ``status`` when it is not 200."""

    def __init__(self, *answers: Dict[str, Any]) -> None:
        self.answers = {entry["obj"]["value"]: entry for entry in answers}
        self.status = 200
        self.requests: List[Dict[str, Any]] = []
        self.urls: List[str] = []
        # The session a request comes through, and its headers at each request.
        self.session: Optional[MagicMock] = None
        self.headers: List[Dict[str, str]] = []

    def post(self, url: str, *args: Any, **kwargs: Any) -> Any:
        if "/sdk/vim25/" not in url:
            return DEFAULT
        self.urls.append(url)
        if self.session is not None:
            self.headers.append(dict(self.session.headers))
        body: Dict[str, Any] = kwargs.get("json") or {}
        self.requests.append(body)
        if self.status != 200:
            return FakeResponse(status_code=self.status)
        named = [spec["obj"]["value"] for spec in body["specSet"][0]["objectSet"]]
        return FakeResponse(
            payload=result(*(self.answers[item] for item in named if item in self.answers))
        )


def reader_over(session: MagicMock) -> VSpherePropertyReader:
    sessions = PerThreadSession(session, PostRetry.IDEMPOTENT)
    return VSpherePropertyReader(sessions, BASE_URL + "/", 30)


def collector_session(collector: FakePropertyCollector) -> MagicMock:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.post.side_effect = collector.post
    return session


class RecordingAdapter(BaseAdapter):
    """Stands where the network is: keeps each request as it would be sent and
    answers every one with ``payload``."""

    def __init__(self, payload: object) -> None:
        super().__init__()
        self.payload = payload
        self.sent: List[requests.PreparedRequest] = []

    def send(self, request: requests.PreparedRequest, *args: Any, **kwargs: Any) -> Any:
        self.sent.append(request)
        response = FakeResponse(payload=self.payload)
        response.request = request
        response.url = request.url or ""
        return response

    def close(self) -> None:
        return None


def not_json() -> requests.Response:
    response = requests.Response()
    response.status_code = 200
    response._content = b"<html>login</html>"  # pyright: ignore[reportPrivateUsage]
    return response


class TestReader(unittest.TestCase):
    def test_only_the_named_properties_of_the_listed_objects_are_asked_for(self) -> None:
        collector = FakePropertyCollector(VM_ANSWER, *HOST_ANSWERS)
        read = reader_over(collector_session(collector)).read(
            [("vm", "vm-101"), ("host", "host-11"), ("host", "host-10"), ("network", "network-30")]
        )
        self.assertEqual(sorted(read), [("host", "host-10"), ("host", "host-11"), ("vm", "vm-101")])
        self.assertEqual(collector.urls, [BASE_URL + RETRIEVE_PATH] * 2)
        self.assertTrue(RETRIEVE_PATH.startswith("/sdk/vim25/8.0.1.0/PropertyCollector/"))
        hosts, vms = collector.requests
        spec = hosts["specSet"][0]
        self.assertEqual(
            spec["propSet"],
            [
                {
                    "_typeName": "PropertySpec",
                    "type": "HostSystem",
                    "all": False,
                    "pathSet": list(PROPERTY_PATHS["host"][1]),
                }
            ],
        )
        self.assertEqual(
            [entry["obj"] for entry in spec["objectSet"]],
            [
                {"_typeName": "ManagedObjectReference", "type": "HostSystem", "value": item}
                for item in ("host-10", "host-11")
            ],
        )
        self.assertTrue(spec["reportMissingObjectsInResults"])
        self.assertEqual(vms["specSet"][0]["propSet"][0]["type"], "VirtualMachine")
        vm = read[("vm", "vm-101")]
        self.assertIs(vm.values[SECURE_BOOT], True)
        self.assertEqual(vm.values["config.firmware"], "efi")
        self.assertEqual(vm.missing, frozenset())

    def test_the_request_as_sent_carries_the_sessions_token_and_names_the_objects(self) -> None:
        session = requests.Session()
        session.headers["vmware-api-session-id"] = "token-of-the-inventory-session"
        adapter = RecordingAdapter(result(VM_ANSWER))
        session.mount("https://", adapter)
        read = VSpherePropertyReader(
            PerThreadSession(session, PostRetry.IDEMPOTENT), BASE_URL, 30
        ).read([("vm", "vm-101")])
        self.assertEqual(sorted(read), [("vm", "vm-101")])
        (sent,) = adapter.sent
        self.assertEqual(sent.method, "POST")
        self.assertEqual(sent.url, BASE_URL + RETRIEVE_PATH)
        self.assertEqual(sent.headers["vmware-api-session-id"], "token-of-the-inventory-session")
        self.assertEqual(sent.headers["Content-Type"], "application/json")
        body: Dict[str, Any] = json.loads(sent.body if isinstance(sent.body, (str, bytes)) else b"")
        self.assertEqual(
            [entry["obj"]["value"] for entry in body["specSet"][0]["objectSet"]], ["vm-101"]
        )

    def test_only_that_a_key_is_named_is_kept_of_it(self) -> None:
        read = reader_over(collector_session(FakePropertyCollector(VM_ANSWER))).read(
            [("vm", "vm-101")]
        )
        self.assertIs(read[("vm", "vm-101")].values[KEY_ID], True)
        self.assertNotIn("key-held-by-the-provider", repr(read))
        self.assertNotIn("kms", repr(read))

    def test_a_value_of_another_type_is_named_as_missing_and_never_kept(self) -> None:
        odd: Dict[str, object] = {
            SECURE_BOOT: "yes",
            TPM_PRESENT: 1,
            KEY_ID: "",
            FIRMWARE: ["efi"],
        }
        keys: List[object] = [{}, False, 0, "", []]
        for key in keys:
            with self.subTest(key=key):
                answer = content("VirtualMachine", "vm-101", {**odd, KEY_ID: key})
                read = reader_over(collector_session(FakePropertyCollector(answer))).read(
                    [("vm", "vm-101")]
                )
                vm = read[("vm", "vm-101")]
                self.assertEqual(vm.values, {})
                self.assertEqual(vm.missing, frozenset(odd))
        # A property returned as null is unset, as one left out is.
        unset = content("VirtualMachine", "vm-101", {KEY_ID: None, SECURE_BOOT: None})
        read = reader_over(collector_session(FakePropertyCollector(unset))).read([("vm", "vm-101")])
        self.assertEqual(read[("vm", "vm-101")], ObjectProperties({}, frozenset()))

    def test_an_answer_of_any_shape_never_raises(self) -> None:
        reference = {"type": "VirtualMachine", "value": "vm-101"}
        shapes: List[object] = [
            {"objects": [{"obj": {"type": "VirtualMachine", "value": ["vm-101"]}}]},
            {"objects": [{"obj": {"type": "VirtualMachine", "value": {"id": "vm-101"}}}]},
            {"objects": [{"obj": {"type": ["VirtualMachine"], "value": "vm-101"}}]},
            {"objects": [{"obj": reference, "propSet": [{"name": ["x"], "val": 1}]}]},
            {"objects": [{"obj": reference, "propSet": [{"name": {"a": 1}, "val": 1}, 7, None]}]},
            {"objects": [{"obj": reference, "propSet": "text"}]},
            {"objects": [{"obj": reference, "missingSet": [{"path": {"a": 1}}, {"path": ["p"]}]}]},
            {"objects": [{"obj": reference, "missingSet": [3, "text", None]}]},
            {"objects": [{"obj": reference}], "token": {"next": 1}},
            {"objects": [{"obj": reference}], "token": ["again"]},
            {"objects": [None]},
            {"objects": [[reference]]},
            "text",
            17,
            True,
            [[]],
        ]
        for shape in shapes:
            with self.subTest(shape=repr(shape)[:70]):
                session = MagicMock(spec=requests.Session)
                session.headers = {}
                session.post.return_value = FakeResponse(payload=shape)
                with self.assertNoLogs("ardoq_sync.connectors.vmware_properties", "ERROR"):
                    read = reader_over(session).read([("vm", "vm-101"), ("vm", "")])
                vm = record("vm", "vm-101")
                stamp_properties([vm], read)
                self.assertEqual(
                    (vm["vmware_secure_boot"], vm["vmware_virtual_tpm"], vm["vmware_encryption"]),
                    (NOT_REPORTED, NOT_REPORTED, NOT_REPORTED),
                )

    def test_an_answer_nested_past_reading_never_raises(self) -> None:
        # A 200 answer whose body the parser cannot follow to its depth.
        deep = requests.Response()
        deep.status_code = 200
        deep._content = b'{"objects":' + b"[" * 200_000 + b"]" * 200_000 + b"}"
        with self.assertRaises(RecursionError):
            deep.json()
        session = MagicMock(spec=requests.Session)
        session.headers = {}
        session.post.return_value = deep
        with self.assertLogs("ardoq_sync.connectors.vmware_properties", "WARNING") as logged:
            read = reader_over(session).read([("vm", "vm-101"), ("host", "host-10")])
        self.assertEqual(read, {})
        self.assertEqual(len(logged.records), 1)
        self.assertEqual(session.post.call_count, 1)
        vm = record("vm", "vm-101")
        stamp_properties([vm], read)
        self.assertEqual(vm["vmware_secure_boot"], NOT_REPORTED)

    def test_objects_are_asked_for_a_fixed_number_to_a_request(self) -> None:
        collector = FakePropertyCollector()
        count = vmware_properties.OBJECTS_PER_REQUEST * 2 + 1
        read = reader_over(collector_session(collector)).read(
            ("vm", f"vm-{number}") for number in range(count)
        )
        self.assertEqual(read, {})
        sizes = [len(body["specSet"][0]["objectSet"]) for body in collector.requests]
        self.assertEqual(sizes, [vmware_properties.OBJECTS_PER_REQUEST] * 2 + [1])

    def test_an_answer_in_parts_is_followed_to_its_end(self) -> None:
        session = MagicMock(spec=requests.Session)
        session.headers = {}
        session.post.side_effect = [
            FakeResponse(payload=result(HOST_ANSWERS[0], token="1")),
            FakeResponse(payload=result(HOST_ANSWERS[1])),
        ]
        read = reader_over(session).read([("host", "host-10"), ("host", "host-11")])
        self.assertEqual(len(read), 2)
        second = session.post.call_args_list[1]
        self.assertEqual(second.args[0], BASE_URL + CONTINUE_PATH)
        self.assertEqual(second.kwargs["json"], {"token": "1"})

    def test_an_answer_that_never_ends_stops_the_reading(self) -> None:
        session = MagicMock(spec=requests.Session)
        session.headers = {}
        session.post.return_value = FakeResponse(payload=result(token="again"))
        with self.assertLogs("ardoq_sync.connectors.vmware_properties", "WARNING"):
            self.assertEqual(reader_over(session).read([("host", "host-10")]), {})
        self.assertEqual(session.post.call_count, vmware_properties.MAX_PARTS_PER_REQUEST + 1)

    def test_a_property_vcenter_could_not_return_is_named_as_missing(self) -> None:
        answer = content("VirtualMachine", "vm-101", {TPM_PRESENT: True}, [KEY_ID, "other"])
        read = reader_over(collector_session(FakePropertyCollector(answer))).read(
            [("vm", "vm-101")]
        )
        vm = read[("vm", "vm-101")]
        # A value written plainly, not as an object naming its type, is read too.
        self.assertIs(vm.values[TPM_PRESENT], True)
        self.assertEqual(vm.missing, frozenset({KEY_ID}))

    def test_objects_and_properties_not_asked_for_are_ignored(self) -> None:
        stray = content("VirtualMachine", "vm-999", {SECURE_BOOT: True})
        other_type = content("HostSystem", "vm-101", {SECURE_BOOT: True})
        extra = content("VirtualMachine", "vm-101", {"config.annotation": "secret note"})
        session = MagicMock(spec=requests.Session)
        session.headers = {}
        session.post.return_value = FakeResponse(payload=result(stray, other_type, extra))
        read = reader_over(session).read([("vm", "vm-101")])
        self.assertEqual(read, {("vm", "vm-101"): ObjectProperties({}, frozenset())})

    def test_no_answer_and_an_empty_answer_are_no_objects(self) -> None:
        for response in (FakeResponse(status_code=204), FakeResponse(payload=result())):
            with self.subTest(status=response.status_code):
                session = MagicMock(spec=requests.Session)
                session.headers = {}
                session.post.return_value = response
                self.assertEqual(reader_over(session).read([("vm", "vm-101")]), {})

    def test_a_vcenter_that_does_not_serve_the_api_stops_the_reading_with_a_warning(self) -> None:
        answers: List[Any] = [
            FakeResponse(status_code=404),
            FakeResponse(status_code=403),
            FakeResponse(status_code=500),
            requests.ConnectionError("refused by https://vcenter.example.com"),
            not_json(),
            FakeResponse(payload=["not", "a", "result"]),
            FakeResponse(payload={"objects": "none"}),
            FakeResponse(payload={"objects": ["text"]}),
            FakeResponse(payload={"objects": [{"obj": "vm-101"}]}),
        ]
        for answer in answers:
            with self.subTest(answer=repr(answer)[:60]):
                session = MagicMock(spec=requests.Session)
                session.headers = {}
                session.post.side_effect = [answer]
                with self.assertLogs("ardoq_sync.connectors.vmware_properties", "WARNING"):
                    read = reader_over(session).read([("host", "host-10"), ("vm", "vm-101")])
                self.assertEqual(read, {})
                # The first failure ends the reading: the next kind is not asked for.
                self.assertEqual(session.post.call_count, 1)

    def test_what_was_read_before_a_failure_is_kept(self) -> None:
        session = MagicMock(spec=requests.Session)
        session.headers = {}
        session.post.side_effect = [
            FakeResponse(payload=result(*HOST_ANSWERS)),
            FakeResponse(status_code=403),
        ]
        with self.assertLogs("ardoq_sync.connectors.vmware_properties", "WARNING"):
            read = reader_over(session).read(
                [("host", "host-10"), ("host", "host-11"), ("vm", "vm-101")]
            )
        self.assertEqual(sorted(read), [("host", "host-10"), ("host", "host-11")])


def record(kind: str, item: str, **fields: Any) -> Dict[str, Any]:
    return {"kind": kind, "id": item, "name": item, **fields}


def properties(values: Mapping[str, PropertyValue], *missing: str) -> ObjectProperties:
    return ObjectProperties(dict(values), frozenset(missing))


class TestStamping(unittest.TestCase):
    def test_a_virtual_machine_says_its_secure_boot_tpm_and_encryption(self) -> None:
        efi = {FIRMWARE: "efi"}
        cases = (
            (
                properties({**efi, SECURE_BOOT: True, TPM_PRESENT: True, KEY_ID: True}),
                (ENABLED, PRESENT, ENCRYPTED),
            ),
            # vCenter returned the configuration and left the optional properties unset.
            (properties({FIRMWARE: "bios"}), (DISABLED, ABSENT, NOT_ENCRYPTED)),
            (
                properties({**efi, SECURE_BOOT: False, TPM_PRESENT: False}),
                (DISABLED, ABSENT, NOT_ENCRYPTED),
            ),
            # Each property vCenter could not return is unknown on its own.
            (
                properties({**efi, TPM_PRESENT: True}, SECURE_BOOT, KEY_ID),
                (NOT_REPORTED, PRESENT, NOT_REPORTED),
            ),
            (
                properties(efi, SECURE_BOOT, TPM_PRESENT, KEY_ID),
                (NOT_REPORTED, NOT_REPORTED, NOT_REPORTED),
            ),
            (None, (NOT_REPORTED, NOT_REPORTED, NOT_REPORTED)),
        )
        for read, said in cases:
            with self.subTest(read=read):
                vm = record("vm", "vm-101")
                stamp_properties([vm], {} if read is None else {("vm", "vm-101"): read})
                self.assertEqual(
                    (vm["vmware_secure_boot"], vm["vmware_virtual_tpm"], vm["vmware_encryption"]),
                    said,
                )

    def test_a_machine_whose_configuration_did_not_come_back_reports_nothing(self) -> None:
        # An orphaned or inaccessible machine, or an encrypted one whose key is
        # unavailable: vCenter answers for it without its configuration. Unset
        # then says nothing, and must not read as off.
        unreachable = (
            properties({}),
            properties({TPM_PRESENT: False}),
            properties({SECURE_BOOT: False, TPM_PRESENT: False}),
            properties({FIRMWARE: "  "}),
            properties({}, FIRMWARE),
        )
        for read in unreachable:
            with self.subTest(read=read):
                vm = record("vm", "vm-101")
                stamp_properties([vm], {("vm", "vm-101"): read})
                self.assertEqual(
                    (vm["vmware_secure_boot"], vm["vmware_virtual_tpm"], vm["vmware_encryption"]),
                    (NOT_REPORTED, NOT_REPORTED, NOT_REPORTED),
                )
                self.assertNotIn("vmware_firmware", vm)

    def test_the_key_of_an_encrypted_machine_is_not_kept(self) -> None:
        answer = content("VirtualMachine", "vm-101", {FIRMWARE: " efi ", KEY_ID: KEY})
        read = reader_over(collector_session(FakePropertyCollector(answer))).read(
            [("vm", "vm-101")]
        )
        vm = record("vm", "vm-101")
        stamp_properties([vm], read)
        self.assertEqual(vm["vmware_firmware"], "efi")
        self.assertEqual(vm["vmware_encryption"], ENCRYPTED)
        self.assertNotIn("key-held-by-the-provider", repr(vm))
        self.assertNotIn("kms", repr(vm))

    def test_a_host_says_its_maintenance_mode_version_and_vsan(self) -> None:
        hosts = [
            record("host", "host-10", cluster="domain-c8"),
            record("host", "host-11", cluster="domain-c8"),
            record("host", "host-12", cluster="domain-c9"),
            record("host", "host-13"),
            record("host", "host-14", cluster="domain-c10"),
            record("host", "host-15", cluster="domain-c12"),
            record("host", "host-16", cluster="domain-c12"),
        ]
        clusters = [
            record("cluster", name)
            for name in ("domain-c8", "domain-c9", "domain-c10", "domain-c12")
        ]
        empty = record("cluster", "domain-c11")
        read = {
            ("host", "host-10"): properties(
                {
                    MAINTENANCE: False,
                    PRODUCT_VERSION: "8.0.3",
                    PRODUCT_BUILD: "24022510",
                    VSAN_ENABLED: False,
                }
            ),
            ("host", "host-11"): properties(
                {MAINTENANCE: True, PRODUCT_VERSION: "8.0.2", VSAN_ENABLED: True}
            ),
            ("host", "host-12"): properties({PRODUCT_VERSION: "8.0.3"}, VSAN_ENABLED),
            # A disconnected host: vCenter answers without its configuration.
            ("host", "host-14"): properties({MAINTENANCE: False, PRODUCT_VERSION: "8.0.3"}),
            ("host", "host-15"): properties(
                {MAINTENANCE: False, PRODUCT_VERSION: "8.0.3", VSAN_ENABLED: False}
            ),
            ("host", "host-16"): properties(
                {MAINTENANCE: False, PRODUCT_VERSION: "8.0.3", VSAN_ENABLED: False}
            ),
        }
        stamp_properties([*hosts, *clusters, empty], read)
        first, second, third, fourth, fifth, sixth, _ = hosts
        self.assertEqual(first["vmware_maintenance_mode"], IN_SERVICE)
        self.assertEqual(first["vmware_esxi_version"], "8.0.3")
        self.assertEqual(first["vmware_esxi_build"], "24022510")
        self.assertEqual(first["vmware_vsan"], DISABLED)
        self.assertEqual(second["vmware_maintenance_mode"], IN_MAINTENANCE)
        self.assertEqual(second["vmware_vsan"], ENABLED)
        self.assertEqual(second["vmware_esxi_version_status"], BEHIND)
        self.assertNotIn("vmware_esxi_build", second)
        # A host vCenter answered for without the property every host has.
        self.assertEqual(third["vmware_maintenance_mode"], NOT_REPORTED)
        self.assertEqual(third["vmware_vsan"], NOT_REPORTED)
        self.assertEqual(fourth["vmware_maintenance_mode"], NOT_REPORTED)
        self.assertEqual(fourth["vmware_vsan"], NOT_REPORTED)
        self.assertEqual(fourth["vmware_esxi_version_status"], NOT_REPORTED)
        # Its vSAN setting did not come back: unknown, never off.
        self.assertEqual(fifth["vmware_maintenance_mode"], IN_SERVICE)
        self.assertEqual(fifth["vmware_vsan"], NOT_REPORTED)
        self.assertEqual(sixth["vmware_vsan"], DISABLED)
        # A cluster uses vSAN when a host of it does, and does not only when every
        # host of it said so; a cluster without a host says nothing.
        self.assertEqual(
            [cluster["vmware_vsan"] for cluster in (*clusters, empty)],
            [ENABLED, NOT_REPORTED, NOT_REPORTED, DISABLED, NOT_REPORTED],
        )

    def test_a_host_is_newest_only_when_every_hosts_version_was_read(self) -> None:
        def hosts() -> List[Dict[str, Any]]:
            return [record("host", f"host-{number}") for number in (10, 11, 12)]

        whole = {
            ("host", "host-10"): properties({PRODUCT_VERSION: "8.0.3", PRODUCT_BUILD: "24022510"}),
            ("host", "host-11"): properties({PRODUCT_VERSION: "8.0.2", PRODUCT_BUILD: "23305546"}),
            ("host", "host-12"): properties({PRODUCT_VERSION: "8.0.3", PRODUCT_BUILD: "24022510"}),
        }
        read_whole = hosts()
        stamp_properties(read_whole, whole)
        self.assertEqual(
            [host["vmware_esxi_version_status"] for host in read_whole], [NEWEST, BEHIND, NEWEST]
        )
        # The third host was not read, or its version is not numbers and dots: a
        # newer version may be there, so none is called newest. Behind still holds.
        for third in (None, properties({PRODUCT_VERSION: "8.0 Update 3"})):
            with self.subTest(third=third):
                partial = {key: value for key, value in whole.items() if key[1] != "host-12"}
                if third is not None:
                    partial[("host", "host-12")] = third
                read_partly = hosts()
                stamp_properties(read_partly, partial)
                self.assertEqual(
                    [host["vmware_esxi_version_status"] for host in read_partly],
                    [NOT_REPORTED, BEHIND, NOT_REPORTED],
                )
        if third is not None:
            self.assertEqual(read_partly[2]["vmware_esxi_version"], "8.0 Update 3")

    def test_a_version_of_digits_that_are_not_ascii_is_compared_with_nothing(self) -> None:
        # ``str.isdigit`` takes a superscript two for a digit; ``int`` does not.
        for version in ("8.0.\u00b2", "8.\u0663.1", "8..1", ".", "8.0.1234567", ""):
            with self.subTest(version=ascii(version)):
                host = record("host", "host-10")
                stamp_properties(
                    [host], {("host", "host-10"): properties({PRODUCT_VERSION: version})}
                )
                self.assertEqual(host["vmware_esxi_version_status"], NOT_REPORTED)

    def test_no_host_with_a_version_compares_none(self) -> None:
        host = record("host", "host-10")
        stamp_properties([host], {})
        self.assertEqual(host["vmware_esxi_version_status"], NOT_REPORTED)
        self.assertNotIn("vmware_esxi_version", host)

    def test_a_datastore_says_whether_it_is_vsan_from_its_type(self) -> None:
        stores = [
            record("datastore", "datastore-1", datastore_type="VSAN"),
            record("datastore", "datastore-2", datastore_type="VMFS"),
            record("datastore", "datastore-3", datastore_type=" vsan "),
        ]
        network = record("network", "network-30")
        stamp_properties([*stores, network], {})
        self.assertEqual([store["vmware_vsan"] for store in stores], [ENABLED, DISABLED, ENABLED])
        self.assertEqual(network, record("network", "network-30"))

    def test_a_datastore_without_its_type_says_nothing_of_vsan(self) -> None:
        for unread in (None, "", "   ", 7, ["VSAN"]):
            with self.subTest(datastore_type=unread):
                store = record("datastore", "datastore-9", datastore_type=unread)
                stamp_properties([store], {})
                self.assertEqual(store["vmware_vsan"], NOT_REPORTED)
        untyped = record("datastore", "datastore-9")
        stamp_properties([untyped], {})
        self.assertEqual(untyped["vmware_vsan"], NOT_REPORTED)

    def test_hosts_of_one_version_are_told_apart_by_their_build(self) -> None:
        def stamped(*builds: Optional[str]) -> List[str]:
            hosts = [record("host", f"host-{number}") for number in range(len(builds))]
            read = {
                ("host", f"host-{number}"): properties(
                    {PRODUCT_VERSION: "8.0.3", **({PRODUCT_BUILD: build} if build else {})}
                )
                for number, build in enumerate(builds)
            }
            stamp_properties(hosts, read)
            return [host["vmware_esxi_version_status"] for host in hosts]

        self.assertEqual(stamped("24022510", "24674464"), [BEHIND, NEWEST])
        # Compared as numbers, not as text.
        self.assertEqual(stamped("9999999", "24674464"), [BEHIND, NEWEST])
        self.assertEqual(stamped("24674464", "24674464"), [NEWEST, NEWEST])
        # A build that was not read, or is no number, may be the newer one.
        for unread in (None, "24674464a", "\u00b2", "1" * 13):
            with self.subTest(build=unread):
                self.assertEqual(stamped("24022510", unread), [NOT_REPORTED, NOT_REPORTED])

    def test_a_host_on_an_older_version_is_behind_whatever_the_builds(self) -> None:
        hosts = [record("host", "host-10"), record("host", "host-11")]
        read = {
            ("host", "host-10"): properties({PRODUCT_VERSION: "8.0.2", PRODUCT_BUILD: "99999999"}),
            ("host", "host-11"): properties({PRODUCT_VERSION: "8.0.3"}),
        }
        stamp_properties(hosts, read)
        self.assertEqual(
            [host["vmware_esxi_version_status"] for host in hosts], [BEHIND, NOT_REPORTED]
        )

    def test_every_field_is_published_and_typed(self) -> None:
        self.assertEqual(set(VMWARE_PROPERTY_FIELDS), set(VMWARE_PROPERTY_ATTRIBUTES))
        self.assertLessEqual(set(VMWARE_PROPERTY_FIELD_TYPES), set(VMWARE_PROPERTY_FIELDS.values()))
        self.assertEqual(len(set(VMWARE_PROPERTY_FIELDS.values())), len(VMWARE_PROPERTY_FIELDS))


class TestConnector(VMwareTestCase):
    def nodes(self, session: MagicMock, **flags: bool) -> Dict[str, ResourceNode]:
        vcenter = connector(session, flags=FakeFlags(**flags))
        return {node.id: node for node in vcenter.resource_tree_from(vcenter.fetch_data())}

    def with_collector(
        self, collector: FakePropertyCollector, routes: Optional[Dict[str, Any]] = None
    ) -> MagicMock:
        session = http_session(routes) if routes is not None else http_session()
        collector.session = session
        tagging = session.post.side_effect

        def post(url: str, *args: Any, **kwargs: Any) -> Any:
            if "/sdk/vim25/" in url:
                return collector.post(url, *args, **kwargs)
            return tagging(url, *args, **kwargs)

        session.post.side_effect = post
        return session

    def test_off_nothing_is_asked_for_and_nothing_is_said(self) -> None:
        collector = FakePropertyCollector(VM_ANSWER, *HOST_ANSWERS)
        nodes = self.nodes(self.with_collector(collector))
        self.assertEqual(collector.requests, [])
        for node in nodes.values():
            self.assertFalse(set(node.extra_fields) & set(VMWARE_PROPERTY_ATTRIBUTES))
            self.assertNotIn("bios_uuid", node.extra_fields)

    def test_on_each_node_carries_what_vcenter_said(self) -> None:
        collector = FakePropertyCollector(VM_ANSWER, *HOST_ANSWERS)
        session = self.with_collector(collector)
        nodes = self.nodes(session, **{FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: True})
        self.assertEqual(len(collector.requests), 2)
        vm = nodes["vmware-vm-vm-101"].extra_fields
        self.assertEqual(vm["vmware_secure_boot"], ENABLED)
        self.assertEqual(vm["vmware_virtual_tpm"], PRESENT)
        self.assertEqual(vm["vmware_encryption"], ENCRYPTED)
        self.assertEqual(vm["vmware_firmware"], "efi")
        self.assertNotIn("key-held-by-the-provider", repr(nodes))
        host = nodes["vmware-host-host-10"].extra_fields
        self.assertEqual(host["vmware_maintenance_mode"], IN_SERVICE)
        self.assertEqual(host["vmware_esxi_version_status"], NEWEST)
        self.assertEqual(host["vmware_vsan"], ENABLED)
        self.assertEqual(
            nodes["vmware-host-host-11"].extra_fields["vmware_maintenance_mode"], IN_MAINTENANCE
        )
        self.assertEqual(nodes["vmware-cluster-domain-c8"].extra_fields["vmware_vsan"], ENABLED)
        self.assertEqual(
            nodes["vmware-datastore-datastore-20"].extra_fields["vmware_vsan"], DISABLED
        )
        untouched = (nodes["vmware-dc-datacenter-1"], nodes["vmware-network-network-30"])
        for node in untouched:
            self.assertFalse(set(node.extra_fields) & set(VMWARE_PROPERTY_ATTRIBUTES))
        # Each property request went through the inventory's session while it
        # held that session's token.
        self.assertEqual(
            [headers.get("vmware-api-session-id") for headers in collector.headers],
            ["configured-token"] * 2,
        )

    def test_off_the_tree_is_the_tree_without_the_feature(self) -> None:
        def tree(**flags: bool) -> List[Dict[str, Any]]:
            collector = FakePropertyCollector(VM_ANSWER, *HOST_ANSWERS)
            nodes = self.nodes(self.with_collector(collector), **flags)
            return [asdict(nodes[key]) for key in sorted(nodes)]

        off = tree()
        on = tree(**{FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: True})
        self.assertNotEqual(on, off)
        # With the flag on the tree differs by the platform fields and nothing else:
        # no node, parent, connection or other field is added, lost or changed.
        for node in on:
            for name in VMWARE_PROPERTY_ATTRIBUTES:
                node["extra_fields"].pop(name, None)
        self.assertEqual(on, off)
        # And the tree of the flag off is the one the connector gave before it had
        # the flag: no flags at all read the same.
        vcenter = connector(http_session())
        baseline = {node.id: node for node in vcenter.resource_tree_from(vcenter.fetch_data())}
        self.assertEqual(off, [asdict(baseline[key]) for key in sorted(baseline)])

    def test_an_older_vcenter_reports_nothing_and_the_inventory_still_syncs(self) -> None:
        collector = FakePropertyCollector()
        collector.status = 404
        with self.assertLogs("ardoq_sync.connectors.vmware_properties", "WARNING"):
            nodes = self.nodes(
                self.with_collector(collector), **{FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: True}
            )
        self.assertEqual(len(collector.requests), 1)
        self.assertEqual(len(nodes), 8)
        vm = nodes["vmware-vm-vm-101"].extra_fields
        self.assertEqual(
            (vm["vmware_secure_boot"], vm["vmware_virtual_tpm"], vm["vmware_encryption"]),
            (NOT_REPORTED, NOT_REPORTED, NOT_REPORTED),
        )
        host = nodes["vmware-host-host-10"].extra_fields
        self.assertEqual(host["vmware_maintenance_mode"], NOT_REPORTED)
        self.assertEqual(host["vmware_esxi_version_status"], NOT_REPORTED)
        self.assertEqual(
            nodes["vmware-cluster-domain-c8"].extra_fields["vmware_vsan"], NOT_REPORTED
        )

    def test_the_bios_uuid_is_kept_only_with_the_properties_and_the_state_links(self) -> None:
        routes = vcenter_routes()
        identity: Dict[str, str] = {
            "instance_uuid": "5004a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4",
            "bios_uuid": BIOS_UUID,
        }
        routes["vm/vm-101"] = {**VM_DETAIL, "identity": identity}
        both = {FF_FEATURE_TERRAFORM_STATE_LINKS: True, FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: True}
        for flags in ({}, {FF_FEATURE_TERRAFORM_STATE_LINKS: True}):
            with self.subTest(flags=flags):
                off = self.nodes(http_session(routes), **flags)["vmware-vm-vm-101"]
                self.assertNotIn("bios_uuid", off.extra_fields)
                self.assertNotIn(BIOS_UUID.lower(), resource_keys("vmware", off))
        session = self.with_collector(FakePropertyCollector(), routes)
        on = self.nodes(session, **both)["vmware-vm-vm-101"]
        self.assertEqual(on.extra_fields["bios_uuid"], BIOS_UUID)

    def test_the_bios_uuid_is_no_key_a_binding_or_a_configuration_item_resolves_by(self) -> None:
        machine = vmware_node("vm", "vm-101", "VMwareVirtualMachine", bios_uuid=BIOS_UUID)
        clone = vmware_node("vm", "vm-102", "VMwareVirtualMachine", bios_uuid=BIOS_UUID)
        self.assertEqual(resource_keys("vmware", machine), ("vm-101",))
        index = RuntimeResourceIndex()
        index.add_tree("VMware", [machine, clone])
        self.assertIsNone(index.discovered("vmware", BIOS_UUID))
        self.assertIsNone(index.discovered("vmware", BIOS_UUID.lower()))
        self.assertEqual([node.name for node in index.resources("vmware")], ["vm-101", "vm-102"])
        self.assertEqual(index.resources("aws"), ())


class TestOffLeavesArdoqAlone(unittest.TestCase):
    """With the flag off the sync owns none of the fields, and the readiness check
    looks for neither them nor their report."""

    FIELDS = frozenset(VMWARE_PROPERTY_FIELDS.values())

    def settings(self) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes({})
        return EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)

    def owned(self, settings: EngineSettings) -> Set[str]:
        return ArdoqModelMapper.owned_fields(settings) | ArdoqModelMapper.default_owned_fields(
            "VMware", settings
        )

    def others_on(self, **flags: bool) -> FakeFlags:
        on = every_gated_flag_on()
        return FakeFlags(**{**on, **flags})

    def test_off_the_sync_neither_writes_nor_empties_the_fields(self) -> None:
        full = self.settings()
        self.assertLessEqual(self.FIELDS, self.owned(full))
        off = ardoq_settings(self.others_on(**{FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: False}), full)
        # Azure Migrate's discovery writes three of them too (ADR 0064): while it
        # is on they stay the sync's, and with both off none does.
        shared = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in SHARED_PLATFORM_FIELDS}
        self.assertEqual(self.owned(off) & self.FIELDS, shared)
        self.assertEqual(set(off.attribute_registry.values()) & self.FIELDS, shared)
        for attribute in set(VMWARE_PROPERTY_ATTRIBUTES) - set(SHARED_PLATFORM_FIELDS):
            self.assertNotIn(attribute, off.attribute_registry)
        # Nothing else the sync owns changes with this flag.
        self.assertEqual(self.owned(full) - self.owned(off), set(self.FIELDS) - shared)
        neither = self.others_on(
            **{FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: False, FF_FEATURE_VMWARE_AZURE_MIGRATE: False}
        )
        self.assertEqual(self.owned(ardoq_settings(neither, full)) & self.FIELDS, set())
        # With every gated feature off, as shipped, they are withheld too.
        self.assertEqual(self.owned(ardoq_settings(FakeFlags(), full)) & self.FIELDS, set())

    def test_on_the_sync_owns_the_fields(self) -> None:
        full = self.settings()
        on = ardoq_settings(FakeFlags(**{FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: True}), full)
        self.assertLessEqual(self.FIELDS, self.owned(on))
        self.assertIs(ardoq_settings(self.others_on(), full), full)

    def test_a_field_the_operator_mapped_stays_theirs_with_the_flag_off(self) -> None:
        registry, defaults = RegistryManager.merged_attributes({"vmware_vsan": "Storage_vSAN"})
        published = EngineSettings(
            attribute_registry=registry, attribute_registry_defaults=defaults
        )
        off = ardoq_settings(FakeFlags(), published)
        self.assertEqual(off.attribute_registry.get("vmware_vsan"), "Storage_vSAN")

    def test_the_readiness_check_wants_the_fields_and_the_report_only_with_the_flag_on(
        self,
    ) -> None:
        self.assertEqual(
            {
                name
                for name, owners in PRODUCT_ATTRIBUTES.items()
                if PRODUCT_VMWARE_PLATFORM in owners
            },
            set(VMWARE_PROPERTY_ATTRIBUTES),
        )
        self.assertEqual(products_switched_on(FakeFlags()), ())
        on = products_switched_on(FakeFlags(**{FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: True}))
        self.assertEqual(on, (PRODUCT_VMWARE_PLATFORM,))
        without = {field.name for field in requirement_for("vmware").fields}
        wanted = {field.name for field in requirement_for("vmware", on).fields}
        self.assertEqual(without & self.FIELDS, set())
        self.assertEqual(wanted - without, set(self.FIELDS))
        self.assertNotIn(VMWARE_PLATFORM_NAME, expected_report_names())
        self.assertIn(VMWARE_PLATFORM_NAME, expected_report_names(on))
        # No other workspace is asked for a field of it, on or off.
        for role in ("aws", "servicenow", "default"):
            with self.subTest(role=role):
                names = {field.name for field in requirement_for(role, on).fields}
                self.assertEqual(names & self.FIELDS, set())
        described = {report["name"] for report in build_blueprint()["reports"]}
        self.assertNotIn(VMWARE_PLATFORM_NAME, described)
        self.assertEqual(
            {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in VMWARE_PROPERTY_ATTRIBUTES}, self.FIELDS
        )

    def without_the_feature(self, blueprint: Dict[str, Any]) -> Dict[str, Any]:
        """``blueprint`` less every entry that names a field of the feature."""
        fields = self.FIELDS
        kept = json.loads(json.dumps(blueprint))
        vmware = kept["workspaces"]["vmware"]
        vmware["fields"] = [field for field in vmware["fields"] if field["name"] not in fields]
        kept["reports"] = [r for r in kept["reports"] if not fields & set(r["columns"])]
        kept["broadcasts"] = [b for b in kept["broadcasts"] if b["filter"]["field"] not in fields]
        kept["viewpoints"] = [v for v in kept["viewpoints"] if v["name"] != VMWARE_PLATFORM_NAME]
        for dashboard in kept["dashboards"]:
            dashboard["widgets"] = [w for w in dashboard["widgets"] if w["field"] not in fields]
        return kept

    def test_off_the_blueprint_is_the_one_without_the_feature(self) -> None:
        # Azure Migrate's discovery is the other VMware reading: it brings fields
        # named VMware_ of its own, and three of these (ADR 0064).
        others = tuple(
            product
            for product, _ in PRODUCT_FLAGS
            if product
            not in (
                PRODUCT_VMWARE_PLATFORM,
                PRODUCT_AZURE_MIGRATE,
                PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
            )
        )
        for products in ((), others):
            with self.subTest(products=products):
                off = build_blueprint(products=products)
                text = json.dumps(off)
                # Not a field, a report, a viewpoint, a broadcast or a chart of it.
                for name in (*sorted(self.FIELDS), VMWARE_PLATFORM_NAME, "VMware_"):
                    self.assertNotIn(name, text)
                for broadcast in VMWARE_PLATFORM_BROADCASTS:
                    self.assertNotIn(broadcast[0], text)
                on = build_blueprint(products=(*products, PRODUCT_VMWARE_PLATFORM))
                self.assertNotEqual(on, off)
                self.assertEqual(self.without_the_feature(on), off)
                self.assertEqual(render_guide(self.without_the_feature(on)), render_guide(off))

    def test_on_the_blueprint_asks_for_the_report_the_viewpoint_the_alerts_and_the_charts(
        self,
    ) -> None:
        on = build_blueprint(products=(PRODUCT_VMWARE_PLATFORM,))
        held = {field["name"] for field in on["workspaces"]["vmware"]["fields"]}
        self.assertLessEqual(self.FIELDS, held)
        self.assertIn(VMWARE_PLATFORM_NAME, [report["name"] for report in on["reports"]])
        self.assertIn(VMWARE_PLATFORM_NAME, [view["name"] for view in on["viewpoints"]])
        self.assertEqual(
            [b["name"] for b in on["broadcasts"] if b["filter"]["field"] in self.FIELDS],
            [broadcast[0] for broadcast in VMWARE_PLATFORM_BROADCASTS],
        )
        charts = [
            (widget["workspace"], widget["field"], widget["chart"])
            for dashboard in on["dashboards"]
            for widget in dashboard["widgets"]
            if widget["field"] in self.FIELDS
        ]
        self.assertEqual(charts, [*VMWARE_UPKEEP_WIDGETS, *VMWARE_SECURITY_WIDGETS])


# What the vSphere provider's documentation and source say a resource's ``id``
# is: the BIOS UUID of a virtual machine, vCenter's own ID of a cluster, a host
# and a datastore, and of a licence the licence key itself.
LICENCE_KEY = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"


def state_resource(resource_type: str, name: str, identity: str, mode: str = "managed") -> Any:
    prefix = "data." if mode == "data" else ""
    return {
        "address": f"{prefix}{resource_type}.{name}",
        "mode": mode,
        "type": resource_type,
        "values": {"id": identity, "name": name},
    }


VSPHERE_STATE: Dict[str, Any] = {
    "format_version": "1.0",
    "values": {
        "root_module": {
            "resources": [
                state_resource("vsphere_virtual_machine", "web", BIOS_UUID.lower()),
                # Resources of a workspace that may manage another vCenter, where
                # these IDs name other objects than they do in this one.
                state_resource("vsphere_compute_cluster", "prod", "domain-c8"),
                state_resource("vsphere_host", "esx", "host-10"),
                state_resource("vsphere_nas_datastore", "nfs", "datastore-20"),
                state_resource("vsphere_distributed_virtual_switch", "dvs", "dvs-30"),
                state_resource("vsphere_license", "vcenter", LICENCE_KEY),
                state_resource("vsphere_datacenter", "dc", "datacenter-1", mode="data"),
            ]
        }
    },
}


def vmware_node(kind: str, item: str, resource_type: str, **fields: Any) -> ResourceNode:
    return make_node(
        f"vmware-{kind}-{item}",
        item,
        depth=2,
        source="VMware",
        resource_type=resource_type,
        extra_fields={"vmware_id": item, **fields},
    )


def terraform_tree(state: Optional[Dict[str, Any]] = None) -> List[ResourceNode]:
    workspace = make_node(
        "tf-ws",
        "vsphere-prod",
        depth=2,
        source="TerraformCloud",
        resource_type="TerraformWorkspace",
        extra_fields={"state_read": True, "resource_count": 6},
    )
    managed: List[ResourceNode] = []
    for address, identity in cloud_identities(state or VSPHERE_STATE, VSPHERE_TYPES).items():
        node = make_node(
            f"tf-{address}",
            address,
            depth=3,
            source="TerraformCloud",
            resource_type="TerraformResource",
            extra_fields={
                "address": address,
                "cloud_provider": identity.provider,
                "cloud_resource_ids": list(identity.ids),
            },
        )
        node.parent_id = workspace.id
        managed.append(node)
    return [workspace, *managed]


CLOUD_COVERAGE_FIELDS = ("managed_by_code", "terraform_workspace", "terraform_address")


class TestManagedByCode(unittest.TestCase):
    def inventory(self) -> List[ResourceNode]:
        return [
            vmware_node("vm", "vm-101", "VMwareVirtualMachine", bios_uuid=BIOS_UUID),
            vmware_node("vm", "vm-102", "VMwareVirtualMachine", bios_uuid="4210ffff"),
            vmware_node("cluster", "domain-c8", "VMwareCluster"),
            vmware_node("host", "host-10", "VMwareESXiHost"),
            vmware_node("datastore", "datastore-20", "VMwareDatastore"),
            vmware_node("dc", "datacenter-1", "VMwareDatacenter"),
            vmware_node("network", "network-30", "VMwareNetwork"),
        ]

    def test_state_is_read_for_a_virtual_machine_and_no_other_vsphere_resource(self) -> None:
        found = cloud_identities(VSPHERE_STATE, VSPHERE_TYPES)
        self.assertEqual(
            {address: (identity.provider, identity.ids) for address, identity in found.items()},
            {"vsphere_virtual_machine.web": ("vmware", (BIOS_UUID.lower(),))},
        )
        self.assertEqual(provider_of("vsphere_virtual_machine", VSPHERE_TYPES), "vmware")
        for other in (
            "vsphere_license",
            "vsphere_compute_cluster",
            "vsphere_host",
            "vsphere_nas_datastore",
            "vsphere_vmfs_datastore",
            "vsphere_virtual_machine_snapshot",
            "vsphere_virtual_machine_class",
        ):
            with self.subTest(resource_type=other):
                self.assertIsNone(provider_of(other, VSPHERE_TYPES))

    def test_unasked_state_is_read_for_no_vsphere_resource_at_all(self) -> None:
        self.assertEqual(cloud_identities(VSPHERE_STATE), {})
        self.assertIsNone(provider_of("vsphere_virtual_machine"))
        self.assertEqual(provider_of("aws_instance", VSPHERE_TYPES), provider_of("aws_instance"))

    def test_a_licence_key_is_never_read_from_state(self) -> None:
        # The provider uses the licence key itself as the ``id`` of a licence.
        tree = terraform_tree()
        self.assertNotIn(LICENCE_KEY, repr(cloud_identities(VSPHERE_STATE, VSPHERE_TYPES)))
        self.assertNotIn(LICENCE_KEY, repr([node.extra_fields for node in tree]))
        only_a_licence = {
            "values": {
                "root_module": {
                    "resources": [state_resource("vsphere_license", "vcenter", LICENCE_KEY)]
                }
            }
        }
        self.assertEqual(cloud_identities(only_a_licence, VSPHERE_TYPES), {})

    def test_each_virtual_machine_says_whether_code_manages_it_and_nothing_else_does(self) -> None:
        nodes = self.inventory()
        code = ManagedByCode.of(terraform_tree())
        self.assertEqual(stamp_managed_by_code("VMware", nodes, code, on_request=True), 1)
        said = {node.name: node.extra_fields.get("vmware_managed_by_code") for node in nodes}
        self.assertEqual(
            said,
            {
                "vm-101": MANAGED,
                "vm-102": NOT_MANAGED,
                # vCenter's ID of these is unique in one vCenter only: nothing is
                # said of them, not even that code does not manage them.
                "domain-c8": None,
                "host-10": None,
                "datastore-20": None,
                "datacenter-1": None,
                "network-30": None,
            },
        )
        vm = nodes[0].extra_fields
        self.assertEqual(vm["vmware_terraform_workspace"], "vsphere-prod")
        self.assertEqual(vm["vmware_terraform_address"], "vsphere_virtual_machine.web")
        for node in nodes[2:]:
            self.assertFalse(set(node.extra_fields) & set(VMWARE_COVERAGE_FIELDS))
        # The clouds' fields are never written to a vCenter object.
        for node in nodes:
            self.assertFalse(set(node.extra_fields) & set(CLOUD_COVERAGE_FIELDS))

    def test_a_machine_whose_bios_uuid_was_not_read_says_not_reported(self) -> None:
        code = ManagedByCode.of(terraform_tree())
        self.assertTrue(code.complete)
        for unread in (None, "", "   ", 7):
            with self.subTest(bios_uuid=unread):
                fields = {} if unread is None else {"bios_uuid": unread}
                machine = vmware_node("vm", "vm-103", "VMwareVirtualMachine", **fields)
                self.assertEqual(stamp_managed_by_code("VMware", [machine], code, True), 0)
                said = machine.extra_fields
                self.assertEqual(said["vmware_managed_by_code"], NOT_REPORTED)
                self.assertNotIn("vmware_terraform_workspace", said)
                self.assertNotIn("vmware_terraform_address", said)

    def test_a_machine_is_matched_by_its_bios_uuid_and_by_nothing_else(self) -> None:
        instance = "5004a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4"
        other = "42300000-aaaa-bbbb-cccc-ddddeeeeffff"

        def machine_in_state(name: str, **values: str) -> Dict[str, Any]:
            return {
                "address": f"vsphere_virtual_machine.{name}",
                "mode": "managed",
                "type": "vsphere_virtual_machine",
                "values": values,
            }

        state: Dict[str, Any] = {
            "values": {
                "root_module": {
                    "resources": [
                        # vCenter's own ID, which another vCenter repeats.
                        machine_in_state("by_moid", id="vm-101"),
                        # This vCenter's instance UUID of a machine.
                        machine_in_state("by_instance", id=instance),
                        # A UUID in ``id`` and another ID beside it.
                        machine_in_state("with_arn", id=other, arn="vm-101", self_link=instance),
                        machine_in_state("no_uuid", id="not-a-uuid", arn=BIOS_UUID),
                    ]
                }
            }
        }
        found = cloud_identities(state, VSPHERE_TYPES)
        self.assertEqual(
            {address: identity.ids for address, identity in found.items()},
            {
                "vsphere_virtual_machine.by_instance": (instance,),
                "vsphere_virtual_machine.with_arn": (other,),
            },
        )
        nodes = [
            vmware_node(
                "vm", "vm-101", "VMwareVirtualMachine", bios_uuid=BIOS_UUID, instance_uuid=instance
            )
        ]
        tree = terraform_tree(state)
        code = ManagedByCode.of(tree)
        self.assertEqual(stamp_managed_by_code("VMware", nodes, code, on_request=True), 0)
        self.assertEqual(nodes[0].extra_fields["vmware_managed_by_code"], NOT_MANAGED)
        index = RuntimeResourceIndex()
        index.add_tree("VMware", nodes)
        self.assertEqual(stamp_cloud_links("TerraformCloud", tree, index), 0)
        plans = managed_link_plans(tree, index, {"VMware": "ws-vmware"}.get)
        self.assertEqual([plan.links for plan in plans.values() if plan.links], [])
        # A state whose ``id`` is vCenter's own, kept by hand on a managed resource,
        # still matches nothing: only the BIOS UUID is looked up.
        forged = terraform_tree(state)
        forged[1].extra_fields["cloud_resource_ids"] = ["vm-101", instance]
        self.assertEqual(
            stamp_managed_by_code("VMware", nodes, ManagedByCode.of(forged), on_request=True), 0
        )
        self.assertEqual(stamp_cloud_links("TerraformCloud", forged, index), 0)

    def test_unasked_nothing_is_said_of_a_vcenter_object(self) -> None:
        nodes = self.inventory()
        before = [dict(node.extra_fields) for node in nodes]
        self.assertEqual(
            stamp_managed_by_code("VMware", nodes, ManagedByCode.of(terraform_tree())), 0
        )
        self.assertEqual([node.extra_fields for node in nodes], before)

    def test_another_vcenters_objects_with_the_same_ids_are_not_this_ones(self) -> None:
        # A workspace manages a second vCenter. Its cluster, host and datastore
        # carry the IDs this vCenter gave its own, and its virtual machine has the
        # same vCenter ID as one here but, being another machine, another UUID.
        other_vcenter: Dict[str, Any] = {
            "values": {
                "root_module": {
                    "resources": [
                        state_resource("vsphere_compute_cluster", "dr", "domain-c8"),
                        state_resource("vsphere_host", "dr", "host-10"),
                        state_resource("vsphere_nas_datastore", "dr", "datastore-20"),
                        {
                            "address": "vsphere_virtual_machine.dr",
                            "mode": "managed",
                            "type": "vsphere_virtual_machine",
                            "values": {
                                "id": "42309999-0000-1111-2222-333344445555",
                                "moid": "vm-101",
                            },
                        },
                    ]
                }
            }
        }
        tree = terraform_tree(other_vcenter)
        nodes = self.inventory()
        code = ManagedByCode.of(tree)
        self.assertEqual(stamp_managed_by_code("VMware", nodes, code, on_request=True), 0)
        said = {node.name: node.extra_fields.get("vmware_managed_by_code") for node in nodes}
        self.assertEqual(
            said,
            {
                "vm-101": NOT_MANAGED,
                "vm-102": NOT_MANAGED,
                "domain-c8": None,
                "host-10": None,
                "datastore-20": None,
                "datacenter-1": None,
                "network-30": None,
            },
        )
        index = RuntimeResourceIndex()
        index.add_tree("VMware", nodes)
        self.assertEqual(stamp_cloud_links("TerraformCloud", tree, index), 0)
        plans = managed_link_plans(tree, index, {"VMware": "ws-vmware"}.get)
        self.assertEqual([plan.links for plan in plans.values() if plan.links], [])

    def test_a_managed_machine_is_linked_to_the_vcenter_machine_it_is(self) -> None:
        tree = terraform_tree()
        index = RuntimeResourceIndex()
        index.add_tree("VMware", self.inventory())
        self.assertEqual(stamp_cloud_links("TerraformCloud", tree, index), 1)
        self.assertEqual(
            [node.extra_fields.get("cloud_resource_name") for node in tree[1:]], ["vm-101"]
        )
        plans = managed_link_plans(tree, index, {"VMware": "ws-vmware"}.get)
        self.assertEqual(
            [(link.source.name, link.target.name) for link in plans["ws-vmware"].links],
            [("vsphere_virtual_machine.web", "vm-101")],
        )


class TestBothFlags(ConfigSandbox):
    """A virtual machine says whether code manages it with the platform properties
    and the state links both on, and with either off nothing is read or said."""

    def test_state_is_read_for_vsphere_only_with_the_platform_properties_on(self) -> None:
        log = logging.getLogger(__name__)
        links = {FF_FEATURE_TERRAFORM_STATE_LINKS: True}
        cases: Tuple[Tuple[FakeFlags, Mapping[str, str]], ...] = (
            (FakeFlags(**links), {}),
            (FakeFlags(**links, **{FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: True}), VSPHERE_TYPES),
        )
        for flags, expected in cases:
            with (
                self.subTest(expected=expected),
                patch.object(enrichments, "TerraformStateReader") as built,
                patch.object(enrichments, "stamp_cloud_identities"),
            ):
                enrichments.terraform_cloud_identities([], MagicMock(), BASE_URL, flags, log)
                self.assertEqual(dict(built.call_args.args[3]), dict(expected))
        with patch.object(enrichments, "TerraformStateReader") as built:
            only = FakeFlags(**{FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: True})
            enrichments.terraform_cloud_identities([], MagicMock(), BASE_URL, only, log)
            built.assert_not_called()

    def run_with(self, **flags: bool) -> ResourceNode:
        machine = vmware_node("vm", "vm-101", "VMwareVirtualMachine", bios_uuid=BIOS_UUID)
        mgr = bare_manager(
            [
                TreeStub(terraform_tree(), "TerraformCloud", workspace="ws-tf"),
                TreeStub([machine], "VMware", workspace="ws-vmware"),
            ],
            FakeFlags(**{"feature.model_aligner.enabled": False, **flags}),
        )
        mgr.trees.push_model_trees()
        self.assertEqual(mgr.state.failed_sources, set())
        return machine

    def test_a_run_says_it_of_a_virtual_machine_only_with_both_on(self) -> None:
        both = {FF_FEATURE_TERRAFORM_STATE_LINKS: True, FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: True}
        machine = self.run_with(**both)
        self.assertEqual(machine.extra_fields["vmware_managed_by_code"], MANAGED)
        self.assertEqual(machine.extra_fields["vmware_terraform_workspace"], "vsphere-prod")
        for flag in both:
            with self.subTest(only=flag):
                said = set(self.run_with(**{flag: True}).extra_fields)
                self.assertFalse(said & {*VMWARE_COVERAGE_FIELDS, *CLOUD_COVERAGE_FIELDS})


class TestOtherFeaturesMeetAVMwareMachine(unittest.TestCase):
    """A virtual machine with its platform fields, its BIOS UUID and what it says
    of code is, to the features beside this one, the machine it was without them."""

    def machine(self) -> ResourceNode:
        return vmware_node(
            "vm",
            "vm-101",
            "VMwareVirtualMachine",
            bios_uuid=BIOS_UUID,
            vmware_secure_boot=ENABLED,
            vmware_encryption=NOT_ENCRYPTED,
            vmware_managed_by_code=MANAGED,
            vmware_terraform_workspace="vsphere-prod",
        )

    def test_it_is_no_instance_a_kubernetes_cluster_runs_on(self) -> None:
        machine = self.machine()
        for named in (BIOS_UUID.lower(), BIOS_UUID, "vm-101"):
            with self.subTest(named=named):
                read = kubernetes_inventory(("VMware", [machine]))
                self.assertIsNone(read.instance("vmware", named))
                self.assertEqual(read.managed_clusters("vmware"), [])
                node = kubernetes_cluster("k", "vmware", named)
                stamp_cloud_footing("Kubernetes", [node], read, True)
                own = kubernetes_fields(node)
                self.assertEqual(own["cloud_link_status"], NOT_IN_INVENTORY)
                self.assertEqual(own["cloud_nodes_linked"], 0)
                plans = cloud_link_plans([node], read, lambda _: "ws")
                self.assertEqual([link for plan in plans.values() for link in plan.links], [])
        self.assertEqual(machine.extra_fields, self.machine().extra_fields)

    def test_no_scorecard_rule_reads_a_field_of_it(self) -> None:
        book = packaged_rule_book()
        self.assertFalse(book.fields_read & set(VMWARE_PROPERTY_ATTRIBUTES))
        machine = self.machine()
        for rule in book.rules:
            if rule.field in ("managed_by_code", "security_findings_status"):
                with self.subTest(rule=rule.id):
                    # The clouds' rule on code says nothing of a vCenter machine,
                    # which says it in a field of its own.
                    self.assertFalse(rule.reads(machine))
                    self.assertIsNone(rule.judge(machine))

    def test_findings_exposure_and_the_cmdb_know_it_by_the_keys_they_did(self) -> None:
        self.assertEqual(resource_keys("vmware", self.machine()), ("vm-101",))
