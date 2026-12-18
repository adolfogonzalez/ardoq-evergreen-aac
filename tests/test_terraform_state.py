"""The IDs read from HCP Terraform state (ADR 0042): what a state document gives
and what it never gives, how the state is downloaded, what fails the source, and
the enrichment of the declared source's tree. The fake answers as HCP Terraform
answered on 2026-12-18: the download asks for the token and redirects to a signed
address on another host, which the sync's session refuses by raising."""

import json
import logging
import unittest
from typing import Any, Dict, List, Optional, Tuple

import requests
from _testsupport import FakeFlags, FakeResponse, make_node

from ardoq_sync.connectors import terraform_state
from ardoq_sync.connectors.terraform_state import (
    CloudIdentity,
    TerraformStateReader,
    base_address,
    cloud_identities,
    identity_of,
    listed_address,
    provider_of,
    stamp_cloud_identities,
)
from ardoq_sync.declared_sources.enrichments import ENRICHMENTS, terraform_cloud_identities
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_FEATURE_TERRAFORM_STATE_LINKS

BASE_URL = "https://app.terraform.io"
ARCHIVE = "https://archivist.terraform.io/v1/object/signed-object"
SECRET = "tfc-test-token-value"
LOGGER = "test.TerraformState"
BUCKET_ARN = "arn:aws:s3:::payments-data"
ACCOUNT_ID = (
    "/subscriptions/0000/resourceGroups/rg-pay/providers/Microsoft.Storage/storageAccounts/stpay"
)


def resource(address: str, kind: str, mode: str = "managed", **values: Any) -> Dict[str, Any]:
    return {"address": address, "mode": mode, "type": kind, "name": "x", "values": values}


def state(*resources: object, children: Optional[List[Dict[str, Any]]] = None) -> Any:
    root: Dict[str, Any] = {"resources": list(resources)}
    if children is not None:
        root["child_modules"] = children
    return {"format_version": "1.0", "terraform_version": "1.17.3", "values": {"root_module": root}}


AWS_STATE = state(
    resource(
        "aws_s3_bucket.data",
        "aws_s3_bucket",
        id="payments-data",
        arn=BUCKET_ARN,
        bucket="payments-data",
        tags={"owner": "payments"},
    ),
    resource("random_id.suffix", "random_id", id="mK7J", hex="98aec9"),
    resource("data.aws_caller_identity.me", "aws_caller_identity", mode="data", id="123456789012"),
    resource("aws_db_instance.main", "aws_db_instance", id="db-1", password="hunter2-not-kept"),
)
AZURE_STATE = state(
    resource("random_id.suffix", "random_id", id="XlBr"),
    children=[
        {
            "address": "module.storage",
            "resources": [
                resource(
                    "module.storage.azurerm_storage_account.this",
                    "azurerm_storage_account",
                    id=ACCOUNT_ID,
                    primary_access_key="key-not-kept",
                )
            ],
        }
    ],
)


class TestStateDocument(unittest.TestCase):
    def test_a_managed_cloud_resource_gives_its_arn_and_id(self) -> None:
        found = cloud_identities(AWS_STATE)
        self.assertEqual(
            found["aws_s3_bucket.data"], CloudIdentity("aws", (BUCKET_ARN, "payments-data"))
        )
        self.assertEqual(found["aws_db_instance.main"], CloudIdentity("aws", ("db-1",)))

    def test_nothing_but_the_named_attributes_is_kept(self) -> None:
        kept = json.dumps(
            [
                [identity.provider, *identity.ids]
                for document in (AWS_STATE, AZURE_STATE)
                for identity in cloud_identities(document).values()
            ]
        )
        for value in ("hunter2-not-kept", "key-not-kept", 'payments"', "98aec9"):
            self.assertNotIn(value, kept)
        self.assertEqual(terraform_state.ID_ATTRIBUTES, ("arn", "id", "self_link"))

    def test_other_providers_and_data_sources_are_left_out(self) -> None:
        found = cloud_identities(AWS_STATE)
        self.assertNotIn("random_id.suffix", found)
        self.assertNotIn("data.aws_caller_identity.me", found)
        self.assertEqual(provider_of("azurerm_storage_account"), "azure")
        self.assertEqual(provider_of("oci_core_instance"), "oci")
        self.assertEqual(provider_of("google_storage_bucket"), "gcp")
        # The vSphere provider is not read: its IDs were never matched to an inventory.
        self.assertIsNone(provider_of("vsphere_virtual_machine"))
        self.assertIsNone(provider_of("random_id"))

    def test_a_google_cloud_resource_gives_its_id_and_the_path_of_its_self_link(self) -> None:
        # As Google Cloud's provider wrote them on 2026-12-18.
        found = cloud_identities(
            state(
                resource(
                    "google_compute_network.vpc",
                    "google_compute_network",
                    id="projects/p1/global/networks/vpc",
                    self_link="https://www.googleapis.com/compute/v1/projects/p1/global/networks/vpc",
                ),
                resource(
                    "google_storage_bucket.data",
                    "google_storage_bucket",
                    id="pay-data",
                    self_link="https://www.googleapis.com/storage/v1/b/pay-data",
                ),
                resource("google_pubsub_topic.t", "google_pubsub_topic", id="projects/p1/topics/t"),
            )
        )
        self.assertEqual(
            found,
            {
                # The path is the ID again, so it is kept once.
                "google_compute_network.vpc": CloudIdentity(
                    "gcp", ("projects/p1/global/networks/vpc",)
                ),
                # A bucket's link holds no project path and is dropped.
                "google_storage_bucket.data": CloudIdentity("gcp", ("pay-data",)),
                "google_pubsub_topic.t": CloudIdentity("gcp", ("projects/p1/topics/t",)),
            },
        )

    def test_a_self_link_is_read_for_google_cloud_only(self) -> None:
        found = cloud_identities(
            state(
                resource(
                    "aws_instance.a",
                    "aws_instance",
                    self_link="https://example.invalid/projects/p1/zones/z/instances/a",
                ),
                resource(
                    "google_compute_disk.d",
                    "google_compute_disk",
                    self_link="https://www.googleapis.com/compute/v1/projects/p1/zones/z/disks/d",
                ),
            )
        )
        self.assertEqual(
            found,
            {"google_compute_disk.d": CloudIdentity("gcp", ("projects/p1/zones/z/disks/d",))},
        )

    def test_a_resource_inside_a_module_is_found(self) -> None:
        found = cloud_identities(AZURE_STATE)
        self.assertEqual(
            found,
            {"module.storage.azurerm_storage_account.this": CloudIdentity("azure", (ACCOUNT_ID,))},
        )

    def test_a_state_with_no_resources_gives_nothing(self) -> None:
        self.assertEqual(cloud_identities({"format_version": "1.0"}), {})
        self.assertEqual(cloud_identities(state()), {})

    def test_a_resource_without_a_usable_id_is_left_out(self) -> None:
        document = state(
            resource("aws_sqs_queue.a", "aws_sqs_queue", id="", arn=None),
            resource("aws_sqs_queue.b", "aws_sqs_queue", id=7),
            resource(
                "aws_sqs_queue.c", "aws_sqs_queue", id="x" * (terraform_state.MAX_ID_LENGTH + 1)
            ),
            {"address": "aws_sqs_queue.d", "mode": "managed", "type": "aws_sqs_queue"},
            {"address": 4, "mode": "managed", "type": "aws_sqs_queue", "values": {"id": "q"}},
            "not a resource",
        )
        self.assertEqual(cloud_identities(document), {})

    def test_a_document_that_is_no_state_is_refused(self) -> None:
        documents: Tuple[object, ...] = ([], {"values": []}, {"values": {"root_module": "x"}})
        for document in documents:
            with self.subTest(document=document), self.assertRaises(ValueError):
                cloud_identities(document)

    def test_modules_nested_too_deep_are_refused(self) -> None:
        module: Dict[str, Any] = {"resources": []}
        for _ in range(terraform_state.MAX_MODULE_DEPTH + 1):
            module = {"resources": [], "child_modules": [module, "not a module"]}
        with self.assertRaisesRegex(ValueError, "nests modules deeper"):
            cloud_identities({"values": {"root_module": module}})

    def test_more_resources_than_the_bound_are_refused(self) -> None:
        original = terraform_state.MAX_STATE_RESOURCES
        terraform_state.MAX_STATE_RESOURCES = 2
        self.addCleanup(setattr, terraform_state, "MAX_STATE_RESOURCES", original)
        with self.assertRaisesRegex(ValueError, "more than 2 resources"):
            cloud_identities(AWS_STATE)


class TestAddresses(unittest.TestCase):
    def test_the_listing_writes_a_module_without_the_word(self) -> None:
        self.assertEqual(
            listed_address("module.storage.azurerm_storage_account.this"),
            "storage.azurerm_storage_account.this",
        )
        self.assertEqual(listed_address("module.a.module.b.aws_s3_bucket.c"), "a.b.aws_s3_bucket.c")
        self.assertEqual(listed_address("aws_s3_bucket.module"), "aws_s3_bucket.module")
        self.assertEqual(listed_address("aws_s3_bucket.data"), "aws_s3_bucket.data")

    def test_an_index_is_dropped_from_a_counted_resource(self) -> None:
        self.assertEqual(base_address("aws_s3_bucket.b[0]"), "aws_s3_bucket.b")
        self.assertEqual(base_address('aws_s3_bucket.b["x"]'), "aws_s3_bucket.b")
        self.assertEqual(base_address("aws_s3_bucket.b"), "aws_s3_bucket.b")

    def test_a_listed_resource_finds_its_state_resource(self) -> None:
        identities = cloud_identities(AZURE_STATE)
        found = identity_of("storage.azurerm_storage_account.this", identities)
        self.assertEqual(found, CloudIdentity("azure", (ACCOUNT_ID,)))
        self.assertIsNone(identity_of("storage.azurerm_storage_account.other", identities))

    def test_a_resource_made_many_times_carries_every_instance(self) -> None:
        identities = {
            "aws_sqs_queue.q[1]": CloudIdentity("aws", ("arn:b", "url-b")),
            "aws_sqs_queue.q[0]": CloudIdentity("aws", ("arn:a", "url-a")),
            "aws_sqs_queue.other": CloudIdentity("aws", ("arn:c",)),
        }
        found = identity_of("aws_sqs_queue.q", identities)
        self.assertEqual(found, CloudIdentity("aws", ("arn:a", "url-a", "arn:b", "url-b")))


def version(url: Optional[str] = f"{BASE_URL}/api/state-versions/sv-1/hosted_json_state") -> Any:
    return FakeResponse(200, {"data": {"attributes": {"hosted-json-state-download-url": url}}})


def redirect(location: Optional[str] = ARCHIVE) -> requests.Response:
    answer = FakeResponse(302)
    if location is not None:
        answer.headers["Location"] = location
    return answer


class FakeSession:
    """Answers each address from ``answers`` and records each request with whether
    the token would be sent. A redirect is refused as the sync's session refuses
    it: by raising, with the refused answer."""

    def __init__(self, answers: Dict[str, object]) -> None:
        self.answers = answers
        self.requested: List[Tuple[str, bool]] = []

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        headers: Dict[str, Any] = kwargs.get("headers") or {}
        without_token = "Authorization" in headers and headers["Authorization"] is None
        self.requested.append((url, not without_token))
        assert kwargs.get("allow_redirects") is False
        held = self.answers.get(url, FakeResponse(404, {"errors": ["not found"]}))
        if isinstance(held, Exception):
            raise held
        assert isinstance(held, requests.Response)
        if held.status_code in (301, 302, 303, 307, 308) and self.answers.get("raise", True):
            raise requests.TooManyRedirects("Exceeded 0 redirects.", response=held)
        return held


def current(workspace_id: str) -> str:
    return f"{BASE_URL}/api/v2/workspaces/{workspace_id}/current-state-version"


DOWNLOAD = f"{BASE_URL}/api/state-versions/sv-1/hosted_json_state"


def answers(document: object = AWS_STATE, **changes: object) -> Dict[str, object]:
    held: Dict[str, object] = {
        current("ws-a"): version(),
        DOWNLOAD: redirect(),
        ARCHIVE: FakeResponse(200, document),
    }
    held.update(changes)
    return held


def reader(held: Dict[str, object]) -> Tuple[TerraformStateReader, FakeSession]:
    session = FakeSession(held)
    return TerraformStateReader(session, BASE_URL + "/", logging.getLogger(LOGGER)), session


class TestDownload(unittest.TestCase):
    def failed(self, pattern: str, held: Dict[str, object]) -> None:
        with self.assertRaisesRegex(APIError, pattern):
            reader(held)[0].identities("ws-a")

    def test_the_state_is_read_through_the_redirect(self) -> None:
        source, session = reader(answers())
        found = source.identities("ws-a")
        assert found is not None
        self.assertEqual(sorted(found), ["aws_db_instance.main", "aws_s3_bucket.data"])
        # The token goes to the source's host twice and never to the archive.
        self.assertEqual(
            session.requested, [(current("ws-a"), True), (DOWNLOAD, True), (ARCHIVE, False)]
        )

    def test_a_redirect_answered_and_not_raised_is_followed_too(self) -> None:
        found = reader(answers(**{"raise": False}))[0].identities("ws-a")
        self.assertIsNotNone(found)

    def test_a_host_that_serves_the_state_itself_is_read(self) -> None:
        source, session = reader(answers(**{DOWNLOAD: FakeResponse(200, AZURE_STATE)}))
        self.assertEqual(len(source.identities("ws-a") or {}), 1)
        self.assertEqual(len(session.requested), 2)

    def test_a_workspace_with_no_state_gives_none(self) -> None:
        self.assertIsNone(reader({})[0].identities("ws-a"))
        self.assertIsNone(reader({current("ws-a"): version(None)})[0].identities("ws-a"))

    def test_the_workspace_id_is_quoted_into_the_path(self) -> None:
        source, session = reader({})
        source.identities("ws a/b")
        self.assertEqual(session.requested[0][0], current("ws%20a%2Fb"))

    def test_a_download_on_another_host_is_refused_before_the_token_is_sent(self) -> None:
        held = {current("ws-a"): version("https://elsewhere.example.com/state")}
        source, session = reader(held)
        with self.assertRaisesRegex(APIError, "on another host"):
            source.identities("ws-a")
        self.assertEqual(len(session.requested), 1)

    def test_an_address_the_sync_may_not_call_is_refused(self) -> None:
        self.failed("not an address the sync may call", {current("ws-a"): version("http://x/y")})
        self.failed(
            "not an address the sync may call",
            answers(**{DOWNLOAD: redirect("https://127.0.0.1/state")}),
        )
        self.failed("names no address", {current("ws-a"): version("")})
        self.failed("names no address", answers(**{DOWNLOAD: redirect(None)}))

    def test_each_answer_that_is_not_the_state_fails_the_source(self) -> None:
        cases: Tuple[Tuple[str, Dict[str, object]], ...] = (
            ("current state version failed: status 401", {current("ws-a"): FakeResponse(401)}),
            ("malformed current state version", {current("ws-a"): FakeResponse(200, [])}),
            ("malformed current state version", {current("ws-a"): FakeResponse(200, {"data": 1})}),
            (
                "malformed current state version",
                {current("ws-a"): FakeResponse(200, ValueError("no json"))},
            ),
            ("state download failed: status 403", answers(**{ARCHIVE: FakeResponse(403)})),
            ("state download failed: status 404", answers(**{DOWNLOAD: FakeResponse(404)})),
            ("a state that is not JSON", answers(**{ARCHIVE: FakeResponse(200)})),
            ("malformed state: the state is not a JSON object", answers([])),
            (
                "current state version failed",
                {current("ws-a"): requests.ConnectionError("refused")},
            ),
            (
                "a redirect with no answer",
                answers(**{DOWNLOAD: requests.TooManyRedirects("Exceeded 0 redirects.")}),
            ),
        )
        for pattern, held in cases:
            with self.subTest(pattern=pattern), self.assertLogs(LOGGER, "DEBUG") as logs:
                logging.getLogger(LOGGER).debug("start")
                self.failed(pattern, held)
                self.assertNotIn(SECRET, "\n".join(logs.output))

    def test_a_state_larger_than_the_bound_fails_the_source(self) -> None:
        original = terraform_state.MAX_STATE_BYTES
        terraform_state.MAX_STATE_BYTES = 10
        self.addCleanup(setattr, terraform_state, "MAX_STATE_BYTES", original)
        self.failed("larger than 10 bytes", answers())


def tree() -> List[ResourceNode]:
    def node(node_id: str, kind: str, parent: Optional[str], **fields: Any) -> ResourceNode:
        return make_node(
            node_id,
            node_id,
            depth=0 if parent is None else 1,
            source="TerraformCloud",
            parent_id=parent,
            resource_type=kind,
            extra_fields=fields,
        )

    return [
        node("ws-node-a", "TerraformWorkspace", None, workspace_id="ws-a"),
        node("r1", "TerraformResource", "ws-node-a", address="aws_s3_bucket.data"),
        node("r2", "TerraformResource", "ws-node-a", address="random_id.suffix"),
        node("r3", "TerraformResource", "ws-node-a"),
        node("ws-node-b", "TerraformWorkspace", None, workspace_id="ws-b"),
        node("r4", "TerraformResource", "ws-node-b", address="aws_s3_bucket.data"),
        node("org", "TerraformOrganization", None),
    ]


class TestEnrichment(unittest.TestCase):
    def test_each_cloud_resource_is_stamped_with_its_provider_and_ids(self) -> None:
        nodes = tree()
        source, _ = reader(answers())
        with self.assertLogs(LOGGER, "INFO") as logs:
            stamp_cloud_identities(nodes, source, logging.getLogger(LOGGER))
        by_id = {node.id: node.extra_fields for node in nodes}
        self.assertEqual(by_id["r1"]["cloud_provider"], "aws")
        self.assertEqual(by_id["r1"]["cloud_resource_ids"], [BUCKET_ARN, "payments-data"])
        self.assertNotIn("cloud_provider", by_id["r2"])
        self.assertNotIn("cloud_provider", by_id["r3"])
        self.assertIs(by_id["ws-node-a"]["state_read"], True)
        # A workspace with no state says so, and its resources say nothing.
        self.assertIs(by_id["ws-node-b"]["state_read"], False)
        self.assertNotIn("cloud_provider", by_id["r4"])
        self.assertNotIn("state_read", by_id["org"])
        self.assertIn("state of 1 workspaces; 1 resources", logs.output[0])

    def test_a_workspace_without_its_id_fails_the_source(self) -> None:
        nodes = tree()
        del nodes[0].extra_fields["workspace_id"]
        with self.assertRaisesRegex(APIError, "without its ID"):
            stamp_cloud_identities(nodes, reader(answers())[0], logging.getLogger(LOGGER))

    def test_a_state_that_cannot_be_read_fails_the_source(self) -> None:
        with self.assertRaises(APIError):
            stamp_cloud_identities(
                tree(),
                reader(answers(**{ARCHIVE: FakeResponse(500)}))[0],
                logging.getLogger(LOGGER),
            )

    def test_the_flag_decides_whether_state_is_read(self) -> None:
        self.assertEqual(ENRICHMENTS["TerraformCloud"][0], terraform_cloud_identities)
        log = logging.getLogger(LOGGER)
        for flags in (None, FakeFlags(), FakeFlags(**{FF_FEATURE_TERRAFORM_STATE_LINKS: False})):
            with self.subTest(flags=flags):
                session = FakeSession(answers())
                nodes = tree()
                terraform_cloud_identities(nodes, session, BASE_URL, flags, log)
                self.assertEqual(session.requested, [])
                self.assertNotIn("state_read", nodes[0].extra_fields)
        session = FakeSession(answers())
        nodes = tree()
        on = FakeFlags(**{FF_FEATURE_TERRAFORM_STATE_LINKS: True})
        terraform_cloud_identities(nodes, session, BASE_URL, on, log)
        self.assertIs(nodes[0].extra_fields["state_read"], True)


if __name__ == "__main__":
    unittest.main()
