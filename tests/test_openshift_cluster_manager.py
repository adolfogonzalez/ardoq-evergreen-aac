"""Red Hat OpenShift Service on AWS clusters read from Red Hat's cluster manager
(ADR 0063): the token exchange, the read-only listings, the fields kept of a
cluster's record, what is said where the service account is refused, and how a
record lands on the cluster the Kubernetes source read or stands alone.

Every answer here has the shape of the clusters management API's published
OpenAPI document; none was read from a live organisation."""

import dataclasses
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple, cast
from unittest.mock import MagicMock, patch

import requests
from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse
from test_connector_kubernetes import (
    OTHER_SERVER,
    ROOT,
    SERVER,
    FakeCluster,
    by_id,
    connector,
    entry,
    listed,
)
from test_kubernetes_openshift import OpenShiftCluster, fields

from ardoq_sync.architecture.ardoq_blueprint import build_blueprint, render_guide
from ardoq_sync.config import Config
from ardoq_sync.connectors import openshift_cluster_manager as ocm
from ardoq_sync.connectors.kubernetes import (
    CLUSTER_TYPE,
    MANAGED_ID_PREFIX,
    MANAGED_NAME_SUFFIX,
    MANAGER_NOT_READ,
    RECORD_UNTOLD,
    KubernetesConnector,
)
from ardoq_sync.connectors.kubernetes_clusters import parse_clusters
from ardoq_sync.connectors.kubernetes_openshift import API_GROUPS, CLUSTER_VERSIONS
from ardoq_sync.default_registries import DEFAULT_TYPE_REGISTRY
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.field_model import WorkspaceFields
from ardoq_sync.models import ResourceNode, qualify_duplicate_names
from ardoq_sync.openshift_attributes import (
    CLUSTER_MANAGER_RECORD_LEAF,
    MANAGED_CLUSTER_TYPE,
    NONE,
    NOT_REPORTED,
    OPENSHIFT_ATTRIBUTE_FIELDS,
    OPENSHIFT_REPORT_SCOPES,
    PLATFORM_FIELD,
    PLATFORM_PATH_PREFIX,
    PRODUCT_CLUSTER_MANAGER,
    RECORD_KEPT_ATTRIBUTES,
    RECORD_UNREAD_FIELD,
    ROSA_LEAVES,
    ROSA_REPORT,
    ROSA_SERVICE,
)
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.client import ArdoqClient, owner_of, resource_type_of
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.identity_rename import plan_identity_renames
from ardoq_sync.sync.kubernetes_links import CloudInventory
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.openshift_links import stamp_managed_service
from ardoq_sync.sync.runtime_resources import RuntimeResourceIndex
from ardoq_sync.sync.unread_kinds import kinds_of, not_read_line
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_KUBERNETES,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
    FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER,
)
from ardoq_sync.utils.identity_names import MAY_BE_TYPE_FIELD, description_key

LOGGER = "ardoq_sync.connectors.openshift_cluster_manager.ClusterManager"
CLIENT_ID = "service-account-stand-in"
CLIENT_SECRET = "client-secret-stand-in"  # noqa: S105 - a stand-in
ACCESS_TOKEN = "access-token-stand-in"  # noqa: S105 - a stand-in
ACCESS_KEY = "access-key-stand-in"
PASSWORD_FILE = "password-file-stand-in"  # noqa: S105 - a stand-in
TRUST_BUNDLE = "trust-bundle-stand-in"
ROLE_NAME = "Installer-Role-stand-in"
ACCOUNT = "000000000000"
CLUSTERS = f"{ocm.API_BASE}{ocm.CLUSTERS_PATH}"
ACCOUNT_URL = f"{ocm.API_BASE}{ocm.ACCOUNT_PATH}"
UNKNOWN = {
    "kind": "Error",
    "code": "CLUSTERS-MGMT-422",
    "reason": "The specified username does not exist",
}
# The cluster ID the in-cluster stand-in reports (its ClusterVersion's).
CLUSTER_ID = "5c4b2f0e-1d3a-4b6c-8e7f-9a0b1c2d3e4f"
HOSTED_ALONE = f"{MANAGED_ID_PREFIX}2a3b4c5d6e7f8g9h0i1j"
CLASSIC_ALONE = f"{MANAGED_ID_PREFIX}1classic000000000000"
THIRD_SERVER = "https://third.example.com:6443"
BOTH_ON = {FF_FEATURE_KUBERNETES_OPENSHIFT: True, FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER: True}


def cluster(manager_id: str = "2a3b4c5d6e7f8g9h0i1j", **changes: Any) -> Dict[str, Any]:
    """A ``Cluster`` of a hosted control plane, as the API's schema describes it."""
    held: Dict[str, Any] = {
        "kind": "Cluster",
        "id": manager_id,
        "href": f"{ocm.CLUSTERS_PATH}/{manager_id}",
        "name": "pay-hcp",
        "external_id": "9F8E7D6C-5B4A-4321-8FED-CBA987654321",
        "infra_id": "pay-hcp-x7k2p",
        "openshift_version": "4.17.9",
        "state": "ready",
        "managed": True,
        "multi_az": True,
        "fips": False,
        "product": {"kind": "ProductLink", "id": "rosa"},
        "cloud_provider": {"kind": "CloudProviderLink", "id": "aws"},
        "region": {"kind": "CloudRegionLink", "id": "eu-west-1"},
        "hypershift": {"enabled": True},
        "api": {
            "url": "https://api.pay-hcp.x1y2.p3.openshiftapps.example:443",
            "listening": "internal",
        },
        "console": {"url": "https://console-openshift-console.apps.pay-hcp.example"},
        "version": {
            "kind": "Version",
            "id": "openshift-v4.17.9",
            "raw_id": "4.17.9",
            "channel_group": "stable",
            "available_upgrades": ["4.17.10", "4.17.12"],
        },
        "aws": {
            "account_id": ACCOUNT,
            "access_key_id": ACCESS_KEY,
            "secret_access_key": ACCESS_KEY,
            "private_link": True,
            "subnet_ids": ["subnet-stand-in"],
            "tags": {"team": "pay"},
            "sts": {"enabled": True, "role_arn": f"arn:aws:iam::{ACCOUNT}:role/{ROLE_NAME}"},
        },
        "status": {"state": "ready", "limited_support_reason_count": 1},
        "nodes": {"compute": 3, "compute_machine_type": {"id": "m5.xlarge"}},
        "htpasswd": {"password": PASSWORD_FILE},
        "additional_trust_bundle": TRUST_BUNDLE,
        "subscription": {"kind": "SubscriptionLink", "id": "sub-stand-in"},
    }
    held.update(changes)
    return held


def own_record(**changes: Any) -> Dict[str, Any]:
    """The record of the cluster the in-cluster stand-in is: its cluster ID,
    and the API server it is read from."""
    held = cluster(external_id=CLUSTER_ID, api={"url": SERVER, "listening": "internal"})
    held.update(changes)
    return held


def also_at(fake: FakeCluster, server: str) -> None:
    """``fake`` answers at ``server`` what it answers at its own address."""
    for url, pages in list(fake.pages.items()):
        if url.startswith(SERVER):
            fake.pages[url.replace(SERVER, server, 1)] = list(pages)


def classic(manager_id: str = "1classic000000000000", **changes: Any) -> Dict[str, Any]:
    held = cluster(manager_id, name="shop-classic", hypershift={"enabled": False})
    held["api"] = {
        "url": "https://api.shop.x1y2.p1.openshiftapps.example:6443",
        "listening": "external",
    }
    held.update(changes)
    return held


def node_pool(name: str, replicas: Optional[int] = 2, **changes: Any) -> Dict[str, Any]:
    held: Dict[str, Any] = {
        "kind": "NodePool",
        "id": name,
        "replicas": replicas,
        "auto_repair": True,
        "aws_node_pool": {"instance_type": "m5.xlarge", "instance_profile": "profile-stand-in"},
        "subnet": "subnet-stand-in",
        "labels": {"team": "pay"},
    }
    held.update(changes)
    return {key: value for key, value in held.items() if value is not None}


def machine_pool(name: str, replicas: Optional[int] = 3, **changes: Any) -> Dict[str, Any]:
    held: Dict[str, Any] = {
        "kind": "MachinePool",
        "id": name,
        "replicas": replicas,
        "instance_type": "m5.2xlarge",
        "availability_zones": ["eu-west-1a"],
    }
    held.update(changes)
    return {key: value for key, value in held.items() if value is not None}


def ingress(listening: str = "external", default: bool = True) -> Dict[str, Any]:
    return {
        "kind": "Ingress",
        "id": "r3l4",
        "default": default,
        "listening": listening,
        "dns_name": "apps.pay-hcp.example",
    }


def page(*rows: Dict[str, Any], number: int = 1, total: Optional[int] = None) -> Dict[str, Any]:
    return {
        "kind": "List",
        "page": number,
        "size": len(rows),
        "total": len(rows) if total is None else total,
        "items": list(rows),
    }


class RedHat:
    """A session that answers the token endpoint and each listing it was given,
    by the page asked for, and records every call. It answers nothing else: an
    address or a page it was not given, a cluster listing asked for without
    the service's filter, or another listing asked for with one, fails the
    test that asked. A service account that is not ``known`` is told, as Red
    Hat told one on 2026-12-27, that its username does not exist, until it has
    asked for its own account."""

    def __init__(self, *clusters: Dict[str, Any]) -> None:
        self.pages: Dict[str, List[Any]] = {}
        self.first: Dict[str, List[Any]] = {}
        self.known = True
        self.account: Any = {"kind": "Account", "id": "a", "service_account": True}
        self.token: Any = {"access_token": ACCESS_TOKEN, "expires_in": 900, "token_type": "Bearer"}
        self.posts: List[Tuple[str, Dict[str, Any]]] = []
        self.gets: List[Tuple[str, Dict[str, Any]]] = []
        self.session = MagicMock(spec=requests.Session)
        self.session.post.side_effect = self._post
        self.session.get.side_effect = self._get
        self.serve(CLUSTERS, page(*clusters))

    def serve(self, url: str, *pages: Any) -> None:
        """``pages`` are the listing's pages, in order. Each cluster of the
        service a cluster listing holds is given empty listings of its own."""
        self.pages[url] = list(pages)
        if url != CLUSTERS:
            return
        for held in pages:
            listing: Dict[str, Any] = cast(Dict[str, Any], held) if isinstance(held, dict) else {}
            rows: List[Dict[str, Any]] = listing.get("items", [])
            for row in rows:
                self._serve_children(row)

    def _serve_children(self, row: Dict[str, Any]) -> None:
        product: Dict[str, Any] = row.get("product") or {}
        if not isinstance(row.get("id"), str) or product.get("id") != "rosa":
            return
        hosted = bool(row.get("hypershift", {}).get("enabled"))
        root = f"{CLUSTERS}/{row['id']}"
        self.pages.setdefault(f"{root}/{'node_pools' if hosted else 'machine_pools'}", [page()])
        self.pages.setdefault(f"{root}/ingresses", [page()])

    def children(self, manager_id: str, kind: str, *pages: Any) -> None:
        self.serve(f"{CLUSTERS}/{manager_id}/{kind}", *pages)

    def once(self, manager_id: str, kind: str, answer: Any) -> None:
        """``answer`` is given to the next request of the listing, whatever
        page it asks for, and then the listing answers as it was served."""
        self.first.setdefault(f"{CLUSTERS}/{manager_id}/{kind}", []).append(answer)

    def _answer(self, held: Any) -> FakeResponse:
        if isinstance(held, Exception):
            raise held
        return held if isinstance(held, FakeResponse) else FakeResponse(200, held)

    def _post(self, url: str, **kwargs: Any) -> FakeResponse:
        self.posts.append((url, kwargs))
        return self._answer(self.token)

    def _get(self, url: str, **kwargs: Any) -> FakeResponse:
        self.gets.append((url, kwargs))
        params: Dict[str, Any] = kwargs["params"]
        if url == ACCOUNT_URL:
            if params:
                raise AssertionError(f"the account was asked for with {params!r}")
            answer = self._answer(self.account)
            self.known = self.known or answer.status_code == 200
            return answer
        if not self.known:
            return FakeResponse(422, UNKNOWN)
        if params.get("search") != (ocm.ROSA_SEARCH if url == CLUSTERS else None):
            raise AssertionError(f"{url} was asked for with the search {params.get('search')!r}")
        if params.get("order") != (ocm.ROSA_ORDER if url == CLUSTERS else None):
            raise AssertionError(f"{url} was asked for in the order {params.get('order')!r}")
        if self.first.get(url):
            return self._answer(self.first[url].pop(0))
        if url not in self.pages:
            raise AssertionError(f"{url} was asked for and is no listing the test serves")
        number: Any = params.get("page")
        if type(number) is not int or not 1 <= number <= len(self.pages[url]):
            raise AssertionError(f"page {number!r} of {url} was asked for and is not served")
        return self._answer(self.pages[url][number - 1])

    def urls(self) -> List[str]:
        return [url for url, _ in self.gets]

    def manager(self) -> ocm.ClusterManager:
        return ocm.ClusterManager(ocm.Credentials(CLIENT_ID, CLIENT_SECRET), self.session)

    def read(self) -> List[ocm.ManagedCluster]:
        found = self.manager().read()
        assert found is not None
        return found

    def unread(self, case: unittest.TestCase) -> str:
        """The reading is not made, and says so in the one warning returned."""
        with case.assertLogs("ardoq_sync", level="WARNING") as logged:
            case.assertIsNone(self.manager().read())
        case.assertEqual(len(logged.output), 1, logged.output)
        text = "\n".join(logged.output)
        for secret in (CLIENT_SECRET, ACCESS_TOKEN, CLIENT_ID):
            case.assertNotIn(secret, text)
        return text


class TestStandIn(unittest.TestCase):
    """The stand-in is strict, so that a request Red Hat would not be sent
    cannot pass unseen."""

    def ask(self, fake: RedHat, url: str, **params: Any) -> FakeResponse:
        answer: FakeResponse = fake.session.get(url, params=params)
        return answer

    def test_it_answers_only_what_it_was_given(self) -> None:
        fake = RedHat(cluster(), cluster("3dedicated0000000000", product={"id": "osd"}))
        root = f"{CLUSTERS}/2a3b4c5d6e7f8g9h0i1j"
        listing = {"search": ocm.ROSA_SEARCH, "order": ocm.ROSA_ORDER}
        self.assertEqual(self.ask(fake, CLUSTERS, page=1, **listing).status_code, 200)
        self.assertEqual(self.ask(fake, f"{root}/node_pools", page=1).status_code, 200)
        for url, params in (
            (CLUSTERS, {"page": 1}),
            (CLUSTERS, {"page": 1, "search": ocm.ROSA_SEARCH}),
            (CLUSTERS, {"page": 1, "search": ocm.ROSA_SEARCH, "order": "name desc"}),
            (CLUSTERS, {"page": 2, **listing}),
            (CLUSTERS, listing),
            (f"{root}/node_pools", {"page": 1, "search": ocm.ROSA_SEARCH}),
            (f"{root}/node_pools", {"page": 1, "order": ocm.ROSA_ORDER}),
            (f"{root}/machine_pools", {"page": 1}),
            (f"{CLUSTERS}/3dedicated0000000000/ingresses", {"page": 1}),
            (f"{ocm.API_BASE}/api/accounts_mgmt/v1/current_account", {"page": 1}),
        ):
            with self.assertRaises(AssertionError, msg=url):
                self.ask(fake, url, **params)


class TestToken(unittest.TestCase):
    def test_the_service_account_is_exchanged_as_red_hat_s_sdk_does(self) -> None:
        fake = RedHat()
        fake.read()
        ((url, sent),) = fake.posts
        self.assertEqual(url, ocm.TOKEN_URL)
        self.assertEqual(
            sent["data"],
            {"grant_type": "client_credentials", "client_id": CLIENT_ID, "scope": "openid"},
        )
        self.assertEqual(sent["auth"], (CLIENT_ID, CLIENT_SECRET))
        self.assertIs(sent["allow_redirects"], False)
        self.assertEqual(sent["timeout"], ocm.HTTP_TIMEOUT)

    def test_the_token_is_sent_on_each_read_and_kept_nowhere_else(self) -> None:
        fake = RedHat(cluster())
        fake.read()
        self.assertEqual(len(fake.gets), 3)
        for url, sent in fake.gets:
            self.assertTrue(url.startswith(f"{ocm.API_BASE}/api/clusters_mgmt/v1/clusters"))
            self.assertEqual(sent["headers"]["Authorization"], f"Bearer {ACCESS_TOKEN}")
            self.assertIs(sent["allow_redirects"], False)
            self.assertEqual(sent["params"]["size"], ocm.PAGE_SIZE)
        # The stand-in session has no headers to keep it on: a write would raise.
        self.assertFalse(hasattr(fake.session, "headers"))

    def test_a_refused_service_account_leaves_the_reading_unmade(self) -> None:
        for status in sorted(ocm.TOKEN_REFUSED):
            fake = RedHat(cluster())
            fake.token = FakeResponse(
                status, {"error": "unauthorized_client", "echo": CLIENT_SECRET}
            )
            with self.assertLogs(LOGGER, level="WARNING") as logged:
                self.assertIsNone(fake.manager().read())
            self.assertEqual(fake.gets, [])
            self.assertNotIn(CLIENT_SECRET, "\n".join(logged.output))

    def test_any_other_failure_of_the_exchange_leaves_the_reading_unmade(self) -> None:
        for held in (
            FakeResponse(500, {}),
            FakeResponse(302, {}),
            requests.ConnectionError("down"),
            FakeResponse(200, ["not", "an", "object"]),
            FakeResponse(200, {"token_type": "Bearer"}),
            FakeResponse(200, {"access_token": 7}),
        ):
            fake = RedHat()
            fake.token = held
            fake.unread(self)
            self.assertEqual(fake.gets, [])

    def test_neither_the_secret_nor_the_token_is_shown_or_logged(self) -> None:
        fake = RedHat(cluster())
        reader = fake.manager()
        credentials = ocm.Credentials(CLIENT_ID, CLIENT_SECRET)
        for shown in (repr(credentials), repr(reader), str(vars(reader)["_credentials"])):
            self.assertNotIn(CLIENT_SECRET, shown)
            self.assertNotIn(CLIENT_ID, shown)
        with self.assertLogs(LOGGER, level="DEBUG") as logged:
            found = reader.read()
        text = "\n".join(logged.output) + repr(found)
        for secret in (CLIENT_SECRET, ACCESS_TOKEN):
            self.assertNotIn(secret, text)

    def test_both_hosts_are_fixed_and_https(self) -> None:
        self.assertEqual(
            ocm.TOKEN_URL,
            "https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token",
        )
        self.assertEqual(ocm.API_BASE, "https://api.openshift.com")


class TestListing(unittest.TestCase):
    def test_only_the_clusters_of_the_service_are_asked_for_and_kept(self) -> None:
        fake = RedHat(
            cluster(),
            cluster("3dedicated0000000000", product={"id": "osd"}),
            cluster("4noproduct0000000000", product=None),
        )
        self.assertEqual([found.manager_id for found in fake.read()], ["2a3b4c5d6e7f8g9h0i1j"])
        # Red Hat is asked for the service's clusters alone, and what it
        # answers is still checked: a filter it ignored lets no other in.
        self.assertEqual(ocm.ROSA_SEARCH, "product.id = 'rosa'")
        searches = [sent["params"].get("search") for _, sent in fake.gets]
        self.assertEqual(searches, [ocm.ROSA_SEARCH, None, None])

    def test_the_listing_is_asked_for_in_an_order_that_holds_between_pages(self) -> None:
        # Without one the API states that the order is undefined, and pages of
        # an undefined order may repeat a cluster or miss one.
        fake = RedHat(cluster())
        fake.read()
        self.assertEqual(ocm.ROSA_ORDER, "id")
        orders = [sent["params"].get("order") for _, sent in fake.gets]
        self.assertEqual(orders, [ocm.ROSA_ORDER, None, None])

    def test_a_cluster_listed_twice_is_read_once(self) -> None:
        fake = RedHat()
        with patch.object(ocm, "PAGE_SIZE", 2):
            fake.serve(
                CLUSTERS,
                page(cluster("a2", name="second"), cluster("a1"), total=4),
                page(cluster("a1", name="moved"), cluster("a2"), number=2, total=4),
            )
            found = fake.read()
        self.assertEqual([held.manager_id for held in found], ["a1", "a2"])
        self.assertEqual([held.name for held in found], ["pay-hcp", "second"])
        self.assertEqual(len(fake.gets), 2 + 4)

    def test_a_listing_is_read_to_its_last_page(self) -> None:
        fake = RedHat()
        with patch.object(ocm, "PAGE_SIZE", 2):
            fake.serve(
                CLUSTERS,
                page(cluster("a1"), cluster("a2"), total=3),
                page(cluster("a3"), number=2, total=3),
            )
            self.assertEqual([found.manager_id for found in fake.read()], ["a1", "a2", "a3"])
        asked = [sent["params"]["page"] for url, sent in fake.gets if url == CLUSTERS]
        self.assertEqual(asked, [1, 2])

    def test_a_full_last_page_ends_at_the_total(self) -> None:
        fake = RedHat()
        with patch.object(ocm, "PAGE_SIZE", 2):
            fake.serve(CLUSTERS, page(cluster("a1"), cluster("a2"), total=2))
            self.assertEqual(len(fake.read()), 2)
        self.assertEqual(fake.urls().count(CLUSTERS), 1)

    def test_pages_smaller_than_asked_for_are_read_to_the_total(self) -> None:
        fake = RedHat()
        fake.serve(
            CLUSTERS,
            page(cluster("a1"), total=3),
            page(cluster("a2"), number=2, total=3),
            page(cluster("a3"), number=3, total=3),
        )
        self.assertEqual([found.manager_id for found in fake.read()], ["a1", "a2", "a3"])

    def test_an_empty_page_ends_a_listing_whatever_its_total(self) -> None:
        fake = RedHat()
        fake.serve(CLUSTERS, page(cluster("a1"), total=5), page(number=2, total=5))
        self.assertEqual(len(fake.read()), 1)
        self.assertEqual(fake.urls().count(CLUSTERS), 2)

    def test_a_token_that_lapses_is_renewed_each_time_it_does(self) -> None:
        fake = RedHat(cluster("a1"), cluster("a2"))
        fake.children("a1", "node_pools", page(node_pool("workers")))
        fake.children("a2", "ingresses", page(ingress("internal")))
        fake.once("a1", "node_pools", FakeResponse(401, {}))
        fake.once("a2", "ingresses", FakeResponse(401, {}))
        with self.assertNoLogs("ardoq_sync", level="WARNING"):
            first, second = fake.read()
        self.assertEqual(first.fields["rosa_worker_count"], 2)
        self.assertEqual(second.fields["rosa_ingress_listening"], "internal")
        self.assertEqual(len(fake.posts), 3)

    def test_a_token_a_renewal_does_not_mend_leaves_that_listing_unsaid(self) -> None:
        fake = RedHat(cluster("a1"), cluster("a2"))
        fake.children("a1", "node_pools", FakeResponse(401, {}))
        fake.children("a2", "node_pools", page(node_pool("workers")))
        with self.assertLogs(LOGGER, level="WARNING") as logged:
            first, second = fake.read()
        self.assertEqual(len(logged.output), 1)
        self.assertEqual(first.fields["rosa_worker_pools"], NOT_REPORTED)
        self.assertEqual(first.fields["rosa_version"], "4.17.9")
        # Every other cluster is read as it would have been.
        self.assertEqual(second.fields["rosa_worker_count"], 2)
        self.assertEqual(len(fake.posts), 2)

    def test_the_renewals_of_one_reading_are_bounded(self) -> None:
        names = [f"a{number}" for number in range(4)]
        fake = RedHat(*(cluster(name) for name in names))
        for name in names:
            fake.children(name, "node_pools", FakeResponse(401, {}))
        with patch.object(ocm, "MAX_RENEWALS", 2), self.assertLogs(LOGGER, level="WARNING"):
            found = fake.read()
        self.assertEqual(len(fake.posts), 1 + 2)
        self.assertEqual(
            [held.fields["rosa_worker_pools"] for held in found], [NOT_REPORTED] * len(names)
        )
        self.assertGreaterEqual(ocm.MAX_RENEWALS, 2)

    def test_a_cluster_listing_still_refused_after_a_renewal_is_unmade(self) -> None:
        fake = RedHat()
        fake.serve(CLUSTERS, FakeResponse(401, {}))
        fake.unread(self)
        self.assertEqual((len(fake.posts), len(fake.gets)), (2, 2))

    def test_an_account_red_hat_does_not_know_yet_asks_for_itself_once(self) -> None:
        fake = RedHat(cluster())
        fake.known = False
        self.assertEqual(len(fake.read()), 1)
        self.assertEqual(fake.urls()[:3], [CLUSTERS, ACCOUNT_URL, CLUSTERS])
        _, sent = fake.gets[1]
        self.assertEqual(sent["params"], {})
        self.assertEqual(sent["headers"]["Authorization"], f"Bearer {ACCESS_TOKEN}")
        self.assertIs(sent["allow_redirects"], False)

    def test_an_account_red_hat_knows_does_not_ask_for_itself(self) -> None:
        fake = RedHat(cluster())
        fake.read()
        self.assertNotIn(ACCOUNT_URL, fake.urls())

    def test_an_account_red_hat_never_comes_to_know_leaves_the_reading_unmade(self) -> None:
        fake = RedHat()
        fake.serve(CLUSTERS, FakeResponse(422, UNKNOWN))
        self.assertIn("status 422. The account request answered status 200.", fake.unread(self))
        self.assertEqual(fake.urls(), [CLUSTERS, ACCOUNT_URL, CLUSTERS])
        for held, said in (
            (FakeResponse(403, {}), "status 422. The account request answered status 403."),
            (FakeResponse(500, {}), "status 422. The account request answered status 500."),
            (requests.Timeout("slow"), "account request failed"),
        ):
            fake = RedHat()
            fake.known = False
            fake.account = held
            self.assertIn(said, fake.unread(self))
            self.assertEqual(fake.urls(), [CLUSTERS, ACCOUNT_URL])

    def test_only_the_first_request_for_clusters_makes_the_account_known(self) -> None:
        fake = RedHat()
        with patch.object(ocm, "PAGE_SIZE", 1):
            fake.serve(CLUSTERS, page(cluster("a1"), total=2), FakeResponse(422, UNKNOWN))
            fake.unread(self)
        self.assertEqual(fake.urls(), [CLUSTERS, CLUSTERS])
        fake = RedHat(cluster("a1"))
        fake.children("a1", "node_pools", FakeResponse(422, UNKNOWN))
        fake.unread(self)
        self.assertNotIn(ACCOUNT_URL, fake.urls())

    def test_a_listing_longer_than_its_bound_leaves_the_reading_unmade(self) -> None:
        fake = RedHat()
        with patch.object(ocm, "PAGE_SIZE", 1), patch.object(ocm, "MAX_CLUSTER_PAGES", 3):
            fake.serve(CLUSTERS, *(page(cluster(f"a{number}"), total=99) for number in range(1, 5)))
            fake.unread(self)
        self.assertEqual(fake.urls(), [CLUSTERS] * 3)

    def test_a_refused_listing_leaves_the_reading_unmade(self) -> None:
        for status in sorted(ocm.REFUSED):
            fake = RedHat()
            fake.serve(CLUSTERS, FakeResponse(status, {"kind": "Error"}))
            fake.unread(self)

    def test_any_other_failure_of_the_listing_leaves_the_reading_unmade(self) -> None:
        for held in (
            FakeResponse(500, {}),
            FakeResponse(404, {}),
            FakeResponse(302, {}),
            requests.Timeout("slow"),
            requests.ConnectionError("down"),
            FakeResponse(200, [cluster()]),
            FakeResponse(200, {"items": {"id": "a1"}}),
        ):
            fake = RedHat()
            fake.serve(CLUSTERS, held)
            fake.unread(self)

    def test_a_hosted_cluster_s_node_pools_and_ingresses_are_read(self) -> None:
        fake = RedHat(cluster())
        fake.read()
        root = f"{CLUSTERS}/2a3b4c5d6e7f8g9h0i1j"
        self.assertEqual(fake.urls(), [CLUSTERS, f"{root}/node_pools", f"{root}/ingresses"])

    def test_a_classic_cluster_s_machine_pools_are_read(self) -> None:
        fake = RedHat(classic())
        fake.read()
        root = f"{CLUSTERS}/1classic000000000000"
        self.assertEqual(fake.urls(), [CLUSTERS, f"{root}/machine_pools", f"{root}/ingresses"])

    def test_an_id_of_another_form_is_put_in_no_address(self) -> None:
        for held in ("../accounts", "a/b", "a?b", "", "x" * 65, 7):
            fake = RedHat(cluster(), cluster(held))  # type: ignore[arg-type]
            self.assertEqual(len(fake.read()), 1)
            self.assertEqual(len(fake.gets), 3)

    def test_pools_or_ingresses_refused_or_missing_are_not_reported(self) -> None:
        for status in sorted(ocm.NOT_SERVED):
            fake = RedHat(cluster())
            fake.children("2a3b4c5d6e7f8g9h0i1j", "node_pools", FakeResponse(status, {}))
            fake.children("2a3b4c5d6e7f8g9h0i1j", "ingresses", FakeResponse(status, {}))
            with self.assertLogs(LOGGER, level="WARNING") as logged:
                (found,) = fake.read()
            self.assertEqual(len(logged.output), 2)
            self.assertEqual(found.fields["rosa_worker_pools"], NOT_REPORTED)
            self.assertNotIn("rosa_worker_count", found.fields)
            self.assertEqual(found.fields["rosa_ingress_listening"], NOT_REPORTED)
            self.assertEqual(found.fields["rosa_version"], "4.17.9")

    def test_any_other_failure_of_a_cluster_s_listing_leaves_the_reading_unmade(self) -> None:
        # Whole or unmade: a cluster half read would be pushed as if it were whole.
        for held in (FakeResponse(500, {}), requests.Timeout("slow"), FakeResponse(200, [])):
            fake = RedHat(cluster())
            fake.children("2a3b4c5d6e7f8g9h0i1j", "ingresses", held)
            fake.unread(self)

    def test_beyond_the_bound_a_cluster_s_pools_are_not_read(self) -> None:
        fake = RedHat(cluster("a1"), cluster("a2"))
        with patch.object(ocm, "MAX_CLUSTERS", 1), self.assertLogs(LOGGER, level="WARNING"):
            first, second = fake.read()
        self.assertEqual(first.fields["rosa_worker_pools"], NONE)
        self.assertEqual(second.fields["rosa_worker_pools"], NOT_REPORTED)
        self.assertEqual(second.fields["rosa_ingress_listening"], NOT_REPORTED)
        self.assertEqual(len(fake.gets), 3)


class TestFields(unittest.TestCase):
    def test_a_hosted_cluster_says_what_its_record_holds(self) -> None:
        fake = RedHat(cluster())
        fake.children(
            "2a3b4c5d6e7f8g9h0i1j",
            "node_pools",
            page(
                node_pool("workers"),
                node_pool("burst", None, autoscaling={"min_replica": 1, "max_replica": 4}),
            ),
        )
        fake.children("2a3b4c5d6e7f8g9h0i1j", "ingresses", page(ingress("internal")))
        (found,) = fake.read()
        self.assertEqual(
            found.fields,
            {
                "rosa_cluster_manager_id": "2a3b4c5d6e7f8g9h0i1j",
                "rosa_cluster_name": "pay-hcp",
                "rosa_state": "ready",
                "rosa_version": "4.17.9",
                "rosa_channel_group": "stable",
                "rosa_available_upgrades": "4.17.10, 4.17.12",
                "rosa_region": "eu-west-1",
                "rosa_aws_account_id": ACCOUNT,
                "rosa_control_plane": ocm.HOSTED,
                "rosa_api_listening": "internal",
                "rosa_ingress_listening": "internal",
                "rosa_private_link": "Yes",
                "rosa_multi_az": "Yes",
                "rosa_fips": "No",
                "rosa_worker_pools": "burst: 1 to 4 autoscaled m5.xlarge, workers: 2 m5.xlarge",
                "rosa_limited_support_reasons": 1,
            },
        )
        self.assertEqual(found.external_id, "9f8e7d6c-5b4a-4321-8fed-cba987654321")
        self.assertEqual(found.region, "eu-west-1")
        self.assertEqual(found.name, "pay-hcp")

    def test_every_field_is_one_the_registry_maps(self) -> None:
        fake = RedHat(cluster())
        fake.children("2a3b4c5d6e7f8g9h0i1j", "node_pools", page(node_pool("workers")))
        (found,) = fake.read()
        self.assertEqual(set(found.fields) | {CLUSTER_MANAGER_RECORD_LEAF}, set(ROSA_LEAVES))
        for leaf in ROSA_LEAVES:
            self.assertIn(PLATFORM_PATH_PREFIX + leaf, OPENSHIFT_ATTRIBUTE_FIELDS)

    def test_fixed_pools_are_summed(self) -> None:
        fake = RedHat(cluster())
        fake.children(
            "2a3b4c5d6e7f8g9h0i1j", "node_pools", page(node_pool("a", 2), node_pool("b", 5))
        )
        (found,) = fake.read()
        self.assertEqual(found.fields["rosa_worker_count"], 7)

    def test_a_classic_cluster_counts_the_pool_it_was_installed_with_once(self) -> None:
        listed_with = RedHat(classic())
        listed_with.children(
            "1classic000000000000",
            "machine_pools",
            page(machine_pool("worker"), machine_pool("infra", 2)),
        )
        (found,) = listed_with.read()
        self.assertEqual(
            found.fields["rosa_worker_pools"], "infra: 2 m5.2xlarge, worker: 3 m5.2xlarge"
        )
        self.assertEqual(found.fields["rosa_worker_count"], 5)
        self.assertEqual(found.fields["rosa_control_plane"], ocm.CLASSIC)
        left_out = RedHat(classic())
        left_out.children("1classic000000000000", "machine_pools", page(machine_pool("infra", 2)))
        (found,) = left_out.read()
        self.assertEqual(
            found.fields["rosa_worker_pools"], "infra: 2 m5.2xlarge, worker: 3 m5.xlarge"
        )
        self.assertEqual(found.fields["rosa_worker_count"], 5)

    def test_a_classic_cluster_that_scales_says_its_range(self) -> None:
        nodes = {
            "autoscale_compute": {"min_replicas": 3, "max_replicas": 9},
            "compute_machine_type": {"id": "m5.xlarge"},
        }
        fake = RedHat(classic(nodes=nodes))
        (found,) = fake.read()
        self.assertEqual(found.fields["rosa_worker_pools"], "worker: 3 to 9 autoscaled m5.xlarge")
        self.assertNotIn("rosa_worker_count", found.fields)
        self.assertIsNone(ocm.default_pool({}))

    def test_what_the_record_does_not_say_is_not_reported(self) -> None:
        fake = RedHat({"id": "bare0", "product": {"id": "rosa"}})
        (found,) = fake.read()
        said = dict(found.fields)
        self.assertEqual(said.pop("rosa_cluster_manager_id"), "bare0")
        self.assertEqual(said.pop("rosa_worker_pools"), NONE)
        self.assertEqual(said.pop("rosa_ingress_listening"), NONE)
        self.assertEqual(set(said.values()), {NOT_REPORTED})
        self.assertNotIn("rosa_limited_support_reasons", said)

    def test_a_version_with_no_upgrade_says_none(self) -> None:
        version: Dict[str, Any] = {"raw_id": "4.17.12", "available_upgrades": []}
        fake = RedHat(cluster(version=version, openshift_version=None))
        (found,) = fake.read()
        self.assertEqual(found.fields["rosa_available_upgrades"], NONE)
        self.assertEqual(found.fields["rosa_version"], "4.17.12")
        self.assertEqual(found.fields["rosa_channel_group"], NOT_REPORTED)

    def test_ingresses_that_differ_say_mixed(self) -> None:
        fake = RedHat(cluster())
        fake.children(
            "2a3b4c5d6e7f8g9h0i1j",
            "ingresses",
            page(ingress("internal"), ingress("external", default=False)),
        )
        (found,) = fake.read()
        self.assertEqual(found.fields["rosa_ingress_listening"], ocm.MIXED)

    def test_the_account_is_the_record_s_or_the_installer_role_s(self) -> None:
        role = f"arn:aws:iam::111111111111:role/{ROLE_NAME}"
        self.assertEqual(ocm.aws_account({"account_id": ACCOUNT}), ACCOUNT)
        self.assertEqual(ocm.aws_account({"sts": {"role_arn": role}}), "111111111111")
        self.assertEqual(
            ocm.aws_account({"sts": {"role_arn": role.replace("aws", "aws-us-gov")}}),
            "111111111111",
        )
        for held in (
            {"account_id": "12345"},
            {"account_id": 7},
            {"sts": {"role_arn": "arn:aws:iam::12:role/x"}},
            {"sts": {"role_arn": f"=cmd arn:aws:iam::{ACCOUNT}:role/x"}},
            {},
        ):
            self.assertEqual(ocm.aws_account(held), "")

    def test_no_secret_of_the_record_is_kept(self) -> None:
        fake = RedHat(cluster())
        fake.children("2a3b4c5d6e7f8g9h0i1j", "node_pools", page(node_pool("workers")))
        (found,) = fake.read()
        shown = repr(found)
        for secret in (
            ACCESS_KEY,
            PASSWORD_FILE,
            TRUST_BUNDLE,
            ROLE_NAME,
            "subnet-stand-in",
            "profile-stand-in",
            "console-openshift-console",
            "sub-stand-in",
        ):
            self.assertNotIn(secret, shown)

    def test_a_formula_or_a_control_character_is_not_kept_as_written(self) -> None:
        fake = RedHat(cluster(name="=HYPERLINK(1)\x07", state="\x1bready"))
        (found,) = fake.read()
        self.assertEqual(found.fields["rosa_cluster_name"], "'=HYPERLINK(1)")
        self.assertEqual(found.fields["rosa_state"], "ready")

    def test_the_pools_and_upgrades_kept_are_bounded_and_both_say_so(self) -> None:
        listed_upgrades = ocm.MAX_UPGRADES + 5
        version = {"available_upgrades": [f"4.18.{index}" for index in range(listed_upgrades)]}
        fake = RedHat(cluster(version=version))
        total = ocm.MAX_POOLS + 5
        pools = [node_pool(f"pool-{index:03d}", 1) for index in range(total)]
        fake.children("2a3b4c5d6e7f8g9h0i1j", "node_pools", page(*pools))
        with self.assertLogs(
            "ardoq_sync.connectors.openshift_cluster_manager", "WARNING"
        ) as logged:
            (found,) = fake.read()
        self.assertEqual(len(logged.output), 1)
        # A sum of the first pools alone would be read as the cluster's.
        self.assertNotIn("rosa_worker_count", found.fields)
        self.assertTrue(
            found.fields["rosa_worker_pools"].endswith(
                f"({ocm.TRUNCATED}: {ocm.MAX_POOLS} of {total} pools)"
            )
        )
        upgrades = found.fields["rosa_available_upgrades"]
        self.assertTrue(
            upgrades.endswith(f" ({ocm.TRUNCATED}: {ocm.MAX_UPGRADES} of {listed_upgrades})")
        )
        self.assertEqual(upgrades.count("4.18."), ocm.MAX_UPGRADES)
        version["available_upgrades"] = version["available_upgrades"][: ocm.MAX_UPGRADES]
        fake = RedHat(cluster(version=version))
        fake.children("2a3b4c5d6e7f8g9h0i1j", "node_pools", page(*pools[: ocm.MAX_POOLS]))
        (found,) = fake.read()
        self.assertEqual(found.fields["rosa_worker_count"], ocm.MAX_POOLS)
        self.assertNotIn(ocm.TRUNCATED, found.fields["rosa_available_upgrades"])
        self.assertEqual(len(found.fields["rosa_available_upgrades"].split(", ")), ocm.MAX_UPGRADES)


def managed(manager_id: str, external_id: str = "", server: str = "") -> ocm.ManagedCluster:
    return ocm.ManagedCluster(
        manager_id, external_id, f"name-{manager_id}", server, "eu-west-1", {"rosa_state": "ready"}
    )


class TestJoin(unittest.TestCase):
    def test_a_cluster_is_the_record_that_names_its_cluster_id(self) -> None:
        platform: Dict[str, Any] = {"cluster_id": CLUSTER_ID.upper(), "managed_service": "x"}
        alone = ocm.join([(SERVER, platform)], [managed("a1", CLUSTER_ID), managed("a2", "other")])
        self.assertEqual([found.manager_id for found in alone], ["a2"])
        self.assertEqual(platform[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_FOUND)
        self.assertEqual(platform["managed_service"], ROSA_SERVICE)
        self.assertEqual(platform["rosa_state"], "ready")
        self.assertEqual(platform["cluster_id"], CLUSTER_ID.upper())

    def test_failing_that_it_is_the_record_of_its_api_server(self) -> None:
        for server, held in (
            ("https://api.shop.example:6443", "https://API.shop.example.:6443/"),
            ("https://api.shop.example", "https://api.shop.example:443"),
        ):
            # The cluster reports no ID, or the record states none.
            for own, external in ((NOT_REPORTED, "other"), (7, "other"), (CLUSTER_ID, "")):
                platform: Dict[str, Any] = {"cluster_id": own}
                alone = ocm.join([(server, platform)], [managed("a1", external, held)])
                self.assertEqual(alone, [])
                self.assertEqual(platform[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_FOUND)

    def test_two_ids_that_differ_are_two_clusters_whatever_the_address(self) -> None:
        # A cluster rebuilt at the address of one Red Hat still lists.
        platform: Dict[str, Any] = {"cluster_id": CLUSTER_ID, "managed_service": "Not confirmed"}
        other = "0a1b2c3d-0000-4000-8000-000000000000"
        alone = ocm.join([(SERVER, platform)], [managed("a1", other, SERVER)])
        self.assertEqual([found.manager_id for found in alone], ["a1"])
        self.assertEqual(platform[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_NOT_LISTED)
        self.assertEqual(platform["managed_service"], "Not confirmed")
        self.assertNotIn("rosa_state", platform)

    def test_an_id_claimed_from_another_address_is_not_the_record_s_and_says_so(self) -> None:
        # Any cluster can state another's ID: a development cluster that states
        # production's would take production's record, and its component. It
        # may as well be production read by another name, so it says which.
        prod = "https://api.prod.example:6443"
        listed_cluster = managed("a1", CLUSTER_ID, prod)
        other = managed("a2", "0a1b2c3d-0000-4000-8000-000000000000", "https://api.x.example")
        claimed: List[Dict[str, Any]] = [
            {"cluster_id": CLUSTER_ID, "managed_service": "Not confirmed"} for _ in range(3)
        ]
        read = [
            ("https://api.dev.example:6443", claimed[0]),
            # No port stated is the port https implies, which is not 6443.
            ("https://api.prod.example", claimed[1]),
            ("https://api-int.prod.example:6443", claimed[2]),
            ("https://api.y.example", {"cluster_id": "1b1b2c3d-0000-4000-8000-000000000000"}),
        ]
        with self.assertLogs("ardoq_sync.connectors.openshift_cluster_manager") as logged:
            alone = ocm.join(read, [listed_cluster, other])
        self.assertEqual(alone, [listed_cluster, other])
        (line,) = logged.output
        self.assertIn("3 clusters read", line)
        self.assertNotIn("prod.example", line)
        for platform in claimed:
            self.assertEqual(
                platform,
                {
                    "cluster_id": CLUSTER_ID,
                    "managed_service": "Not confirmed",
                    CLUSTER_MANAGER_RECORD_LEAF: ocm.RECORD_ELSEWHERE,
                },
            )
        self.assertEqual(read[3][1][CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_NOT_LISTED)
        self.assertEqual(ocm.RECORD_ELSEWHERE, "Listed at another address")
        # Read from the address the record names, it is the record's.
        for server in (prod, "https://API.prod.example.:6443/"):
            true: Dict[str, Any] = {"cluster_id": CLUSTER_ID}
            with self.assertNoLogs("ardoq_sync", level="WARNING"):
                self.assertEqual(ocm.join([(server, true)], [listed_cluster]), [])
            self.assertEqual(true[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_FOUND)

    def test_the_port_https_implies_is_the_same_stated_or_not(self) -> None:
        for read_from, stated in (
            ("https://api.pay.example", "https://api.pay.example:443"),
            ("https://api.pay.example:443", "https://api.pay.example"),
            ("https://api.pay.example:443/", "https://api.pay.example:443"),
        ):
            platform: Dict[str, Any] = {"cluster_id": CLUSTER_ID}
            self.assertEqual(
                ocm.join([(read_from, platform)], [managed("a1", CLUSTER_ID, stated)]), []
            )
            self.assertEqual(platform[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_FOUND)

    def test_a_record_is_taken_once_whatever_the_order_of_either_list(self) -> None:
        records = [
            managed("a3", "", SERVER),
            managed("a1", CLUSTER_ID),
            managed("a2", CLUSTER_ID),
            managed("a1", "0a1b2c3d-0000-4000-8000-000000000000"),
        ]
        said: List[Tuple[List[str], List[str]]] = []
        for listed_order in (records, records[::-1]):
            for flip in (False, True):
                first: Dict[str, Any] = {"cluster_id": CLUSTER_ID}
                second: Dict[str, Any] = {"cluster_id": NOT_REPORTED}
                read = [("https://api.one.example", first), (SERVER, second)]
                alone = ocm.join(read[::-1] if flip else read, listed_order)
                # A cluster manager ID listed twice is one cluster.
                self.assertEqual(len({held.manager_id for held in alone}), len(alone))
                said.append(
                    (
                        [held.manager_id for held in alone],
                        [
                            str(platform.get("rosa_cluster_manager_id", platform.get("rosa_state")))
                            + platform[CLUSTER_MANAGER_RECORD_LEAF]
                            for platform in (first, second)
                        ],
                    )
                )
        self.assertEqual([entry[0] for entry in said], [["a1"]] * 4)
        self.assertEqual(len({str(entry) for entry in said}), 1)

    def test_not_reported_is_no_id_and_is_looked_up_as_none(self) -> None:
        for said in (NOT_REPORTED, NOT_REPORTED.lower(), "", "  ", "none", "x", None):
            platform: Dict[str, Any] = {"cluster_id": said}
            record = managed("a1", str(said).strip().lower(), "https://api.prod.example:6443")
            alone = ocm.join([("https://api.dev.example:6443", platform)], [record])
            self.assertEqual(alone, [record], said)
            self.assertEqual(platform[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_NOT_LISTED)

    def test_a_cluster_none_lists_says_so_and_is_left_as_it_was(self) -> None:
        for server, held in (
            ("https://api.shop.example:6443", "https://api.shop.example:443"),
            ("https://api.shop.example:6443", "http://api.shop.example:6443"),
            ("https://api.shop.example:6443", "https://api.shop.example:port"),
            ("", ""),
        ):
            platform: Dict[str, Any] = {"cluster_id": 7, "managed_service": "Not confirmed"}
            alone = ocm.join([(server, platform)], [managed("a1", "", held)])
            self.assertEqual(len(alone), 1)
            self.assertEqual(
                platform,
                {
                    "cluster_id": 7,
                    "managed_service": "Not confirmed",
                    CLUSTER_MANAGER_RECORD_LEAF: ocm.RECORD_NOT_LISTED,
                },
            )

    def test_a_record_two_clusters_claim_is_given_to_neither(self) -> None:
        for record in (managed("a1", CLUSTER_ID, SERVER), managed("a1", CLUSTER_ID)):
            first: Dict[str, Any] = {"cluster_id": CLUSTER_ID, "managed_service": "Not confirmed"}
            second: Dict[str, Any] = {"cluster_id": CLUSTER_ID, "managed_service": "Not confirmed"}
            third: Dict[str, Any] = {"cluster_id": "0a1b2c3d-0000-4000-8000-000000000000"}
            read = [(SERVER, first), (SERVER, second), (SERVER, third)]
            with self.assertLogs("ardoq_sync.connectors.openshift_cluster_manager") as logged:
                alone = ocm.join(read, [record])
            self.assertEqual(len(logged.output), 1)
            # It stands alone, marked: it is not known to be either's component.
            self.assertEqual(alone, [dataclasses.replace(record, contested=True)])
            self.assertFalse(record.contested)
            for platform in (first, second):
                self.assertEqual(platform[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_CONTESTED)
                self.assertEqual(platform["managed_service"], "Not confirmed")
                self.assertNotIn("rosa_state", platform)
        self.assertNotIn(ocm.RECORD_CONTESTED, (ocm.RECORD_FOUND, ocm.RECORD_NOT_LISTED))

    def test_a_cluster_that_states_no_id_may_be_a_record_that_states_no_address(self) -> None:
        # Only its ID could tell such a record from the cluster, which reports
        # none: no reading made this run can say whether it is the cluster.
        untold = managed("a1", CLUSTER_ID)
        elsewhere = managed("a2", "0a1b2c3d-0000-4000-8000-000000000000", "https://api.x.example")
        unnamed = managed("a3")
        for own in (NOT_REPORTED, "", None):
            platform: Dict[str, Any] = {"cluster_id": own}
            alone = ocm.join([(SERVER, platform)], [untold, elsewhere, unnamed])
            self.assertEqual(platform[CLUSTER_MANAGER_RECORD_LEAF], NOT_REPORTED, own)
            self.assertEqual(
                [(held.manager_id, held.undecided) for held in alone],
                [("a1", True), ("a2", False), ("a3", False)],
            )
        # A cluster that reports its ID is told from it either way.
        platform = {"cluster_id": "1b1b2c3d-0000-4000-8000-000000000000"}
        (held,) = ocm.join([(SERVER, platform)], [untold])
        self.assertFalse(held.undecided)
        self.assertEqual(platform[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_NOT_LISTED)
        # A record that states an address is told by it.
        platform = {"cluster_id": NOT_REPORTED}
        (held,) = ocm.join([(SERVER, platform)], [elsewhere])
        self.assertFalse(held.undecided)
        self.assertEqual(platform[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_NOT_LISTED)
        # One another cluster took is no one else's to be.
        taken: Dict[str, Any] = {"cluster_id": CLUSTER_ID}
        unsure: Dict[str, Any] = {"cluster_id": NOT_REPORTED}
        self.assertEqual(ocm.join([(SERVER, taken), (OTHER_SERVER, unsure)], [untold]), [])
        self.assertEqual(unsure[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_NOT_LISTED)

    def test_of_two_records_with_one_id_the_first_is_taken(self) -> None:
        platform: Dict[str, Any] = {"cluster_id": CLUSTER_ID}
        alone = ocm.join(
            [(SERVER, platform)], [managed("a1", CLUSTER_ID), managed("a2", CLUSTER_ID)]
        )
        self.assertEqual([found.manager_id for found in alone], ["a2"])


class TestKubernetesSource(ConfigSandbox):
    """The reading as the Kubernetes source makes it."""

    entries: Tuple[Dict[str, Any], ...] = ()

    def tree(
        self,
        red_hat: Optional[RedHat],
        flags: Optional[Dict[str, bool]] = None,
        read_cluster: bool = True,
    ) -> Tuple[Dict[str, ResourceNode], KubernetesConnector]:
        fake = OpenShiftCluster()
        for other in self.entries[1:]:
            also_at(fake, other["server"])
        manager = red_hat.manager() if red_hat is not None else None
        reader = KubernetesConnector(
            fake.session,
            parse_clusters(listed(*self.entries)) if read_cluster else (),
            flags=FakeFlags(**(BOTH_ON if flags is None else flags)),
            manager=manager,
        )
        self.addCleanup(reader.close)
        return by_id(reader.fetch_resource_tree()), reader

    def test_a_cluster_read_here_takes_its_record_and_says_the_service(self) -> None:
        nodes, reader = self.tree(RedHat(own_record(), classic()))
        held = fields(nodes[ROOT])
        self.assertEqual(held[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_FOUND)
        self.assertEqual(held["managed_service"], ROSA_SERVICE)
        self.assertEqual(held["rosa_cluster_name"], "pay-hcp")
        self.assertEqual(held["rosa_aws_account_id"], ACCOUNT)
        # What the cluster says of itself is its own still.
        self.assertEqual(held["version"], "4.17.9")
        self.assertEqual(held["cluster_id"], CLUSTER_ID)
        self.assertEqual(
            [node.id for node in nodes.values() if node.resource_type == MANAGED_CLUSTER_TYPE],
            [f"{MANAGED_ID_PREFIX}1classic000000000000"],
        )
        self.assertNotIn(MANAGED_CLUSTER_TYPE, reader.read_report().unread_resource_types)

    def test_a_cluster_not_read_here_stands_alone(self) -> None:
        nodes, _ = self.tree(RedHat(classic()))
        self.assertEqual(fields(nodes[ROOT])[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_NOT_LISTED)
        self.assertNotEqual(fields(nodes[ROOT])["managed_service"], ROSA_SERVICE)
        alone = nodes[CLASSIC_ALONE]
        self.assertEqual(alone.resource_type, MANAGED_CLUSTER_TYPE)
        self.assertEqual(
            (alone.name, alone.depth, alone.parent_id), ("shop-classic (ROSA)", 0, None)
        )
        self.assertEqual(alone.source, "Kubernetes")
        self.assertEqual(alone.extra_fields["region"], "eu-west-1")
        self.assertEqual(alone.extra_fields["distribution"], "OpenShift")
        self.assertEqual(
            alone.extra_fields["server"], "https://api.shop.x1y2.p1.openshiftapps.example:6443"
        )
        held = fields(alone)
        self.assertEqual(held["managed_service"], ROSA_SERVICE)
        self.assertEqual(held[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_FOUND)
        self.assertEqual(held["cluster_id"], "9f8e7d6c-5b4a-4321-8fed-cba987654321")
        self.assertEqual(held["rosa_control_plane"], ocm.CLASSIC)
        self.assertEqual(
            DEFAULT_TYPE_REGISTRY[f"Kubernetes_{MANAGED_CLUSTER_TYPE}_0"], "Kubernetes Cluster"
        )

    def test_with_no_cluster_read_the_listed_ones_are_the_tree(self) -> None:
        nodes, _ = self.tree(RedHat(cluster(name=""), classic()), read_cluster=False)
        self.assertEqual(sorted(nodes), [CLASSIC_ALONE, HOSTED_ALONE])
        self.assertEqual(nodes[HOSTED_ALONE].name, "2a3b4c5d6e7f8g9h0i1j (ROSA)")

    def test_a_listed_cluster_cannot_take_a_configured_cluster_s_name_or_id(self) -> None:
        # A configured cluster's name is a DNS label and its ID follows from
        # it: the listed cluster's hold what no label can.
        self.entries = (
            entry(),
            entry(name="rosa-1classic000000000000", server=OTHER_SERVER),
            entry(name="shop-classic", server=THIRD_SERVER),
        )
        fake = RedHat(classic(), classic("5shop000000000000000", name="shop"))
        found = list(self.tree(fake)[0].values())
        roots = [(node.id, node.name) for node in found if node.depth == 0]
        self.assertEqual(len({node_id for node_id, _ in roots}), 5)
        self.assertEqual(len({name for _, name in roots}), 5)
        self.assertEqual(
            sorted(roots),
            [
                ("kubernetes-rosa-1classic000000000000", "rosa-1classic000000000000"),
                (CLASSIC_ALONE, "shop-classic (ROSA)"),
                (f"{MANAGED_ID_PREFIX}5shop000000000000000", "shop (ROSA)"),
                (ROOT, "shop"),
                ("kubernetes-shop-classic", "shop-classic"),
            ],
        )
        self.assertEqual(qualify_duplicate_names(found), 0)
        for name in ("shop", "rosa-1classic000000000000", "a" * 63):
            self.assertEqual(len(parse_clusters(listed(entry(name=name)))), 1)
        for held in (f"shop{MANAGED_NAME_SUFFIX}", MANAGED_ID_PREFIX.removeprefix("kubernetes-")):
            with self.assertRaises(ConfigurationError):
                parse_clusters(listed(entry(name=held)))

    def test_the_address_kept_is_the_host_and_port_and_nothing_else(self) -> None:
        for written in (
            "https://user:password-stand-in@api.shop.example:6443/path?token=stand-in#part",
            "https://API.shop.example.:6443/",
        ):
            record = classic(api={"url": written, "listening": "external"})
            nodes, _ = self.tree(RedHat(record), read_cluster=False)
            self.assertEqual(
                nodes[CLASSIC_ALONE].extra_fields["server"], "https://api.shop.example:6443"
            )
            self.assertNotIn("stand-in", repr(nodes[CLASSIC_ALONE].extra_fields))
        for other in ("http://api.shop.example:6443", "ftp://x", "not an address", 7, None):
            self.assertEqual(ocm.server_address(other), "")

    def test_a_reading_not_made_says_not_reported_and_keeps_what_ardoq_holds(self) -> None:
        refused = RedHat(classic())
        refused.token = FakeResponse(401, {})
        down = RedHat(classic())
        down.serve(CLUSTERS, FakeResponse(503, {}))
        unreachable = RedHat(classic())
        unreachable.token = requests.ConnectionError("down")
        half = RedHat(classic())
        half.children("1classic000000000000", "ingresses", FakeResponse(500, {}))
        for manager in (refused, down, unreachable, half, None):
            # An outage at Red Hat is no reason to push none of the clusters read.
            if manager is None:
                nodes, reader = self.tree(manager)
            else:
                with self.assertLogs("ardoq_sync", level="WARNING") as logged:
                    nodes, reader = self.tree(manager)
                self.assertEqual(len(logged.output), 1, logged.output)
            self.assertEqual(list(nodes).count(ROOT), 1)
            self.assertGreater(len(nodes), 1)
            self.assertFalse(
                [node for node in nodes.values() if node.resource_type == MANAGED_CLUSTER_TYPE]
            )
            held = fields(nodes[ROOT])
            self.assertEqual(held[CLUSTER_MANAGER_RECORD_LEAF], NOT_REPORTED)
            self.assertEqual(held["version"], "4.17.9")
            self.assertNotIn("rosa_state", held)
            # The listed-only clusters Ardoq holds are kept, not removed.
            self.assertIn(MANAGED_CLUSTER_TYPE, reader.read_report().unread_resource_types)
            # A configured cluster Ardoq holds is kept as well, where a reading
            # was asked for: none could leave a record behind without one.
            unread = frozenset(
                {MANAGED_CLUSTER_TYPE, CLUSTER_TYPE}
                if manager is not None
                else {MANAGED_CLUSTER_TYPE}
            )
            self.assertEqual(reader.read_report().unread_resource_types, unread)
            self.assertEqual(
                reader.read_report().unread_causes, dict.fromkeys(unread, MANAGER_NOT_READ)
            )

    def test_a_reading_names_only_what_it_could_not_read_itself(self) -> None:
        red_hat = RedHat(own_record())
        answered = red_hat.token
        red_hat.token = FakeResponse(401, {})
        with self.assertLogs("ardoq_sync", level="WARNING"):
            _, reader = self.tree(red_hat)
        self.assertEqual(
            set(reader.read_report().unread_causes), {CLUSTER_TYPE, MANAGED_CLUSTER_TYPE}
        )
        # The same source reads again, and Red Hat answers.
        red_hat.token = answered
        reader.fetch_resource_tree()
        self.assertEqual(
            (reader.read_report().unread_resource_types, reader.read_report().unread_causes),
            (frozenset(), {}),
        )

    def test_a_reading_that_cannot_tell_a_record_says_so_once_with_a_count(self) -> None:
        self.entries = (entry(), entry(name="twin", server=OTHER_SERVER))
        refused = OpenShiftCluster()
        refused.serve(CLUSTER_VERSIONS, FakeResponse(403, {}))
        also_at(refused, OTHER_SERVER)
        # Two records that state an ID and no address: whether either is one
        # of the clusters that report no ID, no reading can say.
        other_id = "0e9d8c7b-6a59-4483-9271-605f4e3d2c1b"
        red_hat = RedHat(own_record(api={}), classic(external_id=other_id, api={}))
        reader = KubernetesConnector(
            refused.session,
            parse_clusters(listed(*self.entries)),
            flags=FakeFlags(**BOTH_ON),
            manager=red_hat.manager(),
        )
        self.addCleanup(reader.close)
        with self.assertLogs("ardoq_sync.connectors.kubernetes", level="WARNING") as logged:
            nodes = by_id(reader.fetch_resource_tree())
        said = [line for line in logged.output if "cluster manager lists" in line]
        self.assertEqual(len(said), 1, logged.output)
        self.assertIn("WARNING:ardoq_sync.connectors.kubernetes.KubernetesConnector:2 ", said[0])
        self.assertNotIn("pay-hcp", said[0])
        self.assertFalse(
            [node for node in nodes.values() if node.resource_type == MANAGED_CLUSTER_TYPE]
        )
        both = {CLUSTER_TYPE, MANAGED_CLUSTER_TYPE}
        self.assertEqual(reader.read_report().unread_resource_types & both, both)
        self.assertEqual(reader.read_report().unread_causes, dict.fromkeys(both, RECORD_UNTOLD))
        # A reading that tells each cluster's record names nothing unread.
        self.entries = ()
        _, told = self.tree(RedHat(own_record()))
        self.assertEqual(
            (told.read_report().unread_resource_types, told.read_report().unread_causes),
            (frozenset(), {}),
        )

    def test_a_cluster_that_claims_another_s_id_takes_neither_record_nor_component(self) -> None:
        # The cluster read states the ID of a cluster Red Hat lists elsewhere.
        with self.assertLogs("ardoq_sync", level="WARNING") as logged:
            nodes, _ = self.tree(RedHat(cluster(external_id=CLUSTER_ID)))
        self.assertEqual(len(logged.output), 1)
        self.assertEqual(fields(nodes[ROOT])[CLUSTER_MANAGER_RECORD_LEAF], ocm.RECORD_ELSEWHERE)
        self.assertIsNone(description_key(nodes[ROOT].description))
        alone = nodes[HOSTED_ALONE]
        plan = plan_identity_renames(
            list(nodes.values()), [component("c1", alone)], owner_of, resource_type_of
        )
        self.assertEqual(plan, [])

    def test_without_both_flags_red_hat_is_not_asked(self) -> None:
        for flags in (
            {},
            {FF_FEATURE_KUBERNETES_OPENSHIFT: True},
            {FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER: True},
        ):
            red_hat = RedHat(classic())
            nodes, reader = self.tree(red_hat, flags)
            self.assertEqual((red_hat.posts, red_hat.gets), ([], []))
            self.assertNotIn(MANAGED_CLUSTER_TYPE, reader.read_report().unread_resource_types)
            held: Any = nodes[ROOT].extra_fields.get(PLATFORM_FIELD, {})
            self.assertNotIn(CLUSTER_MANAGER_RECORD_LEAF, held)

    def test_a_cluster_that_is_not_openshift_is_given_nothing(self) -> None:
        red_hat = RedHat(classic())
        plain = FakeCluster()
        plain.serve(API_GROUPS, {"kind": "APIGroupList", "groups": []})
        reader = connector(plain, flags=FakeFlags(**BOTH_ON))
        self.addCleanup(reader.close)
        vars(reader)["_manager"] = red_hat.manager()
        nodes = by_id(reader.fetch_resource_tree())
        self.assertNotIn(PLATFORM_FIELD, nodes[ROOT].extra_fields)
        self.assertIn(CLASSIC_ALONE, nodes)

    def test_the_inventory_takes_the_service_from_no_cluster(self) -> None:
        nodes, _ = self.tree(RedHat(own_record()))
        inventory = CloudInventory(RuntimeResourceIndex(), {})
        self.assertEqual(stamp_managed_service("Kubernetes", list(nodes.values()), inventory), 0)
        self.assertEqual(fields(nodes[ROOT])["managed_service"], ROSA_SERVICE)

    def test_the_reader_is_closed_with_the_source(self) -> None:
        red_hat = RedHat()
        reader = KubernetesConnector(
            MagicMock(spec=requests.Session), (), manager=red_hat.manager()
        )
        reader.close()
        red_hat.session.close.assert_called_once_with()


def component(component_id: str, node: ResourceNode) -> Dict[str, Any]:
    """The component Ardoq holds of ``node``, as the mapper pushed it."""
    described = f"{node.description}\n\nSource: {node.source} | Type: {node.resource_type}"
    return {"_id": component_id, "name": node.name, "description": described.strip()}


class TestOneComponent(ConfigSandbox):
    """A cluster keeps its Ardoq component, by a rename in place, when it
    passes from listed by Red Hat to read in the cluster, or back."""

    ALONE = HOSTED_ALONE

    def tree(self, record: Dict[str, Any], read_cluster: bool) -> List[ResourceNode]:
        reader = KubernetesConnector(
            OpenShiftCluster().session,
            parse_clusters(listed()) if read_cluster else (),
            flags=FakeFlags(**BOTH_ON),
            manager=RedHat(record).manager(),
        )
        self.addCleanup(reader.close)
        return reader.fetch_resource_tree()

    def renames(
        self, nodes: List[ResourceNode], *held: Dict[str, Any]
    ) -> List[Tuple[str, str, str]]:
        plan = plan_identity_renames(nodes, list(held), owner_of, resource_type_of)
        return [(move.component_id, move.old_name, move.new_name) for move in plan]

    def test_listed_then_read_in_the_cluster_renames_the_component(self) -> None:
        for record in (
            own_record(),
            own_record(external_id=None),
        ):
            (alone,) = self.tree(record, read_cluster=False)
            self.assertEqual((alone.id, alone.name), (self.ALONE, "pay-hcp (ROSA)"))
            now = self.tree(record, read_cluster=True)
            self.assertNotIn(self.ALONE, by_id(now))
            self.assertEqual(
                self.renames(now, component("c1", alone)), [("c1", "pay-hcp (ROSA)", "shop")]
            )

    def test_read_in_the_cluster_then_listed_only_renames_it_back(self) -> None:
        for record in (
            own_record(),
            own_record(external_id=None),
        ):
            read = by_id(self.tree(record, read_cluster=True))[ROOT]
            now = self.tree(record, read_cluster=False)
            self.assertEqual(
                self.renames(now, component("c1", read)), [("c1", "shop", "pay-hcp (ROSA)")]
            )

    def test_with_both_readings_from_the_first_run_there_is_one_component(self) -> None:
        nodes = self.tree(own_record(), read_cluster=True)
        clusters = [
            node for node in nodes if node.resource_type in (CLUSTER_TYPE, MANAGED_CLUSTER_TYPE)
        ]
        self.assertEqual([node.id for node in clusters], [ROOT])
        self.assertEqual(self.renames(nodes), [])
        # The next run finds its own component under its own name, and moves nothing.
        again = self.tree(own_record(), read_cluster=True)
        self.assertEqual(self.renames(again, component("c1", clusters[0])), [])
        self.assertEqual(
            description_key(clusters[0].description),
            description_key(by_id(again)[ROOT].description),
        )

    def test_the_key_is_of_the_cluster_manager_s_id_and_of_nothing_else(self) -> None:
        (alone,) = self.tree(cluster(external_id=None), read_cluster=False)
        (other,) = self.tree(cluster("9z9z9z"), read_cluster=False)
        key = description_key(alone.description)
        assert key is not None
        self.assertNotEqual(key, description_key(other.description))
        self.assertNotIn("2a3b4c5d6e7f8g9h0i1j", alone.description)
        self.assertEqual(ocm.component_key("kept", ""), "kept")

    def test_a_cluster_red_hat_does_not_list_carries_no_key(self) -> None:
        nodes = by_id(self.tree(classic(), read_cluster=True))
        self.assertIsNone(description_key(nodes[ROOT].description))
        alone = nodes[CLASSIC_ALONE]
        # Not known to be the cluster read: it stands beside it and renames nothing.
        self.assertEqual(self.renames(list(nodes.values()), component("c1", alone)), [])

    def test_a_name_another_component_holds_is_not_taken(self) -> None:
        record = own_record()
        (alone,) = self.tree(record, read_cluster=False)
        now = self.tree(record, read_cluster=True)
        taken = {"_id": "c2", "name": "shop", "description": "made by hand"}
        self.assertEqual(self.renames(now, component("c1", alone), taken), [])


DAY = datetime(2026, 12, 1, 8, tzinfo=timezone.utc)


class TestThroughTheAligner(ConfigSandbox):
    """What Ardoq holds of a cluster from run to run, each run read by the
    source and pushed by the aligner into a stand-in for Ardoq."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.ardoq = FakeArdoq()
        self.workspace = self.ardoq.create_workspace("Kubernetes")
        self.client = ArdoqClient(
            base_url_override=BASE_URL,
            token_override="t",  # noqa: S106 - a stand-in
            session=fake_session(self.ardoq),
        )
        self.marks: Optional[Dict[str, str]] = {}
        self.days = 0

    def held(self) -> Dict[str, str]:
        """The Ardoq ID of each component, by its name."""
        return {
            str(component["name"]): str(component["_id"])
            for component in self.ardoq.components_in(self.workspace)
        }

    def roots(self) -> Dict[str, str]:
        described = {
            str(component["name"]): str(component.get("description", ""))
            for component in self.ardoq.components_in(self.workspace)
        }
        kinds = (f"Type: {CLUSTER_TYPE}", f"Type: {MANAGED_CLUSTER_TYPE}")
        return {
            name: component_id
            for name, component_id in self.held().items()
            if described[name].endswith(kinds)
        }

    def run_once(
        self,
        red_hat: Optional[RedHat],
        *entries: Dict[str, Any],
        days: int = 1,
        flags: Optional[Dict[str, bool]] = None,
        fake: Optional[OpenShiftCluster] = None,
    ) -> KubernetesConnector:
        fake = fake or OpenShiftCluster()
        for other in entries:
            also_at(fake, other["server"])
        reader = KubernetesConnector(
            fake.session,
            parse_clusters(listed(*entries)) if entries else (),
            flags=FakeFlags(**(BOTH_ON if flags is None else flags)),
            manager=red_hat.manager() if red_hat is not None else None,
        )
        self.addCleanup(reader.close)
        nodes = reader.fetch_resource_tree()
        unread = kinds_of(reader.read_report().unread_resource_types)
        self.days += days
        self.marks = ModelAligner(self.client).align_workspace(
            self.workspace,
            nodes,
            "Kubernetes",
            self.marks,
            DAY + timedelta(days=self.days),
            (),
            (),
            unread,
            {kind: not_read_line("") for kind in unread},
        )
        return reader

    def described(self, name: str) -> str:
        found = self.ardoq.component_named(self.workspace, name)
        assert found is not None
        return str(found.get("description", ""))

    @staticmethod
    def down() -> RedHat:
        red_hat = RedHat()
        red_hat.serve(CLUSTERS, FakeResponse(503, {}))
        return red_hat

    def test_a_contested_record_never_renames_a_cluster_s_component(self) -> None:
        # The record states no address, so a cluster is its by its ID alone.
        record = own_record(api={})
        self.run_once(RedHat(record), entry())
        shop = self.held()["shop"]
        self.assertEqual(self.roots(), {"shop": shop})
        # A copy of the cluster, read from another address, states the same ID.
        twin = entry(name="twin", server=OTHER_SERVER)
        with self.assertLogs("ardoq_sync", level="WARNING"):
            self.run_once(RedHat(record), entry(), twin)
        roots = self.roots()
        self.assertEqual(roots["shop"], shop)
        self.assertEqual(sorted(roots), ["pay-hcp (ROSA)", "shop", "twin"])
        self.assertNotIn(shop, (roots["pay-hcp (ROSA)"], roots["twin"]))
        alone = self.ardoq.component_named(self.workspace, "pay-hcp (ROSA)")
        assert alone is not None
        self.assertIsNone(description_key(alone["description"]))
        # The copy is taken away: the cluster is its record's again, and its
        # component is the one it always was.
        self.run_once(RedHat(record), entry())
        self.assertEqual(self.held()["shop"], shop)
        found = self.ardoq.component_named(self.workspace, "shop")
        assert found is not None
        self.assertIsNotNone(description_key(found["description"]))
        # What was made for the contested record and for the copy is left an
        # orphan, as any component a source no longer returns is; neither was
        # ever the cluster's component.
        self.assertNotIn(shop, [self.held()[name] for name in ("pay-hcp (ROSA)", "twin")])

    def test_a_cluster_first_read_during_an_outage_is_not_made_twice(self) -> None:
        self.run_once(RedHat(own_record()))
        alone = self.held()
        self.assertEqual(list(alone), ["pay-hcp (ROSA)"])
        # The cluster is configured while Red Hat cannot be read: it may be
        # the listed cluster, and nothing read this run can say.
        with self.assertLogs("ardoq_sync.sync.aligner", level="WARNING") as logged:
            self.run_once(self.down(), entry())
        self.assertEqual(len(logged.output), 1)
        self.assertNotIn("shop", "\n".join(logged.output))
        self.assertEqual(self.held(), alone)
        with self.assertLogs("ardoq_sync.sync.aligner", level="WARNING"):
            self.run_once(self.down(), entry(), days=40)
        self.assertEqual(self.held(), alone)
        # Red Hat answers again: the component is renamed in place.
        self.run_once(RedHat(own_record()), entry())
        self.assertEqual(self.roots(), {"shop": alone["pay-hcp (ROSA)"]})
        self.assertGreater(len(self.held()), 1)
        for _ in range(2):
            self.run_once(RedHat(own_record()), entry(), days=8)
            self.assertEqual(self.roots(), {"shop": alone["pay-hcp (ROSA)"]})

    def test_a_cluster_ardoq_already_holds_is_pushed_through_an_outage(self) -> None:
        self.run_once(RedHat(own_record(), classic()), entry())
        before = self.held()
        self.assertEqual(sorted(self.roots()), ["shop", "shop-classic (ROSA)"])
        with self.assertLogs("ardoq_sync.sync.aligner", level="WARNING") as logged:
            self.run_once(self.down(), entry(), days=40)
        self.assertNotIn("not pushed this run", "\n".join(logged.output))
        self.assertEqual(self.held(), before)

    def test_where_ardoq_holds_no_listed_cluster_a_new_one_is_pushed_at_once(self) -> None:
        # Nothing it could be a second component of.
        with self.assertNoLogs("ardoq_sync.sync.aligner", level="WARNING"):
            self.run_once(self.down(), entry())
        self.assertEqual(list(self.roots()), ["shop"])

    def test_without_a_service_account_nothing_is_held_back(self) -> None:
        # No reading is expected, so there is none to wait for.
        self.run_once(RedHat(classic()))
        self.run_once(None, entry())
        self.assertEqual(sorted(self.roots()), ["shop", "shop-classic (ROSA)"])

    def test_the_cluster_says_what_it_may_be_only_while_the_reading_is_unmade(self) -> None:
        def marked(red_hat: Optional[RedHat], flags: Optional[Dict[str, bool]] = None) -> object:
            reader = KubernetesConnector(
                OpenShiftCluster().session,
                parse_clusters(listed()),
                flags=FakeFlags(**(BOTH_ON if flags is None else flags)),
                manager=red_hat.manager() if red_hat is not None else None,
            )
            self.addCleanup(reader.close)
            return by_id(reader.fetch_resource_tree())[ROOT].extra_fields.get(MAY_BE_TYPE_FIELD)

        refused = RedHat()
        refused.token = FakeResponse(401, {})
        self.assertEqual(marked(self.down()), MANAGED_CLUSTER_TYPE)
        self.assertEqual(marked(refused), MANAGED_CLUSTER_TYPE)
        self.assertIsNone(marked(RedHat(own_record())))
        self.assertIsNone(marked(RedHat()))
        self.assertIsNone(marked(None))
        self.assertIsNone(marked(self.down(), {FF_FEATURE_KUBERNETES_OPENSHIFT: True}))
        registry = RegistryManager.merged_attributes({})[0]
        self.assertNotIn(MAY_BE_TYPE_FIELD, registry)

    def test_a_cluster_keeps_its_key_through_an_outage_and_its_component_after(self) -> None:
        self.run_once(RedHat(own_record()), entry())
        shop = self.held()["shop"]
        key = description_key(self.described("shop"))
        self.assertIsNotNone(key)
        # Red Hat cannot be read: nothing says the key no longer holds, so the
        # component keeps it.
        with self.assertLogs("ardoq_sync", level="WARNING"):
            self.run_once(self.down(), entry())
        self.assertEqual(description_key(self.described("shop")), key)
        # The cluster leaves the list and Red Hat lists it: the same component,
        # renamed, and no second one.
        self.run_once(RedHat(own_record()))
        self.assertEqual(self.roots(), {"pay-hcp (ROSA)": shop})

    def test_a_cluster_taken_off_the_list_while_red_hat_is_down_is_kept(self) -> None:
        # Enough other clusters that the deletion breaker does not hold back
        # what would be deleted.
        others = [entry(name=f"c{n}", server=f"https://c{n}.example.com:6443") for n in range(8)]
        with self.assertLogs("ardoq_sync", level="WARNING"):
            self.run_once(RedHat(own_record()), entry(), *others)
        shop = self.held()["shop"]
        # Red Hat may still hold it, under the name it gives it: its component
        # is kept however long the outage lasts.
        for days in (1, 40):
            with self.assertLogs("ardoq_sync", level="WARNING"):
                reader = self.run_once(self.down(), *others, days=days)
            self.assertIn(CLUSTER_TYPE, reader.read_report().unread_resource_types)
            self.assertEqual(self.held()["shop"], shop)
        # Red Hat lists it again: the same component, under Red Hat's name.
        with self.assertLogs("ardoq_sync", level="WARNING"):
            self.run_once(RedHat(own_record()), *others)
        roots = self.roots()
        self.assertEqual(roots["pay-hcp (ROSA)"], shop)
        self.assertNotIn("shop", roots)

    def test_an_entry_renamed_during_an_outage_keeps_the_cluster_s_one_component(self) -> None:
        self.run_once(RedHat(own_record()), entry())
        shop = self.held()["shop"]
        key = description_key(self.described("shop"))
        self.assertIsNotNone(key)
        # The entry is renamed while Red Hat cannot be read: the cluster under
        # its new name may be the keyed component, and nothing read can say.
        with self.assertLogs("ardoq_sync.sync.aligner", level="WARNING") as logged:
            self.run_once(self.down(), entry(name="shop2"))
        self.assertTrue(any("not pushed this run" in line for line in logged.output))
        self.assertEqual(self.roots(), {"shop": shop})
        self.assertEqual(description_key(self.described("shop")), key)
        # Red Hat answers: the component is renamed in place, and no other
        # carries its key.
        with self.assertLogs("ardoq_sync", level="INFO") as logged:
            self.run_once(RedHat(own_record()), entry(name="shop2"))
        self.assertNotIn("ardoq.identity.key_conflict", "\n".join(logged.output))
        self.assertEqual(self.roots(), {"shop2": shop})
        self.assertEqual(description_key(self.described("shop2")), key)
        self.run_once(RedHat(own_record()), entry(name="shop2"), days=8)
        self.assertEqual(self.roots(), {"shop2": shop})

    def test_a_cluster_whose_version_is_refused_is_neither_renamed_nor_made_twice(self) -> None:
        # The record states no address: only the cluster's ID tells it.
        record = own_record(api={})
        self.run_once(RedHat(record), entry())
        shop = self.held()["shop"]
        self.assertIsNotNone(description_key(self.described("shop")))
        refused = OpenShiftCluster()
        refused.serve(CLUSTER_VERSIONS, FakeResponse(403, {}))
        with self.assertLogs("ardoq_sync", level="WARNING"):
            reader = self.run_once(RedHat(record), entry(), fake=refused)
        self.assertEqual(
            reader.read_report().unread_resource_types & {CLUSTER_TYPE, MANAGED_CLUSTER_TYPE},
            {CLUSTER_TYPE, MANAGED_CLUSTER_TYPE},
        )
        self.assertEqual(self.roots(), {"shop": shop})
        self.assertIsNotNone(description_key(self.described("shop")))
        self.run_once(RedHat(record), entry())
        self.assertEqual(self.roots(), {"shop": shop})
        found = self.ardoq.component_named(self.workspace, "shop")
        assert found is not None
        self.assertIsNotNone(description_key(found["description"]))

    def test_the_cluster_manager_alone_keeps_its_clusters_through_an_outage(self) -> None:
        self.run_once(RedHat(own_record(), classic()))
        before = self.held()
        self.assertEqual(sorted(before), ["pay-hcp (ROSA)", "shop-classic (ROSA)"])
        # Each is already marked, as one Red Hat stopped listing would be: the
        # empty tree of a source that read nothing spares them all the same.
        self.marks = {name: DAY.isoformat() for name in before}
        for days in (2, 40):
            with self.assertLogs("ardoq_sync.sync.aligner", level="WARNING"):
                self.run_once(self.down(), days=days)
            self.assertEqual(self.held(), before)
            self.assertEqual(self.marks, {name: DAY.isoformat() for name in before})
        # Red Hat lists them again: found, they are no longer marked.
        self.run_once(RedHat(own_record(), classic()))
        self.assertEqual(self.held(), before)
        self.assertEqual(self.marks, {})


class TestRecordKept(ConfigSandbox):
    """While no reading says a cluster's record, Ardoq keeps what the last one
    said, and the record says it was not reported."""

    def custom_fields(self, red_hat: RedHat, fake: Optional[OpenShiftCluster] = None) -> Any:
        return self.pushed(red_hat, fake)[ROOT]

    def pushed(
        self,
        red_hat: RedHat,
        fake: Optional[OpenShiftCluster] = None,
        *entries: Dict[str, Any],
    ) -> Dict[str, Any]:
        """The fields pushed for each cluster read, by its node's ID."""
        fake = fake or OpenShiftCluster()
        for other in entries:
            also_at(fake, other["server"])
        reader = KubernetesConnector(
            fake.session,
            parse_clusters(listed(*entries)),
            flags=FakeFlags(**BOTH_ON),
            manager=red_hat.manager(),
        )
        self.addCleanup(reader.close)
        roots = [
            node
            for node in reader.fetch_resource_tree()
            if node.parent_id is None and node.resource_type == CLUSTER_TYPE
        ]
        registry, defaults = RegistryManager.merged_attributes({})
        settings = ardoq_settings(
            FakeFlags(**BOTH_ON),
            EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults),
        )
        mapper = ArdoqModelMapper(settings)
        writable = frozenset(OPENSHIFT_ATTRIBUTE_FIELDS.values())
        mapper.set_workspace_fields(WorkspaceFields({mapper.type_id_for(roots[0]): writable}))
        ops = mapper.build_ops(roots, "ws-kubernetes")
        return {node.id: op["data"]["customFields"] for node, op in zip(roots, ops, strict=True)}

    def test_the_report_lists_a_cluster_while_it_holds_its_record_s_id(self) -> None:
        field, operator, value = OPENSHIFT_REPORT_SCOPES[ROSA_REPORT]
        self.assertEqual((field, operator, value), ("ROSA_Cluster_Manager_ID", "is not empty", ""))
        guide = render_guide(build_blueprint(products=(PRODUCT_CLUSTER_MANAGER,)))
        (line,) = [line for line in guide.splitlines() if line.startswith(f"| {ROSA_REPORT} |")]
        self.assertTrue(line.endswith("; only where `ROSA_Cluster_Manager_ID` is not empty |"))
        found = self.custom_fields(RedHat(own_record()))
        self.assertEqual(found["OpenShift_Cluster_Manager_Record"], ocm.RECORD_FOUND)
        self.assertEqual(found[field], "2a3b4c5d6e7f8g9h0i1j")
        # An outage sends no ID: Ardoq keeps the one it holds, and the cluster
        # stays on the report.
        refused = RedHat()
        refused.token = FakeResponse(401, {})
        for red_hat in (self.down(), refused):
            with self.assertLogs("ardoq_sync", level="WARNING"):
                self.assertNotIn(field, self.custom_fields(red_hat))
        # A reading that gives the cluster no record empties it: the cluster
        # leaves the report.
        self.assertIsNone(self.custom_fields(RedHat())[field])
        with self.assertLogs("ardoq_sync", level="WARNING"):
            elsewhere = self.custom_fields(RedHat(own_record(api={"url": OTHER_SERVER})))
        self.assertEqual(elsewhere["OpenShift_Cluster_Manager_Record"], ocm.RECORD_ELSEWHERE)
        self.assertIsNone(elsewhere[field])
        twin = entry(name="twin", server=OTHER_SERVER)
        with self.assertLogs("ardoq_sync", level="WARNING"):
            claimed = self.pushed(RedHat(own_record(api={})), None, entry(), twin)
        self.assertEqual(len(claimed), 2)
        for said in claimed.values():
            self.assertEqual(said["OpenShift_Cluster_Manager_Record"], ocm.RECORD_CONTESTED)
            self.assertIsNone(said[field])

    def test_an_outage_neither_empties_the_record_s_fields_nor_says_it_found_one(self) -> None:
        red_hat = RedHat(own_record())
        red_hat.children("2a3b4c5d6e7f8g9h0i1j", "node_pools", page(node_pool("workers")))
        found = self.custom_fields(red_hat)
        rosa = {name for name in found if name.startswith("ROSA_")}
        self.assertEqual(len(rosa), len(ROSA_LEAVES) - 1)
        self.assertTrue(all(found[name] is not None for name in rosa))
        refused = RedHat()
        refused.token = FakeResponse(401, {})
        for red_hat in (self.down(), refused):
            with self.assertLogs("ardoq_sync", level="WARNING"):
                said = self.custom_fields(red_hat)
            self.assertEqual(said["OpenShift_Cluster_Manager_Record"], NOT_REPORTED)
            # Not sent at all: Ardoq keeps what it holds.
            self.assertEqual(set(said) & rosa, set())
        # A reading that does not list the cluster empties them.
        said = self.custom_fields(RedHat())
        self.assertEqual(said["OpenShift_Cluster_Manager_Record"], ocm.RECORD_NOT_LISTED)
        self.assertEqual({said[name] for name in rosa}, {None})

    def test_a_cluster_no_reading_can_tell_keeps_its_record_s_fields_too(self) -> None:
        refused = OpenShiftCluster()
        refused.serve(CLUSTER_VERSIONS, FakeResponse(403, {}))
        with self.assertLogs("ardoq_sync", level="WARNING"):
            said = self.custom_fields(RedHat(own_record(api={})), refused)
        self.assertEqual(said["OpenShift_Cluster_Manager_Record"], NOT_REPORTED)
        self.assertEqual({name for name in said if name.startswith("ROSA_")}, set())

    def test_the_mark_is_no_field_and_keeps_only_the_record_s_fields(self) -> None:
        registry, _ = RegistryManager.merged_attributes({})
        self.assertNotIn(RECORD_UNREAD_FIELD, registry)
        self.assertNotIn(PLATFORM_PATH_PREFIX + CLUSTER_MANAGER_RECORD_LEAF, RECORD_KEPT_ATTRIBUTES)
        self.assertEqual(
            {PLATFORM_PATH_PREFIX + leaf for leaf in ROSA_LEAVES} - set(RECORD_KEPT_ATTRIBUTES),
            {PLATFORM_PATH_PREFIX + CLUSTER_MANAGER_RECORD_LEAF},
        )

    down = staticmethod(TestThroughTheAligner.down)


class TestCreate(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.KUBERNETES_CLUSTERS = None
        Config.KUBERNETES_ARDOQ_WORKSPACE_ID = "ws-kubernetes"
        Config.RED_HAT_CLUSTER_MANAGER_CLIENT_ID = CLIENT_ID
        Config.RED_HAT_CLUSTER_MANAGER_CLIENT_SECRET = CLIENT_SECRET
        self.flags = {FF_CONNECTOR_KUBERNETES: True, **BOTH_ON}

    def create(self) -> Optional[KubernetesConnector]:
        with patch.object(ocm, "create_session_with_retries", MagicMock()):
            made = KubernetesConnector.create(FakeFlags(**self.flags), session=MagicMock())
        if made is not None:
            self.addCleanup(made.close)
        assert made is None or isinstance(made, KubernetesConnector)
        return made

    def test_with_the_service_account_the_source_needs_no_cluster_list(self) -> None:
        made = self.create()
        assert made is not None
        self.assertEqual(made.clusters, ())
        self.assertIsInstance(vars(made)["_manager"], ocm.ClusterManager)

    def test_without_the_account_or_a_flag_and_no_cluster_list_it_is_skipped(self) -> None:
        log = "ardoq_sync.connectors"
        Config.RED_HAT_CLUSTER_MANAGER_CLIENT_SECRET = None
        with self.assertLogs(log, level="WARNING") as logged:
            self.assertIsNone(self.create())
        self.assertIn(ocm.CLIENT_SECRET_SETTING, "\n".join(logged.output))
        Config.RED_HAT_CLUSTER_MANAGER_CLIENT_SECRET = CLIENT_SECRET
        Config.RED_HAT_CLUSTER_MANAGER_CLIENT_ID = ""
        with self.assertLogs(log, level="WARNING"):
            self.assertIsNone(self.create())
        Config.RED_HAT_CLUSTER_MANAGER_CLIENT_ID = CLIENT_ID
        for flag in BOTH_ON:
            self.flags = {FF_CONNECTOR_KUBERNETES: True, **BOTH_ON, flag: False}
            with self.assertLogs(log, level="WARNING"):
                self.assertIsNone(self.create())

    def test_with_a_cluster_list_and_no_account_the_clusters_are_still_read(self) -> None:
        Config.KUBERNETES_CLUSTERS = listed()
        Config.RED_HAT_CLUSTER_MANAGER_CLIENT_ID = None
        with self.assertLogs("ardoq_sync.connectors", level="WARNING"):
            made = self.create()
        assert made is not None
        self.assertEqual(len(made.clusters), 1)
        self.assertIsNone(vars(made)["_manager"])

    def test_a_cluster_list_refused_leaves_no_session_to_red_hat_open(self) -> None:
        Config.KUBERNETES_CLUSTERS = "{not json"
        made = MagicMock()
        with (
            patch.object(ocm, "create_session_with_retries", made),
            self.assertRaises(ConfigurationError),
        ):
            KubernetesConnector.create(FakeFlags(**self.flags), session=MagicMock())
        made.assert_not_called()

    def test_a_reader_that_cannot_be_made_closes_the_session_to_red_hat(self) -> None:
        Config.KUBERNETES_CLUSTERS = listed()
        made = MagicMock()
        with (
            patch.object(ocm, "create_session_with_retries", made),
            patch.object(KubernetesConnector, "__init__", side_effect=RuntimeError("refused")),
            self.assertRaises(RuntimeError),
        ):
            KubernetesConnector.create(FakeFlags(**self.flags), session=MagicMock())
        made.return_value.close.assert_called_once_with()

    def test_the_settings_show_neither_part_of_the_account(self) -> None:
        shown = repr(Config.current())
        self.assertNotIn(CLIENT_ID, shown)
        self.assertNotIn(CLIENT_SECRET, shown)


if __name__ == "__main__":
    unittest.main()
