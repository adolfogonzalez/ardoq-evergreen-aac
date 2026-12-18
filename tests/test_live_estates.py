"""Opt-in: a sample application read through each source's shipped connector.

``examples/sample-estate/<source>/`` declares a small, typical application: in a
cloud a container workload behind a load balancer, with data stores; in GitHub
the repository of its code; in a Kubernetes cluster a namespace of workloads, the
Services that reach them and an Ingress. Each test here is
skipped unless the variable that names the deployed estate is set, together with
the three variables the engine finds its settings by. The connector is built as
the sync builds it, from the engine's own settings, and what it returns is held
against the ``expected.json`` beside the template: every declared resource is in
the inventory under its type and name, with the dog-tag and an owner (but for a
kind its provider gives no tags or no owner, which the manifest marks), at a site,
in the state the manifest names, as an instance of a named technology product.

Nothing is created or removed here: the estate's README says how to do both.
"""

import fnmatch
import json
import unittest
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Mapping, Type, cast

from _live import (
    ENGINE_SETTINGS,
    ESTATE_AWS,
    ESTATE_AZURE,
    ESTATE_GCP,
    ESTATE_GITHUB,
    ESTATE_KUBERNETES,
    ESTATE_OCI,
    have,
    setting,
)
from _testsupport import FakeFlags

from ardoq_sync.architecture.technology_products import classify_technology_product
from ardoq_sync.config import Config
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.github import GitHubConnector
from ardoq_sync.connectors.kubernetes import KubernetesConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.feature_flags import (
    FF_CONNECTOR_AWS,
    FF_CONNECTOR_AZURE,
    FF_CONNECTOR_GCP,
    FF_CONNECTOR_GITHUB,
    FF_CONNECTOR_KUBERNETES,
    FF_CONNECTOR_OCI,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)
from ardoq_sync.utils.json_types import is_mapping

ESTATES = Path(__file__).resolve().parent.parent / "examples" / "sample-estate"
OWNER_KEYS = frozenset({"owner"})


def expectation(cloud: str) -> Dict[str, Any]:
    """The manifest beside a cloud's template."""
    loaded: Dict[str, Any] = json.loads((ESTATES / cloud / "expected.json").read_text("utf-8"))
    return loaded


def owner_of(node: ResourceNode) -> str:
    """The owner a resource's tags or labels name; "" without one."""
    fields = node.extra_fields
    for name in ("tags", "labels"):
        tags: object = fields.get(name)
        if is_mapping(tags):
            for key, value in tags.items():
                if key.lower() in OWNER_KEYS and value:
                    return str(value)
    return str(fields.get("owner_email") or "")


class EstateCase(unittest.TestCase):
    """One cloud's estate, read once through its connector."""

    cloud: ClassVar[str]
    variable: ClassVar[str]
    connector_flag: ClassVar[str]
    connector_class: ClassVar[Type[SourceConnector]]
    nodes: ClassVar[List[ResourceNode]]
    expected: ClassVar[Dict[str, Any]]
    estate: ClassVar[str]

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.estate = setting(cls.variable)
        cls.expected = expectation(cls.cloud)
        flags = FakeFlags(**{cls.connector_flag: True, FF_FEATURE_SITE_ROTATION_ATTESTATION: True})
        # Any: the method the sync takes a source's tree by is not on the base class.
        connector: Any = cls.connector_class.create(flags, settings=Config.load())
        if connector is None:
            raise AssertionError(f"The settings hold no {cls.cloud} source to read.")
        try:
            nodes: List[ResourceNode] = connector.fetch_resource_tree()
        finally:
            connector.close()
        cls.nodes = nodes

    def declared(self) -> List[Dict[str, Any]]:
        resources: List[Dict[str, Any]] = self.expected["resources"]
        return resources

    def named(self, pattern: str) -> str:
        # Where a provider allows no hyphen in a name: "{estate_}" has underscores
        # in their place and "{estatec}" nothing.
        return (
            pattern.replace("{estate}", self.estate)
            .replace("{estate_}", self.estate.replace("-", "_"))
            .replace("{estatec}", self.estate.replace("-", ""))
        )

    def found(self, resource: Mapping[str, Any]) -> List[ResourceNode]:
        pattern = self.named(str(resource["name"]))
        return [
            node
            for node in self.nodes
            if node.resource_type.lower() == resource["type"].lower()
            and fnmatch.fnmatchcase(node.name, pattern)
        ]

    def one(self, resource: Mapping[str, Any]) -> ResourceNode:
        nodes = self.found(resource)
        self.assertEqual(len(nodes), 1, f"{resource['kind']}: {[node.name for node in nodes]}")
        return nodes[0]

    def check_every_declared_resource_is_in_the_inventory(self) -> None:
        missing = [r["kind"] for r in self.declared() if len(self.found(r)) != 1]
        self.assertEqual(missing, [])

    def check_each_resource_carries_the_dog_tag_and_an_owner(self) -> None:
        for resource in self.declared():
            with self.subTest(kind=resource["kind"]):
                node = self.one(resource)
                if resource.get("tagged") is False:
                    # A kind its provider gives no tags or labels: it carries none.
                    self.assertFalse(node.extra_fields.get("dog_tag_apm"))
                    continue
                self.assertEqual(node.extra_fields.get("dog_tag_apm"), self.expected["dogTag"])
                if resource.get("owned") is not False:
                    self.assertTrue(owner_of(node))

    def check_each_resource_is_linked_to_what_its_manifest_names(self) -> None:
        for resource in self.declared():
            with self.subTest(kind=resource["kind"]):
                connections = self.one(resource).connections
                links = cast(List[str], resource.get("links") or [])
                unlinked = [
                    link for link in links if not fnmatch.filter(connections, self.named(link))
                ]
                self.assertEqual(unlinked, [])

    def check_each_resource_is_placed_at_a_site_in_its_state(self) -> None:
        for resource in self.declared():
            if resource.get("placed") is False:
                # A source that reads no site: a repository runs nowhere.
                continue
            with self.subTest(kind=resource["kind"]):
                fields = self.one(resource).extra_fields
                self.assertTrue(fields.get("hosting_site"), fields)
                self.assertEqual(fields.get("active_state"), resource["state"])

    def check_each_resource_is_an_instance_of_its_product(self) -> None:
        for resource in self.declared():
            with self.subTest(kind=resource["kind"]):
                product = classify_technology_product(self.one(resource))
                self.assertIsNotNone(product)
                assert product is not None
                self.assertEqual(product.product_id, resource["product"])

    def check_the_tree_is_whole(self) -> None:
        ids = [node.id for node in self.nodes]
        self.assertEqual(len(ids), len(set(ids)))
        known = set(ids)
        self.assertEqual([n.id for n in self.nodes if n.parent_id and n.parent_id not in known], [])


def estate_tests(case: Type[EstateCase]) -> Type[EstateCase]:
    """``case`` with a test for every check, so a base class runs none of its own."""
    for name in dir(EstateCase):
        if name.startswith("check_"):
            setattr(case, f"test_{name[len('check_') :]}", getattr(EstateCase, name))
    return case


@unittest.skipUnless(have(ESTATE_AWS, *ENGINE_SETTINGS), "set the AWS estate's variables")
@estate_tests
class LiveAwsEstate(EstateCase):
    cloud = "aws"
    variable = ESTATE_AWS
    connector_flag = FF_CONNECTOR_AWS
    connector_class = AWSConnector


@unittest.skipUnless(have(ESTATE_AZURE, *ENGINE_SETTINGS), "set the Azure estate's variables")
@estate_tests
class LiveAzureEstate(EstateCase):
    cloud = "azure"
    variable = ESTATE_AZURE
    connector_flag = FF_CONNECTOR_AZURE
    connector_class = AzureConnector


@unittest.skipUnless(have(ESTATE_GITHUB, *ENGINE_SETTINGS), "set the GitHub estate's variables")
@estate_tests
class LiveGitHubEstate(EstateCase):
    cloud = "github"
    variable = ESTATE_GITHUB
    connector_flag = FF_CONNECTOR_GITHUB
    connector_class = GitHubConnector


@unittest.skipUnless(
    have(ESTATE_KUBERNETES, *ENGINE_SETTINGS), "set the Kubernetes estate's variables"
)
@estate_tests
class LiveKubernetesEstate(EstateCase):
    cloud = "kubernetes"
    variable = ESTATE_KUBERNETES
    connector_flag = FF_CONNECTOR_KUBERNETES
    connector_class = KubernetesConnector


@unittest.skipUnless(have(ESTATE_GCP, *ENGINE_SETTINGS), "set the GCP estate's variables")
@estate_tests
class LiveGcpEstate(EstateCase):
    cloud = "gcp"
    variable = ESTATE_GCP
    connector_flag = FF_CONNECTOR_GCP
    connector_class = GCPConnector


@unittest.skipUnless(have(ESTATE_OCI, *ENGINE_SETTINGS), "set the OCI estate's variables")
@estate_tests
class LiveOciEstate(EstateCase):
    cloud = "oci"
    variable = ESTATE_OCI
    connector_flag = FF_CONNECTOR_OCI
    connector_class = OCIConnector


if __name__ == "__main__":
    unittest.main()
