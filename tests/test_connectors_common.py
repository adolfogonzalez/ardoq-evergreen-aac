import importlib
import inspect
import pkgutil
import unittest
from typing import Any, Dict, List, Tuple, Type
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags

from ardoq_sync import connectors
from ardoq_sync.config import Config
from ardoq_sync.connectors import azure as azure_module
from ardoq_sync.connectors.ace import ACEConnector
from ardoq_sync.connectors.ansible import AnsibleConnector
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.connectors.architecture_scorecard import ArchitectureScorecardConnector
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.aws_iam import AwsIamConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.b2bi import B2BiConnector
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.collibra import CollibraConnector
from ardoq_sync.connectors.databricks import DatabricksConnector
from ardoq_sync.connectors.entra import EntraIdConnector
from ardoq_sync.connectors.entrio import EntrioConnector
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.gcp_identity import GcpIdentityConnector
from ardoq_sync.connectors.github import GitHubConnector
from ardoq_sync.connectors.iriusrisk import IriusRiskConnector
from ardoq_sync.connectors.jira import JiraConnector
from ardoq_sync.connectors.kubernetes import KubernetesConnector
from ardoq_sync.connectors.lucidchart import LucidchartConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.connectors.oci_identity import OciIdentityConnector
from ardoq_sync.connectors.product_reference import ProductReferenceConnector
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.entrio.settings import EntrioEnrichmentSettings
from ardoq_sync.sync.native_delta import EntrioDeltaSource
from ardoq_sync.utils.exceptions import APIError, AuthenticationError

CONNECTOR_CLASSES: List[Type[SourceConnector]] = [
    AWSConnector,
    AzureConnector,
    GCPConnector,
    OCIConnector,
    VMwareConnector,
    EntrioConnector,
    AnsibleConnector,
    GitHubConnector,
    CollibraConnector,
    ACEConnector,
    B2BiConnector,
    IriusRiskConnector,
    ArchitectureAsCodeConnector,
    ServiceNowConnector,
    LucidchartConnector,
    JiraConnector,
    DatabricksConnector,
    KubernetesConnector,
    ProductReferenceConnector,
    EntraIdConnector,
    AwsIamConnector,
    ArchitectureScorecardConnector,
    GcpIdentityConnector,
    OciIdentityConnector,
]


class TestConnectorRegistry(unittest.TestCase):
    def test_connectors_package_init_stays_lightweight(self):
        exported = [
            name
            for name, obj in vars(connectors).items()
            if not name.startswith("_") and inspect.isclass(obj)
        ]
        self.assertEqual(exported, [])

    def test_every_connector_module_is_covered(self):
        discovered: List[Type[SourceConnector]] = []
        for _, module_name, _ in pkgutil.iter_modules(connectors.__path__):
            if module_name == "base":
                continue
            module = importlib.import_module(f"ardoq_sync.connectors.{module_name}")
            for _, obj in inspect.getmembers(module, inspect.isclass):
                if (
                    issubclass(obj, SourceConnector)
                    and obj is not SourceConnector
                    and obj.__module__ == module.__name__
                    and not inspect.isabstract(obj)
                ):
                    discovered.append(obj)
        self.assertEqual(set(discovered), set(CONNECTOR_CLASSES))
        self.assertTrue(CONNECTOR_CLASSES)
        self.assertEqual(len(set(CONNECTOR_CLASSES)), len(CONNECTOR_CLASSES))

    def test_all_connectors_are_concrete(self):
        # SyncManager instantiates these during discovery; an unimplemented
        # abstract method would fail at runtime rather than at import.
        for cls in CONNECTOR_CLASSES:
            self.assertFalse(inspect.isabstract(cls), f"{cls.__name__} is abstract")

    def test_all_connectors_implement_the_required_interface(self):
        for cls in CONNECTOR_CLASSES:
            for method in ("fetch_data", "get_ardoq_workspace_id", "create"):
                self.assertTrue(callable(getattr(cls, method, None)), f"{cls.__name__}.{method}")

    def test_source_names_are_unique(self):
        names = [cls.__name__ for cls in CONNECTOR_CLASSES]
        self.assertEqual(len(names), len(set(names)))


class TestFactoryContract(ConfigSandbox):
    """With nothing configured, discovery must degrade quietly, not explode."""

    def setUp(self):
        super().setUp()
        for name in vars(Config):
            if name.isupper() and isinstance(getattr(Config, name), (str, type(None))):
                setattr(Config, name, None)
        Config.ARDOQ_WORKSPACE_ID = ""

    def test_unconfigured_connectors_return_none(self):
        flags = FakeFlags()
        for cls in CONNECTOR_CLASSES:
            self.assertIsNone(cls.create(flags), f"{cls.__name__} was created unconfigured")

    def test_factories_do_not_raise_during_discovery(self):
        flags = FakeFlags(
            **{
                "connector.entrio.enabled": True,
                "connector.azure.enabled": True,
                "connector.aws.enabled": True,
                "connector.gcp.enabled": True,
                "connector.oci.enabled": True,
                "connector.vmware.enabled": True,
                "connector.ansible.enabled": True,
                "connector.github.enabled": True,
                "connector.collibra.enabled": True,
                "connector.ibm_ace.enabled": True,
                "connector.b2bi.enabled": True,
                "connector.iriusrisk.enabled": True,
                "connector.architecture_as_code.enabled": True,
                "connector.servicenow.enabled": True,
                "connector.lucidchart.enabled": True,
                "connector.gcp_identity.enabled": True,
            }
        )
        for cls in CONNECTOR_CLASSES:
            cls.create(flags)  # must not raise even with every flag on


class TestClose(unittest.TestCase):
    def test_closing_a_connector_closes_its_http_session(self):
        session = MagicMock()
        EntrioConnector(session, "https://entrio.example.com").close()
        session.close.assert_called_once_with()

    def test_connectors_without_a_session_close_cleanly(self):
        AWSConnector(MagicMock(), "eu-west-1").close()

    def test_cloud_connectors_close_their_sdk_clients_transports_and_credentials(self):
        aws_client = MagicMock()
        AWSConnector(aws_client, "eu-west-1").close()
        aws_client.close.assert_called_once_with()

        az_client, az_cred = MagicMock(), MagicMock()
        AzureConnector(az_client, "sub-1", credential=az_cred).close()
        az_client.close.assert_called_once_with()
        az_cred.close.assert_called_once_with()

        gcp_client = MagicMock()
        GCPConnector(gcp_client, "proj-1").close()
        gcp_client.transport.close.assert_called_once_with()

        oci_client = MagicMock()
        OCIConnector(oci_client, "ocid1.tenancy.oc1..x").close()
        oci_client.base_client.session.close.assert_called_once_with()

    def test_an_sdk_close_that_raises_still_closes_the_connectors_own_session(self):
        failing = MagicMock()
        failing.close.side_effect = RuntimeError("sdk close failed")
        failing.transport.close.side_effect = RuntimeError("sdk close failed")
        failing.base_client.session.close.side_effect = RuntimeError("sdk close failed")
        for connector in (
            AWSConnector(failing, "eu-west-1"),
            GCPConnector(failing, "proj-1"),
            OCIConnector(failing, "ocid1.tenancy.oc1..x"),
        ):
            with (
                self.subTest(connector=connector.source_name),
                patch.object(SourceConnector, "close") as own_close,
                self.assertRaisesRegex(RuntimeError, "sdk close failed"),
            ):
                connector.close()
            own_close.assert_called_once_with()

    def test_config_rejects_none_for_non_optional_non_str_settings(self):
        with Config.use(EngineSettings()):
            for invalid in ("ARDOQ_BATCH_SIZE", "TYPE_REGISTRY", "CANONICAL_SCHEMAS"):
                with self.subTest(setting=invalid), self.assertRaises(TypeError):
                    setattr(Config, invalid, None)

    def test_ace_fetches_child_resources_in_parallel_preserving_deterministic_order(self):
        import threading

        seen_threads: set[int] = set()
        lock = threading.Lock()

        def children_for(url: str, root: bool = False) -> List[Dict[str, Any]]:
            with lock:
                seen_threads.add(threading.get_ident())
            if url.endswith("/servers"):
                return [{"name": "IS1"}, {"name": "IS2"}]
            if url.endswith("/applications"):
                server = url.split("/servers/", 1)[1].split("/", 1)[0]
                return [{"name": f"{server}-AppA"}, {"name": f"{server}-AppB"}]
            if url.endswith("/messageflows"):
                app = url.split("/applications/", 1)[1].split("/", 1)[0]
                return [{"name": f"{app}-Flow1", "active": {"state": "running"}}]
            if url.endswith("/nodes"):
                return [{"name": "In", "type": "HTTPInput"}]
            return []

        connector = ACEConnector(MagicMock(), "https://ace.example.com")
        connector._fetch_children = children_for  # type: ignore[method-assign]
        try:
            tree = connector.fetch_resource_tree()
        finally:
            connector.close()
        self.assertGreaterEqual(len(seen_threads), 2)
        self.assertEqual(
            [n.id for n in tree if n.depth <= 1],
            [
                "ace-server-IS1",
                "ace-server-IS1-app-IS1-AppA",
                "ace-server-IS1-app-IS1-AppB",
                "ace-server-IS2",
                "ace-server-IS2-app-IS2-AppA",
                "ace-server-IS2-app-IS2-AppB",
            ],
        )


class TestSecretLookupFailures(ConfigSandbox):
    """A secret APIM could not return stops the run; it must not drop the source."""

    # (connector, flag, workspace setting, module names its factory needs present)
    CASES: Tuple[Tuple[Type[SourceConnector], str, str, Dict[str, Any]], ...] = (
        (
            AWSConnector,
            "connector.aws.enabled",
            "AWS_ARDOQ_WORKSPACE_ID",
            {"boto3": MagicMock()},
        ),
        (
            AzureConnector,
            "connector.azure.enabled",
            "AZURE_ARDOQ_WORKSPACE_ID",
            {"ResourceGraphClient": MagicMock()},
        ),
        (
            GCPConnector,
            "connector.gcp.enabled",
            "GCP_ARDOQ_WORKSPACE_ID",
            {"asset_v1": MagicMock(), "gcp_service_account": MagicMock()},
        ),
        (
            OCIConnector,
            "connector.oci.enabled",
            "OCI_ARDOQ_WORKSPACE_ID",
            {"oci": MagicMock(), "OciSigner": MagicMock()},
        ),
    )

    def test_failed_lookups_are_raised_by_every_factory_that_reads_secrets(self):
        for cls, flag, workspace_setting, modules in self.CASES:
            for failure in (APIError("APIM lookup failed."), AuthenticationError("denied")):
                with self.subTest(connector=cls.__name__, failure=type(failure).__name__):
                    setattr(Config, workspace_setting, "ws-1")
                    with (
                        patch.multiple(cls.__module__, **modules),
                        patch.object(EngineSettings, "get", side_effect=failure),
                        self.assertRaises(type(failure)),
                    ):
                        cls.create(FakeFlags(**{flag: True}))

    def test_an_absent_optional_secret_still_skips_the_source(self):
        for cls, flag, workspace_setting, modules in self.CASES[:1] + self.CASES[2:]:
            with self.subTest(connector=cls.__name__):
                setattr(Config, workspace_setting, "ws-1")
                with (
                    patch.multiple(cls.__module__, **modules),
                    patch.object(EngineSettings, "get", return_value=None),
                ):
                    self.assertIsNone(cls.create(FakeFlags(**{flag: True})))


class TestFactoriesWithoutTheirSdkOrKey(ConfigSandbox):
    """A connector that could only read nothing is off, not a source with no items."""

    def test_azure_without_its_sdk_is_off(self):
        Config.AZURE_ARDOQ_WORKSPACE_ID = "ws-1"
        with (
            patch.object(azure_module, "ResourceGraphClient", None),
            self.assertLogs("ardoq_sync.connectors.azure.AzureConnector", "ERROR"),
        ):
            self.assertIsNone(AzureConnector.create(FakeFlags(**{"connector.azure.enabled": True})))

    def test_http_connectors_without_their_key_are_off(self):
        cases: List[Tuple[Type[SourceConnector], str, Dict[str, Any], str]] = [
            (
                CollibraConnector,
                "connector.collibra.enabled",
                {"COLLIBRA_ARDOQ_WORKSPACE_ID": "ws", "COLLIBRA_BASE_URL": "https://c.example.com"},
                "COLLIBRA_API_KEY",
            ),
            (
                EntrioConnector,
                "connector.entrio.enabled",
                {
                    "ENTRIO_BASE_URL": "https://e.example.com",
                    "ENTRIO_ENRICHMENT": EntrioEnrichmentSettings(answers="api"),
                },
                "ENTRIO_API_KEY",
            ),
            (
                AnsibleConnector,
                "connector.ansible.enabled",
                {"ANSIBLE_ARDOQ_WORKSPACE_ID": "ws", "ANSIBLE_AWX_URL": "https://awx.example.com"},
                "ANSIBLE_AWX_TOKEN",
            ),
        ]
        for cls, flag, settings, key in cases:
            for blank in (None, ""):
                with self.subTest(connector=cls.__name__, key=blank):
                    for name, value in settings.items():
                        setattr(Config, name, value)
                    setattr(Config, key, blank)
                    with self.assertLogs(cls.__module__, "ERROR") as logs:
                        self.assertIsNone(
                            cls.create(FakeFlags(**{flag: True}), session=MagicMock())
                        )
                    self.assertIn(key, "\n".join(logs.output))
                    setattr(Config, key, "secret")
                    self.assertIsNotNone(cls.create(FakeFlags(**{flag: True}), session=MagicMock()))


def _declares_native_delta(cls: Type[SourceConnector]) -> bool:
    """True when the class itself defines supports_native_delta and it returns True."""
    declared = vars(cls).get("supports_native_delta")
    if not isinstance(declared, property) or declared.fget is None:
        return False
    return declared.fget(cls.__new__(cls)) is True


class TestNativeDeltaProtocol(unittest.TestCase):
    def test_only_entrio_declares_native_delta(self):
        declaring = [cls.__name__ for cls in CONNECTOR_CLASSES if _declares_native_delta(cls)]
        self.assertEqual(declaring, ["EntrioConnector"])

    def test_entrio_satisfies_the_native_delta_interface(self):
        connector = EntrioConnector(MagicMock(), "https://entrio.example.com")
        self.assertIsInstance(connector, EntrioDeltaSource)

    def test_the_delta_interface_is_entrio_s_own(self):
        # A "generic" protocol in base.py named Entrio's methods.
        from ardoq_sync.connectors import base

        self.assertFalse(hasattr(base, "NativeDeltaSource"))
        self.assertEqual(EntrioDeltaSource.__module__, "ardoq_sync.sync.native_delta")

    def test_a_connector_missing_the_delta_methods_fails_the_check(self):
        class Incomplete(SourceConnector):
            def __init__(self):
                super().__init__(source_name="Incomplete")

            def fetch_data(self) -> List[Dict[str, Any]]:
                return []

            def get_ardoq_workspace_id(self):
                return "ws"

            @classmethod
            def create(cls, flags: Any, session: Any = None, settings: Any = None):
                return cls()

        self.assertNotIsInstance(Incomplete(), EntrioDeltaSource)


class TestConfigRejectsNoneForRequiredSettings(ConfigSandbox):
    def test_non_optional_non_string_settings_reject_none(self):
        for setting in (
            "ARDOQ_BATCH_SIZE",
            "ARDOQ_ENVIRONMENTS",
            "IRIUSRISK_PROJECTS",
            "SERVICENOW_TABLES",
            "ARDOQ_REFERENCE_TYPE_CONTAINS",
            "CANONICAL_SCHEMAS",
        ):
            with self.subTest(setting=setting), self.assertRaises(TypeError):
                setattr(Config, setting, None)

    def test_optional_and_string_settings_still_accept_none(self):
        for setting in ("ARDOQ_ORG_LABEL", "ENTRIO_API_KEY"):
            with self.subTest(setting=setting):
                setattr(Config, setting, None)
                self.assertIsNone(getattr(Config, setting))


if __name__ == "__main__":
    unittest.main()
