"""Named values that are Key Vault references: API Management refuses to return
their value, so the sync reads the secret from the vault the reference names."""

import logging
import threading
import unittest
from types import SimpleNamespace
from typing import Any, List, Optional
from unittest.mock import MagicMock, patch

from azure.core.exceptions import (
    ClientAuthenticationError,
    HttpResponseError,
    ResourceNotFoundError,
)

from ardoq_sync.settings_sources import (
    SecretReference,
    SecretsManager,
    parse_secret_identifier,
)
from ardoq_sync.utils.exceptions import APIError, AuthenticationError, ConfigurationError
from ardoq_sync.utils.logging import AuditLogger

VAULT = "https://kv-example.vault.azure.net"
IDENTIFIER = f"{VAULT}/secrets/entrio-api-key"
VERSION = "0123456789abcdef0123456789abcdef"
VALUE = "value-from-the-vault"


def http_error(status: int) -> HttpResponseError:
    error = HttpResponseError(message="refused")
    error.status_code = status
    return error


def contract(name: str, identifier: Optional[object] = None) -> SimpleNamespace:
    key_vault = None if identifier is None else SimpleNamespace(secret_identifier=identifier)
    return SimpleNamespace(name=name, key_vault=key_vault)


class SecretIdentifierTest(unittest.TestCase):
    def test_a_secret_identifier_is_its_vault_name_and_version(self) -> None:
        self.assertEqual(
            parse_secret_identifier(IDENTIFIER), SecretReference(VAULT, "entrio-api-key", None)
        )
        self.assertEqual(
            parse_secret_identifier(f"{IDENTIFIER}/{VERSION}"),
            SecretReference(VAULT, "entrio-api-key", VERSION),
        )

    def test_the_sovereign_clouds_vaults_are_accepted(self) -> None:
        for host in ("kv-example.vault.azure.cn", "kv-example.vault.usgovcloudapi.net"):
            with self.subTest(host=host):
                reference = parse_secret_identifier(f"https://{host}/secrets/name")
                self.assertEqual(reference.vault_url, f"https://{host}")

    def test_the_host_is_lowercased(self) -> None:
        reference = parse_secret_identifier("https://KV-Example.Vault.Azure.Net/secrets/name")
        self.assertEqual(reference.vault_url, VAULT)

    def test_anything_that_is_not_one_secret_of_a_vault_is_refused(self) -> None:
        refused: List[object] = [
            None,
            7,
            "",
            "kv-example.vault.azure.net/secrets/name",
            "http://kv-example.vault.azure.net/secrets/name",
            "https://example.com/secrets/name",
            "https://vault.azure.net/secrets/name",
            "https://kv-example.vault.azure.net.example.com/secrets/name",
            "https://evil.example.com/.vault.azure.net/secrets/name",
            "https://a.b.vault.azure.net/secrets/name",
            "https://kv-example.vault.azure.net:8443/secrets/name",
            "https://kv-example.vault.azure.net:port/secrets/name",
            "https://user:word@kv-example.vault.azure.net/secrets/name",
            "https://kv-example.vault.azure.net/secrets/name?api-version=7.4",
            "https://kv-example.vault.azure.net/secrets/name#fragment",
            "https://kv-example.vault.azure.net/keys/name",
            "https://kv-example.vault.azure.net/secrets/",
            "https://kv-example.vault.azure.net/secrets/name/",
            "https://kv-example.vault.azure.net/secrets/name/not-a-version",
            "https://kv-example.vault.azure.net/secrets/name/" + VERSION + "/more",
            "https://kv-example.vault.azure.net/secrets/na..me",
            "https://kv-example.vault.azure.net/secrets/" + "n" * 128,
        ]
        for identifier in refused:
            with self.subTest(identifier=identifier):
                with self.assertRaises(ConfigurationError) as raised:
                    parse_secret_identifier(identifier)
                self.assertNotIn(str(identifier) or "?", str(raised.exception))


class ManagerTestCase(unittest.TestCase):
    """A SecretsManager whose API Management and Key Vault clients are doubles."""

    def setUp(self) -> None:
        self.manager = SecretsManager.__new__(SecretsManager)
        self.manager._log = logging.getLogger("test.SecretsManager")
        self.manager._audit = AuditLogger("SecretsManager")
        self.manager._cache = {}
        self.manager._absent = set()
        self.manager._held = None
        self.manager._listed = False
        self.manager._references = {}
        self.manager._vaults = {}
        self.manager._lock = threading.RLock()
        self.manager.credential = MagicMock(name="credential")
        self.apim = MagicMock()
        self.manager.apim_client = self.apim
        self.manager.resource_group = "rg"
        self.manager.service_name = "svc"
        self.manager.subscription_id = "sub"
        self.vault = MagicMock()
        self.vault.get_secret.return_value = SimpleNamespace(value=VALUE)
        patcher = patch("ardoq_sync.settings_sources.SecretClient", return_value=self.vault)
        self.client_class = patcher.start()
        self.addCleanup(patcher.stop)

    def listed(self, *contracts: Any) -> None:
        self.apim.named_value.list_by_service.return_value = list(contracts)

    def listing_denied(self) -> None:
        self.apim.named_value.list_by_service.side_effect = http_error(403)


class ListedReferenceTest(ManagerTestCase):
    def test_a_listed_reference_is_read_from_its_vault_and_never_from_list_value(self) -> None:
        self.listed(contract("ENTRIO_API_KEY", IDENTIFIER), contract("PLAIN"))
        self.assertEqual(self.manager.get_secret("ENTRIO_API_KEY"), VALUE)
        self.client_class.assert_called_once_with(
            vault_url=VAULT, credential=self.manager.credential
        )
        self.vault.get_secret.assert_called_once_with("entrio-api-key", None)
        self.apim.named_value.list_value.assert_not_called()

    def test_a_pinned_version_is_the_version_read(self) -> None:
        self.listed(contract("KEY", f"{IDENTIFIER}/{VERSION}"))
        self.manager.get_secret("KEY")
        self.vault.get_secret.assert_called_once_with("entrio-api-key", VERSION)

    def test_a_plain_named_value_is_still_read_with_list_value(self) -> None:
        self.listed(contract("ENTRIO_API_KEY", IDENTIFIER), contract("PLAIN"))
        self.apim.named_value.list_value.return_value = SimpleNamespace(value="plain")
        self.assertEqual(self.manager.get_secret("PLAIN"), "plain")
        self.vault.get_secret.assert_not_called()

    def test_the_value_is_cached_and_one_client_serves_a_vault(self) -> None:
        self.listed(contract("A", IDENTIFIER), contract("B", f"{VAULT}/secrets/other"))
        self.manager.get_secret("A")
        self.manager.get_secret("A")
        self.manager.get_secret("B")
        self.assertEqual(self.vault.get_secret.call_count, 2)
        self.assertEqual(self.client_class.call_count, 1)

    def test_a_contract_whose_identifier_is_not_text_is_a_plain_value(self) -> None:
        self.listed(contract("KEY", 7))
        self.apim.named_value.list_value.return_value = SimpleNamespace(value="plain")
        self.assertEqual(self.manager.get_secret("KEY"), "plain")


class UnlistedReferenceTest(ManagerTestCase):
    def test_a_refused_list_value_is_followed_to_the_vault(self) -> None:
        self.listing_denied()
        self.apim.named_value.list_value.side_effect = http_error(400)
        self.apim.named_value.get.return_value = contract("KEY", IDENTIFIER)
        self.assertEqual(self.manager.get_secret("KEY"), VALUE)
        self.apim.named_value.get.assert_called_once_with("rg", "svc", "KEY")

    def test_a_refusal_of_a_value_that_is_no_reference_stays_an_error(self) -> None:
        self.listing_denied()
        self.apim.named_value.list_value.side_effect = http_error(400)
        self.apim.named_value.get.return_value = contract("KEY")
        with self.assertRaises(APIError):
            self.manager.get_secret("KEY", default="fallback")
        self.vault.get_secret.assert_not_called()

    def test_a_contract_that_cannot_be_read_stays_an_error(self) -> None:
        self.listing_denied()
        self.apim.named_value.list_value.side_effect = http_error(400)
        self.apim.named_value.get.side_effect = http_error(403)
        with self.assertRaises(APIError):
            self.manager.get_secret("KEY", default="fallback")

    def test_other_statuses_never_read_the_contract(self) -> None:
        self.listing_denied()
        self.apim.named_value.list_value.side_effect = http_error(500)
        with self.assertRaises(APIError):
            self.manager.get_secret("KEY")
        self.apim.named_value.get.assert_not_called()


class VaultFailureTest(ManagerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.listed(contract("KEY", IDENTIFIER))

    def test_no_vault_failure_falls_back_to_a_default(self) -> None:
        failures = (
            (ResourceNotFoundError(message="gone"), APIError),
            (ClientAuthenticationError(message="no identity"), AuthenticationError),
            (http_error(401), AuthenticationError),
            (http_error(403), AuthenticationError),
            (http_error(429), APIError),
            (http_error(503), APIError),
            (TimeoutError("slow"), APIError),
        )
        for failure, expected in failures:
            with self.subTest(failure=type(failure).__name__):
                self.vault.get_secret.side_effect = failure
                with self.assertRaises(expected):
                    self.manager.get_secret("KEY", default="fallback")

    def test_an_empty_secret_is_an_error(self) -> None:
        for empty in (None, ""):
            with self.subTest(value=empty):
                self.vault.get_secret.return_value = SimpleNamespace(value=empty)
                with self.assertRaises(APIError):
                    self.manager.get_secret("KEY", default="fallback")

    def test_a_failed_read_is_not_cached(self) -> None:
        self.vault.get_secret.side_effect = http_error(503)
        with self.assertRaises(APIError):
            self.manager.get_secret("KEY")
        self.vault.get_secret.side_effect = None
        self.assertEqual(self.manager.get_secret("KEY"), VALUE)

    def test_a_denied_vault_is_audited_without_the_value_or_the_identifier(self) -> None:
        self.vault.get_secret.side_effect = http_error(403)
        with (
            self.assertLogs("ardoq_sync.audit", "INFO") as logs,
            self.assertRaises(AuthenticationError) as raised,
        ):
            self.manager.get_secret("KEY")
        event = logs.records[0].getMessage()
        self.assertIn("secrets.access.denied", event)
        self.assertIn("vault_http_403", event)
        for text in (event, str(raised.exception)):
            self.assertNotIn("kv-example", text)
            self.assertNotIn(VALUE, text)

    def test_a_reference_that_is_no_vault_is_refused_before_any_request(self) -> None:
        self.listed(contract("KEY", "https://example.com/secrets/name"))
        with self.assertRaises(APIError) as raised:
            self.manager.get_secret("KEY", default="fallback")
        self.client_class.assert_not_called()
        self.assertNotIn("example.com", str(raised.exception))

    def test_a_missing_credential_is_a_configuration_error(self) -> None:
        self.manager.credential = None
        with self.assertRaises(APIError):
            self.manager.get_secret("KEY", default="fallback")
        self.client_class.assert_not_called()


if __name__ == "__main__":
    unittest.main()
