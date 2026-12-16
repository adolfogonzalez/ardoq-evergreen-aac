"""Signing in to a Databricks workspace on any cloud (ADR 0035): which addresses
are a workspace's, the service principal's token request and every answer it
refuses, and which credential a process signs in with."""

import unittest
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock, patch

import requests
from _testsupport import FakeResponse

from ardoq_sync.store.sql_warehouse import validate_workspace_url
from ardoq_sync.utils import databricks_auth
from ardoq_sync.utils.azure_auth import EntraTokenCache
from ardoq_sync.utils.databricks_auth import (
    DatabricksOAuthCredential,
    is_azure_workspace,
    is_databricks_host,
    workspace_cloud,
    workspace_credential,
)
from ardoq_sync.utils.exceptions import APIError, ConfigurationError

AZURE = "https://adb-1234567890123456.7.azuredatabricks.net"
AWS = "https://dbc-a1b2345c-d6e7.cloud.databricks.com"
GCP = "https://1234567890123456.7.gcp.databricks.com"


class FakeTokens:
    """A session that answers the token request from a queue and records each call."""

    def __init__(self, *answers: Any) -> None:
        self.answers: List[Any] = list(answers)
        self.calls: List[Tuple[str, Dict[str, Any]]] = []
        self.session = MagicMock(spec=requests.Session)
        self.session.post.side_effect = self._post

    def _post(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append((url, kwargs))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        assert isinstance(answer, FakeResponse)
        return answer


def granted(value: str = "access", lifetime: Any = 3600) -> FakeResponse:
    return FakeResponse(
        200, {"access_token": value, "token_type": "Bearer", "expires_in": lifetime}
    )


class TestWorkspaceAddresses(unittest.TestCase):
    def test_a_workspace_on_each_cloud_is_recognised(self) -> None:
        for url, cloud in ((AZURE, "Azure"), (AWS, "AWS"), (GCP, "GCP")):
            with self.subTest(url=url):
                self.assertEqual(validate_workspace_url(url), url)
                self.assertEqual(workspace_cloud(url), cloud)
        self.assertTrue(is_azure_workspace(AZURE))
        self.assertFalse(is_azure_workspace(AWS))

    def test_another_host_is_not_a_workspace(self) -> None:
        for host in (
            "example.com",
            "cloud.databricks.com",
            "azuredatabricks.net",
            "cloud.databricks.com.example.com",
            "evilcloud.databricks.com.attacker.net",
            "",
        ):
            with self.subTest(host=host):
                self.assertFalse(is_databricks_host(host))
        self.assertEqual(workspace_cloud("https://example.com"), "")
        for url in ("https://example.com", "https://databricks.com", f"{AWS}/path", f"{AWS}:8443"):
            with self.subTest(url=url), self.assertRaises(ConfigurationError):
                validate_workspace_url(url)


class TestOAuthCredential(unittest.TestCase):
    def credential(self, fake: FakeTokens, now: float = 1000.0) -> DatabricksOAuthCredential:
        return DatabricksOAuthCredential(
            AWS, "client-id", "client-secret", session=fake.session, clock=lambda: now
        )

    def test_the_request_is_the_client_credentials_grant_at_the_workspace(self) -> None:
        fake = FakeTokens(granted())
        token = self.credential(fake).get_token("an-azure-scope")
        self.assertEqual(token.token, "access")
        self.assertEqual(token.expires_on, 4600.0)
        url, kwargs = fake.calls[0]
        self.assertEqual(url, f"{AWS}/oidc/v1/token")
        self.assertEqual(kwargs["auth"], ("client-id", "client-secret"))
        self.assertEqual(kwargs["data"], {"grant_type": "client_credentials", "scope": "all-apis"})
        self.assertIs(kwargs["allow_redirects"], False)
        self.assertEqual(kwargs["timeout"], databricks_auth.HTTP_TIMEOUT)

    def test_the_lifetime_is_counted_from_before_the_request(self) -> None:
        fake = FakeTokens(granted(lifetime=60))
        self.assertEqual(self.credential(fake, now=50.0).get_token().expires_on, 110.0)

    def test_any_status_but_200_fails_without_the_secret(self) -> None:
        for status in (301, 400, 401, 403, 500):
            fake = FakeTokens(FakeResponse(status, {"error": "invalid_client"}))
            with (
                self.subTest(status=status),
                self.assertLogs(databricks_auth.__name__, "ERROR") as logs,
                self.assertRaisesRegex(APIError, f"status {status}") as raised,
            ):
                self.credential(fake).get_token()
            self.assertNotIn("client-secret", str(raised.exception))
            self.assertNotIn("client-secret", "\n".join(logs.output))

    def test_a_network_error_fails(self) -> None:
        fake = FakeTokens(requests.ConnectionError("refused"))
        with self.assertLogs(databricks_auth.__name__, "ERROR"), self.assertRaises(APIError):
            self.credential(fake).get_token()

    def test_a_malformed_answer_fails(self) -> None:
        answers: List[Any] = [
            FakeResponse(200, ValueError("no JSON")),
            FakeResponse(200, []),
            FakeResponse(200, {"expires_in": 3600}),
            FakeResponse(200, {"access_token": "", "expires_in": 3600}),
            FakeResponse(200, {"access_token": 7, "expires_in": 3600}),
        ]
        for answer in answers:
            with self.subTest(answer=answer.text), self.assertRaisesRegex(APIError, "malformed"):
                self.credential(FakeTokens(answer)).get_token()

    def test_a_lifetime_that_cannot_be_used_fails(self) -> None:
        for lifetime in (None, "3600", 0, -1, True, 3600.5, 86_401):
            with self.subTest(lifetime=lifetime), self.assertRaisesRegex(APIError, "lifetime"):
                self.credential(FakeTokens(granted(lifetime=lifetime))).get_token()

    def test_it_needs_a_workspace_and_both_halves_of_the_client(self) -> None:
        cases = (
            ("https://example.com", "id", "secret"),
            (AWS, "", "secret"),
            (AWS, "id", ""),
        )
        for url, client_id, client_secret in cases:
            with self.subTest(url=url, id=client_id), self.assertRaises(ConfigurationError):
                DatabricksOAuthCredential(url, client_id, client_secret, session=MagicMock())

    def test_a_session_it_was_given_is_left_open_and_its_own_is_closed(self) -> None:
        given = MagicMock(spec=requests.Session)
        DatabricksOAuthCredential(AWS, "id", "secret", session=given).close()
        given.close.assert_not_called()
        own = MagicMock(spec=requests.Session)
        with patch.object(databricks_auth, "create_session_with_retries", return_value=own):
            DatabricksOAuthCredential(AWS, "id", "secret").close()
        own.close.assert_called_once_with()

    def test_the_token_cache_takes_it_as_it_takes_an_azure_credential(self) -> None:
        fake = FakeTokens(granted("first"), granted("second"))
        now = [1000.0]
        credential = DatabricksOAuthCredential(
            AWS, "id", "secret", session=fake.session, clock=lambda: now[0]
        )
        cache = EntraTokenCache(credential, "scope", "Databricks", clock=lambda: now[0])
        self.assertEqual(cache.bearer_token(), "first")
        self.assertEqual(cache.bearer_token(), "first")
        now[0] += 3600
        self.assertEqual(cache.bearer_token(), "second")
        self.assertEqual(len(fake.calls), 2)


class TestWorkspaceCredential(unittest.TestCase):
    def test_a_configured_client_signs_in_on_every_cloud(self) -> None:
        for url in (AZURE, AWS, GCP):
            with self.subTest(url=url):
                credential = workspace_credential(url, "id", "secret", session=MagicMock())
                self.assertIsInstance(credential, DatabricksOAuthCredential)

    def test_half_a_client_is_refused(self) -> None:
        for client_id, client_secret in (("id", None), (None, "secret"), ("id", "")):
            with self.subTest(id=client_id), self.assertRaises(ConfigurationError):
                workspace_credential(AZURE, client_id, client_secret, session=MagicMock())

    def test_an_azure_workspace_without_a_client_takes_the_process_identity(self) -> None:
        with patch("azure.identity.DefaultAzureCredential") as identity:
            self.assertIs(workspace_credential(AZURE), identity.return_value)

    def test_a_workspace_outside_azure_needs_a_client(self) -> None:
        for url in (AWS, GCP):
            with (
                self.subTest(url=url),
                patch("azure.identity.DefaultAzureCredential") as identity,
                self.assertRaisesRegex(ConfigurationError, "outside Azure"),
            ):
                workspace_credential(url)
            identity.assert_not_called()


if __name__ == "__main__":
    unittest.main()
