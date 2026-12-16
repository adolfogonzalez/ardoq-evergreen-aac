"""Signing in to a Databricks workspace on any cloud (ADR 0035).

An Azure Databricks workspace takes a Microsoft Entra ID token of the process's own
identity. A workspace on AWS or Google Cloud has no such identity to take, so a
service principal of the workspace signs in with its OAuth client ID and secret at
the workspace's own token endpoint; an Azure workspace takes that too.
"""

import logging
import time
from typing import Callable, NamedTuple, Optional, Tuple
from urllib.parse import urlsplit

import requests

from ardoq_sync.utils.azure_auth import TokenCredential
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import create_session_with_retries, sanitize_for_log

AZURE_DATABRICKS_DOMAIN = ".azuredatabricks.net"
# The domains a workspace is served from: Azure, AWS and Google Cloud.
DATABRICKS_DOMAINS: Tuple[str, ...] = (
    AZURE_DATABRICKS_DOMAIN,
    ".cloud.databricks.com",
    ".gcp.databricks.com",
)
WORKSPACE_CLOUDS: Tuple[Tuple[str, str], ...] = (
    (AZURE_DATABRICKS_DOMAIN, "Azure"),
    (".cloud.databricks.com", "AWS"),
    (".gcp.databricks.com", "GCP"),
)
TOKEN_PATH = "/oidc/v1/token"  # noqa: S105 - a URL path, not a credential
TOKEN_SCOPE = "all-apis"  # noqa: S105 - an OAuth scope name, not a credential
HTTP_TIMEOUT = 30
MAX_TOKEN_LIFETIME_SECONDS = 86_400


def workspace_host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def is_databricks_host(host: str) -> bool:
    return any(host.endswith(domain) and host != domain[1:] for domain in DATABRICKS_DOMAINS)


def is_azure_workspace(url: str) -> bool:
    return workspace_host(url).endswith(AZURE_DATABRICKS_DOMAIN)


def workspace_cloud(url: str) -> str:
    """The cloud a workspace URL is served from, or an empty string."""
    host = workspace_host(url)
    return next((cloud for domain, cloud in WORKSPACE_CLOUDS if host.endswith(domain)), "")


class AccessToken(NamedTuple):
    token: str
    expires_on: float


class DatabricksOAuthCredential:
    """A service principal's OAuth client credentials at one workspace's token
    endpoint. ``get_token`` has the shape of an Azure credential's, so one token
    cache serves both; the scope it is passed is Azure's and is not sent."""

    def __init__(
        self,
        workspace_url: str,
        client_id: str,
        client_secret: str,
        session: Optional[requests.Session] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not is_databricks_host(workspace_host(workspace_url)):
            raise ConfigurationError("The workspace URL is not a Databricks workspace.")
        if not client_id or not client_secret:
            raise ConfigurationError("A Databricks OAuth client ID and secret are both required.")
        self._log = logging.getLogger(f"{__name__}.DatabricksOAuthCredential")
        self._endpoint = f"https://{workspace_host(workspace_url)}{TOKEN_PATH}"
        self._client = (client_id, client_secret)
        self._owns_session = session is None
        self._session = session or create_session_with_retries()
        self._clock = clock

    def get_token(self, *scopes: str) -> AccessToken:
        asked_at = self._clock()
        try:
            response = self._session.post(
                self._endpoint,
                auth=self._client,
                data={"grant_type": "client_credentials", "scope": TOKEN_SCOPE},
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            self._log.error("Databricks token request failed: %s", sanitize_for_log(e))
            raise APIError("Databricks token request failed.") from e
        if response.status_code != 200:
            self._log.error("Databricks token request answered status %s.", response.status_code)
            raise APIError(f"Databricks token request failed: status {response.status_code}.")
        try:
            payload: object = response.json()
        except ValueError as e:
            raise APIError("Databricks returned a malformed token answer.") from e
        token: object = payload.get("access_token") if is_json_object(payload) else None
        lifetime: object = payload.get("expires_in") if is_json_object(payload) else None
        if not isinstance(token, str) or not token:
            raise APIError("Databricks returned a malformed token answer.")
        if type(lifetime) is not int or not 0 < lifetime <= MAX_TOKEN_LIFETIME_SECONDS:
            raise APIError("Databricks returned a token without a usable lifetime.")
        return AccessToken(token, asked_at + lifetime)

    def close(self) -> None:
        if self._owns_session:
            self._session.close()


def workspace_credential(
    workspace_url: str,
    client_id: Optional[str] = None,
    client_secret: Optional[str] = None,
    session: Optional[requests.Session] = None,
) -> TokenCredential:
    """The credential a process signs in to ``workspace_url`` with: the service
    principal's OAuth client where one is configured, else the process's own Azure
    identity for an Azure workspace. A workspace on another cloud needs the client."""
    if client_id or client_secret:
        return DatabricksOAuthCredential(
            workspace_url, client_id or "", client_secret or "", session
        )
    if not is_azure_workspace(workspace_url):
        raise ConfigurationError(
            "A Databricks workspace outside Azure needs an OAuth client ID and secret."
        )
    from azure.identity import DefaultAzureCredential

    return DefaultAzureCredential()
