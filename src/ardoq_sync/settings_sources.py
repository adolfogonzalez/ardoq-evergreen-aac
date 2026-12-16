"""Where the sync and the canonical job read their settings from.

``SecretsManager`` resolves API Management named values for the sync, which
holds every setting there; ``EnvironmentSettings`` reads environment variables for
the canonical job, which has no API Management access (ADR 0015). Both satisfy
``SettingsSource``, so the settings both processes share are parsed once.

A named value is plain, secret, or a reference to a Key Vault secret. API
Management returns the first two from ``listValue`` and refuses the third with a
400, so a reference is followed: its secret is read from the vault it names, as
the same identity.
"""

import logging
import os
import re
import threading
from typing import Any, Dict, Mapping, NamedTuple, Optional, Protocol, Set, cast
from urllib.parse import urlsplit

from azure.core.exceptions import (
    ClientAuthenticationError,
    HttpResponseError,
    ResourceNotFoundError,
)
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient
from azure.mgmt.apimanagement import ApiManagementClient

from ardoq_sync.utils.exceptions import APIError, AuthenticationError, ConfigurationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

# Key Vault's DNS suffixes in the public, China and US Government clouds. The
# identity's token is sent to the host a reference names, so the host must be a
# vault and nothing else.
VAULT_DNS_SUFFIXES = (".vault.azure.net", ".vault.azure.cn", ".vault.usgovcloudapi.net")
_VAULT_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,22})[a-z0-9]$")
_SECRET_NAME = re.compile(r"^[A-Za-z0-9-]{1,127}$")
_SECRET_VERSION = re.compile(r"^[0-9a-f]{32}$")
HTTP_BAD_REQUEST = 400


class SecretReference(NamedTuple):
    """A Key Vault secret, as a named value's ``secretIdentifier`` names it."""

    vault_url: str
    name: str
    version: Optional[str]


def parse_secret_identifier(identifier: object) -> SecretReference:
    """``https://<vault>.<suffix>/secrets/<name>[/<version>]`` as its parts, or raises.

    Anything else is refused: a port, a query, credentials in the URL, a host
    that is not a vault, or a path that is not one secret.
    """
    refused = ConfigurationError("A named value's Key Vault reference is not a secret identifier.")
    if type(identifier) is not str:
        raise refused
    try:
        parts = urlsplit(identifier)
        port = parts.port
    except ValueError:
        raise refused from None
    host = (parts.hostname or "").lower()
    suffix = next((s for s in VAULT_DNS_SUFFIXES if host.endswith(s)), None)
    if (
        parts.scheme != "https"
        or suffix is None
        or not _VAULT_NAME.fullmatch(host[: -len(suffix)])
        or port is not None
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise refused
    segments = parts.path.split("/")
    if len(segments) not in (3, 4) or segments[0] != "" or segments[1] != "secrets":
        raise refused
    name = segments[2]
    version = segments[3] if len(segments) == 4 else None
    if not _SECRET_NAME.fullmatch(name) or (
        version is not None and not _SECRET_VERSION.fullmatch(version)
    ):
        raise refused
    return SecretReference(f"https://{host}", name, version)


class SettingsSource(Protocol):
    """Where settings are read from: APIM for the sync, the environment for the
    canonical job (ADR 0015)."""

    def get_secret(
        self, key: str, default: Optional[str] = None, required: bool = False
    ) -> Optional[str]: ...


class EnvironmentSettings:
    """Settings from environment variables, for a process with no APIM access.

    An unset or empty variable is absent: ``default`` applies, or a required key
    raises.
    """

    def __init__(self, environ: Mapping[str, str]) -> None:
        self._environ = environ

    def get_secret(
        self, key: str, default: Optional[str] = None, required: bool = False
    ) -> Optional[str]:
        value = self._environ.get(key) or default
        if value is None and required:
            raise ConfigurationError(
                f"CRITICAL: Missing required configuration key: '{sanitize_for_log(key, 64)}'"
            )
        return value


class SecretsManager:
    """Abstracts secret retrieval. ENFORCES Azure API Management (APIM)."""

    def __init__(self) -> None:
        self._log = logging.getLogger(f"{__name__}.SecretsManager")
        self._audit = AuditLogger("SecretsManager")
        self.apim_client: Optional[Any] = None
        self.credential: Optional[Any] = None
        self.subscription_id: Optional[str] = None
        self.resource_group: Optional[str] = None
        self.service_name: Optional[str] = None
        self._cache: Dict[str, str] = {}
        # Keys APIM does not hold: each would otherwise cost an ARM call every time
        # it is read, and most optional settings are absent.
        self._absent: Set[str] = set()
        # The IDs of every named value, listed once on the first lookup, so a key
        # APIM does not hold costs no call at all; None until listed, or when the
        # identity may not list them.
        self._held: Optional[Set[str]] = None
        self._listed = False
        # The Key Vault secret each listed named value refers to, when it is a
        # reference, and one client for each vault they name.
        self._references: Dict[str, str] = {}
        self._vaults: Dict[str, Any] = {}
        # Guards the list above: settings may be read from more than one thread.
        self._lock = threading.RLock()
        try:
            self._init_azure_apim()
        except Exception as e:
            self._log.critical("Initialization Failed: %s", sanitize_for_log(e), exc_info=True)
            raise

    def _init_azure_apim(self) -> None:
        subscription_id = os.getenv("AZURE_SUBSCRIPTION_ID")
        resource_group = os.getenv("RESOURCE_GROUP_NAME")
        service_name = os.getenv("APIM_SERVICE_NAME")

        required_env = (
            ("AZURE_SUBSCRIPTION_ID", subscription_id),
            ("RESOURCE_GROUP_NAME", resource_group),
            ("APIM_SERVICE_NAME", service_name),
        )
        missing = [name for name, value in required_env if not value]
        if missing:
            self._log.error("Missing Azure infrastructure config: %s", ", ".join(missing))
            raise ConfigurationError(f"Missing Azure infrastructure config: {', '.join(missing)}")

        self.subscription_id = subscription_id
        self.resource_group = resource_group
        self.service_name = service_name

        try:
            self.credential = DefaultAzureCredential()
            self.apim_client = ApiManagementClient(self.credential, str(subscription_id))
            self._log.info(
                "APIM client initialised - service: '%s', resource group: '%s'",
                self.service_name,
                self.resource_group,
            )
        except Exception as e:
            self._log.error(
                "Failed to create Azure APIM client. Error: %s", sanitize_for_log(e), exc_info=True
            )
            raise ConfigurationError(
                f"Failed to create Azure APIM client. Error: {sanitize_for_log(e)}"
            ) from e

    def get_secret(
        self, key: str, default: Optional[str] = None, required: bool = False
    ) -> Optional[str]:
        """
        Resolves a named value from APIM, falling back to ``default``.

        Only a key APIM does not hold falls back: many secrets are optional. Any
        other failed lookup (a denied identity, throttling, a server error, a
        timeout) raises, because a default in place of a value APIM does hold
        would change the schedule owner, the Ardoq environments, the registries
        or the evidence signing key the run uses.
        """
        if key in self._cache:
            return self._cache[key]

        val: Optional[str] = None
        held = self._held_ids()
        if held is not None and key not in held:
            self._absent.add(key)
        if key not in self._absent:
            try:
                val = self._fetch_from_apim(key)
            except ConfigurationError as e:
                self._absent.add(key)
                self._log.warning(
                    "APIM has no value for key '%s'. Proceeding to default/required check. "
                    "Error: %s",
                    sanitize_for_log(key, 64),
                    sanitize_for_log(e),
                )

        if val is None:
            if default is not None:
                val = default
            elif required:
                self._log.error(
                    "CRITICAL: Missing required configuration key: '%s'", sanitize_for_log(key, 64)
                )
                raise ConfigurationError(
                    f"CRITICAL: Missing required configuration key: '{sanitize_for_log(key, 64)}'"
                )

        if val is not None and key not in self._absent:
            self._cache[key] = val
        return val

    def require_secret(self, key: str, default: Optional[str] = None) -> str:
        """get_secret for values the sync cannot run without; never returns None."""
        value = self.get_secret(key, default=default, required=True)
        if value is None:
            raise ConfigurationError(f"CRITICAL: Missing required configuration key: '{key}'")
        return value

    def _held_ids(self) -> Optional[Set[str]]:
        """The IDs of every named value APIM holds, listed once. A list the identity
        may not make (an older role without namedValues/read) or that fails leaves
        each key to its own lookup, as before."""
        with self._lock:
            return self._list_held_ids()

    def _list_held_ids(self) -> Optional[Set[str]]:
        if self._listed or self.apim_client is None:
            return self._held
        try:
            held: Set[str] = set()
            references: Dict[str, str] = {}
            for contract in self.apim_client.named_value.list_by_service(
                self.resource_group, self.service_name
            ):
                if not contract.name:
                    continue
                held.add(str(contract.name))
                identifier = self._secret_identifier(contract)
                if identifier is not None:
                    references[str(contract.name)] = identifier
            self._held, self._references = held, references
            # Only now: a second caller must not read the list as made before it is.
            self._listed = True
        except Exception as e:
            self._listed = True
            self._log.warning(
                "Could not list APIM named values, so each is looked up on its own. The "
                "identity needs Microsoft.ApiManagement/service/namedValues/read: %s",
                sanitize_for_log(e),
            )
            return None
        self._log.info("APIM holds %d named values.", len(self._held))
        return self._held

    def _fetch_from_apim(self, named_value_id: str) -> Optional[str]:
        if self.apim_client is None:
            raise ConfigurationError("APIM client is not initialised.")
        safe_key = sanitize_for_log(named_value_id, 64)
        listed = self._references.get(named_value_id)
        if listed is not None:
            return self._fetch_from_vault(named_value_id, listed)
        try:
            value_resp = self.apim_client.named_value.list_value(
                self.resource_group, self.service_name, named_value_id
            )
            return cast(Optional[str], value_resp.value)
        except ResourceNotFoundError as e:
            raise ConfigurationError(f"Secret key not found in APIM: '{safe_key}'.") from e
        except ClientAuthenticationError as e:
            # Includes CredentialUnavailableError: no usable Azure identity.
            self._audit.log("secrets.access.denied", key=safe_key, reason="credential")
            raise AuthenticationError(
                "Could not authenticate to Azure. Check the service principal or "
                "managed identity configuration."
            ) from e
        except HttpResponseError as e:
            if e.status_code in (401, 403):
                self._audit.log(
                    "secrets.access.denied", key=safe_key, reason=f"http_{e.status_code}"
                )
                raise AuthenticationError(
                    "APIM access denied. The identity needs "
                    "Microsoft.ApiManagement/service/namedValues/listValue/action."
                ) from e
            if e.status_code == HTTP_BAD_REQUEST:
                # What listValue answers for a Key Vault reference. The list would
                # have said so; an identity that may not list finds out here.
                identifier = self._reference_of(named_value_id)
                if identifier is not None:
                    return self._fetch_from_vault(named_value_id, identifier)
            self._log.error("APIM lookup for '%s' failed with status %s.", safe_key, e.status_code)
            raise APIError("APIM lookup failed. See logs for details.") from e
        except Exception as e:
            self._log.error("APIM lookup for '%s' failed: %s", safe_key, sanitize_for_log(e))
            raise APIError("APIM lookup failed. See logs for details.") from e

    @staticmethod
    def _secret_identifier(contract: object) -> Optional[str]:
        """The ``secretIdentifier`` of a named value's contract, when it is a Key
        Vault reference."""
        identifier = getattr(getattr(contract, "key_vault", None), "secret_identifier", None)
        return identifier if type(identifier) is str and identifier else None

    def _reference_of(self, named_value_id: str) -> Optional[str]:
        """The Key Vault reference of one named value, read from its contract; None
        when it is not a reference or the contract cannot be read."""
        if self.apim_client is None:
            return None
        try:
            contract = self.apim_client.named_value.get(
                self.resource_group, self.service_name, named_value_id
            )
        except Exception as e:
            self._log.warning(
                "Could not read the contract of named value '%s': %s",
                sanitize_for_log(named_value_id, 64),
                sanitize_for_log(e),
            )
            return None
        return self._secret_identifier(contract)

    def _vault_client(self, vault_url: str) -> Any:
        with self._lock:
            client = self._vaults.get(vault_url)
            if client is None:
                if self.credential is None:
                    raise ConfigurationError("The Azure credential is not initialised.")
                client = SecretClient(vault_url=vault_url, credential=self.credential)
                self._vaults[vault_url] = client
            return client

    def _fetch_from_vault(self, named_value_id: str, identifier: str) -> str:
        """The secret a Key Vault reference names. A reference API Management holds
        is a setting that is set: nothing here falls back to a default."""
        safe_key = sanitize_for_log(named_value_id, 64)
        try:
            reference = parse_secret_identifier(identifier)
        except ConfigurationError as e:
            self._log.error(
                "Named value '%s' holds a Key Vault reference that is refused.", safe_key
            )
            raise APIError(f"Named value '{safe_key}' is not a usable Key Vault reference.") from e
        try:
            secret = self._vault_client(reference.vault_url).get_secret(
                reference.name, reference.version
            )
        except ResourceNotFoundError as e:
            self._log.error(
                "The Key Vault secret named value '%s' refers to was not found.", safe_key
            )
            raise APIError("Key Vault lookup failed. See logs for details.") from e
        except ClientAuthenticationError as e:
            self._audit.log("secrets.access.denied", key=safe_key, reason="vault_credential")
            raise AuthenticationError(
                "Could not authenticate to Azure Key Vault. Check the service principal or "
                "managed identity configuration."
            ) from e
        except HttpResponseError as e:
            if e.status_code in (401, 403):
                self._audit.log(
                    "secrets.access.denied", key=safe_key, reason=f"vault_http_{e.status_code}"
                )
                raise AuthenticationError(
                    "Key Vault access denied. The identity needs to get secrets from the "
                    "vault (the Key Vault Secrets User role)."
                ) from e
            self._log.error(
                "Key Vault lookup for '%s' failed with status %s.", safe_key, e.status_code
            )
            raise APIError("Key Vault lookup failed. See logs for details.") from e
        except Exception as e:
            self._log.error("Key Vault lookup for '%s' failed: %s", safe_key, sanitize_for_log(e))
            raise APIError("Key Vault lookup failed. See logs for details.") from e
        if not secret.value:
            self._log.error("The Key Vault secret named value '%s' refers to is empty.", safe_key)
            raise APIError("Key Vault lookup failed. See logs for details.")
        return str(secret.value)
