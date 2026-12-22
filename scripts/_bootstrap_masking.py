"""Makes a deployment's masking key, so that nobody handles it (ADR 0061).

A DEV or QA deployment masks what it sends to Ardoq and what it publishes with
one key. The sync reads it from Key Vault through API Management, and the SQL
warehouse reads it from a Databricks secret scope. ``--ensure-masking-key``
puts it in both:

- where the Key Vault secret ``governance.maskingKey`` names does not exist,
  32 random bytes are generated here and stored as 64 hexadecimal digits;
- where ``databricks.readModelMasking`` names a scope and a key, the scope is
  created when missing and the key is given the same value when it has none,
  or when the Key Vault secret was written just now.

``--rotate-masking-key`` writes a new key to both, whatever they hold. Every
pseudonym changes with the key, so it is for a deployment whose masking has
been switched off and renamed back first (the runbook says how).

``--repair-masking-key`` writes the scope again from the key the Key Vault
holds, whatever the scope holds, and makes no key: it is for the two stores
that disagree, as after a command that wrote the Key Vault and failed to write
the scope.

The key exists in this process's memory between the two requests and nowhere
else: it is not printed, logged, written to a file or returned. The two bearer
tokens come from the environment, as the Ardoq tokens of the other commands do.
Standard library only; ``https`` only, redirects refused, a timeout and a
bounded read, through the opener the other commands use.
"""

# One script split by responsibility: underscore names are private to the
# bootstrap package, not to each file.
# pyright: reportPrivateUsage=false

import http.client
import json
import re
import secrets
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import quote, urlsplit

from _bootstrap_artefacts import HTTP_TIMEOUT_SECONDS, Opener
from _bootstrap_schema import PlatformParameters
from _bootstrap_validators import (
    ConnectivityError,
    _is_list,
    _is_mapping,
    printable,
)

# The names of the variables holding the tokens, not credentials.
KEY_VAULT_TOKEN_ENV = "AZURE_KEY_VAULT_TOKEN"  # noqa: S105
DATABRICKS_TOKEN_ENV = "DATABRICKS_TOKEN"  # noqa: S105
KEY_VAULT_API_VERSION = "7.4"
MASKING_KEY_PATH = ("governance", "maskingKey")
SCOPE_PATH = ("databricks", "readModelMasking", "secretScope")
SCOPE_KEY_PATH = ("databricks", "readModelMasking", "secretKey")
HOST_PATH = ("databricks", "host")
KEY_BYTES = 32
MAX_SECRET_RESPONSE_BYTES = 64 * 1024
_KEY = re.compile(r"^[0-9a-fA-F]{64}$")
_SECRET_ID = re.compile(
    r"^(https://[a-z0-9-]{3,24}\.vault\.azure\.net)/secrets/([0-9A-Za-z-]{1,127})"
)
_NOT_FOUND = 404


@dataclass
class MaskingKeyResult:
    """What the command did, in lines that name the stores and never the key."""

    lines: List[str] = field(default_factory=list[str])


def _object(value: object) -> Mapping[object, Any]:
    """``value`` when it is a JSON object, and an empty one when it is not."""
    return value if _is_mapping(value) else {}


def _send(
    opener: Opener,
    method: str,
    url: str,
    token: str,
    what: str,
    body: Optional[Mapping[str, Any]] = None,
) -> Tuple[int, Any]:
    """(status, decoded JSON body or None) of one request. A status of 404 is
    returned; any other failure raises, naming ``what`` and the status, and
    never the request or the response, either of which may hold the key."""
    if urlsplit(url).scheme != "https":
        raise ConnectivityError(f"{what}: not an https URL")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    # The scheme was checked above; the host is the vault's or the workspace's.
    request = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310
    try:
        with opener(request, HTTP_TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_SECRET_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        error.close()
        if error.code == _NOT_FOUND:
            return _NOT_FOUND, None
        raise ConnectivityError(f"{what}: HTTP {error.code}") from None
    except (urllib.error.URLError, OSError) as error:
        reason = getattr(error, "reason", error)
        raise ConnectivityError(f"{what}: {printable(reason)}") from None
    except http.client.HTTPException as error:
        raise ConnectivityError(f"{what}: {type(error).__name__}") from None
    if len(raw) > MAX_SECRET_RESPONSE_BYTES:
        raise ConnectivityError(f"{what}: response larger than expected")
    if not raw.strip():
        return 200, None
    try:
        return 200, json.loads(raw)
    except ValueError:
        raise ConnectivityError(f"{what}: response is not JSON") from None


def _vault_secret(parameters: PlatformParameters) -> Tuple[str, str]:
    """(vault URL, secret name) of the masking key; a version in the identifier
    is left out, since the newest version is the one the platform reads."""
    secret_id = _object(parameters.get(MASKING_KEY_PATH)).get("keyVaultSecretId")
    found = _SECRET_ID.match(secret_id) if isinstance(secret_id, str) else None
    if found is None:
        raise ConnectivityError(
            "governance.maskingKey is not set: name the Key Vault secret the masking key "
            "is to be kept in."
        )
    return found.group(1), found.group(2)


def _key_vault_key(
    opener: Opener,
    vault: str,
    name: str,
    token: str,
    rotate: bool,
    result: MaskingKeyResult,
    make: bool = True,
) -> Tuple[str, bool]:
    """The key Key Vault holds, made when it holds none or ``rotate`` is set, and
    whether it was written now. Without ``make``, a missing key is an error."""
    url = f"{vault}/secrets/{quote(name, safe='')}?api-version={KEY_VAULT_API_VERSION}"
    if not rotate:
        status, held = _send(opener, "GET", url, token, "Key Vault secret")
        if status == _NOT_FOUND and not make:
            raise ConnectivityError(
                "The Key Vault holds no masking key to repair the scope from: run "
                "--ensure-masking-key, which makes one and writes both."
            )
        if status != _NOT_FOUND:
            value = _object(held).get("value")
            if not isinstance(value, str) or not _KEY.fullmatch(value):
                raise ConnectivityError(
                    "The Key Vault secret holds something that is not a masking key "
                    "(64 hexadecimal digits); it is left as it is."
                )
            result.lines.append("Key Vault: the masking key is there already; left as it is.")
            return value.lower(), False
    key = secrets.token_hex(KEY_BYTES)
    body: Dict[str, Any] = {
        "value": key,
        "contentType": "ardoq-sync masking key",
        "tags": {"purpose": "ardoq-sync"},
    }
    status, _ = _send(opener, "PUT", url, token, "Key Vault secret", body)
    if status == _NOT_FOUND:
        raise ConnectivityError("Key Vault secret: HTTP 404")
    result.lines.append(
        "Key Vault: a new masking key was written." if rotate else "Key Vault: masking key made."
    )
    return key, True


def _scope_key(
    opener: Opener,
    host: str,
    scope: str,
    name: str,
    token: str,
    key: str,
    replace: bool,
    result: MaskingKeyResult,
) -> None:
    """Gives the scope's key the masking key where it has none, or ``replace``
    says the Key Vault secret is new; makes the scope when it is missing."""
    base = host.rstrip("/")
    status, listed = _send(
        opener,
        "GET",
        f"{base}/api/2.0/secrets/list?scope={quote(scope, safe='')}",
        token,
        "Databricks secret scope",
    )
    if status == _NOT_FOUND:
        created, _ = _send(
            opener,
            "POST",
            f"{base}/api/2.0/secrets/scopes/create",
            token,
            "Databricks secret scope",
            {"scope": scope},
        )
        if created == _NOT_FOUND:
            raise ConnectivityError("Databricks secret scope: HTTP 404")
        result.lines.append("Databricks: the secret scope was created.")
    entries = _object(listed).get("secrets")
    held = _is_list(entries) and any(_object(entry).get("key") == name for entry in entries)
    if held and not replace:
        result.lines.append(
            "Databricks: the scope holds a masking key already; left as it is. The sync "
            "refuses to run if it is not the one in Key Vault: --repair-masking-key "
            "writes the scope again from the Key Vault."
        )
        return
    put, _ = _send(
        opener,
        "POST",
        f"{base}/api/2.0/secrets/put",
        token,
        "Databricks secret",
        {"scope": scope, "key": name, "string_value": key},
    )
    if put == _NOT_FOUND:
        raise ConnectivityError("Databricks secret: HTTP 404")
    result.lines.append("Databricks: the scope was given the masking key.")


def ensure_masking_key(
    parameters: PlatformParameters,
    environ: Mapping[str, str],
    opener: Opener,
    rotate: bool = False,
    repair: bool = False,
) -> MaskingKeyResult:
    """Makes the deployment's masking key where it is missing, in Key Vault and
    in the secret scope the warehouse reads; with ``rotate``, replaces it in
    both; with ``repair``, writes the scope again from the key Key Vault holds
    and makes none. Raises ConnectivityError, which never holds the key."""
    if rotate and repair:
        raise ConnectivityError("Rotate the masking key or repair it, not both.")
    result = MaskingKeyResult()
    vault, name = _vault_secret(parameters)
    vault_token = environ.get(KEY_VAULT_TOKEN_ENV, "").strip()
    if not vault_token:
        raise ConnectivityError(
            f"{KEY_VAULT_TOKEN_ENV} is not set: export a token for https://vault.azure.net."
        )
    scope, scope_key = parameters.get(SCOPE_PATH), parameters.get(SCOPE_KEY_PATH)
    host = parameters.get(HOST_PATH)
    workspace_token = environ.get(DATABRICKS_TOKEN_ENV, "").strip()
    if scope and scope_key and not workspace_token:
        raise ConnectivityError(
            f"{DATABRICKS_TOKEN_ENV} is not set: export a token for the workspace, so the "
            "secret scope is given the same key."
        )
    named = bool(scope and scope_key and isinstance(host, str))
    if repair and not named:
        raise ConnectivityError(
            "databricks.readModelMasking names no scope and key: there is nothing to repair."
        )
    key, written = _key_vault_key(opener, vault, name, vault_token, rotate, result, make=not repair)
    if named:
        _scope_key(
            opener,
            str(host),
            str(scope),
            str(scope_key),
            workspace_token,
            key,
            written or repair,
            result,
        )
    else:
        result.lines.append(
            "Databricks: databricks.readModelMasking names no scope and key; nothing written."
        )
    return result
