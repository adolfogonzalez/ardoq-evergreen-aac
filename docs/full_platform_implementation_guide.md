# Full-Platform Implementation Guide

This guide rebuilds the `ardoq-sync` platform from an empty repository and deploys
it to a new Azure environment. It is written for platform and integration
engineers who know Python, Azure and Terraform but not this codebase.

It walks the platform in ten modules, in the order the code depends on itself:
each module names the files it creates, shows the code that carries the design,
and ends with the tests that prove the module before the next one starts.
[Module 0](#module-0-bootstrap-a-new-environment) stands up the configuration of
a new environment with `scripts/bootstrap_platform.py`.

## How to read this guide

**Sources of truth.** The repository is the implementation; this guide explains
it. The [decision records](adr/README.md), the
[non-functional requirements](non_functional_requirements.md) and the
[control mapping matrix](control_mapping_matrix.md) record the design and requirements.
Where this guide and the code disagree, the code wins and the guide has a bug.

**Code blocks are excerpts, verified.** Every block starts with a location
anchor. `tests/test_implementation_guide.py` checks that each anchor names a
file that exists and that every line of the block appears in that file in the
same order, so the guide cannot show code the repository does not contain.
Anchors name a symbol rather than a line number, because line numbers move with
every change.

| Anchor | Meaning |
|---|---|
| `# --- CREATE FILE: <path> ---` | The block is the whole file. Create it with exactly this content. |
| `# --- IN FILE: <path> :: <symbol> ---` | The block is the named class, function, constant or Terraform block inside `<path>`, as it appears there. Indentation shows nesting: an indented `def` is a method of the class named in the anchor. |
| `# --- RUN FROM: <directory> ---` | Shell commands, run from that directory. |
| `# --- LAYOUT: <directory> ---` | A directory tree. |
| `# Why: ...` | The second line of a block: why the code exists. It is not part of the file. |

To build a module, create each file in its table, starting from the excerpts
and completing it from the repository at the anchored symbols, then run that
module's tests. A module is done when its tests pass unchanged.

**Conventions every file follows** (enforced by tests):

- One logger per class: `self._log = logging.getLogger(f"{__name__}.ClassName")`;
  module functions use `logging.getLogger(__name__)`. Messages use `%`-style
  arguments, and every value from outside the process passes through
  `sanitize_for_log` first (`tests/test_logging_conventions.py`).
- Security-relevant or destructive actions emit a dotted lowercase audit event
  from `AuditLogger("ClassName")`, listed in the event catalogue of
  [the architecture document](ardoq_sync_architecture.md).
- ASCII only in source, tests, scripts and build files (`tests/test_source_hygiene.py`).
- `mypy` with the strict flag set for `ardoq_sync`, `bootstrap_platform` and its nine sibling modules,
  `pyright` at the strict level across `src/`, `tests/` and `scripts/`,
  Ruff `E,F,W,I,B,S`, 100-character lines, and at least 90% line coverage
  ([CONTRIBUTING.md](../CONTRIBUTING.md#quality-gates)).
- No secret in code, files or logs. Secrets live in Azure Key Vault and reach
  the process only through API Management named values.

## Prerequisites

| Need | Version or detail |
|---|---|
| Python | 3.12 or later (CI runs 3.12, 3.13 and 3.14) |
| Terraform | 1.9 or later; providers `azurerm` ~> 4.40, `databricks` ~> 1.90, `kubernetes` ~> 2.38 and `random` ~> 3.7, with remote state in Azure Storage (`infra/terraform/versions.tf`) |
| Azure CLI | Logged in to the target tenant, with rights to deploy to the API Management resource group |
| Azure resources that already exist | API Management instance, AKS cluster with OIDC issuer and workload identity, Azure Databricks workspace with Unity Catalog, Key Vault, a subnet and `privatelink.redis.azure.net` DNS zone for Redis |
| Identities | A sync service principal with `namedValues/listValue` on API Management and **Key Vault Secrets User** on the vault (Runbook 1) and the Unity Catalog grants of Runbook 12; an Entra ID app registration for the API |
| Ardoq | One tenant per environment (PROD is mandatory), an API token per tenant stored in Key Vault, and the target workspaces with their reference types |

```text
# --- LAYOUT: repository root ---
src/ardoq_sync/            the package (Modules 1-9)
  models.py config.py engine_settings.py setting_parsers.py
  main.py cli_arguments.py migration.py
  utils/ connectors/ store/ sync/ architecture/ intel/ api/ mcp/
tests/                     one test module per behaviour (docs/testing.md)
scripts/                   bootstrap_platform.py, its nine sibling modules and its parameter template (Module 0)
infra/terraform/           AKS, Redis, Databricks job, APIM named value (Module 10)
typings/                   type stubs for redis-entraid, which ships none
examples/                  architecture repository, manifests, reference patterns
schemas/                   vendored Lucid Standard Import and FINOS CALM JSON Schemas
docs/                      this guide, runbooks, ADRs, API contract
```

---

## Module 0: Bootstrap a new environment

`scripts/bootstrap_platform.py` turns one parameter file into everything an
environment needs before the first deployment. It uses the standard library
only, so it runs before any dependency is installed.

| It produces | Used by |
|---|---|
| `.bootstrap/apim-named-values.json`: an ARM template of every API Management named value `Config.load()` reads. Secrets are Key Vault references (`properties.keyVault.secretIdentifier`, API version `2024-05-01`), so the template holds no secret. | `az deployment group create` |
| `.bootstrap/ardoq-sync.env`: `AZURE_SUBSCRIPTION_ID`, `RESOURCE_GROUP_NAME` and `APIM_SERVICE_NAME`, the only three values `SecretsManager` reads from the environment. | Local runs and the Databricks job's environment |
| `terraform.tfvars` in `infra/terraform/`: every variable `variables.tf` declares without a default. | Module 10 |
| `.bootstrap/` and `infra/terraform/` for the files above and, when the configured directory is empty, a baseline C4 architecture repository that passes every policy rule. | Module 6 |

Start from [the parameter template](../scripts/platform_parameters.example.json).
It documents every parameter in `$comment` keys. Three rules shape it:

- **No secret values.** Each secret is `{"keyVaultSecretId": "https://<vault>.vault.azure.net/secrets/<name>"}`. A literal string where a secret belongs is rejected, and the wizard never asks for a secret value.
- **Workspaces are per source, not per environment.** `ArdoqMultiClient` pushes the same workspace ID to PROD, UAT, QA and DEV, so `ardoq.workspaces` maps sources (`default`, `architecture`, `azure` and so on) to IDs, and `ardoq.environments` holds each environment's URL, organisation label and token reference.
- **Circuit breakers are code.** The 20% deletion breaker, the 7-day soft deletion, the 00/06/12/18 UTC schedule and the 100-operation batches are constants in `src/ardoq_sync/sync/lifecycle.py`, `src/ardoq_sync/main.py` and `src/ardoq_sync/sync/client.py`. The parameter file may restate them and is rejected if it changes them: changing one is a specification change.

```bash
# --- RUN FROM: repository root ---
cp scripts/platform_parameters.example.json ../dev.parameters.json   # outside git
python scripts/bootstrap_platform.py --config ../dev.parameters.json --dry-run
ARDOQ_API_TOKEN_4="$(az keyvault secret show --vault-name kv-ardoq-sync-dev \
  --name ardoq-token-production --query value -o tsv)" \
  python scripts/bootstrap_platform.py --config ../dev.parameters.json --dry-run \
  --verify-connectivity
python scripts/bootstrap_platform.py --config ../dev.parameters.json
az deployment group create --resource-group rg-apim-dev \
  --template-file .bootstrap/apim-named-values.json
set -a; . ./.bootstrap/ardoq-sync.env; set +a
ardoq-sync --verify-secrets
```

Without `--config` the same checks run as an interactive wizard, which saves
its answers to `.bootstrap/platform_parameters.json` for later `--config` runs.
`--verify-connectivity` calls `GET /api/v2/workspaces/{id}/context` on each
Ardoq environment and fails if a configured reference type is missing; the
token is read from `ARDOQ_API_TOKEN_<priority>` for that call only. Existing
files are kept unless `--overwrite` is given. [Runbook 00](ardoq_sync_runbooks.md#runbook-00-full-platform-bootstrap-and-environment-setup)
is the operator procedure.

```python
# --- IN FILE: scripts/_bootstrap_artefacts.py :: contained_path ---
# Why: Every path the bootstrap writes is resolved with realpath and must stay under the target directory, so "../etc/passwd" or a planted symlink raises ValueError before anything is written.
def contained_path(root: Path, relative: str) -> Path:
    """``root / relative`` resolved with realpath; raises ValueError outside ``root``."""
    if not relative or os.path.isabs(relative) or "\x00" in relative:
        raise ValueError(f"{printable(relative)!r} must be a relative path.")
    base = os.path.realpath(root)
    target = os.path.realpath(os.path.join(base, relative))
    if os.path.commonpath([base, target]) != base:
        raise ValueError(f"{printable(relative)!r} resolves outside {printable(base)}.")
    return Path(target)
```
```python
# --- IN FILE: scripts/_bootstrap_validators.py :: key_vault_secret ---
# Why: A parameter file is shared and versioned; a secret in it would be a leak, so only a Key Vault reference is accepted.
def key_vault_secret(value: Any, where: str) -> Dict[str, str]:
    if isinstance(value, str):
        raise ParameterError(
            f"{where} holds a literal value. Store the secret in Key Vault and give "
            '{"keyVaultSecretId": "https://<vault>.vault.azure.net/secrets/<name>"}.'
        )
    if not _is_mapping(value) or set(value) - {COMMENT_KEY} != {"keyVaultSecretId"}:
        raise ParameterError(f'{where} must be {{"keyVaultSecretId": "<secret identifier>"}}.')
    secret_id = _require_str(value["keyVaultSecretId"], f"{where}.keyVaultSecretId")
    if not _KEY_VAULT_SECRET_ID.fullmatch(secret_id):
        raise ParameterError(
            f"{where}.keyVaultSecretId must be "
            "https://<vault>.vault.azure.net/secrets/<name>[/<version>]."
        )
    return {"keyVaultSecretId": secret_id}
```

Three more commands serve Ardoq's twenty-six use cases (ADR 0031; ADR 0032 adds
UC-15 and UC-16, which count only where their ServiceNow products are on,
ADR 0033 adds UC-17, which counts only with rotation attestation, ADR 0046
adds UC-18, which counts only with the business architecture, ADR 0047
adds UC-19, which counts only with the Entra ID source or, by ADR 0054,
the AWS IAM source or, by ADR 0055, the Google Cloud identity source, ADR 0048 adds
UC-20, which counts only with the cloud security findings, ADR 0049
adds UC-21, which counts only with network exposure, ADR 0050 adds
UC-22, which counts only with the architecture scorecards, ADR 0052
adds UC-23, which counts only with the Kubernetes cloud links, ADR 0059
adds UC-24, which counts only with the name normalisation, ADR 0060
adds UC-25, which counts only with the cloud network model, and ADR 0065
adds UC-26, which counts only with the Lucidchart design workspace). Ardoq's REST
API v2 documents no endpoint that creates a workspace, field, survey, broadcast,
viewpoint or dashboard, so the bootstrap writes what people must build and checks
it with GET requests only. `scripts/_bootstrap_blueprint.py` and
`scripts/_bootstrap_readiness.py` import the use-case catalogue from the
checkout's `src`, and `bootstrap_platform.py` imports them only inside the
command that runs them, so every other command stays standard library only.

```bash
# --- RUN FROM: repository root ---
python scripts/bootstrap_platform.py --config ../dev.parameters.json --export-ardoq-blueprint
ARDOQ_API_TOKEN_4=... python scripts/bootstrap_platform.py --config ../dev.parameters.json --discover-ardoq
ARDOQ_API_TOKEN_4=... python scripts/bootstrap_platform.py --config ../dev.parameters.json --audit-ardoq-readiness
```

The blueprint and its guide hold names only; discovery prints a candidate
`ardoq.workspaces` block and leaves out any role with no match or several; the
audit exits 1 on a gap or an environment it could not verify.

**Verify:** `pytest tests/test_bootstrap_platform.py tests/test_bootstrap_outputs.py tests/test_bootstrap_connectivity.py tests/test_bootstrap_blueprint.py tests/test_bootstrap_readiness.py`.

---

## Module 1: Agnostic logical data model and C4 levels

Every connector, whatever its source, produces `ResourceNode` trees; the mapper
turns them into Ardoq batch operations. Nothing downstream knows which source a
node came from, which is what keeps the platform metamodel-independent.

| File | Purpose |
|---|---|
| `src/ardoq_sync/models.py` | `C4Level`, `ResourceNode`, pattern node IDs |
| `src/ardoq_sync/architecture/technology.py` | Declared technologies and CPE matching, which validate a manifest's technologies |

```python
# --- IN FILE: src/ardoq_sync/models.py :: C4Level ---
# Why: C4 levels are a closed set; architecture sources set one per node and operational inventory leaves it None.
class C4Level(str, Enum):
    CONTEXT = "Context"
    CONTAINER = "Container"
    COMPONENT = "Component"
    CODE = "Code"
    DEPLOYMENT_NODE = "DeploymentNode"
    INFRASTRUCTURE_NODE = "InfrastructureNode"
```
```python
# --- IN FILE: src/ardoq_sync/models.py :: ResourceNode ---
# Why: One source-neutral shape: containment through parent_id and depth, typed relationships as (target_id, reference_type) tuples, NFR contract fields (multiZone, encryptionAtRest, rtoMinutes, rpoMinutes) in nfr_requirements, and security interfaces, none of which are published as Ardoq fields.
@dataclass
class ResourceNode:
    """
    Source-neutral resource node that ArdoqModelMapper turns into batch operations.

    depth: 0 root (account, subscription, project), 1 region or group, 2+ resources.
    c4_level: set by architecture sources; operational inventory leaves it None.
    pattern_id, pattern_role, pattern_conformance: set by architecture sources for
    elements bound to a reference pattern; every other connector leaves them None.
    pattern_resiliency_score, pattern_rto_minutes: the solution's resiliency score
    and effective RTO, set on the solution node only.
    """
    id: str  # Stable external ID; also the batchId.
    name: str
    depth: int
    source: str
    parent_id: Optional[str] = None
    description: str = ""
    resource_type: str = ""
    c4_level: Optional[str] = None
    extra_fields: Dict[str, Any] = field(default_factory=dict[str, Any])
    connections: List[str] = field(default_factory=list[str])
    relationships: List[Tuple[str, Union[int, str]]] = field(
        default_factory=list[Tuple[str, Union[int, str]]]
    )
    # Threat-intel enrichment inputs; not published as Ardoq fields.
    technologies: List[Dict[str, str]] = field(default_factory=list[Dict[str, str]])
    known_vulnerabilities: List[str] = field(default_factory=list[str])
    # Governance inputs for the policy engine; not published as Ardoq fields.
    nfr_requirements: Dict[str, Any] = field(default_factory=dict[str, Any])
    security_interfaces: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    pattern_id: Optional[str] = None
    pattern_role: Optional[str] = None
    pattern_conformance: Optional[str] = None
    pattern_resiliency_score: Optional[int] = None
    pattern_rto_minutes: Optional[int] = None

    def __post_init__(self) -> None:
        self.validate_depth()
```
```python
# --- IN FILE: src/ardoq_sync/models.py :: pattern_node_id ---
# Why: A digest keeps any pattern id and role inside Ardoq's 128-character batch id limit.
def pattern_node_id(pattern_id: str, role: Optional[str] = None) -> str:
    """Node id of a published reference pattern, or of one of its building blocks.

    A digest keeps the id within the 128-character batch id limit for any pattern id
    and role; neither may contain "/", so the joined key is unambiguous.
    """
    key = pattern_id if role is None else f"{pattern_id}/{role}"
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:_PATTERN_DIGEST_LENGTH]
    return f"{PATTERN_NODE_ID_PREFIX}{digest}"
```

The NFR keys a node may declare are validated by `parse_nfr` in
`src/ardoq_sync/architecture/c4.py`:

```python
# --- IN FILE: src/ardoq_sync/architecture/c4.py :: _NFR_BOOLEAN_KEYS ---
# Why: Booleans are checked by name, so a typo such as "multizone" fails the load instead of silently counting as absent.
_NFR_BOOLEAN_KEYS = frozenset({"multiZone", "encryptionAtRest", "encryptionInTransit", "monitored"})
```

**Verify:** `pytest tests/test_models.py`.

---

## Module 2: Defensive security utilities and APIM configuration

All configuration comes from API Management named values through
`DefaultAzureCredential`; there is no local fallback for secrets. Every
identifier, URL and path that crosses a boundary is validated first.

| File | Purpose |
|---|---|
| `src/ardoq_sync/utils/security.py` | SSRF-safe URL validation, ID whitelisting, log sanitisation, masking, retrying HTTP sessions |
| `src/ardoq_sync/utils/exceptions.py` | `ConfigurationError`, `AuthenticationError`, `APIError`, `ValidationError`, `IntegrationError` |
| `src/ardoq_sync/registry_validator.py` | Shape checks for the JSON registries |
| `src/ardoq_sync/utils/text.py` | Text from outside made fit to keep: `one_line`, `bounded`, `words_within`, `clipped`, `markup_as_words`, and the four sets of control characters the readers use, each by name |
| `src/ardoq_sync/utils/flag_keys.py` | Every feature flag's key, and nothing else, so a module can name a flag without loading the flag client |
| `src/ardoq_sync/utils/microsoft_paging.py` | `PagedReader`: a Microsoft listing read whole by its next links, bounded and held to its host |
| `src/ardoq_sync/utils/tree_roots.py`, `src/ardoq_sync/utils/resource_ids.py` | The root a node hangs from, and the short forms of a cloud resource's ID |
| `src/ardoq_sync/utils/json_types.py` | Type guards that narrow decoded JSON to objects and arrays, and the read-only `EMPTY_OBJECT` default |
| `src/ardoq_sync/utils/logging.py` | `AuditLogger` and the JSON log format |
| `src/ardoq_sync/settings_sources.py` | `SecretsManager` (API Management named values) and `EnvironmentSettings` (the canonical job's environment) |
| `src/ardoq_sync/setting_parsers.py` | The names, defaults and parsers of the engine's settings, and the workspace routes |
| `src/ardoq_sync/engine_settings.py` | `EngineSettings`: every setting of one run as a frozen value, built by `from_sources` and passed to what the run constructs (ADR 0027) |
| `src/ardoq_sync/config.py` | The `Config` facade over the settings in force, for code that is not handed any |
| `src/ardoq_sync/cli_arguments.py` | The command line's options and the checks an operation's arguments must pass |

```python
# --- IN FILE: src/ardoq_sync/utils/text.py :: LINE_CONTROLS ---
# Why: The control characters a log line may not hold: C0, C1 and the Unicode line and paragraph separators, each of which can start a forged line in a log viewer. One of the four sets `utils/text.py` names; `sanitize_for_log` and `validate_url` use this one.
LINE_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
```
```python
# --- IN FILE: src/ardoq_sync/utils/security.py :: _SAFE_ID, _LOOPBACK_HOSTNAMES, _INTERNAL_HOST_SUFFIXES ---
# Why: The identifier whitelist ^[a-zA-Z0-9_\-:.]+$, the loopback blocklist and the internal name suffixes (cluster DNS included) are module constants so every caller applies the same rule.
_SAFE_ID = re.compile(r"^[a-zA-Z0-9_\-:.]+$")

# Blocklist of loopback/wildcard hosts rejected by validate_url; not a bind address.
_LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # noqa: S104

# Names that resolve only inside a private network: loopback aliases (RFC 6761),
# multicast DNS, private-use zones and Kubernetes services (*.svc.cluster.local).
# A two-label cluster name ("redis.default") has no suffix to tell it from a
# public name, so it is not refused here: the egress policy of the workload is
# what keeps a request from an in-cluster service.
_INTERNAL_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".svc", ".cluster")
```
```python
# --- IN FILE: src/ardoq_sync/utils/security.py :: sanitize_for_log ---
# Why: Log injection defence: control characters (including newlines) are removed and length is capped before any external value reaches a log line.
def sanitize_for_log(value: Any, max_len: int = 200) -> str:
    """Produces a safe string for log interpolation (strips control chars, caps length)."""
    s = LINE_CONTROLS.sub("", str(value))
    if len(s) > max_len:
        return s[:max_len] + " [TRUNCATED]"
    return s
```
```python
# --- IN FILE: src/ardoq_sync/utils/security.py :: validate_id ---
# Why: Identifiers are interpolated into URLs and queries, so anything outside the whitelist is rejected, and only a masked form is logged.
def validate_id(identifier: str, context: str = "ID", max_length: int = 256) -> str:
    """Validates an external identifier before it is interpolated into a URL or query."""
    if not identifier:
        return identifier

    id_str = str(identifier)

    if len(id_str) > max_length:
        logger.warning("Invalid %s: exceeds maximum length of %d", context, max_length)
        raise IntegrationError(f"Security Validation Failed: {context} too long.")

    if not _SAFE_ID.match(id_str):
        logger.warning("Invalid %s format detected: %s", context, mask_sensitive_value(id_str))
        raise IntegrationError(f"Security Validation Failed: Invalid {context} format.")

    return id_str
```
```python
# --- IN FILE: src/ardoq_sync/utils/security.py :: _reject_internal_host ---
# Why: SSRF defence: loopback, RFC 1918 and RFC 4193 private, link-local and reserved literals are rejected, including integer and short IPv4 forms and IPv4-embedded IPv6 forms, and so are single-label hosts and names under .localhost, .local, .internal, .svc and .cluster.
def _reject_internal_host(hostname: Optional[str], context: str) -> None:
    """
    Blocks loopback, private, link-local and reserved destinations (SSRF defence).

    Address literals and reserved internal name suffixes are checked. Any other
    DNS name that resolves to an internal address is not, because resolution
    here would not bind the later request.
    """
    if not hostname:
        return
    # Normalise IDNA labels before checking loopbacks, suffixes or IP literals.
    normalised = normalize_ascii_hostname(hostname, context)
    # A trailing dot is the same host to the resolver ("localhost." is localhost).
    host = normalised.rstrip(".")
    if host in _LOOPBACK_HOSTNAMES:
        raise ConfigurationError(f"Invalid {context}: Localhost URLs not allowed.")
    if host.endswith(_INTERNAL_HOST_SUFFIXES):
        raise ConfigurationError(f"Invalid {context}: Internal host names are not allowed.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is None:
        # The resolver also accepts integer, hex, octal and short IPv4 forms
        # ("2130706433", "0x7f000001", "127.1") that ipaddress rejects. Any host
        # inet_aton parses is an IP literal; only the dotted-quad form is allowed.
        try:
            packed = socket.inet_aton(host)
        except OSError:
            if "." not in host:
                # A single label ("kubernetes", "redis") resolves through the search
                # domains to an in-cluster or on-premises service; outbound hosts are
                # fully qualified names.
                raise ConfigurationError(
                    f"Invalid {context}: Host must be a fully qualified name."
                ) from None
            return
        ip = ipaddress.IPv4Address(packed)
        if str(ip) != host:
            raise ConfigurationError(
                f"Invalid {context}: IP addresses must use dotted-quad notation."
            )
    if _is_internal_ip(ip):
        raise ConfigurationError(f"Invalid {context}: Private/internal IP addresses not allowed.")
```
```python
# --- IN FILE: src/ardoq_sync/utils/security.py :: validate_url ---
# Why: Every configured URL passes here at load time: https only, no embedded credentials, no internal or single-label host, no path traversal, and for a base URL no query or fragment.
def validate_url(url: str, context: str = "URL", allow_query: bool = True) -> str:
    """
    Validates an outbound URL and returns it stripped of its fragment with an ASCII host.
    Rejects every scheme but https, backslashes, embedded credentials, internal hosts and
    traversal, and, without ``allow_query``, a query or fragment: a base URL that paths
    are joined to must end at its path.
    """
    if not url:
        raise ConfigurationError(f"Missing {context}")

    if len(url) > MAX_URL_LENGTH:
        raise ConfigurationError(f"Invalid {context}: URL exceeds maximum length.")

    if "\\" in url or LINE_CONTROLS.search(url) or any(ch.isspace() for ch in url):
        raise ConfigurationError(f"Invalid {context}: Malformed URL.")

    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as e:
        raise ConfigurationError(f"Invalid {context}: Malformed URL.") from e

    if parsed.scheme != "https":
        raise ConfigurationError(f"Invalid {context}: Scheme must be https.")

    if not parsed.netloc or not parsed.hostname:
        raise ConfigurationError(f"Invalid {context}: Missing network location.")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigurationError(f"Invalid {context}: URLs must not contain embedded credentials.")

    if port is not None and not 1 <= port <= 65535:
        raise ConfigurationError(f"Invalid {context}: Invalid port.")

    normalised_host = normalize_ascii_hostname(parsed.hostname, context)
    try:
        _reject_internal_host(normalised_host, context)
    except ValueError as e:
        raise ConfigurationError(f"Invalid {context}: Malformed host.") from e

    if _has_traversal(parsed.path):
        raise ConfigurationError(f"Invalid {context}: Path traversal detected.")

    if not allow_query and (parsed.query or parsed.fragment or "?" in url or "#" in url):
        raise ConfigurationError(f"Invalid {context}: A base URL takes no query or fragment.")

    bare_host = normalised_host.rstrip(".")
    host_netloc = f"[{bare_host}]" if ":" in bare_host else bare_host
    rebuilt_netloc = f"{host_netloc}:{port}" if port is not None else host_netloc
    rebuilt = urlunparse(parsed._replace(netloc=rebuilt_netloc, fragment=""))
    try:
        u3 = parse_urllib3_url(rebuilt)
    except ValueError as e:
        raise ConfigurationError(f"Invalid {context}: Malformed URL.") from e
    u3_host = (u3.host or "").lower().rstrip(".").strip("[]")
    if u3.scheme != "https" or u3.auth is not None or u3_host != bare_host or u3.port != port:
        raise ConfigurationError(f"Invalid {context}: Malformed URL.")
    return rebuilt
```

A session refuses what `validate_url` could not have checked: a redirect, and
any request that is not HTTPS. A POST is sent again only when its client says it
is safe (`PostRetry`): the SQL warehouse client only on 429 and 503, which mean
the warehouse did not run the statement, and the Jobs, Sentinel and IriusRisk
clients as a read is. Clients that are called from several threads take their
session from `PerThreadSession`, because a `requests.Session` is not
thread-safe:

```python
# --- IN FILE: src/ardoq_sync/utils/security.py :: create_session_with_retries ---
# Why: A redirect target never passed validate_url, and API keys sent as custom headers would follow it; the plain-HTTP adapter is removed so nothing leaves TLS.
def create_session_with_retries(
    retries: int = 3,
    backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
    status_forcelist: Tuple[int, ...] = (500, 502, 503, 504, 429),
    post_retry: PostRetry = PostRetry.NEVER,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
) -> requests.Session:
    """
    Builds a requests.Session that speaks only verified HTTPS, with bounded retries.

    By default retries are limited to urllib3's idempotent method set: retrying
    POST would risk duplicating non-idempotent writes (e.g. Ardoq batch deletes)
    on a response that was in fact applied server-side. ``post_retry`` widens
    that for a client whose POSTs are safe to send again (PostRetry).

    Redirects are refused. requests drops only the Authorization header on a
    cross-origin redirect, so the API keys connectors set as session headers
    (t-api-key, api-token, X-Apikey) would follow one, and the target would never
    have passed validate_url. A redirect raises requests.TooManyRedirects.

    A response body larger than ``max_response_bytes`` raises ResponseTooLarge, a
    requests.RequestException, before it is held in memory (BoundedSession).
    """
    session = BoundedSession(max_response_bytes)
    retry_class = _UnprocessedPostRetry if post_retry is PostRetry.UNPROCESSED else _CappedRetry
    allowed_methods = Retry.DEFAULT_ALLOWED_METHODS
    if post_retry is PostRetry.IDEMPOTENT:
        allowed_methods = allowed_methods | frozenset({"POST"})
    retry = retry_class(
        total=retries,
        read=retries,
        connect=retries,
        backoff_factor=backoff_factor,
        status_forcelist=status_forcelist,
        allowed_methods=allowed_methods,
        raise_on_status=False,
        respect_retry_after_header=True,
    )
    session.mount("https://", HTTPAdapter(max_retries=retry))
    # requests mounts a plain-HTTP adapter by default; without it no request and no
    # redirect can leave TLS.
    session.adapters.pop("http://", None)
    session.verify = True
    session.max_redirects = 0
    return session
```

Path containment uses `os.path.realpath`, so `..` segments and symlinks are
resolved before the comparison:

```python
# --- IN FILE: src/ardoq_sync/store/volume_folder.py :: VolumeFolder.resolve ---
# Why: A source or workspace name becomes part of a file name; resolving and comparing against the base stops it from escaping the storage root.
    def resolve(self, path: str) -> str:
        """Resolves ``path`` and asserts it stays inside the DBFS base directory."""
        resolved = os.path.realpath(path)
        if resolved != self._base_real and not resolved.startswith(self._base_real + os.sep):
            raise SecurityError(f"Storage path traversal detected: '{path}' is outside DBFS base.")
        return resolved
```

```python
# --- CREATE FILE: src/ardoq_sync/registry_validator.py ---
import logging
from typing import Any, Dict, List, NoReturn, cast

from ardoq_sync.canonical.layout import (
    CANONICAL_ATTRIBUTES,
    MATCH_RULES,
    SINGLETON_RULE,
    SURVIVORSHIP_SOURCES,
)
from ardoq_sync.utils.exceptions import ValidationError
from ardoq_sync.utils.security import sanitize_for_log

logger = logging.getLogger(__name__)

# Values in the type, attribute, and threat registries are Ardoq identifiers.
_STRING_VALUED_REGISTRIES = frozenset({"TYPE_REGISTRY", "ATTRIBUTE_REGISTRY", "THREAT_REGISTRY"})
SURVIVORSHIP_REGISTRY = "CANONICAL_SURVIVORSHIP_REGISTRY"
MATCH_REGISTRY = "CANONICAL_MATCH_REGISTRY"
MAX_PRECEDENCE_SOURCES = 32
MAX_MATCH_PRIORITY = 100
_MATCH_RULE_FIELDS = frozenset({"priority", "enabled"})


class RegistryValidationError(ValidationError):
    """A JSON registry loaded from APIM does not match its expected schema."""


def _reject(message: str) -> NoReturn:
    logger.error("%s", message)
    raise RegistryValidationError(message)


class RegistryValidator:
    """Validates the shape of the JSON registries sourced from APIM named values."""

    _log = logging.getLogger(f"{__name__}.RegistryValidator")

    @staticmethod
    def validate(registry_name: str, data: Any) -> None:
        if not isinstance(data, dict):
            _reject(
                f"Registry {registry_name} must be a JSON dictionary. "
                f"Received: {type(data).__name__}."
            )

        requires_string_values = registry_name in _STRING_VALUED_REGISTRIES

        # Keys are checked too: a caller may pass a dict that never went through JSON.
        for key, value in cast(Dict[object, object], data).items():
            if not isinstance(key, str):
                _reject(f"Registry {registry_name} key '{sanitize_for_log(key)}' must be a string.")

            if requires_string_values and not isinstance(value, str):
                _reject(
                    f"Registry {registry_name} value for key '{sanitize_for_log(key)}' "
                    "must be a string. "
                    f"Received: {type(value).__name__}."
                )

        entries = cast(Dict[str, object], data)
        if registry_name == SURVIVORSHIP_REGISTRY:
            RegistryValidator._validate_survivorship(entries)
        elif registry_name == MATCH_REGISTRY:
            RegistryValidator._validate_match_rules(entries)

        RegistryValidator._log.debug("Registry %s schema validation passed.", registry_name)

    @staticmethod
    def _validate_survivorship(entries: Dict[str, object]) -> None:
        """Each canonical attribute maps to its sources, most trusted first."""
        for attribute, value in entries.items():
            where = f"Registry {SURVIVORSHIP_REGISTRY} attribute '{sanitize_for_log(attribute)}'"
            if attribute not in CANONICAL_ATTRIBUTES:
                _reject(f"{where} is not a canonical attribute.")
            if not isinstance(value, list):
                _reject(f"{where} must be a list of source names.")
            sources = cast(List[object], value)
            if not 1 <= len(sources) <= MAX_PRECEDENCE_SOURCES:
                _reject(f"{where} must name 1 to {MAX_PRECEDENCE_SOURCES} sources.")
            if not all(isinstance(s, str) and s in SURVIVORSHIP_SOURCES for s in sources):
                _reject(f"{where} names a source the canonical model does not know.")
            if len(set(cast(List[str], sources))) != len(sources):
                _reject(f"{where} names a source more than once.")

    @staticmethod
    def _validate_match_rules(entries: Dict[str, object]) -> None:
        """Each match rule has a priority (1 is applied first) and an enabled flag.
        A partial registry is checked as far as it goes; the merged one in full."""
        enabled: Dict[str, int] = {}
        for rule, value in entries.items():
            where = f"Registry {MATCH_REGISTRY} rule '{sanitize_for_log(rule)}'"
            if rule not in MATCH_RULES:
                _reject(f"{where} is not a match rule.")
            if not isinstance(value, dict):
                _reject(f"{where} must be an object with priority and enabled.")
            settings = cast(Dict[object, object], value)
            if not set(settings) <= _MATCH_RULE_FIELDS:
                _reject(f"{where} may hold only priority and enabled.")
            priority = settings.get("priority")
            if "priority" in settings and (
                type(priority) is not int or not 1 <= priority <= MAX_MATCH_PRIORITY
            ):
                _reject(f"{where} priority must be an integer from 1 to {MAX_MATCH_PRIORITY}.")
            if "enabled" in settings and type(settings["enabled"]) is not bool:
                _reject(f"{where} enabled must be true or false.")
            if rule == SINGLETON_RULE and settings.get("enabled") is False:
                _reject(f"{where} cannot be disabled: every record must belong to an entity.")
            if settings.get("enabled") is True and type(priority) is int:
                enabled[rule] = priority

        if len(set(enabled.values())) != len(enabled):
            _reject(f"Registry {MATCH_REGISTRY} gives two enabled rules the same priority.")
        last = enabled.get(SINGLETON_RULE)
        if last is not None and any(p >= last for r, p in enabled.items() if r != SINGLETON_RULE):
            _reject(f"Registry {MATCH_REGISTRY} must apply {SINGLETON_RULE} after every rule.")
```

`SecretsManager` reads exactly three environment variables (the API Management
coordinates) and everything else from named values. Only a key that API
Management does not hold falls back to its default. Any other failed lookup
(a denied identity, throttling, a server error, a timeout) is fatal, because a
default in place of a value that exists would run with the wrong settings.
API Management does not return the value of a named value that is a Key Vault
reference, so the sync reads that secret from the vault the reference names, as
the same identity, after checking that the reference is one secret of a vault:

```python
# --- IN FILE: src/ardoq_sync/settings_sources.py :: SecretsManager._fetch_from_apim ---
# Why: listValue returns plain and secret named values and refuses a Key Vault reference with a 400, so a reference is read from its vault; a 401 or 403 is audited and raised, never treated as "not set".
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
```
```python
# --- IN FILE: src/ardoq_sync/settings_sources.py :: SecretsManager.get_secret ---
# Why: A missing optional key is normal and is looked up once; a missing required key, or a lookup API Management could not answer, stops the run.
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
```

**Verify:** `pytest tests/test_security_utils.py tests/test_config.py tests/test_registry_validator.py tests/test_logging.py tests/test_azure_auth.py`.

---

## Module 3: Ingestion layer and the source connectors

Each source is a `SourceConnector` subclass that extracts its inventory and,
where the source has a hierarchy, returns a `ResourceNode` tree. The
connector modules sit beside the abstract base in `src/ardoq_sync/connectors/`.

| File | Source and method |
|---|---|
| `connectors/base.py` | Abstract base and the native-delta protocol |
| `connectors/aws.py` | AWS Cloud Control API; types recorded as `AWS-<Service>-<Type>` |
| `connectors/azure.py` | Azure Resource Graph |
| `connectors/gcp.py` | Cloud Asset Inventory |
| `connectors/oci.py` | OCI Resource Search |
| `connectors/vmware.py` | VMware vSphere through the vCenter REST API |
| `connectors/entrio.py` | Entrio applications, with a native change feed |
| `connectors/collibra.py` | Collibra dataset and table schemas, and their system or application containers |
| `connectors/collibra_relations.py` | The Collibra relations that were read, by what their type means: a relation matched by the ID of its type, the nearest system above a table, and the tables a flow between columns is lifted to (ADR 0073) |
| `connectors/iriusrisk.py` | IriusRisk projects and threat libraries (API v2) |
| `connectors/ansible.py` | Ansible AWX inventory |
| `connectors/ace.py` | IBM App Connect Enterprise servers and flows |
| `connectors/b2bi.py` | IBM Sterling B2B Integrator metadata, read-only SQL |
| `connectors/github.py` | GitHub repositories, alerts, contributors |
| `connectors/github_dependencies.py`, `connectors/github_sbom.py` | The dependency report GitHub makes of each repository: the three requests with the one redirect that is followed, and the libraries of the document (ADR 0082) |
| `connectors/architecture_as_code.py` | Manifests and modular C4 repositories (Module 6) |

```python
# --- CREATE FILE: src/ardoq_sync/connectors/base.py ---
import logging
import threading
from abc import ABC, abstractmethod
from dataclasses import replace
from typing import (
    TYPE_CHECKING,
    Any,
    Dict,
    List,
    Mapping,
    Optional,
    Unpack,
)

from ardoq_sync.config import Config
from ardoq_sync.connectors.contract import ReadReport, StatedFields
from ardoq_sync.engine_settings import EngineSettings

if TYPE_CHECKING:
    from ardoq_sync.connectors.contract import TreesSoFar
    from ardoq_sync.models import ResourceNode


class SourceConnector(ABC):
    """
    Abstract base class for all data source connectors.

    Subclasses must call ``super().__init__`` so ``source_name``, the feature-flag
    client, the shared HTTP session and the settings are populated.
    """

    def __init__(
        self,
        source_name: str,
        flags: Any = None,
        session: Optional[Any] = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        self._source_name = source_name
        self._flags = flags
        self._settings = settings
        self.session: Any = session
        # What the latest read found and could not read (``read_report``),
        # stated through ``_state`` alone.
        self._report = ReadReport()
        self._report_lock = threading.Lock()
        self._log = logging.getLogger(f"{type(self).__module__}.{type(self).__name__}")

    @abstractmethod
    def fetch_data(self) -> List[Dict[str, Any]]:
        """
        Fetches architectural data from the source.
        Returns a list of dictionaries representing assets/components.
        """

    @abstractmethod
    def get_ardoq_workspace_id(self) -> str:
        """Returns the Ardoq Workspace ID target for this source."""

    def fetch_resource_tree(self) -> Optional[List["ResourceNode"]]:
        """The source's model tree, for a connector that overrides this: every
        node of the tree in one list, a child naming its parent in
        ``parent_id``. A node holds no children, so one left out of the list
        is not pushed, and a child that names a parent the list lacks is
        pushed without a parent, with a warning (sync/mapper.py). An estate
        that holds nothing is an empty list.

        None from a connector that does not override this, which has no tree.
        The sync asks ``reads_tree`` first and never calls this on a source
        without one; None from a connector that does override it fails the
        read."""
        return None

    @classmethod
    def reads_tree(cls) -> bool:
        """Whether this connector builds a model tree: whether it overrides
        ``fetch_resource_tree``. A source without one reaches Ardoq as flat
        catalogue components."""
        return cls.fetch_resource_tree is not SourceConnector.fetch_resource_tree

    def read_report(self) -> ReadReport:
        """What the latest read found and could not read
        (``ardoq_sync.connectors.contract.ReadReport``). The sync reads it after
        each read, and reads nothing else of a connector to decide what Ardoq
        keeps. A connector states it with ``_state``."""
        return self._report

    def _state(self, **stated: Unpack[StatedFields]) -> None:
        """States the named fields of the read report and keeps the others.

        The one way a connector changes its report. The report is replaced
        under a lock, so two threads that state different fields each keep
        the other's. A statement replaces a field whole: readers that work
        in several threads gather what they could not read and state it once,
        after they have joined."""
        with self._report_lock:
            self._report = replace(self._report, **stated)

    def _state_more_former_names(self, names: Mapping[str, str]) -> None:
        """Adds ``names`` to the former names the report states (ADR 0068),
        under the same lock. For a tree several readers name: the read states
        none at its start (``self._state(former_names={})``) and each reader
        adds its own, where a statement would replace another reader's."""
        with self._report_lock:
            self._report = replace(
                self._report, former_names={**self._report.former_names, **names}
            )

    @property
    def settings(self) -> EngineSettings:
        """The settings this connector was built with, or the ones in force when it
        was built with none."""
        return self._settings if self._settings is not None else Config.current()

    @property
    def source_name(self) -> str:
        """Human-readable name for the source (e.g. 'Entrio', 'Azure')."""
        return self._source_name

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> Optional[List["ResourceNode"]]:
        """The model tree built from records ``fetch_data`` already returned this run, or
        None when the connector builds no tree from them. The sync uses it so a
        provider is read once per run, and the catalog and tree come from one read."""
        return None

    def withhold_reason(self, run: "TreesSoFar") -> Optional[str]:
        """Why this connector's tree cannot be built from the run so far, or
        None when it can. A source read from its own system has no reason; one
        built from the other sources' trees says which of them it lacks, as
        text that is safe to log. The sync asks once per run, when the
        connector's turn comes, and with a reason reads and pushes no tree for
        it, so Ardoq keeps what it had."""
        return None

    def release_run_data(self) -> None:
        """Drops what the connector kept of the estate it read this run. The sync
        calls it once everything that takes that data has; a connector that keeps
        none has nothing to do."""
        return None

    def close(self) -> None:
        """Releases the connector's connections. The sync calls it once a run has ended."""
        if self.session is not None:
            self.session.close()

    @property
    def supports_native_delta(self) -> bool:
        """
        Whether the source itself says what changed since the last run, so the
        sync asks it for the changes (``ardoq_sync.sync.native_delta``). False,
        unless a connector overrides it, for a source the sync fetches whole and
        diffs locally.
        """
        return False

    @classmethod
    @abstractmethod
    def create(
        cls,
        flags: Any,
        session: Optional[Any] = None,
        settings: Optional[EngineSettings] = None,
    ) -> Optional["SourceConnector"]:
        """
        Factory method. Returns the connector when it is enabled and configured,
        or None when it is disabled or missing required configuration. It is
        configured from ``settings``, or from the settings in force without them.
        """
```
```python
# --- IN FILE: src/ardoq_sync/connectors/azure.py :: AzureConnector.resource_tree_from ---
# Why: Operational inventories become subscription -> region -> resource trees at depths 0, 1 and 2; TYPE_REGISTRY keys use the source, resource type and depth.
    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.resource_tree_from(self.fetch_data())

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> List[ResourceNode]:
        """
        Builds a three-tier tree from Resource Graph data:
        Subscription (root) -> Azure region -> resource.
        """
        if not data:
            return []

        sub_id = self.subscription_id or "azure-subscription"
        placement = self.placement_on()
        nodes: List[ResourceNode] = [
            ResourceNode(
                id=sub_id,
                name=f"Azure Subscription ({sub_id[-SUBSCRIPTION_LABEL_CHARS:]})",
                depth=DEPTH_SUBSCRIPTION,
                source=self.source_name,
                description="Azure Subscription (root)",
                resource_type="Subscription",
            )
        ]
        seen_regions: Dict[str, str] = {}
        skipped = 0
        nameless, typeless = unnamed_resources(data)

        for resource in data:
            resource_id = resource.get("id")
            if not isinstance(resource_id, str) or not resource_id:
                skipped += 1
                continue
            location = str(resource.get("location") or "global").lower().replace(" ", "-")
            if location not in seen_regions:
                region_id = f"{sub_id}#{location}"
                seen_regions[location] = region_id
                nodes.append(
                    ResourceNode(
                        id=region_id,
                        name=location,
                        depth=DEPTH_REGION,
                        source=self.source_name,
                        parent_id=sub_id,
                        description=f"Azure region: {location}",
                        resource_type="Region",
                    )
                )

            resource_digest = hashlib.sha256(resource_id.encode("utf-8")).hexdigest()[
                :RESOURCE_ID_HASH_LENGTH
            ]
            nodes.append(
                ResourceNode(
                    id=f"{sub_id}#{location}#{resource_digest}",
                    name=str(resource.get("name") or resource_id),
                    depth=DEPTH_RESOURCE,
                    source=self.source_name,
                    parent_id=seen_regions[location],
                    description=f"Azure Resource - type: {resource.get('type', 'N/A')}",
                    resource_type=str(resource.get("type", "")),
                    # The resource group is a field, not a tree level: inserting a level
                    # would change every node ID and trip the deletion circuit breaker.
                    extra_fields={
                        **self._extra_fields(resource, resource_id),
                        **(active_placement.azure(resource) if placement else {}),
                    },
                )
            )

        if skipped:
            self._warn_nameless(skipped - typeless, nameless, typeless)
        self._log.info("Built resource tree: %d nodes (%d regions).", len(nodes), len(seen_regions))
        return with_findings(
            "azure",
            nodes,
            self._flags,
            self._log,
            lambda mapping: findings_readers.azure_records(
                self.client, self.subscription_id, mapping
            ),
            # A secure score is one subscription's: with none named, the tree
            # holds several and its root can say no one score.
            read_score=(
                (
                    lambda mapping: findings_readers.azure_score(
                        self.client, self.subscription_id, mapping
                    )
                )
                if self.subscription_id
                else None
            ),
            read_heard=lambda mapping: findings_readers.azure_heard(
                self.client, self.subscription_id, mapping
            ),
        )
```

Cross-workspace links connect an architecture element to the GitHub repository
(`owner/name`) or IriusRisk threat model it declares. Reconciliation makes the
links of one dedicated reference type equal to what the model declares, and
deletes stale ones only when every declared link resolved. The threat engine's
links pass `target_owners`, so a run that synced some cloud sources leaves the
links of the sources it did not sync alone:

```python
# --- IN FILE: src/ardoq_sync/sync/link_sets.py :: CrossWorkspaceLink ---
# Why: A link names both ends by workspace, so a component that moved workspace is not linked by name collision.
@dataclass(frozen=True)
class CrossWorkspaceLink:
    """A reference between components pushed to two different workspaces.

    Both ends are the ResourceNodes their sources pushed; each environment finds
    them by name and by the component type the mapper gives them there.
    """

    source: ResourceNode
    target: ResourceNode
```
```python
# --- IN FILE: src/ardoq_sync/sync/client.py :: ArdoqClient.reconcile_cross_workspace_links ---
# Why: The reference type must be numeric and used for nothing else (ARCHITECTURE_REPOSITORY_REFERENCE_TYPE, ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE), because links of that type the model no longer declares are deleted.
    def reconcile_cross_workspace_links(
        self,
        links: List[CrossWorkspaceLink],
        source_workspace: str,
        target_workspace: str,
        reference_type: int,
        target_template: Optional[ResourceNode],
        description: str = "Implemented by repository",
        known_unresolved: Sequence[str] = (),
        target_owners: Optional[Sequence[str]] = None,
    ) -> LinkReconciliation:
        """
        Makes the references of ``reference_type`` from ``source_workspace`` to
        components of ``target_template``'s type in ``target_workspace`` (any type
        when ``target_template`` is None) equal ``links``, using this environment's
        own component ids.

        With ``target_owners`` only references to components those sources pushed are
        reconciled. ``links`` then speaks for those sources alone, so references to
        what another source pushed into the same workspace are neither stale nor
        touched.

        A link whose end matches no component, or more than one, is skipped and
        reported. Stale references are deleted only when every link resolved, so a
        metamodel or naming problem never removes links that are still declared.
        ``known_unresolved`` names declarations the caller could not even turn into
        links; they block deletion the same way.
        """
        link_set = LinkSet(
            links, reference_type, description, target_template, known_unresolved, target_owners
        )
        return self.reconcile_link_sets([link_set], source_workspace, target_workspace)[0]
```
```python
# --- IN FILE: src/ardoq_sync/architecture/c4.py :: _REPOSITORY_PATTERN, REFERENCE_ID_PATTERN ---
# Why: GitHub owner/name and IriusRisk referenceId formats are validated before they reach a URL.
_REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")
REFERENCE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$")
```

A connector reads its whole inventory or raises. A failed or malformed page, a
pagination link to another host and a page limit reached all fail the source for
that run, because the pages read would make the rest look deleted. The VMware
connector bounds each kind of item across the whole vCenter:

```python
# --- IN FILE: src/ardoq_sync/connectors/vmware.py :: VMwareConnector._list ---
# Why: An unscoped vCenter list errors above a few thousand items, so lists are scoped by datacenter, cluster or host, and the per-kind cap fails the source rather than syncing part of it.
    def _list(self, kind: str, counted: bool = True, **filters: str) -> List[Dict[str, Any]]:
        """Every item of ``kind`` matching ``filters`` (a filter name to one ID). A list
        that only says where items belong, ``counted`` False, does not count to the cap."""
        payload = self._get(kind, {name: [value] for name, value in filters.items()})
        if not is_json_array(payload) or not all(is_json_object(item) for item in payload):
            raise APIError(f"VMware Fetch Failed: vCenter returned a malformed {kind} list.")
        if len(payload) >= self.MAX_ITEMS_PER_QUERY:
            self._log.error(
                "A vCenter %s list reached %d items.",
                sanitize_for_log(kind, 120),
                self.MAX_ITEMS_PER_QUERY,
            )
            raise APIError(
                f"VMware query limit ({self.MAX_ITEMS_PER_QUERY}) reached for "
                f"{sanitize_for_log(kind, 120)}; refusing partial inventory."
            )
        if not counted:
            return payload
```

```python
# --- IN FILE: src/ardoq_sync/connectors/collibra.py :: CollibraConnector._fetch_sensitivity ---
# Why: Collibra classification is read by attribute type, sorted by ID so offset pages are stable; a page that fails fails the source, so no classified asset is shown as unclassified.
    def _fetch_sensitivity(self, asset_ids: Optional[Set[str]] = None) -> Dict[str, str]:
        """Asset ID -> its most sensitive value among the configured attribute types,
        for the assets in ``asset_ids``, or for every asset without them.

        One paged read of ``/rest/2.0/attributes`` filtered by type, so a page that
        fails fails the source rather than leaving assets looking unclassified.
        Nothing is read without configured types.
        """
        if not self.sensitivity_type_ids:
            return {}
        values: Dict[str, List[str]] = {}
        for batch in self._attribute_batches(self.sensitivity_type_ids):
            for attribute in batch:
                asset_id = (attribute.get("asset") or EMPTY_OBJECT).get("id")
                if not asset_id or (asset_ids is not None and str(asset_id) not in asset_ids):
                    continue
                raw = attribute.get("value")
                items = raw if is_json_array(raw) else [raw]
                texts = [text for item in items if (text := sensitivity_text(item))]
                if texts:
                    values.setdefault(str(asset_id), []).extend(texts)
        self._log.info("Read a data sensitivity for %d Collibra assets.", len(values))
        return {
            asset_id: value
            for asset_id, texts in values.items()
            if (value := most_sensitive(texts)) is not None
        }
```

### ServiceNow and the dog-tag

Every connector reads the proprietary dog-tag through one parser
([ADR 0022](adr/0022-servicenow-cmdb-dog-tag-and-csdm-alignment.md),
[ADR 0022](adr/0022-servicenow-cmdb-dog-tag-and-csdm-alignment.md)). Only a
well-formed key counts; anything else is kept as `dog_tag_invalid` for data
quality to report:

```python
# --- IN FILE: src/ardoq_sync/utils/dog_tag.py :: normalize_dog_tag ---
# Why: A misspelt tag is a defect for its owner to fix, not the absence of a tag, so the caller keeps what this refuses.
def normalize_dog_tag(token: object) -> str:
    if not isinstance(token, str):
        return ""
    candidate = token.strip().upper()
    return candidate if APM_PATTERN.match(candidate) or TRMP_PATTERN.match(candidate) else ""
```

`src/ardoq_sync/connectors/servicenow.py` reads Business Applications,
Technology Products, each CI class from its own table, `cmdb_key_value` and
`cmdb_rel_ci`, and the optional TBM cost table, whole or not at all (ADR 0016).
ServiceNow applies a page's limit before its access rules, so a short page is not
the last one, and an empty one is only where ServiceNow counts no row after it.
A table that gave fewer rows than ServiceNow counts held some back from the
account, and nothing of the types it gives is then taken for gone
(`servicenow_withheld.py`, ADR 0085):

```python
# --- IN FILE: src/ardoq_sync/connectors/servicenow.py :: ServiceNowConnector._get, read_table, stream_table, _pages ---
# Why: Pages follow the last sys_id read (an offset, which ServiceNow must skip again, only past a page of hidden rows alone), a short page is not the last one, a redirect would send the credentials elsewhere, and a whole read can outlast its bearer token. A table with a row for each install or finding is yielded a page at a time under a higher page limit, and ServiceNow is asked to count it with the first page and again at a page that is not full. Each page is held against the count that came with it: one with fewer rows than the count leaves for it lacks rows the account may not read.
        if self._token_renew_at is not None and time.monotonic() >= self._token_renew_at:
            self._authenticate()
        response: requests.Response = self.session.get(
            url, params=params, timeout=HTTP_TIMEOUT_LONG, allow_redirects=False
        )
        if response.status_code == 401 and self._client_credentials is not None:
        return list(self._pages(table, fields, query, self.MAX_PAGES, False))
        return self._pages(table, fields, query, self.LARGE_TABLE_MAX_PAGES, True)
        for number in range(max_pages):
            clauses = [c for c in (query, f"sys_id>{last}" if last else "") if c]
            ask = not count_once or number == 0 or offset > 0
            result, matching = self._page(table, clauses, requested, offset, counted=ask)
            if number == 0:
                first = matching
            short = len(result) < self.PAGE_SIZE
            if not ask and first is not None and short and not (left_out and result):
                # Of a table known to lack rows, only the end is still asked for.
                ask = True
                result, matching = self._page(table, clauses, requested, offset, counted=True)
            if len(result) < self.PAGE_SIZE:
                # The limit is applied before the access rules, so a page lacks
                # rows for no other reason than that the table ends or that
                # rows were held back. A row added before the place the read
                # has come to is in no page and in no count.
                if matching is None:
                    uncounted = uncounted or ask or first is None
                else:
                    # With those of the empty pages before it. Not added up over
                    # the pages: a row held back at the end of one is counted in
                    # the next again.
                    left_out = max(left_out, min(offset + self.PAGE_SIZE, matching) - len(result))
            ended = matching is not None and offset + self.PAGE_SIZE >= matching
            if not result:
                # A page of rows held back is empty with others still to come.
                if matching is None or ended:
                    break
                offset += self.PAGE_SIZE
                continue
            offset = 0
            sys_ids = [value_of(row, "sys_id") for row in result]
            if not all(isinstance(sid, str) and _SAFE_SYS_ID.fullmatch(sid) for sid in sys_ids):
                raise APIError(
                    f"ServiceNow returned a {sanitize_for_log(table, 80)} row without sys_id."
                )
            count += len(result)
            yield from result
            newest = max(str(sid) for sid in sys_ids if sid)
        if left_out or uncounted:
            self._note_short(table, count, None if uncounted else first, left_out)
```

`src/ardoq_sync/connectors/lucidchart.py` reads every Lucidchart document a
static Lucid API key can see (ADR 0026): Search Documents page by page through
the `Link` header, then each document's contents by four workers. Only a
document that vanished after the search (404) is skipped; anything else fails the
source:

```python
# --- IN FILE: src/ardoq_sync/connectors/lucidchart.py :: LucidchartConnector.search_documents ---
# Why: The next page is followed only on the configured host, because the request carries the key; trashed documents are skipped; a page limit reached fails the source instead of reading as deletions.
        for page in range(1, self.MAX_PAGES + 1):
            what = f"document search page {page}"
            response = self._send("POST", url, what, SEARCH_BODY)
            documents = self._payload(response, what)
            if not is_json_array(documents) or not all(is_json_object(d) for d in documents):
                raise APIError(f"Lucidchart returned a malformed {what}.")
            for document in documents:
                document_id = document.get("documentId")
                if not isinstance(document_id, str) or not document_id:
                    raise APIError(f"Lucidchart returned a document without an ID on {what}.")
                if document.get("trashed") or document.get("product", PRODUCT) != PRODUCT:
                    continue
                found.setdefault(document_id, document)
            next_url = self._next_url(response)
            if next_url is None:
                break
            url = next_url
        else:
            raise APIError(f"Lucidchart search failed: more than {self.MAX_PAGES} pages.")
```

With `feature.servicenow_ai_control_tower.enabled` on, the same reader takes the
AI Control Tower tables (ADR 0030): AI product models, AI digital assets and
runtime AI CIs, each table whole or the source fails. An asset is linked to the
CIs it is deployed as and to its product model, and a CI that states no risk
tier or approval status takes the worst of its assets. The table and field names
are settings and candidate lists, because none was confirmed on a live instance.

```python
# --- IN FILE: src/ardoq_sync/connectors/servicenow_ai.py :: link_ai_records ---
def link_ai_records(inventory: AiInventory, records: Sequence[Mapping[str, Any]]) -> List[Link]:
    """The inventory's links from an AI digital asset that was read, each once: to
    an AI product model it is an instance of, or to a CI it is deployed as. A linked
    CI of an AI class with no risk tier or approval status of its own takes the most
    severe tier and the least favourable status of its assets."""
    by_id = {str(record["id"]): record for record in records if record.get("id")}
    kept: List[Link] = []
    skipped = 0
    for link in dict.fromkeys(inventory.links):
        asset, target, kind = link
        end_kind = by_id.get(target, {}).get("kind")
        is_model = end_kind == AI_PRODUCT_MODELS
        fits = is_model if kind == INSTANCE_OF else end_kind == CIS
        if fits and by_id.get(asset, {}).get("kind") == AI_DIGITAL_ASSETS:
            kept.append(link)
        else:
            skipped += 1
    inherited: Dict[str, Dict[str, List[str]]] = {}
    for asset, target, kind in kept:
        if kind != DEPLOYED_AS or target not in inventory.ai_ci_ids:
            continue
        source: Mapping[str, Any] = by_id[asset].get("fields") or {}
        for name in (RISK_TIER_FIELD, APPROVAL_STATUS_FIELD):
            value = source.get(name)
            if isinstance(value, str) and value:
                inherited.setdefault(target, {}).setdefault(name, []).append(value)
    for target, found in inherited.items():
        held = by_id[target].get("fields")
        if not isinstance(held, dict):
            continue
        fields = cast(Dict[str, Any], held)
        for name, rank in (
            (RISK_TIER_FIELD, RISK_TIERS.index),
            (APPROVAL_STATUS_FIELD, _status_rank),
        ):
            worst = _worst(found.get(name, []), rank)
            if worst and not fields.get(name):
                fields[name] = worst
    logger.info(
        "ServiceNow AI Control Tower: %d records, %d links, %d links skipped: an end "
        "was not read or is not of the kind the link needs.",
        len(inventory.records),
        len(kept),
        skipped,
    )
    if inventory.unknown_tiers:
        logger.warning(
            "ServiceNow AI Control Tower: %d risk tiers outside the four were not "
            "stamped; those records carry no risk tier.",
            inventory.unknown_tiers,
        )
    return kept
```

Hardware Asset Management, Software Asset Management and Vulnerability Response
use the same reader, each behind its own flag (ADR 0032). An asset is folded onto
the configuration item it names, so identity resolution never sees two
ServiceNow records of one server:

```python
# --- IN FILE: src/ardoq_sync/connectors/servicenow_ham.py :: _fold ---
def _fold(item: Dict[str, Any], found: Mapping[str, Any]) -> None:
    """Sets an asset's facts on its configuration item's record. The item keeps
    its own serial number, and a support date of its own that is earlier."""
    fields = fields_of(item)
    for name, value in found.items():
        if name == "serial_number" and fields.get(name):
            continue
        if name.startswith("end_of_"):
            continue
        fields[name] = value
    take_earlier(fields, found)
```

A product's licence position comes from its compliance result, and a SaaS
subscription is marked a shadow AI candidate only by an operator's keyword that
no AI Control Tower record names:

```python
# --- IN FILE: src/ardoq_sync/connectors/servicenow_licensing.py :: compliance_status ---
def compliance_status(unlicensed: int, true_up: Optional[Decimal], over: Optional[Decimal]) -> str:
    if unlicensed > 0 or true_up is not None:
        return NON_COMPLIANT
    return OVER_LICENSED if over is not None else COMPLIANT
```

```python
# --- IN FILE: src/ardoq_sync/connectors/servicenow_sam.py :: _is_shadow_ai ---
def _is_shadow_ai(
    name: str, ref: str, keywords: Sequence[str], known: Optional[AbstractSet[str]], more: str = ""
) -> bool:
    """Whether a subscribed product is an AI product by an operator's keyword, a whole
    word of its name or of ``more`` displayed for it, that no AI Control Tower record names."""
    if known is None or not keywords:
        return False
    lowered = name.lower()
    if lowered in known or ref in known:
        return False
    text = f"{lowered}\n{more.lower()}"
    return any(re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", text) for word in keywords)
```

Each active vulnerable item is judged against its deferral or its remediation
target, and the node takes the most urgent standing of its items. A status the
reader does not know, or a negated one, leaves the target's date to decide:

```python
# --- IN FILE: src/ardoq_sync/connectors/servicenow_vr.py :: _standing, item_status ---
def _standing(row: Mapping[str, Any]) -> Optional[str]:
    """What the row's own status says of its remediation target, when it says
    something this reader knows. A negated word, as in Not Breached, says the
    opposite; any other text says nothing and the target's date decides."""
    standing = upper_snake(first_display(row, _TARGET_STATUS_FIELDS))
    negated = bool(_NEGATIONS.intersection(standing.split("_")))
    if any(word in standing for word in _PAST_WORDS):
        return WITHIN_TTR if negated else PAST_DUE_TTR
    if negated:
        return None
    if any(word in standing for word in _APPROACHING_WORDS):
        return APPROACHING_TTR
    return WITHIN_TTR if _ON_TRACK_WORDS.intersection(standing.split("_")) else None

def item_status(row: Mapping[str, Any], today: date, deferral: Optional[str] = None) -> str:
    """One active item's standing: against its deferral when it is deferred, else
    against its remediation target, from the target's status where the row gives
    one this reader knows and from its date otherwise."""
    if "DEFER" in upper_snake(display_of(row, "state")):
        until = date_of(row, _DEFERRAL_FIELDS) or deferral
        return EXPIRED_DEFERRAL if until is not None and until < today.isoformat() else DEFERRED
    standing = _standing(row)
    if standing is not None:
        return standing
    target = date_of(row, _TARGET_DATE_FIELDS)
    if target is None:
        return WITHIN_TTR
    if target < today.isoformat():
        return PAST_DUE_TTR
    near = (today + timedelta(days=APPROACHING_DAYS)).isoformat()
    return APPROACHING_TTR if target <= near else WITHIN_TTR
```

**Verify:** `pytest tests/test_connectors_common.py tests/test_connectors_cloud.py tests/test_connectors_data.py tests/test_connectors_http_misc.py tests/test_connector_entrio.py tests/test_connector_jira.py tests/test_connector_github.py tests/test_connector_vmware.py tests/test_repository_links.py tests/test_dog_tag.py tests/test_connector_servicenow.py tests/test_connector_servicenow_ai.py tests/test_ai_products.py tests/test_servicenow_links.py tests/test_connector_lucidchart.py`.

---

## Module 4: Storage, streaming state and the Unity Catalog read surface

State, Bronze and Silver catalogues, backups and evidence live under
`DBFS_BASE_PATH`, preferably a Unity Catalog volume. Catalogues are JSON Lines
read one line at a time, so memory stays constant whatever the catalogue size.

| File | Purpose |
|---|---|
| `src/ardoq_sync/store/databricks.py` | `DatabricksStore`: the one object callers hold; it passes each call to the collaborator below that owns the files |
| `src/ardoq_sync/store/volume_folder.py` | `VolumeFolder`: paths kept inside the base folder, atomic and exclusive writes, storage tokens |
| `src/ardoq_sync/store/state_file.py` | `StateFile`: the sync state, bounded on read and write, and the record of the names of the masked trees |
| `src/ardoq_sync/store/catalog_files.py` | `CatalogFiles`: JSONL catalogues streamed a line at a time, and a run's publish files |
| `src/ardoq_sync/store/raw_files.py` | `RawFiles`: raw copies, carried kinds and exports |
| `src/ardoq_sync/store/kept_files.py` | `KeptFiles`: write-once evidence, backups with their counts, archives |
| `src/ardoq_sync/store/evidence.py` | Signed evidence envelopes |
| `src/ardoq_sync/store/sql_warehouse.py` | Databricks SQL Statement Execution client, parameters only |
| `src/ardoq_sync/read_surface.py` | The names of what the API and the MCP server read: tables, views, evidence categories, the typed views' columns and `run_started_at`. It imports nothing of the package, so both sides of the trust boundary name one thing one way (ADR 0066) |
| `src/ardoq_sync/sync/unity_catalog.py` | Delta tables and the `v_catalog_items`, `v_sources` and `v_sync_runs` views |
| `src/ardoq_sync/store/read_model_tables.py` | The read model's tables and views as data: names, columns, comments and the SLO metric view |
| `src/ardoq_sync/store/evidence_views.py` | The typed evidence views, built from the names and columns of `read_surface.py` |
| `src/ardoq_sync/sync/read_model.py` | Publishes the read model: creates its tables and views and writes each run's rows |
| `src/ardoq_sync/store/uc_semantics.py` | Column and relation comments, informational keys and metric views, applied by fingerprint |
| `src/ardoq_sync/store/databricks_jobs.py` | Jobs API client for the sync job (Module 9) |

```python
# --- IN FILE: src/ardoq_sync/store/state_file.py :: MAX_STATE_FILE_BYTES ---
# Why: A state file over 50 MiB is refused before it is parsed, so a corrupt or hostile file cannot exhaust memory.
MAX_STATE_FILE_BYTES: int = 50 * 1024 * 1024
```
```python
# --- IN FILE: src/ardoq_sync/store/catalog_files.py :: CatalogFiles.stream_catalog, _stream_jsonl_path ---
# Why: Streaming keeps memory constant per catalogue; an oversized line is skipped, not loaded, and a link out of the base is refused.
    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]:
        """Reads a catalog line-by-line as JSONL to bound memory usage."""
        return self._stream_jsonl_path(self.catalog_path(source_name))

    def _stream_jsonl_path(self, raw_path: str) -> Iterator[Dict[str, Any]]:
        path = self._folder.resolve(raw_path)
        if not os.path.exists(path):
            return

        try:
            with open(path, "r", encoding="utf-8") as f:
                while True:
                    line = f.readline(MAX_CATALOG_LINE_CHARS + 1)
                    if not line:
                        break
                    if len(line) > MAX_CATALOG_LINE_CHARS and not line.endswith("\n"):
                        self._skip_rest_of_line(f)
                        self._log.warning(
                            "Oversized JSONL line skipped in '%s'.", os.path.basename(path)
                        )
                        continue
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        yield sanitize_dict_strings(json.loads(line))
                    except json.JSONDecodeError:
                        self._log.warning(
                            "Invalid JSONL line skipped in '%s'.", os.path.basename(path)
                        )
        except OSError as e:
            self._log.error(
                "Error streaming catalog '%s': %s",
                os.path.basename(path),
                sanitize_for_log(e),
                exc_info=True,
            )
            raise IntegrationError("Storage access failed while streaming catalog.") from e
```
```python
# --- IN FILE: src/ardoq_sync/store/volume_folder.py :: VolumeFolder.atomic_write ---
# Why: Write to a 0600 temporary file in the same directory, then os.replace: a crash leaves either the old file or the new one, never half of either.
    def atomic_write(
        self,
        filepath: str,
        data: Any,
        max_bytes: Optional[int] = None,
        compact: bool = False,
    ) -> None:
        def write(handle: Any) -> None:
            if compact:
                json.dump(data, handle, separators=(",", ":"))
            else:
                json.dump(data, handle, indent=2)
            handle.flush()
            if max_bytes is not None and handle.tell() > max_bytes:
                raise IntegrationError(
                    f"Refusing to write {os.path.basename(filepath)}: it would exceed "
                    f"the {max_bytes}-byte read limit."
                )

        self.atomic_replace(filepath, write)
```
```python
# --- IN FILE: src/ardoq_sync/store/kept_files.py :: KeptFiles.write_evidence ---
# Why: O_CREAT | O_EXCL means evidence is never overwritten, and 0400 makes it read-only once written.
    def write_evidence(
        self,
        category: str,
        source: str,
        content: Dict[str, Any],
        signing_key: Optional[str] = None,
    ) -> str:
        """
        Writes a signed evidence envelope to a new, read-only file and returns its path.

        The file is created with O_EXCL, so existing evidence is never overwritten;
        a name collision raises instead.
        """
        created_at = datetime.now(timezone.utc)
        envelope = build_envelope(category, source, content, created_at, signing_key)
        directory = self._folder.ensure_dir(
            os.path.join(self._folder.base_path, EVIDENCE_DIRNAME, safe_name(category))
        )
        filename = f"{created_at.strftime('%Y%m%dT%H%M%S%fZ')}_{envelope['sha256'][:12]}.json"
        path = self._folder.resolve(os.path.join(directory, filename))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(envelope, handle, separators=(",", ":"), sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            self._folder.restrict_permissions(path, 0o400)
        except FileExistsError as e:
            raise IntegrationError("Evidence file already exists; refusing to overwrite.") from e
        except (OSError, TypeError, ValueError) as e:
            self._log.error(
                "Failed to write evidence '%s': %s",
                os.path.basename(path),
                sanitize_for_log(e),
            )
            # Remove the partial file; it would fail verification.
            self._folder.cleanup_temp(path if os.path.exists(path) else None)
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        self._log.info("Wrote %s evidence to %s", sanitize_for_log(category, 32), filename)
        self._audit.log(
            "evidence.written",
            category=category,
            file=filename,
            signed=envelope["hmacSha256"] is not None,
        )
        return path
```

A workspace ID becomes part of a backup's file name. An ID that is not already a
short lower-case token is filed under a digest of the exact ID, so two IDs that
differ only in case, or only after the length limit, never share a backup chain:

```python
# --- IN FILE: src/ardoq_sync/store/volume_folder.py :: _token ---
# Why: Truncating or lower-casing an ID maps different workspaces to one name; a digest of the whole value keeps them apart, and a name that already looks digested is digested again so it cannot be forged.
def _token(value: str, exact: str) -> str:
    """``exact`` when it is already a storage token; otherwise a readable prefix of
    it and a SHA-256 digest of ``value``, so that tokens made from different
    values differ unless the digest collides."""
    if len(exact) <= MAX_NAME_LENGTH and _TOKEN.fullmatch(exact) and (not _DIGESTED.search(exact)):
        return exact
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:NAME_DIGEST_HEX]
    room = MAX_NAME_LENGTH - NAME_DIGEST_HEX - 1
    prefix = _NOT_TOKEN_CHARS.sub("_", exact.lower())[:room].strip("_-")
    return f"{prefix or 'unnamed'}-{digest}"
```
```python
# --- IN FILE: src/ardoq_sync/store/volume_folder.py :: workspace_key ---
# Why: Backups and archives are listed and restored by this key, so one workspace can never be restored from another's files.
def workspace_key(workspace_id: str) -> str:
    """Case-preserving filename token for a workspace's backups and archives."""
    if not workspace_id:
        raise IntegrationError("A workspace ID is required.")
    return _token(workspace_id, workspace_id)
```
```python
# --- IN FILE: src/ardoq_sync/store/evidence.py :: build_envelope ---
# Why: sha256 over the metadata and content detects corruption; hmacSha256, keyed with HMAC_SALT_KEY, detects tampering, also of the category or creation time.
def build_envelope(
    category: str,
    source: str,
    content: Dict[str, Any],
    created_at: datetime,
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    envelope: Dict[str, Any] = {
        "schema": EVIDENCE_SCHEMA,
        "category": category,
        "source": source,
        "createdAt": created_at.isoformat(),
        "content": content,
    }
    payload = _signed_payload(envelope)
    envelope["sha256"] = hashlib.sha256(payload).hexdigest()
    # An empty key signs nothing; treating it as a key would claim a signature.
    envelope["hmacSha256"] = _hmac_hex(signing_key, payload) if signing_key else None
    return envelope
```
```python
# --- IN FILE: src/ardoq_sync/read_surface.py :: VIEW_CATALOG_ITEMS, VIEW_SOURCES, VIEW_SYNC_RUNS ---
# Why: Consumers get SELECT on the v_ views only, never on base tables or raw payloads (NFR-SEC-22).
VIEW_CATALOG_ITEMS = "v_catalog_items"
VIEW_SOURCES = "v_sources"
VIEW_SYNC_RUNS = "v_sync_runs"
```
```python
# --- IN FILE: src/ardoq_sync/store/sql_warehouse.py :: validate_workspace_url ---
# Why: DATABRICKS_HOST must be the https URL of a Databricks workspace, on Azure, AWS or Google Cloud, without a path, so a token is never sent elsewhere (ADR 0035).
def validate_workspace_url(url: str, context: str = "DATABRICKS_HOST") -> str:
    """Returns ``https://<host>`` for a Databricks workspace URL on Azure, AWS or
    Google Cloud, or raises."""
    validated = validate_url(url, context)
    parts = urlsplit(validated)
    host = (parts.hostname or "").lower()
    if not is_databricks_host(host):
        raise ConfigurationError(f"{context} must be the https:// URL of a Databricks workspace.")
    if parts.path not in ("", "/") or parts.query or parts.port:
        raise ConfigurationError(f"{context} must be the workspace URL without a path.")
    return f"https://{host}"
```

**Verify:** `pytest tests/test_databricks_store.py tests/test_evidence.py tests/test_unity_catalog.py tests/test_read_model.py`.

### Unity Catalog semantics and typed evidence views

Every relation the platform publishes describes itself in Unity Catalog, so
readers and Databricks Genie know what each column means
([ADR 0019](adr/0019-unity-catalog-semantics-and-the-genie-ontology.md),
[ADR 0019](adr/0019-unity-catalog-semantics-and-the-genie-ontology.md)).
Each surface keeps one glossary beside its columns; a column without an entry
fails when its module loads. `ALTER VIEW ... AS` keeps grants but drops comments,
so a view is refreshed and commented only when the fingerprint of its body and
comments, held in the property `ardoq_sync.semantics_sha256`, changes. Where the
read model is masked (ADR 0061), the view is built over its body with each
sensitive column replaced by its pseudonym, and the masking is part of the
fingerprint:

```python
# --- IN FILE: src/ardoq_sync/store/uc_semantics.py :: UnityCatalogSemantics.refresh_view ---
# Why: An unchanged view costs one CREATE VIEW IF NOT EXISTS and one property read; the fingerprint is set last, so failed comments are retried.
    def refresh_view(
        self,
        relation: Relation,
        body: str,
        semantics: Semantics,
        served: Optional[Callable[[str], str]] = None,
    ) -> bool:
        """Creates the view when missing and refreshes it when its body or comments
        changed; True when it was refreshed. A failed refresh raises; failed comments do
        not, and leave the fingerprint unset so the next run refreshes the view again.

        The fingerprint is read first: an unchanged view, which holds it, costs that
        one read. The view is changed with ALTER VIEW and never replaced, because
        CREATE OR REPLACE VIEW drops its grants on a warehouse without COPY * and
        makes the caller its owner.

        ``served`` is put around the query once it is masked: what it adds holds
        for a masked reader as for any other, and has nothing to mask."""
        identifier = relation.quoted
        params = {"view": identifier}
        masking = self._masking.fingerprint() if self._masking is not None else ()
        whole = served(body) if served is not None else body
        expected = fingerprint("view", whole, semantics.key(), *masking)
        if self._masking is not None:
            self._masked_views[relation] = body
            expected = MASKED_MARK + expected
        current = self._current(identifier)
        if current == expected:
            return False
        if self._masking is None and current is not None and current.startswith(MASKED_MARK):
            self._confirm_unmasking()
        if self._masking is not None:
            body = self._masked(self._masking, relation, body)
        if served is not None:
            body = served(body)
        self._client.execute(f"CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) AS {body}", params)
        self._client.execute(f"ALTER VIEW IDENTIFIER(:view) AS {body}", params)
        if not self._describe(relation, "VIEW", semantics, (), expected) and self._masking:
            self._mark_masked(relation)
        return True
```

A masked view's fingerprint starts with a mark. A publisher told to mask
nothing that finds it asks its owner before it unmasks the view: the canonical
job on its own refuses unless it was told that the masking was taken away
(`src/ardoq_sync/canonical/masking_agreement.py`).

The read model publisher also publishes `v_evidence_drift_findings`,
`v_evidence_policy_violations` and `v_evidence_threat_exposures`: one typed row
per finding of each signed envelope, carrying the envelope's ID, time, digest
and signature flag. Comments, keys and metric views never fail a publish; a
failure is audited as `unity_catalog.semantics.failure`.

**Verify:** `pytest tests/test_uc_semantics.py tests/test_evidence_views.py tests/test_read_model.py tests/test_unity_catalog.py`.

### The canonical data model (optional)

`src/ardoq_sync/canonical/` takes each sync's records into one enterprise
entity per real-world element
([ADR 0015](adr/0015-canonical-data-model-and-provenance.md),
[ADR 0015](adr/0015-canonical-data-model-and-provenance.md), Runbook 19).

- `src/ardoq_sync/canonical/orchestrator.py` stages the accepted sources'
  records after Unity Catalog publishing, then runs five tasks:
  - `src/ardoq_sync/canonical/bronze_silver.py`: cleanse;
  - `src/ardoq_sync/canonical/identity_resolution.py`: identity;
  - `src/ardoq_sync/canonical/tombstone.py`: tombstones;
  - `src/ardoq_sync/canonical/survivorship.py`: survivorship;
  - `src/ardoq_sync/canonical/gold_reconciliation.py`: Gold.
- The same tasks are the steps of the canonical job,
  `ardoq-sync --operation canonical_*`. The job runs as its own service
  principal, and `src/ardoq_sync/canonical/settings.py` reads each step's
  settings from the job cluster's environment instead of API Management.
- `src/ardoq_sync/canonical/classification.py` classes each cleansed record;
  identity resolution leaves risk, pattern and knowledge-base records out of
  every match.
- Every statement passes table names to `IDENTIFIER(:name)` and values as
  parameters.
- `src/ardoq_sync/canonical/data_flow_views.py` builds the four Gold views of
  data flows after the views they read, from the rules
  `src/ardoq_sync/data_flows/rules.py` checks (ADR 0074): each flow, lineage,
  dependency and observed connection with the grade that says how it is
  known, the comparison of the recorded with the observed for each pair of
  applications, the coverage of each application, and the grants an identity
  source states, apart. A flow is at most the square of the rules' limit of
  applications for one end in rows; an address is compared in the one writing
  of `src/ardoq_sync/utils/ip_addresses.py`. What a source saw is read through
  `src/ardoq_sync/canonical/observed_connection_sql.py`, which gives the VMware
  dependencies and the connections of cloud workloads one shape (ADR 0080).
- `src/ardoq_sync/canonical/application_build_views.py` builds the six Gold
  views of how an application is built after the views they read, from the
  statements of `src/ardoq_sync/canonical/application_build_sql.py` and the
  rules `src/ardoq_sync/application_build/rules.py` checks (ADR 0075): the
  components, the technologies once for each place one was found, the
  installed software apart, the interfaces, the repositories and the
  coverage. A declared version is compared with a discovered one, as dotted
  numbers only and between readings of the newest run only, and neither is
  changed. The libraries a repository's record carries, in the shape of
  `src/ardoq_sync/application_build/libraries.py`, are rows with their
  versions, and each repository says whether its dependencies were read
  (ADR 0082).
- `src/ardoq_sync/canonical/hosting_exposure_views.py` builds the five Gold
  views of where an application runs and what is exposed, from the statements
  of `src/ardoq_sync/canonical/hosting_exposure_sql.py` and the rules
  `src/ardoq_sync/hosting_exposure/rules.py` checks (ADR 0076): each resource
  an application runs on, the links the run found between a cluster or a
  managed resource and the cloud, each resource with whether the internet
  reaches it, the privilege of the identities tied to an application, and one
  row for each application. A resource is `None found`, `Not reported` or
  `Not read`, and only the first says it was found closed.
  An identity is tied to a resource only by a grant
  `vw_permitted_access_current` lists (ADR 0074); an account is read only
  from an ID of its provider's form; and an application is said to run
  nowhere only when every running source in use was read in the newest run.
- `src/ardoq_sync/canonical/impact_coverage_views.py` builds the seven Gold
  views of what a failure reaches and what the data answers of a review, from
  the statements of `src/ardoq_sync/canonical/impact_coverage_sql.py` and the
  rules `src/ardoq_sync/impact_coverage/rules.py` checks (ADR 0077). The walk
  is written to the Gold table `fact_impact_walk` by the statements of
  `src/ardoq_sync/canonical/impact_walk.py`, one for each step to the depth
  the rules give and three more, and is no recursive query; a relationship
  type of no known direction gives `Possibly affected`, never `Affected`, and
  a walk that stopped short says so. The walk is written last, under the
  stage `impact_walk`, and carries the run it was built from: a walk of an
  older run is `Not read` and names that run. Each application has one of five answers
  for each of thirteen review areas, and a source the rules name that the newest
  run did not read, whether it was read before or never, gives `Not read`,
  never `None found`.
- `src/ardoq_sync/canonical/architecture_findings_sql.py` builds the three
  views of what the policy engine and the drift comparison found (ADR 0079),
  from the records `src/ardoq_sync/sync/staged_findings.py` stages out of the
  signed evidence with `src/ardoq_sync/architecture_findings.py`. A finding
  is tied to an application by identifiers only, one that cannot be tied is
  kept as `Untied` with the reason, and an engine with no staged evaluation
  reads `Not read`, never as no findings. The stager holds the bindings the
  comparison states against those the run read of the design, so a binding it
  did not look at is a finding `Not compared` of its own.
- `src/ardoq_sync/canonical/scorecard_capability_sql.py` builds the three views
  of the scorecards and the product capabilities (ADR 0090), described by
  `src/ardoq_sync/canonical/scorecard_capability_views.py`. The scorecard tree is
  staged as a source of its own class, matched and related with nothing, and
  is tied to an application by its key alone. A capability is counted only
  where the record of the resource says that it was looked for, so
  `Not looked for` is never `Not in use`.
- `src/ardoq_sync/api/service/review_pack.py` builds the review pack of one
  application (ADR 0078) for `GET
  /api/v1/applications/{application_key}/review-pack`
  (`src/ardoq_sync/api/service/review_pack_router.py`) and for the MCP tool
  `get_application_review_pack` (`src/ardoq_sync/mcp/tools.py`). It adds no
  view: it reads thirty-two Gold views by the sections of
  `src/ardoq_sync/review_pack/rules.json`, which
  `src/ardoq_sync/review_pack/rules.py` checks, through the data source's
  `review_section`, always on the SQL warehouse: one bounded statement a
  section, or one for each hundred IDs of a section found by more than a
  hundred (`section_queries`), whose rows are put back in the section's
  order before its limit is applied; `most_statements` says how many a pack
  can make. A section is found by the application's key, by its ID, or by
  a set of IDs an earlier section returned, so the sections are read in
  that order. A section is the view's rows with the view's columns; the
  builder adds the questions the rules ask of each gap, and no status,
  score or verdict. A failed read stops the others, and the whole pack has
  a deadline. A section the rules mark restricted
  is not read for a caller without `intel.read`. Build it after the four
  groups of views it reads.
- A task fails before it writes when a table it owns lost its change feed:

```python
# --- IN FILE: src/ardoq_sync/canonical/statements.py :: require_change_data_feed ---
# Why: CREATE TABLE IF NOT EXISTS leaves an older table as it is, so a task checks the property before writing changes consumers follow through the change feed.
def require_change_data_feed(client: SqlWarehouseClient, table: str) -> None:
    """Fails unless ``table`` has ``delta.enableChangeDataFeed`` set to true.

    ``CREATE TABLE IF NOT EXISTS`` leaves a table that already existed as it is, so
    one created without the property, or with it removed, is caught here before
    a task writes changes no consumer could read from its change feed.
    """
    rows = client.execute(CHANGE_DATA_FEED_CHECK, {"table": table})
    value = rows[0][1] if rows and len(rows[0]) > 1 else None
    if str(value).strip().lower() != "true":
        raise ValidationError(
            f"Table {table} lacks {CHANGE_DATA_FEED_PROPERTY} = true; set it with ALTER "
            "TABLE before the task runs again."
        )
```

Task 5 describes `canonical_entity`, the Gold tables and the redirect views,
adds the informational keys (the primary key `RELY`, the facts' foreign keys
`NORELY`, because quarantined entities still have facts) and refreshes three
metric views over `vw_canonical_entity_current`, which the orchestrator hands it
from `src/ardoq_sync/canonical/genie_ontology.py`. The same module prints the
Genie ontology and one `serialized_space` per persona
(`python -m ardoq_sync.canonical.genie_ontology --catalog <catalog> --read-schema <schema> --persona arb`),
each with the grants its readers need, because Genie runs every query with the
asking user's own permissions:

```python
# --- IN FILE: src/ardoq_sync/canonical/genie_ontology.py :: space_grants ---
# Why: Terraform grants each persona group exactly these objects; product owner groups are exposure readers, so they get the restricted ones too.
def space_grants(document: Mapping[str, Any]) -> Dict[str, List[str]]:
    sources = sorted(
        source["identifier"]
        for kind in ("tables", "metric_views")
        for source in document["data_sources"][kind]
    )
    return {
        "useCatalog": sorted({source.split(".")[0] for source in sources}),
        "useSchema": sorted({source.rsplit(".", 1)[0] for source in sources}),
        "select": sources,
        "restricted": [s for s in sources if s.rsplit(".", 1)[1] in _RESTRICTED],
    }
```

**Verify:** `pytest tests/test_integration_canonical_pipeline.py tests/test_canonical_orchestrator.py tests/test_canonical_gold_reconciliation.py tests/test_canonical_settings.py tests/test_canonical_classification.py tests/test_genie_ontology.py tests/test_canonical_compatibility.py`.

### ServiceNow and FinOps in the canonical model

ServiceNow is a sixteenth source. A Discovery CI and the resource it names are one
entity by `EXACT_NATURAL_KEY`; `EXACT_DOG_TAG` (priority 2) keys by dog-tag only
the records whose own key it is, and every other tagged record is related to the
application or product instead (`src/ardoq_sync/canonical/relationships.py`):

```python
# --- IN FILE: src/ardoq_sync/canonical/dog_tags.py :: KEY_CLASSES ---
# Why: Fifty machines tagged with one application's key are fifty machines, not the application.
KEY_CLASSES: Mapping[str, Tuple[str, ...]] = {
    APM: (classes.BUSINESS_APPLICATION, classes.SOFTWARE_SYSTEM, classes.ORGANIZATION),
    TRMP: (classes.TECHNOLOGY_PRODUCT, classes.TECHNOLOGY_STANDARD),
}
```

`src/ardoq_sync/canonical/finops.py` cleanses the TBM cost rows in Task 1,
quarantining each failing row with its reason, and allocates them in Task 5,
keeping unallocated spend:

```python
# --- IN FILE: src/ardoq_sync/canonical/finops.py :: _amount ---
# Why: DECIMAL(19,4) holds fifteen digits before the point; a value it cannot hold once rounded is set aside, not truncated, and the amount stays exact text.
def _amount(row: Mapping[str, Any], name: str, required: bool = False) -> Optional[str]:
    try:
        number = Decimal(text)
        rounded = number.quantize(AMOUNT_QUANTUM) if number.is_finite() else number
    except InvalidOperation:
        raise _Rejected(INVALID_AMOUNT, f"{name} is not a number") from None
    if not rounded.is_finite() or abs(rounded) >= MAX_AMOUNT:
        raise _Rejected(INVALID_AMOUNT, f"{name} is not a finite amount below 10^15")
    return format(rounded, "f")
```

**Verify:** `pytest tests/test_canonical_servicenow.py tests/test_canonical_finops.py`.

### Data quality

Each node the sync pushes is scored on the attributes it should have, and the
canonical model scores each source on six dimensions
([ADR 0020](adr/0020-six-dimension-data-quality-and-ardoq-remediation.md),
[ADR 0020](adr/0020-six-dimension-data-quality-and-ardoq-remediation.md)).
`src/ardoq_sync/sync/node_quality.py` gives the mapper `data_quality_score`,
`data_quality_status` and `missing_required_fields` as registry sources, and the
manager signs each run's per-source summary as `data_quality` evidence. A
default is no answer:

```python
# --- IN FILE: src/ardoq_sync/sync/node_quality.py :: node_quality ---
# Why: An UNSPECIFIED criticality or UNCLASSIFIED sensitivity is what survivorship writes when no source answers, so it counts as missing.
def node_quality(
    node: ResourceNode, flat_extras: Mapping[str, Any], owner_email: Optional[str]
) -> Optional[NodeQuality]:
    if node.source == ARCHITECTURE_SOURCE and node.resource_type in ARCHITECTURE_METADATA_TYPES:
        return None
    expected = _expected(node)
    missing = tuple(sorted(name for name in expected if _absent(name, values[name])))
    score = percentage(len(expected) - len(missing), len(expected))
    return NodeQuality(score, status(score), missing)
```

`src/ardoq_sync/canonical/data_quality.py` holds the Gold views
`vw_data_quality_entity_scorecard`, `vw_data_quality_quarantine_summary`,
`vw_data_quality_dimension_scores` (`src/ardoq_sync/canonical/dq_dimensions.py`)
and `vw_data_quality_exceptions` (`src/ardoq_sync/canonical/dq_exceptions.py`,
[ADR 0023](adr/0023-apptio-cloudability-tbm-finops-and-dq-exceptions.md)), and
the metric view `mv_data_quality_six_dimensions`. The exceptions view reads
`fact_data_quality_exceptions`, which Task 5 rewrites once a run after the views
(`GoldDataQuality.materialise`). Task 5 then counts the exceptions by code and
dimension:

```python
# --- IN FILE: src/ardoq_sync/canonical/dq_exceptions.py :: EXCEPTIONS_READ ---
# Why: The audit and the signed envelope carry counts, never the findings themselves.
EXCEPTIONS_READ = (
    "SELECT anomaly_code, dama_dimension, count(1) FROM IDENTIFIER(:view) "
    "GROUP BY anomaly_code, dama_dimension ORDER BY anomaly_code, dama_dimension"
)
```

Task 5 refreshes the views after the redirect views, audits
`data_quality.evaluated` and signs every source's scores and the exception counts as
`canonical_data_quality` evidence with the canonical model's own key, taken from
the job's own secret scope and never `HMAC_SALT_KEY`; a failed read or write never
fails the task.

AI governance rides the same tables (ADR 0030). The canonical entity carries
`ai_risk_tier`, `ai_approval_status`, `ai_model_family` and `ai_hosting_type`,
and three findings join the exceptions: `SHADOW_AI_RESOURCE`,
`UNAPPROVED_AI_IN_PROD` and `RESTRICTED_DATA_TO_EXTERNAL_AI`. One module holds
what makes a record an AI one, so the findings, the Gold view
`vw_ai_governance_current` and the metric view `mv_ai_governance_posture` agree.

```python
# --- IN FILE: src/ardoq_sync/canonical/ai_governance.py :: ai_runtime_record_sql, unapproved_sql ---
def ai_runtime_record_sql(token: str) -> str:
    """A predicate, never null, true of a cleansed row of ``<token>_clean`` that is a
    running AI system: a ServiceNow AI Function or AI Application, or a cloud
    resource of an AI resource type."""
    if token == SOURCE_TABLE_TOKENS[SERVICENOW]:
        runtime = sql_list(AI_RUNTIME_ENTITY_CLASSES)
        return f"coalesce({classes.class_sql(token)} IN ({runtime}), false)"
    if token not in AI_CLOUD_TOKENS:
        return "false"
    return (
        f"coalesce({_type_key('entity_type')} IN ({sql_list(_UNCONDITIONAL_TYPE_KEYS)}) "
        f"OR {AZURE_AI_KIND_SQL} IS NOT NULL, false)"
    )


def unapproved_sql(prefix: str = "") -> str:
    """A predicate, never null, true of an entity that may not run: rejected,
    unapproved, or of the unacceptable tier."""
    return (
        f"coalesce({prefix}{AI_APPROVAL_STATUS} IN ({sql_list(UNAPPROVED_STATUSES)}), false) "
        f"OR coalesce({prefix}{AI_RISK_TIER} = '{UNACCEPTABLE}', false)"
    )
```

Assets, licences and vulnerabilities ride them too (ADR 0032). Twelve
attributes join the canonical entity, six findings join the exceptions, and one
module holds the predicates, so the findings, `vw_it_asset_lifecycle_current`,
`vw_vr_exposure_current` and their two metric views agree. An overdue item
counts only on an entity where it matters most:

```python
# --- IN FILE: src/ardoq_sync/canonical/exposure_and_assets.py :: overdue_critical_sql ---
def overdue_critical_sql(prefix: str = "") -> str:
    """A predicate, never null: an open item is past its remediation target, and an
    open item is critical, or the entity is exploited or of the highest criticality."""
    critical = (
        f"coalesce({prefix}{VR_CRITICAL_VIT_COUNT} > 0, false) "
        f"OR coalesce({prefix}exploitation_state IN ({sql_list(ACTIVE_EXPLOITATION_STATES)}), "
        "false) "
        f"OR coalesce({prefix}application_criticality IN ({sql_list(TIER_ONE_CRITICALITIES)}), "
        "false)"
    )
    return f"(coalesce({prefix}{VR_OVERDUE_SLA_COUNT} > 0, false) AND ({critical}))"
```

A serial number is a natural key only when it names one machine; firmware and
hypervisor placeholders are not keys, in Python and in SQL alike:

```python
# --- IN FILE: src/ardoq_sync/utils/serial_numbers.py :: serial_key ---
def serial_key(value: object) -> Optional[str]:
    """``value`` with the spaces around it taken off, lower-cased, when it is a
    serial number that names one machine, else None."""
    if not isinstance(value, str):
        return None
    # Spaces only, as SQL trim does: both sides must make the same key.
    serial = value.strip(" ").lower()
    if len(serial) < MIN_SERIAL_LENGTH or serial in PLACEHOLDER_SERIALS:
        return None
    if serial.startswith(PLACEHOLDER_SERIAL_PREFIXES):
        return None
    return serial
```

**Verify:** `pytest tests/test_data_quality.py tests/test_dq_exceptions.py tests/test_canonical_ai_governance.py tests/test_repository_links.py tests/test_infra_terraform.py`.

---

### Active placement and the rotation ledger

Whether a firm's switchovers were exercised is read from what the estate does,
not from what an owner says ([ADR 0033](adr/0033-active-site-and-host-rotation-attestation.md)).
Behind `feature.site_rotation_attestation.enabled`, each connector gives a
resource `active_state`, `hosting_site` and `hosting_unit` from the response it
already holds; `src/ardoq_sync/connectors/active_placement.py` has one pure
function for each source and sends no request. A response with none of the
named signs is `UNKNOWN`, and the order of the checks is the precedence:

```python
# --- IN FILE: src/ardoq_sync/connectors/active_placement.py :: _state ---
def _state(
    words: Iterable[object],
    stopped: FrozenSet[str],
    standby: FrozenSet[str],
    active: FrozenSet[str],
    replica: bool = False,
    off: bool = False,
) -> str:
    seen = {_word(word) for word in words} - {""}
    if off or seen & stopped:
        return STOPPED
    if replica or seen & standby:
        return STANDBY
    if seen & active:
        return ACTIVE
    return UNKNOWN
```

In Task 5, `src/ardoq_sync/canonical/site_rotation.py` first appends where each
application's active workloads ran in the batch to `fact_app_active_placement`,
with each source and site that gave a known state for its workloads, active or
not, and each workload's own state, and then records each move in
`fact_app_site_rotations`. A workload read in a transitional state (`UNKNOWN`)
is placed at the source, site, zone and host of its own active row of the
newest batch before, for one batch, and each row keeps the entity it was written
for. Every batch placed since the
last one finished is finished first, oldest first and as of its own placement,
so a failback is never lost to a failure:

```python
# --- IN FILE: src/ardoq_sync/canonical/site_rotation.py :: SiteRotationLedger.reconcile ---
    def reconcile(self, run_id: str, now: datetime) -> None:
        """Records the placement, the moves and the soaks of batch ``run_id``. Raises
        IntegrationError for a warehouse or storage failure; whatever was written is
        left, and reconciling the batch again writes the rest and no row twice. An
        envelope an attempt that failed signed stays: the one a row names records it."""
        canonical = self._schemas.silver_canonical
        entity = quoted(self._catalog, canonical, CANONICAL_ENTITY_TABLE)
        if self._store is None or not self._signing_key:
            # With the feature off no source supplies a state, and nothing is missed.
            if not self._run(ANY_STATE, {"canonical": entity}):
                return
            self._log.error(
                "The placement and rotation ledgers were not written for run %s: a rotation "
                "is proof only when it is signed, and no canonical signing key or store is set.",
                sanitize_for_log(run_id, 64),
            )
            self._audit.log("canonical.rotation.skipped", run_id=run_id, reason="unsigned")
            return
        values = self._values(run_id, now)
        # Placement is read from the entities as they are now, so only the newest
        # batch can be placed: one replayed after a later one is left as it was.
        seen, later = self._run(BATCH_STATE, values)[0]
        if int(later) and not int(seen):
            self._audit.log("canonical.rotation.skipped", run_id=run_id, reason="late")
            return
        # First, so a batch that fails after it is still compared with.
        if not int(seen):
            self._run(PLACEMENT_APPEND, values)
        # As of the newest batch only: retention as of an earlier one removes rows
        # the later batches still count from.
        for statement in UPKEEP if not int(later) else ():
            self._run(statement, values)
        # An earlier batch whose moves may not all have been written is finished
        # as of its own placement, so this one is compared with all it recorded.
        for (earlier,) in self._run(PENDING, values):
            counts = self._record(self._values(str(earlier), now))
            self._audit.log("canonical.rotation.recorded", run_id=str(earlier), **counts)
        counts = self._record(values)
        self._audit.log("canonical.rotation.recorded", run_id=run_id, **counts)
```

A move is a change in the set of active sites since the last earlier batch that
held the application; zones are compared when no site moved, and ESXi hosts when
neither did (`src/ardoq_sync/canonical/site_rotation_moves.py`). A change that only
the reach of the sources explains is none: a connector switched on, a region added
or a source that failed in one batch moves nothing, and a site no source reached
before is a destination only when every earlier site is seen to be left, and only
through a workload that was not there under another source's name. A workload counts
as active in both batches only as the same source read it, and one the other batch
holds as another source read it leaves or reaches no site through a source's state,
so a merge, a source connected or one that stops listing a workload is no move. An
entity the source of its state lists no more is read as `UNKNOWN`. A
site a cloud source places is a region whichever row comes first. An application
active in the same sites in both batches records nothing, however many there are:

```python
# --- IN FILE: src/ardoq_sync/canonical/site_rotation_moves.py :: _seen, changes ---
def _seen(app: Placed, level: int, member: Member, other: Placed) -> bool:
    """Whether the move of ``member`` is more than a change in what the sources reach
    or in which source reads a workload: a workload ``app`` has there is active in
    ``other`` too as the same source read it, or one ``other`` holds as no other
    source read it is there and a source of them gave a state at its site in
    ``other``."""
    sources = app.sources[level].get(member, set[str]())
    return app.carried[level].get(member, 0) > 0 or (
        app.clean[level].get(member, 0) > 0
        and any((source, member[0]) in other.stated for source in sources)
    )


def changes(cur: Placed, prev: Placed, level: int) -> List[Tuple[Member, Member]]:
    """The moves between the sets of ``level``, as (from, to). Below the sites, only
    the sites active in both are compared. A member that left counts when it is
    seen to (``_seen``); a new member counts when it is seen to, or when every
    earlier member is seen to have left and it holds a workload the other batch
    holds as no other source read it. A new member is a move to it, from the member
    that left with the most workloads, else from the earlier member with the most.
    With no new member, each that left is a move to the earlier member with the most
    that remains. Either set empty is no move: there is nothing to compare."""
    shared = {member[0] for member in cur.levels[0]} & {member[0] for member in prev.levels[0]}
    now, before = (
        {member: n for member, n in app.levels[level].items() if not level or member[0] in shared}
        for app in (cur, prev)
    )
    if not now or not before:
        return []
    gone = {m: n for m, n in before.items() if m not in now and _seen(prev, level, m, cur)}
    kept = {m: n for m, n in now.items() if m in before}
    # A member only a change of source left or reached was neither left nor reached.
    left = len(gone) == len(before)
    new = sorted(
        m
        for m in now
        if m not in before
        and (_seen(cur, level, m, prev) or (left and cur.clean[level].get(m, 0) > 0))
    )
    if new:
        origin = _most(gone or before)
        return [(origin, member) for member in new]
    return [(member, _most(kept)) for member in sorted(gone)] if kept else []
```

Every `site_rotation` envelope of a batch is signed with the canonical evidence
key and written before any row, in parts of 500 that never split an
application's moves; without the key or a store
neither ledger is written, and `canonical.rotation.skipped` is audited. A move
starts with a soak of 0.0 hours and grows with each later batch in which a
workload of known state keeps its destination active; a batch that runs the
application nowhere neither confirms nor ends it, and a drain at any level
supersedes no soak whose destination is still active.
`src/ardoq_sync/canonical/site_rotation_upkeep.py` holds everything that changes
a row once written: the soaks, the re-pointing of merged enterprise IDs, and,
as of the newest batch only, the retention, which keeps each soak longer than every later one and every soak that
may still grow, so the compliance view reads the same after it as before:

```python
# --- IN FILE: src/ardoq_sync/canonical/site_rotation_upkeep.py :: soaks ---
def soaks(
    open_rows: Sequence[Sequence[Any]], cur: Mapping[str, Placed], moved: Mapping[str, Moved]
) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
    """The soaks a batch freezes, with their final figures; the rotations it
    confirms; and those of the frozen it confirms first. ``open_rows`` are the rows
    of ``OPEN_ROTATIONS``; ``moved`` is where each application moved in the batch.

    A batch in which the application runs nowhere does nothing to its soaks. A
    soak is superseded by a move at a higher level, or at its own level to a
    destination other than its own: a drain moves to every member that remains, so
    at any level it supersedes no soak whose destination is still active. A
    soak that is not superseded is confirmed while a workload of known state keeps
    its destination active, left while only workloads of unknown state do or while
    the sources give no state at its site, and frozen once they see it is not
    active. A superseded soak is frozen, after the batch confirms it if a workload
    of known state keeps its destination active."""
    frozen: List[Dict[str, Any]] = []
    confirmed: List[str] = []
    held: List[str] = []
    for row in open_rows:
        rotation, kind, dog_tag, site, unit, at, last, hours, count, now_hours, now, due = row
        app = cur.get(str(dog_tag))
        if not int(due) or app is None:
            continue
        level = v.ROTATION_LEVELS[str(kind)]
        reached = destination(level, site, unit)
        active = reached in app.levels[level]
        sure = app.sure[level].get(reached, 0) > 0
        at_level, targets, drain = moved.get(str(dog_tag), (NO_MOVE, frozenset[Member](), False))
        superseded = (at_level < level and not (drain and active)) or (
            at_level == level and reached not in targets
        )
        if active and not superseded:
            if sure:
                confirmed.append(str(rotation))
            continue
        if not (superseded or str(site) in {stated for _, stated in app.stated}):
            continue
        if sure:
            held.append(str(rotation))
        final = (now, now_hours, int(count) + 1) if sure else (last, hours, int(count))
        figures = (
            str(rotation),
            str(dog_tag),
            str(at),
            str(final[0]),
            required_number(final[1], "soak hours"),
            final[2],
        )
        frozen.append(dict(zip(SOAK_NAMES, figures, strict=True)))
    return frozen, confirmed, held
```

`src/ardoq_sync/canonical/site_rotation_views.py` holds
`vw_fact_app_active_placement_current`, `vw_fact_app_site_rotations_current` and
`vw_app_site_rotation_compliance`, which gives each application one status, the
first of these that holds:

```python
# --- IN FILE: src/ardoq_sync/canonical/site_rotation_views.py :: compliance_body ---
def compliance_body(
    canonical: str,
    placement: str,
    rotations: str,
    sla_days: int,
    tier1_sla_days: int,
    min_soak_hours: int,
) -> str:
    """One row per application with a placement row. The three settings are whole
    numbers written into the body: a view takes no parameter."""
    site = f"rotation_type IN ({sql_list(SITE_ROTATIONS)})"
    since = _days_since("coalesce(s.last_rotation_at, h.first_observed_at)")
    since_any = _days_since("coalesce(s.last_move_at, h.first_observed_at)")
    statuses = (
        (NO_ACTIVE_WORKLOAD, "n.dog_tag_apm IS NULL"),
        (OVERDUE, f"{since} > b.sla_days"),
        (NEVER_ROTATED, "s.last_rotation_at IS NULL"),
        (SOAK_INSUFFICIENT, "coalesce(k.soak_hours < b.min_soak_hours, true)"),
        (DUE_SOON, f"{since} >= b.sla_days - {DUE_SOON_DAYS}"),
    )
    status = " ".join(f"WHEN {condition} THEN '{name}'" for name, condition in statuses)
    select = {
        "enterprise_entity_id": "b.app_enterprise_entity_id",
        "canonical_name": "b.canonical_name",
        "dog_tag_apm": "b.dog_tag_apm",
        "owner_email": "b.owner_email",
        "application_criticality": "b.application_criticality",
        "active_sites": "n.active_sites",
        "active_hosts": "n.active_hosts",
        "active_site_kind": "n.active_site_kind",
        "active_workload_count": "coalesce(n.active_workload_count, 0)",
        "first_observed_at": "h.first_observed_at",
        "last_rotation_at": "s.last_rotation_at",
        "last_rotation_type": "s.last_rotation_type",
        "last_rotation_soak_hours": "k.soak_hours",
        "days_since_last_rotation": since,
        "last_host_rotation_at": "s.last_move_at",
        "days_since_last_host_rotation": since_any,
        "has_esxi_workload": "coalesce(n.has_esxi_workload, false)",
        "sla_days": "b.sla_days",
        "min_soak_hours": "b.min_soak_hours",
        "in_rotation_scope": "b.in_rotation_scope",
        "rotation_compliance_status": f"CASE {status} ELSE '{COMPLIANT}' END",
    }
    tier_one = f"coalesce(c.application_criticality IN ({sql_list(TIER_ONE)}), false)"
    in_scope = sql_list((*TIER_ONE, *TIER_TWO))
    return (
        "WITH bounds AS (SELECT a.dog_tag_apm, a.app_enterprise_entity_id, c.canonical_name, "  # noqa: S608
        "c.owner_email, c.application_criticality, coalesce(a.declared_interval_days, "
        f"CASE WHEN {tier_one} THEN {int(tier1_sla_days)} ELSE {int(sla_days)} END) AS sla_days, "
        f"coalesce(a.min_soak_hours, {int(min_soak_hours)}) AS min_soak_hours, "
        f"coalesce(c.application_criticality IN ({in_scope}), false) "
        "OR a.declared_interval_days IS NOT NULL AS in_rotation_scope "
        f"FROM ({applications(canonical)}) a "
        f"JOIN {canonical} c ON c.enterprise_entity_id = a.app_enterprise_entity_id), "
        "held AS (SELECT dog_tag_apm, min(observed_at) AS first_observed_at "
        f"FROM {placement} GROUP BY dog_tag_apm), "
        # The latest batch the ledger holds, whichever applications it placed.
        "placed AS (SELECT p.dog_tag_apm, "
        f"array_join(slice(array_sort(collect_set(p.site_id)), 1, {MAX_LISTED}), ', ') "
        "AS active_sites, nullif(array_join(slice(array_sort(collect_set(p.esxi_host_name)), "
        f"1, {MAX_LISTED}), ', '), '') AS active_hosts, "
        f"CASE count(DISTINCT CASE WHEN p.site_kind = '{REGION}' THEN p.site_id END) WHEN 0 "
        f"THEN '{DATACENTER}' WHEN count(DISTINCT p.site_id) THEN '{REGION}' ELSE '{MIXED}' END "
        "AS active_site_kind, count(DISTINCT p.workload_enterprise_entity_id) "
        "AS active_workload_count, count(p.esxi_host_id) > 0 AS has_esxi_workload "
        f"FROM {placement} p WHERE p.observed_at = (SELECT max(observed_at) FROM {placement}) "
        "GROUP BY p.dog_tag_apm), "
        # The newest site move's kind; of two at one time, the later named.
        f"moved AS (SELECT dog_tag_apm, max(CASE WHEN {site} THEN observed_at END) "
        f"AS last_rotation_at, max(CASE WHEN {site} THEN named_struct('at', observed_at, "
        "'kind', rotation_type) END).kind AS last_rotation_type, "
        f"max(observed_at) AS last_move_at FROM {rotations} GROUP BY dog_tag_apm), "
        "soaked AS (SELECT b.dog_tag_apm, max(r.soak_duration_hours) AS soak_hours "
        f"FROM bounds b JOIN {rotations} r ON r.dog_tag_apm = b.dog_tag_apm AND r.{site} "
        f"AND {_days_since('r.observed_at')} <= b.sla_days GROUP BY b.dog_tag_apm) "
        "SELECT "
        + ", ".join(f"{select[name]} AS {name}" for name in COMPLIANCE_COLUMNS)
        + " FROM bounds b JOIN held h ON h.dog_tag_apm = b.dog_tag_apm "
        "LEFT JOIN placed n ON n.dog_tag_apm = b.dog_tag_apm "
        "LEFT JOIN moved s ON s.dog_tag_apm = b.dog_tag_apm "
        "LEFT JOIN soaked k ON k.dog_tag_apm = b.dog_tag_apm"
    )
```

`src/ardoq_sync/architecture/rotation_policy.py` validates a declared `rotation`
block and evaluates the `workload-rotation` rule:

```python
# --- IN FILE: src/ardoq_sync/architecture/rotation_policy.py :: check_workload_rotation ---
def check_workload_rotation(
    model: "RuleModel", config: "RuleConfig"
) -> Tuple[List["Violation"], Optional[str]]:
    """Every software system and container of a named tier declares a rotation the
    policy accepts. Until a policy names a tier the rule checks nothing."""
    tiers = config.params["tiers"]
    if not tiers:
        return [], "no policy names the tiers it applies to"
    violations: List["Violation"] = []
    for element_id in sorted(model.records):
        tier = model.parsed.nfr.get(element_id, {}).get("tier")
        if model.level(element_id) not in _WORKLOAD_LEVELS:
            continue
        if type(tier) is not int or tier not in tiers:
            continue
        declared = model.parsed.rotation.get(element_id)
        for message in _element_violations(config.params, element_id, tier, declared):
            violations.append(model.violation(config, f"[rotation] {message}", element_id))
    return violations, None
```

`src/ardoq_sync/sync/rotation_posture.py` reads the compliance view once a run and
stamps five fields on the application in Ardoq; when it cannot be read they are
marked unsettled, so Ardoq keeps what it holds. The run reads the feature flag
once, with the two switches of the model aligner, so its parts agree on them:

```python
# --- IN FILE: src/ardoq_sync/sync/run_switches.py :: PinnedFlags ---
class PinnedFlags:
    """``flags`` with the site rotation flag and the two switches of the aligner
    read once: the parts of a run that ask for one then agree on it, though it
    changes while the run goes on. Every other flag is read as ``flags`` reads it."""

    def __init__(self, flags: FeatureFlags) -> None:
        self._flags = flags
        self._read: Dict[str, bool] = {
            key: bool(flags.is_enabled(key, default=unset)) for key, unset in _READ_ONCE.items()
        }

    def is_enabled(self, flag_key: str, default: bool = False) -> bool:
        if flag_key in self._read:
            return self._read[flag_key]
        return self._flags.is_enabled(flag_key, default)

    def close(self) -> None:
        self._flags.close()
```

```python
# --- IN FILE: src/ardoq_sync/sync/rotation_posture.py :: stamp_rotation_posture ---
def stamp_rotation_posture(
    nodes: Sequence[ResourceNode], posture: Optional[RotationPosture]
) -> int:
    """Gives each node that takes one its rotation posture and returns how many
    were given it. ``posture`` is None while the feature is off: nothing is read
    and no node changes. The view is read only when a node needs it."""
    if posture is None:
        return 0
    wanted: List[ResourceNode] = [node for node in nodes if takes_rotation_posture(node)]
    if not wanted:
        return 0
    summaries = posture.summaries()
    stamped = 0
    for node in wanted:
        summary = (summaries or {}).get(str(node.extra_fields[DOG_TAG_APM_FIELD]))
        if summary is None:
            _keep_unsettled(node)
            continue
        for name in (*ROTATION_POSTURE, IN_ROTATION_SCOPE):
            node.extra_fields.pop(name, None)
        node.extra_fields.update(summary)
        stamped += 1
    return stamped
```

`src/ardoq_sync/api/service/site_rotations.py` serves the history and the
compliance under `sync.read`, and refuses a filter that can match nothing:

```python
# --- IN FILE: src/ardoq_sync/api/service/site_rotations.py :: within_vocabulary ---
def within_vocabulary(query: Query, name: str, known: Sequence[str]) -> Query:
    """``query``, refused with a 400 when an ``eq`` or ``in`` filter on ``name``
    gives a value outside ``known``: such a filter can match nothing, and a caller
    who mistyped a status would read an empty page as a clean estate."""
    for condition in query.filters:
        if condition.field != name or condition.op not in (Op.EQ, Op.IN):
            continue
        # parse_query gives an IN filter a tuple of strings and an EQ filter one string.
        given: object = condition.value
        values = cast(Tuple[object, ...], given) if isinstance(given, tuple) else (given,)
        if any(str(value) not in known for value in values):
            raise ApiProblem(
                400,
                "invalid-query",
                "Invalid query parameters",
                detail=f"'{name}' must be one of {', '.join(known)}.",
            )
    return query
```

None of it was run against a live provider, warehouse or tenant (Runbook 31).

**Verify:** `pytest tests/test_connector_active_placement.py tests/test_connector_servicenow_placement.py tests/test_canonical_site_rotation.py tests/test_rotation_posture.py tests/test_architecture_rotation_policy.py tests/test_api_site_rotations.py`.

---

## Module 5: Sync orchestration, delta engine and Ardoq delivery

`SyncManager` runs the connectors concurrently, diffs each catalogue against the
previous run, and pushes only changes. `ArdoqMultiClient` delivers to every
Ardoq environment in priority order.

| File | Purpose |
|---|---|
| `src/ardoq_sync/sync/client.py` | `ArdoqClient`: one environment's Batch API v2 transport, pagination, metamodel cache and link diffing; re-exports what moved to `multi_client.py` |
| `src/ardoq_sync/sync/multi_client.py` | `ArdoqMultiClient`: priority fan-out, secondary retries and drift status per environment |
| `src/ardoq_sync/sync/lifecycle.py` | Content hashes, the deletion circuit breaker, soft then hard deletion, catalogues staged until the state is saved |
| `src/ardoq_sync/sync/manager.py` | `SyncManager`: connectors, diffing, pushes, evidence, enrichment |
| `src/ardoq_sync/sync/flat_catalogues.py` | `FlatCatalogues`: the flat sources of a run, composed inside `SyncManager`: the buffered pushes, the whole catalogue sent again to an environment that drifted or whose masking changed, and the native-delta read with its alert window |
| `src/ardoq_sync/sync/catalog_contract.py` | `CatalogStore`, `CatalogStager` and `CatalogLifecycle`: what the catalogue path asks of its store and its lifecycle, as protocols, so that no code asks what class either is |
| `src/ardoq_sync/sync/connector_discovery.py` | Finds and builds the enabled connectors |
| `src/ardoq_sync/sync/catalog_ops.py` | Batch API upsert and delete operations for catalog items |
| `src/ardoq_sync/sync/native_delta.py` | Entrio's alert window and the reader that merges alerted companies into its catalog |
| `src/ardoq_sync/sync/run_records.py` | Canonical staging records, per-source data quality and the run's policy and data quality evidence |
| `src/ardoq_sync/sync/link_sets.py` | `CrossWorkspaceLink`, `LinkSet` and `LinkReconciliation`: the links a caller asks for between two workspaces, and which of them an environment's components can carry |
| `src/ardoq_sync/sync/link_reconciler.py` | Repository, threat-model, runtime and threat-engine links between workspaces, reconciled for the manager |
| `src/ardoq_sync/sync/runtime_resources.py` | This run's cloud and VMware trees by resource ID; runtime hydration of the architecture tree |
| `src/ardoq_sync/sync/mapper.py` | `ArdoqModelMapper`: nodes to batch operations through the registries |
| `src/ardoq_sync/default_registries.py` | The built-in type and attribute registries for all twenty-two workspaces, which a published registry overrides key by key (ADR 0031) |
| `src/ardoq_sync/sync/posture.py` | Each run's drift, dog-tag and AI governance posture, stamped on the nodes it pushes |
| `src/ardoq_sync/sync/ardoq_reports.py` | Ardoq reports listed, read and run through REST API v2, GET only |
| `src/ardoq_sync/sync/ardoq_readiness.py` | The readiness check of every environment against the use-case blueprint, signed as `ardoq_readiness` evidence |
| `src/ardoq_sync/sync/threat_engine.py` | Links discovered resources to threat library entries through `THREAT_REGISTRY` |
| `src/ardoq_sync/sync/aligner.py` | Reconciles existing Ardoq components against structured sources |
| `src/ardoq_sync/sync/backup.py` | Full and delta backups, point-in-time restore |

```python
# --- IN FILE: src/ardoq_sync/sync/batch_ops.py :: DEFAULT_BATCH_SIZE ---
# Why: By default at most 500 operations per Batch API call, 200 ms apart; ARDOQ_BATCH_SIZE (10 to 5000) and ARDOQ_BATCH_DELAY_MS override both. A request of more than QUICK_BATCH_SIZE operations is given the request timeout a restore is.
DEFAULT_BATCH_SIZE = 500
```
```python
# --- IN FILE: src/ardoq_sync/sync/multi_client.py :: SECONDARY_SYNC_ATTEMPTS, label_for ---
# Why: A secondary environment gets three attempts before a drift alert; priority 4 (PROD) is authoritative. Labels come from the blueprint's one table of environments, so the API's environment list and the readiness evidence name an environment alike.
SECONDARY_SYNC_ATTEMPTS = 3


def label_for(env_id: int) -> str:
    return environment_label(env_id)
```
```python
# --- IN FILE: src/ardoq_sync/sync/multi_client.py :: ArdoqMultiClient._fan_out, ArdoqMultiClient._fan_out_each ---
# Why: The primary environment runs first and synchronously; its failure aborts the run. Lower environments then run concurrently, and the caller gets the primary's answer; a call that needs every environment's answer, as a delete that reports what each environment left, gets them all. A primary that is masked or being renamed back (ADR 0061) is pushed through the client that masks for it.
    def _fan_out(self, method: str, *args: Any, **kwargs: Any) -> Any:
        """Runs the primary environment first, then the secondaries concurrently;
        returns what the primary returned, as the authoritative environment's answer."""
        return self._fan_out_each(method, *args, **kwargs)[0][1]

    def _fan_out_each(self, method: str, *args: Any, **kwargs: Any) -> List[Tuple[int, Any]]:
        """Runs the primary environment first, then the secondaries concurrently;
        returns each environment that was called with what it returned, the
        primary first, and None for a secondary that never succeeded."""
        primary_env_id, primary_client = self._clients[0]
        primary_label = label_for(primary_env_id)
        # A masked primary takes the model through its masking like any other.
        primary_target: Any = self._boundary(primary_env_id) or primary_client

        try:
            self._log.debug("Syncing to Primary %s...", primary_label)
            primary_result = getattr(primary_target, method)(*args, **kwargs)
            self._record_push(primary_env_id, succeeded=True)
        except Exception as e:
            self._log.critical(
                "FATAL: Primary sync to %s failed: %s",
                primary_label,
                sanitize_for_log(e),
            )
            raise

        secondaries = self._clients[1:]
        if not secondaries:
            return [(primary_env_id, primary_result)]

        with self._status_lock:
            active_ids = [env_id for env_id, _ in secondaries if not self._statuses[env_id].drifted]
        if not active_ids:
            return [(primary_env_id, primary_result)]

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(active_ids)) as executor:
            futures = [
                executor.submit(self._sync_secondary, env_id, method, *args, **kwargs)
                for env_id in active_ids
            ]
            # Secondary failures are logged as drift alerts, never propagated.
            concurrent.futures.wait(futures)
        answers = [future.result() for future in futures]
        return [(primary_env_id, primary_result), *zip(active_ids, answers, strict=True)]
```
```python
# --- IN FILE: src/ardoq_sync/sync/multi_client.py :: ArdoqMultiClient._sync_secondary ---
# Why: A secondary is retried with exponential backoff (1 s, 2 s) and, if it still fails, reported as drifted rather than failing the run. A call that is not a push, such as a CALM rename, does not record a successful push. An environment that is masked (ADR 0061) is reached through the client that masks for it, unless the arguments were read from that environment.
    def _sync_secondary(
        self,
        env_id: int,
        method: str,
        *args: Any,
        record_success: bool = True,
        as_held: bool = False,
        **kwargs: Any,
    ) -> Any:
        """Retries a secondary environment, raising a drift alert if it never succeeds.
        Without ``record_success``, a call that succeeds is not recorded as a push.
        ``as_held`` says the arguments name what the environment itself holds,
        read from it, so they go to its client as they are; anything else is
        the model's and goes through the environment's masking. Returns what
        the call returned, or None when it never succeeded."""
        label = label_for(env_id)
        client: Any = dict(self._clients)[env_id]
        if not as_held:
            client = self._boundary(env_id) or client
        self._log.debug("Syncing to Secondary %s...", label)

        for attempt in range(SECONDARY_SYNC_ATTEMPTS):
            try:
                result = getattr(client, method)(*args, **kwargs)
                if record_success:
                    self._record_push(env_id, succeeded=True)
                return result
            except Exception as e:
                self._log.warning(
                    "DRIFT ALERT: %s sync attempt %d/%d failed: %s",
                    label,
                    attempt + 1,
                    SECONDARY_SYNC_ATTEMPTS,
                    sanitize_for_log(e),
                )
                if attempt < SECONDARY_SYNC_ATTEMPTS - 1:
                    time.sleep(2**attempt)

        self._log.error(
            "DRIFT ALERT: %s is definitively out of sync with the primary environment "
            "after %d attempts.",
            label,
            SECONDARY_SYNC_ATTEMPTS,
        )
        self._record_push(env_id, succeeded=False)
        return None
```
```python
# --- IN FILE: src/ardoq_sync/setting_parsers.py :: load_workspace_routes ---
# Why: An environment that is its own Ardoq organisation knows each workspace by its own ID, <setting>_<priority>. Only set settings are read, and an override that would make resolution ambiguous stops the run before any push.
def load_workspace_routes(
    s: SettingsSource,
    configured_ids: Mapping[str, Optional[str]],
    priorities: Iterable[int],
) -> Dict[int, Dict[str, str]]:
    """Per environment priority, each configured workspace ID that environment knows by
    another ID, mapped to that ID.

    For every workspace setting in ``configured_ids`` that is set, and every priority,
    ``<setting>_<priority>`` is read; unset or blank means the environment uses the
    configured ID. Settings that are not set are not read: their sources use the
    default workspace, whose own override applies. The sync keeps working with the
    configured IDs everywhere (state, backups, the API) and each environment's client
    resolves them at its boundary, so an override must keep resolution unambiguous:
    it is a valid workspace ID, one workspace has one ID per environment, no two
    workspaces share an ID in one environment, and no override is another configured
    workspace's ID, which makes resolving an ID twice give the same ID.
    """
    configured = {key: value for key, value in configured_ids.items() if value}
    logical = set(configured.values())
    routes: Dict[int, Dict[str, str]] = {}
    for priority in sorted(set(priorities), reverse=True):
        resolved: Dict[str, str] = {}
        named_by: Dict[str, str] = {}
        for key, workspace_id in configured.items():
            setting = f"{key}_{priority}"
            raw = s.get_secret(setting)
            if raw is None or not raw.strip():
                continue
            override = raw.strip()
            if not WORKSPACE_ID_PATTERN.fullmatch(override):
                raise ConfigurationError(f"{setting} must be 1-128 letters, digits, '-' or '_'.")
            if resolved.get(workspace_id, override) != override:
                raise ConfigurationError(
                    f"{setting} and {named_by[workspace_id]} give one workspace two IDs in "
                    f"Ardoq environment {priority}."
                )
            if override != workspace_id and override in logical:
                raise ConfigurationError(
                    f"{setting} is the ID another workspace setting configures; an override "
                    "must be the environment's own ID for that workspace."
                )
            resolved[workspace_id] = override
            named_by[workspace_id] = setting
        targets = [resolved.get(workspace_id, workspace_id) for workspace_id in logical]
        if len(set(targets)) != len(targets):
            raise ConfigurationError(
                f"Two configured workspaces resolve to one workspace ID in Ardoq environment "
                f"{priority}; each needs its own."
            )
        routes[priority] = {
            workspace_id: override
            for workspace_id, override in resolved.items()
            if override != workspace_id
        }
    return routes
```
```python
# --- IN FILE: src/ardoq_sync/sync/client.py :: ArdoqClient.resolve_workspace, ArdoqClient._resolve_operations ---
# Why: Each environment's client turns the configured IDs the sync works with into its own, in every request; operations are resolved on copies because the environments push one list concurrently.
    def resolve_workspace(self, workspace_id: str) -> str:
        """The ID this environment knows ``workspace_id`` by: its per-environment
        override, or the ID itself. Config refuses an override that is another
        configured workspace's ID, so resolving an ID twice gives the same ID and every
        public method resolves what it is given."""
        return self._workspace_routes.get(workspace_id, workspace_id)

    def _resolve_operations(self, operations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """``operations`` with each ``rootWorkspace`` resolved for this environment.

        Changed operations are copies: the environments push one list concurrently.
        """
        if not self._workspace_routes:
            return operations
        return [self._resolve_operation(operation) for operation in operations]
```
```python
# --- IN FILE: src/ardoq_sync/sync/lifecycle.py :: GC_SAFETY_THRESHOLD_PERCENT ---
# Why: Deletions above 20% of a catalogue trip the breaker.
GC_SAFETY_THRESHOLD_PERCENT = 0.20
```
```python
# --- IN FILE: src/ardoq_sync/catalog_identity.py :: GC_STALE_DAYS_LIMIT, HASH_HEX_LENGTH ---
# Why: An item missing from the source is kept for 7 days before it is hard-deleted; the diff cache keeps 64 bits of SHA-256 per item. The canonical model ages and hashes by the same two, so they live in a module that imports nothing of the package (ADR 0066).
GC_STALE_DAYS_LIMIT = 7
HASH_HEX_LENGTH = 16
```
```python
# --- IN FILE: src/ardoq_sync/catalog_identity.py :: catalog_content_hash ---
# Why: Identity keys are excluded, so renaming an ID field does not mark every item as changed.
def catalog_content_hash(item: Dict[str, Any]) -> str:
    """Hashes an item's payload, excluding its identity keys, for change detection."""
    payload = {k: v for k, v in item.items() if k not in _HASH_EXCLUDED_KEYS}
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:HASH_HEX_LENGTH]
```

A diff stages the new catalogue instead of writing it. The catalogues are
written only after the state that queues their changes has been saved, so a run
that stops in between finds the same changes again instead of losing them:

```python
# --- IN FILE: src/ardoq_sync/sync/lifecycle.py :: LifecycleOrchestrator.commit_catalogs, _commit ---
# Why: A catalogue written before the state would make the next diff see nothing to push; written after it, the worst case is a change pushed twice.
    def commit_catalogs(self, exclude: Collection[str] = ()) -> List[str]:
        """Writes the catalogs this run's diffs staged; call it once the sync state
        has been saved. Returns the sources whose catalog could not be written.

        The staged catalog of a source in ``exclude`` is dropped, not written: its
        changes did not reach Ardoq and its stale markers were put back, so its next
        diff must find them again.

        A catalog that cannot be written is logged and the others are still written.
        The state already holds that source's changes, so its next diff finds them
        again and they are pushed twice, never lost.
        """
        with self._staged_lock:
            sources = set(self._staged_on_disk) | set(self._staged_errors)
            self._staged_native.clear()
        return self._commit(sources, exclude)

    def _commit(self, sources: Collection[str], exclude: Collection[str]) -> List[str]:
        with self._staged_lock:
            on_disk = {s: self._staged_on_disk.pop(s) for s in sources if s in self._staged_on_disk}
            errors = {s: self._staged_errors.pop(s) for s in sources if s in self._staged_errors}
        failed: List[str] = []
        all_sources = sorted(set(on_disk) | set(errors))
        for source_name in all_sources:
            if source_name in exclude:
                if source_name in on_disk:
                    self.store.discard_staged_catalog(source_name)
                continue
            if source_name in errors:
                failed.append(source_name)
                self._log.error(
                    "[%s] Could not write the catalog; its changes are found again on the "
                    "next run: %s",
                    source_name,
                    sanitize_for_log(errors[source_name]),
                )
                continue
            try:
                self.store.commit_staged_catalog(source_name, on_disk[source_name])
            except IntegrationError as e:
                failed.append(source_name)
                self._log.error(
                    "[%s] Could not write the catalog; its changes are found again on the "
                    "next run: %s",
                    source_name,
                    sanitize_for_log(e),
                )
        return failed
```

Ardoq finds the component an upsert addresses by its name within the workspace,
and a `batchId` may be at most 128 characters. Names that repeat within a tree
are qualified, and long IDs keep a digest, before a batch is built:

```python
# --- IN FILE: src/ardoq_sync/models.py :: qualify_duplicate_names ---
# Why: Two nodes with one name would be written to a single component; the qualified name depends on the node's parent and ID, never on its position, so it is the same on every run.
def qualify_duplicate_names(
    nodes: List[ResourceNode], told_apart: Optional[Callable[[str, str], str]] = None
) -> int:
    """Renames, in place, nodes of one tree that share a name; returns how many.

    Ardoq finds the component an upsert addresses by its name within the workspace,
    so two nodes with one name would be written to a single component, the second
    taking over the first's parent and fields. A node of such a group that has a
    parent in the tree becomes "<name> (<parent's name>)". One whose name is still
    not its own after that (two roots, two children of one parent, a name another
    node already has) also gets a digest of its ID, never its position, so the same
    tree always yields the same names. Nodes that repeat one ID are the same node
    and keep their name.

    A name depends on what else the tree holds, so a namesake that comes or goes
    changes it; the run then renames the component in place
    (``sync/pushed_names.py``, ADR 0069). ``told_apart`` is ``with_digest``, or
    the digest of an earlier release for the run that works out what that
    release named the tree.
    """
    digest = with_digest if told_apart is None else told_apart
    ids_by_name: Dict[str, Set[str]] = {}
    for node in nodes:
        ids_by_name.setdefault(node.name, set()).add(node.id)
    shared = {name for name, ids in ids_by_name.items() if len(ids) > 1}
    if not shared:
        return 0

    by_id = {node.id: node for node in nodes}
    taken = set(ids_by_name) - shared
    renamed = 0
    # Shallowest first, so a parent has its final name before its children use it.
    for depth in sorted({node.depth for node in nodes if node.name in shared}):
        level = [node for node in nodes if node.depth == depth and node.name in shared]
        proposed = {node.id: _qualified_name(node, by_id) for node in level}
        clashes = Counter(proposed[node_id] for node_id in set(proposed))
        for node in level:
            name = proposed[node.id]
            if clashes[name] > 1 or name in taken or len(name) > MAX_QUALIFIED_NAME_LENGTH:
                name = digest(name, node.id)
            if name != node.name:
                node.name = name
                renamed += 1
        taken.update(node.name for node in level)
    return renamed
```
```python
# --- IN FILE: src/ardoq_sync/sync/mapper.py :: ArdoqModelMapper._safe_batch_id ---
# Why: Node IDs put what tells them apart last, so cutting one at the limit gave siblings the same batchId.
    @staticmethod
    def _safe_batch_id(node_id: str) -> str:
        """The batchId for a node ID: the ID itself when it fits, otherwise a prefix
        of it and a digest of all of it.

        Node IDs put what they share (tenancy, server, flow) first and what tells
        them apart last, so cutting an ID at the limit gave siblings one batchId
        and their parents and references went to the wrong component.
        """
        if (
            len(node_id) <= MAX_BATCH_ID_LENGTH
            and " " not in node_id
            and (not _DIGESTED_BATCH_ID.search(node_id))
        ):
            return node_id
        digest = hashlib.sha256(node_id.encode("utf-8")).hexdigest()[:_BATCH_ID_DIGEST_HEX]
        room = MAX_BATCH_ID_LENGTH - _BATCH_ID_DIGEST_HEX - 1
        return f"{node_id[:room].replace(' ', '_')}_{digest}"
```
```python
# --- IN FILE: src/ardoq_sync/sync/mapper.py :: ArdoqModelMapper.type_registry_keys, ArdoqModelMapper._registry_entry, ArdoqModelMapper._get_type_id ---
# Why: TYPE_REGISTRY first (type at depth, then a C4 element's level at depth and level alone, then depth), then the live metamodel's names, then the general type: the platform never hardcodes an Ardoq type. A built-in default is a type's name, so without a model to resolve it the general type is sent instead.
    @staticmethod
    def type_registry_keys(node: ResourceNode) -> List[str]:
        """TYPE_REGISTRY keys tried for ``node``, most specific first: for a node
        of the network model its kind there, then its type at its
        depth, then for a C4 element its level at its depth and its level alone, then
        its depth, then its type at any depth. A C4 key lets a workspace give each C4
        level its own type; the last key types a source whose nodes nest to no fixed
        depth, such as a drawing's shapes."""
        keys = [f"{node.source}_{node.resource_type}_{node.depth}"]
        for kind_field, type_key in KIND_TYPE_KEYS:
            kind = node.extra_fields.get(kind_field)
            if isinstance(kind, str) and kind:
                # What a model says a resource is comes before what its source
                # calls it, so one type holds every source's (ADR 0060).
                keys.insert(0, type_key(node.source, kind))
        if node.c4_level:
            keys += [
                f"{node.source}_{node.c4_level}_{node.depth}",
                f"{node.source}_{node.c4_level}",
            ]
        keys.append(f"{node.source}_{node.depth}")
        if node.resource_type:
            keys.append(f"{node.source}_{node.resource_type}")
        return keys

    def _registry_entry(self, node: ResourceNode) -> Tuple[str, Optional[str]]:
        """The TYPE_REGISTRY key that types ``node`` and the type it holds: the
        first of the node's keys with a type. Where the workspace model lists
        its types, a key whose type the model holds comes before a more specific
        one whose type it lacks, so a type the workspace has yet to be given
        leaves a component the type it had. Each type passed over that way is
        kept for the build's warning: the model lacks it, and nothing else says so."""
        registry = self.settings.type_registry
        held = [(key, registry[key]) for key in self.type_registry_keys(node) if registry.get(key)]
        if self._valid_component_types:
            for place, (key, value) in enumerate(held):
                if self._name_to_id.get(value, value) in self._valid_component_types:
                    self._types_passed_over.update(str(missing) for _, missing in held[:place])
                    return key, value
        return held[0] if held else ("", None)

    def _get_type_id(self, node: ResourceNode) -> str:
        """Resolves a component type id via TYPE_REGISTRY, then the live metamodel."""
        key, registry_value = self._registry_entry(node)
        if (
            registry_value
            and not self._valid_component_types
            and DEFAULT_TYPE_REGISTRY.get(key) == registry_value
        ):
            # A built-in default is a type's name, never an ID, and only a workspace
            # model that lists its types turns it into one: sent as is, it fails the
            # batch. A published entry is sent as is, as it may be an ID.
            self._default_types_unresolved.add(str(registry_value))
            registry_value = None

        type_id = self._name_to_id.get(registry_value, registry_value) if registry_value else None

        if not type_id:
            type_id = self.settings.ardoq_component_type_id
            self._log.debug(
                "Type ID not found in registry for source '%s' depth %d. Using general fallback.",
                node.source,
                node.depth,
            )

        if self._valid_component_types and type_id not in self._valid_component_types:
            self._log.warning(
                "Component Type ID '%s' not in target workspace metamodel. "
                "Falling back to ARDOQ_FALLBACK_COMPONENT_TYPE_ID.",
                type_id,
            )
            type_id = self.settings.ardoq_fallback_component_type_id

        return type_id
```
```python
# --- IN FILE: src/ardoq_sync/sync/mapper.py :: SURVEY_ANSWER_FIELDS, ArdoqModelMapper._architecture_fields ---
# Why: Survey answers belong to the people who give them in Ardoq, so no registry entry may write one; an element's own NFRs, catalogue status and policy findings are registry sources behind any extra field of the same name.
SURVEY_ANSWER_FIELDS = frozenset(
    {"Business_Criticality", "Data_Classification", "DR_Plan_Verified", "Architecture_Notes"}
)

    @staticmethod
    def _architecture_fields(node: ResourceNode) -> Dict[str, Any]:
        """An architecture element's other registry sources: its own declared
        ``nfr_tier``, ``nfr_rto_minutes``, ``nfr_rpo_minutes`` and ``nfr_multi_zone``,
        its ``technology_catalog_status``, and, once its policies were evaluated,
        ``policy_violation_count`` and ``policy_violations`` (0 and empty when it has
        none, so a resolved finding is cleared). An extra field of the same name wins.
        """
        fields: Dict[str, Any] = {
            name: node.nfr_requirements[key]
            for key, name in NFR_FIELD_SOURCES
            if key in node.nfr_requirements
        }
        if node.technology_catalog_status is not None:
            fields["technology_catalog_status"] = node.technology_catalog_status
        if node.policy_violations is not None:
            text = "; ".join(node.policy_violations)
            if len(text) > MAX_POLICY_VIOLATIONS_TEXT:
                # Cut between words: the text is masked as text (ADR 0061).
                text = f"{words_within(text, MAX_POLICY_VIOLATIONS_TEXT - 4)} ...".lstrip()
            fields["policy_violation_count"] = len(node.policy_violations)
            fields["policy_violations"] = text
        return fields
```

The posture fields come out of the run itself, after the Bronze copy, and are
offered to `ATTRIBUTE_REGISTRY` like any other attribute, so a workspace without
the field never receives it (ADR 0031).

```python
# --- IN FILE: src/ardoq_sync/default_registries.py :: POSTURE_ATTRIBUTES ---
# Why: Each posture is a judgement of this run, so the sync owns the field: it is set where it applies and emptied once it no longer does.
# The posture attributes the sync works out for a component in a run.
DRIFT_STATUS = "drift_status"
DRIFT_SUMMARY = "drift_summary"
DOG_TAG_STATUS = "dog_tag_status"
AI_GOVERNANCE_POSTURE = "ai_governance_posture"
POSTURE_ATTRIBUTES: Tuple[str, ...] = (
    DRIFT_STATUS,
    DRIFT_SUMMARY,
    DOG_TAG_STATUS,
    AI_GOVERNANCE_POSTURE,
)
```

With `feature.ardoq_readiness_audit.enabled` on, the sync checks every
environment after its pushes. The check is advisory: nothing it meets fails the
sync.

```python
# --- IN FILE: src/ardoq_sync/sync/ardoq_readiness.py :: audit_after_sync ---
# Why: A tenant that has not yet built what a use case needs is a finding to report, not a reason to withhold the estate from Ardoq.
def audit_after_sync(
    flags: FeatureFlags,
    settings: EngineSettings,
    source: EnvironmentSource,
    store: EvidenceStore,
    run_id: Optional[str],
    decided: Optional[Mapping[str, bool]] = None,
) -> Optional[ReadinessResult]:
    """The readiness check a sync runs after its pushes when the flag is on. It is
    advisory: whatever goes wrong, the flag's evaluation included, is logged and
    audited here and the sync goes on. ``decided`` holds the flags the run
    decided on once, so the check asks for what the run wrote."""
    log = logging.getLogger(__name__)
    try:
        if not flags.is_enabled(FF_FEATURE_ARDOQ_READINESS_AUDIT, default=False):
            return None
        return auditor_for(flags, settings, decided).run(environment_clients(source), store, run_id)
    except Exception as error:
        # An advisory check must not fail a sync, whatever it meets. Only the type
        # is logged: the text may quote what was sent.
        log.warning(
            "The Ardoq readiness check failed and the sync continues (%s).",
            type(error).__name__,
        )
        AuditLogger("ArdoqReadinessAuditor").log(
            "ardoq.readiness.failed", run_id=run_id or "", error=type(error).__name__
        )
        return None
```

**Verify:** `pytest tests/test_client.py tests/test_workspace_routes.py tests/test_batch_chunking.py tests/test_lifecycle.py tests/test_manager.py tests/test_manager_reads.py tests/test_manager_threats.py tests/test_mapper.py tests/test_threat_engine.py tests/test_aligner.py tests/test_backup.py tests/test_integration_pipeline.py tests/test_default_registries.py tests/test_posture.py tests/test_ardoq_reports.py tests/test_ardoq_readiness.py`.

### Publishing to no Ardoq environment

A deployment may have its sources and Databricks and no Ardoq tenant (ADR 0072). One deployment setting, `PUBLISH_TARGET`, says so: `ardoq` unless it is set, or `none`. It is not a feature flag and never a fallback: it is read once, when the settings are loaded, a word that is neither target stops the start, and a missing Ardoq address under `ardoq` stops it as before. `src/ardoq_sync/publish_target.py` holds the names and the rules and imports nothing of the engine, so the API and the MCP server read the same words from it (`ARDOQ_API_PUBLISH_TARGET`).

```python
# --- IN FILE: src/ardoq_sync/publish_target.py :: parse_publish_target ---
# Why: A misspelt word is refused, never taken for either target, so a deployment cannot stop publishing, or start, by a typing error.
def parse_publish_target(value: object, setting: str = PUBLISH_TARGET_SETTING) -> str:
    """The publishing target ``value`` names: ``ardoq`` when it is not set.
    Any other text than the two words raises, so a misspelt ``none`` is never
    taken for ``ardoq`` and a misspelt ``ardoq`` never for ``none``.
    ``setting`` is the name the value was read under, for the message."""
    if not isinstance(value, str) or not value.strip():
        return TARGET_ARDOQ
    named = value.strip().lower()
    if named not in TARGETS:
        raise ConfigurationError(f"{setting} must be one of {', '.join(TARGETS)}; it is neither.")
    return named
```

Under `none` the settings read no Ardoq address or token, and the run builds no Ardoq client. The run does not push to a client that does nothing: each step that would push, align, link or check Ardoq asks `SyncRunState.publishes` first, and the client itself raises where a step did not ask, so nothing can record a push that did not happen. The Ardoq path is the code it was.

```python
# --- IN FILE: src/ardoq_sync/sync/manager_handoff.py :: SyncRunState.ardoq ---
# Why: A step that forgot to ask fails where it stands; it can neither send a request nor write a push time, a pushed name or a trusted copy.
    @property
    def ardoq(self) -> ArdoqMultiClient:
        """The run's Ardoq client. Where nothing is published there is none,
        and asking for it raises: a step that did not ask ``publishes`` first
        fails where it stands, and can neither send a request nor record a
        push that did not happen."""
        if self._ardoq is not None:
            return self._ardoq
        if not self.publishes:
            raise PublishingOffError(refusal("The Ardoq client"))
        raise AttributeError("The Ardoq client is built once the connectors are.")
```

A tree is read, stamped, copied to Bronze and staged as any other. With no Ardoq to count in, its deletion breaker (`src/ardoq_sync/sync/unpublished_trees.py`) compares the read with the last Bronze copy of the same tree and holds the source back when more than a fifth went missing at once, under the same state key and with the same answer, `--operation accept_orphans`, as the aligner's. A read that returns nothing empties a source only when that copy holds nothing, and a copy that cannot be read holds the source back, audited, until the same operation sets it aside. Every audit event written while the run goes carries `publish_target`, bound once by `AuditLogger.bound`, and the evidence the sync signs says that Ardoq was not updated.

The two targets never share a sync state. A run with no target marks the state before it writes anything else, and each target refuses the state the other wrote, in a run and in every command that works in Ardoq, until `--adopt-publish-target <target>` starts it over; a reset of the state keeps the mark, so a deployment that moves to Ardoq pushes everything on its first run (Runbook 36).

```python
# --- IN FILE: src/ardoq_sync/publish_target.py :: check_state ---
# Why: A state written with no target records nothing that was pushed, and a run that went on from it would send Ardoq only what changed since.
def check_state(settings: object, state: Mapping[str, Any]) -> bool:
    """Whether ``state`` is one the target of ``settings`` may go on from;
    raises ``OtherTargetStateError`` when the other target wrote it. False means
    a state nothing was written to yet, which a run with no target must mark
    before it writes anything (``claim_state``)."""
    held: object = state.get(STATE_KEY)
    if not publishing_off(settings):
        if held is None or held == TARGET_ARDOQ:
            return True
        raise OtherTargetStateError(
            f"The sync state was written with {PUBLISH_TARGET_SETTING} {TARGET_NONE}: nothing "
            "it records was ever pushed to Ardoq. Run --adopt-publish-target ardoq, which "
            "empties it, so that the first run pushes everything (Runbook 36)."
        )
    if held == TARGET_NONE:
        return True
    if held is None and not written_to(state):
        return False
    raise OtherTargetStateError(
        f"The sync state was written while this deployment published to Ardoq, and "
        f"{PUBLISH_TARGET_SETTING} is now {TARGET_NONE}. Run --adopt-publish-target none, "
        "which empties it (Runbook 36)."
    )
```

What is done in Ardoq is refused with the reason: the readiness check, backups, restores, migrations and archives on the command line, the same operations in the API (`409 ardoq-publishing-off`) and the readiness tool of the MCP server.

**Verify:** `pytest tests/test_publish_target.py tests/test_publish_target_protections.py tests/test_publish_target_deployment.py tests/test_offline_review.py`

---

## Module 6: C4 architecture-as-code and the governance engine

An architecture repository is a folder per C4 concern. The loader folds every
section into one schema version 2 manifest, so a repository and a single
manifest pass the same validator; the policy engine then runs its rules.

| File | Purpose |
|---|---|
| `src/ardoq_sync/architecture/c4.py` | Repository sections, JSON and YAML declaration files, closed key lists, C4 hierarchy checks, NFR and runtime parsing, exceptions |
| `src/ardoq_sync/architecture/repository.py` | Loads the modular repository into one manifest: budgets, front matter, requirements, decisions, the catalogue and policies |
| `src/ardoq_sync/architecture/yaml_loader.py` | The strict YAML reader: JSON's data model, no anchors, aliases, tags or duplicate keys |
| `src/ardoq_sync/connectors/architecture_as_code.py` | Manifest validation (JSON or YAML), the model tree and its runtime bindings |
| `examples/architecture-repository/.schema/architecture-v2.schema.json` | The published JSON Schema editors validate declaration files against ([ADR 0017](adr/0017-yaml-architecture-and-ardoq-c4-enrichment.md)) |
| `src/ardoq_sync/architecture/policy_config.py` | Rule settings from `policies/`, violations and the report |
| `src/ardoq_sync/architecture/policy_rules.py` | Rules: `c4-structure`, `naming-standards`, `approved-technology`, `interface-security`, `nfr-resiliency`, `adr-completeness`, `pattern-conformance` |
| `src/ardoq_sync/architecture/policy_engine.py` | Runs the rules, applies exceptions, and the command line |
| `src/ardoq_sync/architecture/patterns.py`, `conformance.py` | Reference architecture patterns ([ADR 0012](adr/0012-reference-architecture-patterns.md)) |
| `src/ardoq_sync/architecture/pr_policy.py` | The pull-request gate |
| `src/ardoq_sync/architecture/calm_loader.py` | FINOS CALM detection, offline URI resolution and the bundle read ([ADR 0029](adr/0029-finos-calm-decorators-and-ccc-alignment.md)) |
| `src/ardoq_sync/architecture/calm_model.py`, `calm_decorators.py`, `calm_projection.py` | CALM documents with closed keys and one `unique-id` namespace, the four `ardoq-sync/*` decorators, and the projection onto the schema version 2 manifest |
| `src/ardoq_sync/architecture/calm_controls.py` | The pinned FINOS CCC core catalogue and what each control means to NFRs, rules and drift |
| `src/ardoq_sync/architecture/ardoq_use_cases.py`, `ardoq_blueprint.py`, `ardoq_judgement.py` | Ardoq's twenty-six use cases (UC-15 and UC-16 gated by their ServiceNow products, ADR 0032, UC-17 by rotation attestation, ADR 0033, UC-18 by the business architecture, ADR 0046, UC-19 by the Entra ID source, ADR 0047, the AWS IAM source, ADR 0054, or the Google Cloud identity source, ADR 0055, UC-20 by the cloud security findings, ADR 0048, UC-21 by network exposure, ADR 0049, UC-22 by the architecture scorecards, ADR 0050, UC-23 by the Kubernetes cloud links, ADR 0052, UC-24 by the name normalisation, ADR 0059, UC-25 by the cloud network model, ADR 0060, and UC-26 by the Lucidchart design workspace, ADR 0065) with what each needs, the workspaces, fields and reference types they imply, and the judgement of what a tenant holds against them; they import only the standard library and pure modules (the default registries, the CSDM tables and the mapper's field model), so the bootstrap reads them too ([ADR 0031](adr/0031-automated-ardoq-use-case-enablement-and-readiness-governance.md)) |

```python
# --- IN FILE: src/ardoq_sync/architecture/yaml_loader.py :: StrictArchitectureYamlLoader ---
# Why: YAML may be written by hand next to JSON, so it is read as JSON would be: an alias could expand a small file without bound, a tag or a YAML 1.1 scalar (yes, a bare date) would reach the validators as a value the author did not write, and a duplicate key would silently win.
class StrictArchitectureYamlLoader(yaml.SafeLoader):
    """SafeLoader limited to JSON's data model; see the module docstring."""

    yaml_implicit_resolvers = _strict_resolvers()

    def compose_node(self, parent: Node | None, index: Node | int | None) -> Node:
        # check_event reads the next event into current_event without consuming it.
        if self.check_event(NodeEvent):
            event: object = self.current_event
            if isinstance(event, AliasEvent):
                raise StrictYamlError(f"YAML aliases are not allowed ({_position(event)}).")
            if isinstance(event, NodeEvent) and event.anchor is not None:
                raise StrictYamlError(f"YAML anchors are not allowed ({_position(event)}).")
            if isinstance(event, (ScalarEvent, CollectionStartEvent)) and event.tag is not None:
                raise StrictYamlError(f"YAML tags are not allowed ({_position(event)}).")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> Dict[Hashable, Any]:
        """Refuses non-string and duplicate keys, then builds the mapping. Tags are
        refused while composing, so a key resolved as a string is a string."""
        seen: Set[str] = set()
        pairs: List[Tuple[Node, Node]] = node.value
        for key_node, _ in pairs:
            if not isinstance(key_node, ScalarNode) or key_node.tag != _STR_TAG:
                raise StrictYamlError(
                    f"Mapping keys must be strings; quote the key ({_position(key_node)})."
                )
            key: str = key_node.value
            if key in seen:
                raise StrictYamlError(f"Duplicate key {key!r} ({_position(key_node)}).")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)
```

```text
# --- LAYOUT: examples/architecture-repository ---
01-context/          systems, people, external systems
02-containers/       applications, APIs, databases
03-components/       components inside containers
04-deployment/       environments, deployment nodes, element-to-node mappings
05-infrastructure/   managed services and infrastructure nodes
06-security/         risks (risk-as-code)
07-interfaces/       interfaces and OpenAPI files
08-requirements/     requirements, traced to elements
09-decisions/        architecture decision records
10-standards/        approved technology catalogue
11-diagrams/         generated Mermaid and Structurizr views
policies/            rule selection and parameters
```

```python
# --- IN FILE: src/ardoq_sync/architecture/c4.py :: SECTION_CONTEXT, SECTION_CONTAINERS, SECTION_COMPONENTS, SECTION_DEPLOYMENT, SECTION_INFRASTRUCTURE, SECTION_SECURITY, SECTION_INTERFACES, SECTION_REQUIREMENTS, SECTION_DECISIONS, SECTION_STANDARDS, SECTION_POLICIES ---
# Why: The folder decides an element's C4 level, so authors cannot mislabel one.
SECTION_CONTEXT = "01-context"
SECTION_CONTAINERS = "02-containers"
SECTION_COMPONENTS = "03-components"
SECTION_DEPLOYMENT = "04-deployment"
SECTION_INFRASTRUCTURE = "05-infrastructure"
SECTION_SECURITY = "06-security"
SECTION_INTERFACES = "07-interfaces"
SECTION_REQUIREMENTS = "08-requirements"
SECTION_DECISIONS = "09-decisions"
SECTION_STANDARDS = "10-standards"
SECTION_POLICIES = "policies"
```
```python
# --- IN FILE: src/ardoq_sync/architecture/c4.py :: validate_c4_hierarchy ---
# Why: Each element's parent must sit at an allowed C4 level, checked in one pass; cycles are caught when depths are computed, so level inversions and loops both fail the load.
def validate_c4_hierarchy(records: Iterable[Dict[str, Any]], levels: Dict[str, str]) -> None:
    """Checks each C4 element's parent level; parents are known to exist and cycles are
    caught when depths are computed, so one pass without recursion is enough."""
    for record in records:
        level = levels.get(record["id"])
        if level is None:
            continue
        parent_id = record.get("parentId") or None
        parent_level = levels.get(parent_id) if parent_id else None
        if parent_id and parent_level is None:
            raise C4Error(
                f"C4 element {record['id']!r} has parent {parent_id!r}, which declares no c4Level."
            )
        allowed = _ALLOWED_PARENTS[level]
        if parent_level not in allowed:
            expected = sorted("no parent" if p is None else p for p in allowed)
            actual = parent_level or "no parent"
            raise C4Error(
                f"{level} {record['id']!r} cannot have {actual}; expected {' or '.join(expected)}."
            )
```
```python
# --- IN FILE: src/ardoq_sync/architecture/policy_rules.py :: _check_technology ---
# Why: The approved-technology rule (EA-303) checks every declared technology against the 10-standards catalogue: by default a prohibited or deprecated entry fails (blockStatuses), and so does a technology the catalogue does not list (requireCatalogued).
def _check_technology(
    model: RuleModel, config: RuleConfig
) -> Tuple[List[Violation], Optional[str]]:
    repository = model.parsed.repository
    catalog = repository.technology_catalog if repository else []
    if not catalog:
        return [], "no technology catalogue in 10-standards/"
    violations: List[Violation] = []
    blocked = config.params["blockStatuses"]
    index = CatalogIndex.of(catalog)
    for element_id in sorted(model.parsed.technologies):
        for technology in model.parsed.technologies[element_id]:
            entry = catalog_entry_for(index, technology)
            if entry is None:
                if config.params["requireCatalogued"]:
                    violations.append(
                        model.violation(
                            config,
                            f"{element_id!r} uses {technology.name!r}, which is not in the "
                            "approved technology catalogue.",
                            element_id,
                        )
                    )
            elif entry.status in blocked:
                replacement = f"; use {entry.replacement!r}" if entry.replacement else ""
                violations.append(
                    model.violation(
                        config,
                        f"{element_id!r} uses {technology.name!r}, which the catalogue marks "
                        f"{entry.status}{replacement}.",
                        element_id,
                    )
                )
    return violations, None
```
```python
# --- IN FILE: src/ardoq_sync/architecture/manifest_parser.py :: catalogue_usage ---
# Why: An element's catalogue status in Ardoq is what the approved-technology rule decided: the same lookup (catalog_entry_for), and the worst status among its technologies.
def catalogue_usage(parsed: ParsedManifest) -> Dict[str, Tuple[str, List[str]]]:
    """Element ID -> (its catalogue status, the catalogue entries its technologies are),
    for each element that declares technologies, when the repository has a catalogue."""
    catalog = technology_catalog(parsed)
    if not catalog:
        return {}
    usage: Dict[str, Tuple[str, List[str]]] = {}
    index = CatalogIndex.of(catalog)
    for element_id, technologies in parsed.technologies.items():
        if not technologies:
            continue
        entries = [catalog_entry_for(index, technology) for technology in technologies]
        status = worst_catalog_status(
            entry.status if entry is not None else UNCATALOGUED for entry in entries
        )
        names = sorted({entry.name for entry in entries if entry is not None})
        if status is not None:
            usage[element_id] = (status, names)
    return usage
```
```python
# --- IN FILE: src/ardoq_sync/architecture/policy_rules.py :: _check_resiliency ---
# Why: The NFR deployment gate: by default a tier 1 element, or one named by a critical-impact risk, must run (itself, through its container, or a system through its containers) on nodes that are multi-zone, encrypted at rest and in transit, monitored and backed up; pattern-bound critical elements cannot have multi-zone or encryption relaxed.
def _check_resiliency(
    model: RuleModel, config: RuleConfig
) -> Tuple[List[Violation], Optional[str]]:
    # A model without a deployment layer cannot be checked; it is not a failure of one.
    if not any(level in _RUNTIME_LEVELS for level in model.parsed.c4_levels.values()):
        return [], "the model declares no deployment or infrastructure nodes"
    critical = _critical_elements(model, config) if config.enabled else {}
    protected = protected_elements(model)
    if not critical and not protected:
        return [], "no element is critical under this policy"
    deployed_on = deployment_index(model.parsed.deployments)
    violations: List[Violation] = []
    for element_id in sorted(set(critical) | set(protected)):
        why = critical.get(element_id) or protected[element_id]
        guarded = element_id in protected
        # A system runs where its containers do, a component where its container does:
        # 04-deployment/ maps only containers and components, so a system is never in it.
        nodes = (
            hosting_nodes(
                element_id, model.parsed.c4_levels, model.parents, deployed_on, model.children
            )
            or []
        )
        if not nodes:
            violations.append(
                model.violation(
                    config,
                    f"{element_id!r} is critical ({why}) but neither it nor its containers "
                    "are mapped to infrastructure in 04-deployment/.",
                    element_id,
                    severity=SEVERITY_ERROR if guarded else None,
                    element_waiver_only=guarded,
                )
            )
            continue
        for node_id in nodes:
            violations.extend(
                _node_violations(
                    model,
                    config,
                    element_id,
                    why,
                    node_id,
                    configured=element_id in critical,
                    guarded=guarded,
                )
            )
    return violations, None
```

A FINOS CALM document (a pinned CALM 1.2 or 1.3 `$schema`) or bundle (a folder
holding `architectures/`) is folded into the same manifest. Decorators carry
what CALM does not, every URI resolves offline or fails, and node controls of the
pinned CCC release imply the NFRs the resiliency and drift checks already verify.

```python
# --- IN FILE: src/ardoq_sync/architecture/calm_controls.py :: _NODE_NFR, _CAPABILITY_CONTROLS, capability_ccc_controls ---
# Why: A CCC control is named only for a capability a check actually compared, passed or failed, and a finding names only the controls of the capabilities it found missing; a control that no rule checks is reported apart, as declared.
# A node's CCC control -> the boolean NFR it requires.
_NODE_NFR: Mapping[str, str] = {
    CN_TRANSIT: "encryptionInTransit",
    CN_STORAGE: "encryptionAtRest",
    CN_LOGGING: "monitored",
    CN_REPLICATION: "multiZone",
}

# A capability a check compares -> the CCC control the comparison gives evidence
# for: an NFR a runtime node provides (nfr-resiliency, pattern-conformance and the
# drift check), "backup" as nfr-resiliency requires a retention, and an interface's
# authentication (interface-security).
AUTHENTICATION = "authentication"
_CAPABILITY_CONTROLS: Mapping[str, str] = {
    **{nfr: control for control, nfr in _NODE_NFR.items()},
    BACKUP_RETENTION_KEY: CN_BACKUPS,
    "backup": CN_BACKUPS,
    AUTHENTICATION: CN_UNTRUSTED,
}

def capability_ccc_controls(capabilities: Iterable[str]) -> Tuple[str, ...]:
    """The CCC controls comparing ``capabilities`` gives evidence for, sorted."""
    return tuple(
        sorted({_CAPABILITY_CONTROLS[c] for c in capabilities if c in _CAPABILITY_CONTROLS})
    )
```

An element that is an AI system declares `aiGovernance`, or in CALM the
decorator `ardoq-sync/ai-governance`, and the `ai-governance` rule checks it
against the pinned FINOS AIGF release (ADR 0030). Only `aigf_controls.py`
writes a mitigation identifier; the rule names each by a constant of it.

```python
# --- IN FILE: src/ardoq_sync/architecture/ai_policy.py :: GUARDRAIL_MITIGATIONS, GROUNDING_MITIGATIONS, NODE_MITIGATIONS ---
# Why: Each check names the mitigations it gives evidence for as constants of the one catalogue module, so a violation's aigfControlIds can only be identifiers of the pinned release.
GUARDRAIL_MITIGATIONS = (MI_FILTERING, MI_AI_FIREWALL)
GROUNDING_MITIGATIONS = (MI_DATA_LEAKAGE, MI_DATA_CLASSIFICATION)
# A hosting node's capability -> the mitigation its absence leaves unmet.
NODE_MITIGATIONS: Mapping[str, str] = {
    "encryptionAtRest": MI_ENCRYPTION_AT_REST,
    "monitored": MI_OBSERVABILITY,
}
```

```bash
# --- RUN FROM: repository root ---
python -m ardoq_sync.connectors.architecture_as_code examples/architecture-repository
python -m ardoq_sync.connectors.architecture_as_code examples/calm-architecture
python -m ardoq_sync.architecture.policy_engine --patterns examples/reference-architectures \
  examples/architecture-repository examples/calm-architecture
```

**Verify:** `pytest tests/test_architecture_repository.py tests/test_technology_catalogue.py tests/test_architecture_manifest_v2.py tests/test_connector_architecture_as_code.py tests/test_policy_engine.py tests/test_scale_indexes.py tests/test_patterns.py tests/test_conformance_checker.py tests/test_pattern_conformance.py tests/test_pr_policy.py tests/test_calm_loader.py tests/test_calm_decorators.py tests/test_calm_controls.py tests/test_calm_identity.py tests/test_calm_example.py tests/test_aigf_controls.py tests/test_ai_governance_decorator.py tests/test_ai_policy.py tests/test_ardoq_blueprint.py`.

---

## Module 7: Operational drift detection and diagram generation

Drift compares the declared model with the last synced cloud inventory, using
each node's `runtime` binding. Diagrams are rendered from the same validated
model, so they cannot disagree with it.

| File | Purpose |
|---|---|
| `src/ardoq_sync/architecture/drift.py` | Phantom, shadow, configuration and resiliency drift; signed `architecture_drift` evidence |
| `src/ardoq_sync/architecture/resiliency_evidence.py` | Verified provider fields only; anything else is "not observable" |
| `src/ardoq_sync/architecture/diagrams.py` | Mermaid views, a Structurizr DSL workspace and the Lucid package `workspace.lucid`; the diagrams command line |
| `src/ardoq_sync/architecture/lucid_import.py` | Lucid Standard Import packages: layout, `document.json` and a reproducible archive (ADR 0026) |
| `src/ardoq_sync/architecture/technology_products.py` | Classifies each discovered node as an instance of a technology product, and stamps it for Ardoq |
| `src/ardoq_sync/architecture/product_diagrams.py` | C4 diagrams of the technology products the staged inventory holds instances of |

```python
# --- IN FILE: src/ardoq_sync/architecture/drift.py :: module docstring ---
# Why: The four drift kinds and the severity rule, stated where the code implements them.
"""Architectural drift: the declared C4 model against discovered cloud inventory.

A deployment or infrastructure node declares a ``runtime`` binding to the
identifier its provider's connector records. Against the inventory of the
providers that were supplied:

- phantom: a binding with no discovered resource;
- shadow: a discovered resource no binding claims;
- configuration: a bound resource whose type or reported properties differ from
  the declaration;
- resiliency: a bound resource whose observed multi-zone, encryption at rest or
  backup retention falls short of what the node declares in its ``nfr``
  (inherited down its runtime parents) or what the reference pattern roles it
  hosts require. Observations come only from verified provider fields
  (resiliency_evidence.py); a declared capability the inventory cannot show is
  listed as not observable, never as compliant.

A resiliency finding is high severity when the node hosts a tier 1 element, an
element named by a critical-impact risk, or a pattern role whose profile is tier
1; only high findings count as drift for ``--fail-on-drift``.

```
```python
# --- IN FILE: src/ardoq_sync/architecture/drift.py :: RESILIENCY_DRIFT_KIND, SEVERITY_HIGH, SEVERITY_MEDIUM ---
# Why: Only high-severity resiliency findings count toward --fail-on-drift (exit 3).
RESILIENCY_DRIFT_KIND = "resiliency_drift"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
```
```python
# --- IN FILE: src/ardoq_sync/cli_arguments.py :: EXIT_DRIFT ---
# Why: A distinct exit code lets a pipeline tell drift from a failed run (NFR-OPS-09).
EXIT_DRIFT = 3
```

The product diagrams read the same staged trees. Each node is an instance of
one technology product or is context, such as an account, a region or a
cluster, which only places the instances:

```python
# --- IN FILE: src/ardoq_sync/architecture/technology_products.py :: classify_technology_product ---
# Why: A named product keeps a fixed ID across runs, and a shallow tier is context unless the tier is itself the product, so accounts and regions never count as instances.
def classify_technology_product(
    record_or_node: Any, source: Optional[str] = None
) -> Optional[TechnologyProduct]:
    """The product a tree node or raw record is an instance of, or None when it is
    context (an account, region, datacenter or cluster), a person, a finding or a
    declared architecture element. ``source`` defaults to the record's own."""
    record = as_mapping(record_or_node)
    source_system = str(source or record.get("source") or "")
    resource_type = record_type(record)
    lowered = _type_key(resource_type)
    if not source_system or not resource_type or source_system in NON_PRODUCT_SOURCES:
        return None
    if lowered in CONTEXT_TYPES:
        return None
    named = NAMED_PRODUCTS.get((source_system, lowered))
    shallow = record_depth(record) < 2
    if named is not None and shallow and not named.shallow:
        # AWS groups resources by type at depth 1; the group is not an instance.
        return None
    if named is None:
        if shallow or source_system not in OPEN_SOURCES:
            return None
        named = _fallback(source_system, resource_type)
```

Both generators also write a Lucid Standard Import package, `workspace.lucid`
and `products-workspace.lucid`. Its one member is written through a fixed
`ZipInfo`, so the archive is the same bytes on every run and Python version:

```python
# --- IN FILE: src/ardoq_sync/architecture/lucid_import.py :: package ---
# Why: A fixed time, system and attributes keep the clock, host and umask out of the bytes; zipfile replaces a zero external_attr, so the fixed value is non-zero.
def package(document_bytes: bytes) -> bytes:
    """A ``.lucid`` archive holding ``document_bytes`` as its only member."""
    info = zipfile.ZipInfo(DOCUMENT_MEMBER, date_time=ZIP_DATE_TIME)
    info.create_system = ZIP_CREATE_SYSTEM
    info.external_attr = ZIP_EXTERNAL_ATTR
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            info,
            document_bytes,
            compress_type=zipfile.ZIP_DEFLATED,
            compresslevel=ZIP_COMPRESS_LEVEL,
        )
    return buffer.getvalue()
```

```bash
# --- RUN FROM: repository root ---
ardoq-sync --drift --fail-on-drift
python -m ardoq_sync.architecture.diagrams examples/architecture-repository \
  --out examples/architecture-repository/11-diagrams --name "Customer Platform" --check
python -m ardoq_sync.architecture.diagrams --products --inventory <staged-files> \
  --out <out-dir>
```

**Verify:** `pytest tests/test_drift.py tests/test_resiliency_drift.py tests/test_diagrams.py tests/test_product_diagrams.py`.

---

## Module 8: Threat intelligence and the risk-as-code engine

Risks are declared beside the architecture and checked by policy. Threat
intelligence from Google Threat Intelligence and Microsoft Sentinel is
normalised to STIX 2.1 kinds and attached to the components that run the
affected technology ([ADR 0002](adr/0002-threat-intel-in-the-architecture-workspace.md)).

| File | Purpose |
|---|---|
| `src/ardoq_sync/architecture/risk.py` | Risk records and the mitigation policy |
| `src/ardoq_sync/architecture/technology.py` | Technologies, CPEs and CVE lists |
| `src/ardoq_sync/intel/models.py` | Provider-neutral STIX-named records |
| `src/ardoq_sync/intel/gti.py` | Read-only GTI (VirusTotal v3) client with a per-run request budget |
| `src/ardoq_sync/intel/sentinel.py` | Sentinel `ThreatIntelObjects` through the Log Analytics query API ([ADR 0003](adr/0003-read-sentinel-stix-through-log-analytics.md)) |
| `src/ardoq_sync/utils/log_analytics.py` | The one client of the Log Analytics query API, shared with the observed connections of Azure (ADR 0080) |
| `src/ardoq_sync/intel/enricher.py` | Deduplicates providers by CVE or actor name and builds the Threat Intelligence branch |
| `src/ardoq_sync/intel/exposure_check.py` | Offline pull-request check against the latest evidence snapshot |

```python
# --- IN FILE: src/ardoq_sync/architecture/risk.py :: Risk.is_elevated ---
# Why: The mitigation policy applies to high or critical likelihood or impact: such a risk must cite a control or carry an unexpired exception.
    @property
    def is_elevated(self) -> bool:
        return self.likelihood in ELEVATED_LEVELS or self.impact in ELEVATED_LEVELS
```
```python
# --- IN FILE: src/ardoq_sync/intel/gti.py :: GTI_API_BASE_URL, DEFAULT_REQUEST_BUDGET ---
# Why: GTI_REQUEST_BUDGET (1-5000, default 300) caps calls per run; the client stops with RequestBudgetExhausted rather than exceeding it.
GTI_API_BASE_URL = "https://www.virustotal.com/api/v3"
DEFAULT_REQUEST_BUDGET = 300
```
```python
# --- IN FILE: src/ardoq_sync/intel/sentinel.py :: DEFAULT_EXCLUDED_TLP, TLP_RED_MARKING_IDS ---
# Why: TLP:RED is for named recipients only, so it is excluded by TLPLevel and by marking reference, whichever the object carries.
DEFAULT_EXCLUDED_TLP = frozenset({"red"})
TLP_RED_MARKING_IDS = (
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
    "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
)
```
```python
# --- IN FILE: src/ardoq_sync/intel/enricher.py :: merge_identity ---
# Why: Records for the same CVE or named actor from different providers become one node.
def merge_identity(obj: IntelObject) -> str:
    """Records with the same identity from different providers become one Ardoq node."""
    if obj.kind == KIND_VULNERABILITY and obj.cve_id:
        return f"cve:{obj.cve_id}"
    return f"{obj.kind}:{obj.name.strip().lower()}"
```

```bash
# --- RUN FROM: repository root ---
python -m ardoq_sync.intel.exposure_check --help
```

**Verify:** `pytest tests/test_intel_gti.py tests/test_log_analytics.py tests/test_intel_sentinel.py tests/test_intel_enricher.py tests/test_exposure_check.py`.

---

## Module 9: Control-plane REST API, mobile BFF and the CLI

The API is a FastAPI application described by an OpenAPI 3.1 contract in
`docs/api/openapi.yaml` ([ADR 0007](adr/0007-api-control-plane.md)). It holds no
engine credentials: every operation runs as the Databricks sync job
([ADR 0009](adr/0009-run-api-operations-as-a-databricks-job.md)), whose
`max_concurrent_runs = 1` is the lock shared with the schedule.

| File | Purpose |
|---|---|
| `src/ardoq_sync/api/app.py` | Application factory: gateway, middleware, routers, backends |
| `src/ardoq_sync/api/server.py` | `ardoq-sync-api` entry point under uvicorn: arguments first, then settings; a setting refused anywhere in start-up is one error line and exit code 2 |
| `src/ardoq_sync/api/gateway/auth.py` | Entra ID JWT validation through the issuer's JWKS; scopes only from `scp` as a space-separated string and `roles` as a list of strings |
| `src/ardoq_sync/api/core/idempotency.py` | Mandatory `Idempotency-Key` on every unsafe request |
| `src/ardoq_sync/api/core/expiring.py` | Values kept for a few seconds, one load shared by the requests that arrive during it |
| `src/ardoq_sync/api/service/operations.py` | Long-running operations: `202 Accepted` with a job |
| `src/ardoq_sync/api/service/health.py` | `/healthz` liveness and `/readyz` readiness |
| `src/ardoq_sync/api/service/bff.py` | `GET /api/v1/mobile/dashboard`, under 2 KiB, with ETag and `304` |
| `src/ardoq_sync/api/service/ardoq_readiness.py` | `GET /api/v1/ardoq-readiness`: the newest readiness result's checks through `v_evidence_ardoq_readiness`, by use case, with cursor pagination (ADR 0031) |
| `src/ardoq_sync/mcp/ardoq_readiness.py` | The MCP tool `get_ardoq_use_case_readiness`, over the same data source as the route |
| `src/ardoq_sync/main.py` | The `ardoq-sync` CLI: sync, schedule, backup, restore, drift, operations |
| `src/ardoq_sync/migration.py` | Workspace purge and archive, with a standalone HTML ledger |

```python
# --- IN FILE: src/ardoq_sync/api/gateway/auth.py :: jwks_key_resolver ---
# Why: Signing keys come from the tenant's JWKS endpoint with PyJWT's cache, a fetch timeout and a refresh cooldown, so tokens naming unknown key IDs cannot make the service fetch without limit; audience and issuer are checked by JwtVerifier.
def jwks_key_resolver(jwks_url: str) -> JwksKeyResolver:
    """The production key resolver for ``jwks_url``."""
    return JwksKeyResolver(jwks_url)
```
```python
# --- IN FILE: src/ardoq_sync/api/core/idempotency.py :: IDEMPOTENCY_HEADER ---
# Why: Every unsafe request must carry the key; the first request claims it and later ones replay the stored response.
IDEMPOTENCY_HEADER = "Idempotency-Key"
```
```python
# --- IN FILE: src/ardoq_sync/api/service/operations.py :: ENGINE_CONCURRENCY_KEY ---
# Why: Each operation used to lock only its own kind, so a restore and a sync could run together; the shared key is taken in the same step that creates the job.
# Every operation here runs as the same Databricks job and changes the same
# unlocked state file, so each takes this key and only one may be active at a time,
# whatever its kind. The job store takes it in the step that creates the job; a
# check made before that could be passed by two requests at once.
ENGINE_CONCURRENCY_KEY = "engine"
```
```python
# --- IN FILE: src/ardoq_sync/api/service/operations.py :: _refuse_if_engine_busy ---
# Why: The job is the lock: a conflicting request while the sync job has any active run, scheduled or requested, gets 409 instead of racing it.
async def _refuse_if_engine_busy(container: ServiceContainer, conflict_code: str) -> None:
    """409 while the sync job has an active run, scheduled or requested (ADR 0009)."""
    if container.engine is None or not await _has_active_run(container.engine):
        return
    # Only the jobs that are not finished: every job the store keeps was read and
    # validated here to find them.
    active = await container.jobs.active()
    links: Dict[str, str] = {}
    if active:
        links["running_job"] = job_location(max(active, key=lambda j: j.created_at).id)
    raise ApiProblem(
        409,
        conflict_code,
        "A conflicting operation is already running",
        detail="The sync job has an active run; retry after it finishes.",
        links=links or None,
    )
```
```python
# --- IN FILE: src/ardoq_sync/api/service/health.py :: ready ---
# Why: Readiness means this replica can accept writes: its job worker runs and its idempotency store answered in time within the last second. No error detail is returned, and the store is pinged at most once a second, because the probe is public.
@router.get(READY_PATH, include_in_schema=False)
async def ready(request: Request) -> JSONResponse:
    container = container_of(request)
    checks = {
        "jobWorker": container.worker.is_running,
        "idempotencyStore": await _probe(request).ok(container.idempotency.ping),
    }
    failing = sorted(name for name, ok in checks.items() if not ok)
    if failing:
        response = problem_response(
            ApiProblem(503, "not-ready", "Not ready", detail=f"Unavailable: {', '.join(failing)}"),
            request.scope,
        )
        response.headers.update(_NO_STORE)
        return response
    return JSONResponse({"status": "ready", "checks": checks}, headers=_NO_STORE)
```
```python
# --- IN FILE: src/ardoq_sync/migration.py :: MigrationManager.render_ledger ---
# Why: The ledger is a standalone file shown to people, so every interpolated value is HTML-escaped (XSS); it is stored with its archive, which no step removes (ADR 0014).
    def render_ledger(self, workspace_id: str, archive: Dict[str, Any]) -> str:
        """A standalone searchable HTML ledger; every interpolated value is escaped."""
        components = archive.get("components") or ()
        rows = "\n".join(
            "        <tr><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(str(component.get("name", "Unknown"))),
                html.escape(str(component.get("typeId", "Unknown"))),
                html.escape(str(component.get("description", ""))),
            )
            for component in components
            if is_json_object(component)
        )
        return _LEDGER_TEMPLATE.substitute(
            workspace_id=html.escape(str(workspace_id)),
            archived_at=html.escape(str(archive.get("archived_at", "Unknown"))),
            table_rows=rows,
        )
```

```bash
# --- RUN FROM: repository root ---
ardoq-sync --help
ardoq-sync --verify-secrets
ardoq-sync --sources Azure,AWS
ardoq-sync --backup
ardoq-sync-api
```

```python
# --- IN FILE: src/ardoq_sync/architecture/ardoq_judgement.py :: EVIDENCE_CATEGORY, EVIDENCE_SOURCE, READINESS_VIEW ---
# Why: The route and the tool read the signed result through its typed view and the catalogue alone, so neither needs an Ardoq token or the engine. Every check is kept: the workspaces and the reports give about 400 per environment.
# Where a readiness result is kept: the evidence category it is signed under, the
# source it is filed as and the typed view that gives one row per check.
EVIDENCE_CATEGORY = "ardoq_readiness"
EVIDENCE_SOURCE = "Ardoq"
READINESS_VIEW = "v_evidence_ardoq_readiness"
```

**Verify:** `pytest tests/test_api_gateway.py tests/test_api_idempotency.py tests/test_api_operations.py tests/test_api_readiness.py tests/test_api_bff.py tests/test_openapi_contract.py tests/test_main.py tests/test_migration.py tests/test_api_ardoq_readiness.py tests/test_mcp_ardoq_readiness.py`.

---

## Module 10: Infrastructure as code and quality assurance

Terraform provisions what the API needs around the existing AKS cluster,
API Management instance and Databricks workspace
([ADR 0010](adr/0010-provision-with-terraform-on-aks.md)).

| File | Purpose |
|---|---|
| `infra/terraform/kubernetes.tf` | Namespace under the `restricted` Pod Security Standard, workload identity, network policy, deployment |
| `infra/terraform/redis.tf` | Azure Managed Redis: TLS, Entra ID authentication, access keys disabled, private endpoint |
| `infra/terraform/databricks.tf` | The sync job (the lock and the schedule), the API's SQL warehouse and grants |
| `infra/terraform/identity.tf`, `apim.tf`, `apim_api.tf` | The API identity, `SYNC_SCHEDULE_OWNER`, the API Management API |

```hcl
# --- IN FILE: infra/terraform/kubernetes.tf :: resource "kubernetes_namespace_v1" "api" ---
# Why: Restricted Pod Security rejects privileged, root and host-access pods at admission.
resource "kubernetes_namespace_v1" "api" {
  metadata {
    name = var.namespace
    labels = {
      "pod-security.kubernetes.io/enforce" = "restricted"
    }
  }
}
```
```hcl
# --- IN FILE: infra/terraform/kubernetes.tf :: resource "kubernetes_service_account_v1" "api" ---
# Why: Workload identity: the pod gets Entra ID tokens for its managed identity, and no Kubernetes token is mounted.
resource "kubernetes_service_account_v1" "api" {
  metadata {
    name      = local.service_account_name
    namespace = kubernetes_namespace_v1.api.metadata[0].name
    labels    = local.api_labels
    annotations = {
      "azure.workload.identity/client-id" = azurerm_user_assigned_identity.api.client_id
    }
  }
  automount_service_account_token = false
}
```
```hcl
# --- IN FILE: infra/terraform/redis.tf :: resource "azurerm_managed_redis" "api" ---
# Why: Jobs and idempotency records live here; with access keys disabled, only Entra ID identities can connect.
resource "azurerm_managed_redis" "api" {
  name                      = "${local.name}-api"
  location                  = var.location
  resource_group_name       = var.resource_group_name
  sku_name                  = var.redis_sku_name
  high_availability_enabled = var.redis_high_availability
  public_network_access     = "Disabled"
  tags                      = local.tags

  default_database {
    access_keys_authentication_enabled = false
    client_protocol                    = "Encrypted"
  }
}
```
```hcl
# --- IN FILE: infra/terraform/databricks.tf :: resource "databricks_job" "sync" ---
# Why: max_concurrent_runs = 1 makes the job a distributed mutex; queueing makes a racing request wait instead of being dropped.
resource "databricks_job" "sync" {
  name        = local.name
  description = "Runs ardoq-sync: the 00/06/12/18 UTC schedule and operations requested through the control-plane API. Managed by Terraform."

  # The lock shared by the schedule and the API (ADR 0009). The API refuses to
  # start against a job that allows more than one run.
  max_concurrent_runs = 1

  # A request that races a scheduled run waits instead of being skipped.
  queue {
    enabled = true
  }

  schedule {
    quartz_cron_expression = "0 0 0,6,12,18 * * ?"
    timezone_id            = "UTC"
    pause_status           = var.schedule_paused ? "PAUSED" : "UNPAUSED"
  }
```

API Management validates the Entra ID token for every operation except the two
probes, which are operations of their own. The catch-all stops at `/api/`, so no
request matches both and the policy can tell a probe by its operation ID:

```hcl
# --- IN FILE: infra/terraform/apim_api.tf :: resource "azurerm_api_management_api_operation" "probes" ---
# Why: The acceptance check and monitors call /healthz and /readyz without a token; exempting them by operation ID leaves no path a caller could shape to skip validation.
resource "azurerm_api_management_api_operation" "probes" {
  for_each            = toset(["healthz", "readyz"])
  operation_id        = each.value
  api_name            = azurerm_api_management_api.ardoq_sync.name
  api_management_name = var.apim_name
  resource_group_name = var.apim_resource_group_name
  display_name        = "GET /${each.value}"
  method              = "GET"
  url_template        = "/${each.value}"
}
        <choose>
          <when condition="@(context.Operation.Id == &quot;healthz&quot; || context.Operation.Id == &quot;readyz&quot;)">
            <rate-limit-by-key calls="${var.apim_rate_limit_per_minute}" renewal-period="60"
              counter-key="@(&quot;${local.name}-probe-&quot; + context.Request.IpAddress)" />
          </when>
          <otherwise>
            <validate-azure-ad-token tenant-id="${var.tenant_id}" output-token-variable-name="jwt">
```

```bash
# --- RUN FROM: infra/terraform ---
terraform init
terraform plan -out=bootstrap.tfplan
terraform apply bootstrap.tfplan
```

The quality gates in `CONTRIBUTING.md` are the ones CI runs:

```bash
# --- IN FILE: CONTRIBUTING.md :: Quality gates ---
# Why: Every gate is automated in CI and pre-commit before any change merges.
ruff check .                 # lint, including flake8-bandit security rules
ruff format --check src tests scripts   # formatting; run `ruff format` to apply it
mypy                         # strict for src/ardoq_sync and scripts, check_untyped_defs for tests
pyright                      # Pylance's engine, strict across src, tests and scripts
pytest --cov=ardoq_sync      # fails below the coverage floor in pyproject.toml
pre-commit run --all-files   # ruff lint and format, mypy and pyright, file hygiene
```

**Verify:** `pytest tests/test_infra_terraform.py tests/test_control_matrix.py tests/test_non_functional_requirements.py tests/test_ci_workflow.py`, then the full gate:

```bash
# --- RUN FROM: repository root ---
ruff check . && ruff check --select S src scripts
mypy
pyright
pytest --cov=ardoq_sync --cov-fail-under=90
pre-commit run --all-files
```
