# Contributing

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
pre-commit install
```

Python 3.12 is the minimum supported version; CI runs 3.12, 3.13 and 3.14.

All CI workflows (`push`, `pull_request` and `workflow_dispatch`) run on
ephemeral GitHub-hosted `ubuntu-latest` runners across Python 3.12, 3.13 and
3.14, so CI never executes on a persistent machine (ADR 0004, ADR 0025). Every action in
`.github/workflows/` is pinned to a commit SHA with its version tag in a comment;
update an action by changing the SHA. With the `INTEL_SNAPSHOT_PATH` repository
variable set, a manifest that names an exploited vulnerability fails the build.

## Quality gates

Each of these must pass before a change merges. CI runs the same checks on
every push and pull request.

```bash
ruff check .                 # lint, including flake8-bandit security rules
ruff format --check src tests scripts   # formatting; run `ruff format` to apply it
mypy                         # strict for src/ardoq_sync and scripts, check_untyped_defs for tests
pyright                      # Pylance's engine, strict across src, tests and scripts
pytest --cov=ardoq_sync      # fails below the coverage floor in pyproject.toml
python -m ardoq_sync.doc_tables --check   # the generated tables say what the code says
pre-commit run --all-files   # ruff lint and format, mypy and pyright, file hygiene
```

The floor is 90%. CI also builds the wheel, installs it into virtual environments
of its own, with and without the `api` extra, and runs each console script from
outside the checkout, so a command that only works from the source tree fails
the build.

Tests that need a live Ardoq instance (`tests/test_contract_ardoq.py`) or a Lucid
account (`tests/test_contract_lucid.py`) are skipped by default. See
[docs/testing.md](docs/testing.md) for how to run the contract tests.

## Logging

Follow the existing pattern; reviewers will ask for it.

- One logger per class: `self._log = logging.getLogger(f"{__name__}.ClassName")`.
  Module-level functions use `logger = logging.getLogger(__name__)`.
- A collaborator its owner hands a logger logs through that one, never the
  module's. Nothing logs through the root logger: no `logging.error(...)`,
  `logging.getLogger().error(...)` or `logging.root`.
- %-style arguments, not f-strings: `self._log.info("Fetched %d hosts.", count)`.
- Pass any value from outside the process through `sanitize_for_log` first,
  including caught exceptions: `self._log.error("Fetch failed: %s", sanitize_for_log(e))`.
- Security-relevant or destructive actions emit an audit event from an
  `AuditLogger("ClassName")` created once in `__init__`, or once at module level
  (`_audit = AuditLogger("name")`) for module functions, with a dotted lowercase
  event name such as `migration.purge.start`.
- Keep log text ASCII; a test enforces ASCII across source, tests and scripts.
- `tests/test_logging_conventions.py` enforces logger naming, the root logger left alone, %-style messages,
  sanitised exceptions and audit event names across `src/` and `scripts/`.

## Architecture input

Keep to these design rules when you add an architecture format or a key:

- Every object has a closed key list: an unknown key fails validation.
- A FINOS CALM document or bundle stays plain CALM. Anything ardoq-sync adds
  (dog-tags, runtime bindings, technologies, risks, pattern bindings, policy
  exceptions) goes in an `ardoq-sync/*` decorator that names the CALM
  `unique-id`s it applies to.
- Nothing is fetched while a model is read. A CALM URI resolves to an
  identifier pinned in the code, an entry of the bundle's pinned-URL file in
  `controls/`, or a file inside the bundle; symlinks are refused.
- CALM controls and FINOS Common Cloud Controls map through the static
  catalogue in the code; policies stay plain values, and Rego is never run.
- AI governance declarations go in the optional `ardoq-sync/ai-governance`
  decorator, whose `data` has a closed key list (AI system, model product,
  risk tier, approval status, guardrails, human-in-the-loop, dataset links and
  MCP servers) and passes the same validator as every other source.
- FINOS AI Governance Framework (AIGF) identifiers map through a second static
  catalogue in the code, pinned to one AIGF release. An AIGF `requirement-url`
  or `config-url` resolves offline like any other CALM URI, and the AIGF
  identifiers a model declares and a rule evaluated go on the signed evidence.

Additional rules for ServiceNow AI Control Tower and the MCP server:

- The CSDM 5.0 AI classes of ServiceNow AI Control Tower are mapped through
  `TYPE_REGISTRY` and `ATTRIBUTE_REGISTRY`, never by a workspace type ID in the
  code, and their tables are read whole by keyset pagination: a truncated,
  redirected or malformed page fails the ServiceNow source for the run and
  deletes nothing.
- The MCP server's AI governance tools are read-only and stay on the API's
  side of the trust boundary: no import of the sync, an Ardoq client, the API
  Management settings source or a connector.

Rules for Ardoq use-case enablement:

- The built-in default registries may map every node type and source attribute
  of the 17 synced workspaces by name, so a published registry stays a compact
  override within the 4,096-character limit of a named value. A published
  entry wins. A default attribute is sent only where the workspace's context
  shows the field as writable on the component's type (ADR 0024), and the
  survey answer fields are never written.
- Readiness checks, discovery and blueprint generation call only documented
  Ardoq REST API v2 read endpoints (workspaces, workspace context, models and
  reports), each confirmed in `tests/test_contract_ardoq.py`. Never call an
  undocumented v2 write endpoint, or a deprecated v1 one, for a workspace,
  custom field, survey, broadcast, viewpoint or dashboard.
- What the Ardoq API cannot create is delivered as a deterministic setup
  blueprint that holds no secret, and checked by a readiness audit whose
  signed `ardoq_readiness` evidence goes to Unity Catalog. The API and the MCP
  server read that evidence and never call Ardoq.

Rules for ServiceNow hardware asset management,
software asset management and vulnerability response (ADR 0032):

- Their classes (Hardware Product Model, Hardware Asset, Software Entitlement
  and SaaS Subscription) and the vulnerability response rollup attributes map
  only through the registries and their built-in defaults. They never write a
  survey answer field, and vulnerability response never creates a
  Vulnerability component: the threat-intelligence enrichment owns that type
 .
- The `vr_*` attributes are held to the `intel.read` scope like
  `exploitation_state`: without it a caller gets neither their values nor
  their provenance, and cannot filter by them. Raw scanner output and software
  licence keys never enter Ardoq, a Gold view or a data quality exception
  summary.
- The three table groups sit behind `feature.servicenow_ham.enabled`,
  `feature.servicenow_sam.enabled` and `feature.servicenow_vr.enabled`, each
  off by default. With a flag off the ServiceNow requests and the tree are
  unchanged. Every enabled table is read whole by `sys_id` keyset pagination
  with redirects refused; a failed page fails the ServiceNow source and
  deletes nothing. A readiness check for one of the three applies only where
  its flag is on.

Rules for active workload placement and
rotation attestation across cloud regions, datacenters, availability zones and
ESXi hosts (ADR 0033):

- The placement and rotation attributes (`active_state`, `hosting_site`,
  `hosting_unit`, `active_sites`, `active_hosts`, `last_rotation_at`,
  `rotation_compliance_status` and `days_since_last_rotation`) map only
  through the attribute registry and its built-in defaults. They never write
  a survey answer field, so `DR_Plan_Verified` stays a human answer, and they
  never change a resource's identifier or the depth of its tree. A schema v2
  element or a CALM `ardoq-sync/governance` decorator may declare a closed,
  plain-value `rotation` block; the CALM architecture file stays plain FINOS
  CALM.
- The `workload-rotation` policy rule is evaluated offline from plain values
  and tier maps keyed `tier1`, `tier2` and `tier3`, never integer keys and
  never Rego. It leaves `nfr-resiliency` and the resiliency profile alone,
  and its waivers are time-boxed `policyExceptions` that need a
  `Policy change:` line.
- Active placement comes only from responses the sync already fetched: no
  extra call per resource, and no following a URL found in a payload. A
  source that gives no power or replica state yields `UNKNOWN`, never
  `ACTIVE`. `site_rotation` evidence is written once, mode `0400`, signed
  only with `CANONICAL_EVIDENCE_SIGNING_KEY`, and holds identifiers,
  timestamps and soak metrics, never a payload or a credential. The API and
  the MCP server read the rotation views under `sync.read` and hold no
  signing key.
- The whole feature sits behind `feature.site_rotation_attestation.enabled`,
  off by default; with it off the blueprint, the readiness checks and drift
  detection are unchanged. The placement and rotation ledgers are append-only
  and keep rows for `CANONICAL_ROTATION_RETENTION_DAYS` (default 2,555,
  minimum 365), apart from the 35-day and 400-day windows.

The bootstrap's three Ardoq commands live in `scripts/_bootstrap_blueprint.py`
and `scripts/_bootstrap_readiness.py`, listed with the other bootstrap modules
under mypy's strict flags in `pyproject.toml`. They are the only bootstrap
modules that import from `ardoq_sync`, and only the standard-library catalogue
modules (`tests/test_bootstrap_platform.py`); `bootstrap_platform.py` imports
them inside the command that runs them, so the rest of the script still runs
before the package is installed.

## API changes

The contract in `docs/api/openapi.yaml` changes first, in the same pull request
as the code. `tests/test_openapi_contract.py` enforces the rules in
[docs/api/README.md](docs/api/README.md):

- Paths are plural nouns under `/api/v1/`; actions are resources you create.
- Every collection takes `limit`, `sort`, `fields` and `field[op]=` filters,
  with cursor pagination for large or busy collections and offset otherwise.
- Every unsafe method requires `Idempotency-Key`; there is no opt-out.
- Long-running work returns `202` with `Location` pointing at a job.
- Errors are `application/problem+json` with a stable `code`.
- Changes inside v1 are additive only. Anything on the v2 list in the API
  guide needs `/api/v2/`.

Set `x-implementation-status: implemented` on an operation in the same change
that adds its route.

## Workflow

1. Branch from `main`. Name the branch after the change, e.g.
   `fix/catalog-newline` or `feat/oci-connector`.
2. Keep each commit to one logical change. Write the subject in the imperative,
   under about 70 characters, and use the body to say why.
3. Add or update tests with every behaviour change.
4. Add a line under `## Unreleased` in [CHANGELOG.md](CHANGELOG.md) for anything
   a user or operator would notice.
5. If the change touches an architecture manifest, any file in an
   architecture repository or any file in a FINOS CALM bundle, cite the
   affected risk IDs in the pull-request description, or add a line starting
   `No risk impact:` with the reason; if it changes `policies/`,
   `policyExceptions` in `06-security/`, or a CALM decorator that declares or
   removes `policyExceptions`, also include a `Policy change:` reason. CI
   enforces this, along with the policy gates; see Runbook 13 for failures.
6. Record significant design decisions as an ADR in [docs/adr](docs/adr/README.md),
   and update the [control mapping matrix](docs/control_mapping_matrix.md) when a
   control changes.
7. Open a pull request into `main` and merge only with passing CI. Branch
   protection is not available on this plan
   ([ADR 0005](docs/adr/0005-unprotected-main-branch.md)), so this is by
   convention.

## Dependencies

`pyproject.toml` is the source of truth. `requirements.txt`,
`requirements-connectors.txt` and `requirements-api.txt` mirror its core
dependencies, connector extras and `api` extra for installs that need a
requirements file, and `tests/test_packaging.py` fails if they drift. Change all
of them in the same commit. The `dev` extra repeats the `api` extra's packages so
the API tests and both type checkers run from one install.

## Releases

1. Move the `## Unreleased` entries under a new version heading in the changelog.
2. Bump `version` in `pyproject.toml`.
3. Merge, then tag the merge commit and publish a GitHub release. Save the
   version's changelog section to a file and use it as the release notes:

   ```bash
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   gh release create vX.Y.Z --title vX.Y.Z --notes-file release-notes.md
   ```
