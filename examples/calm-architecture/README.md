# Example FINOS CALM bundle

A card-payments platform described in FINOS CALM 1.3, the bundle `ardoq-sync`
reads when `ARCHITECTURE_AS_CODE_MANIFEST_PATH` points at a folder holding
`architectures/`. The contract is described in
[docs/architecture_as_code.md](../../docs/architecture_as_code.md#finos-calm) and
the decision in
[ADR 0029](../../docs/adr/0029-finos-calm-decorators-and-ccc-alignment.md).
Everything here is fictional.

```bash
python -m ardoq_sync.connectors.architecture_as_code examples/calm-architecture
python -m ardoq_sync.architecture.policy_engine --patterns examples/reference-architectures \
  examples/calm-architecture
```

## Layout

| Folder | Holds |
|---|---|
| `architectures/` | `payments.calm.json`, the platform, and `card-network.calm.json`, the external card network it calls; one `unique-id` namespace across both |
| `decorators/` | One decorator per file here (a file may also hold an array of them): `governance-*` (dog-tags, owners, C4 overrides, exposure, a relationship's reference type), `runtime-*` (the Azure resources two nodes are), `security-*` (technologies, a risk, interface settings), `pattern-binding.json` (the `resilient-web-api` pattern) and `observability.json`, a type `ardoq-sync` skips and does not read |
| `controls/` | `pinned-urls.json`, which names the local document standing for each `https` URL a control cites, and the requirement and configuration documents controls name; every file here is decoded, named or not |
| `specs/` | The OpenAPI files the interfaces' `definition-url`s name |
| `08-requirements/`, `09-decisions/`, `10-standards/`, `policies/` | As in a modular repository; requirements and decisions trace to `unique-id`s |
| `11-diagrams/` | Generated C4 views and `flow-card_payment.mmd`, the sequence diagram of the `card-payment` flow |

The architecture files hold CALM's own keys only, so FINOS tooling reads them as
they are. Every URL in them is either a pinned identifier, a FINOS Common Cloud
Controls URI or listed in `controls/pinned-urls.json`; nothing is fetched.

## Diagrams

CI fails when `11-diagrams/` is out of date. Regenerate it after changing the
model, or add `--check` to compare without writing:

```bash
python -m ardoq_sync.architecture.diagrams examples/calm-architecture \
  --out examples/calm-architecture/11-diagrams --name "Payments Platform"
```
