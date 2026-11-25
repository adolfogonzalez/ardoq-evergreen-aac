# Reference Architectures

A reference pattern library: one pattern per `<id>.json` file or `<id>/pattern.json`
folder, `{"schemaVersion": 2, "pattern": {...}}`, loaded by
`ardoq_sync.architecture.patterns.load_pattern_library`. The contract is in
[docs/architecture_as_code.md](../../docs/architecture_as_code.md#reference-patterns).

| File | Pattern | Implemented by |
|---|---|---|
| `three-tier-web.json` | Web front end, application tier and one managed PostgreSQL database, with a tier 1 multi-zone, encrypted baseline | `customer-platform` in [architecture-repository](../architecture-repository/01-context/customer-platform.json) |
| `regulated-web/pattern.json` | Extends `three-tier-web`: the same roles and relationships with a 30-minute RTO, 5-minute RPO and 35 days of backups | Not implemented in the example; shows inheritance |
| `resilient-web-api/pattern.json` | Envoy or NGINX gateway, FastAPI services, a Redis cache and a PostgreSQL database; tier 1, multi-zone, encrypted, 30 days of backups, RTO 30 and RPO 5 minutes | `customer-api` in [architecture-repository](../architecture-repository/02-containers/customer-platform.json) |
| `governed-rag-agent/pattern.json` | An AI agent, one or more model endpoints and guardrails, one or more knowledge bases and a vector store; tier 1, multi-zone, encrypted and monitored, with 30 days of backups and a 15-minute RPO for the knowledge and its vectors. A solution that implements it declares `aiGovernance` on its AI elements, which the `ai-governance` policy rule checks against the FINOS AIGF mitigations (ADR 0030); neither example repository declares it | Not implemented in the example; a fictional blueprint for governed AI |

Check a model against the library:

```bash
python -m ardoq_sync.architecture.policy_engine \
  --patterns examples/reference-architectures examples/architecture-repository
```

The example repository's `pattern-compliance` policy requires tier 1 systems
to implement a pattern. This library lives outside that repository, so it is
passed with `--patterns`, and on the sync runtime through the
`REFERENCE_PATTERNS_PATH` named value. A repository that holds its own library
can name it in the policy instead, as `patternsDir`: a path relative to the
repository's root that must stay inside it.
