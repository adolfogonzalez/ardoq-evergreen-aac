# Example architecture repository

A modular C4 architecture repository that `ardoq-sync` reads when
`ARCHITECTURE_AS_CODE_MANIFEST_PATH` points at a directory. The layout and file
contracts are described in
[docs/architecture_as_code.md](../../docs/architecture_as_code.md#modular-repository).

```bash
python -m ardoq_sync.connectors.architecture_as_code examples/architecture-repository
```

## JSON or YAML

Declaration files may be JSON or YAML (`.yaml`, `.yml`), and are validated the
same way. YAML is read as JSON would be: no anchors, aliases, tags or duplicate
keys, and `yes`, `no` or a bare date stay strings. A YAML file may leave
`schemaVersion` out. Every object's keys are closed, so a misspelt key fails
naming the file and the keys allowed. A container in YAML:

```yaml
# yaml-language-server: $schema=../.schema/architecture-v2.schema.json
elements:
  - id: customer-api
    name: Customer API
    type: API
    parentId: customer-platform
    technologies:
      - {name: Java, version: "21"}
```

[`.schema/architecture-v2.schema.json`](.schema/architecture-v2.schema.json) is
the JSON Schema of these files; with the comment above, or the editor's
`yaml.schemas` or `json.schemas` setting, an editor flags unknown keys as they
are typed.

## Diagrams

The C4 views in `11-diagrams/` are generated from the model, and CI fails when
they are out of date. Regenerate them after changing an element, or add
`--check` to compare without writing:

```bash
python -m ardoq_sync.architecture.diagrams examples/architecture-repository \
  --out examples/architecture-repository/11-diagrams --name "Customer Platform"
```

Technology-product diagrams are drawn from the sync's staged inventory, the
`<source>_tree_raw.json` and `<source>_raw.json` files under `DBFS_BASE_PATH`.
Given this repository as well, each element's relationships, repositories and
threat-model components are rolled up to the products it runs on:

```bash
python -m ardoq_sync.architecture.diagrams examples/architecture-repository \
  --products --inventory <staged-files> --out /tmp/product-diagrams
```

Both write Mermaid views (`.mmd`) and a Structurizr DSL workspace: for products,
`c4-products-landscape.mmd`, one `c4-products-container-<vendor>.mmd` per
vendor, one `c4-product-<product>.mmd` per product and `products-workspace.dsl`.
See [docs/architecture_as_code.md](../../docs/architecture_as_code.md) and
Runbook 21 in [docs/ardoq_sync_runbooks.md](../../docs/ardoq_sync_runbooks.md).
