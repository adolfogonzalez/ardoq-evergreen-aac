# 0017. Accept strict YAML architecture files and enrich Ardoq with C4 and runtime data

- **Status:** Accepted
- **Date:** 2026-11-21

## Context

Developers author the C4 model in the central modular architecture repository;
the Architecture Review Board and engineering teams read the result in Ardoq.
Two gaps sat between the two.

Authoring: declaration files had to be JSON, because the project had no YAML
dependency. Teams that write YAML everywhere else hand-wrote JSON for the model,
and nothing in their editor told them a key was misspelt. The loader checked
most nested objects against a closed key list, but not a component's own keys or
a relationship's: a `parentID` for `parentId` was silently ignored and the element
became a root.

Publishing: Ardoq received each element under one type per source and depth,
without its C4 level or declared technologies, and the inventory connectors'
nodes without the technology product the product diagrams already classify them
as. A deployment or infrastructure node's `runtime` binding reached drift and the
canonical model, but not Ardoq: nothing linked the node to the cloud or VMware
component it is, or carried that component's product and region onto it.

## Decision

- **YAML, held to JSON.** `.yaml` and `.yml` files are accepted wherever JSON
  files are, in every repository folder and as a single-file manifest, and read
  by `architecture/yaml_loader.py`. It produces only JSON's values: anchors,
  aliases, every explicit tag, duplicate and non-string keys and extra documents
  are refused, and YAML 1.1's implicit booleans, dates, sexagesimal and prefixed
  numbers stay strings, so `expires: 2026-12-31` is the string the date check
  expects and `multiZone: yes` fails as a non-boolean. A modular YAML file may
  leave `schemaVersion` out, which means 2; JSON files and single-file manifests
  keep stating it. One declaration file in two formats is refused.
- **Closed at every level.** Components, relationships and manifest top levels
  now have closed key lists, in JSON and YAML alike, completing what the nested
  objects already had. The same contract is published as a JSON Schema
  (Draft 2020-12, `examples/architecture-repository/.schema/architecture-v2.schema.json`,
  seeded by the bootstrap) with `additionalProperties: false` on every object, so
  editors flag an unknown key as it is typed; a test holds it to the loader's lists.
- **C4 in Ardoq.** `TYPE_REGISTRY` is tried as `<source>_<type>_<depth>`, then for
  a C4 element `<source>_<c4Level>_<depth>` and `<source>_<c4Level>`, then
  `<source>_<depth>`, so a workspace can give each level its own component type
  without changing an existing key's meaning. `c4_level` and the sorted declared
  `technologies` become `ATTRIBUTE_REGISTRY` sources, behind any extra field of
  the same name. The provenance line is unchanged.
- **Technology products and runtime hydration.** Each pushed node that
  classifies as a technology product carries `technology_product`,
  `technology_product_id`, `technology_category` and `technology_vendor`. The
  architecture tree is pushed after the cloud and VMware trees, and each
  runtime-bound node carries its `runtime_provider` and `runtime_resource_id`
  and, when this run discovered the resource, its name, region and product.
  Fields an element declares are never replaced. Bronze and the canonical model
  keep the records as read; only what is pushed is enriched.
- **Runtime links.** With `feature.architecture_runtime_links.enabled` and a
  dedicated numeric `ARCHITECTURE_RUNTIME_REFERENCE_TYPE`, each sync reconciles a
  reference from every runtime-bound node to the component it is, per target
  workspace, for the providers whose tree it pushed and only to their
  components. A binding whose resource the tree lacks blocks stale deletion in
  that workspace, as unresolved declarations do for the other link kinds.

## Consequences

- PyYAML becomes a core dependency, read only through the strict loader; its
  typeshed stubs join the development tools for strict typing.
- A JSON manifest or repository whose components or relationships carry keys
  outside the contract now fails, naming the file, the element and the keys
  allowed. Such keys were ignored before, so the fix is to remove or correct
  them; extra attributes belong in `fields`.
- YAML files already kept in `06-security/` or `policies/` as threat models or
  other policy languages are now read as declarations and fail unless they are
  declaration files; such files need another extension or another folder.
- The runtime reference type is an API Management named value written by the
  bootstrap's ARM template, like the other link types, not a Terraform
  variable: Terraform does not own named values whose values the operator
  supplies, and two owners would contend for one.
- Component types and fields stay registry-driven: an organisation
  that maps no C4 key or attribute sees no change in Ardoq.
