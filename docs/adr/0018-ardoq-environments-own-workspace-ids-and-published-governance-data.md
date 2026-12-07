# 0018. Let each Ardoq environment use its own workspace IDs, and publish the governance data Ardoq dashboards need

- **Status:** Accepted
- **Date:** 2026-11-22

## Context

Operating multiple Ardoq environments and stakeholder dashboards
left five things the platform did not supply.

- **Workspace IDs.** Each source has one workspace ID, sent to every Ardoq
  environment. Production, UAT, QA and development are separate Ardoq
  organisations, and an organisation generates its own workspace IDs, so a
  secondary environment could not hold the trees unless its IDs happened to equal
  production's.
- **Technology catalogue.** The `10-standards/` catalogue gated pull requests
  (`approved-technology`) but never reached Ardoq, so a technology radar there had
  no statuses, and the catalogue kept no owner.
- **Data sensitivity.** The canonical model ranks Collibra first for
  `data_sensitivity`, but the Collibra connector read no classification, so
  sensitivity came only from architecture manifests.
- **Survey answers and risk bands.** Nothing stopped `ATTRIBUTE_REGISTRY` from
  mapping a source attribute onto a field an Ardoq survey asks people to fill in,
  which every run would then overwrite. The inherent risk band read only `high`
  and `medium`, not the tiers and classifications those surveys and most
  catalogues use.
- **NFRs and policy findings.** An element's declared `nfr` and its policy
  findings drove CI and evidence, but could not be shown on the element in
  Ardoq.

## Decision

- **Configured IDs inside, each environment's own at its boundary.** The sync
  keeps working with the configured workspace IDs: in sync state, backups, the
  API, Unity Catalog and the links between sources. For each workspace setting
  that is set and each configured priority, `<setting>_<priority>` (for example
  `ARDOQ_WORKSPACE_ID_3`) gives the ID that environment knows the workspace by,
  and that environment's `ArdoqClient` resolves the configured ID in every
  request: metamodel and collection reads, batch operations (resolved on copies,
  as environments push one list concurrently), trees, links, purges and
  deletions. An override must be a valid ID, one workspace has one ID per
  environment, two workspaces never share one, and an override is never another
  configured workspace's ID, so resolving twice gives the same ID and a
  conflicting configuration stops the run before any push. A workspace listed
  from an environment is filed under its configured ID, so backups, restores and
  API backups find one chain. The bootstrap writes the overrides from
  `ardoq.environments.<name>.workspaces`, applies the same rules, and checks each
  environment under its own IDs.
- **The catalogue is architecture content.** Like the risk register and the
  implemented patterns, the catalogue is published from the repository with the
  architecture tree, without a feature flag of its own: a `Technology Catalogue`
  root and one `Technology Standard` per entry, carrying `technology_status`,
  `technology_cpe`, `technology_replacement` and `technology_owner` (empty when
  unset, so a removed value is cleared). An entry may name an `owner`. Each element
  references the standards its technologies are, resolved as the
  `approved-technology` rule resolves them (by CPE product, then by name, in one
  shared function), and carries `technology_catalog_status`, the worst of
  approved, uncatalogued, deprecated and prohibited. Identity resolution never
  matches catalogue records, as it never matches risks or patterns.
- **Collibra classification is read, and fails closed.**
  `COLLIBRA_SENSITIVITY_ATTRIBUTE_TYPE_IDS` names the attribute types (UUIDs)
  that hold sensitivity; the connector reads them from `/rest/2.0/attributes` by
  type, sorted by ID so offset pages are stable, and a page that fails fails the
  source as every other Collibra read does. Each table and system gets its most
  sensitive value as `Data_Sensitivity` and `data_sensitivity`, and a system takes
  the most sensitive of its own and its tables'. Without configured types nothing
  is read.
- **People own survey answers.** `Business_Criticality`, `Data_Classification`,
  `DR_Plan_Verified` and `Architecture_Notes` are never published, whatever the
  registry maps, with one warning per batch. The inherent risk band also reads
  tier 1 and restricted as high and tier 2 and confidential as medium, as whole
  words that no prefix negates.
- **Governance facts are registry sources.** An element's own `nfr_tier`,
  `nfr_rto_minutes`, `nfr_rpo_minutes` and `nfr_multi_zone`, and, once its
  policies were evaluated, `policy_violation_count` and `policy_violations` (its
  unwaived findings, 0 and empty when it has none), are offered to
  `ATTRIBUTE_REGISTRY` like `c4_level`, behind any extra field of the same name.

## Consequences

- An organisation that sets no override sees no change: every environment uses
  the configured IDs, as before.
- A workspace ID that is not one of the thirteen workspace settings (an ID given
  on the command line, or only in the API's workspace lists) is sent unchanged to
  every environment.
- Only settings that are set are read per environment, so an override for a
  source without a workspace of its own is not read at run time; the bootstrap
  refuses it, and that source follows the default workspace's override.
- The architecture workspace gains catalogue components and references to them;
  their types map through `TYPE_REGISTRY` like any other node
  (`ArchitectureAsCode_Technology Catalogue_0`,
  `ArchitectureAsCode_Technology Standard_1`). Strict JSON and YAML catalogue rows
  accept `owner`, and the published schema follows.
- Components carrying tier or classification values may change risk band on the
  first run after the upgrade: that is the intended correction.
- The canonical model receives Collibra sensitivity where it is configured, and
  ranks it first, as it already declared.
