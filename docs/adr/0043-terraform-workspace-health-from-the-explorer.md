# 0043. Read each Terraform workspace's health, module versions and dependencies from HCP Terraform's listings

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

ADR 0041 shows each HCP Terraform workspace with its settings, and ADR 0042
says which cloud resource each managed resource is. Neither says how a
workspace is run. A review board asks three things of infrastructure as code
that neither answers: has what the code made drifted from the code, is the
workspace on the module versions the organisation publishes, and which
workspace's change sets another in motion.

HCP Terraform holds the answers in places a mapping file cannot join to a
workspace: the organisation's explorer listings, the versions its private
registry holds, and each workspace's run triggers and remote state consumers.

On 2026-12-18 a free-plan organisation answered all four. Its explorer gave
every workspace in one listing, with drift fields empty because the plan has
no health assessments; the workspace's own assessment endpoint answered 404.
The explorer named the modules and providers of a workspace only when HCP
Terraform itself had run it.

## Decision

1. Behind `feature.terraform_governance.enabled`, off by default, the HCP
   Terraform source runs a second step after its tree is read
   (`src/ardoq_sync/connectors/terraform_governance.py`). With the flag off it
   makes none of the requests below and writes nothing.
2. For each organisation it reads the private registry's modules and the
   explorer listing of workspaces; for each workspace its inbound run triggers
   and its remote state consumers. Every request is a GET to the source's own
   host through the source's session, with no redirect followed. Nothing is
   written to HCP Terraform and no state is read.
3. Every listing is read page after page, 100 records a page, until HCP
   Terraform names no next page, for at most 200 pages. A status that is not
   200, a network error, an answer that is not a list of records, a next page
   that does not advance or a listing past the bound fails the source: a tree
   is never returned half enriched.
4. A workspace the explorer lists says `Terraform_Drift_Status`: `Drifted`
   when HCP Terraform found drift, `In sync` when it assessed the workspace
   and found none, `Not assessed` when it made no assessment. An absent
   assessment is never read as in sync.
5. The same workspace carries the status and time of its current run, how many
   resources drifted and how many checks failed where HCP Terraform says, and
   the modules and providers its last run used, each with its version.
6. The version a workspace is expected to be on is the newest released version
   the organisation's private registry holds of the module, among versions
   whose status is `ok`. A pre-release never counts. A workspace says
   `Behind latest version` when a module it uses is older, `Current` when it
   uses modules and none is, `No modules` when it has a run and uses none, and
   `Not reported` when HCP Terraform has no run of its own to know them from.
   A public module, and any module the registry does not hold, is listed and
   never judged.
7. Each registry module carries its newest version, the versions in use and
   how many workspaces are behind.
8. A dependency is a connection inside the HCP Terraform tree, sent as a
   `connects` reference: from the source workspace of a run trigger to the
   workspace it triggers, from a workspace to each workspace that may read its
   state, and from a workspace to each registry module it uses. There is no
   new reference type and no new setting. Each workspace also names what
   triggers it and what reads its state.
9. A workspace the explorer does not list yet, which HashiCorp documents as
   possible because the explorer is eventually consistent, carries no health
   field that run; its dependencies are still read.
10. The default attribute registry names thirteen fields, each starting
    `Terraform_`: `Terraform_Drift_Status`, `Terraform_Resources_Drifted`,
    `Terraform_Checks_Failed`, `Terraform_Last_Run_Status`,
    `Terraform_Last_Applied`, `Terraform_Modules`, `Terraform_Providers`,
    `Terraform_Module_Status`, `Terraform_Triggered_By`,
    `Terraform_State_Read_By`, `Terraform_Latest_Version`,
    `Terraform_Versions_In_Use` and `Terraform_Workspaces_Behind`. The prefix
    keeps them apart from the architecture's own drift status.

## Consequences

- The report "Terraform Workspace Health" lists each workspace with its drift,
  its module status and its last run, and each registry module with its newest
  version and how many workspaces are behind.
- The viewpoint "Terraform Workspace Dependencies" goes from a project through
  its workspaces to the workspaces and registry modules each depends on.
- The CTO dashboard charts `Terraform_Drift_Status` and
  `Terraform_Module_Status`, and two broadcasts tell an owner when a workspace
  drifts or falls behind a module.
- With the flag on, the source makes two requests for each organisation and
  two for each workspace beyond its listings.
- A host without the explorer fails the source while the flag is on. The flag
  is separate from the state links' so that such a host keeps its inventory
  and its links.
- The reading was run on 2026-12-18 against a live organisation of five
  workspaces. A private registry module published at 1.0.0 and 1.1.0 and a
  workspace HCP Terraform ran on 1.0.0 gave `Behind latest version` on the
  workspace and, on the module, latest 1.1.0, in use 1.0.0 and one workspace
  behind. A public module beside it was listed and not judged. A run trigger
  and a remote state consumer each joined the two workspaces they name. The
  three workspaces run on a developer's machine said `Not reported`. Two reads
  gave equal nodes, the token was on no node, and with the flag off nothing
  was requested or written.
- Not seen live: `Drifted` and `In sync`, because the free plan makes no
  health assessment and every workspace said `Not assessed`; both are
  unit-tested. Also not seen: a Terraform Enterprise host, a listing of more
  than one page, and the fields and references written to an Ardoq tenant.
- Terraform version currency against a policy, run history, policy check
  results and cost estimates are not read.
