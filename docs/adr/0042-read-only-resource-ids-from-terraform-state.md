# 0042. Read only resource IDs from Terraform state, and link managed resources to cloud resources

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

ADR 0041 shows each HCP Terraform workspace and the resources it manages, by
address and type, and reads no state. So nothing says which cloud resource a
managed resource is. An architect asking whether a storage account is managed
by code, and by which workspace, has two inventories and no line between them.

The line is in the workspace's state: the ID the provider gave each resource.
State also holds every other attribute of every resource. On 2026-12-18 the
state of one storage bucket held 30 attributes, and the state of one storage
account held its access keys. A reader that copies attributes unless told
otherwise would carry them into Bronze, the canonical model and Ardoq.

The state is downloaded with the source's token from the HCP Terraform host,
which answers with a redirect to a signed address on an archive host. That
address needs no token.

## Decision

1. Behind `feature.terraform_state_links.enabled`, off by default, the HCP
   Terraform source reads each workspace's current state after its tree is
   read.
2. From a state document only these are read: of each resource its address,
   mode and type, and, for a managed resource whose type starts with `aws_`,
   `azurerm_`, `google_` or `oci_`, the attributes `arn`, `id` and
   `self_link`. `self_link` is kept for Google Cloud only, from `projects/`
   on. Nothing else is looked at. The list of attributes is a constant in
   `src/ardoq_sync/connectors/terraform_state.py`; adding to it is a change to
   this record.
3. What is kept is the provider and those IDs, on the managed resource's node
   (`cloud_provider`, `cloud_resource_ids`), and on the workspace whether its
   state was read (`state_read`). The document is parsed in memory and dropped.
   It is never stored, logged, pushed or copied.
4. The token is sent to the host of the source's base URL only. A state
   download named on another host fails the source before it is requested.
   The redirect is followed once, by hand, to an `https` address that passes
   `validate_url`, with the `Authorization` header left out.
5. A state is read whole or the source fails for the run: a status that is not
   200, an answer that is not a state document, a state larger than 64 MiB,
   modules nested deeper than 32 or more than 200,000 resources. A workspace
   with no state, or none kept as JSON, does not fail the source.
6. A listed resource is matched to its state resource by address as the
   listing writes it: without the word `module` before a module's name. A
   resource listed once and made many times carries every instance's IDs, at
   most 50.
7. With the flag on and `TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE` set, a
   reference of that dedicated numeric type goes from each managed resource to
   the resource a tree pushed this run holds under one of its IDs. The links
   are reconciled per provider workspace and only for providers whose tree was
   pushed, so a provider left out of a run keeps its links.
8. A managed resource no pushed tree holds is not linked and is not counted as
   unresolved. Much of what Terraform manages is no resource an inventory
   lists, and an unresolved declaration would stop stale links being deleted.
9. A Google Cloud resource is found from the inventory's side. The inventory
   knows a resource by its Cloud Asset full name,
   `//<service>.googleapis.com/<path>`, and also by that name without
   `//<service>.googleapis.com/`. Terraform's `id` is that path for most
   types and the bare name for a bucket, whose asset name is
   `//storage.googleapis.com/<bucket>`; one rule covers them with no table of
   types.
10. What a declared source does beyond its listings is a named function in
    `src/ardoq_sync/declared_sources/enrichments.py`, behind a flag of its own,
    run after the tree is whole. A mapping file stays a file of listings.

11. Nothing is left unsaid on either side. A managed resource that names a
    cloud resource carries `cloud_link_status`: `Linked`, with
    `cloud_resource_name`; `Not in inventory`; or `Provider not read this run`
    when the provider's tree was not pushed. A resource of AWS, Azure, Google
    Cloud or OCI carries `managed_by_code`: `Managed by code`, with
    `terraform_workspace` and `terraform_address`; `Not managed by code`; or
    `Unknown` when a workspace that manages resources had no state this run
    could read. With the flag off, or the HCP Terraform tree not read, neither
    is written: an absent field is honest and a wrong one is not.
12. For that the HCP Terraform tree is read before any tree is pushed and
    pushed after the provider trees and before the architecture tree, from
    that one read. Both sets of fields are written before the tree's Bronze
    copy, so the catalogue and the canonical model hold what Ardoq holds.
13. A VMware resource says nothing. The vSphere provider's resources are not
    read from state, and a claim that cannot be checked is not made.
14. The default attribute registry names ten fields: `Terraform_Version`,
    `Terraform_Execution_Mode`, `Terraform_State_Read`,
    `Terraform_Resource_Type`, `Cloud_Provider`, `Cloud_Link_Status` and
    `Cloud_Resource_Name` on HCP Terraform components, and `Managed_By_Code`,
    `Terraform_Workspace` and `Terraform_Address` on the four clouds'
    resources. A key another source writes with another meaning is not named:
    a registry key is global.

## Consequences

- The viewpoint "Infrastructure as Code Coverage" goes from an organisation
  through its projects and workspaces to each managed resource and on to the
  cloud resource it is.
- The report "Managed Resource Coverage" lists every managed resource with
  whether the inventory holds it, and the CTO dashboard charts
  `Cloud_Link_Status` and each cloud's `Managed_By_Code`. A review board can
  list the cloud resources no code manages and the managed resources the
  inventory did not find.
- Until this record the inventory fields of the HCP Terraform source (ADR
  0041) reached the catalogue but not Ardoq: no registry named them.
- A secret in state cannot reach a node: the code that walks a resource reads
  three named attributes and has no path that copies the rest.
- The HCP Terraform tree is held in memory from its early read until its
  push. A failure to read it is recorded once, and its tree is not read a
  second time in the run.
- The whole state is in the engine's memory while it is parsed. The bound on
  its size is the bound on that memory.
- The state reading and the link plans were run on 2026-12-18 against a live
  organisation and the live AWS, Azure and Google Cloud inventories. Three AWS
  and Azure managed resources, one inside a module, each linked to its bucket,
  queue or storage account. All ten Google Cloud resources linked: a bucket,
  a network, a subnetwork, a firewall, a BigQuery dataset, a service
  account, two Pub/Sub topics and two subscriptions, some in a module inside
  a module and some made with `count`. On the first run the bucket, made
  minutes before, was not yet in Google's Asset Inventory; it linked on the
  rerun. Only the three `random_id` resources, which are no cloud resource,
  have no link and carry no status.
- The live runs corrected two assumptions a fake had not shown. The listing
  and the state write a module's address differently. And a bucket's asset
  name is `//storage.googleapis.com/<bucket>`, not a path under
  `projects/_/buckets/`.
- A resource Google's Asset Inventory has not indexed yet says
  `Not in inventory` until a later run.
- Not seen live: an OCI resource, a Terraform Enterprise host, the coverage
  fields on a whole run of the engine, and the links and fields written to an
  Ardoq tenant.
- Drift, module versions against approved ones and workspace dependencies are
  not read.
