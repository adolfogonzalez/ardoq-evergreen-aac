# 0053. Read VMware platform properties from vCenter's Virtual Infrastructure JSON API

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The VMware source reads vCenter's REST inventory API (ADR 0039 added the
capabilities that API returns). Six properties an infrastructure or security
review asks of a vSphere estate are not in that API: a virtual machine's secure
boot, virtual TPM and encryption, and a host's maintenance mode, version and
use of vSAN. vCenter holds them in its Virtual Infrastructure API, which
vCenter 8.0 Update 1 and later serve as JSON over HTTPS under `/sdk/vim25` and
which takes the session of the REST API.

ADR 0042 says of each AWS, Azure, Google Cloud and OCI resource whether
infrastructure as code manages it. It says nothing of a VMware resource,
because no state of the `vsphere` provider was read and a virtual machine was
not known by the ID that state carries.

No vCenter is available to run against. Every name below was read on
2026-12-18 from VMware's published documentation, from the type definitions of
its `pyvmomi` package and its `vmware-vcenter` bindings, and from the `vsphere`
provider's documentation and public source. Neither package is installed or imported.

## Decision

Behind `feature.vmware_platform_properties.enabled`, off by default, the VMware
source asks vCenter's property collector for named properties of the objects
its inventory already listed.

- **One API, one session.** Requests are `POST` to
  `/sdk/vim25/8.0.1.0/PropertyCollector/propertyCollector/RetrievePropertiesEx`
  and `ContinueRetrievePropertiesEx` on the vCenter the source reads, through
  the source's own session. The path names the first release that serves the
  API, which later vCenters answer under too. No setting and no dependency is
  added.
- **Named objects, named properties.** A request names up to 100 virtual
  machines or hosts by the IDs the inventory returned, and four properties of
  each: `config.firmware`, `config.bootOptions.efiSecureBootEnabled`,
  `summary.config.tpmPresent` and `config.keyId` of a virtual machine;
  `runtime.inMaintenanceMode`, `summary.config.product.version`,
  `summary.config.product.build` and `config.vsanHostConfig.enabled` of a host.
  Nothing is discovered through this API, and an answer is followed through at
  most 20 parts.
- **An enrichment never fails the source.** The first request that cannot be
  sent, answers a status of 400 or more, or cannot be read ends the reading
  with one warning. What was read is kept and the rest says `Not reported`.
  The inventory keeps its own rules: it still fails the source when it cannot
  be read whole.
- **Not read is not off.** vCenter answers for a virtual machine it cannot
  reach (orphaned, inaccessible, or encrypted with its key unavailable) and for
  a disconnected host without their configuration, and every optional property
  is then left out. So a virtual machine's unset secure boot, TPM or key reads
  as `Disabled`, `Absent` or `Not encrypted` only when the same answer returned
  its firmware, which shows the configuration came back; a host says vSAN
  `Disabled` only when the setting came back as off, and a cluster only when
  every host of it did. A property vCenter names as one it could not return, a
  value of another type, and an object it did not answer for are `Not
  reported`.
- **No answer can cost the inventory.** The reader keeps of each property a
  truth or a text in its documented type and names anything else as unread; a
  name that is not a text is not looked up. Nothing vCenter sends can raise
  from the reading or from the stamping.
- **Encryption is a fact.** A virtual machine with a key is `Encrypted`. The
  key's identifier is not kept.
- **Old is behind the newest read.** A host says `Behind newest in estate`
  when a host of the same run has a newer version, or the same version in a
  newer build, and `Newest in estate` only when every host's version and build
  were read, the build as a number: after a reading that stopped part way a
  newer one may be there. The sync holds no list of VMware releases.
- **vSAN costs no request.** A host says it from its own property, a cluster
  when a host of it does, and a datastore, when its type was read, from the type the inventory API
  already returns.
- **Only virtual machines are tied to code.** With this flag and
  `feature.terraform_state_links.enabled` both on, the state reading of ADR
  0042 also takes managed `vsphere_virtual_machine` resources, named by exact
  type. The provider's `id` of a virtual machine is its BIOS UUID, which a
  machine keeps whichever vCenter holds it, and which a clone made with it kept
  shares with its original; the REST detail already holds it
  and it is kept only with both flags on. With either off no `vsphere` resource
  is read from state and nothing is said.
- **A machine is matched by its BIOS UUID and by nothing else.** Of such a
  resource only an `id` written as a UUID is read from state; vCenter's own ID
  of a machine and its instance UUID match nothing; and the BIOS UUID is no key
  by which a binding or a configuration item finds a machine. A machine whose
  BIOS UUID was not read says `Not reported`, not `Not managed by code`.
- **The coverage has fields of its own.** A virtual machine says it in
  `VMware_Managed_By_Code`, `VMware_Terraform_Workspace` and
  `VMware_Terraform_Address`, with the values the clouds' fields take. The
  clouds' fields are not put on the VMware workspace: that would ask a tenant
  with the state links on for three more fields there with this feature off.
- **Hosts, clusters and datastores say nothing.** The provider knows them by
  vCenter's own ID, such as `domain-c8`, which is unique within one vCenter
  only. State is read for every workspace and does not say which vCenter a
  workspace manages, so another vCenter's `domain-c8` would mark this one's as
  managed and link to it. Their IDs are not read from state, and they carry
  neither `Managed by code` nor `Not managed by code`. A match scoped to one
  vCenter is left to a later decision.
- **No other `vsphere` resource is read.** The provider uses the licence key
  itself as the `id` of `vsphere_license`. Reading by prefix, as for the
  clouds, would copy licence keys onto nodes.

The twelve fields reach Ardoq through the default attribute registry, with a
report and a viewpoint named "VMware Platform Security", four dashboard charts
and two broadcasts. They are the sync's fields only while the flag is on: off,
it neither writes them nor empties a field of the same name a workspace keeps
by hand, and the readiness check wants neither the fields nor the report. The
flag switches them on as the product `vmware`, the way ADR 0033 switches on
placement and rotation. With the product off the blueprint holds no field,
report, viewpoint, broadcast or chart of it and equals the blueprint built
without this decision, so nothing of it is bootstrapped into a tenant.

## Consequences

- An estate of 1,000 virtual machines and 50 hosts costs 11 more requests.
- A vCenter older than 8.0 Update 1, or an account without the privilege,
  yields the inventory of the flag off with `Not reported` on every field, and
  a warning in the log.
- "Behind newest in estate" says nothing of an estate whose every host is
  equally old; the version itself is on each host for a stricter rule in Ardoq.
- vSAN's health and capacity, host hardware, lifecycle images and key
  providers are not read.
- None of this has been run against a live vCenter. That the REST session is
  taken on `/sdk/vim25`, the exact writing of a value of any type, that a
  machine's firmware always comes back with its configuration, and that the
  `id` of a `vsphere_virtual_machine` in state equals the BIOS UUID the REST
  API returns are unverified; the reader takes a value written bare or beside
  its type name, a machine without its firmware says `Not reported`, and an ID
  that does not match leaves a machine `Not managed by code`. Unverified too:
  that the property collector's ID is `propertyCollector` and the session
  header is taken under `/sdk/vim25/8.0.1.0`; whether an unset property is left
  out or named in the missing set; that `config.keyId` is not withheld from an
  account without the cryptographic privileges, which would make an encrypted
  machine say `Not encrypted`; and that `config.vsanHostConfig.enabled` comes
  back as an explicit false.
- With both flags on, VMware virtual machines gain the three coverage fields
  and `bios_uuid`, and a workspace's managed vSphere virtual machines appear as
  managed resources of the `vmware` provider. With this flag off a run with the
  state links on reads, writes and pushes what it did before.
- The CTO's chart of resources managed by code shows VMware beside the clouds
  from a field of another name.
- A virtual machine cloned with its BIOS UUID kept is, to state, the machine it
  was cloned from: both say `Managed by code`, and the link goes to the first
  read.
- Where two workspaces' states name one BIOS UUID, the machine names the first
  read.

## Note, 2026-12-20

ADR 0064 adds a second reading of the VMware source, Azure Migrate's
discovery. This record stands as written. Three of its fields, a machine's
firmware and a host's maintenance mode and version, can also be said by that
discovery; they remain this record's, and the discovery writes one only where
this reading left none or said `Not reported`. A virtual machine's node is
keyed by its instance UUID from ADR 0064 on; the BIOS UUID still ties a
machine to infrastructure as code as decided here.
