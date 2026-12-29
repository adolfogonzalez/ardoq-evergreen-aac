# Where Each Data Element Lives

The ServiceNow CMDB is the system of record for most of what the model carries;
the connectors enrich it and confirm it (ADR 0045). This page says, for every
data element, which CMDB table and field holds it and which connectors also read
it. It is the answer to "where would I find that in the CMDB?".

The page is not written by hand. It is the map in
`src/ardoq_sync/cmdb_first/data_elements.json`, which
`src/ardoq_sync/cmdb_first/elements.py` reads and checks and
`src/ardoq_sync/cmdb_first/page.py` writes out, and `tests/test_cmdb_first.py`
fails when this page is not what the map gives. To change where an element
lives, edit the map, then run
`python -m ardoq_sync.cmdb_first.page docs/cmdb_data_elements.md`.

The map describes 85 data elements: 41 at home in the CMDB, 27 that only a connector reads, and 17 the sync works out from what it read.

## How to read the table

| Column | Meaning |
| --- | --- |
| Data element | What an architect calls it |
| At home in | `CMDB`: a CMDB table is its system of record. `Connector only`: no CMDB table holds it. `Worked out by the sync`: computed each run from what was read |
| CMDB table and field | Where a base instance holds it, as `table.field`. A field named on `cmdb_ci` is on every class that extends it |
| Columns an instance adds | Columns that are not in a base instance; an instance that wants the element adds them |
| Enriched by | The connectors that also read the element, and so show what the CMDB lacks or where it differs |

## The map

| Data element | At home in | CMDB table and field | Columns an instance adds | Enriched by |
| --- | --- | --- | --- | --- |
| ServiceNow record ID | CMDB | `cmdb_ci.sys_id` | - | - |
| Business application | CMDB | `cmdb_ci_business_app.name`, `cmdb_ci_business_app.number`, `cmdb_ci_business_app.short_description` | - | - |
| Application a resource belongs to | CMDB | `cmdb_ci_business_app.number`, `cmdb_key_value.value` | `cmdb_ci.u_dog_tag` | AWS, Azure, GCP, OCI, VMware, Ansible, Kubernetes, GitHub, TerraformCloud, ArchitectureAsCode |
| Technology product a record is standardized on | CMDB | `cmdb_software_product_model.model_number` | - | ArchitectureAsCode, GitHub |
| CSDM class and domain | CMDB | `cmdb_ci.sys_class_name` | - | - |
| Life cycle stage and status | CMDB | `cmdb_ci.life_cycle_stage`, `cmdb_ci.life_cycle_stage_status`, `cmdb_ci.install_status` | - | - |
| Owner | CMDB | `cmdb_ci_business_app.it_application_owner`, `cmdb_ci.owned_by`, `cmdb_ci.managed_by` | - | AWS, Azure, GCP, OCI, VMware, Ansible |
| Support group | CMDB | `cmdb_ci.support_group` | - | AWS, Azure, GCP, OCI, VMware, Ansible |
| Architecture type | CMDB | `cmdb_ci_business_app.architecture_type` | - | - |
| Business unit and department | CMDB | `cmdb_ci_business_app.business_unit`, `cmdb_ci_business_app.department` | - | - |
| Application criticality | CMDB | `cmdb_ci_business_app.business_criticality` | - | ArchitectureAsCode |
| Data sensitivity | CMDB | `cmdb_ci_business_app.data_classification` | - | Collibra |
| Environment | CMDB | `cmdb_ci.environment` | - | AWS, Azure, GCP, OCI, VMware, Ansible |
| Location and site | CMDB | `cmdb_ci.location` | - | AWS, Azure, GCP, OCI, VMware, Ansible, Kubernetes |
| Operational status | CMDB | `cmdb_ci.operational_status` | - | - |
| Discovery | CMDB | `cmdb_ci.last_discovered`, `cmdb_ci.discovery_source` | - | - |
| Server, virtual machine and host | CMDB | `cmdb_ci_server.name`, `cmdb_ci_vm_instance.name`, `cmdb_ci_esx_server.name` | - | AWS, Azure, GCP, OCI, VMware, Ansible |
| Database | CMDB | `cmdb_ci_db_instance.name` | - | AWS, Azure, GCP, OCI |
| Host name and address | CMDB | `cmdb_ci.fqdn`, `cmdb_ci.ip_address` | - | Ansible, VMware |
| Serial number | CMDB | `cmdb_ci.serial_number`, `alm_hardware.serial_number` | - | Ansible |
| Cloud resource identity | CMDB | `cmdb_ci_vm_instance.object_id`, `cmdb_ci_vm_instance.vm_inst_id`, `cmdb_ci.correlation_id` | - | AWS, Azure, GCP, OCI, VMware, ArchitectureAsCode, TerraformCloud |
| Relationships between records | CMDB | `cmdb_rel_ci.parent`, `cmdb_rel_ci.child`, `cmdb_rel_ci.type` | - | AWS, Azure, GCP, OCI, VMware, Kubernetes, ArchitectureAsCode |
| Vendor, version and edition | CMDB | `cmdb_software_product_model.manufacturer`, `cmdb_software_product_model.version`, `cmdb_software_product_model.edition` | `cmdb_software_product_model.u_cpe` | ArchitectureAsCode, ProductReference |
| End of life and support | CMDB | `cmdb_software_product_model.end_of_life_date`, `cmdb_hardware_model_lifecycle.sys_id` | `cmdb_software_product_model.end_of_support_date` | - |
| Cost centre | CMDB | `cmdb_ci.cost_center` | - | AWS, Azure, GCP, OCI, VMware, Ansible |
| TBM taxonomy | CMDB | - | `cmdb_ci_business_app.u_tbm_cost_pool`, `cmdb_ci_business_app.u_tbm_tower`, `cmdb_ci_business_app.u_tbm_sub_tower`, `cmdb_ci_business_app.u_tbm_service_category` | - |
| TBM cost | CMDB | - | `u_tbm_cost.u_actual_cost`, `u_tbm_cost.u_budget_cost` | AWS, Azure, GCP, OCI, Databricks |
| Hardware asset | CMDB | `alm_hardware.asset_tag`, `alm_hardware.install_status`, `alm_hardware.substatus`, `alm_hardware.warranty_expiration`, `ast_contract.ends`, `cmdb_hardware_product_model.model_number` | - | - |
| Installed software | CMDB | `cmdb_sam_sw_install.installed_on`, `cmdb_sam_sw_install.norm_product` | - | - |
| Software licences | CMDB | `alm_license.asset_tag`, `alm_license.license_metric`, `alm_license.cost`, `alm_license.purchase_date`, `alm_license.rights`, `samp_product_result.true_up_cost`, `samp_sw_reclamation_candidate.potential_savings`, `samp_sw_subscription.sys_id` | - | - |
| Open vulnerabilities | CMDB | `sn_vul_vulnerable_item.cmdb_ci`, `sn_vul_vulnerable_item.risk_score`, `sn_vul_vulnerable_item.state`, `sn_vul_vulnerable_item.ttr_status` | - | - |
| Where it is active | CMDB | `cmdb_ci.operational_status`, `cmdb_ci.location`, `cmdb_ci_rack.name` | - | AWS, Azure, GCP, OCI, VMware, Kubernetes, IBM_ACE, Ansible |
| AI governance | CMDB | `alm_ai_system_digital_asset.sys_id` | - | AWS, Azure, GCP, OCI, ArchitectureAsCode |
| Technology classification | CMDB | `cmdb_software_product_model.name`, `cmdb_software_product_model.product` | - | ArchitectureAsCode, ProductReference |
| Architecture model | Connector only | - | - | ArchitectureAsCode |
| Risk register | Connector only | - | - | ArchitectureAsCode |
| Threat model | Connector only | - | - | IriusRisk, IriusRiskLibrary |
| Repository security | Connector only | - | - | GitHub |
| Interface protocol | Connector only | - | - | IBM_ACE, IBM_B2BI |
| AI declarations | Connector only | - | - | ArchitectureAsCode |
| VMware platform security | Connector only | - | - | VMware |
| VMware guest inventory | Connector only | - | - | VMware |
| VMware guest software and workloads | Connector only | - | - | VMware |
| VMware server dependencies | Connector only | - | - | VMware |
| Infrastructure as code | Connector only | - | - | TerraformCloud |
| Kubernetes cluster footing | Connector only | - | - | Kubernetes |
| OpenShift cluster | Connector only | - | - | Kubernetes |
| Red Hat OpenShift Service on AWS cluster | Connector only | - | - | Kubernetes |
| OpenShift project | Connector only | - | - | Kubernetes |
| OpenShift route | Connector only | - | - | Kubernetes |
| OpenShift installed operator | Connector only | - | - | Kubernetes |
| Azure Red Hat OpenShift cluster | Connector only | - | - | Azure |
| Cloud security findings | Connector only | - | - | AWS, Azure, GCP, OCI |
| Threat intelligence | Worked out by the sync | - | - | - |
| Data quality | Worked out by the sync | - | - | - |
| Posture | Worked out by the sync | - | - | - |
| Site rotation | Worked out by the sync | - | - | - |
| Product reference | Worked out by the sync | - | - | - |
| CMDB coverage | Worked out by the sync | - | - | - |
| Business capability | CMDB | `cmdb_ci_business_capability.correlation_id`, `cmdb_ci_business_capability.parent`, `cmdb_ci_business_capability.short_description` | `cmdb_ci_business_capability.u_delivery_model`, `cmdb_ci_business_capability.u_executing_entities` | - |
| Value stream | CMDB | - | `u_cmdb_ci_value_stream.correlation_id`, `u_cmdb_ci_value_stream.u_trigger_event`, `u_cmdb_ci_value_stream.u_value_delivered`, `u_cmdb_ci_value_stream.u_client_segment`, `u_cmdb_ci_value_stream.u_stream_type` | - |
| Value stream stage | CMDB | - | `u_cmdb_ci_value_stream_stage.correlation_id`, `u_cmdb_ci_value_stream_stage.u_value_stream`, `u_cmdb_ci_value_stream_stage.u_sequence`, `u_cmdb_ci_value_stream_stage.u_execution_type`, `u_cmdb_ci_value_stream_stage.u_participating_entities` | - |
| Business architecture counts | Worked out by the sync | - | - | - |
| Kubernetes cloud links | Worked out by the sync | - | - | - |
| Application identity and access | Connector only | - | - | EntraID, AwsIam, GCPIdentity, OCIIdentity |
| AWS identity and access | Connector only | - | - | AwsIam, AWS |
| Google Cloud service account | Connector only | - | - | GCPIdentity, GCP |
| Oracle Cloud identity and access | Connector only | - | - | OCIIdentity |
| Design and running consistency | Connector only | - | - | Lucidchart |
| Network exposure | Worked out by the sync | - | - | - |
| Architecture scorecard | Worked out by the sync | - | - | - |
| Architecture scorecard finding | Worked out by the sync | - | - | - |
| Data store governance | Worked out by the sync | - | - | - |
| Lakehouse lineage | Worked out by the sync | - | - | - |
| Application sourcing | CMDB | `cmdb_ci_business_app.application_type` | - | - |
| Normalised vendor and product names | CMDB | `cmdb_ci_business_app.manufacturer`, `cmdb_software_product_model.manufacturer` | `cmdb_ci_business_app.u_normalised_vendor_name`, `cmdb_ci_business_app.u_normalised_product_name`, `cmdb_ci_business_app.u_name_match_status`, `cmdb_ci_business_app.u_entrio_id` | Entrio |
| Discovered software titles | CMDB | `cmdb_sam_sw_discovery_model.publisher`, `cmdb_sam_sw_discovery_model.display_name`, `cmdb_sam_sw_discovery_model.version`, `cmdb_sam_sw_discovery_model.status`, `cmdb_sam_sw_discovery_model.norm_publisher`, `cmdb_sam_sw_discovery_model.norm_product` | - | Entrio |
| Version lifecycle dates from Entrio | Connector only | - | - | Entrio |
| Vendor profile | Connector only | - | - | Entrio |
| Vendor concentration | Worked out by the sync | - | - | - |
| Cloud network model | Worked out by the sync | - | - | - |
| Messaging service internals | Connector only | - | - | AWS, Azure, GCP, OCI |
| Architecture decision | CMDB | `sn_apm_architectural_artifact.state`, `sn_apm_architectural_artifact.architectural_category`, `sn_apm_architectural_artifact.approved_version`, `sn_apm_architectural_version.version`, `sn_apm_architectural_version.state` | - | - |
| Messaging flows | Worked out by the sync | - | - | - |
| Merged record | Worked out by the sync | - | - | - |

## What each element is

- **ServiceNow record ID:** The sys_id every other record of the instance names it by.
- **Business application:** The application an estate is organised by, and its APM number.
- **Application a resource belongs to:** The dog-tag: the APM number of the application a record supports.
- **Technology product a record is standardized on:** The dog-tag of a technology product: its TRMP number.
- **CSDM class and domain:** What kind of record it is in the Common Service Data Model.
- **Life cycle stage and status:** Where the record is in its life, from design to retirement.
- **Owner:** The person accountable for the record.
- **Support group:** The team that is called when it breaks.
- **Architecture type:** The application's architecture style.
- **Business unit and department:** The part of the organisation the application serves.
- **Application criticality:** How much the business depends on the application.
- **Data sensitivity:** The highest classification of data the application holds.
- **Environment:** Whether it is production, test or development.
- **Location and site:** The site, or the cloud region, it runs in.
- **Operational status:** Whether the record is in use.
- **Discovery:** When and by what the record was last discovered.
- **Server, virtual machine and host:** The machine itself and the name it is known by.
- **Database:** A database instance.
- **Host name and address:** The machine's fully qualified name and IP address.
- **Serial number:** The serial number of the hardware.
- **Cloud resource identity:** The identifier the cloud or vCenter knows the resource by; the record and the discovered resource are matched on it.
- **Relationships between records:** What runs on, depends on, contains or realizes what.
- **Vendor, version and edition:** A technology product's maker, version and edition.
- **End of life and support:** When the vendor stops selling and supporting a product.
- **Cost centre:** The cost centre that pays for it.
- **TBM taxonomy:** Where the record sits in the Technology Business Management taxonomy.
- **TBM cost:** Actual and budgeted cost by fiscal period, from the cost table SERVICENOW_TBM_COST_TABLE names.
- **Hardware asset:** The asset record of a machine: its tag, state, warranty, lease and model.
- **Installed software:** What is installed on a machine, and how much of it is past its end of life.
- **Software licences:** Entitlements, compliance, true-up cost and reclaimable licences.
- **Open vulnerabilities:** The vulnerable items open against a record, their risk and their remediation targets.
- **Where it is active:** Whether a record is active, and the site and rack or host it is active at.
- **AI governance:** An AI system's risk tier, approval, model family and hosting, from AI Control Tower.
- **Technology classification:** The approved technology a record uses, and that technology's standing.
- **Architecture model:** The declared architecture: C4 level, pattern, technologies, non-functional requirements and policy findings.
- **Risk register:** A declared risk: its category, likelihood, impact, owner, controls and exceptions.
- **Threat model:** A threat model's threats and countermeasures.
- **Repository security:** Open dependency alerts of a repository.
- **Interface protocol:** The protocol an integration flow or partner exchange uses.
- **AI declarations:** What an architecture declares of an AI system's guardrails and oversight.
- **VMware platform security:** What vCenter says of a virtual machine's secure boot, virtual TPM and encryption and of a host's maintenance mode, version and vSAN, and whether code manages a virtual machine.
- **VMware guest inventory:** What Azure Migrate's discovery says of a virtual machine's guest: which reading found it, its vCenter, operating system and support, addresses, disks and adapters.
- **VMware guest software and workloads:** What Azure Migrate's discovery finds on a virtual machine: how much software, the server products among it, and the SQL Server instances, databases and web applications.
- **VMware server dependencies:** What Azure Migrate's dependency analysis says of a virtual machine: whether it was reported, how many machines it calls and how many call it, the ports and processes, the addresses outside the estate on either side, and the day they were read when a run could not read them and shows the last read.
- **Infrastructure as code:** What HCP Terraform manages, and whether code manages a cloud resource.
- **Kubernetes cluster footing:** What a Kubernetes cluster says of what it runs on, from its node listing: its version and flavour, node pools, kubelet versions, operating system images, architectures, instance types and cloud provider (ADR 0052).
- **OpenShift cluster:** What an OpenShift cluster says of itself beyond the Kubernetes API: its version, channel and available updates, its platform and topologies, which cluster operators are degraded or unavailable, its machine sets and machine config pools, the registries its images may come from, and the managed service this run's cloud inventory shows it to be (ADR 0063). A field says Not reported where the cluster does not serve the API or the reader may not read it.
- **Red Hat OpenShift Service on AWS cluster:** What Red Hat's cluster manager holds of a Red Hat OpenShift Service on AWS cluster, and whether it lists the cluster at all: its version and the versions it can move to, its state, region and AWS account, whether its control plane is hosted, how its API server and ingresses listen, its pools and how many reasons limit its support (ADR 0063).
- **OpenShift project:** What a project adds to the namespace it is: the name it is shown by and its requester, which is the user name of the person who asked for it and so a person's name (ADR 0063).
- **OpenShift route:** How an OpenShift route exposes a service: its host, path, TLS termination, what it does with insecure traffic, the services it targets and whether its routers admitted it, read from the table the server prints so that no key is ever sent (ADR 0063).
- **OpenShift installed operator:** An operator Operator Lifecycle Manager installed: its package, channel, catalogue source, approval, the cluster service version installed with its version and phase, and the state of its subscription (ADR 0063).
- **Azure Red Hat OpenShift cluster:** What Azure Resource Graph holds of an Azure Red Hat OpenShift cluster, with or without hosted control planes: its version and provisioning state, who can reach its API server and its ingress, its master and worker machines, a hosted cluster's from its node pools, and its network (ADR 0063).
- **Cloud security findings:** What a cloud's own security service found wrong with a resource, and each open critical or high finding. The status says Reported, Partly reported (an AWS region read has no hub, so the counts are those of the regions read), Service not enabled (the cloud answered that the service is not enabled or not permitted) or Not reported (the service did not answer the run).
- **Threat intelligence:** What threat intelligence providers say of a vulnerability or an actor.
- **Data quality:** The sync's score of how complete a record is.
- **Posture:** The sync's reading of a run: drift, dog-tag, AI governance, life cycle and exposure postures.
- **Site rotation:** When an application last changed site and whether that meets its policy.
- **Product reference:** The reference architecture built from every product instance read.
- **CMDB coverage:** Whether a record is in the CMDB and discovered, and what the two say differently.
- **Business capability:** What the business does: a capability's number, its parent and how it is delivered (ADR 0046). The columns are the defaults of SERVICENOW_BA_COLUMNS.
- **Value stream:** How value reaches a client or a regulator: a stream's number, what starts it and what it delivers (ADR 0046). The table is the default of SERVICENOW_BA_VALUE_STREAM_TABLE.
- **Value stream stage:** One step of a value stream: its number, its stream, its place in the order and who carries it out (ADR 0046). The table is the default of SERVICENOW_BA_STAGE_TABLE.
- **Business architecture counts:** What the sync counts from the capabilities, streams and stages it read: a capability's level, its applications, stages and streams, and the stages and capabilities of a stream or stage.
- **Kubernetes cloud links:** Whether the cloud inventory of the same run holds the instances a Kubernetes cluster's nodes are and confirms the managed cluster they belong to (Linked, Partly linked, Linked on the nodes' word, Not confirmed, Found, no reference type, Not in inventory or Provider not read this run), on how many of its nodes, and the confirmed managed cluster's name (ADR 0052).
- **Application identity and access:** What Microsoft Entra ID says of an application's identity: who owns it, when its credentials lapse, what it may do, whether a Conditional Access policy covers it and when it last signed in (ADR 0047). The identity_ fields mean the same for every identity source: AWS IAM writes them for a role and a user, all but identity_enabled, which IAM has no fact for (ADR 0054). Google Cloud IAM writes them for a service account and its keys (ADR 0055). An Oracle Cloud user, group, dynamic group or policy carries the same fields wherever the meaning is the same (ADR 0056).
- **AWS identity and access:** What only AWS IAM says of a role, a user and the root user: who may assume a role and which workloads run as it, whether this run's AWS inventory holds resources that run as it and whose applications they are, whether a user signs in to the console with MFA and how many of its credentials lie unused; and, on an AWS function, cluster or instance, the role or instance profile it runs as, or Not reported where that was not read (ADR 0054).
- **Google Cloud service account:** What only Google Cloud says of a service account: the account each resource runs as, a cluster's workload identity pool, whether a default account still holds Editor or Owner, whether everyone may act as it (it says nothing of another role everyone may hold on its policy), the age, algorithm and origin of its user-managed keys, who may act as it, whom it may act as, what runs as it and whether it is linked to those resources (ADR 0055).
- **Oracle Cloud identity and access:** What Oracle Cloud says of a tenancy's users, groups, dynamic groups and policies beyond the fields every identity source writes: a console user's second factor, how old a user's credentials are, a group's members, the resources a dynamic group's matching rule admits, whether the group is linked to them in the OCI workspace and which applications they belong to, and where a policy is attached (ADR 0056).
- **Design and running consistency:** What an architect's C4 design in Lucidchart says of a shape (its kind, its technology, the lines that leave it, the resource it is bound to and what does not follow the conventions), and how the sync compares it with what runs: each design element's running status, and each difference between the designs and the running sources (ADR 0065). Written to the design workspace only.
- **Network exposure:** Whether the internet reaches a cloud resource, through what and on which ports, as the sync works it out from the cloud inventories, with the worst answer for the resource's application and the business criticality that application's CMDB record states in the same run (ADR 0049).
- **Architecture scorecard:** An application's scores against the Well-Architected pillars and the cyber resiliency objectives, worked out from the fields its resources carry (ADR 0050).
- **Architecture scorecard finding:** A scoring rule an application fails: the rule, how many resources fail it and what to change (ADR 0050).
- **Data store governance:** What the sync says of a data store from its tags and its place: its kind, classification, owner, region and jurisdiction, where it keeps a copy of itself, and what its holder counts of its stores (ADR 0051).
- **Lakehouse lineage:** Whether table lineage was read for a lakehouse schema, and the schemas it reads from and feeds (ADR 0051).
- **Application sourcing:** Whether the organisation built an application itself: In-House where its application type says Homegrown, otherwise what the type says, and Not reported where it says nothing (ADR 0059).
- **Normalised vendor and product names:** The vendor and product names Entrio, or an operator override, gives a business application or a technology product in place of the ones typed into the CMDB, how the match stands (Matched, No match, Sent, Not sent, Stale or Not reported), why, who gave it, when, what the answer was before it changed, how many of Entrio's entries the name matched, whether an override and Entrio name the same vendor, Entrio's identifier of the vendor, whether the CMDB has taken the corrected names (None, Pending, Written, Refused or Not held), why it has not, and for how many runs a correction has waited (ADR 0059). The custom columns are the ones an instance adds to hold the corrected names.
- **Discovered software titles:** The software Software Asset Management's discovery found, one record for each publisher and product, with how many discovery models and versions stand behind it, whether SAM has normalised it and the names SAM gave it. The names are normalised as a product's are; the CMDB takes no correction for them, because SAM owns its own normalisation (ADR 0059).
- **Version lifecycle dates from Entrio:** The release, end-of-support and end-of-life dates Entrio states for a version of a product, the domain it files the product under and its note on the version. A date ServiceNow states is never replaced: Entrio's fills an empty one and the source field says so, and where both state a date the comparison says whether they agree (ADR 0059). An instance that adds a field for Entrio's dates takes them with the corrected names.
- **Vendor profile:** What Entrio publishes of a vendor: where its headquarters are, its website, what it sells, how the organisation engages it, its categories and taxonomy, how its products are hosted and on which public clouds, and its newest event; and, for a product Entrio lists under that vendor, the product's own hosting, clouds, categories and taxonomy (ADR 0059).
- **Vendor concentration:** How many business applications, technology products and discovered software titles each vendor supplies, counted by the normalised name where there is one (ADR 0059).
- **Cloud network model:** Where a cloud resource sits in its network and what the network is, in one vocabulary for Azure, AWS, Google Cloud and OCI: networks and subnets with their address ranges, route tables and where the default route leads, peerings and whether they cross environments, gateways, rule sets by rule count, load balancers, private endpoints and DNS zones, as the sync works it out from the cloud inventories, with what was not read (ADR 0060).
- **Messaging service internals:** What a cloud's control plane says of a messaging or streaming resource: what it is and of which service, its tier, capacity, partitions and retention, its zone redundancy, network access, Kafka surface, version, encryption and sign-in modes, the names and rights of its access rules, its geo-recovery pairing, its schema type, how a consumer is delivered to and whether a dead-letter target is set, and whether it was read. Metadata only: never a message, a key, a connection string or a schema's definition (ADR 0062).
- **Architecture decision:** A decision of ServiceNow Enterprise Architecture: the version that stands, a newer one beside it, and the address that opens it (ADR 0084).
- **Messaging flows:** What the sync works out from one cloud's tree of messaging resources: what holds each, what it takes from, where it sends and where failed messages go, by name; how many consumers the control plane names for a channel; and what needs attention first (ADR 0062).
- **Merged record:** Which sources a component stands for, when the records several of them hold of one thing share it, and which of them supplied each value of the merged record (ADR 0086).

## What the sync does with the map

With `feature.cmdb_first.enabled` on, a configuration item and the resource
discovered for it are set side by side, on the elements whose entry in the map
has an `enrich` rule:

| Element | The item's field | Where the discovered resource holds it, first found wins | Compared as | A difference is reported | Offered to the side that holds none |
| --- | --- | --- | --- | --- | --- |
| Application a resource belongs to | `dog_tag_apm` | `dog_tag_apm` | text | Yes | Yes |
| Owner | `owner_email` | `owner_email`, `tags.Owner`, `tags.owner`, `tags.owner_email`, `labels.owner`, `labels.owner_email` | email | Yes | Yes |
| Support group | `support_group` | `support_group`, `tags.SupportGroup`, `tags.support_group`, `tags.support-group`, `labels.support_group`, `labels.support-group` | text | Yes | Yes |
| Environment | `environment` | `environment`, `tags.Environment`, `tags.environment`, `tags.Env`, `tags.env`, `labels.environment`, `labels.env` | text | Yes | Yes |
| Location and site | `location` | `location`, `region`, `runtime_region`, `datacenter_name` | text | No | Yes |
| Server, virtual machine and host | `name` | `name` | host | Yes | No |
| Host name and address | `fqdn` | `fqdn` | host | Yes | Yes |
| Serial number | `serial_number` | `serial_number` | serial | Yes | Yes |
| Cost centre | `cost_center` | `cost_center`, `tags.CostCenter`, `tags.CostCentre`, `tags.cost_center`, `tags.cost-center`, `tags.costcenter`, `labels.cost_center`, `labels.cost-center`, `labels.costcenter` | text | Yes | Yes |

Nothing either side was read with is changed. Where the item holds no value
and the resource does, the resource's value is listed in `CMDB_Enriched_Fields`
on the item, with the source it came from; where the resource holds none and
the item does, the item's value is listed in `CMDB_Supplied_Fields` on the
resource. Neither is written into the field itself: a tag the CMDB knows is
not a tag the resource carries. Where both hold a value and they differ, both
keep their own and the difference is listed in `CMDB_Differences`.

Two values are the same when they are equal without regard to case, or when
the map lists them together under `same`. A host name is the same as its first
label written without the domain; a mail address is the same with or without a
display name around it; a serial number a hypervisor or a firmware made up is
no value. A list or a mapping where one value is expected is neither compared
nor taken as blank.

Words the map says mean the same:

- Environment: `live`, `prd`, `prod`, `production`
- Environment: `qa`, `test`, `testing`, `tst`, `uat`
- Environment: `dev`, `develop`, `development`
- Environment: `pre-production`, `preprod`, `stage`, `staging`, `stg`

Words that stand for no value, wherever they are read: `-`, `--`, `?`, `default string`, `n/a`, `na`, `nil`, `none`, `not applicable`, `not available`, `not set`, `not specified`, `null`, `tbd`, `to be determined`, `to be filled by o.e.m.`, `unassigned`, `unknown`.

Every configuration item that should be discovered, and every discovered
resource, then carries `CMDB_Status`:

| On | `CMDB_Status` | Meaning |
| --- | --- | --- |
| Both | `In CMDB` | The item names the resource and this run discovered it |
| Both | `More than one match` | An identifier is claimed by two configuration items, or carried by two resources of one source: it names neither, and nothing is compared |
| A configuration item | `CMDB only, not discovered` | Every source it names was read whole this run, and none holds the resource |
| A configuration item | `Source not read this run` | A source it names was not read whole this run |
| A configuration item | `No identifier to match` | It is of a class Discovery fills, and holds no identifier a resource could be found by |
| A discovered resource | `Not in CMDB` | No configuration item names it |

A run that reads no whole ServiceNow tree compares nothing, and Ardoq keeps the
values it held.

The verification of the map against a live instance is recorded in
`docs/testing.md`.
