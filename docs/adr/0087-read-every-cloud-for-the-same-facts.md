# 0087. Read every cloud for the same facts

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

An architect asks the same questions of an application whichever cloud it runs
in. Five of the answers were given for some clouds and not for others:

| Question | Missing for |
| :--- | :--- |
| What was a workload seen to call (ADR 0080) | Google Cloud, Oracle Cloud |
| Which managed cluster is a Kubernetes cluster (ADR 0052) | Oracle Cloud |
| Is a database, a bucket or a disk resilient (`resiliency_evidence.py`) | Oracle Cloud |
| Which of the discovered resources are AI services (ADR 0030) | Oracle Cloud |
| Whose is the host name that was called (ADR 0083) | Oracle Cloud |

Each gap was written down with its reason, and each reason was that nobody had
looked further. The vendors' interfaces hold all five.

## Decision

A fact the platform reads of one cloud is read of all four. One that a cloud
does not state is `Not reported` there, with the reason in the documents, and is
never left out in silence. `tests/test_source_descriptors.py` holds the tables
that name clouds to the list of clouds.

No flag is added. Each fact is read behind the flag it already had.

### One contract for connections, unchanged

The two readers fill the `ObservedReading` of ADR 0080 and no view changes: the
rules name two more sources. What was the AWS reader's alone is now shared:

- `data_flows/port_rule.py`: which end called, judged by the ports, with the
  limits of 1024, 512 and 32768 and the two checks that find a service on a high
  port. Neither new log says who opened a connection.
- `data_flows/interface_logs.py`: which instance held an address through the
  window, for a log that names a network interface and no instance. AWS and
  Oracle Cloud give such a log.
- `data_flows/log_names.py`: the form of each name an operator gives.

What ADR 0080 decides of a caller's own record, a public address, an address
that moved, a cut, a refusal and a window holds for both.

### Google Cloud: VPC Flow Logs through BigQuery

A log bucket upgraded to Observability Analytics can be linked to a BigQuery
dataset, and then answers SQL. `GCP_FLOW_LOG_DATASETS` names the datasets. One
aggregating query is run for each, with the window as a parameter and the
dataset as a field of the request, so nothing an operator writes is in its text.

- A record names the instance at each end by project, zone and name. That is its
  resource name, so an end is tied without asking which address was whose.
- A record written with its metadata left out names no instance and is said.
- A flow a firewall dropped is no connection.
- An instance the log holds, with more than one network interface, says `Partly
  read`: a log is switched on by subnet and no record says which interface it
  leaves out. One no log holds says `Not reported` or `Not read` as any other.
- A record may name no instance at the called end: a peered network and a load
  balancer do. An address that an interface or an alias range of an instance in
  the inventory holds is then marked and not looked up, as ADR 0080 decides.
- The query may scan 200 GiB. BigQuery refuses a query that would scan more
  before it runs, at no cost, and the instances then say so.

Cloud Logging's own interface returns records and no totals. Reading a day of
flow records to add them up here is what ADR 0080 forbids. A dataset filled by a
log sink has another schema and is not read.

### Oracle Cloud: VCN flow logs through Logging Search

`OCI_FLOW_LOGS` names the logs, each as compartment, log group and log. The
search language takes the name inside its text, so each part has to be an OCID
and nothing else before the settings load. It has no conditional expression, so
five searches of a log give what one query gives elsewhere: calls from the
private ranges with the caller, calls from outside them without it, replies,
what the ports do not decide, and what was refused or left out.

- A record names the network interface. The Compute and Networking interfaces
  say which instance holds it and which addresses it has. Where an interface that is
  attached is in a subnet the reader does not see, nothing of that region is tied
  and every instance says `Not read` with that reason: the address it holds could
  be taken for no one's.
- The service cuts a long answer without saying so. It is asked for one total
  more than is kept, which shows a cut.
- One search may go back 14 days. A longer window is read as 14 and said to be
  14.

### Oracle Kubernetes Engine

A node of the cluster read live names its instance by a bare OCID and carries
the label `oci.oraclecloud.com/node.info.managed`; its pool is in an annotation.
The instance carries the cluster's OCID in a system tag, which Oracle writes. The
cluster is therefore found by its OCID, not by its name, which two clusters of one
tenancy may share: the record keeps it in `cloud_cluster_id` beside the name. Its addresses come from the Container Engine interface and are
compared as those of the other clouds are, so `Linked` means the same.

### What Oracle Cloud states of a resource

The search of all resources returns names, states and tags. Three more requests
are made for the types a tenancy holds, and none for a type it does not:

| Type | Asked through | Read |
| :--- | :--- | :--- |
| Bucket, block and boot volume | Resource Search with additional fields | The key of the tenancy's own vault |
| MySQL HeatWave system | Resource Search with additional fields | High availability, and whether and how long a backup is kept |
| Autonomous Database | Database interface | The encryption key, how long a backup is kept, standbys, and the host names it is reached at |

Oracle encrypts all of these whether or not a key is named, and no field says so.
No key is therefore `not observable`, never "not encrypted". A standby may stand
in the availability domain of its primary, so "highly available" does not show a
second zone and is not taken for it. The absence of any standby does show that
there is none. Neither field applies to an Autonomous Database on dedicated
infrastructure, whose standby is therefore `not observable`.

Resource Search goes on listing a resource after it is gone: a terminated node of a
deleted cluster was listed as the running ones are, by its state alone told apart.
The other clouds' inventories hold what exists, so a result that is `TERMINATED` or
`DELETED` is left out. One that is being deleted, or whose deletion is scheduled,
is kept.

The AI services are named by the type Resource Search lists: Generative AI
agents, knowledge bases, endpoints and models, and Data Science models and model
deployments. Oracle's own models are not resources of a tenancy and are not seen.
An OCI workspace is asked for `AI_Governance_Posture`, which those services carry.
The field is then the sync's in that workspace, as it is in those of the other
clouds: a value a person typed there is emptied by the next run, unless
`feature.clear_unsourced_fields.enabled` is off.

The region of a resource reaches `Location`, as that of an AWS resource does and
under the same switch, `feature.site_rotation_attestation.enabled`.

### Least privilege

| Cloud | Grant |
| :--- | :--- |
| Google Cloud | `roles/bigquery.jobUser` on the project whose key is used, and `roles/bigquery.dataViewer` on each linked dataset |
| Oracle Cloud | `read log-content` in the compartments of the logs, beside the `inspect all-resources` the source has. Nothing more is needed for the databases or the clusters |

## Consequences

- A review of an application in any of the four clouds answers the same five
  questions, or says why not.
- A log costs what its cloud charges to keep it, and a BigQuery query what it
  scans. The platform still switches nothing on.
- Oracle Cloud answers more requests in a run: one search a type held, and one
  listing for each compartment that holds a database or a cluster, at most 50
  compartments and 20 pages each.
- An Oracle Cloud reading that fails leaves its fact out and fails nothing, as
  elsewhere.
- One thing is still read of some clouds alone: the capabilities a product
  offers (ADR 0037). The library describes products of Azure, AWS and VMware, and
  none of Google Cloud or Oracle Cloud. A test holds it as the one exception.
- Datasets and logs of one organisation may be in several projects or
  compartments. The reader needs its grant in each.

## What was run live, 2026-12-28

- **Google Cloud**: the reader ran as the read-only service account over a linked
  dataset. One instance's calls to another on port 8080 were tied to its record,
  its calls to public addresses on 443 were kept, and a dataset that does not
  exist was not read.
- **Oracle Cloud flow logs**: the reader ran as the read-only user over a real log.
  An instance's calls to another on ports 22 and 8080 were tied to its record.
  Without `read log-content` the service answers 404. The first records came 18 to
  20 minutes after the log was switched on.
- **Oracle Kubernetes Engine**: a basic cluster of Kubernetes 1.37.1 with one node
  was read by both reader identities. It read as `OKE` and `Linked` to its record
  in the Oracle Cloud inventory. The cluster had a private address alone and the
  platform refuses a server given as one (NFR-SEC-58), so the connector was handed
  the cluster by a script and not through its setting.
- **What Oracle Cloud states**: the additional fields of a bucket, a volume and a
  MySQL system, the fields and host names of an Autonomous Database, and a Data
  Science model.
- **Not run**: a load balancer, a NAT gateway, a peered network or a second
  interface in either log; a window of more than a day; a dataset large enough to
  be refused; a public or an enhanced Oracle cluster, virtual nodes and more than
  one node pool; a database with a standby; an AI service of Oracle Cloud other
  than a Data Science model, whose type names are those Oracle's list of
  searchable types gives.

## Alternatives considered

- **Leave the gaps and state them.** A stated gap is not a wrong answer, but an
  estate in several clouds would be compared by what was read and not by what is
  there. Rejected.
- **A reader of raw records in Cloud Logging.** It has the one grant fewer and
  brings every record to the engine. Rejected.
- **Google's Network Intelligence Center or Oracle's Network Visualizer.** They
  show what may be reached, not what was called. Rejected.
- **Tie an Oracle cluster by its name.** Names are not unique in a tenancy.
  Rejected for the OCID.
- **Take "highly available" for several zones.** Oracle may place the instances
  in the fault domains of one availability domain. Rejected.
- **Accept a private address as a Kubernetes server.** It would open the platform
  to requests into its own network (NFR-SEC-58). Rejected; a private cluster
  needs a host name.

## References

- [VPC Flow Logs record format](https://cloud.google.com/vpc/docs/about-flow-logs-records)
- [Link a log bucket to BigQuery](https://cloud.google.com/logging/docs/analyze/query-linked-dataset)
- [BigQuery jobs.query](https://cloud.google.com/bigquery/docs/reference/rest/v2/jobs/query)
- [OCI VCN flow logs](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/vcn-flow-logs.htm)
- [OCI Logging query language](https://docs.oracle.com/en-us/iaas/Content/Logging/Reference/query_language_specification.htm)
- [OCI Resource Search](https://docs.oracle.com/en-us/iaas/Content/Search/Concepts/queryoverview.htm)
- [OCI Container Engine clusters](https://docs.oracle.com/en-us/iaas/api/#/en/containerengine/latest/ClusterSummary/)
- [OCI Autonomous Database](https://docs.oracle.com/en-us/iaas/api/#/en/database/latest/AutonomousDatabaseSummary/)

## Note, 2026-12-29: the one exception is closed

Google Cloud and Oracle Cloud now state the capabilities of their buckets and
managed databases ([ADR 0090](0090-give-the-review-the-scorecards-and-the-product-capabilities.md)).
Nothing is read of some clouds alone any more. The capabilities of an Oracle bucket
take one more read-only statement, `read buckets in tenancy`.
