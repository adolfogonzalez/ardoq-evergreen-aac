# Sample application estates

One small, typical application per source, for checking what the inventory shows
of it. In each cloud: a container workload behind a load balancer, a table or
document database, a queue or topic, a bucket or storage account and an image
repository, on the lowest or a free tier. In GitHub: the repository of its code,
with a package manifest. Every resource carries the dog-tag `APM10001` and an
owner in the form its provider allows.

Each folder holds the template and an `expected.json`: what the inventory must
show of the estate once the source has read it. `tests/test_live_estates.py`
holds the two against each other (see `docs/testing.md`).

An estate costs money while it exists, mostly for its load balancer: a few cents
an hour. Create it, run the check, remove it.

| Source | Template | Container workload | Load balancer | Data stores | Image repository |
| :--- | :--- | :--- | :--- | :--- | :--- |
| AWS | `aws/template.yaml` (CloudFormation) | ECS service on Fargate | Application Load Balancer | DynamoDB table, SQS queue, S3 bucket | ECR |
| Azure | `azure/main.tf` (Terraform) | Container Instances group | Standard Load Balancer | Cosmos DB (serverless), Service Bus (Basic), storage account | Container Registry (Basic) |
| GCP | `gcp/main.tf` (Terraform) | Cloud Run service | External Application Load Balancer | Firestore database, Pub/Sub topic, Cloud Storage bucket | Artifact Registry |
| OCI | `oci/main.tf` (Terraform) | Container instance | Flexible load balancer | NoSQL table, Queue, Object Storage bucket | Container repository |
| GitHub | `github/main.tf` (Terraform) | - | - | - | - |

## Create and remove

Each command runs in the estate's folder, signed in to the account with its own
tool (`aws`, `az`, `gcloud`, `oci`, `gh`). Terraform keeps its state in the
folder; run `terraform init` once.

### AWS

```bash
aws cloudformation deploy --stack-name sample-estate --template-file template.yaml \
  --parameter-overrides Owner=owner@example.com
aws cloudformation delete-stack --stack-name sample-estate
```

`reader-policy.json` is the least a reader needs to read the estate: Cloud
Control's list and read, the read actions the resource types' handlers name,
the two cluster reads of EKS, and, in a statement of their own, the three IAM
actions the identity source reads with (the account's authorization details
and its credential report). It was read whole with that policy alone. Two more
statements, `FlowLogQuery` and `FlowLogInterfaces`, are for a reader that is to
read observed connections from VPC flow logs
(`feature.cloud_observed_connections.enabled`, ADR 0080) and have not been read
with: narrow the log group of the first to the ones named in the settings, and
leave both out while the flag is off. The estate turns no flow log on.

### Azure

Two role definitions are for a tenant that reads its VMware estate from Azure
Migrate and have nothing to do with the estate below.
`azure-migrate-reader-role.json` holds the thirteen reads the VMware source
makes of Azure Migrate's discovery, each by name, and no other.
`azure-migrate-dependency-export-role.json` holds one action,
`Microsoft.OffAzure/vmwareSites/exportDependencies/action`: the only thing the
sync's Azure identity is ever asked to do to a source that is not a read, and
only for a tenant that turns on the dependencies between servers. Put the subscription in
`AssignableScopes`, create each with `az role definition create
--role-definition @<file>` and assign it on the resource group of the Azure
Migrate project. Neither was assigned or run against a discovered estate.

```bash
terraform apply -var subscription_id=<subscription> -var suffix=<six letters or digits> \
  -var owner=owner@example.com
terraform destroy -var subscription_id=<subscription> -var suffix=<the same> -var owner=x
```

### GCP

A label holds lower-case letters, digits, hyphens and underscores, so the owner
is written without its `@` and dots. Terraform signs in with
`GOOGLE_OAUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)"` or application
default credentials.

```bash
terraform apply -var project=<project> -var owner=owner-example-com
terraform destroy -var project=<project> -var owner=x
```

### OCI

Where the compartment requires `dog-tag` and `Owner` as defined tags, name their
namespace with `-var tag_namespace=<namespace>`; without it both are free-form
tags. `container_shape` chooses the container instance's shape where the tenancy
has no quota for the default.

```bash
terraform apply -var compartment_id=<compartment> -var region=<region> \
  -var owner=owner@example.com
terraform destroy -var compartment_id=<compartment> -var region=<region> -var owner=x
```

### GitHub

The token in `GITHUB_TOKEN` creates a private repository in the organisation; to
remove it again the token needs the `delete_repo` scope.

```bash
GITHUB_TOKEN="$(gh auth token)" terraform apply -var organisation=<organisation>
GITHUB_TOKEN="$(gh auth token)" terraform destroy -var organisation=<organisation>
```

### Kubernetes

Any cluster, of any flavour. `reader.yaml` declares the read-only service
account the connector signs in as, with its token; `app.yaml` declares the
estate in the namespace `sample-estate`. The Ingress names the class `nginx`
and needs no controller to be read.

```bash
kubectl apply -f reader.yaml -f app.yaml
kubectl delete -f app.yaml -f reader.yaml
```

On OpenShift Container Platform, Azure Red Hat OpenShift and Red Hat OpenShift
Service on AWS, `reader-openshift.yaml` adds a second read-only `ClusterRole`
for the same service account, granting `list` alone: the cluster version, the infrastructure, cluster
operators, the image configuration, routes, installed operators, machine sets
and machine config pools. It was written from the documentation of those APIs
and has not been applied to a live cluster.

```bash
oc apply -f reader.yaml -f reader-openshift.yaml
```

The cluster's entry in `KUBERNETES_CLUSTERS` takes the token and the
certificate authority of the Secret `ardoq-sync-reader-token` in the namespace
`ardoq-sync-reader`, and the server's address from the cluster.

## Check

Wait a few minutes after creating an estate: GCP's asset index and OCI's
resource search list a new resource some minutes after it exists. Then run the
check with the estate's name and the three variables the engine finds its
settings by:

```bash
ARDOQ_LIVE_ESTATE_AWS=sample-estate python -m pytest tests/test_live_estates.py --no-cov
```

The variables are `ARDOQ_LIVE_ESTATE_AWS`, `ARDOQ_LIVE_ESTATE_AZURE`,
`ARDOQ_LIVE_ESTATE_GCP`, `ARDOQ_LIVE_ESTATE_OCI`, `ARDOQ_LIVE_ESTATE_GITHUB` and
`ARDOQ_LIVE_ESTATE_KUBERNETES`;
each estate's check is skipped without its own.

## What the manifests record

- AWS and GCP report no state for these kinds, so each reads `UNKNOWN`. OCI
  reports each as `ACTIVE`; Azure reports the container group and the Service
  Bus namespace.
- A Firestore database takes no labels, so it carries no dog-tag (`"tagged": false`).
- A repository has no owner tag and no site (`"owned": false`, `"placed": false`).
- In OCI the load balancer is in the inventory only when the reader's group may
  `read load-balancers`.
