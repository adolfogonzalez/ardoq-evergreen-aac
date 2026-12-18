# 0036. Read the applications of any Kubernetes cluster through the Kubernetes API

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

The cloud connectors show that a cluster exists: AKS, EKS, GKE and OKE each
appear in their cloud's inventory as one resource. None shows what runs inside
it. The applications of a cluster, their workloads, and how they are reached,
were not in Ardoq, and a cluster built by hand, on premises or on virtual
machines, was not there at all.

Every flavour of Kubernetes serves the same API. A Deployment is listed at the
same path, in the same shape, on a cluster built with `kubeadm` and on a managed
service of any cloud. What differs between flavours is how a person signs in:
each cloud has its own, and a cluster built by hand has none of them. One
sign-in works on all of them: the bearer token of a service account, checked
against the certificate authority that signed the API server's certificate.

Teams label what they deploy. Kubernetes recommends the `app.kubernetes.io`
labels for an application's name, the system it is part of and its version, and
a namespace is commonly given to one application. A label's value cannot hold
an `@`, so an address is written in an annotation.

## Decision

- A `Kubernetes` connector, behind `connector.kubernetes.enabled`, reads one or
  more clusters through the Kubernetes API alone. It is built only with a
  workspace of its own, `KUBERNETES_ARDOQ_WORKSPACE_ID`.
- The clusters are one secret setting, `KUBERNETES_CLUSTERS`: a JSON array with
  an object for each cluster, holding its `name`, the `server` address of its
  API server, the `token` of a service account and, where the server's
  certificate is signed by the cluster's own authority, that `caCertificate` as
  PEM or as the base64 a kubeconfig holds. `excludeNamespaces` optionally lists
  namespaces to leave out. A value that does not parse stops the run, and no
  message repeats any part of it but a name that passed its check.
- A server address passes the same checks as every outbound URL: `https` only,
  no private or loopback address, no credentials. The server is verified against
  the cluster's authority where one is given, and against the public ones where
  it is not. No request follows a redirect.
- The service account may only `get` and `list` namespaces, nodes, Services,
  Deployments, StatefulSets, DaemonSets, CronJobs and Ingresses. It reads no
  Secret, ConfigMap or Pod. `examples/sample-estate/kubernetes/reader.yaml`
  declares it.
- The connector reads the server's version, the nodes, the namespaces and the
  six kinds above, each across all namespaces, following `metadata.continue`
  for at most 1,000 pages of 500 a listing. A read is whole or the source fails
  for the run, as ADR 0016 requires, and one cluster of several that cannot be
  read fails the source.
- The tree is the cluster, then its namespaces, then the workloads, Services
  and Ingresses each holds. What Kubernetes runs for itself is left out: the
  `kube-system`, `kube-public` and `kube-node-lease` namespaces and the
  `kubernetes` Service. Pods, ReplicaSets and Jobs are not read, nor is the
  number of nodes: they change by the minute and say nothing of what is
  deployed.
- A Service is connected to the workloads of its namespace whose pod labels its
  selector picks, and an Ingress to the Services of its namespace it routes to.
- A cluster carries the version it reports and its distribution: EKS, GKE, K3s
  or RKE2 where the version is marked so, AKS or OKE where the nodes carry that
  service's label, and otherwise plain Kubernetes. It carries the provider and
  the region its nodes agree on, from each node's provider ID and its
  `topology.kubernetes.io/region` label.
- Labels are kept as a resource's tags and, with annotations, read for the
  dog-tag. An owner is read from an `owner`, `owner-email` or `owner_email`
  annotation, then from a label of those names. A resource without a dog-tag or
  an owner of its own takes its namespace's.
- With site rotation attestation on (ADR 0033), a workload says whether it is
  serving: stopped when it is scaled to nothing or suspended, active when a
  replica is ready, and otherwise not known. Every resource is placed at the
  cluster's region, in the cluster. Without it no state is read, so two reads
  of an unchanged cluster give the same tree.
- In the canonical model the cluster is a `CLOUD_ACCOUNT`, a namespace a
  `CLOUD_GROUPING` and every resource a `CLOUD_RESOURCE`. They are estate:
  matched, scored and owned, and a workload is expected to carry a dog-tag.

## Consequences

- One connector covers every flavour, and a new flavour needs no code. What the
  connector knows of a flavour is only its name; a flavour it does not know is
  shown as plain Kubernetes.
- A service account token made as a Secret does not expire. It is a secret in
  Key Vault, it grants reading of eight kinds and nothing else, and deleting
  the Secret in the cluster revokes it.
- An API server that is reachable only inside a private network is read only
  where the sync's job can reach it. Its address must still be a name, not a
  private IP address.
- A Key Vault secret holds 25 KB, about seven clusters with their certificates.
  An estate with more needs clusters that share a publicly signed front, or a
  later change to how the list is held.
- The cluster as its cloud bills it and the cluster as the API shows it are two
  records, one from each connector. They are not joined here.
- A namespace's dog-tag reaches everything in it. A team that shares a namespace
  between applications labels each workload instead.
- Custom resources, Helm releases and the images' contents are not read.

## Alternatives considered

- **Each cloud's own sign-in.** Rejected: four sign-ins to build and keep, each
  needing a cloud credential the connector otherwise has no use for, and none
  of them works on a cluster built by hand.
- **The Kubernetes Python client.** Rejected: a dependency that brings its own
  HTTP client and reads a kubeconfig from disk, past
  `create_session_with_retries()` and `validate_url()`, for nine listings.
- **A kubeconfig as the setting.** Rejected: it may name a command to run for a
  token, a client key, or a file path, none of which the sync may follow.
- **An agent inside each cluster that pushes.** Rejected: something to deploy
  and keep in every cluster, and a way in to the platform from each of them.
- **Pods as components.** Rejected: they are replaced on every deployment and
  every scale, so every run would rewrite the workspace.

New records copy the structure of 0001 and take the next number. A correction
that does not change a decision is added as a dated note at the end of the
record; a changed decision gets a new record that amends or supersedes it.
