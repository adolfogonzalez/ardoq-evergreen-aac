# 0039. Read VMware product capabilities from what the vCenter REST API returns

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The product reference (ADR 0037) reads which capabilities of a technology
product its instances use, from the document a provider returns for each, and
only the AWS and Azure sources read them. A VMware estate asks the same of its
clusters, virtual machines and datastores, and the VMware source already reads
most of the documents that answer.

A VMware cluster was context, as a region is: it grouped hosts and was no
product, so it could carry no capability. vSphere HA and DRS are set on the
cluster and on nothing below it.

What an architect wants to know of a VMware estate is more than vCenter's REST
API returns. Checked on 2026-12-18 against VMware's own bindings of that API
(the `vmware-vcenter` package, version 9.1.2.0), it returns:

- for a cluster's list item, `ha_enabled` and `drs_enabled`;
- for a virtual machine's detail, the firmware type (`boot.type`), the
  hardware version and whether processors and memory can be added while it
  runs;
- for a datastore, its type in the list item, and in its detail whether it
  supports thin provisioning and whether more than one host mounts it;
- for a host's list item, its connection and power state.

It returns no vSAN, secure boot, virtual TPM, encryption, host maintenance mode
or host version. VMware Tools state is a second request for each virtual
machine.

No live vCenter was available to check any of this against.

## Decision

1. A VMware cluster is an instance of the technology product
   `product-vmware-cluster`, at the depth it holds in the tree. A datacenter
   and a datacenter's standalone group stay context.
2. The VMware source asks the product reference library what each document
   shows in use and stamps `product_capabilities`, as the AWS and Azure sources
   do: a cluster from its list item and a virtual machine from the detail
   already read, with no further request.
3. A datastore's detail is read, once for each datastore, only when the library
   describes the datastore product. A detail that cannot be read fails the
   source, as any other does.
4. A virtual machine carries its hardware version as `hardware_version`.
5. The example library holds one file for each of the three products, naming
   only properties the bindings declare.
6. Nothing is read through another API. The properties the REST API does not
   return are not read, and VMware Tools state is not read.

There is no flag: the library's path and the files in it already decide which
products are read.

## Consequences

- Every VMware cluster gains a technology product, whether or not a library is
  configured, and is drawn as one in the product reference.
- With the example library an estate makes one more request for each
  datastore, and none more without it.
- A cluster without HA, a virtual machine that boots from a BIOS and a
  datastore one host mounts can be counted per product.
- vSAN, secure boot, virtual TPM, encryption, host maintenance mode and host
  version stay unread. Reading them needs vCenter's SOAP or JSON object API, a
  second API with its own session and object model.

## Not verified

The whole of it on a live vCenter: that the documents hold the properties under
the names and with the JSON types the bindings declare. The tests run against
documents shaped as the bindings declare them.

## Note, 2026-12-29: what was looked for

A cluster, a virtual machine and a datastore state beside the capabilities in use
those that were looked for ([ADR 0090](0090-give-the-review-the-scorecards-and-the-product-capabilities.md)).
No request is added and Ardoq is sent what it was.
