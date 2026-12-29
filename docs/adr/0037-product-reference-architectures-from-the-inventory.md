# 0037. Draw each technology product's reference architecture from the inventory

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

The sync stamps each discovered resource with the technology product it is an
instance of, and ServiceNow's technology reference model names the products an
enterprise has approved. Neither says what a product is made of or what
surrounds it. An architect who opens "Amazon S3 Bucket" in Ardoq finds a name,
and has to look elsewhere for how the estate uses it.

The C4 model draws a system at four levels. For a product a vendor runs, the
inner levels are the vendor's own design, which no source reports and no vendor
publishes in a form that can be read. A drawing of them would be written by
hand, could not be checked against anything, and would be read in Ardoq as
fact.

What the sources do report is configuration. A bucket's resource document says
whether it keeps versions, where it sends events and which key encrypts it; the
inventory's links say what a product's instances connect to; dog-tags say which
applications use it and which technology product of the CMDB it is.

## Decision

A source of its own, `ProductReference`, behind
`connector.product_reference.enabled`, builds the reference architecture of
every technology product the other sources hold, from what they read, into a
workspace of its own (`PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID`).

1. **Two levels, and no deeper.** Level 1 is a product and what surrounds it:
   how many instances the inventory holds, where they run, the applications
   whose dog-tags they carry and the products they connect to. Level 2 is a
   product's capabilities, each with how many instances use it. A hardware
   model of the CMDB is a product at level 1 only. No level 3 is drawn for
   anything: nothing reports it.
2. **A capability is configuration, not design.** A product reference library
   (`PRODUCT_REFERENCE_PATH`) holds one short file for each product, naming
   each capability, the property of the provider's resource document that
   shows it and when that property means it is in use. The library is the only
   part written by hand, and each file names the documents it was written from.
   Without a library every product is drawn at level 1.
3. **Capabilities are read where the document is whole.** The AWS and Azure
   sources hold a resource's whole document only while they build its node, so
   they read the capabilities there and stamp the node with those in use. Other
   sources stamp nothing, and their products are drawn at level 1.
4. **Built last, from every tree of the run.** The sync hands each tree to the
   reference as it is pushed, with its products stamped, and pushes the
   reference after them all. It reads no system and holds no credential.
5. **Whole or not at all.** A run in which any other source with a tree failed,
   was held back by a breaker or was left out builds no reference: products
   built from part of the inventory would read as products that are gone. What
   Ardoq holds is kept.
6. **Tied to the CMDB by the keys it already uses.** A product carries the
   dog-tag keys of its instances, so the links that join a Business Application
   and a Technology Product to a resource join them to the product as well. No
   new link type is needed.
7. **Out of the canonical model.** The canonical model holds the instances and
   their products already; a second copy of the products would count them
   twice. The reference's tree is written to the run's store, as every tree is,
   and goes no further.

## Consequences

- An architect sees, for each product, where and how much it is used, by whom,
  beside what, and which of its capabilities the estate has switched on.
- The reference cannot be wrong about a vendor's internals, because it says
  nothing of them.
- A product with no instance in the inventory is not drawn. A technology
  product approved in the CMDB and used nowhere shows as one with no reference,
  which is itself worth knowing.
- A capability is as true as the property it names. A provider that renames a
  property makes the capability read as unused until its file is corrected.
- The reference lags a failed source: it is rebuilt in the next run that reads
  everything.
- A product used by more than 200 applications carries the first 200 keys, in
  key order, and the count of them all.
- There are nineteen workspace roles.

## Alternatives considered

- **Author levels 2 and 3 by hand, as the example images of a product do.**
  Rejected: a vendor's internal design cannot be verified from any source, and
  hand-drawn internals would sit in Ardoq beside discovered fact with nothing
  to tell them apart.
- **Ask a language model for each product's design at run time.** Rejected: the
  engine is deterministic, and the same inventory must give the same pushes.
- **Put the reference in the architecture workspace.** Rejected: that workspace
  holds the designs an enterprise's own teams declare and are held to; products
  drawn from the inventory are neither declared nor governed that way.
- **Link every instance to its product.** Rejected: a link for each of a
  hundred thousand resources, when each already carries its product's ID and
  the product carries their count, a sample and their applications.
- **Read capabilities from the stored trees of an earlier run.** Rejected: the
  trees keep only the properties something reads, by design, so the document
  that shows a capability is gone by then.

## Note, 2026-12-29: capabilities on every cloud, and in the curated data

[ADR 0090](0090-give-the-review-the-scorecards-and-the-product-capabilities.md) describes a
storage bucket and a managed database of Google Cloud and of Oracle Cloud, whose
sources now read capabilities too, and the managed database of AWS and of Azure. A
capability may name a second property, `orProperty`, and hold from a number on,
`atLeast`. Each resource also states which capabilities were looked for, so that
the curated data can tell one that is not in use from one nobody looked for. The
tree of the product reference still stays out of the canonical model.
