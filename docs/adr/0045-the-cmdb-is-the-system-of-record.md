# 0045. Treat the ServiceNow CMDB as the system of record, with the discovery sources as enrichment, from one map of data elements

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The sync reads the same facts from several places. A server's owner is a
column of its configuration item in the ServiceNow CMDB, a tag on the virtual
machine in the cloud and a host variable in Ansible. Each source's tree goes
to its own Ardoq workspace, so an architect sees three owners and nothing that
says which is the record and which are observations of it.

Nothing in the code said where a data element is at home either. The field
names are in `DEFAULT_ATTRIBUTE_REGISTRY`, the sources that carry each field
are in the blueprint, and which ServiceNow table holds the element was known
only to whoever wrote the connector. A developer new to the code could not
answer "where does the owner come from" without reading four modules.

Configuration items already name the resources they are: ADR 0022 reads each
item's `runtime_bindings` and serial number, and the runtime links index
pushed provider trees by the IDs their resources are known by. The pieces to match a
configuration item with what a connector discovered exist. What is missing is
the statement of which side is the record, and the comparison.

## Decision

1. The ServiceNow CMDB is the system of record for every data element it has a
   column for. The connectors that discover resources (AWS, Azure, Google
   Cloud, OCI, VMware and Ansible) enrich it: they confirm that what the CMDB
   records exists, offer what it leaves blank, and show where it differs from
   what is running.
2. One file says so for every data element the model carries:
   `src/ardoq_sync/cmdb_first/data_elements.json`. An element has a name, a
   sentence saying what it is, a home (`cmdb`, `connector` or `derived`), the
   CMDB columns that are its home written `table.field`, the columns a
   customer adds for it, the node fields that carry it and the sources that
   enrich it. An element with no CMDB column is `connector`, shown as
   "Connector only"; one the sync works out, such as posture, is `derived`.
3. The file is data, not logic. `src/ardoq_sync/cmdb_first/elements.py` reads
   and checks it the first time it is asked for, which is only with the flag
   on: a name used twice, an unknown home, a column not written `table.field`,
   a field carried by two elements, an unknown source, an item field written
   as a path, more than 500 elements or more than 200 placeholder words is
   refused, naming the element, and the run stops. With the flag off the file
   is not read, so a wrong edit cannot stop a deployment that does not use it.
   Every field of `DEFAULT_ATTRIBUTE_REGISTRY` is named by exactly one
   element; a test fails otherwise.
4. An element may carry an `enrich` rule: the field of a configuration item,
   the places on a discovered resource where the same value may be (the name,
   a field, or a key of the tag or label map), whether a value one side lacks
   is offered (`offer`), whether the two values are compared (`compare`), and
   what the value is (`compareAs`): `text`, a `host`, a `serial` number or an
   `email` address. Two hosts agree when one is written without its domain
   and their first labels are the same; a serial number is compared as the
   key the serial index uses, which refuses made-up ones; a mail address is
   taken out of a display name. Words that mean the same, such as `prod` and
   `production`, are listed in the rule and are not a difference, and a
   number written `1001` and `1001.0` is one number.
5. The map lists the words that stand for no value (`blankValues`: `unknown`,
   `n/a`, `none`, `to be filled by o.e.m.` and the like). A value that is one
   of them, an empty text, or a list or mapping the comparison cannot read is
   neither offered nor compared, and is not replaced.
6. Behind `feature.cmdb_first.enabled`, off by default, and only in a run that
   reads a whole ServiceNow tree, the trees of the discovery sources are read
   before any tree is pushed and held until their turn. The ServiceNow tree
   goes first, as before. A tree the deletion breaker held back is a partial
   read: a discovery source held back is pushed in its turn but is not
   evidence of what exists, and with ServiceNow held back nothing is compared.
7. Each configuration item that names a resource, or whose class is an
   infrastructure class, carries `cmdb_status`: `In CMDB` when a discovered
   resource is the one it names, `CMDB only, not discovered` when every
   source it names was read whole and none holds such a resource, `Source
   not read this run` when any of them was not, `No identifier to match` when
   it names no resource, and `More than one match` when an identifier it
   carries is also carried by another configuration item, or by two resources
   of one source. A matched item carries the sources that discovered it
   (`cmdb_discovered_by`).
8. Each resource of a discovery source carries `cmdb_status` `In CMDB`, with
   the name and class of its configuration item (`cmdb_ci_name`,
   `cmdb_ci_class`), `Not in CMDB`, or `More than one match`. An item or a
   resource that says `More than one match` is offered nothing and compared
   with nothing: one record must not describe several machines.
9. No field either side was read with is changed, blank or not. What a
   resource holds and the item lacks is listed in `cmdb_enriched_fields` on
   the item, as the element, the value and the source; what the item holds
   and the resource lacks is listed in `cmdb_supplied_fields` on the
   resource. A name is never offered. Where both hold a value and the values
   differ, the difference is written to `cmdb_differences` on both, as the
   element, the CMDB's value and the source's value, at most 20 for a node
   and 80 characters a value, with the whole count in `cmdb_difference_count`.
   An earlier draft wrote the offered value into the blank field itself; a
   resource with no dog-tag then read as tagged, its posture and quality
   score with it. A field of the comparison's own cannot be mistaken for what
   a source said.
10. With the flag on, the ServiceNow connector also asks for `cost_center` and
    `support_group` of each configuration item, as display values, so the two
    elements can be compared. It asks for nothing else and writes nothing to
    ServiceNow.
11. The stamps are written before each tree's Bronze copy, so the catalogue,
    Unity Catalog and Ardoq carry the same fields, and every field as read
    reaches Bronze beside them.
12. A tree that was not compared this run (no whole ServiceNow tree, or a
    comparison that failed) carries no stamp and marks the comparison's
    fields unsettled, so the mapper leaves the values Ardoq holds and does
    not empty them. A comparison that fails is logged and says nothing; the
    trees are still pushed.
13. The nine fields are a ServiceNow product, `cmdb`, like the others of ADR
    0032: with the flag off the sync does not own them, so it neither writes
    nor empties them, and the blueprint, the readiness audit and the bootstrap
    (`ardoq.readiness.servicenowProducts`) leave out the fields, the reports,
    the viewpoint, the broadcasts and the charts that read them.
14. `docs/cmdb_data_elements.md` is written from the map by
    `python -m ardoq_sync.cmdb_first.page docs/cmdb_data_elements.md`. A test
    holds the page equal to what the map gives.

## Consequences

- A developer answers "where is this at home" from one file, and changes the
  answer by editing it. Adding a field to the registry without naming it in
  the map fails a test.
- An architect sees in Ardoq which configuration items nothing discovered,
  which running resources the CMDB lacks, and on which values the record and
  the estate disagree. The reports "CMDB Coverage" and "CMDB Versus
  Discovered", the viewpoint "CMDB Coverage", two broadcasts and the CTO
  dashboard's `CMDB_Status` charts for ServiceNow and each cloud read those
  fields.
- A difference is information, not a correction. The CMDB is corrected in
  ServiceNow by its owners; the sync holds no permission to write there.
- The discovery trees are held in memory from their early read until each is
  pushed. The index of discovered resources is let go once the configuration
  items are stamped.
- A discovery source that cannot be read ahead is recorded as failed once, is
  not read again in the run, and does not stop the others. Items that name
  its resources say `Source not read this run`, never `CMDB only, not
  discovered`.
- A source that reads an empty tree is not taken as holding nothing.
- With the flag off, or with no whole ServiceNow tree in the run, nothing is
  read ahead and no field of this record is written. With the flag off the
  default registry's nine entries are dropped from what the sync owns, so a
  tenant that never turned it on sees no change.
- Nothing downstream reads an offered value as the source's own: tag posture,
  the quality score, the links from a dog-tag to its application and the
  canonical model see each node as its source read it.
- A configuration item named by serial number only is taken as a host only
  Ansible would know: it says `Source not read this run` unless Ansible was
  read whole.
- The map was checked on 2026-12-18 against the dictionary of a live
  ServiceNow instance, read only: all 67 columns it names as a home exist.
  Four candidates were dropped or replaced because the instance lacks them:
  the table `sn_tech_product`, `cmdb_ci.object_id`, which is on
  `cmdb_ci_vm_instance`, `alm_license.license_number`, and the TBM columns,
  which the map lists as a customer's own.
- The comparison was run the same day on the trees the shipped ServiceNow,
  AWS, Azure, Google Cloud and OCI connectors read. Three configuration items
  were matched, one by Google Cloud and two by OCI; the owner, environment
  and location the resources hold were listed as offered; one difference was
  found, a virtual machine whose CMDB name is not its OCI name; and no field
  of any item or resource changed other than the comparison's own.
- Not seen live: a whole run of the engine with the flag on, matching of
  VMware and Ansible resources, an item that says `CMDB only, not
  discovered` or `More than one match`, and the fields, reports and viewpoint
  in an Ardoq tenant.
- Business capabilities and value streams are not part of this record.
