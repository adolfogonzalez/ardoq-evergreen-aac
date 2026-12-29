# Product reference architectures

A product reference library: one `<name>.json` file for each technology product
whose capabilities the sync reads from its instances, loaded by
`ardoq_sync.architecture.product_capabilities.load_library` from the folder the
`PRODUCT_REFERENCE_PATH` named value names (ADR 0037).

| File | Product | Read from |
|---|---|---|
| `aws-s3-bucket.json` | `product-aws-s3-bucket`, Amazon S3 Bucket | The properties AWS Cloud Control returns for `AWS::S3::Bucket` |
| `aws-rds-db-instance.json` | `product-aws-rds-db-instance`, Amazon RDS DB Instance | The properties AWS Cloud Control returns for `AWS::RDS::DBInstance`. A member of a cluster, as every Aurora instance is, is not looked at: its cluster holds those settings |
| `azure-storage-account.json` | `product-azure-storage-account`, Azure Storage Account | The `properties` Azure Resource Graph returns for `microsoft.storage/storageaccounts` |
| `azure-sql-database.json` | `product-azure-sql-database`, Azure SQL Database | The `properties` Azure Resource Graph returns for `microsoft.sql/servers/databases` |
| `gcp-cloud-storage-bucket.json` | `product-gcp-cloud-storage-bucket`, Google Cloud Storage Bucket | The document Cloud Asset Inventory returns for `storage.googleapis.com/Bucket` |
| `gcp-cloud-sql-instance.json` | `product-gcp-cloud-sql-instance`, Google Cloud SQL Instance | The document Cloud Asset Inventory returns for `sqladmin.googleapis.com/Instance` |
| `oci-object-storage-bucket.json` | `product-oci-object-storage-bucket`, Oracle Object Storage Bucket | The bucket's own document, one request a bucket, made only when this file is in the library. The reader needs `read buckets in tenancy` |
| `oci-autonomous-database.json` | `product-oci-autonomous-database`, Oracle Autonomous Database | The database's item in the Database API's list. One on dedicated infrastructure is not looked at |
| `vmware-cluster.json` | `product-vmware-cluster`, VMware vSphere Cluster | A cluster's item in vCenter's `/api/vcenter/cluster` list |
| `vmware-virtual-machine.json` | `product-vmware-virtual-machine`, VMware Virtual Machine | The detail vCenter returns for `/api/vcenter/vm/{vm}` |
| `vmware-datastore.json` | `product-vmware-datastore`, VMware Datastore | A datastore's list item with the detail of `/api/vcenter/datastore/{datastore}`, which is read only when this file is in the library |

## What a file holds

```json
{
  "schemaVersion": 1,
  "product": {
    "id": "product-aws-s3-bucket",
    "documents": ["https://..."],
    "capabilities": [
      {
        "id": "versioning",
        "name": "Versioning",
        "description": "Keeps every version of an object.",
        "property": "VersioningConfiguration.Status",
        "when": {"equals": "Enabled"}
      }
    ]
  }
}
```

- `id` is the product ID the sync stamps on the product's instances as
  `technology_product_id`.
- `documents` are the pages the file was written from, one to ten `https`
  addresses.
- A capability is a part of the product an owner switches on by configuration.
  `property` is a path of names, joined by dots, into the resource document the
  provider returns. `when` is `"present"`, the default, which holds for any
  value but none, `false`, an empty text, an empty list and an empty object; or
  `{"equals": value}` for a text, a number, `true` or `false`; or
  `{"atLeast": number}` for a whole number the property reaches. `orProperty` is a
  second path, for a product that shows one capability in two places: it is in
  use when either holds.

A file says nothing of how a vendor builds its product. It names what a
resource document can show, so which capabilities an estate uses is read from
the estate.

## What the sync draws

With `connector.product_reference.enabled` on, the sync builds one tree from
the trees of the other sources: each vendor, each of its products with how many
instances the inventory holds, where they run, the applications that use it and
the products it connects to (C4 level 1), and for a product this library
describes, each capability with how many instances use it (level 2). A hardware
model of the CMDB is a product at level 1. Nothing is drawn deeper.

The AWS, Azure, Google Cloud, Oracle Cloud and VMware sources read capabilities; a
product of any other source is drawn at level 1 whatever this library holds.

Each resource also states which capabilities were looked for. The curated view
`vw_application_product_capabilities_current` reads both lists, so a capability
nobody looked for is never shown as one that is not in use (ADR 0090). To describe
one more product of these sources, add its file here: no code changes where its
source already reads the document that shows the property. AWS lists some types by
a few properties alone, so each resource of a type this library describes is read
by its identifier, one request each. Of an Oracle item, a property the installed SDK
does not know was not looked for.
