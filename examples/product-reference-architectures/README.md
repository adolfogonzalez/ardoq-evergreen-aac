# Product reference architectures

A product reference library: one `<name>.json` file for each technology product
whose capabilities the sync reads from its instances, loaded by
`ardoq_sync.architecture.product_capabilities.load_library` from the folder the
`PRODUCT_REFERENCE_PATH` named value names (ADR 0037).

| File | Product | Read from |
|---|---|---|
| `aws-s3-bucket.json` | `product-aws-s3-bucket`, Amazon S3 Bucket | The properties AWS Cloud Control returns for `AWS::S3::Bucket` |
| `azure-storage-account.json` | `product-azure-storage-account`, Azure Storage Account | The `properties` Azure Resource Graph returns for `microsoft.storage/storageaccounts` |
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
  `{"equals": value}` for a text, a number, `true` or `false`.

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

Only the AWS, Azure and VMware sources read capabilities; a product of any other source
is drawn at level 1 whatever this library holds.
