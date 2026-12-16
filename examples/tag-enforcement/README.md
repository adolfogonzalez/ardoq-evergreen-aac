# Tag enforcement

What makes each cloud refuse a resource that lacks the tags of
`docs/tagging_strategy.md`. Each file was applied to a live account on
2026-12-16 and probed with one untagged and one tagged request
(`docs/testing.md`, Live runs).

| File | Platform | What it is |
| :--- | :--- | :--- |
| `azure-require-tags.json` | Azure | Two assignments of the built-in policy "Require a tag on resources", one for each tag. |
| `aws-require-tags.json` | AWS | A policy that denies creating an instance, a database or a function without both tags. It works as an identity policy on a deployment role and as a service control policy on an organisation. |
| `oci-required-tags.json` | OCI | A tag namespace and its two keys, each given to a compartment as a tag default whose value the user must supply. |

## Azure

```bash
scope=$(az group show --name <resource-group> --query id --output tsv)
az policy assignment create --name require-dog-tag --scope "$scope" \
  --policy 871b6d14-10aa-478d-b590-94f262ecfa99 \
  --params '{"tagName": {"value": "dog-tag"}}'
az policy assignment create --name require-owner --scope "$scope" \
  --policy 871b6d14-10aa-478d-b590-94f262ecfa99 \
  --params '{"tagName": {"value": "Owner"}}'
```

Assign at a management group or a subscription to cover more. The policy
refuses a resource; a resource group is not a resource and is not refused.

## AWS

```bash
aws iam create-policy --policy-name require-tags \
  --policy-document file://aws-require-tags.json
aws iam attach-role-policy --role-name <deployment-role> \
  --policy-arn arn:aws:iam::<account>:policy/require-tags
```

An explicit deny cannot be overridden by an allow, so the role may hold any
other permission. A role the account's organisation manages cannot be changed
from the account: attach the document there as a service control policy. A
bucket is not covered: `s3:CreateBucket` is not among the actions this policy
was probed with.

## OCI

```bash
namespace=$(oci iam tag-namespace create --compartment-id <compartment> \
  --name Governance --description "Required tags" --query data.id --raw-output)
for key in dog-tag Owner; do
  tag=$(oci iam tag create --tag-namespace-id "$namespace" --name "$key" \
    --description "Required" --query data.id --raw-output)
  oci iam tag-default create --compartment-id <compartment> \
    --tag-definition-id "$tag" --value required --is-required true
done
```

A resource is then created with
`--defined-tags '{"Governance": {"dog-tag": "APM10001", "Owner": "team@example.com"}}'`.
A tag default applies to what is created after it; it changes nothing that
exists.

## GCP

A project outside an organisation has nothing that refuses an unlabelled
resource. Inside one, an organisation policy with a custom constraint can.
Until then the data quality report is the control.
