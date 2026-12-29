# 0030. Read ServiceNow AI Control Tower behind a flag, recognise cloud AI services, and govern declared AI against a pinned FINOS AIGF catalogue

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

The platform read the ServiceNow CMDB (ADR 0022), linked each record to the cloud
resource it names and to everything tagged with its APM or TRMP number, and
reported where the CMDB and the discovered estate disagree (ADR 0023). None of
that knew what an AI system is: an agent on a hyperscaler, the model behind it
and the data it is grounded on were ordinary resources, with no risk tier, no
approval and no control to check them against.

ServiceNow AI Control Tower records AI in three layers that follow CSDM 5.0: a
product model for what an AI system or model is, a digital asset that carries
its owner, risk tier and approval, and a configuration item for each place it
runs. The FINOS AI Governance Framework (AIGF) is the control catalogue the
banks that adopted CALM and CCC (ADR 0029) use for AI.

Four properties of the platform constrain how AI can be added:

- A request for a table an instance lacks answers an error, and an error fails
  the whole ServiceNow source (ADR 0016). An instance without AI Control Tower
  must sync exactly as before.
- No live instance was available. The table and field names come from public
  descriptions read on 2026-12-05, which disagree on the product model tables.
- Reading an architecture is offline (ADR 0025), and policies are plain values:
  no policy language is evaluated.
- The API and the MCP server hold no source credential (ADR 0011, ADR 0028);
  they read only the governed views.

## Decision

- **One default-off flag for ServiceNow.**
  `feature.servicenow_ai_control_tower.enabled` gates every AI Control Tower
  read. Off, the connector makes the requests it made before and builds the
  same tree.
- **Table names are settings.** `SERVICENOW_AI_PRODUCT_MODEL_TABLES` defaults to
  `cmdb_ai_system_component_product_model` and `cmdb_ai_content_product_model`,
  `SERVICENOW_AI_DIGITAL_ASSET_TABLES` to the four `alm_ai_*_digital_asset`
  tables and `SERVICENOW_AI_CI_CLASSES` to `cmdb_ci_function_ai` and
  `cmdb_ci_appl_ai_application`. Each takes at most 20 safe table names, and
  `none` reads none of that layer. `SERVICENOW_AI_ASSET_CI_TABLE` has no
  default: unset, only an asset's own `ci` reference links it to a CI.
- **Whole reads or none.** Each table is read by the connector's `sys_id`
  keyset reader. A non-200 page, a redirect, a page that is not a list of
  objects, a row without a safe `sys_id`, a page that does not advance or a
  table past the page limit fails the ServiceNow source, naming the table.
- **Field names are candidate lists.** Risk tier, approval status, model
  family and the descriptive fields are each read from a short list of
  candidate names with the custom `u_` form, the first with a value winning.
  An unknown tier is not stamped; the run logs a warning with their count. A
  status is held as upper-case words: `DENIED`, `DECLINED` and `REVOKED` are
  `REJECTED`; `NOT_APPROVED`, `NOT_REQUESTED`, `NOT_YET_REQUESTED`,
  `CANCELLED`, `CANCELED` and `WITHDRAWN` are `UNAPPROVED`; `REQUESTED` is `PENDING`. Any
  other status is kept as written and ranks as less favourable than `PENDING`.
- **Hosting type comes from the class.** A CI of `cmdb_ci_function_ai` is
  `EXTERNAL` and one of `cmdb_ci_appl_ai_application` `SELF_HOSTED`; a row of a
  subclass read from either table is of that table's class, also when a
  configured CI class is its parent: the AI classes are read first and that
  read is the one kept. Another class named
  in `SERVICENOW_AI_CI_CLASSES` is read with its tier and status and is not
  classed as a running AI system: the canonical model knows the two classes.
- **An AI table's record wins.** The AI tables are read before the CI classes,
  so a table the instance lacks fails the source before the CMDB is downloaded.
  A table of a layer is not asked for the rows of the layer's other tables, and
  a record that a parent table such as the Technology Product table also
  returns is kept once, as the AI record.
- **Links reuse the relationship field.** An asset is `DEPLOYED_AS` each CI it
  names and `INSTANCE_OF` its product model, in the node's
  `cmdb_relationships`. Only an AI digital asset is the source of either; an
  `INSTANCE_OF` link ends at an AI product model and a `DEPLOYED_AS` link at a
  CI, never at a Business Application or a Technology Product; any other
  link is skipped and counted in the run's log. A CI of an AI class with no tier or status of its own takes the most
  severe tier and the least favourable status of the assets deployed as it; an
  ordinary CI is linked and takes nothing.
- **Cloud AI is classified everywhere and discovered where it can be.**
  `src/ardoq_sync/architecture/ai_products.py` names the AI products of AWS,
  Azure and GCP by resource type, and an Azure Cognitive Services account by
  its kind. `feature.aws_ai_discovery.enabled`, default off, adds
  `AWS::Bedrock::Agent`, `AWS::Bedrock::Guardrail` and
  `AWS::Bedrock::KnowledgeBase` to the types the AWS connector lists.
  `AWS::SageMaker::Endpoint` is classified when a reader supplies it and never
  listed: Cloud Control does not offer it. The AWS connector copies a
  resource's ARN from `AgentArn`, `GuardrailArn` or `KnowledgeBaseArn` to `Arn`,
  so the runtime index reads it unchanged. An AI
  product model owns its `TRMPnnnnn` key as a Technology Product does.
- **A static AIGF catalogue.**
  `src/ardoq_sync/architecture/aigf_controls.py` pins AIGF release v3
  (2026-10-26): mitigations `MI-01` to `MI-25` with their titles, types and
  statuses. A CALM control requirement that is a mitigation's page under
  `https://air-governance-framework.finos.org/mitigations/`, with or without
  `.html`, or a bundle document whose `control-id` is `AIGF.MI-NN`, resolves by
  string matching. An unknown page under the site or an unknown `AIGF.`
  identifier fails. Nothing is fetched.
- **One declaration, validated once.** The CALM decorator
  `ardoq-sync/ai-governance` is folded into the schema version 2 component key
  `aiGovernance`, which a native manifest may also set. Its keys are closed:
  `aiSystemId`, `modelProductTrmp`, `aiRiskTier`, `approvalStatus`,
  `guardrailsRequired`, `humanInTheLoop`, `groundingDatasets` and `mcpServers`,
  with at most 100 datasets and 100 MCP servers. A dataset or an MCP server's
  element must be declared in the model. Tier, status and AI system ID are also
  set as element fields. An element's free-form `fields` may not carry AI
  governance its declaration does not: `ai_risk_tier`, `ai_approval_status` or
  `ai_system_id` there must agree, whatever its case, with a declaration that
  sets it; `ai_model_family` needs a declaration; `ai_hosting_type` may not be
  set, and is `EXTERNAL` for an external element that declares `aiGovernance`.
- **One policy rule with a fixed mitigation mapping.** `ai-governance` checks
  every element that declares `aiGovernance`:

  | Check | Mitigations |
  |---|---|
  | An element of a guardrail tier, or with public, partner or external exposure, declares `guardrailsRequired` | `MI-03`, `MI-17` |
  | An element of a human-in-the-loop tier declares `humanInTheLoop` | `MI-24` |
  | An Unacceptable element is not Approved | none: the release states no such mitigation |
  | Every MCP server names an authentication other than `none`, `no`, `n/a`, `anonymous`, `open`, `public` or `unauthenticated` | `MI-20` |
  | In a model with a runtime layer, the element and each grounding dataset is mapped to a node, and every such node has encryption at rest and monitoring | `MI-14`, `MI-04` |
  | An external element is not grounded on restricted or secret data | `MI-01`, `MI-06` |

  A sensitivity label is restricted when its first hundred characters hold
  `restricted` or `secret` as the end of a word, with no `un`, `non` or `not`
  before that occurrence, joined to it directly or by a space, an underscore
  or a hyphen; the canonical finding reads a label the same way. The rule's parameters are the two tier lists, both High and Unacceptable by
  default. Policy exceptions waive it as they waive any rule.
- **Evidence names the mitigations.** A violation carries the `aigfControlIds`
  of its check. The report's are those of every check evaluated;
  `declaredAigfControlIds` lists every mitigation the model's controls cite. A
  resiliency drift finding on a node that hosts an AI-governed element carries
  `MI-14` for encryption at rest. The `v_evidence_drift_findings` and
  `v_evidence_policy_violations` views gain an `aigf_control_ids` column.
- **Four canonical attributes.** `ai_risk_tier`, `ai_approval_status`,
  `ai_model_family` and `ai_hosting_type` are appended to the canonical entity,
  with ServiceNow ahead of ArchitectureAsCode; Azure supplies only a model
  family, last, from an AI account's kind. Tier, status and hosting are stored
  upper-cased. An entity whose tier is none of UNACCEPTABLE, HIGH, MEDIUM and
  LOW is quarantined under `known_ai_risk_tier`. An architecture element is
  `GROUNDED_ON` the datasets its declaration names.
- **Three findings.** `SHADOW_AI_RESOURCE`: a discovered AI resource whose
  entity has no ServiceNow record, reported only once ServiceNow has staged
  records. `UNAPPROVED_AI_IN_PROD`: a running AI system that is rejected,
  unapproved or of the unacceptable tier. `RESTRICTED_DATA_TO_EXTERNAL_AI`: an
  externally hosted AI system that reads restricted or secret data through a
  `GROUNDED_ON`, `CONSUMES` or `DEPENDS_ON` relationship. Each is HIGH and
  names identifiers and field names only. `UNAPPROVED_AI_IN_PROD` keeps the
  established anomaly code name: a running system is in production
  as far as the estate can tell, and the finding does not read an environment.
  One system reading several restricted datasets gives one finding for each,
  whose identifier includes the dataset, so it does not change when another
  dataset comes or goes. A `TRMPnnnnn` key that a Technology Product and an AI
  product model both hold links and allocates nothing, and each holder is
  reported as `DUPLICATE_BUSINESS_KEY`.
- **One Gold view and one metric view.** `vw_ai_governance_current` holds each
  active AI entity once per fiscal period and currency of the cost allocated to
  it, or once with no cost. AI spend is allocated by the methods every cost row
  uses (ADR 0023); none is added, and cost rows are narrowed to the AI entities
  before they are summed. The view marks each entity `is_ai_runtime` and
  `is_shadow_ai`. `mv_ai_governance_posture` measures the active, shadow,
  unapproved and high-risk AI entities and their actual spend; its shadow and
  unapproved measures count what the findings of the same name report,
  and is certified in the `arb`, `product_owner`, `business_owner` and
  `c_suite` Genie spaces.
- **Filters, not tools.** The MCP tools take optional filters by risk tier,
  approval status and AIGF mitigation, and `inspect_architecture_model` returns
  each element's `aiGovernance` and the model's `declaredAigfControlIds`. No
  tool is added, and the MCP package imports nothing from the engine's side.
  The API's `anomaly_code` filter accepts the three codes, which the contract
  lists.

## Consequences

- An instance without AI Control Tower, an AWS account without Bedrock and a
  model without `aiGovernance` behave as before: both flags are off by default
  and the rule evaluates nothing when no element declares the key. With the
  ServiceNow flag off, a CI of an AI class that a configured CI class's table
  returns is pushed as the record it was, with no CSDM class or hosting type;
  the canonical model classes an entity by its type whichever flag is set, so
  such a CI is counted as an AI entity in the Gold view.
- A configured table the instance lacks fails the ServiceNow source for the
  run. The operator confirms each table name on the instance before turning
  the flag on.
- A mitigation is declared, not enforced, unless one of the six checks compares
  what it requires. `declaredAigfControlIds` and `aigfControlIds` keep the two
  apart on the signed evidence.
- The drift check observes encryption at rest and not monitoring, so a drift
  finding cites `MI-14` only.
- `shadow_ai_entities` counts discovered cloud AI resources ServiceNow holds no
  record of, and is zero until ServiceNow has records; a declared element with
  no ServiceNow record is an active AI entity and not a shadow one. An entity
  count sliced by fiscal period leaves out the entities with no cost in it.
- The three findings do not depend on either flag: an estate with ServiceNow
  records and discovered Azure or GCP AI resources sees `SHADOW_AI_RESOURCE`
  findings on upgrade, before AI Control Tower is read.
- Roll out in this order: the canonical job on the new wheel first, which adds
  the columns and refreshes the Gold and evidence views; then the API and MCP
  image, whose entity reads select the new columns; then the Terraform apply.
  The first canonical run rewrites every `canonical_entity` row once, because
  each row's provenance gains the four attributes.
- A new AIGF release is a change to the one catalogue module and this record.
- Not confirmed without a live system, and claimed nowhere as confirmed: the
  default table names, the asset-to-CI table and the candidate field names on a
  ServiceNow instance; that Cloud Control lists the three Bedrock types in a
  given region and returns the ARN under the four property names; that the
  registry defaults match the types and fields of an Ardoq workspace; that the
  four `ADD COLUMNS`, the findings and the metric view run on a Databricks SQL
  warehouse as they do on the test warehouse; and that the MCP endpoint
  registers behind ServiceNow's AI Gateway with the documented steps.

## Note, 2026-12-15

Run against a live AWS account: Cloud Control lists `AWS::Bedrock::Agent`,
`AWS::Bedrock::Guardrail` and `AWS::Bedrock::KnowledgeBase` in the region, and
returns a guardrail's ARN under `GuardrailArn`, which is also its identifier.
The listing leaves out the guardrail's tags, so its dog-tag was never read; the
AWS source now reads each resource of the three types by identifier
(`src/ardoq_sync/connectors/aws.py`). Agents and knowledge bases were listed
with none present, so their property names stay unverified, as does everything
above that needs a ServiceNow instance or an Ardoq tenant. The canonical job
created `mv_ai_governance_posture` on a Databricks SQL warehouse.

## Note, 2026-12-16

The ServiceNow read was run against a developer instance with the flag on. The
six default tables exist there, `cmdb_ai_system_component_product_model`,
`cmdb_ai_content_product_model` and the four `alm_ai_*_digital_asset` tables,
as do the two AI CI classes. `cmdb_ai_prompt_product_model` and
`cmdb_ci_ai_model_deployment` also exist; each extends a table already read, so
its rows are returned by that read. Over one seeded product model, two digital
assets and two AI CIs, each asset was read with its kind, its owner, its
dog-tag and its links to the product model and to its CI.

No table of the instance holds a risk tier or an approval status: AI Control
Tower's own governance is not installed on a developer instance. The two were
read from columns added to `alm_ai_digital_asset`, `u_ai_risk_tier` and
`u_ai_approval_status`, which are among the candidate names. `High` read as
`HIGH`, `Limited` as `MEDIUM`, `Approved` as `APPROVED` and `Not yet requested`
as `UNAPPROVED`, and each AI CI took the tier and status of its asset.
ServiceNow names an asset after its model, so two assets of one model share a
name and differ by identifier and kind.

Bedrock agents and knowledge bases stay unverified. Bedrock Agents is in
maintenance mode and refuses a new agent to an account that has not used it,
and the test account may not create a knowledge base.

## Note, 2026-12-22

The summary of `RESTRICTED_DATA_TO_EXTERNAL_AI` named the dataset, by its
canonical name and its enterprise entity ID. Free text is masked by the shapes
it holds, so a masked DEV or QA deployment served both whole (ADR 0070). The
summary is as it was for a member of the unmasked group, UAT and production.
The finding also writes the sentence without the name and the ID, which the
masked rows of the view serve as the summary, and the dataset's ID and name in
`subject_id` and `subject_name`, which are masked as an ID and a name are. The
finding, its identifier, which still includes the dataset, and its count are
as they were.

## Note, 2026-12-28: the AI services of Oracle Cloud

Six resource types of Oracle Cloud are recognised beside those of AWS, Azure and
GCP, and an undeclared one is a shadow AI candidate as theirs are (ADR 0087).
