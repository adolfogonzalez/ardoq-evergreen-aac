# 0061. Mask sensitive data in the DEV and QA Ardoq environments

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

One sync run builds one model of the estate and pushes it to every configured
Ardoq environment: production (priority 4), UAT (3), QA (2) and DEV (1). The
model names people, identities, accounts, subscriptions, tenants, hosts and IP
addresses, and carries cost figures. DEV and QA are where dashboards, reports
and viewpoints are built and tried, by more people and with looser access than
production. They do not need the real values to do that; they need values that
behave like them.

The owner of the platform asked that sensitive data sent to DEV and QA be
masked, that UAT and production stay as they are, and that a person working in
DEV or QA be able to turn the masking off and on again while building a
dashboard there. Unity Catalog column masks were suggested as the mechanism.

**Column masks cannot do the first part.** The engine never reads a table to
push. `ArdoqModelMapper.build_ops` turns the run's `ResourceNode` trees, held
in memory, into batch operations, and `sync/catalog_ops.py` does the same for
the flat catalogue items; `ArdoqMultiClient` sends those operations to each
environment's `ArdoqClient`. Unity Catalog receives a copy of what was read,
after the fact, for readers. A mask on a column changes what a reader of the
table sees and nothing of what the engine sends. So the masking of what reaches
Ardoq has to be done in the engine, and Unity Catalog's part is the other one:
making sure a Databricks reader sees the same pseudonyms.

Three properties of the engine shape the decision:

- A component is found by its name within a workspace. Trees are upserted by
  `(rootWorkspace, name)`; orphans, links, marks and deletions are worked out
  by comparing names.
- Every read comes from one environment, the one of the highest priority. The
  others are written to and never read to decide anything, except to catch up
  after they missed a push.
- A deployment usually pushes to one environment: one for DEV, one for QA and
  so on. In a DEV deployment the environment of the highest priority, the one
  every run reads, is DEV itself.
- The flags are read by the engine. The canonical job, which publishes the Gold
  views, reads settings and no flag.

## Decision

Mask in the sync engine, at the one place where an operation leaves for an
environment, by the environment it leaves for. Off unless
`feature.environment_masking.enabled` is on.

### Which environments

UAT and production are never masked: `NEVER_MASKED` is the set `{3, 4}` in
`masking/policy.py`, no setting or flag changes it, and the code has no path
that sends a pseudonym to either. Every other configured environment is
masked. The decision is by exclusion so that it fails closed: an environment
nobody thought of is masked.

DEV and QA each have a switch,
`feature.environment_masking_unmask_dev.enabled` and
`feature.environment_masking_unmask_qa.enabled`, that sends real values while
it is on. Both are off by default, so turning the feature on masks.

### A masked environment may be the only one

A masked environment may be the only one a deployment pushes to, or the one
of the highest priority. That needs no stored book of pseudonyms and values.
A pseudonym is `HMAC(key, name)`: the run holds the key and, in its model,
every name it is about to push, so it can work out the pseudonym of each and
recognise it in what the environment holds. What cannot be done is the
reverse, from a pseudonym to its name, and the run needs that for one case
only: a component the model no longer holds. A book would be needed to say
what such a component was called; nothing the run does needs to know.

So `MaskedEnvironmentClient.held_as_modelled` reads the workspace and, from
the run's own nodes, builds the map from each pseudonym to the name the model
gives it (the node's name and the two names a node takes when another
source's component holds its own). It serves the aligner the components under
the model's names. The aligner then compares, updates, qualifies and finds
orphans exactly as it does for an unmasked environment. A component whose
name is in no node stays under the name it is held by: it is marked as an
orphan under its pseudonym, and deleted under it after its grace period. The
pseudonym is the same in every masked environment of the deployment, since
they share one key, so the mark made from one finds the component in each.
Each component served under the model's name also carries the name it is held
under (`heldName`), so when a dropped node comes back within its grace period
the mark made under its pseudonym is cleared and the component is kept.

Where the deployment also pushes to an environment that holds real names, the
run reads that one, and each masked environment looks for the forms a name
can be held under, as before. Environments numbered 5 to 10 are masked like
DEV and QA.

A component left under a real name in a masked environment, because the model
dropped it before the environment was masked, is renamed to its pseudonym by
the source and type its description names, so that no real name outlives the
switch; one whose name its kind keeps is masked whole.

### What the run refuses

`ConfigurationError`, before anything is pushed, when:

- the feature is on and no configured environment can be masked. This is the
  deployment of one tenant given as the unnumbered `ARDOQ_BASE_URL`: it is
  priority 4, production, and is never masked, so the flag would otherwise be
  on and do nothing. The message names `feature.environment_masking.enabled`
  and the numbered settings a DEV or QA tenant is given
  (`ARDOQ_BASE_URL_1` and `ARDOQ_API_TOKEN_1`, or `_2`), and the refusal is
  audited as `masking.environment.refused`. A deployment that also pushes to
  DEV or QA and whose flags unmask them all is not refused;
- the feature is on, an environment that is not UAT or production is
  configured, and there is no key or it is not 64 hexadecimal digits;
- the feature is on, an environment that is not UAT or production is
  configured, and `ARDOQ_MASKING_PUBLIC_DOMAINS` holds a value masking cannot
  use, which the settings left out (see "Free text"): masking without the
  domains the operator listed would replace their hosts. The message names
  the setting and not its value, and the refusal is audited as
  `masking.environment.refused` (reason `public_domains`). With the feature
  off the run goes on and the fault is a warning;
- the sync's state says an environment holds pseudonyms and the key is
  missing, or is not the key they were made with. The state holds the key's
  fingerprint (16 hexadecimal digits of an HMAC under the key), never the key;
- the masking of Ardoq, of the read model and of the canonical job's views do
  not agree (see "One decision in three places").

The bootstrap builds a deployment that has a production tenant: it reads the
workspaces and the types from it. Letting it build one without was judged too
wide a change for this decision. Instead its error for a parameter file that
names a lower environment and no production one says that such a deployment
is configured by hand, and how its tenant is numbered; the runbook says the
same.

### What is sensitive

One file, `src/ardoq_sync/masking/classification.json`, that a person edits
without reading code:

- `attributes`: every attribute of the built-in `ATTRIBUTE_REGISTRY`, either
  under `sensitive` with its kind or in `plain`;
- `mapper_fields`: the fields the mapper derives itself;
- `component_names`: for each source, the kind of its components' names, and
  the resource types that differ. A name its reader needs to read is `text`,
  which keeps its words and replaces an address, an account, a host or an
  identifier written into it, and the masked names of its own tree; `plain`
  is for a fixed vocabulary alone (a region, a location, the boundary to the
  internet), which is sent as it is but for the masked names of its tree a
  qualifier may hold;
- `view_columns`: every column of a published Unity Catalog view;
- `envelope_keys`: the keys of an evidence envelope's content that are
  neither a column nor an attribute, and the ones whose value is kept whole.

The sensitive kinds follow the list the owner approved: the names and mail
addresses of people; the names of identities and accounts; cloud account,
subscription and tenant identifiers; IP addresses and host names; cost
figures. `tests/test_masking_classification.py` fails when a built-in
attribute, a source of the built-in type registry or a published view column
is in neither list, so adding one forces the decision.

What the classification does not name is masked: a field from a published
registry entry goes as a name pseudonym (or another number of as many digits,
if a number), a source's or type's component names are masked, a view with an
unnamed column is not published while the views are masked, and in an
evidence envelope both an unnamed key and what is under it are replaced.

#### Decisions on single fields

Each value classified plain was checked against what the connectors put in
it, by pushing the trees the connectors build from their fixtures through the
default registry and looking for every host name, address, account
identifier, person and amount of the fixture in what a masked environment is
sent and in the masked rows of the views
(`tests/test_masked_connector_payloads.py`). What changed, and what stays:

| Field | Decision | Why |
|---|---|---|
| `hosting_site`, `hosting_unit`, `active_sites`, and the view columns `from_site`, `to_site`, `from_unit`, `to_unit`, `stated_sites`, `site_id`, `zone_id`, `esxi_host_id`, `host` | name | A site is not on the approved list, but IBM ACE and VMware write a host name there, and SQL cannot tell one from the other. |
| `serial_number`, `asset_tag` | id | They identify one machine to anyone holding an asset list. |
| `sys_id`, `service_now_id` | id | A record identifier of the CMDB, which finds the record and its host. |
| `runtime_resource_id`, `entra_azure_resource_id` | name | A cloud resource identifier holds the subscription and the resource's name. |
| `exposure_entry_points` | name list | It lists resource names. |
| `identity_high_privilege` | text | It names roles and may name an account. |
| `support_group` | plain | A team, like the names of the CMDB's groups, which are plain. Not a person. |
| `location`, the view column `region` | plain | A cloud region or a CMDB location. Not on the approved list. |
| `reference_documents` | plain | Links to a vendor's product documents. |
| Names of VMware datacenters and of the group of standalone hosts | plain | A site, as above; the hosts and clusters under them are masked. |

A site, then, is masked only where a host name may stand in its place. An
estate whose site names say whose it is has to reclassify `location` and
`region`.

The trees of twelve connector fixtures are checked this way: VMware (placement
and estate), IBM ACE, Ansible, Entra ID, AWS IAM, Google Cloud identity,
Oracle Cloud identity, Kubernetes, ServiceNow placement, and the Azure and
Google Cloud exposure reads. The others (Databricks, Jira, Lucidchart, GitHub,
Collibra, B2Bi, IriusRisk, Entrio, Terraform and the cloud resource trees of
AWS and Oracle Cloud) are covered by the classification of their attributes
and names, not by a fixture run.

### Pseudonyms

`HMAC-SHA256(key, "<kind>:<value>")`, with one key of 32 random bytes for the
deployment, read at run time as `ARDOQ_MASKING_KEY` through the settings
sources every other secret comes through. It is kept out of the settings'
text form, is never logged, and is not written into any statement or
operation.

- Stable: the same value gives the same pseudonym on every run, so groupings,
  joins, counts and references hold, and a dashboard built on a masked
  environment works unchanged on real values.
- One for the deployment: every masked environment it pushes to, and its
  published views, show the same pseudonym for a value. A name the model no
  longer holds can then be found by the pseudonym it is held under in each of
  them. Two deployments, each with its own key, show different pseudonyms, so
  a table of one does not unmask the other; in the usual shape, one deployment
  for each environment, that is one key for each environment.
- Shaped: a name becomes `masked-<12 hex>`; a mail address
  `u-<12 hex>@masked.invalid`; an IPv4 address one in `10.0.0.0/8` and an
  IPv6 address one in `fd00::/16`, with the prefix length kept. A cloud
  account, subscription or tenant ID that a field holds or a text writes is
  shown by its last four characters, the rest as asterisks with any hyphen
  kept: a UUID `0f8fad5b-d9cb-469f-a165-70867728950e` reads
  `********-****-****-****-********950e`, the same 32 hexadecimal digits
  without hyphens 28 asterisks and `950e`, a twelve-digit AWS account
  `123456789012` reads `********9012` and `1234-5678-9012` reads
  `****-****-9012`. Any other identifier becomes `masked-<12 hex>`. Where
  such an ID tells components apart, it keeps a pseudonym of its own (see
  below). The addresses that name no
  one machine are kept, in a field and in text, by the engine and the views
  alike (`KEPT_ADDRESSES` in `masking/text_patterns.py`): `0.0.0.0`,
  `0.0.0.0/0`, `::`, `::/0`, `::1`, `127.0.0.1`, and the networks that
  private, shared, link-local and documentation addresses are written as
  (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`,
  `169.254.0.0/16`, `127.0.0.0/8` and the three documentation blocks). An
  address inside one of them (`10.1.2.3`) is masked. A MAC address is kept:
  it is not on the approved list.
- A number that is sensitive and is not a cost, or that stands under a key
  nobody classified, becomes another number of the same sign, type and number
  of digits, worked out from the key and the number. It keeps equality and
  nothing else. A number held as a number in an identifier's field is one
  too: it is not written as asterisks, which would change its type.

**An ID shown in part, and one that tells components apart.** The owner
asked that a developer and a tester read an account or a subscription as
the console and the bill write it, by the end of it; the first characters
are the ones that tell an organisation's accounts from another's, and the
last four alone tell one of its accounts from its neighbours in most
estates. The form is worked out from the value alone, so it is the same
under every key, and two IDs that end in the same four characters read
alike: `111122223333` and `444455553333` are both `********3333`. That is
harmless where a person reads it, and wrong where the ID tells components
apart. So an ID that is a component's name, or a part of one (an account or
a subscription of a tree, the peer account a finding's name writes, the
account in an ARN or the subscription in an Azure resource identifier that
a component is named by), keeps the keyed pseudonym it had: a
UUID becomes another UUID, a twelve-digit account twelve other digits, and
the rest `masked-<12 hex>`, each unique to the value. Masking never makes
two components one, nor changes a component's ID, because two of them end
alike: `tests/test_masked_text.py` pushes, twice, a tree of two accounts
ending `3333` and one of two subscriptions ending `e1f0`, and each stays two
components with the same IDs and children. The same tree writes those IDs
in descriptions and in fields as `********3333` and
`********-****-****-****-********e1f0`, so a known account reads in text as
an unknown one does, and so does a name kept as text that a description
repeats (`Peering to ********3333`, where the finding is named with the
keyed account); a reader matches the two by the last four characters
and what surrounds them, not by an equal string, and a join of two masked
tables on such a column can pair rows of two accounts. No key a synced
table is copied by is shown in part (`tests/test_masked_view_rows.py`), and
no column a view classifies as an identifier is one a published query joins
on. A view checks the length of an identifier column's value as well as its
shape, since the warehouse's `$` also matches before a last line break: a
value with one after it keeps a keyed pseudonym, in the view as in Ardoq.

Twelve hexadecimal digits are 48 bits: among a million names the chance that
two share a pseudonym is about one in six hundred. Two names of one workspace
that do share one would become one component, so the masking client looks for
them in every tree it pushes and gives each a longer pseudonym of 24 digits,
audited as `ardoq.masking.qualified`; the rename in place and the search for a
name the model dropped know both forms. The longer pseudonym, and each mark
and qualifier below, is a keyed digest of a kind of its own (`longer`,
`flatmark`, `mark`, `qualifier`), so none of them begins as the pseudonym of
the same name does: a mark shown beside a kept name tells a reader nothing of
which masked component has that name.

When one of two such names leaves the tree, the other is pushed under its
own pseudonym again, and the components the two were held under are still
there under their longer ones. Where the run may take a component of a kind
its tree listed whole for gone (ADR 0054), it asks the environment for every
name each listed name may be held under; two names that share one of those
could each be the other's, so neither is given, and both components are kept
as the components of a kind that was not read are, rather than taken for gone
or deleted (`tests/test_cloud_network_runs.py`).

A flat catalogue is pushed without its tree, a batch at a time, so the names
of one push are not all there is: the name that shares a pseudonym may have
been pushed in an earlier run. The environment therefore holds the answer. A
masked component of a flat catalogue ends its description with a mark, 24
digits of a keyed digest of its real name in brackets, which says whose
component it is without showing the name. Before a name is written under a pseudonym
the client reads the components of that source and type; where the pseudonym
is held by a component with another name's mark, the later name takes the
long form, audited the same way. The first name to take a pseudonym keeps
it. A delete by name leaves a component whose mark is another name's, and
unmasking renames a component back only where the mark is that name's.

A flat source pushes only the items that changed since its last run, so after
a switch the others would keep the form of the state before. The sync's state
therefore records, for each environment, the state it is in and the flat
sources sent it whole in that state. After a change of an environment's
state, each flat source's whole catalogue is sent once to that environment,
through its masking client, and to no other: UAT, production and an
environment whose state did not change are sent only what changed. An
environment that did not take it is sent it again by the next run; where
that is the primary environment, the source's push fails for the run. The
items still in their grace period are sent with it where the environment
holds them, since they are held under the names of the state before, and the
items the run deletes are not. An environment that never held such an item,
one masked for the first time or added later, is not sent it: it would be
made there only to be deleted when its grace ends. A deployment that never
masked keeps no record and sends only what changed.

An IPv4 pseudonym has 24 bits, the size of `10.0.0.0/8`, the largest private
block there is: among 10,000 addresses about three pairs share one. An
address is a field and never a name a component is matched on, so two
addresses that read alike merge nothing; a count of distinct addresses can be
low by that much.

### Costs

A cost is multiplied by one factor between 0.5 and 2.0, derived from the
key, the same for every figure. Order, ratios and each part's
share of a total are as in production, so a cost chart keeps its shape while
no amount is real. Random noise for each figure would hide more and break
every sum and comparison a FinOps dashboard is built on.

The weakness is stated: a reader who knows one real figure can work out the
factor and with it every other figure of that deployment.

### Free text

DEV and QA are read by the people who develop and test against them, and
the owner's rule (2026-12-21) is that they stay readable: free text keeps its
words and loses only the values of the approved kinds. A value of one of
those kinds is found in the forms it is normally written in. A rarer form,
which a pattern could catch only by changing ordinary text as well, is left
as it is and listed below as a limit, and a kind that is not on the list (an
organisation, a place, a MAC address, a bucket, a queue) is not looked for.
What the tree being pushed masks is replaced wherever its text repeats it,
whatever its shape (see below), so a narrowed pattern loses only a value
that the estate does not hold as a component or a field. Every pattern is
in one module, `masking/text_patterns.py`, which the engine compiles and the
views hand to the warehouse. `tests/test_masking_readability.py` holds 706
texts of ordinary estate text (descriptions of a CMDB, Kubernetes, middleware,
Windows, versions, paths, files, packages, links, shell commands and runbook
steps) that both forms must leave as they are, 217 texts that hold a value
of every approved kind in its normal forms, which both must replace, and
the ordinary texts that still
change (the table below). A second corpus, written apart from the first to
measure the same rules against text their author did not choose
(`tests/_masking_corpus.py`), holds 505 ordinary texts and 362 that hold
values. Every count below is given for both.

Descriptions, summaries and reasons lose, each to the pseudonym the value has
as a field: a mail address; a UUID, with or without its hyphens, and a
twelve-digit account number, and one written `1234-5678-9012`, each shown
by its last four characters in the engine and the views alike, as is an
account number glued to `acct` or `account` (`acct210987654321`) or written
in three groups of four after an account word (`AWS account 2109 8765 4321`
reads `AWS account **** **** 4321`); a Google Cloud project after the words
that say an ID follows (`projects/`, `project:`, `project=`, `project_id`,
`--project`, `GCP project`, `Google Cloud project` and the like), any ID or
project number but a placeholder (`project=default`, `project id: missing`),
and after `project` alone an ID that holds a digit and is no word with a
number after it, so that `project manager`, `project follow-ups`,
`project pre-prod` and `project phase-2` read as they were written; an OCID;
an IPv4 address; and an IPv6 address of three groups or more, or one that
begins with `::` and has two groups after it (`::ffff:a01:203`,
`[::ffff:c0a8:101]:443`). Two groups are no address (`dead::beef`,
`ABC::DEF`, the link-local `fe80::1`), and neither is a MAC address, nor a
run of six pairs of hexadecimal digits or more between colons, which is a
Fibre Channel WWPN (`50:06:01:60:3b:20:19:7a`) or a key's fingerprint. The
addresses that name no estate are kept: the cloud's metadata and DNS
addresses (`169.254.169.254`, `168.63.129.16`), the public resolvers
(`8.8.8.8`, `8.8.4.4`, `1.1.1.1`, `1.0.0.1`, `9.9.9.9`), a netmask and a
wildcard mask (`255.255.240.0`, `0.0.0.255`), loopback and the local
multicast block `224.0.0.0/24`. An Azure resource identifier, however `/subscriptions/` is cased,
and the path of an Azure management group, a Google Cloud resource path and
an ARN that names an identity (an IAM user, role or group, an STS session,
what IAM Identity Center holds) keep their shape and lose the account, the
group and the names in them. Of any other ARN only the account is replaced:
`arn:aws:s3:::my-bucket` reads as it is. A view shows each of them as
`<resource>`. Its last part ends, in both forms, at a separator, a quote, a
bracket, a bar or a space of any script, none of which such a name holds,
so `<resource>|rg-two` and `<resource>'s owner` keep what follows; the
class of those characters is written out, since Java's `\s`, which the
warehouse uses, matches fewer spaces than Python's.

A value a URL encodes is found as its plain form is: an Azure resource
identifier, an ARN, a GUID and a mail address written with `%2F`, `%3A` and
`%40`, in either case, for the slash, the colon and the at sign
(`arn%3Aaws%3Aiam%3A%3A...`, `%2Fsubscriptions%2F...`,
`login_hint=jo.fake%40corpfake.example`), each replaced as its plain form
is, with its separators written as they were; a GUID after `%2F` is read
from its first digit, and the `F` is no part of it. The step of a OneDrive
or SharePoint personal site, `/personal/jo_fake_corpfake_com/`, is a
person's mail address and is replaced (`/personal/<user>/` in a view).
Neither form is ordinary text.

A cost written into text is a value of an approved kind: a figure with a
currency's sign (the dollar, with a country's letters too, as in `US$`, the
euro, pound or yen sign) or its ISO code (`USD`, `EUR`, `GBP`, `JPY`, `AUD`,
`INR`, `CHF` and the other common ones) before or after it, the code in
brackets before it (`Monthly cost (USD): 12,450`) or glued to it after
(`12,450USD`), or `dollars` or `euros` after it; or a figure after a word
that says it is one (`cost`, `costs`, `spend`, `price`, `budget`, `charge`,
`charges`, `amount`), with a colon, an equals sign or a quote between them
(`cost=1,200`, `"cost": 1200.00`), or `of` (`cost of 1200 per month`). A
figure is a run of digits whose thousands may be set apart by commas, full
stops, apostrophes or spaces (`CHF 1'200.00`, `12 450 EUR`), or a range of
two (`$10,000-15,000`, `EUR 1,000-2,000`, `$5-10k`), and is replaced whole
or not at all. The figure is replaced and what says it is money is kept, in
the engine and the views alike: `Cost: $12,450.00/month` reads
`Cost: $<amount>/month` and `48,000 EUR` reads `<amount> EUR`.

Shell, configuration and runbook text reads as written. A sign after a
figure counts only where no name and no shell punctuation goes on from it
(`kill -9 $PID`, `tail -100 $LOGFILE`); a dollar sign glued to a word not at
all (`cut -f$1,2`); a dollar sign before one digit only where a price goes
on from the digit: a decimal, `k`, `M` or `b`, a range, a slash and a unit a
price is given per, and one more (`$5/month`, `$3/GB`, `$5/user/month`; a
period, a user, a seat, a head, a licence, a megabyte, gigabyte or
terabyte, a unit, a call or a request), `a` or `an` and such a unit
(`$5 a month`), or `per` or `each` and a word (`$5 per seat`), so
`Usage: rotate.sh $1 $2`, `cd $1/src && make`, `awk '{print $1/$2}'`,
`mv $1 a.txt`, `ln -s $1 a`, `seq $1 100` and `echo $1/day/logs` read as
written; a dollar figure of one or two digits beside another dollar sign
and a space not at all (`echo $10 $11`, `echo $9 $10`); and a code glued to
a figure that begins with a nought is a name (`EUR01`). The
codes that are also words (`CAD` drawings, a `SAR` report, `NOK` for not OK)
count only beside a figure with a separator (`CAD 1,250.00`, `1,250 CAD`,
`CAD 12.50`), so `CAD 2024 licence server`, `SAR 1042 closed` and
`20 CAD workstations` read as written. After a word alone, with no sign and
no code, the figure has a separator or decimals (`cost: 12,450.00`,
`budget 50,000`, `budget 1 250 000`; digits a space parts are thousands
only where three digits end the figure, so `amount 1 1000`,
`Weights: cost 10 20 40` and `Charge 2 100mAh cells` read as written), or
three digits and a period after them (`per month`,
`/month`, `a year`, `each week`: `cost of 1200 per month`); it is no year
and no percentage, and no unit follows it (`GB`, `hours`, `days`, `users`,
`requests`, `licences`, `story points` and the other units and counts of
`_COUNT_UNITS` in `masking/text_patterns.py`). A bare integer after such a
word is a setting, a count or a metric's as often as a cost
(`ip ospf cost 100`, `STP path cost 20000 on the trunk`,
`token budget 4096`, `amount: 256`, `route cost=100 metric 10`), so it
reads as written, as do `costs 3 days`, `budget 2027 approved`,
`costs 10% more`, `budget 1,500 hours` and `amount 500 GB`. Two forms of a
record make a whole figure a cost after `cost`, `costs`, `price`, `spend`
or `budget` (not `amount` or `charge`): a colon, an equals sign or a quote
and one before three digits or more (`Cost: 4500`, `Budget: 250000`,
`cost=1200`, `"cost": 1200`, `price: 1500 per licence`), and a multiplier
after the word alone or `of` (`budget 250k`, `budget of 250k`), the year,
the percentage and the unit kept as before (`budget: 300 story points`,
`budget: 128k tokens`). A setting's word just before the cost word, after a
space, a hyphen or an underscore, keeps its figure: `stp`, `ospf`, `path`,
`tree`, `port`, `link`, `route`, `token`, `retry`, `error`, `crawl`,
`memory`, `metric`, `latency` and `interface` (`ip ospf cost: 100`,
`OSPF interface cost: 100`, `spanning-tree cost: 200000`, `path_cost=200`,
`retry-budget: 100`, `token budget 8k`). After `invoice` or
`bill` the figure has a separator too, since a number has a total's shape
there: `Bill 1042` and `invoice 12345` read as written, `bill 1,250.00` does
not. A figure in text is replaced and not scaled, since a text does not say
which figure of the estate it is; a figure that the last four characters of
an identifier shown in part stand for is none. No ordinary text of either
corpus changes for a cost, and every cost of both is replaced; the forms of
shell text and of a setting that still change are in the table below.

A dotted quad that a word says is a version is one, and is kept. The words
are of two sorts. A version word stands straight before it, after a space, a
colon, an equals sign, a hyphen or an underscore, or as XML and JSON write a
version (`<Version>1.0.0.0`, `version="1.0.0.0"`, `"version": "1.0.0.0"`,
`{"version":"4.0.0.1"}`): `v`, `ver`, `version` and the words that end in it
(`AssemblyVersion`), `release`, `build`, `patch`, `update`, `hotfix`, `rev`,
`firmware`, `bios`, `kernel`, and the words a benchmark numbers its rules by
(`section`, `chapter`, `control`, `benchmark`, `recommendation`, `CIS`). Or
the name of a product whose versions ordinary text writes as four numbers
stands before it and a space, with up to two capitalised words of the
product's name between them (`Oracle`, `WebLogic`, `WebSphere`, `Liberty`,
`Tomcat`, `MQ`, `IIB`, `Sterling`, `SOA`, `Db2`, `Informix`, `BIG-IP`,
`Veeam`, `Commvault`, `NetBackup`), so `Oracle 19.3.0.0`,
`Oracle Database 19.21.0.0 RAC` and `Oracle WebLogic Server 12.2.1.4` stay.
A product is on the list only where it keeps ordinary text of the two corpora
as written, which was measured by taking each word out in turn. The name of
an appliance or a management endpoint, which text writes before its address
(`vCenter`, `ESXi`, `iDRAC`, `NSX`, a firewall), is not on it, and neither
are the words that kept no ordinary text (`Windows`, `Exchange`, `Java`,
`SAP`, `Citrix`, `office` and others an earlier list held). After any other
word a dotted quad is an address. So it is after a product's name where a
word that says an address follows stands between them (`Oracle on 10.1.2.3`,
`Oracle listener 10.1.2.3`, `Oracle Host 10.1.2.3`) or where a port follows
it (`Oracle 10.1.2.3:1521`, `MQ 10.1.2.3(1414)`, `Oracle 10.1.2.3 port 1521`).

A version the rule does not know is read as an address: the engine shows
another address in its place, and a view `<ip>`. Of the 73 four-part numbers
in the ordinary text of the first corpus, its table of costs included, 3 are
read so (`esxi 7.0.3.1`, `NSX 4.1.2.1`, `Qualys agent 5.2.0.47`); of the 60 in
the 58 texts of the second corpus that hold one, 9, each after a product that
is not listed (the table below). Of the 28 and the 116 four-part numbers in
the texts of the two corpora that hold values, none is kept. No listed product
writes a first number of three digits (Liberty, the highest, numbers its
releases by the year, `26.0.0.1`), so after a product's name a quad that
begins with one is an address (`Oracle 192.168.1.10`, `BIG-IP 172.31.0.5
pool`). An address written straight after a version word, or after a listed
product with a first number of one or two digits, with no port and no word of
an address between them (`version 10.20.30.40`, `Oracle 10.1.2.3`, `Oracle DB
10.40.12.7`), is kept; neither corpus holds one, and it is listed under "What
is not found". A view holds the full stops of a version apart as the character
U+FDD0, a noncharacter no text that is interchanged holds, until its addresses
are replaced, and writes them back after; a text that holds that character
shows a full stop in its place in a view.

A host's qualified name is found by its shape and replaced by a name
pseudonym: two or more labels under a suffix only a private network uses
(`web01.corp`, `db-1.internal`, `host1.prod`, `nas.home.arpa`), three or more
under a public one (`sql07.corp.example.com`). A label may hold an underscore,
a letter outside ASCII or a leading hyphen, and a name may begin with `*.` or
with a service record's `_ldap._tcp.`; each such name is replaced whole, and a
suffix glued to a word (`fs01.corp.example.com_backup`) ends the host there. A
name after asterisks is a host (`**** sql07.corp.example.com`), but for the
last four characters an identifier is shown by, after its eight asterisks or
its two groups of four (`********9012.signin.aws.amazon.com`), which the
engine reads as part of the identifier it finds first, and a view the same. A
product's site of two labels (`github.com`, `acme.eu`) stays, and so does a
dotted name that ends otherwise (a table, a file, a version). So do these,
which have a host's shape:

- A vendor's own host: a name under a well-known public domain, subdomains
  included (`PUBLIC_DOMAINS` in `masking/public_domains.py`: the sites,
  documentation, portals, consoles and registries of the vendors, services and
  projects an estate's text names, and the domains Kubernetes labels and
  annotations use: `learn.microsoft.com`, `portal.azure.com`,
  `docs.aws.amazon.com`, `console.aws.amazon.com`, `www.servicenow.com`,
  `support.atlassian.com`, `kubernetes.io`, `istio.io`, `argoproj.io`,
  `github.com` and others). So `sidecar.istio.io/inject`,
  `argocd.argoproj.io/instance`, `external-dns.alpha.kubernetes.io/hostname`,
  `topology.ebs.csi.aws.com/zone` and `git@github.com:org/repo.git` read as
  written, and so does a Kubernetes service's name under `svc.cluster.local`,
  whose parts are a service's and a namespace's names. An operator adds
  domains to the list with `ARDOQ_MASKING_PUBLIC_DOMAINS`, comma-separated,
  each of two labels or more and none a country's public suffix (a country
  code with `co`, `com`, `net`, `org`, `gov`, `ac` or `edu` before it, such as
  `co.uk`, under which every host of the country would be kept), at most 200:
  the bootstrap writes it from `governance.maskingPublicDomains` and Terraform
  from `masking_public_domains`, to the sync and to the canonical job alike,
  and both refuse a value of another shape. The engine and the views read the
  same list, and the views' fingerprint holds it, so a change rebuilds them. A
  value the engine cannot use is left out when its settings load, and its
  fault logged as a warning without the value, so the load goes on; whether
  that matters is decided with the feature's flag, read when the run builds
  its clients. With the feature on the run is refused, without repeating the
  value, and the refusal audited (`masking.environment.refused`, reason
  `public_domains`), since it would mask the hosts the operator listed; with
  it off the run goes on, as one that masks nothing. The views read the
  setting only where they are masked, and refuse a value they cannot use
  there. A domain is added in code, to `PUBLIC_DOMAINS`, where every
  deployment needs it.
- Not a tenant's host: under a suffix a vendor names its customers' hosts
  under (`TENANT_SUFFIXES`), the labels in front are the estate's, and only
  they are replaced; the suffix reads as written. A view shows
  `<host>.blob.core.windows.net`; the engine shows the host's pseudonym and
  the suffix (`masked-<12 hex>.blob.core.windows.net`), whether or not the
  tree holds the host. The suffixes, each taken from the vendor's own
  documentation where it gives the form (the feature's research notes cite
  each page, and say where none was found): Azure
  Storage's `blob`, `file`, `queue`, `table`, `dfs` and `web` endpoints under
  `core.windows.net`, `database.windows.net`, `servicebus.windows.net`,
  Azure Cache for Redis's `redis.cache.windows.net`, Cosmos DB's
  `documents.azure.com`, the PostgreSQL, MySQL and MariaDB servers under
  `database.azure.com`, AI Search's `search.windows.net`, the three
  endpoints of an AI services account, `cognitiveservices.azure.com`,
  `openai.azure.com` and `services.ai.azure.com`, `vault.azure.net`, `azurewebsites.net` and its `scm` endpoint, `azurecr.io`,
  each with its `privatelink` zone, an Azure Databricks workspace's
  `<n>.azuredatabricks.net` and a public address's
  `<region>.cloudapp.azure.com`; S3 and its website endpoints, an RDS
  instance's, a load balancer's, an API Gateway API's, an EKS cluster's, an
  OpenSearch domain's and a Redshift cluster's endpoint under a region of
  `amazonaws.com`, an ElastiCache node's under `cache.amazonaws.com`, whose
  region is written short (`use1`, `usw2`), an instance's public name under
  `compute.amazonaws.com`, and an account's sign-in page under
  `signin.aws.amazon.com`, named by its number or its alias (a number shows
  its last four, `********9012.signin.aws.amazon.com`, as an account does);
  `cloud.databricks.com` and `<n>.gcp.databricks.com`; Salesforce's
  `my.salesforce.com` and `lightning.force.com`; Oracle Fusion's
  `fa.<pod>.oraclecloud.com` and its identity domains; and the sites a SaaS
  gives each customer at `atlassian.net`, `service-now.com`, `okta.com`,
  `okta-emea.com`, `oktapreview.com`, `slack.com`, `collibra.com`,
  `iriusrisk.com` and `ardoq.com`. The vendor's own hosts under them
  (`status.atlassian.net`, `help.okta.com`, `app.ardoq.com`,
  `privatelink.blob.core.windows.net`) begin with a label a tenant is not
  named by (`www`, `docs`, `help`, `support`, `status`, `api`, `login`,
  `app` and a few others) and are kept, and so is a region's own sign-in page
  (`us-east-2.signin.aws.amazon.com`). A service's endpoint that names no
  tenant (`ec2.eu-west-1.amazonaws.com`, `s3.amazonaws.com`, a service
  principal such as `redshift.amazonaws.com`) has no label before a suffix
  and stays. An instance on AWS's internal network is named
  by its address (`ip-10-40-12-7`, with or without
  `.ec2.internal` or `.<region>.compute.internal`) and is a host whatever
  follows it.
- A file's or a configuration's name: one whose first label is a word of a
  file (`config.prod`, `appsettings.Local`, `release.lab`) or that begins
  with a dot (`.env.local`). `srv01.prod` is a host.
- A package or a class named in reverse, its first label a top-level domain
  (`com.example.app`, `io.quarkus.dev`, `org.apache.kafka`).

The cost of the vendors' domains is that an estate's own host under one that
is no tenant's suffix (`orders.corp.azure.com`, a private zone named like a
vendor's, `corpfake.servicenow.com`, `corpfake.oraclecloud.com`) is kept in
free text unless the tree holds it, as a component's name or a field's value,
and in a view always: 3 of the 362 texts of the second corpus that hold
values, and none of the first.

The suffixes are `HOST_PRIVATE_SUFFIXES` and `HOST_PUBLIC_SUFFIXES` in
`masking/text_patterns.py`; a host under a suffix they do not hold stays.
`prod` and `lab` are listed as private, since no public name ends so; `eu`,
`ai`, `global` and `ad` as public, so that a site of two labels under them
stays; others an estate uses (`systems`, `aws`) are added to the list when it
is found to use them. A name of more than 64 labels before its suffix is not
found, which bounds the work of every match. Every pattern starts a match
only where what precedes allows it and repeats no group without a bound, so
each takes time linear in its text, in Python and on the warehouse. Over 75
hostile texts of 100 KB, each a run of what one pattern looks for, the
slowest pattern took 0.09 seconds in Python and 0.17 seconds in Java's
`java.util.regex`, the whole chain of a view 0.44 and 0.66 seconds, and the
engine's `text()` 0.26 seconds; at 200 and 400 KB the worst nine took two
and four times as long. Over 157 more, of the patterns the twelfth to
fourteenth reviews changed, at 25, 50 and 100 KB, each doubling of the
length took 1.9 to 2.1 times as long, but for two units whose single runs
took 2.9 and 5.8 times as long and, timed again as the best of three, took
twice as long at each doubling from 25 to 400 KB; at 100 KB the slowest
took 0.06 seconds for one pattern, 0.25 seconds through a view's chain in
Python and 0.33 in Java's, and 0.21 through the engine's `text()`.

A value is found wherever a sentence puts it: at the end of a sentence
(`from 10.20.30.40.`), before a colon, in brackets or quotes, and joined to a
word by a hyphen (`DefaultWorkspace-<uuid>-WEU`). Only what runs on holds it
in: a digit, or a dot and a digit, after an IPv4 address or an account
(`10.20.30.40.5` is a version), and a file's extension after an IPv4 address
(`app-1.2.3.4.jar`); another hexadecimal digit next to a UUID; a hexadecimal
digit, or a separator and another group, next to an IPv6 address. A UUID
written without hyphens is held in the same way, by a hexadecimal digit only:
a letter beyond `F` or an underscore joined to it (`kv<uuid>`, `<uuid>_old`)
leaves it a UUID. A mail address may hold a letter outside ASCII in its local
part and its domain, and an underscore in its domain.

Only a letter, a mark or a digit continues a host's label, a mail address or
a word, of any alphabet: a table of ranges of code points
(`_LETTER_RANGES` in `masking/text_patterns.py`) holds those beyond ASCII, from
version 15.0 to 17.0 of the Unicode Character Database. Every other character,
punctuation, a symbol, a space or a control of any script (an ideographic full
stop, a guillemet, a no-break space), ends a name as an ASCII space does, so
the value beside it is found and the word beside it kept. The warehouse knows
`\p{L}`, but Python's `re` does not and neither form may hold a backslash, so
both read the table.

What is pushed to Ardoq also loses the names of its own tree: the name of
every node of the tree, without the qualifier a duplicate was given, and every
value of a field of the kind name or id, wherever one of them occurs as a
whole word in a description or a text field of any node of that tree. The
VMware connector, for one, writes a host's name into its description.

The values with a shape are found first, in the text as the model holds it,
and the names of the tree are replaced around them. Were the names replaced
first, a cluster named `prod` would turn `web01.prod` into `web01.` and a
pseudonym, which no pattern knows for a host any more, and a node named `10`
would take the first number of `10.20.30.40` and leave the rest. So a name of
the tree is replaced inside a host, an address or an identifier only where it
is the whole of it, and everything else of such a value is replaced by the
value's own pseudonym. One method of the masking client builds every text it
sends that way: a description, a kept name, a free-text field, the name and
text of a component the model no longer names, and a flat item's.

The names themselves lose them too. A name kept as text or as it is may hold
another component's name, or a value with a shape, which a name kept as it
is loses like one kept as text: the Kubernetes connector names a namespace
`<cluster>/<namespace>`, and the sync tells two applications of one name
apart by their parent, `Billing (ACEPROD01)`. So every name the masking client
sends first has the masked names of its tree replaced inside it, those of the
nodes masked whole and what each was before it was told apart from a
namesake: the namespace `shop/default` of the cluster `shop` reads
`masked-<12 hex>/default`, and the application
`Billing (masked-<12 hex>)`. The digest of a node's ID that `with_digest`
adds where a parent is not enough is replaced by a digest of it under the
key, since an unkeyed one could be tested against a guessed ID. Where two
kept names still read alike, the later is pushed with ` ~` and eight digits
of its name's keyed digest. A component whose name is kept carries a line
`Masking mark: masked-<24 hex>` above its provenance line, so that the
rename in place finds it by mark when its shown name depends on its tree.
Every form is worked out from the real names and the key, so it is the same
on every run, and masking, unmasking, masking again and a delete keep every
component's ID.

A name of the tree is a run of words, and a word a run of letters, marks and
digits of any alphabet, so a cluster named in Japanese or Cyrillic is found as
one named in Latin letters is. A name is found whatever its capitals, and
whether an accented letter is one character or a letter and a combining mark
(both sides are compared in the compatibility form NFKC, case-folded, and
put in that form again). NFKC was chosen over NFC because it also reads a
full-width letter, the Kelvin and Angstrom signs and a ligature as the
letters they stand for; the case fold, and not the small letters, because it
reads a sharp s as `ss`; and the dotted and the dotless I of Turkish are read
as `i`. Each finds more and never less, and what it finds more of is masked.
Where the text writes a name exactly as a component has it, that one is
taken. A word also ends where a Latin letter meets a letter of another
script, so a server named beside a Chinese, Japanese, Korean or Thai word
written without a space is found, and a run of digits is a word of its own
beside a letter of such a script, so a name that begins with a digit, or is a
number, is found there too; a name inside a run of one such script, with no
space and no change of script around it, is not. A name told apart twice (`web (AWS (eu-west-1))`),
or with a digest after it, is found as the connector wrote it (`web`); a part
of a name shorter than three characters is not looked for alone, and nor are
the names of vendors, clouds and products (`PUBLIC_WORDS` in
`masking/names.py`: `AWS`, `Azure`, `Kubernetes` and others), so a finding
`AWS Config should be enabled` keeps its words where the tree holds
`AWS (eu-west-1)`. A public word or a short token is kept only where it is
not the exact name of a component of an approved kind that the tree masks,
nor a value of a field of an approved kind; where it is, it is replaced
wherever the tree's names and text hold it: a host named `sap`, an account
named `Snowflake` and an owner named `jo` are replaced, whatever word they
are.

A masked environment never shows a real name a component held masked. When a
server leaves the tree while an application named after it stays, the run no
longer knows the server's name is one, and a kept name, a description or a
free-text field that still writes it would be sent with the real name in it.

**The record.** So each push of a tree to a masked environment writes down
every name the tree masks: the names of the components masked whole, what
each was before it was told apart from a namesake, and the names its fields
of an approved kind hold. For each, a file of its own beside the sync state
keeps (`masking_departed_names.json`, by workspace and source) a digest of
the name under the deployment's key, the pseudonym the name is shown as and
the number of words it has. The file is one object of two members:
`generation`, the count of its writes, and `names`. The digest is HMAC-SHA256 of the name as it is
compared (NFKC, case-folded), under a kind of its own, `tree-name`, which no
pseudonym, mark or qualifier is made with, cut to 24 digits. The file holds
no name, no node ID and no digest made without the key; beside each source's
names it holds the fingerprint of the key they were made with, and a part
written with another key is discarded when it is read.

**The one rule.** A name on record that the tree no longer holds has left.
The pseudonym of such a name is put in place of a run of text only when the
digest of that run, under the key, is the digest on record for a name of
that many words. The tree's kept names, descriptions and free-text fields
are read run of words by run of words, only runs of as many words as a name
that left has, and each run that passes is given to the tree's names for
that push, so it is replaced wherever and however it is written. The fields
are read from the operations built for the push, as they are about to be
sent: every custom field of the kind text, with each text of a list or of a
mapping inside it, whatever the mapper made the field from. A field the
mapper sends tomorrow is read without a change here, and a test fails if one
is sent unread (`tests/test_masking_record_runs.py`). Nothing is
taken for a name by the place it stands in or by what stands beside it, and
nothing an environment shows decides it: there is no read-back
(`masking/departed.py`). A description whose host changes from one run to
the next shows the pseudonym of the host it names now, and a text that names
nothing that left is sent as it is.

**Why every name, every run.** The other design considered records a name
only when it leaves, taking it from the last copy of the tree in Bronze. That
copy holds what the run before read, not what a masked environment was sent:
which names were masked depends on the classification and the tree as they
were, it is absent after a reset and after a run that withheld the source,
and a name that leaves while every environment is unmasked for longer than
one run is in no copy by the time one is masked again. A miss there is a real
name sent in clear with nothing to show for it. Writing every name down
is what the rule costs in storage.

**Where the record is kept, and how large it may be.** A name on record is 51
bytes as the file is written, and up to 75 with the longer pseudonym of a name
told apart and the day it left. A tree does not hold one name a node: each
value of a field of the kind name or id is a name too. 100,000 nodes with one,
two and three such fields hold 200,001, 300,001 and 400,001 names: 9.7, 14.6
and 19.5 MiB. That is 19%, 29% and 39% of the 50 MiB a sync state may be,
before anything else the state holds, and the state is read, redacted and
written whole by every run and every reset. So the record is not in the sync
state: it has a file of its own in the same folder, written by the same store
with the same atomic replace and the same refusal of a path outside the store,
compact, and bounded on its own: 1,000,000 names and 128 MiB. It is not
redacted: it holds digests and pseudonyms only, and a redaction by key would
take out of it the part of a source or a workspace named `Secrets`, `API Keys`
or `Tokens`. What the file holds after a write is read again and its SHA-256
compared with that of what was meant; where they differ the push is refused
(`unsaved`). Once the new text is written beside the file, and last before the
rename that puts it in the file's place, the store reads the count of writes
at the file's start: where that is higher than the count this store last read
or wrote, another process wrote the record since (a maintenance command such
as `--migrate-iriusrisk` run while a job syncs), and the push is refused
(`unsaved`) rather than write over the names that process added; the next run
reads them. A file at the count of a write this store tried and that failed is
its own only where its SHA-256 is that of the text it tried, and is otherwise
refused as another process's. The guarantee is detection, not prevention. The
look and the rename are two steps on a Unity Catalog volume, for which
Databricks documents no exclusive create and no lock: its pages on volumes and
on files list what a volume does not support (direct-append and non-sequential
writes) and say nothing of either
(https://learn.microsoft.com/azure/databricks/volumes/volume-files,
https://docs.databricks.com/aws/en/files/). The look comes as late as it can,
so the time left between them is that of one rename; a write of another
process within it is lost to the look. So two writers that looked at the same
count may both write it, and the later replaces the earlier's text. The
earlier finds out: it remembers the SHA-256 of the text it last wrote, and its
next write refuses (`unsaved`) where the file no longer holds that text,
whatever its count; and when it saves the sync state it reads the file again,
and where the file no longer holds its text, or is gone, it logs an error,
audits `ardoq.masking.withheld` (reason `record_replaced`) and stamps the
state's count `unreadable`, so the next run pushes nothing masked until the
operator puts the newest record back or resets it (Runbook 34). Two writers
save the same state file too, and the later's state is the one kept: where the
writer whose text the record holds saves last, the names of the other's write
are not on record and nothing says so. That needs two writers of the record of
one deployment at once, which only a maintenance command run beside a sync
gives. A record an earlier version kept inside the sync state, under
`masking_departed_names`, is moved into the file the first time it is read,
beside what the file holds, and the key is taken out of the state. A million
names are 49 MiB as measured and at most 72 MiB; the file bound is never the
first one reached. On local disk, reading a million names takes 0.4 seconds,
taking them into the record 1.0 second and writing them (with the look at the
count before the replace) 1.5 seconds; the record then holds 148 MiB of the
driver's memory. At 400,000 names it is 0.1, 0.4 and 0.6 seconds and 62 MiB.

**A full record withholds; it never forgets a live name.** The bound counts
names, whatever node or field they came from. When a push would pass it,
room is made only from the names that are dated (see "When an entry goes"):
the ones that left their tree and that no text named in the last whole run,
the longest dated first, with a warning. A name a tree holds, and one that
left and a text still names, is never dropped: before room is made, every
text the nodes of the tree being pushed hold, in any attribute, is read for
the dated names, and one it names is kept. Where the dated names are too
few, nothing is written and nothing is dropped: the push of that tree to
that masked environment is refused, with an error in the log and the audit
event `ardoq.masking.withheld` (reason `full`), and nothing of the tree is
sent to it. It fails as any push to that environment does: a secondary is
left drifted and the others are pushed, and a primary fails its tree. The
same refusal, with the reason `unsaved`, answers a record that cannot be
written before a push. Runbook 34 has the steps.

**Whole, or refused.** Two things only let a tree be pushed masked: a record
that is whole and well formed, and a deployment that provably never wrote
one. Anything else refuses every masked push of the run (`unreadable`, with
the audit event `ardoq.masking.record_unreadable`), and the rest of the run
goes on, because the names that left are in the record that is missing and
a run without it would send them:

- The file cannot be opened or read, for any reason but that it is not
  there: a permission, an input or output error, a time-out, a folder or a
  link in its place. The file is opened directly and no look at it comes
  first, so no failure of such a look is taken for absence.
- It is not JSON, is larger than 128 MiB, is not the object of `generation`
  and `names`, or a workspace, a source, a part, a key or a name in it is
  not of the shape the sync writes. A part of the wrong shape is never read
  as an empty one.
- It is not there while the sync state says one was written, or its count
  is lower than the one the state saw: a file deleted, or put back from an
  older copy.
- The state's own count is not a count.
- The client was never handed the record: a push from code that did not
  read it refuses, and starts no empty one. The sync run and the push of the
  threat library both read it before they push.

The sync state holds the count of the record's writes
(`masking_names_generation`, a number and no name). Every save of the state
stamps it once a record was written, and a reset of the state keeps it. A
reset of a state that cannot be read takes the count from the record's file;
where the file cannot be read either, the new state holds `unreadable` in
the count's place, so that every masked push refuses (the state "does not
say which record") until the operator corrects the count or resets the
record: a file deleted after that would otherwise read as a deployment that
never wrote one. A deployment that never wrote a record has no such key, and
its state is what it would be without masking.

The operator has one way to accept the loss:
`--reset-masking-names forget-departed-names` removes the file and the
count, in that order, and is audited (`ardoq.masking.record_reset`, with the
count removed). The next masked run starts a record as a first run does, and
a name that left before is known to nothing. A wrong confirmation, an empty
one included, changes nothing, exits with an error and is audited as
`ardoq.masking.record_reset_cancelled`; it is never taken for a sync.

**Written before anything is sent.** The record is saved to its store by
each masked push, after it has worked out the tree's names and before its
first request, where it holds a name the store does not. A run that stops,
or that cannot save its state after pushing, has therefore left on record
every name it sent a pseudonym for; a name recorded and never pushed costs
51 bytes and nothing else. Two environments pushed from two threads write
one after the other, and a push waits for the write its names are in. A
write that fails, for a storage error or for any other, leaves the record
marked as unsaved, so the next push writes it again before it sends. The
price is one write of the whole file for each tree that brings a new name:
0.6 seconds at 400,000 names on local disk, and nothing in a run whose trees
bring none.

**What the rule costs.** While no name of a tree has left, no word of its
text is digested: the cost is one digest for each name the tree masks,
whatever the length of its text and of its kept names. While one has, each
word of the tree's text costs one digest for each number of words a name
that left has, 1.2 microseconds each: 3 seconds for 50,000 nodes described
in 52 words each and 6 seconds for 100,000 where the names that left are of
one word, 9 and 18 seconds where they are of one, two and three, for each
masked environment. It is linear in the words of the text and does not grow
with the number of names that left. What was found is kept in memory for the
push that found it and for no longer, and what was not found is not kept.

**When an entry goes.** A name the tree holds again is a name of the tree. A
name that left and that no text of its tree names is dated, and a dated name
is the only kind that can be dropped: when the record is full, the longest
dated first. No name is dropped for its age. One a text names is not dated,
and one that was dated and is named again loses its date in the push that
finds it. Names are dated only at the end of a whole run, one that pushed
every tree without a failure and withheld nothing, and only for the sources
that run pushed: a partial read, a run of some sources, a run that failed or
withheld, and a tree with no node date nothing and drop nothing. A name is
dated where no tree of its source pushed in the run holds it, whatever the
workspace and however many times a tree was pushed: two pushes of one tree
in a run date nothing that either of them holds.

No reset touches the record. `reset_state` and `reset_sources` start the
sync state over; the record holds keyed digests and pseudonyms, exposes
nothing, and a tree built again must still not be sent the names that left
it. Only a change of key discards a part, when it is read: its digests
cannot be made again. And only the operator's reset of the record itself
removes it.

**One source, several workspaces.** The names a source has on record are
looked up in every workspace it has a part in, under the same key. A name
that left the source's tree in one workspace is known to the source's text
in every other; a source moved to another workspace is read against the
record it left behind; and a name one tree of the source still holds is not
taken for one that left another. No part goes by its age: that of a source
whose connector was removed stays, and a source put back after any time is
read against it. What bounds the record is the count and the size above,
with their refusal.

**While every environment is unmasked.** With the feature on and a key set,
a push to an environment that its switch unmasks still writes down the names
of its tree, and the end of the run dates what left: a name that came and
went in that time is known once an environment is masked again. Such a push
sends real values whatever becomes of the record, so a record that cannot be
read or written does not stop it; the error is logged and the push goes on.
An environment being renamed back after the feature was turned off writes
nothing down, and with the feature off no file is read, written or made.

**What only an environment knows.** A component the model dropped before
masking started, or while the feature was off, is in no record,
and an environment may still hold it under its real name. Before any
environment is pushed a tree, each masked one reads its workspace once and
puts the names of such components, where their kind is masked, on the
shared record, so that every masked environment masks them in the text of
the nodes that stay, in that same run: `orders for edgefake01` is masked in
the run that masks `edgefake01` itself, in QA as in DEV, and stays so after
that component is deleted. The component itself is masked whole, its own
name and the names that left replaced in its text. That read is handed to
the one push of the same tree that follows, which is spared its own, and to
no other. This is the only thing still read from an environment for the
names that left, and it reads names, never pseudonyms.

What remains, each for the reason given:

- A name that both left its tree and was dropped from a full record, and
  that a text of a later push names again, is sent in clear. This needs a
  million names on record, of which that one was dated and named by no text
  of the tree whose push made the room; see "A full record withholds".
- A name of more than 24 words is replaced where it is the whole of a text
  and not where it stands among other words, in the tree or after it left:
  a text is read for runs of at most 24 words, which bounds the work.
- A name of several words is found with the characters between its words as
  the component had them: `Fake Srv 2` is not found in `fake-srv-2`.
- The name of a vendor, a cloud or a product (`PUBLIC_WORDS`) that was the
  exact name of a component is the product's word again once the component
  has left, and is not looked for. The same text therefore shows a pseudonym
  while the component is in the tree and the word once it has left, and a
  reader who kept both learns what that pseudonym stood for.
- A name that is a common word is replaced wherever the word is written, in
  any capitals, while its component is in the tree and after it has left: a
  text reads worse, and shows where the word stood.
- A name written with an invisible character inside it, a soft hyphen or a
  zero-width joiner, is not found: such a character ends a word.
- A component that entered and left the model, and was deleted after its
  grace period, while the feature was off or before a key was set leaves
  nothing to know its name by. So does a name that left before the key was
  changed, unless an environment still holds its component: the record is of
  the old key.
- A record the operator reset knows no name that left before the reset.
- A name that came into the tree and left it again while every push that
  held it was refused, because the record could not be read or written, is
  not on record: no masked environment was sent the tree then, and a text
  that names the name once it has left is sent in clear. Each refusal is
  logged as an error and audited (`ardoq.masking.withheld`,
  `ardoq.masking.record_unreadable`).
- A record lost together with the sync state reads as a first deployment:
  nothing then says that one was written. So does a file deleted after a
  deployment's first masked push and before the first save of its state,
  which is what stamps the count. A record put back from an older copy
  together with the sync state of the same time is whole to the run: the
  names that came and left since that copy are not on it. A record put back
  alone is refused where its count is lower than the one the state last
  saved. A run whose state could not be saved after it wrote the record
  leaves the file counting more writes than the state says, and a copy put
  back alone whose count lies between the two is accepted though it lacks
  the names of the writes after it; the runbook therefore puts back the
  newest copy, never an older one.

**Names of people, accounts and directories with a shape.** These are
found in free text too, in the engine and in the views alike:

- A URL that names a password, `https://svcfake:...@host`. The user, the
  password and the host are replaced together by one mail pseudonym, that of
  `user@host`, and a view shows `<address>`. It is looked for before
  anything else, so that nothing of a password is left for a later pattern
  to read as something else. Neither the user nor the password holds a
  space, a tab, a new line or a slash: a slash ends what names the host
  (RFC 3986), and a password that holds one is written `%2F` in a URL. The
  password may hold any other character, an at sign, an angle bracket and a
  quotation mark included, up to 256 of them. The host is a name of one
  label or of several, an IPv4 address, an IPv6 address in brackets, with or
  without a zone, or nothing. The two slashes may stand without a scheme
  (`//user:...@host`) or be written as JSON writes them (`https:\/\/`).
- The user a URL names without a password, `ftp://jofake@host`: replaced by
  a name pseudonym, after the same two slashes and before the first slash
  after them. What follows that slash is the path, so
  `https://host:8443/path/jo@example.com` loses the mail address only, and
  `Docs at https://wiki and ping me:jo@example.com` keeps the link.
- A mail address in its rarer forms: with its local part between quotes
  (`"jo fake"@example.com`), with an address in brackets for its domain
  (`jo@[10.1.2.3]`), and a guest's in Entra ID
  (`jo.fake_gmail.com#EXT#@corpfake.onmicrosoft.com`), each replaced whole,
  the tenant's domain with it. What an at sign joins that is no mail address
  stays: a package and its version (`react@18.2.0`, `@angular/core@17.0.1`,
  `express@^4.18`, a Go module's `golang.org/x/net@v0.17.0`), an image and
  its digest (`nginx@sha256:...`), a file's name (`icon@2x.png`), the remote
  of a repository on a public host (`git@github.com:org/repo.git`), and what
  an at sign joins to a domain with no full stop in it, a branch and its
  commit (`main@4f2a9c1`) or `jo@hostname`, unless a command that logs on
  writes it: after `ssh`, `scp`, `sftp` or `mosh`, `jo@bastion01` is an
  address. The placeholder documentation writes for a person
  (`user@example.com`, `username@hostname`, `someone@example.org`: `user`,
  `username`, `someone`, `yourname` or `your-name` before the at sign) and
  the role addresses of a vendor under its own domain (`noreply@github.com`,
  `support@servicenow.com`: `noreply`, `support`, `help`, `info`,
  `security`, `notifications` and the like) stay too; any other address
  under `example.com` is a person's and is replaced.
- An LDAP distinguished name. In each part the value is replaced by a name
  pseudonym, and the key and its equals sign are kept as they are written:
  `CN=Jo Fake,OU=Staff,DC=corpfake` becomes
  `CN=masked-...,OU=masked-...,DC=masked-...`, and a view shows
  `CN=<name>,OU=<name>,DC=<name>`. A space may stand either side of the
  equals sign, as OpenSSL writes a subject (`CN = Jo Fake, OU = Staff`). The
  parts may be parted by a comma, a semicolon, a plus sign, a slash
  (`/C=GB/O=Fake Ltd/CN=Jo Fake`), a vertical bar, a new line or a full stop
  and a space, and a value between double quotes holds its commas
  (`CN="Fake, Jo"`). A name is a DN where it has a part whose key is `CN`,
  `UID`, `OU` or `DC`, or one that names a person (`givenName`,
  `sAMAccountName`, `userPrincipalName`, `emailAddress`), in any capitals.
  `CN` and `UID` are read alone where the value is no bare number and no
  single word in small letters, so `uid=1000 gid=1000 groups=4`,
  `cn=config` and `cn=default` are settings and stay; the keys of a person
  are read alone where the value is no number; `OU` and `DC` only beside
  another part, so `dc=eu-west-1` alone is a data centre. The others (`O`,
  `L`, `ST`, `C`, `E`, `SN`, `street`, `mail`) count only beside one of
  those, so `O=1, L=2`, `L=low, C=high`, `Priority: O=Open, C=Closed`,
  `ST=pending; E=2`, `E=mc2`, `serial SN=ABC123 rack 4` and
  `set mail=on and restart` stay. A value runs to the next part where one
  follows within 128 characters; where none does, over its first word and
  the words after it that begin with a capital, a digit or a bracket, so a
  name in a sentence leaves the sentence: `the admin CN=Jo is on call`
  becomes `the admin CN=<name> is on call`.
- A Windows account written with its domain, `CORPFAKE\svc-fake`: the
  domain and the account are each replaced, and a view shows `<login>`. The
  domain is a NetBIOS name, 2 to 15 capitals, digits, hyphens and
  underscores with a capital among them (`CORP_FAKE\jo`); a qualified name
  that ends as a host's does (`corp.fake.example\jo`); or a full stop for
  the machine itself (`.\localfake`). The account has the shape of one: it
  begins with a small letter (`CORPFAKE\jdoe`), holds a full stop between
  two names (`CORPFAKE\Jane.Doe`), ends with `$` as a machine's does
  (`CORPFAKE\WEB01$`), or begins as a service account's does (`svc`, `srv`,
  `sa_`, `adm-`). A capitalised word after a backslash is a folder, and so
  is a version, so `HR\Payroll`, `PROD\Payments`, `IT\Ops`, `FY27\Q1`,
  `BIN\Release`, `TODO\FIXME` and `API\v2` read as written, and so do the
  folders of Windows itself (`WINDOWS\system32`, `SysWOW64`, `Temp`,
  `drivers` and the others). After the words that say a login follows
  (`log on as`, `logon as` and `run as`, with or without a colon,
  `runas /user:` and `user:`), a domain of any case and an account of any
  shape are one: `run as Corpfake\Jdoe` reads `run as <login>`. The
  backslash may be written twice, as JSON writes one, or `%5C`, as a URL
  encodes one; the engine writes one backslash, or the `%5C`, between the
  two pseudonyms. Words either side of a backslash are no account
  (`either\or`, `Dev\Test environment`, `50\50`), and neither are the
  principals Windows itself names (`NT AUTHORITY\SYSTEM`,
  `BUILTIN\Users`, `NT SERVICE\...`, `IIS APPPOOL\...`,
  `NT VIRTUAL MACHINE\...`, `Window Manager\DWM-1`, `Font Driver Host\...`),
  a registry path (`HKLM\SOFTWARE\...`), an account that is a number or a
  file's name (`logs\app.log`), what a backslash escapes (`line1\nline2`,
  `one.\nTwo`) or a class of a regular expression (`\d+`, `name\s+value`).
  A domain of one word in small letters (`corpfake\jo`) is an account to
  the engine where the tree's own names use that word: a label of the domain
  of a mail address, a user principal name or a host's name the tree holds
  (`corpfake` of `jo@corpfake.example` or `web01.corpfake.example`). A view
  holds no tree and never reads one so.
- A Windows path is kept to its end, from a drive letter and a backslash,
  from `\\server` or from a registry root (`HKLM`, `HKEY_LOCAL_MACHINE` and
  the others), with the spaces in a step where each further word of the
  step begins with a capital letter, a digit or a bracket
  (`C:\Program Files (x86)\Fake`, `HKLM\SOFTWARE\Microsoft\Windows NT`).
  Two things in it are replaced: the server of a UNC path
  (`\\filesrv\share\dir` becomes `\\<host>\share\dir` in a view; a server
  named by its qualified name or its address is found as a host or an
  address), and the account of a home directory. A relative path
  (`docs\readme.txt`, `bin\Release`) and one after a colon (`D:dir\file`,
  `localhost:8080\api`) are kept.
- The account step of a home directory: `/home/<user>/`, `/Users/<user>/`,
  `/export/home/<user>/`, `~<user>/` (in the path of a URL too),
  `C:\Users\<user>\` and the home share of a file server
  (`\\fs01\users\<user>`, `\\filesrv01\home$\<user>`, `home`,
  `profiles` and `profiles$` too), a step with spaces in it included
  (`C:\Users\Jo Fake\Desktop`). The directories every machine has
  (`Public`, `Default`, `All Users`, `Administrator`, `Guest` and the like)
  and the accounts a cloud's machine images are made with (`ubuntu`,
  `ec2-user`, `azureuser`, `opc`, `centos`, `debian`, `cloud-user`, `root`,
  `admin`, `runner`) name no one and are kept. After a Unix lead such a name
  is kept wherever no further character of a name follows it, a space or a
  full stop at the end of a sentence included (`/home/ubuntu/app`,
  `cd /home/ubuntu && ./run.sh`, `HOME=/home/ubuntu and`, `/home/ubuntu.`),
  and `/home/ubuntu.smith` is a person's; after a Windows lead, where a step
  may hold spaces and full stops, only where the step ends
  (`C:\Users\Public\`, while `C:\Users\admin jo\` is a person's).
- The name of a Kubernetes service account written as the subject of a role
  binding, `system:serviceaccount:<namespace>:<name>`: the name is an
  identity's and is replaced; the namespace is kept
  (`system:serviceaccount:payments:<user>` in a view).

No pattern of a view holds a backslash in a SQL literal, where what it means
depends on how the session reads escapes: `views.sql_pattern` joins the
pieces of a pattern around `chr(92)`, so the warehouse is handed the very
pattern the engine compiles. The engine looks for these in the order the
views replace them (URLs with a password, mail addresses, URL users, the
rarer mail addresses, distinguished names, accounts, paths, UNC servers,
home directories, then the rest), each in the text as the step before left
it. The two forms find the same values, but for these, which are every
difference known between them:

- The names of the tree. The engine replaces every name the tree being
  pushed masks, and every name that left it, wherever a text repeats it
  and whatever its shape; it reads a domain of one word in small letters as
  a Windows domain where the tree's names use it (`corpfake\jo`), and a host
  under a vendor's domain as a host where the tree holds it. A view holds no
  tree and applies none of this: it finds a value by its shape alone, so
  `corpfake\jo`, a component's name in a sentence and
  `orders.corp.azure.com` read as written in a view.
- What stands in a value's place. A view writes a placeholder of the
  value's kind; the engine writes the pseudonym the value has as a field,
  of the same kind. Three differ in what they keep. An Azure resource
  identifier, an ARN that names an identity, a management group's path and
  a Google Cloud resource path keep their shape in the engine, with the
  last four characters of an account or a subscription, and are one
  `<resource>` in a view: 10 of the 217 texts of the first corpus that hold
  values, and 20 of the 362 of the second, show one. A tenant's host is its
  pseudonym and the suffix in the engine and `<host>` and the suffix in a
  view. A version read as an address is another address in the engine and
  `<ip>` in a view.
- An IPv6 address written straight after an IPv4 address with nothing
  between them (`10.9.8.7D::1:2:3`) is replaced in a view, which reads it
  after the first address has become a placeholder, and is part of a word
  to the engine; nothing of an address is left in either.
- A placeholder that a text already holds, as one copied out of a masked
  view does, is read by a view as what it wrote: `https://svcfake<address>/x`
  loses `svcfake` in a view and keeps it in the engine, where no at sign
  follows the user. A placeholder such a text holds is otherwise kept by
  both, before a path too (`<login>C: drive`).
- The character U+FDD0, which a view writes for the full stops of a version
  while it replaces addresses, is a full stop in a view where a text held
  it.

**What still changes in ordinary text.** A shape of an approved kind is
kept where ordinary text that has it is rare, and the placeholder keeps the
text readable. These ordinary texts change, in both forms; the 706 texts of
`tests/test_masking_readability.py` and 486 of the 505 of the second corpus
come through as written. The counts are of the first corpus and the second.

| Rule | Texts | Example, and what a view shows | Why the shape is kept |
|---|---|---|---|
| Twelve digits, or three groups of four, show their last four | 2, 1 | `order 123456789012`, `phone 1234-5678-9012`, `Order 123456789012 shipped` read `order ********9012`, `phone ****-****-9012` | They are how an AWS account is written; the owner chose to show the last four. |
| A dashed GUID and 32 hexadecimal digits show their last four | 2, 5 | `md5 d41d8cd98f00b204e9800998ecf8427e`, `build abcdef12-3456-7890-abcd-ef1234567890`, `Request ID 7c9e6679-7425-40de-944b-e07fc1f90ae7`, `Correlation`, `trace` and `sys_id` with 32 digits read `md5 ****************************427e`, `build ********-****-****-****-********7890` | They are how a tenant, a subscription or an object of Entra ID is written; the last four stay. |
| An ID after the words that say a project's ID follows | 1, 0 | `project: my-project-01` reads `project: <project>` | It is how a Google Cloud project is written. |
| Four numbers after a product that is not listed are an address | 3, 9 | `esxi 7.0.3.1`, `NSX 4.1.2.1 manager cluster`, `Qualys agent 5.2.0.47`, `IBM ACE 12.0.10.0`, `App Connect Enterprise 12.0.10.0`, `DataPower 10.5.0.6`, `WAS ND 9.0.5.14`, `iDRAC 6.10.30.00`, `Horizon 8.11.0.1`, `Splunk forwarder 9.1.2.0` read `esxi <ip>` | Text writes an appliance's address after its name; a product is listed only where that keeps ordinary text of both corpora. |
| Three labels under a public suffix are a host | 2, 1 | `see docs.example.com and v2.api.dev`, `feature.flags.app` read `see <host> and <host>`, `<host>` | Add a public site's domain to the list; a dotted name of three words under a suffix has a host's shape. |
| A `UID` value that is more than one word in small letters names an account | 1, 0 | `uid=svc_backup` reads `uid=<name>` | It is how a service account is written. |
| The value of a `CN` is a name, a certificate authority's too | 2, 3 | `the admin CN=Jo is on call`, `Issued by CN=Microsoft Azure RSA TLS Issuing CA 03`, `Issuer: CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1, O=DigiCert Inc, C=US`, `Root: CN=ISRG Root X1, O=Internet Security Research Group` read `CN=<name>`, `O=<name>` | A person's DN and an authority's have one shape. |
| The server of a UNC path is a host | 1, 0 | `\\fileserver\share\dir one\file.txt` reads `\\<host>\share\dir one\file.txt` | It is how a server is named. |
| A dollar sign and one digit before a price's period or unit, `per`, `each` or `a` is a price, in shell text too | 0, 0 | `echo $1/day`, `echo "$1/month"`, `printf '%s\n' $1/user`, `echo $1 per line`, `echo $2 each time`, `echo $1 a day` read `echo $<amount>/day`; 8 of the 134 ordinary texts a fourteenth review probed with | It is how a low price is written (`$5/day`, `$5 per seat`, `$5 a day`); a shell's argument before such a word is rare in an estate's text. |
| Three digits or more after a cost word and a period are a price | 0, 0 | `amount 100 per hour limit`, `budget 500/day requests`, `charge 150 per hour rate limit`, `cost 100/hr` read `amount <amount> per hour limit`; 10 of the review's 134 | It is how a price per period is written (`cost of 1200 per month`); a rate or a quota written so after a cost word is rare. |
| A whole figure of three digits or more after `cost`, `price`, `spend` or `budget` and a colon or an equals sign, or one with a multiplier, is a cost | 0, 0 | `default cost: 100`, `max cost: 1000`, `hop cost: 100`, `cost=100 for the backup link`, `price 4K monitor` read `default cost: <amount>`; none of the reviews' texts | It is how a record writes a cost (`Cost: 4500`, `cost=1200`, `budget 250k`); a setting's word just before the cost word keeps its figure (`ip ospf cost: 100`). |

The first corpus's 14 are `COSTS` in `tests/test_masking_readability.py`
and the second's 19 are `SECOND_CORPUS_COSTS`; a test fails where any other
ordinary text of either changes, or one of these stops changing.

**What is not found.** Each of these is left as it is: by the engine unless
the tree being pushed holds the value, as a component's name or a masked
field's, and by a view always, since a view holds no tree. A field that holds
one is classified instead (`name`, or `id` for a credential-like value). Of
the texts of the two corpora that hold values, only the three hosts under a
vendor's domain below show a value so:

- A person's name inside a sentence (`Owner: Jo Fake`), and a user named by
  one word in a command (`sudo -u jofake`, `chown jofake:staff`): neither
  has a shape.
- A host named by one word that the tree does not hold; a host under a
  suffix the list does not hold; one of more than 64 labels before its
  suffix; and an estate's own host under a vendor's domain that is no
  tenant's suffix (`orders.corp.azure.com`, `corpfake.servicenow.com`,
  `corpfake.oraclecloud.com`), in the engine unless the tree holds it, and
  in a view always: 3 of the 362 texts of the second corpus that hold
  values, and none of the first.
- An IPv4 address written with leading zeros (`010.001.002.003`), in
  hexadecimal or as one number, or straight after a version word, or after a
  listed product where its first number has one or two digits, with no port
  and no word of an address between them (`version 10.20.30.40`,
  `Oracle 10.1.2.3`, `Oracle DB 10.40.12.7`): neither corpus holds one. An
  IPv6 address of two groups (`fd12::5`), or glued to a letter, which may be
  one of its digits.
- A GUID or 32 hexadecimal digits glued to a word that ends in a
  hexadecimal letter (`sub3f2504e0-4f89-...`): its first digit may be the
  word's last.
- A Google Cloud project after `project` alone whose ID holds no digit
  (`project payments-prod`): `project follow-ups` and `project pre-prod`
  have that shape.
- A figure after a word that says it is a cost, with no currency, where it
  has no separator and no decimals, no period follows it, and no colon or
  equals sign and no multiplier make a whole figure one (`budget 50000`,
  `cost of 1200`, `Monthly cost 12450`, `price 499`, `total cost 48000`,
  `amount: 15000`, `cost 99 per month`), which a setting, a count and a
  metric's figure share (`ip ospf cost 100`, `token budget 4096`); a whole
  figure of fewer than three digits after a colon or an equals sign
  (`cost: 99`); one after a setting's word and a cost word
  (`port cost: 1500`), which a router's setting shares; where it is a year
  from 1950 to 2099 (`budget 2026`), a percentage, or a figure a unit
  follows (`budget 10k users`); a figure whose thousands a space parts that a
  letter goes on from (`budget 1 200k`), which neither corpus holds; a
  number after `invoice` or `bill` with no separator
  (`invoice 12345`, `Bill 1042`), which a total and a document's number
  share; and a figure that other words stand between the cost word and
  (`Cost of ownership is 85,000 per year`). A figure with decimals after a
  cost word is replaced whatever follows but a unit or a percentage, so
  `budget 99.9 availability` changes; neither corpus holds such a text. A
  dollar sign before one digit that nothing after it says is a price
  (`costs $5`, `$5 fee`, `costs $5 a.`, `costs $5 each.`, `$5/widget`), or
  that a space and three digits follow (`$1 234`), which is how a shell
  writes its arguments (`$1 $2`, `$1/src`, `seq $1 100`); a dollar figure of
  one or two digits beside another dollar sign and a space (`$10 $20`), which
  is how a shell or awk writes two arguments (`echo $10 $11`); and a dollar
  sign glued to a word (`USD$5`). A code that is also a word before
  or after a figure with no separator (`CAD 500`, `500 CAD`, `CAD 12 450`).
  Three digits after another figure's digit and a space or an apostrophe
  (`Q3 450 EUR`, `1234 567 EUR`), which may be the last group of a figure
  written apart, and are left whole rather than masked in part. A range
  whose second figure has four digits or more and no separator
  (`$500-1000`), which is left whole, and the second figure of
  `budget 12,500 to 15,000`, which nothing says is money. A date or a
  number joined by a hyphen after a code or a cost word
  (`invoice 2024-0001`, `bill 555-1234`, `amount 2024-12-01`,
  `USD 2024-01-15`) is no range and reads as written. A range with a sign
  before each figure (`$12,500-$15,000`) is replaced, as is one with one sign
  (`$10,000-15,000`). Neither corpus holds a cost that is not found.
- An attribute of a DN written with a colon, as LDIF writes it
  (`sAMAccountName: jfake01`), one joined to a word before it
  (`x-CN=Jo Fake`, `userCN=Jo Fake`), one outside the list, and one that
  counts only beside another part where it stands alone
  (`O=Corpfake Ltd, L=Fakeville, C=GB`, `subject: O=Corpfake Ltd`). A `UID`
  or `CN` whose value is one word in small letters (`UID=jofake`), or
  begins with a number and a space (`CN=1234 Jo Fake`): closing either
  would change `uid=1000 gid=1000` and `cn=config`.
- An account whose domain is one word in small letters or a dotted word that
  ends as no host does (`corpfake\jofake`, `corp.fake\jofake`), unless the
  tree's names use it, and in a view always; one whose domain is a word in
  capitals and small letters (`Corpfake\jdoe`), or whose account begins
  with a capital and has no full stop, no `$` and no prefix of a service
  account (`CORPFAKE\Jdoe`, `CORPFAKE\JDOE`), unless a word that says a
  login follows stands before it: a folder has that shape; one with a space
  in it (`CORPFAKE\Jo Fake` keeps `Fake`); one written with a slash
  (`CORPFAKE/jo`); and one written straight after a path with one space
  between them where it begins with a capital letter or a digit
  (`C:\Temp CORPFAKE\jo` is read as a path with the step `Temp CORPFAKE`).
- A user or a password in a query string or after a semicolon
  (`?user=jofake`, `;user=dbfake;password=...`): a credential written that
  way has no shape of its own here.
- A URL's user or password with a space, a tab or a new line in it
  (`https://svc fake:pw@host`), or a slash
  (`https://svcfake:pw/x@host`, read as a host, a port and a path), and a
  password longer than 256 characters between two at signs.
- The path of `git@host:org/repo`, of which the address is replaced, and a
  repository's organisation on a public host (`git@github.com:corpfake/x`).

The last line of a description, which says which source and type a component
is, is kept: ownership is read from it.

### Where the masking happens

`MaskedEnvironmentClient` (`sync/masked_client.py`) stands in front of the
`ArdoqClient` of each masked environment and has the methods the fan-out
calls. `ArdoqMultiClient` routes to it, for the primary environment as for
the others. For a tree it masks
the names and descriptions on copies of the nodes, has the client build the
operations, then masks each operation's fields by kind and replaces the
identifiers a batch names its own components by, which are cloud resource IDs,
with digests. The nodes of the model are never changed.

No value is read back and unmasked; a name is recognised only by working out
its pseudonym again from the model. A list of bare names (orphans to delete,
components to mark) does not say what kind each is, so every form a name can
be stored under is looked for; a pseudonym is not something another component
is called by chance.

Backup, restore, purge and the readiness check act on what an environment
holds, and are handed its own client: a backup of DEV holds pseudonyms.

### Switching without duplicates

Because a tree is upserted by name, pushing it under the other names would
leave every component twice, and delete the first set seven days later with
whatever people had added.

Before each push, the masked client reads the workspace and renames in place,
by `_id` and in atomic batches, each component the source owns that is held
under the other form of its name. This is the mechanism ADR 0054 introduced
for a person's component whose shown name changes, with the same batch
planner. The upsert that follows finds the component under its new name and
rewrites its fields. Where both forms already exist (a run stopped half way),
the push updates the right one and the other is deleted once it holds no
component.

It runs in both directions and on every push, not only on the run after a
switch, so it finishes one a failed run left half done. The cost is one more
read of each workspace of each masked environment for each push, and one more
again for a tree, read before any environment is pushed it, for the names that
left the tree.

### Turning the feature off

A flag that is off says nothing about what an environment holds. The sync's
state does: it records `masked` or `unmasked` for each environment that is
neither UAT nor production. With the feature off and such a record, the
environment is `reverting`: the run still stands the masking client in front
of it, set to send real values, so the rename in place turns every pseudonym
back. After a whole run that reached every source without a failure the
record is cleared, and the next run pushes as a deployment that never masked.
Off, on and off again therefore makes no component twice and loses none, and
no operator step is needed. The key has to stay set until the record is
cleared; a run that finds the record and no key stops.

### Changing the key

Every pseudonym changes with the key. The run refuses a key whose fingerprint
is not the one in its state while the state says pseudonyms are held, because
it could not find them. To rotate: turn the feature off, let a whole run
rename back, replace the key (`--rotate-masking-key`), turn the feature on.
Components keep their IDs throughout.

Where the two stores hold different keys, as after a command that wrote the
Key Vault and failed to write the scope, the sync refuses the run (`key`) and
`--repair-masking-key` writes the scope again from the Key Vault. It makes no
key.

Where the old key is lost while an environment holds its pseudonyms, nothing
can turn them back or find them again. Key Vault keeps earlier versions of a
secret until they are purged, and that is where to look first. Failing that,
the masked environment's workspaces are emptied, a new key is written, the
sync state is reset and a run creates every component again under new
pseudonyms: what people added to the old components in DEV or QA is lost,
and UAT and production are not touched. The runbook gives the steps.

### The key is made by the bootstrap

`scripts/bootstrap_platform.py --ensure-masking-key` generates the key with
the standard library's `secrets`, stores it in the Key Vault secret the
parameter file names, and gives the same value to the Databricks secret scope
the SQL warehouse reads; where either already holds a key it is left. The
bearer tokens for the two services come from the environment. The key is not
printed, logged or written to a file, and Terraform never sees it, so it is in
no state file. Nobody handles a key by hand.

### Audit

The state of each such environment, `masked`, `unmasked` or `reverting`, is
kept with the sync state. A run that sees it differ from the run before audits
`ardoq.masking.state_changed` with the environment's label, the state before
and the state now, and no value. The first masked run is such a change, and so
is the feature being turned off. `ardoq.masking.renamed` gives the number of
components renamed in a workspace, and no name.

### Unity Catalog

Every published view, the sync's and the canonical job's, goes through
`UnityCatalogSemantics.refresh_view`. With `READ_MODEL_MASKING_SECRET_SCOPE`
and `READ_MODEL_MASKING_SECRET_KEY` set, SQL functions made in the view's
schema work out the same HMAC-SHA256 and read the key with `secret()`; the
statements hold the secret's name and never the key. A name, a mail address,
an identifier and an IP address then read the same in a view as in Ardoq.

**The key stays with the publisher.** Databricks evaluates `secret()` as the
identity that runs the query, also inside a view and inside a function a view
calls. This was checked on a warehouse: a reader with `SELECT` on a view that
called the functions was refused for want of permission to read the secret,
and, given `READ` on the scope, could read the key itself. A view that calls
the functions would therefore hand the key to every reader. So no view does.
The publisher writes the masked rows of each view into a table beside it,
`<view>__masked`, with the functions, and the view is

```sql
SELECT <columns> FROM (<the view's query>) WHERE is_account_group_member('<group>')
UNION ALL
SELECT <columns> FROM <view>__masked WHERE NOT is_account_group_member('<group>')
```

A reader is granted the view and nothing else: not the scope, the functions,
the base tables or the table of masked rows. Only the sync's and the
canonical job's identities hold `READ` on the scope, which holds nothing but
the key. The rows are written again after each publication that changed the
view's rows, a deletion included (the retention of backups and the
backfill of masked evidence add none), so a reader outside the group sees the
data as of the last one. A view with no sensitive
column is its query, unguarded; its rows are copied to the table all the
same, for the Lakebase copy below.

Views, and not column masks on tables, because a mask is attached to a table,
every table of the read model would need its own, and the readers are granted
views only: the views are the boundary that already exists. Whether a column
mask's function reads `secret()` as the reader too was not tried. The masking is part of each
view's fingerprint, so a view is rebuilt when the masking is switched on or
off, the secret or the group changes, or the classification does.

`READ_MODEL_UNMASKED_GROUP` names the account group whose members read the
views unmasked. This is the switch for Databricks: the canonical job reads no
flag, so the two flags cannot reach it.

The group is an account group: `is_account_group_member` does not see a group
that exists in the workspace alone (checked on a warehouse, see "Not
verified"). It is required, because the platform reads its own views. The canonical
job rewrites its data quality tables from the Gold views, and the sync reads
Gold views for fields it writes to Ardoq. Reading them masked would put
pseudonyms into those tables, mask them a second time on the way out, and send
them to every Ardoq environment, production included. So before a publisher
masks its first view it asks the warehouse whether it is a member of the group
itself, and refuses to mask when it is not.

The stewards of the canonical model review base tables, which hold the real
values. In a masked deployment the Terraform grants those tables to a steward
group only where it is the unmasked group; any other steward group is granted
nothing and reads the masked views.

A Lakebase synced table (ADR 0057) copies what its source holds, as the
identity of its pipeline reads it, and carries no row filter or column mask.
A guarded view answers by who reads it, and that identity may be a member of
the unmasked group: a copy made from the view could then hold real values and
serve them to every reader of the API. So in a masked deployment no copy is
made from a view. The publishers write the table of masked rows for every
view, also for one with no sensitive column (which stays unguarded), and
`infra/terraform/lakebase.tf` makes each copy from that table whenever the
masking secret scope is set. The table reads the same to everyone, so the
copy holds pseudonyms whoever owns it. The copy keeps the view's name and the
API reads it as before; with `ARDOQ_API_SERVING_STORE=warehouse` the API's
identity, which is not in the unmasked group, reads the same rows through the
view. Nothing in the package makes a synced table: the source of each is
named in `lakebase.tf` from the list of served views, and
`tests/test_infra_lakebase.py` holds it to that.

The copy's pipeline runs as the identity that made the synced table,
Terraform's here, and reads with its privileges (Databricks' documentation of
synced tables and of pipelines). The sync's identity owns each table of
masked rows, and in Unity Catalog ownership does not pass down from a schema,
so Terraform's identity needs `SELECT` on those tables, from a grant on the
schema or on each table; the runbook checks it before the apply. That the
synced table's own pipeline reads as that identity, and not as a service of
Lakebase, was not tried on a live workspace.

Two columns of a copy's primary key are sensitive: `item_id`, a name, and
`quarantine_summary_id`, an identifier. Their pseudonyms are never null and
differ where the real values do, except that two names share twelve digits
once in about 2^48 pairs; two such rows of one source would fail the refresh
of that one copy, loudly, and the earlier copy would stay. The identifier
is a SHA-256 digest of 64 hexadecimal digits, a shape no view shows in part,
so it keeps a keyed pseudonym. A key column of another kind is refused by
`tests/test_infra_lakebase.py`, and an identifier other than this one by
`tests/test_masked_view_rows.py`.

Setting or clearing the masking secret scope changes the source of every
copy, which replaces the synced tables: Databricks updates no synced table's
definition in place, and the Terraform provider (1.141.0, the version the
lock file holds) plans any change of a synced table's `spec` as a
replacement, deleting the old table before it makes the new one. Deleting a
synced table drops its Postgres table and the grants on it, so the copy is
gone until the new one is loaded and the Postgres grants are made again. The
API serves from the warehouse meanwhile, when the operator switches it over
first (Runbook 34).

### One decision in three places

Whether a deployment is masked is set three times: by the flag, for Ardoq; by
the sync's settings, for the read model; and by the canonical job's
environment, for the Gold views. One masked and another not would serve real
values beside pseudonyms. `check_masking_agreement` (`masking/agreement.py`)
runs before a run pushes or publishes anything, where the deployment
publishes to Unity Catalog, and refuses it when:

- the Ardoq environment of the highest priority is masked and the read model
  is not, or the reverse;
- the fingerprint of the key the warehouse reads from the secret scope is not
  the fingerprint of the key the sync holds;
- the canonical job runs on its own and the row it writes each run into
  `masking_settings` in its Gold schema (whether it masks, and its key's
  fingerprint) says otherwise, or a masked deployment cannot read the row.

Fingerprints are compared, never keys. Each refusal is audited as
`masking.agreement.refused` with its reason.

The sync's refusal stops the sync and nothing the job publishes, so a job that
runs on its own checks for itself, before it refreshes a view
(`canonical/masking_agreement.py`), and audits `canonical.masking.refused`:

- a job that masks reads the row the sync writes into `masking_settings` in
  the read model's schema, before the sync reads the job's, and refuses unless
  the sync masks with the same key. A job masked by its environment alone
  would otherwise hide a production deployment's views;
- a job that does not mask and finds a Gold view masked refuses to publish it
  unmasked unless `READ_MODEL_MASKING_REMOVED` is true in its environment:
  settings that went missing are not a decision to show the real values. A
  masked view says that it is masked in the fingerprint it already holds, so
  the job learns it from the one read it makes of each view anyway.

The first masked runs therefore take turns: the sync writes its row and is
refused, the job agrees and writes its own, the sync runs. A sync that
stopped masking writes its row once more, so that a job still masked finds
it.

A deployment that masks nothing, and never did, has neither table, adds no
column to the evidence table, issues no statement and holds no grant for any
of this: with the feature off and no masking setting it behaves as it did
before this decision.

### The API and the MCP server

Both read the published views through a SQL warehouse and nothing else, and
hold no Ardoq token and no masking key. In a DEV or QA deployment their
identity stays outside the unmasked group, they return pseudonyms, and they
work as they do anywhere.

The one thing a masked view would break is an evidence envelope: it is
published whole, as text, with a digest over its content, and SQL cannot mask
what is inside without the digest failing. So the sync, which publishes the
envelopes, masks each one's content before publishing
(`masking/documents.py`): every value by the key it is under, as the column
or the attribute of that name is masked. It fails closed: a key that is
neither a column, an attribute nor listed in `envelope_keys` is itself
replaced, and so is everything under it, text by a pseudonym and a number by
another number. `tests/test_masked_envelope_shapes.py` builds every kind of
envelope the package writes with the code that writes it and fails on a key
nobody listed. It takes the digest
again over the masked form and publishes both beside the real envelope, as
`masked_content` and `masked_sha256`. Where a view holds `masked_<column>`
beside `<column>`, the masked rows take it. A reader outside the group is
thus served an envelope whose digest is valid, and the endpoints that read a
result from an envelope find it. `signed` remains the verdict on the real
envelope's signature at publication; the masked form carries none, since the
signing key signed other content.

## Consequences

- While masked, DEV and QA hold no value of a field classified sensitive, no
  name of a component whose names are, and none of those inside the
  descriptions and text of the same tree; they behave like production for
  anyone building on them. They are pseudonymised, not anonymous: see the
  next point.
- Someone who holds a list of the estate's hosts or assets can re-identify
  parts of a masked environment. Plain attributes go as they are (operating
  system, version, size, region, location, support group, vendor, lifecycle
  dates), a name kept as text keeps its words but for the masked names of its
  tree (a job's, a diagram's, a product's), and so do the shape of each tree,
  the number of children of each node and the references between components.
  A host with a rare combination of them, or a cluster of a known size, can
  be matched to its real name; a common one cannot. A person's name written
  into free text, a host a sentence names by one word that its tree does not
  hold, a host under a suffix the list does not hold or an estate's host
  under a vendor's domain, and the other forms listed under "What is not
  found", stay as written: in Ardoq unless the tree holds the value, and in
  a view always.
  Masking keeps real names off the screen of someone building a dashboard; it
  is not a reason to give DEV or QA to someone who may not know the estate.
- A deployment of one tenant has to give it a number (1 or 2): under the
  unnumbered settings the run is refused while the feature is on.
- UAT and production cannot be masked by any configuration.
- A deployment that pushes to DEV alone is masked like any other.
- Masking and unmasking, and turning the feature off and on, keep every
  component, reference and dashboard, however often they are done.
- A reader of a view cannot read the key, and is granted nothing but the view.
- The readers outside the group see a view as of its last publication, and
  every view of a masked deployment costs a table of its rows and the
  statement that writes it, whether or not it holds a sensitive column: the
  Lakebase copy is made from that table.
- The Lakebase copy of a masked deployment holds masked rows for every
  reader, the unmasked group included; a member who needs real values reads
  the view on the warehouse.
- A masked component of a flat catalogue carries a 24-digit mark at the end
  of its description, and each push that changes a name reads that source's
  components once. A component whose name is kept carries a `Masking mark:`
  line in its description.
- The first run of a flat source after a change of an environment's masking
  state sends its whole catalogue to that environment; production is sent
  only what changed.
- Free text stays readable to the people who develop and test against DEV
  and QA: it keeps its words, and loses the values of the approved kinds in
  their normal forms; the rarer forms are listed under "What is not found",
  and the few ordinary texts that still change under "What still changes in
  ordinary text".
- A host under a suffix the list does not hold, or an estate's host under a
  vendor's domain that is no tenant's suffix, stays in free text, in Ardoq
  unless the tree holds it and in a view always; the suffixes grow with the
  ones an estate is found to use, and an operator adds public domains with
  `ARDOQ_MASKING_PUBLIC_DOMAINS`. So does a vendor's or
  product's name listed in `PUBLIC_WORDS`, and a part of a told-apart name
  shorter than three characters (`db` of `db (eu-west-1)`), where either is
  only part of a masked name; one that is the exact name of a masked
  component, or a masked field's value, is replaced.
- A file beside the sync state keeps, for each workspace and source, a keyed
  digest, the pseudonym and the number of words of every name a masked tree
  holds or held: 51 to 75 bytes a name, 19.5 MiB for a tree of 100,000 nodes
  with three name fields, at most 1,000,000 names and 128 MiB. It outlives an
  unmask, the feature being off and every reset, and is discarded only with
  the key. It is written before each masked push that brings a new name. A
  record that is full of live names, unreadable or unwritable withholds the
  masked push it is needed for; what follows is listed under "Free text". A
  mark or a description changed by hand in an environment no longer decides
  anything.
- While a name of a tree has left and is on record, each push of that tree
  to a masked environment digests every word of its text: seconds for a
  tree of 100,000 nodes.
- A name of a tree is replaced in text whatever its capitals, so a common
  word that is a component's exact name is replaced wherever it is written;
  the public words stay.
- A host followed straight by a letter that is not ASCII is replaced, and a
  word of such a script written straight before a host is taken into its
  pseudonym.
- In free text, a MAC address stays, as it does in a field; an IPv6 address
  glued to a letter is not found, since a letter may be a hexadecimal digit;
  an address followed by `:<port>` loses the address and keeps the port.
- Terraform's identity reads the tables of masked rows, which the Lakebase
  copy is made from, and needs `SELECT` on them.
- Changing the key is a procedure, not a setting: off, a whole run, rotate,
  on. A saved search or filter that names a pseudonym no longer matches.
- A component the model no longer holds keeps its pseudonym when an
  environment is unmasked, until it is deleted after its grace period: nothing
  knows its name any more.
- A switch costs one run of each source before the whole environment has
  changed over, and during it an environment holds both forms.
- A push of a tree to a masked environment reads its workspace once: the
  read for the names only an environment knows, the rename in place and the
  upsert share it.
- In a masked view, free text has fixed placeholders where Ardoq has
  pseudonyms, but for an account, subscription or tenant ID, which both show
  by its last four characters; a sensitive column that is neither text nor
  a number reads as null, and a cost is rounded to two decimals.
- Two accounts, subscriptions or tenants whose IDs end in the same four
  characters read alike in a field and in text, in Ardoq and in the views;
  only their components, which keep keyed pseudonyms, tell them apart.
- The typed evidence views keep the digest of the real envelope in `sha256`,
  which is not the digest of the envelope a masked reader is served; they join
  to it on `evidence_id`.
- Evidence published before the views were masked is given its masked form 25
  envelopes a publication; until then a masked reader is served no content
  for it. An earlier envelope that cannot be read or verified is marked and
  never served to a masked reader.
- After a change of the masking settings the sync and the canonical job take
  turns: the sync is refused once, the job runs, the sync runs. Taking the
  masking away from a job is said twice, by removing its settings and by
  `READ_MODEL_MASKING_REMOVED`.
- A steward group of a masked deployment that is not the unmasked group
  cannot review the base tables.
- One real cost a reader knows reveals the factor every cost is scaled by.
- A lost key costs the masked environments their components (see "Changing
  the key").

## Not verified

- No write was made to a live Ardoq tenant. Names, fields, descriptions,
  batch identifiers, the rename in place, a deployment whose only environment
  is masked and the feature turned off and on are tested through the fake
  Ardoq (`tests/test_masked_client.py`).
- On a Databricks SQL warehouse, on 2026-12-20, with a second identity as the
  reader: that `secret()` is read as the reader; that the functions, the
  table of masked rows and the view are created as generated; that a reader
  with `SELECT` on the view alone reads the pseudonyms the engine gives for
  the same key and is refused the secret, the scope, the functions and both
  tables; that a member of the group reads the real values; and that the
  key's fingerprint is the same in SQL and in Python (`docs/testing.md`).
- On the same warehouse, on 2026-12-20, after the changes of the review:
  that names, mail addresses, identifiers, costs of decimal, integer and
  double type and the key's fingerprint are the same in SQL and in Python,
  over 42 values; that free text in a view loses each address, account,
  resource identifier and project to a placeholder; that
  `CREATE OR REPLACE TABLE` keeps a grant on the table of masked rows; and
  that a guarded view serves the same rows read directly, through a view over
  it and through a metric view over it. That the membership is the reader's
  and not the view owner's was shown with `is_member` and a workspace group
  that held the reader and not the owner; no account group could be made
  there that held one of the two, so for `is_account_group_member` itself it
  rests on the documentation of the function.
- The bootstrap's key commands were run against a fake Key Vault and a fake
  workspace only. The requests are built from the documentation of the Key
  Vault REST API (version 7.4) and the Databricks Secrets API.
- That a Lakebase synced table carries no mask is from Databricks'
  documentation. No synced table was made from a table of masked rows on a
  live workspace; the rows such a table holds were read on the fake warehouse
  for every view (`tests/test_masked_view_rows.py`).
- The pattern that finds a host's name in free text was run on a Databricks
  SQL warehouse on 2026-12-20 as the view's function holds it, over six texts,
  and replaced and kept what the engine does. After the changes of a second
  review, the same day and with read-only statements, the whole chain of free-text
  patterns gave on the warehouse what it gives in Python over 62 texts (every
  case of the tests, the new shapes of hosts and identifiers among them), and
  took 3.1 seconds for eighteen texts of about 120 KB in one statement.
- After a fourth review, on 2026-12-21 with read-only statements, the whole
  chain gave on the warehouse what it gives in Python over 125,764 texts:
  every case of the tests, 2,450 values beside ASCII punctuation or joined to
  a word, and 14 values beside each of the 8,800 characters beyond ASCII that
  are no letter, mark or digit. Fourteen texts of up to two million
  characters took about eleven seconds in one statement. The warehouse
  accepts `\p{L}`; the patterns do not use it (see "Free text").
- After a fifth review, on 2026-12-21 with 46 read-only statements, the chain
  gave on the warehouse what it gives in Python over 132,700 texts: those of
  the run before, 1,728 texts of sixteen values with a word, a mark or a digit
  of eighteen scripts (Chinese, Japanese, Korean and Thai among them) straight
  before, after and around each, of which none kept its value, and 5,200
  texts of thirteen shapes beside characters of every general category.
- After a seventh review, on 2026-12-21 with 45 read-only statements, the
  chain with the three new shapes (the user of a URL, the parts of a
  distinguished name, an account with its domain) gave on the warehouse what
  it gives in Python over 131,803 texts, none differing: every case of the
  tests, the 2,450 and 123,200 texts of the corpora before, and 6,000 texts
  of the new shapes beside punctuation, words and each other. The lengths of
  23 inputs of up to two million characters agreed. `chr(92)` in a `concat`
  gives the pattern its backslash and `$1` in the replacement keeps the key
  of a part, both as read on the warehouse.
- After an eighth review, on 2026-12-21 with 49 read-only statements run
  after the last change of a pattern, the chain with a URL that names a
  password read first, the parts of a distinguished name with spaces around
  the equals sign, between quotes and by their last part, accounts with an
  underscore, a doubled backslash or a full stop for a domain, and Windows
  paths kept, gave on the warehouse what it gives in Python over 141,026
  texts, none differing: every case of the tests, the corpora before, and
  15,000 texts of the shapes beside punctuation, words and each other. The
  lengths of 49 inputs of up to two million characters agreed, in 70
  seconds for all of them in one statement.
- After a tenth review, on 2026-12-21 with 46 read-only statements, started
  three minutes after the last change of a pattern, the chain with an
  account, subscription or tenant ID shown by its last four characters, and
  a resource identifier that ends where the engine ends it, gave on the
  warehouse what it gives in Python over 124,632 texts and 2,553 under an
  operator's domains, none differing: every case of the tests, the 476
  ordinary, 62 sensitive and 13 changed texts of
  `tests/test_masking_readability.py`, the corpora before, and 16,000 texts
  of the shapes beside punctuation, spaces of other scripts, words and each
  other. An identifier column's SQL gave what the engine gives for 24
  values. The warehouse's `$` matched before a last `\n`, `\r\n` or `\r`,
  which is why that SQL checks the length too. The lengths of 48 inputs of
  0.5 to 1.25 million characters agreed, in 129 seconds for all of them in
  one statement.
- After an eleventh review, on 2026-12-21 with 46 read-only statements run
  after the last change of a pattern, the chain with an estate's host under
  a vendor's tenant suffix, costs, encoded values, personal sites, service
  accounts, home shares, accounts by their shape and versions after their
  words gave on the warehouse what it gives in Python over 126,505 texts and
  3,558 under an operator's domains, none differing: every case of the
  tests, the 551 ordinary, 123 sensitive and 15 changed texts of
  `tests/test_masking_readability.py`, the 867 texts of the second corpus,
  the corpora before, and 16,000 texts of the shapes beside punctuation,
  spaces of other scripts, words and each other. An identifier column's SQL
  gave what the engine gives for 24 values. The lengths of 67 inputs of 0.5
  to 1.25 million characters agreed, in 253 seconds for all of them in one
  statement.
- After a twelfth, a thirteenth and a fourteenth review, the chain with
  costs in more forms (a record's whole figure after a colon or an equals
  sign among them), a setting and a shell's argument no longer taken for
  one, more tenant suffixes, a host after an identifier's shown digits and
  an address after a product was not run on the warehouse over the corpora
  of the runs before. Run locally, the chain gave in Java's `java.util.regex`
  what it gives in Python for each of 2,355 texts, with and without an
  operator's domains (every text of both corpora, of the reviews' probes and
  of this record's examples), and each of its 35 patterns, as SQL writes
  it, was read by DuckDB as the pattern the engine compiles.
- With those patterns, on 2026-12-22 from 01:52 to 03:04 UTC,
  `tests/test_sql_on_both_backends.py` ran whole on the test warehouse: 131
  passed with 16,547 subtests. Its masked cases create the masking functions
  as the publisher creates them, with a test key in place of the secret, and
  read every view of the job and of the read side with each sensitive column
  through them beside the real value: each masked value was the one the
  engine's Python gives, each other column was unchanged and each cost kept
  its type. The texts are those of the seeded estate, not the corpora. The
  schemas of the run were dropped.
- What a new source does to a synced table, and that deleting one drops its
  Postgres table, are from Databricks' documentation and from the source of
  the Terraform provider at the locked version. That a synced table's pipeline
  reads its source with the privileges of the identity that made it is from
  the documentation of pipelines in general; no copy was made on a live
  workspace.

## Alternatives considered

- **Unity Catalog column masks alone.** They do not reach Ardoq (see Context).
  Kept for the readers' side, as masked views.
- **Views that call the masking functions.** The first design. A reader would
  need `READ` on the secret scope, and could then read the key.
- **Refusing a masked authoritative environment.** The first design too, on
  the mistaken ground that it would need a stored book of pseudonyms. It made
  the feature unusable for a deployment that pushes to DEV alone.
- **A key for each environment of one deployment.** A name the model no
  longer holds would be held under a different pseudonym in each, and the
  mark made from one would not find it in the others.
- **Terraform's `random_password` for the key.** The key would be in the
  state file.
- **A separate engine for DEV and QA, reading masked views.** The engine does
  not build its model from views, and two engines would read every source
  twice.
- **Random or tokenised values with a stored mapping.** Reversible by whoever
  reads the mapping, which then needs the protection the real data needed.
- **Dropping sensitive fields in DEV and QA.** Dashboards could not be built
  on fields that are not there.
- **Masking the nodes before the fan-out.** There is one set of nodes for all
  environments, and the authoritative one must get the real ones.
- **Reading the names that left back from the environment.** The design of
  three rounds: a pseudonym an environment showed that the tree did not
  explain was matched to the words of the node's text by the text around it.
  It took a name by where it stood, so a description whose host changed kept
  the first host's pseudonym and an unrelated word was replaced; it missed a
  name written with other capitals; and it depended on a mark and a
  description nobody had edited. Replaced by the record above, in which only
  a keyed digest decides.
- **Recording a name only when it leaves, from the last Bronze copy of the
  tree.** A smaller record, and a silent miss whenever the copy is absent or
  is not of the run that last masked the name (see "The record").
- **Keeping the record in the sync state.** The design of one round. A tree
  of 100,000 nodes with three name fields is 19.5 MiB of names, 39% of what a
  state may be; the bound that kept it within the state, 300,000 names,
  counted every name and so evicted names their tree still held; and a
  record saved with the state is saved only when the run ends, after the
  pushes it was needed for.
- **Dropping a name that went unnamed for seven days.** It bounded the
  record by forgetting, and a text that named the name again was sent it in
  clear. A dated name now goes only to make room in a full record.
- **Dropping the record with a reset.** A reset starts the sync state over;
  it is no reason to send a tree the names that left it.
- **Making the components again on a switch.** It loses every reference,
  dashboard filter and manual addition, and trips the deletion breaker.

## Notes

- **2026-12-22.** A source's word for having no value is a placeholder to
  masking: `Not reported`, `None`, `Not set`, `Unknown`, `Not applicable`
  and `Not known`, the words the connectors and the canonical model write
  (`PLACEHOLDERS` in `src/ardoq_sync/masking/names.py`, pinned to the
  constants of the code by a test). A value is one when it is the word whole,
  with nothing around it, its letters A to Z in any case. Only those letters
  are folded, by the engine and by the functions of the views (SQL's
  `translate`), so a letter beyond ASCII that a fold of Unicode would make
  one of them, as a dotted capital I or the Kelvin sign, leaves the value no
  placeholder on both sides. That holds where the functions' text has the
  warehouse's default collation: what `translate` does in a schema whose
  default collation is `UTF8_LCASE`, which ignores case, is not verified
  (`docs/testing.md`). A placeholder is no name and no identifier. A
  field or a leaf of a structured field whose whole value is one, and an item
  of a list field that is one, is sent to a masked environment as it is, in
  every kind. It is never a name of its tree in text: it is not gathered from
  a field, a part of a component's name that is one is not looked for, a
  component's name that is one, whole, is not replaced, and it is never found
  from the record of names that left; so text that holds the word keeps it,
  and a record that holds one already needs nothing. Such a component's own
  name is still masked as a name, and so is the name inside the names that
  hold it, as a namespace holds its cluster's. The functions of the masked
  views keep a value that is a placeholder whole, as they keep an empty one,
  so a column of single values shows what Ardoq is sent, with two
  exceptions: a list column is masked by SQL as one value, so a placeholder
  among other items is masked with them where Ardoq keeps it; and a
  component's name that is a placeholder whole is kept in a view's name
  column, where Ardoq is sent the component's pseudonym. A refused read had
  filled name and ID fields with `Not reported`, and every `not reported` in
  the text of the tree became a pseudonym, on later pushes too. The cost is a
  resource named, whole, one of these words: its fields, its text and the
  views keep the name, as masking cannot tell it from no value. The text of
  the functions is now part of a view's fingerprint, so a change to them
  rebuilds the masked views and their masked rows; this one rebuilds every
  masked view once, at the next publication.
- **2026-12-22.** A kind of its own, `url` (and `url_list`), masks a URL
  whose host is known to be one, as a web site's binding: the host becomes a
  `name` pseudonym, or an `ip` one when it is an address, in brackets as
  written; the scheme, the port and a host that is empty, `*` or a word for
  no value stay; a user before the host and a port that is no number become
  `name` pseudonyms, and what follows is masked as `text`, as is text that is
  no URL. Free text would have kept a host of one label, which it has no
  shape to find by. The masked views have no function for it, so the
  classification refuses it for a view column, and no view column holds such
  a value (ADR 0064). A host it masks is not gathered as a name of its tree,
  so free text elsewhere that repeats a host of one label keeps it, as it
  did before.
- **2026-12-22.** A list a source cut short ends with a count of what it
  left out, `... and <n> more`, written in one form for every source
  (`utils/bounded_lists.py`): after its last entry in a text, or as the last
  element of an array. Every list kind now masks the entries before the count,
  the last one whole, and keeps the count as written; a count that is a whole
  value, or an element of an array, stays in every kind, and is not gathered
  as a name of its tree. Before, the count was read as a part of the last
  entry: in a `url_list` that entry was then no URL, and free text kept its
  host of one label, or a part of a long one; in a `name_list` the entry and
  its count became one pseudonym; and the identity sources' arrays, whose
  last element is the count, had it replaced by a `name` pseudonym and
  gathered as a name, so text that repeated it had it replaced too. A text
  that only looks like a count (no space before it, more than nine digits, a
  digit that is not ASCII) is an entry, masked as one.
- **2026-12-22.** The canonical model's enterprise entity ID is an `id` in
  every view column that holds one, where it was `plain` (ADR 0070). It is a
  digest with no key of a source's name and its record's ID, and the views
  mask the record's ID, so a reader outside the group was served
  production's value. It is twenty characters, a shape never shown by its last four, so
  it is replaced whole by the keyed pseudonym and joins on it hold. The view
  of relationships, which held no sensitive column, is guarded from then on.
  The Ardoq field `entra_directory_roles` is `text`, as `entra_azure_roles`
  was: both name the group a role is held through.
  `entra_conditional_access_policies`, names an administrator types, is
  `text` for the rule above that `plain` is for a fixed vocabulary alone. The
  masked form of an evidence envelope is from then on kept beside a
  fingerprint of the rules that made it and served only under the
  publisher's own, so a form made before a key was classified is made again
  and never served as it was. A column the publisher prepared for a masked
  reader, `masked_<name>`, was served in place of `<name>` as it was; it is
  from then on masked as its own kind says, which for the evidence view's
  two, of kind `plain`, is as it was, and for a finding's prepared summary,
  of kind `text`, is by the shapes it holds. Two IDs the views serve as they are,
  `relationship_id` and `exception_id`, are digests without a key against
  which a guessed record can still be confirmed; ADR 0070 says what each of
  six such IDs allows.
- **2026-12-23.** An envelope a masked reader is served no form of, because
  its masked form waits to be made or could not be made, is from then on
  left out of the API's list of evidence and answered by its record, its
  content and its verification with 404 `evidence-not-available`, where the
  API answered 200 with no digest, an empty body or `digest_valid: false`
  (ADR 0070). Earlier evidence is given its masked form up to 2,000
  envelopes and 6 MiB of them a publication, where the consequences above
  say 25.
- **2026-12-27.** The engine rounds a masked cost that is no whole number as
  `round` of a SQL warehouse does: by the digits it is written with, a half
  cent away from zero. It rounded by the binary value, so a figure that ended
  on half a cent could differ by one cent between Ardoq and a masked view.
  Checked with 1,809 made-up figures on a warehouse.
- **2026-12-27.** The property that says how a view was published, unmasked or
  not, was not read on a real SQL warehouse: `SHOW TBLPROPERTIES` of a view and
  one key answers one column there, and the code took it for two. So a view was
  published again on every run, and the check that confirms before a masked view
  is published unmasked never found one. Both are corrected (ADR 0083). The Gold
  views whose rows are now stored are masked over the stored rows, and no reader
  is granted those rows.
- **2026-12-28.** The first masked deployment run whole stopped at the functions
  that mask: an identity that may create tables may not create functions, and
  neither Terraform nor the runbook gave the right. Terraform now grants
  `CREATE_FUNCTION` on the Gold schema to the canonical job of a masked
  deployment, and the runbook says how to give the sync the same on its own.
- **2026-12-28.** A masked deployment was then run whole on a live workspace,
  with no Ardoq environment, and its Lakebase copy made from the masked rows
  (`docs/testing.md`). The pipeline of the synced tables does read as the
  identity that made them, with its `SELECT` on the schema of the masked rows.
  A replaced table also loses the grant of the API's identity in Unity Catalog,
  not in Postgres alone: the API read the warehouse until a second apply. The
  module now ties those grants to the tables, so one apply makes both.
- **2026-12-28.** What `translate` does in a schema whose default collation is
  `UTF8_LCASE` no longer matters: the warehouse refuses to make the functions
  there, since a pattern may not read a value of that collation. A masked
  deployment stops at its first run and serves nothing. The read model's schema
  and the Gold schema keep the default collation, `UTF8_BINARY`.
