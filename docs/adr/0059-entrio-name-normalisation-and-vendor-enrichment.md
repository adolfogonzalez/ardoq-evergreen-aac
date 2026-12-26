# 0059. Send the portfolio in Gold to Entrio, store its answers, and write them to ServiceNow only on request

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

The CMDB is the system of record (ADR 0045), and its names are typed by hand.
One vendor appears under several spellings, a product keeps the name of a
company that was bought, and software that ServiceNow's Software Asset
Management could not normalise has no publisher. A count of what an estate
takes from one vendor is wrong, and a join between two sources by name misses.

Entrio keeps a reference catalogue of vendors and products. For a portfolio an
organisation loads into it, it says what each vendor and product name should
be and gives a reason: a legal name, a typing error, a rebranding, a merger or
acquisition, a parent's name. The sync already reads Entrio's catalogue and
takes its name first in the canonical model.

Entrio's published API was read on 2026-12-19 and nothing here was run
against an Entrio tenant: every call and field this record names is verified
from documentation and not verified live. Four facts from that documentation
shape the decision:

- Its name cleansing call reports on names the organisation has already
  loaded. Its parameters filter that report. It returns Entrio's company name,
  Entrio's product name and a reason for each; it returns no confidence and no
  identifier.
- No published call accepts a portfolio. The API has seven calls: a company by
  ID, alerts, versions, the organisation's catalogue, name cleansing, a lookup
  of the organisation's IDs, and a request that Entrio's staff add one missing
  solution to the reference catalogue. The documentation says calls "to update
  your tech solutions under management" exist and publishes none, and it
  publishes no file format for an import.
- A company record returns a headquarters location, a website, asset types,
  the organisation's engagement with it, and for each solution its hosting,
  public cloud providers, taxonomy and versions. It returns no parent company,
  no funding amount, no alternatives and no rating. Acquisitions, funding and
  the like arrive as dated alerts.
- The documented sign-in, paths and answer shapes differ from the calls the
  sync's Entrio connector has made until now, which were never run against a
  tenant.

ServiceNow marks an application an organisation built itself with the
application type `Homegrown` on the business application. The sync has not
read that column.

Until now the sync has only read ServiceNow.

No Entrio tenant is available to this project: there is no address to call
beyond the documented host and no key that a tenant accepts. The portfolio is
therefore handed over as a file an operator uploads.

## Decision

1. **A normalised name is a field beside the name, never in its place.** With
   `feature.entrio_name_normalisation.enabled` on, each Business Application
   and Technology Product read from ServiceNow carries a normalised vendor
   name, a normalised product name, a match status (`Matched`, `No match`,
   `Sent`, `Not sent`, `Stale`, `Not reported`), Entrio's reason, the source of the
   answer (`Entrio` or `Override`) and Entrio's identifier of the vendor. The
   component, and the canonical model's surviving name, keep the name the
   source gave.

2. **"No match" is a normal answer.** An application built in house is not in
   a catalogue of products for sale. It says `No match` and raises no warning,
   no exception and no data quality row. A bought product or application that
   says `No match` is a finding (decision 17).

3. **Answers are stored, and a run reads the store.** Entrio's answers are
   kept in the engine's store, keyed by a hash of the kind and names asked. A
   run stamps its records from the answers as they stood when the run began
   and refreshes them after its trees are pushed. The same inputs therefore
   give the same pushes, and an Entrio outage, a timeout or an answer of an
   unexpected shape changes no stored answer and fails no run or source.

4. **A hand-kept override wins.** A JSON file of name pairs and their
   normalised form, checked whole when the settings load, takes precedence
   over Entrio. It holds names and a reason, nothing else.

5. **What leaves the estate is a setting, and by default nothing does.**
   `ENTRIO_PORTFOLIO_TRANSPORT` is `none` until an operator sets it to `file`.
   The rows written are those whose kind is listed in `ENTRIO_NAMES_SENT`:
   `vendor`, `product`, `application` and `discovery` by default. `application` covers the
   names of an organisation's own applications; an operator who will not
   disclose those to a third party removes it. A row holds an opaque ID, a
   vendor name, a product name, a version, a kind and the sourcing label. No
   owner, address, host name, ServiceNow identifier, dog-tag, cost or key of
   the estate is in it. A vendor's name leaves only while a kind of record
   that names it is listed: without `application`, the vendor of nothing but
   applications stays, and `vendor` alone sends nothing. `ENTRIO_ANSWERS` is
   `none` until an operator sets it to `api`, and until then no request of
   any kind goes to Entrio: not the cleaned names, and not the Entrio
   source's catalogue or alerts either, which used to run whenever a base
   URL and a key were set (a dated note on ADR 0044).
   The read asks for the organisation's cleaned names and joins them inside
   the engine, and the only values it sends are the opaque IDs. No request
   carries a name: the file is the one way a name leaves. The name of a
   source tree's root, which may be an account's number, a tenant's name
   with a person's address or a host, is never sent, under any setting
   (decision 9).

6. **Only what the published API returns.** With
   `feature.entrio_vendor_profile.enabled` on, each vendor of an application
   or product is a `CMDB Vendor` component, linked from the records it
   supplies, with how many of each it supplies and, where Entrio matched it,
   its headquarters location, website, asset types, engagement, categories,
   what decision 16 adds, and the date and type of its latest alert. Alert types that name people are
   never requested. Descriptions and contact lists are never kept. A vendor
   is named as most of its records spell it and carries the Entrio ID most
   of them carry, and of two as common the first in the order of their text,
   in Ardoq and in the Gold view of vendor concentration alike, so the order
   records arrive in decides neither.

7. **The corrections go to the CMDB's owner first.** A Gold view lists each
   record whose normalised name differs from the name ServiceNow holds, with
   the reason, and Ardoq reports list the same, one for each thing a
   correction ServiceNow does not hold can say (`Pending`, `Refused`,
   `Not held`): each filters on what a record says, never on what it does
   not, since Ardoq's documentation does not say how a filter reads a
   component without the field. The four Gold views are
   created whether the feature is on or off and are empty while it is off.

8. **The sync engine may write to ServiceNow, for the first time, and only
   when asked twice.** With `feature.servicenow_name_write_back.enabled` on
   and `SERVICENOW_WRITE_BACK_MODE` set to `apply`, the engine sends the
   normalised names to fields made for them. The default mode is `dry_run`:
   the plan is computed, stored and audited, and no request that writes is
   made.

   - The write is an import set row to one staging table. The instance's
     transform map, which its CMDB owner writes, decides which fields of the
     target a row may change. The engine's ServiceNow account needs a role
     that loads that one staging table and holds no write on any CMDB or
     software asset table.
   - The engine sends a record's `sys_id`, its table and the declared values
     only. It never sends a record's name and never creates a record.
   - A correction is planned only for a record read from the application
     or product table, whose dedicated fields were read with it. A product
     Software Asset Management adds from a software model is named and never
     corrected: its record is the model's, in another table.
   - A record is sent only while its own fields do not hold the values, a
     name compared whatever its case and spacing and a date as its day, so
     a second run over unchanged data sends nothing once ServiceNow has
     taken them.
   - Values ServiceNow has answered for are not sent to the record again.
     What was sent is remembered for each record, by its table and `sys_id`
     and a digest of the values, in a stream of the engine's store apart
     from the plan, and it is saved after each request, before the next is
     made: a run that ends early, or cannot save its plan, repeats at most
     the one request it was making. A record whose fields do not hold the
     values says `Not held`, whether the transform map never wrote them or
     someone emptied the fields since, so a field an operator clears is not
     filled again; one whose row ServiceNow did not take says `Refused`;
     each carries the reason, and neither is sent again until its values
     change. A record keeps what is remembered of it while ServiceNow holds
     it, whatever it says in a run; a whole read that no longer holds the
     record, in a table whose dedicated fields were read, forgets it. One run in `dry_run` forgets everything, which is
     how an operator who has mended the transform map has corrections sent
     again.
   - ServiceNow's answer for one row is a refusal of that row when any row
     of the result has a status other than `updated`, when the result is
     empty, or when the request is answered with an HTTP 4xx other than
     401, 408 and 429. A status of `inserted` is refused with a reason of
     its own: the transform made a new record, which it must never do. A
     401, 408, 429 or 5xx, a body that is not JSON and no response say
     nothing of the row: nothing is remembered, the record waits for the
     next run, and the run goes on to the next record. Three such requests
     in a row end the run's sending.
   - A refusal of the account is told from a refusal of one record. A 401
     or a 403 on a run's first request, or the same 4xx status on three
     requests in a row with nothing else between them, is ServiceNow
     refusing the account that sends, most often for a role it lacks on the
     staging table: the run's sending ends, the records of that streak stay
     planned and say `Pending`, nothing is remembered as refused, and one
     warning and one audit event (`servicenow.write_back.account_refused`)
     say so. The next run tries again by itself, so mending the role needs
     nothing else of an operator. A 4xx for one record between requests
     that came to something else stays that record's refusal. A refusal by
     HTTP status is therefore remembered only once the request after it,
     or the run's end, shows it to be the record's own; a run that ends
     before then asks about at most two such records again.
   - A run makes at most 200 requests that write, the refused and the
     unanswered among them, in a stable order, one for a record, and none in
     a run that did not read ServiceNow whole. A record ServiceNow answers
     for is not asked about again, so it never stands before the others; one
     ServiceNow gives no answer for is asked again in each run and costs
     that run one request.
   - A value is checked where it would join a correction, whatever cleaned
     it before. One that starts with `=`, `+`, `-` or `@`, holds `<` or
     `>`, or holds a control or Unicode format character, and an Entrio ID
     that is not an identifier, is not sent: the record says `None` and
     names the field, and a warning names the record. An operator's own
     override is held to the same check.
   - A vendor's name or Entrio ID that a record takes from the vendor's own
     answer is taken only while that answer is fresh and the only one for
     the vendor (decision 18), so nothing of a stale or ambiguous answer is
     sent by way of another record.
   - The request goes on a session that never sends a POST again: a second
     copy would be a second row of the import set.
   - Every plan and every run of writes is an audit event with counts, and
     each planned, written, refused and unheld row is kept in the engine's
     store. A refused row stops nothing else.
   - The control-plane API and the MCP server gain no write, no ServiceNow
     credential and no import of the writer. A test holds that boundary for
     the new modules.

9. **Names of the API are data.** Entrio's sign-in, paths and alert types are
   in one data file, and the ServiceNow fields the write-back may fill in
   another, so a change of either is not a change of code. The Entrio source's
   own reads move onto the same documented client. The cleansing of tree root
   names stays behind its flag and no longer asks Entrio anything (a changed
   behaviour, in a dated note on ADR 0044): it used to post each root's name
   to the clean-names call, outside what `ENTRIO_NAMES_SENT` governs. A root
   is now renamed from the names the name exchange holds, an override or a
   fresh, single answer for a vendor of that name, only while `vendor` may
   leave, and not at all with the name normalisation off.

10. **In-house applications are labelled.** The ServiceNow source reads the
    business application's `application_type`, and every application whose
    type is `Homegrown` carries `In-House` in Ardoq, in the Gold views and in
    the portfolio. Any other type is carried as ServiceNow words it.

11. **The portfolio is a Gold view.** One view over the business applications
    and technology products that the canonical model holds from ServiceNow is
    the only source of what is written for Entrio. The engine reads it. What
    is written is therefore exactly what a reviewer with the grant can query,
    and a record is written one run after it is first read. A row's
    identifier is a hash of its kind and names.

12. **The transport is a file, and no endpoint is invented.** The engine
    writes a CSV file and a manifest under its store, for an operator to
    upload to Entrio by hand. Its columns begin with the words Entrio's
    answers use for a loaded record (`originalID`, `originalName`,
    `originalProductName`); whether Entrio's import accepts that file is to be
    verified with Entrio. The setting refuses `api` until Entrio publishes or
    confirms a call that takes a portfolio. The export writes the whole
    portfolio or nothing, writes nothing new when the portfolio is unchanged,
    guards each cell against being read as a formula, and records an audit
    event with a count and a hash, never a name. Only the engine exports: the
    control-plane API and the MCP server gain no sender and no Entrio key.

13. **The data reaches Databricks through the records themselves.** The
    fields are stamped on the ServiceNow records before they are copied to
    Bronze, and the Gold views read them from the newest cleansed batch. No
    new table, entity attribute or job operation is added.

14. **Discovered software is a kind of name of its own.** With Software Asset
    Management on, its discovery models are read, never written, and each
    distinct publisher and product is one `Discovered Software` component with
    the models and versions behind it, how far SAM has normalised it and the
    names SAM gave it. Its names are normalised as a product's are, under the
    kind `discovery`, and where SAM named the publisher the record says
    whether Entrio's vendor agrees. No correction is sent for it: SAM owns its
    own normalisation. At most 100,000 models are read and 2,000 titles kept,
    the unnormalised first. A table that cannot be read gives one warning and
    no title. The table and its columns are in the data file of decision 9.

15. **ServiceNow owns a lifecycle date; Entrio fills the gaps.** The dates
    Entrio states for the versions the organisation loaded are read whole,
    kept in the engine's store and stamped on the product in fields of their
    own. Where ServiceNow states no end-of-life or end-of-support date,
    Entrio's fills it and a field beside it says `Entrio`; where ServiceNow
    states one it stands, and a comparison says `Agree` or `Differ`. The
    reports that already read those dates therefore see more products, and
    none of them sees a date ServiceNow stated changed. Entrio's dates reach
    ServiceNow only through the import set of decision 8, in two dedicated
    fields, and not once their row was read more than 90 days ago: such
    dates are still shown, and sent nowhere. Entrio's documentation gives two meanings to a version note above
    3, so only notes 1 to 3 are named.

16. **Hosting and taxonomy, of the vendor and of the product.** A vendor
    carries the distinct hosting models, public cloud providers and taxonomy
    of its solutions, and a record that is one of those solutions carries its
    own. The Gold view of vendor concentration carries the vendor's. The
    business unit of a taxonomy entry says who in the organisation uses a
    solution and is never kept. At most 200 solutions of a vendor are kept.

17. **A doubtful name is a data quality finding.** Four codes join the
    existing exceptions (ADR 0023), one in each of four dimensions:
    `UNRESOLVED_NAME` (a `No match` that is not an in-house application),
    `AMBIGUOUS_NAME` (Entrio's answer holds more than one row for the name),
    `VENDOR_NAME_MISMATCH` (an override and Entrio, or Entrio and SAM, name
    the vendor differently) and `OVERDUE_NAME_CORRECTION` (a correction
    ServiceNow does not hold, pending, refused or not held, for more than
    three runs). A summary holds no vendor or product
    name. No table, job or setting is added.

18. **An answer has an age and a bounded history.** Each answer holds when
    Entrio last confirmed it. After 90 days without confirmation it says
    `Stale`: its names stay, so no component loses a field, and no correction
    is planned from it, nor from a name Entrio holds more than one answer
    for until an override says which to use. The age is judged by the run's
    own start, which its run ID states, so a run stamps the same whenever it
    is repeated. When an answer changes, the Entrio ID of the one before is
    dropped and asked for again, and a record takes its vendor's ID only
    under the name Entrio gave that vendor, and takes neither that name nor
    that ID from a vendor's answer that is stale or one of several. When an answer changes, what it was is kept: at most
    five entries for a name, none older than 730 days, and a record carries
    the names it held before the last change.

19. **What is read of Entrio is bounded.** A response is read up to 64 MiB and
    an answer holds at most 200,000 rows; more is a failure of that call and
    never a partial read. When the whole clean-names answer is too large, the
    engine asks for at most 2,000 names a run by their opaque IDs, those
    confirmed longest ago first, and every other answer stands. At most 500
    vendor profiles are read in a run, those never read first and then those
    read longest ago; one not read keeps what was known of it. Alerts are
    asked for in windows of five days, counting both ends.

20. **An answer that would empty the store is not believed.** An empty
    clean-names answer where names were matched before, and a portfolio view
    that holds no name where answers are kept, are taken as not read: the
    answers stand, with a warning. The portfolio is read in the order of all
    its columns, so the same portfolio gives the same file, and past 200,000
    rows it is refused whole, never cut.

Rejected:

- **Replacing the name in Ardoq or in ServiceNow.** A wrong match would then
  destroy what a person typed, and the CMDB's owner would learn of it last.
- **Stamping from Entrio's live answer.** A push would depend on a third
  party's uptime, and two runs over the same estate could differ.
- **The Table API for the write.** Any role that passes a CMDB table's write
  rule may change every field of the table, the name included, so the limit
  to the dedicated fields would rest on the engine alone.
- **Calling an endpoint the documentation does not publish**, or using the
  data request call as an upload. The first is a guess; the second is not a
  portfolio call and sends a person's address.
- **The canonical model keyed by the normalised name.** An answer Entrio
  changes would re-key an entity, and the same inputs would no longer give
  the same model. The normalised name is a field, and the key of the vendor
  concentration view only.
- **Deleting an answer that is no longer confirmed.** An outage of Entrio
  that outlasts the bound would empty fields across the estate.
- **The later, or the earlier, of two lifecycle dates.** A third party's
  answer would then change what the CMDB says.
- **Building the portfolio from ServiceNow directly.** It would be a second
  read of the CMDB with rules of its own, and what was sent could not be
  queried.

## Consequences

- An architect sees one vendor where the CMDB holds several spellings, with
  the reason for each normalisation, and sees how much of the estate depends
  on that vendor.
- The engine holds seven more streams of state: the answers and their
  history, the vendor and solution profiles, the version dates, the
  correction plan and how long each correction has waited. Removing them loses no source data: every
  name is `Not reported` until the next refresh.
- A person uploads the exported file to Entrio. A name that has not been
  exported says `Not sent`; one that was says `Sent` until an answer is read,
  and `No match` when the answer names nothing.
- An answer applies one run after it is read, and a record is in the
  portfolio one run after it is first read.
- Nothing about Entrio is verified live. A test against a tenant exists and
  skips until an address and a key are supplied; the first run against one
  may change a data file, and the file's layout may change once Entrio says
  what its import takes.
- The Entrio source's requests change to the documented ones. An operator who
  ran the former calls against a tenant that answered them must say so before
  upgrading.
- Entrio sells a ServiceNow application that enriches records itself. This
  design does not use it; where it is installed, the two would overlap.
- With the write-back on, the engine is a writer to the CMDB. An operator who
  enables it accepts that, creates the dedicated fields, the staging table
  and the transform map, and gives the engine's account the import role.
  With it off, which is the default, the engine remains a reader.
- No field shows a match confidence, a parent company, a funding amount or an
  alternative product, because the published API returns none.
- The discovery model layer is tested against fakes only: the developer
  instance holds no discovery model and none could be created on it. The
  column that holds a model's product name is read from the data file and is
  to be confirmed on an instance that has Software Asset Management's data.
- A product whose end-of-life date only Entrio states now counts in the
  reports and findings on end of life, and its source field says so.
- An estate with many unmatched bought products gains as many low-severity
  findings; in-house applications gain none.

## Note, 2026-12-23: a name longer than the bound ends between two words

A name ServiceNow holds that is longer than 256 characters was sent, shown
and keyed as its first 256 characters. It is now its whole words within them
(`sent_name` of `src/ardoq_sync/entrio/names.py`, ADR 0068); one longer word
is cut at the bound as before. The key of such a name, the ID of its row in
the portfolio file, a discovered title's record ID and the node ID of a
vendor named as ServiceNow names it follow the name. An answer, an override
and Entrio's own row under the former key still stand for the name, and a
title's and a vendor's component is renamed in place; ADR 0068 says how.
`source_vendor_name` and `source_product_name` of a discovered title hold
the name as ServiceNow holds it, up to 512 characters, where they held the
first 256. What Entrio or an override answers with is read as before.

Two records whose different names are one text once each is cut at the
bound are given no answer by it: each says `Not reported`, with `Ambiguous:
the name as sent is also the name of another record` in
`Name_Match_Reason`, and no correction is planned or sent for either. An
override written for that text is not applied to them either, and no answer
is kept under the key while two names stand behind it: the name left when
the other goes starts from Entrio's own row for it. The
run counts them in a warning and in the audit event
`entrio.names.ambiguous`. Releases before this one gave both the answer of
the first, for names alike in their first 256 characters, and sent it to
ServiceNow where the write-back applied (ADR 0068).

## Note, 2026-12-23: an override for one of two names that are one text as sent

The owner decided on 2026-12-23 that an explicit override wins over the
guard of the note above. As it is built, an override is applied over the
guard where it names one name of the run and no other, because the file
names a text and not a record: one written under the first 256
characters of one of the two names, where those tell them apart, is
applied to that record, with nothing of Entrio's, and one under the text
both are cut to is given to neither. Two names that differ only beyond
character 256 cannot be overridden apart; a name is changed in
ServiceNow. An override under a key that is another record's own in the
run is that record's and is not read for a longer name by its former
key. ADR 0068 says which entries name one name, for a pair and for a
vendor.
