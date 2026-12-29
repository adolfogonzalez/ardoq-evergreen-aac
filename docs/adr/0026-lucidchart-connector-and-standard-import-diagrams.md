# 0026. Read Lucidchart with a static API key, and write the C4 views as Lucid Standard Import packages

- **Status:** Accepted
- **Date:** 2026-12-01

## Context

Architects draw much of the estate in Lucidchart: context diagrams in
workshops, container sketches in design reviews, deployment pictures in run
books. None of it reached Ardoq, so drawings and the published architecture
drifted apart unnoticed. The other way round, the C4 views the platform
generates from the architecture repository existed as Mermaid and Structurizr
only, which Lucidchart users cannot open as editable diagrams.

Lucid's REST API offers two ways to authenticate an unattended reader:

- an OAuth 2.0 user token, which lives an hour and is renewed with a refresh
  token that is replaced on every use, so the sync would have to store and
  rotate a second secret and fail whenever a grant lapsed between runs;
- a static API key that its owner creates with grants and can revoke at any
  time. Search Documents and Document Contents both accept a key with the
  `DocumentReadonly` grant; `DocumentAdmin` includes it.

Lucid's Standard Import accepts a `.lucid` ZIP holding a `document.json` of
pages, shapes, lines and custom data, imported with `product=lucidchart` as a
form field of the request.

## Decision

- A `Lucidchart` connector, behind `connector.lucidchart.enabled`, reads every
  Lucidchart document the key can see with `LUCIDCHART_API_KEY`, a static API key
  from API Management with the `DocumentReadonly` (or `DocumentAdmin`) grant, sent
  as a bearer token with `Lucid-Api-Version: 1` to `LUCIDCHART_BASE_URL`, by
  default `https://api.lucid.co`. There is no document or folder filter: the key
  owner's access is the scope.
- Documents are found with `POST /documents/search` (`{"product":
  ["lucidchart"]}`), following `Link` `rel="next"` only on the configured host
  and for at most `MAX_PAGES` pages, skipping trashed documents. Contents are
  read with `GET /documents/{id}/contents` by four workers, well below Lucid's
  100 requests per 5 seconds per account.
- A read is whole or the source fails for the run, as ADR 0016 requires. The
  one exception is a document that answers 404 after the search listed it, which
  is skipped, as the GitHub connector skips a vanished repository. Lucid answers
  403 for a deleted document; that still fails the run, because a key that lost
  access would otherwise make documents look deleted.
- The tree is document, page, then groups and shapes under the innermost
  container shape or group that holds them; lines become connections; custom
  data supplies dog-tags, a C4 level, owner, criticality and sensitivity.
- `render_all` writes `workspace.lucid`, one page per Mermaid view, and
  `render_product_diagrams` writes `products-workspace.lucid`, the landscape and
  one page per vendor. Generation stays offline and credential-free. The
  archive is reproducible byte for byte: one member through a fixed `ZipInfo`,
  `ZIP_DEFLATED` at level 9, and sorted ASCII JSON. Because DEFLATE output
  depends on the zlib build, `--check` treats an archive with an identical
  `document.json` as current. A `document.json` over 1.5 MiB, below Lucid's
  2 MB limit, is refused.
- `document.json` holds only documented keys. `product` is not one of them; it
  is sent with the import request.
- Lucidchart records are drawings, not estate: in the canonical model a document
  is a `DIAGRAM`, a page a `DIAGRAM_PAGE`, a shape at a C4 level that level's
  class and any other a `DIAGRAM_ELEMENT`, without a CSDM class; Lucidchart is in
  `NON_PRODUCT_SOURCES`, so no shape counts as a deployed product.

## Consequences

- An unattended sync needs one secret that never expires on its own. The key
  reads as its owner: a dedicated integration user decides what is synced, and
  revoking the key stops the source at its next run, failing it rather than
  deleting what Ardoq holds.
- A document deleted between the search and its read fails that run; the next
  run no longer lists it.
- The checked-in `workspace.lucid` is a binary file. Pull requests that change
  the model change it too, and carry a `No risk impact:` line like any other
  architecture repository change.
- A very large product inventory may not fit one package; generation then fails
  with a clear message rather than writing a package Lucid would refuse.
- Mapping Lucidchart node types in Ardoq needs `Diagram`, `Diagram Page` and
  `Diagram Element` component types, or `TYPE_REGISTRY` entries naming others.

## Note, 2026-12-01

A review after the first release changed five things this record decided or
left open.

- Lucidchart records are never matched to the estate. They were left out of
  name-and-type matching only by their entity type; a shape drawn at the
  Context level and tagged with an application's dog-tag still joined that
  application's entity. The source is now unmatched as a whole.
- A page is checked while it is read: a containment cycle, nesting past the
  model's depth, or two items of one kind or two pages with one ID fail the
  source before anything of the run is kept.
- Node IDs join the document, page and item IDs with `:` and fall back to a
  digest of all three, so two items never share an ID.
- Shapes and groups take their default type from `Lucidchart_LucidchartShape`
  and `Lucidchart_LucidchartGroup` at any depth, where depth keys stopped at 12.
- The search's next link must be the search path on the configured host, and
  requests are paced at 15 a second with retries that outlast Lucid's 5 second
  window.

The Standard Import schema was checked again against Lucid's documentation:
`position` on a `shapeEndpoint` is optional (a line without it is a smart line),
and `textColor` and `rounding` are documented keys of `style`. The packages are
unchanged in those respects. They now also carry every dog-tag key and the
owner, criticality and sensitivity.

## Note, 2026-12-01: the format is pinned by a schema and checked against Lucid

The packages were tested only against this repository's own description of the
format, so a wrong reading of Lucid's reference would have passed. Two things
close that loop:

- `schemas/lucid/lucid-standard-import.schema.json`
  is a closed JSON Schema of the keys the generators write, each taken from
  Lucid's Standard Import reference. Every generated package and the checked-in
  `workspace.lucid` are held to it, so a key outside the reference fails a test.
- `tests/test_contract_lucid.py` sends a generated package to Lucid's own
  validator, reads the document back through the connector and trashes it. It
  is skipped without a sandbox account and has not yet been run against one.

Lucid's reference was read again for this. It still marks `position` on a shape
endpoint optional and lists `textColor` in `style`, so lines stay smart lines
and text colour stays where it was. A `rectangleContainer` no longer carries
`rounding` (Lucid draws a rounded boundary as another shape type) and now writes
`magnetize: true`, Lucid's default, so `workspace.lucid` was regenerated.

## Note, 2026-12-02: text colour stays in the style

A review claimed that Lucid documents text colour only inline, in the text, and
that `style.textColor` should go. Lucid's Standard Import reference was read
again: its Style section still lists `textColor`, and its table of text markup
lists no `span`. The claim does not hold, so the generators, the schema and
`workspace.lucid` are unchanged. The format notes sit beside the schema in `schemas/lucid/`.

## Note, 2026-12-02: confirmed against a Lucid account

The connector and the generated Standard Import packages were confirmed against
a Lucid account by the platform owner's manual tests. This closes the statement
above that the contract test had not yet been run against one.
`tests/test_contract_lucid.py` is still skipped without a sandbox account, so CI
does not repeat that confirmation.

## Note, 2026-12-20: Ardoq's own Lucidchart integration, and the designs

Ardoq now publishes a Lucidchart integration that exports a viewpoint to
Lucidchart and links documents to components, and Lucid an import of Ardoq
data. Both put what Ardoq holds on a Lucid canvas, which is what the generated
Standard Import packages of this record do. ADR 0065 therefore lets the diagram
command build none (`--no-lucid`) and has the operator retire the packages when
the native integration is switched on; without the option the command is
unchanged. The connector of this record has no native equivalent and is kept:
behind a flag, ADR 0065 makes its tree the architects' C4 designs, in a
workspace no other source shares.

## Note, 2026-12-22: names and custom data are cut between words

The connector cut a shape's text, a page's title and a document's title to a
name of 250 characters, and custom data to 1,024, wherever the bound fell.
Masking (ADR 0061) finds a host, a mail address, an IP address or an account or
subscription ID only whole, so the part of one a cut left reached a masked DEV
or QA as it stood: in the component's name, which a masked environment keeps
as text, and in every field the design workspace copies a name into (ADR 0065).

- Names, titles and tags are cut between two words, custom data values too,
  and a list value between two entries with a count of the rest
  (`utils/bounded_lists.py`). A text whose first word is longer than the bound
  gives no name: the document is then named by its ID, a page `Page <n>`, a
  shape by its class and ID (`Shape` and its ID when the class is longer than
  a name, which is left out) and a group `Group` and its ID. Where a class and
  an ID are longer than a name together, the name is `Shape` or `Group` and a
  digest of the ID, the same on every read.
- A custom data key longer than its bound is left out rather than cut, and a
  document's link or time longer than 1,024 characters too. A design takes no
  value the connector cut: its technology or resource ID is then "too long".
- The tree is upserted by name, so a node pushed under a new name would make a
  new component and leave the old one, with its references and the fields set
  by hand, to age out. The connector therefore says, by node, the name a
  release before this note gave it where that differs
  (`names_before_word_cuts`), and each Ardoq environment renames in place, by
  its own component ID, the one component of the source that holds that name
  as the environment holds it, when exactly one does and the new name is free.
  DEV and QA hold it as a push masks it now, or, under whatever name an earlier
  tree masked it to, as the component that carries the masking mark of that
  name; every component of the source that carries the mark counts as holding
  it, except one already under the name its node is pushed under now, which a
  run renamed before its push failed, and which is left for the push to
  rewrite. This is ADR 0029's rename, through the same plan and batches
  (`sync/cut_name_rename.py`). In every other case nothing is renamed in that
  environment and its component is left as it is for the run, neither marked
  as an orphan nor counted by the deletion breaker; a warning and
  `ardoq.cut_names.kept` give the count and never a name. A rename that fails
  in the environment the run reads leaves the tree unpushed for the run, and
  the next run plans what is left.
- The aligner acts on the renames of the environment the run reads. Where that
  environment renamed a component and another did not, because the other's
  rename failed, was not asked of a drifted environment or found no single
  component, the old name is marked, as ADR 0029's rename marks one: whatever
  the other environment still holds under it ages out there after the days of
  grace, unless its own rename reaches it first. A rename batch that failed
  in an environment is made by the next run whose rename succeeds there,
  since every run carries the former names. No environment keeps an old
  component for good because another renamed its own.
- The rename runs whatever the flags, whenever the model aligner is on, as it
  is by default. With the aligner off the tree is pushed without removing
  anything, so the component under the old name stays beside the new one.

Limits. A name the earlier push qualified against a component of another
source (`<name> (Lucidchart)`) is not looked for: the component is not found
and ages out under its old name, as before. A shape whose text changed since
the earlier release is not taken for one that was only cut: its old component
ages out too. When an old name marked for another environment comes due, it is
asked to go from every environment, and the run counts it among the orphans
deleted though no environment held it any more, as for ADR 0029's renames.

`name_cut_inside_a_word` reproduces the earlier cut, and is used for nothing
else. It, `names_before_word_cuts` and the rename can be removed once every
deployment has run a release with this note with the model aligner on, and
its runs log neither `ardoq.cut_names.renamed` nor `ardoq.cut_names.kept` in
any environment.

## Note, 2026-12-22: the former names are a field of the read report

The note above names `names_before_word_cuts`, an attribute the Lucidchart
connector set on itself. Since ADR 0066 a connector says what its read found
through one report: the names are the `former_names` field of the `ReadReport`
of `src/ardoq_sync/connectors/contract.py`, which the connector states with
`self._state(former_names=...)` and `src/ardoq_sync/sync/cut_name_rename.py`
reads from `read_report()`. Nothing else of the note changed; what may be
removed once no deployment renames is that field, `name_cut_inside_a_word`
and the rename.

## Note, 2026-12-22: the rename serves other sources

ADR 0068 uses the same rename for ServiceNow record names, through the same
`former_names` field. `src/ardoq_sync/sync/cut_name_rename.py` is unchanged
and names no source in its code. It can be removed only once no source
states a former name.

## Note, 2026-12-27: no read of a Lucid account is recorded

The note of 2026-12-02 above calls manual tests a confirmation. Their result was
not kept, so they are not evidence as this repository now uses the word
([ADR 0081](0081-say-what-is-proven-and-on-which-record.md)). The connector's
read of a Lucid account and Lucid's acceptance of a generated package are still
to be shown, by `tests/test_contract_lucid.py`, and no document may call them
proven before that.

## Note, 2026-12-27: Lucid names a pair of custom data by `key`

`tests/test_contract_lucid.py` ran whole against a Lucid account and failed
once: Get Document Contents answered every pair of `customData` as `key` and
`value`. Its reference documents `name` and `value`, which was all the
connector read. No dog-tag, C4 level or other custom data of a drawing was
read from that account until this was corrected. The connector now takes the
name from `key` and, where there is none, from `name`. With it the thirteen
tests of the module pass: a generated package imported, read back with its
levels, dog-tags, containment and lines, and moved to the trash. No output of
the manual tests of 2026-12-02 was kept, so what they read is not known.

## Note, 2026-12-28: with the aligner switched off

The rename of a cut name no longer depends on the model aligner's flag. With it off
the component is renamed in place as well, and none stays beside it under the old
name (ADR 0088).
