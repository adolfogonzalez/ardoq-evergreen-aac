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
