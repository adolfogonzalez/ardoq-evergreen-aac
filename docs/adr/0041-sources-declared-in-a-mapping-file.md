# 0041. Declare a source of paged listings in a mapping file read by one reader

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

A connector is 300 to 800 lines, and most of them are the same in every
connector: sign in, list a collection page by page, refuse an answer that is
not the expected document, bound the pages, make a node of each record. Every
one of those lines is a place where a developer new to the code can leave out a
bound or a check, and the platform is to be maintained by such developers.

ADR 0040 made a source one description for everything that was a list. The
connector itself remained.

Many sources an architect asks for are sets of listings read with a token:
each answer holds records, each record an ID, a name and a few fields, and
some listings sit under a record of another. HCP Terraform is one. What it
lists is what is asked of infrastructure as code: which workspaces exist, which
project and application each belongs to and what each manages.

## Decision

1. A source of that kind is declared in a JSON file in
   `src/ardoq_sync/declared_sources/`. The file names the source, the two
   settings that hold its base URL and token, where an answer holds its
   records, how pages are asked for, and its collections: for each, the listing
   path, the record type, the Ardoq component type, where a record holds its ID
   and name, the fields to carry, where its tags are and the collections listed
   under each record.
2. A file holds no code, expression or credential. The only thing it may
   compute is a request path or parameter from an ancestor record's value,
   written `{Type.path.in.record}`.
3. `definition.py` parses a file into frozen records and refuses one it cannot
   follow, naming the file and the place. The files are read when the package
   loads, so a wrong file stops the import and is found by the tests.
4. `reader.py` holds the one reader, a `SourceConnector` built once for each
   file. It lists each collection under its ancestors, orders the records by
   ID, makes a node of each and reads its children under it. Only the fields a
   file names are carried.
5. The reader applies to every declared source the rules a connector applies
   by hand: the base URL passes `validate_url`, redirects are refused, a value
   placed in a path is quoted as one segment, pages and records are bounded,
   and any answer that is not a whole read fails the source for the run.
6. The default type registry takes each declared type's Ardoq component type
   from its file. A declared source's description, flag constant, settings and
   bootstrap parameters are written as for any source (ADR 0040).
7. HCP Terraform is the first declared source: organisations, their projects
   and registry modules, each project's workspaces and each workspace's managed
   resources, behind `connector.terraform_cloud.enabled`, off by default, in a
   workspace of its own. A workspace's tag of the form `dog-tag-apm12345` names
   its application.
8. No Terraform state is read. A managed resource carries its address, module
   and provider type, which the resources listing gives, and nothing of the
   resource itself.

A source that signs in another way, pages by cursor or link header, links its
records to each other or needs one call's answer to decide the next is written
as a connector. The form of the file is not extended to fit such a source
without a decision record.

## Consequences

- A new source of paged listings is a file of about a hundred lines and no
  Python for its reading. Its checks and bounds are the reader's, written and
  tested once.
- The form is small on purpose and will not fit every source. Each addition
  to it is something every file may then use and the reader must bound, so
  additions are decisions, not conveniences.
- The reader was run on 2026-12-18 against a live HCP Terraform organisation;
  each listing and field of its file was seen in an answer, registry modules
  apart, as the organisation has none.
- An HCP Terraform managed resource is not yet linked to the cloud resource it
  manages, and drift is not read. Both need state, which holds secrets, and
  are a decision of their own.
- A wrong file stops every process that loads the type registry, the API
  included. The files are parsed by the tests before a merge.
- The JSON files are package data, shipped in the wheel.
