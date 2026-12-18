# 0040. Describe every source once and build the lists from the description

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

A source was named by hand in more than a dozen places: the API's source
catalogue, the workspace settings, which sources push to which workspace, the
sources that fall back to the default workspace, the workspace roles of the
Ardoq blueprint, the table names of the canonical model, the connector flags,
the bootstrap's parameters, and several judgements about sources such as whose
value wins for an attribute. The lists had to agree. Separate tests, each
written when a disagreement was found, held some of them together.

Adding the Kubernetes source touched 66 files. A developer new to the code
could not know the list of places, and the platform is to be maintained by
developers who are new to it, with a coding assistant beside them. A page that
listed the places would have gone stale with the next source.

Most of the lists state the same few facts: what a source is called, which
workspace it pushes to, what the API calls it and which flag switches its
connector on.

## Decision

1. `src/ardoq_sync/source_descriptors.py` describes every source and every
   Ardoq workspace, in two tables of typed records. It imports only the
   standard library, so the engine, the canonical job and the API can all read
   it.
2. The module validates the tables when it loads and refuses a contradiction
   with the name of the source or workspace: something described twice, a
   source in a workspace that is not described, a workspace no source pushes
   to, a listed source without its API identifier or flag.
3. The lists that state a fact of the description are built from it and are no
   longer written by hand: the API's catalogue, the workspace settings and the
   sources of each, the fall-back sources and roles, the blueprint's workspace
   roles and the canonical model's table names. The modules that held them
   keep the names they export.
4. Three places cannot be built and are compared with the description by
   `tests/test_source_descriptors.py`: the flag constants, which connectors
   import by name; the workspace settings fields, which are typed fields; and
   the bootstrap's workspace rows, as the bootstrap runs without the package
   installed (ADR 0013).
5. Judgements stay written by hand, where their reasons are: the orders of
   trust, and the groups of sources that are drawings, work, discovery or
   tagged. The same test checks only that they name described sources.
6. `docs/adding_a_source.md` lists the steps to add a source and carries a
   table of every source and workspace. The test fails when the tables differ
   from the description or the page names a file that does not exist.

The description is a module and not a data file: a type checker reads every
line of it, an editor completes its field names, and a contradiction stops the
import instead of a run.

## Consequences

- A new source is one line, and one more when it has a workspace of its own,
  for everything that was a list. Its flag constant, its settings, its
  connector, its types and its bootstrap parameters are still written, and a
  test names any that is forgotten.
- More than 200 lines of hand-kept lists are gone, and with them the ways they
  could disagree.
- Nothing a run does changes. The values of every built list were compared
  with the hand-kept list before it was removed, and were equal, in the same
  order; the canonical model's statements and the API's answers are what they
  were.
- A mistake in the description stops every process that imports it, the API
  included. The tables are checked by the tests before a merge, so such a
  mistake does not reach a deployment.
- The bootstrap keeps a copy of each workspace's role, setting and label.
- Sources read from a mapping file by one generic reader build on this
  description and are a decision of their own.
