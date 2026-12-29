# 0081. Say what is proven of each source and feature, and on which record

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

Three things stand behind a statement about this platform: tests against
stand-ins, runs on a real SQL warehouse, and reads of real systems. The test
guide records the last two by date. Nothing showed, for one source or one
feature, which of the three it has.

Other documents filled the gap, each in its own way. The README of the public
repository gave three numbers of sources. A runbook rested the batch defaults
on a test by hand on an Ardoq tenant, of which nobody kept the output. The
non-functional requirements stated numbers copied from the code in the same
words as a target someone had agreed to.

No Ardoq tenant is available to the project. What is recorded on one was
recorded in November 2026.

## Decision

1. **Three words.** `Offline`: held by tests against stand-ins. `Warehouse`: run
   on a real Databricks SQL warehouse or as a real Databricks job. `Live source`:
   answered by the real system. [What is proven](../evidence.md) defines each
   and what it does not say.
2. **A record is a pointer.** `src/ardoq_sync/evidence_records.py` holds one row
   for each source and each major feature. A warehouse or live record is a date
   and words copied from one entry of that date in the test guide. A row cannot
   say more than the entry it points at, and an entry that is reworded fails the
   test until someone reads the row again.
3. **The weaker word when in doubt.** A row with no clear entry says `None
   recorded`. A test by hand whose output was not kept is no record. A service
   that answered and held no record was read, and the row says that it held
   none. Records written by hand in the shape of a source, read on a warehouse,
   are evidence of the views and not of the source.
4. **What needs a tenant is a column of its own.** The checks made on an Ardoq
   tenant are a list of two dates, each with the words of its subject. No
   document may call more than these proven; a test reads every published text
   for such a sentence, and a recorded date excuses only a sentence about its
   own subject. A check of 2026-11-07 is mentioned elsewhere without its result
   and is not in the list.
5. **Counts come from the descriptions.** The generated line of the README gives
   the one number of sources. A test reads every total of sources, workspaces
   and use cases in the guides and compares it with the code.
6. **A number is copied, proposed or agreed.** The first section of the
   non-functional requirements says which. A requirement is named as agreed only
   with a link to a record that names it. There is none today.

The tables are written by the generator of ADR 0066 and checked where its other
tables are.

## Consequences

- A new source or feature flag needs a row before the tests pass. The row may
  say that nothing is recorded.
- Adding a run is two edits: the entry in the test guide, and a record.
- Decision records are not rewritten. The note in
  [ADR 0029](0029-finos-calm-decorators-and-ccc-alignment.md) that called a test
  by hand a confirmation is taken back by a later note, and so are those in
  [ADR 0026](0026-lucidchart-connector-and-standard-import-diagrams.md) and
  [ADR 0028](0028-read-only-mcp-server-over-governed-views.md).
- A decision record and a row of the test log keep the counts of their day and
  are not compared with the code.

## Limits

- No test can tell that the log holds a run no row points at, that the text of a
  gap is out of date, or that a part without a flag deserves a row.
- No test can tell whether an entry is about the subject of the row that points
  at it. The tests hold that the words are in the entry, that a warehouse record
  is of a run on a warehouse, in the pipeline or of the canonical job, and that a
  live record of a source names the source. Whoever writes the row judges the
  rest, and so does whoever reviews it.
- The two readers of prose know a closed list of words. A claim phrased in
  others passes, and so does one whose sentence denies something else, begins
  with a condition, or names the subject of a recorded check beside another. "In
  Ardoq" counts only within a few words after a word of proof. A count that
  follows words of a bound is not compared.
- `Live source` says that a system answered on a date, for the size and version
  the entry names. It is no statement about a production estate.

## Alternatives considered

- **Links from each row to an entry by number.** The log is a table that several
  changes append to at once; a number would move or collide.
- **A level of maturity for each feature.** It would hide which of the three
  kinds of evidence there is, and invite an average.
- **Rows written by hand in the page.** That is how the numbers came to differ.

## Note, 2026-12-29: no check has run on an Ardoq tenant

The list of point 4 held two checks of November 2026. Neither was run against an
Ardoq tenant, so both are taken out and the list is empty. The Context's last
sentence, that something was recorded on a tenant in November 2026, is wrong for
the same reason. The rule stands and is now stricter: no document may call
anything proven on an Ardoq tenant until a run of `tests/test_contract_ardoq.py`
is kept and recorded in the list.
