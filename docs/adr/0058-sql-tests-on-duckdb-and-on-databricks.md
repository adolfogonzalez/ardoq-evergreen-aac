# 0058. Run the SQL tests on DuckDB and on Databricks

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

Every statement the platform sends to a SQL warehouse is tested on a stand-in.
`tests/_fakewarehouse.py` translates a Databricks statement with sqlglot and
runs it on an embedded DuckDB; a few tests run a statement on SQLite as a second
engine. The stand-in needs no workspace, so it runs on every pull request and
for any reader of the repository.

A stand-in is not the warehouse. The opt-in live suite (`docs/testing.md`) has
run the five canonical tasks on a real SQL warehouse beside the stand-in since
2026-12-17, and each run found something the stand-in had let through: on
2026-12-19 a metric view whose rate divided by zero, which DuckDB answers with
NULL and a warehouse in ANSI mode refuses. That run also recorded what it could
not show. Its estate left the rotation, exposure, FinOps, AI governance, asset
life cycle and vulnerability views without a row, held findings of one cloud
only, and did not reach the read model's metric view. An empty view proves that
it parses.

The question put on 2026-12-20 was whether DuckDB should go, so that nothing is
proven on a stand-in. It should not go yet: CI holds no workspace credential,
a reader of the public repository has no workspace, a run on a warehouse takes
most of an hour, and not everything the stand-in proves had been shown on
Databricks. What can be done now is to make every SQL test able to run on both,
and to write down what must hold before DuckDB is retired.

## Decision

### Two back ends under one test body

A SQL test is written once, against a back end (`tests/_sqlbackends.py`). A
back end gives the warehouse client and the volume store the product's code is
handed, and the reads a test makes. There are two:

| | DuckDB | Databricks |
|---|---|---|
| Runs | In every run of the suite, CI included | When `ARDOQ_LIVE_DATABRICKS_HOST`, `ARDOQ_LIVE_DATABRICKS_WAREHOUSE_ID` and `ARDOQ_LIVE_UNITY_CATALOG` are set |
| Where | In memory | In schemas of the run's own in the catalog named, created by the fixture and dropped by it, also when a test fails |
| A refused statement | `DeltaRefusal`, whose text begins with the warehouse's name for the refusal | `StatementRefusedError`; the name is the error class in the client's log |
| A measure of a metric view | Its expression over the view's source, under its filter | `MEASURE(name)` on the view |

`on_both_backends` makes two test cases of one class of cases, named
`...OnDuckDb` and `...OnDatabricks`; the second is skipped without the three
variables. They are the live suite's variables and its sign-in, and there is no
other way to point a test at a workspace: the live suite's own platform is now
built from the warehouse back end.

### Parameters and checked names

Every value a harness statement carries is a named parameter. A relation is
named through `IDENTIFIER(:name)` with a name the harness quoted. A column, a
measure or a schema name is written into a statement only after it matched
`^[A-Za-z0-9_]{1,128}$`, and the prefix of a run only as `live_` and eight
hexadecimal digits. A schema that cannot be dropped fails the run by name.

### One seeded estate, and no empty view

`tests/_sqlpublished.py` builds one estate and publishes it on either back end
with the product's own tasks and publishers: a run of one record, then records
of seven sources over four sync runs, a workload that moves site, stays a run
and moves back, a CMDB item that becomes one entity with its cloud record, a
security finding of AWS, Azure, Google Cloud and Oracle Cloud, cost rows with a
forecast, a saving and a coverage, elements bound to a pattern, exposures and a
source whose exposures are gone, a record that is set aside, a start of the job
with nothing staged, the catalogue published twice with a source that empties,
the run results of four runs, a scorecard, backups and evidence. Over it every
view the canonical job creates and every view of the read side holds rows, and
the cases of `tests/test_sql_on_both_backends.py` read every column of each and
hold them to the values the estate implies: the views themselves, every measure
of the nine metric views of the job and of `mv_platform_sync_slo`, and the reads
of the API's Unity Catalog data source and of the MCP server's tools.

Every measure answers a value over the estate: none is NULL, and one is zero,
one of the two counts of the rotation view's applications by their standing,
which is read from the day of the run. Two cases hold the 59 measures of the
job's metric views and the 9 of `mv_platform_sync_slo` on DuckDB, and the
comparison below holds that 68 measures that are not NULL were compared.

The estate is also what sends the package's statements. A case holds that each
statement the package keeps as a constant for a warehouse, 137 of them, was
sent while the estate was built, on either back end. A statement a reader
builds when it is asked, such as the allocation the MCP server groups in the
store, is held by the case that reads through it. Three reads the engine makes outside the job are made the
way the engine makes them: the rotation posture, the keys recorded on a table,
and the re-anchoring of retired identities.

With the variables set, one more class reads every view by the columns the
model's view has, and every measure, on both back ends and holds them equal. A
number is compared as a number, a whole one exactly and a fraction to twelve
significant digits, a JSON value whatever the order of its keys, and a
timestamp to the millisecond, which is as far as a warehouse answers one
through the SQL Statement Execution API.
A measure that divides one decimal sum by another the warehouse answers to the
scale of its decimal type, rounded half up, where the model answers a double:
`unallocated_share` of `mv_finops_tbm_posture` is a `DECIMAL(38,9)`, and was
0.006949615 against the model's 0.00694961528915 on 2026-12-20. Two fractions
of a measure, each written with six decimal places or more, the fewest a
warehouse keeps when it narrows a quotient, are compared to the places of the
one written with fewer.
Three columns are left out of the row comparison: `days_since_last_rotation`
and `days_since_last_host_rotation`, which are read from the day of the run,
and `exposure_fact_id`, a hash over the exposure's row with the path of the
staged file it was read from, which each back end stages under a path of its
own.

### The stand-in is corrected towards the warehouse

A statement the warehouse refuses and the stand-in runs is a fault of the
stand-in, unless the statement is the product's, which is then fixed with a
test. So is an answer that differs. Each correction below began as one
statement sent to a warehouse of version 2026.49 on 2026-12-20, and is held by
a case in `tests/test_sql_databricks_dialect.py` and, on both back ends, in
`tests/test_sql_on_both_backends.py`. The stand-in names a refusal as the
warehouse does, and a case on either back end asserts the name.

| Statement | The warehouse | DuckDB alone | The stand-in now |
|---|---|---|---|
| `/` and `DIV` by zero | `DIVIDE_BY_ZERO` | NULL | Refuses by that name; `try_divide` answers NULL on both |
| `%` and `mod` by zero | `REMAINDER_BY_ZERO` | NULL | Refuses by that name |
| `a[n]` past the end or below zero | `INVALID_ARRAY_INDEX` | NULL | Refuses by that name; `get` answers NULL on both |
| `element_at(a, n)` past the end; with 0 | `INVALID_ARRAY_INDEX_IN_ELEMENT_AT`; `INVALID_INDEX_OF_ZERO` | NULL | Refuses by those names; `try_element_at` answers NULL on both |
| A text index on an array, `try_element_at` included | `DATATYPE_MISMATCH.UNEXPECTED_INPUT_TYPE` | Reads the text as a number | Refuses by that name |
| `map(1, 'x')[1]` | `x`; a key not held gives NULL | NULL | Reads a map by its key |
| `CAST('1.5' AS INT)`, and text that is no whole number | `CAST_INVALID_INPUT`; `try_cast` gives NULL. `' 7 '` and `'+7'` are 7; `'1e3'`, `'7.0'`, `''`, `'0x1F'`, `'1_000'` and `'true'` are not numbers | 2 | As the warehouse |
| `CAST(1.5 AS INT)`, `CAST(-1.5 AS INT)`, `CAST(1.7 AS INT)` | 1, -1, 1: a fraction is cut | 2, -2, 2 | Cuts |
| `round(x, 1)` of the double 90.55, `round(x, 2)` of 2.675 and of 1.005 | 90.6, 2.68, 1.01: a double is rounded half away from zero over the digits it is written with | 90.5, 2.67, 1.0: the binary value, which lies under the half | As the warehouse; a decimal or a whole number is rounded by DuckDB, which rounds it as the warehouse does, and keeps its type. Seen on 2026-12-26 in `overall_dq_score` of a source whose six dimensions were 43.3 and five of 100: 90.6 on the warehouse and 90.5 on the stand-in |
| `CAST('2026/11/02' AS DATE)`, `to_date` of it, trailing text | `CAST_INVALID_INPUT`; the `try_` forms give NULL. `'2026'`, `'2026-11'`, `'2026-11-2'` and text with spaces around it are dates; text with a time gives its date | Accepts the slashes | As the warehouse |
| `CAST('2026-11-02T06:00:00+02:00' AS TIMESTAMP)`, `to_timestamp` of it | 04:00:00: the instant, in the session's zone, which is UTC | 06:00:00 | The instant, in UTC |
| A timestamp in a result, `06:00:00.123987` stored | `2026-11-02T06:00:00.123Z`: to the millisecond, what is finer cut off, with a `Z` | `2026-11-02T06:00:00.123987` | As the warehouse. The engine writes the text it reads back into signed evidence, so the digest of an envelope holding a soak differed between the two back ends until the stand-in did |
| `slice(a, 0, 1)`; a negative length | `INVALID_PARAMETER_VALUE.START`; `INVALID_PARAMETER_VALUE.LENGTH`. A length of 0 or a start past the end gives `[]` | `[]` | Refuses by those names |
| A select alias in `WHERE` | `UNRESOLVED_COLUMN.WITH_SUGGESTION`; one in `GROUP BY`, `HAVING`, `ORDER BY` or `QUALIFY`, or used by a later item, is taken | Runs | Refuses by that name |
| `LIMIT :n` or `OFFSET :n`, a parameter being text | `INVALID_LIMIT_LIKE_EXPRESSION.DATA_TYPE`; `LIMIT CAST(:n AS INT)` runs | Runs | The check and the stand-in refuse by that name |
| `MERGE` where two source rows match a target row | `DELTA_MULTIPLE_SOURCE_ROW_MATCHING_TARGET_ROW_IN_MERGE`, unless every `WHEN MATCHED` clause carries a condition and at most one of the rows meets one | Runs | Refuses and takes the same |
| A subquery in `MERGE ... ON` | `DELTA_UNSUPPORTED_SUBQUERY` | Runs | Refuses by that name |
| `REPLACE WHERE` with a row outside the condition | `DELTA_REPLACE_WHERE_MISMATCH` | Has no such statement | Refuses by that name |
| `IDENTIFIER(:name)` whose value is more than a name; a name of four parts | `PARSE_SYNTAX_ERROR`; `IDENTIFIER_TOO_MANY_NAME_PARTS` | (the stand-in wrote the value into the statement) | Takes one to three plain or backticked parts and refuses the rest by those names |
| `SELECT * EXCLUDE`, `[1, 2, 3]`, `INSERT OR REPLACE`, `USING SAMPLE`, `PIVOT t ON`, `$1` | `PARSE_SYNTAX_ERROR` | Runs | The check and the stand-in refuse each |
| `CAST(1 AS HUGEINT)`; `read_csv(...)`; `list(a)` | `UNSUPPORTED_DATATYPE`; `UNRESOLVABLE_TABLE_VALUED_FUNCTION`; `UNRESOLVED_ROUTINE` | Runs | The check and the stand-in refuse each |

Only a refusal the stand-in raised itself, by its exact name, is reported as
one: another error of DuckDB whose text holds a name, a misspelt column in a
statement that divides, is that error.

The check every statement of the package passes through
(`problems` in `tests/test_sql_databricks_dialect.py`) refuses the forms above
that can be seen in the text: the array reads that fail, a text key that looks
like a number, the bare parameter after `LIMIT` and the forms that are
DuckDB's alone.

Passing on the stand-in shows that a statement holds in the cases this record
lists. It does not show that a warehouse runs the statement: the stand-in is
DuckDB under a translation, and a difference nobody has met is not modelled.
What shows that a warehouse runs a statement is a run on a warehouse, which is
what the second back end is for.

Where the stand-in is stricter than a warehouse it stays stricter. These were
seen on 2026-12-20:

- an `INSERT` with a column list before `REPLACE WHERE`, and a `DELETE` or an
  `UPDATE` whose condition holds a subquery inside a subquery. ADR 0015 records
  them as refused by Delta when the canonical statements were written; the
  warehouse now runs them, and the product sends the forms that run on both;
- a fraction stored in a whole-number column by `INSERT`, `UPDATE` or `MERGE`.
  The warehouse cuts it (1.7 is stored as 1, and `round(2.5)` as 3) where
  DuckDB rounds, and the stand-in refuses the statement, since a fraction cut
  on the way into a table is a fault of the statement. Text that is no whole
  number is refused by both as `CAST_INVALID_INPUT`.

### DuckDB stays, and the conditions for retiring it

DuckDB is not removed, and CI runs nothing on a warehouse. The stand-in is to
be retired only by a later record, and only when all of these hold:

1. Every test module that runs SQL on DuckDB or SQLite has its cases on the
   harness, or is recorded as not needing an engine. Today the views, the
   measures, the read side, the API's and the MCP server's reads and the
   refusals are on it; the cases listed below are not.
2. What the unit tests prove by reaching into the stand-in (a statement made
   to fail between two others, a table set to rows directly, the statements
   sent read back) has an equivalent that does not need the stand-in: a
   recording client in front of either back end, and failures injected at the
   client.
3. The warehouse half has passed whole on a test workspace, with no view or
   measure differing from the model's, on the commit that retires the model.
4. The pull-request gate has a workspace to run on: a credential CI may hold,
   a warehouse whose cost is accepted, and a run short enough to gate a merge.
   Without this the SQL tests would leave the gate.
5. A reader of the public repository, who has no workspace, is still left with
   a suite that passes, the SQL tests skipped.

### What still runs on DuckDB or SQLite alone

No statement the package keeps runs on DuckDB alone: the seeded estate sends
each of them on either back end. What does:

- The unit cases of the five tasks that set the stand-in's state, inject a
  failure or read the statements sent (condition 2). Their statements run on
  the warehouse through the live suite and the seeded estate.
- The cases that evaluate one cleansing expression over one row. The harness
  evaluates any of them on both, and a sample does: dog-tags, the CSDM domain
  and class, the entity class and the AI runtime record.
- The SQLite cross-checks, which show an answer on a second engine.
- The Postgres form of the API's and the MCP server's reads, and the one
  statement the package keeps for Lakebase Postgres (ADR 0057). They are sent
  to Lakebase and never to a warehouse, so neither back end runs them:
  `tests/test_api_sql_dialect.py` parses them as Postgres and runs the reads
  on SQLite, and ADR 0057 records what was verified on a live Lakebase. The
  Databricks form of the same reads, and the two key columns ADR 0057 added to
  the quarantine summary and the readiness view, run on both back ends here.
- The doubles of the pipeline runtime; the live suite builds the pipeline from
  the checkout's wheel on the real runtime.
- The two columns read from the day of the run, which the stand-in's tests set
  with a clock.

What the stand-in does not model, each seen on the warehouse on 2026-12-20 and
used by no statement of the package:

- timestamp text that gives an hour and no minute (`'2026-11-02T06'`), which a
  warehouse reads and the stand-in answers with NULL or refuses;
- a year of more than four digits in date or timestamp text;
- a subscript whose key is a text column over an array column: the stand-in
  refuses it when it runs, and the check sees only a key written as a literal;
- `TABLESAMPLE`, which the warehouse takes and no test runs;
- a number inside an array, a map or a struct, which a warehouse writes as
  text in the JSON of a result (`["1","2"]`, `{"k":"1"}`) where the stand-in
  writes a number. No statement of the package answers one over the seeded
  estate, and the case that reads `slice` compares its elements as numbers;
- `pmod`, which the warehouse has and refuses by zero as `REMAINDER_BY_ZERO`:
  DuckDB has no such function, so the stand-in fails a statement that calls it
  with DuckDB's own error, and the check refuses it as a function it does not
  know.

## Consequences

- A view, a measure or a read added to the platform gets a case that runs on
  both back ends, over a row. The seeded estate grows with it.
- A maintainer with a test workspace can run every such case on a warehouse
  with three variables, at the cost of one publication of the estate.
- The stand-in keeps running on every pull request and stays the gate. What a
  run on the warehouse finds is corrected in the stand-in, so the gate learns
  it.
- The stand-in is now stricter than DuckDB in each place the table above
  lists. A test that divided by zero and expected NULL must say `try_divide`,
  and a test that opens DuckDB itself for a statement of the package opens it
  through the stand-in's `connect()`, which carries the casts.
- The retirement of DuckDB is a decision with stated conditions, not something
  a run can drift into.

## Alternatives considered

- **Remove DuckDB now and run the SQL tests on a warehouse only.** The
  pull-request gate would lose every SQL test, since CI has no workspace, and
  the public repository's suite would skip them all. Rejected on 2026-12-20.
- **Leave the live suite as a separate set of tests.** It ran the same tasks
  with assertions of its own, and its estate drifted from what the views need:
  most of them were empty. One body cannot drift from itself.
- **Make the stand-in exactly as lenient as the newest warehouse.** It would
  then pass statements an older runtime refuses.
