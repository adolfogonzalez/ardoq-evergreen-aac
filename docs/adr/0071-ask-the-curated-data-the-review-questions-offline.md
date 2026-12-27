# 0071. Ask the curated data the four review questions, offline, and list what it cannot answer

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

An architecture review of an application asks four things: what it is made
of, in which technologies and versions; where it runs and what of it is
exposed to the internet; what sends it data, what it sends out, how, and
whether any of it is sensitive; and what is affected if it goes down.

The platform reads the sources that hold those answers and builds a curated
model of them (ADR 0015). Nothing said how many of the answers the curated
model holds. Each source is tested alone, and the pipeline is tested end to
end for its mechanics (`tests/test_integration_pipeline.py`,
`tests/test_integration_canonical_pipeline.py`), but no test starts from a
reviewer's question and ends at a row.

The Architecture Review Board's Genie space (ADR 0019) could not ask the
first, the second or the fourth question at all: it did not read the view of
current relationships. The product owners' space did.

## Decision

1. **One command asks the four questions of the curated data, offline.**
   `python tests/offline_review.py` needs no network and no credentials. It
   reads the example architecture of the Payments Platform
   (`examples/calm-architecture`, application key `APM00042`) and a small
   invented estate that matches it, for ServiceNow, Azure, Collibra, GitHub
   and a Kubernetes cluster (`tests/data/review_records/`). It runs the sync
   once through its own constructor, with the connectors the sync runs, the
   Ardoq client the sync uses and the canonical model's five tasks. Ardoq is
   the stand-in of `tests/_fake_ardoq.py` and the SQL warehouse is the DuckDB
   model of `tests/_fakewarehouse.py`.
2. **What is expected is a file a person reads.**
   `tests/data/review_expected.json` lists, under each question, the facts a
   reviewer needs, one fact on a line, in a sentence. A fact names what the
   Gold views must hold for it: a relationship between two entities by their
   names, an entity with given values and the source each came from, or a row
   of a Gold view that holds given values. A row the data holds today names
   its view, so the same values in another view do not stand in for it; a
   row no view holds yet names none. Where two entities share a name, a
   relationship says which by its entity type; without the type the fact is
   reported as ambiguous and is never matched to whichever came first.
3. **A fact is answered, partly answered or missing.** Answered when
   everything it names is found, partly when some of it is, missing when none
   is.
4. **A fact that is not answered today is a known gap, on its own line.** The
   line says `today` (partly or missing) and `gap`, the reason. The command
   passes when every fact has the status its line gives it. It fails when an
   answered fact is lost. It also fails when a known gap has closed and its
   line still lists it, so the list never claims a gap the data no longer
   has. A change that closes a gap edits that fact's one line.
   A partly answered fact is held thing by thing, not by its status: its
   line marks each thing that is not found today (`"today": "missing"` on
   that thing), and every other thing it names is held. A held thing that
   is lost fails though the fact is still partly answered, and a marked
   thing that is found fails until its mark is dropped.
5. **The records are invented.** They name no real system, person or
   account and hold no credential. Host names are under `example.com`.
   What a connector reads by its real name stays as it is: Azure resource
   types, and the Kubernetes label keys a flavour and a region are told by
   (`kubernetes.azure.com/cluster`, `topology.kubernetes.io/region`). They join as real records do: by the
   application key each carries where its source keeps one, and by the
   resource IDs the architecture binds its elements to.
6. **The output says Ardoq was a stand-in.** The stand-in encodes what the
   platform assumes of Ardoq and confirms none of it. The answers are proven
   on the curated data alone.
7. **What the engine sent is recorded.**
   `tests/data/review_ardoq_requests.json` holds every request the stand-in
   was sent, as the method, the address and a digest of the body's bytes. It
   was written before anything else of this change was made, and
   `tests/test_offline_review.py` compares each run with it. A change that is
   not meant to alter what Ardoq is sent must leave it as it is.
8. **The board's Genie space reads the current relationships.**
   `vw_fact_entity_relationships_current` joins the board's space, with the
   join of each of its ends to the entity view, the grant, three sample
   questions and one instruction: a `relationship_type` of `CONNECTS`, in any
   letter case, means connected, nature not recorded, and is never reported
   as a data flow, a dependency or a deployment. The spaces of the other
   three personas are not changed.
9. **None of it is a production path.** The command, the records and the
   comparison are in `tests/`. Nothing under `src/ardoq_sync/` reads them.

## Consequences

- A reader sees in one screen what a review can be answered with today. On
  the day of this record: 17 facts answered, 2 partly and 9 missing of 28.
  The gaps are named: the versions of declared technologies, of libraries and
  of running images; that a container is deployed in a resource, kept only as
  a plain connection; the cluster a Kubernetes source reports as the cloud
  resource it is; what is reachable from the internet; the protocol of a
  declared flow; what Collibra relates, because its relations are matched by
  a type name its documented API does not return; and declared recovery
  objectives.
- A later change that makes the curated data answer one of them changes one
  line of the expected file, and the test holds the answer from then on.
- The run is about ten seconds the first time in a process and two after it.
  The test module makes it once.
- The Collibra records carry the relation as Collibra's documentation gives
  it, with the type's ID and no name. That shape was read from the
  documentation and not confirmed against a Collibra instance.
- The recorded requests were made on macOS with Python 3.12. They hold no
  path and no time of the run, and the same bytes were sent with another hash
  seed and a clock moved by 500 days. Linux and the later Python versions are
  held to them by the CI runs of each pull request.
- The board's space holds one data source and about 300 characters of
  instruction more, within Genie's limits of 30 sources and 2,000
  characters. Terraform grants the board's groups `SELECT` on the view
  (ADR 0021); they were not exposure readers and are not made so.
- The column comment of `relationship_type` is not changed. It is shared
  with the table and with the product owners' space, which this record
  leaves as it was.

## Alternatives considered

- **A separate file of known gaps.** A fact and its gap would be two lines
  in two files, and closing a gap would edit both. Rejected for the one line.
- **Pass on any gap, fail only on a loss.** The list would keep gaps the
  data has closed, and the next loss of that answer would pass. Rejected.
- **Expected SQL per fact.** Exact, but nobody outside the team reads it, and
  a fact no view holds yet has no query to write. The three forms name what
  must be found and leave the view open where there is none.
- **Mocked connectors.** Faster to write and proof of nothing: the question
  is what the real readers and the real SQL make of a record.
- **A command under `src/`.** It would ship a test's doubles with the
  package. Rejected.
- **Tell every space what `CONNECTS` means.** It is true for all of them,
  but it changes three spaces nobody asked to change. Left for a decision of
  its own.

## Notes

- **2026-12-26.** ADR 0073 matches a Collibra relation by the ID of its
  type. Three of the gaps named above are closed by it: which system holds
  the table, the recorded flow and what is downstream. The review answers 20
  facts, 2 partly and 6 missing of 28, and the recorded requests hold what
  the Collibra batch gained. The requests as they were on the day of this
  record are kept in
  `tests/data/review_ardoq_requests_before_collibra_relations.json`.
- **2026-12-26.** ADR 0074 reads what an architecture file declares a
  relationship to carry. The gap of the protocols of the declared flow is
  closed by it: the review answers 21 facts, 2 partly and 5 missing of 28,
  with seven known gaps. The recorded requests are unchanged.
- **2026-12-26.** ADR 0075 publishes how an application is built. The gaps
  of the declared version of the database and of the images the cluster runs
  are closed by it, the names of the libraries are answered and their
  versions stay a gap, and the interfaces of the gateway and the API are a
  new fact. The Azure database of the records reports another version than
  the one declared, and the review asserts both rows say so. The review
  answers 26 facts, 2 partly and 3 missing of 31, with five known gaps. The
  recorded requests are unchanged, with the records as they are and as they
  were.
- **2026-12-26.** ADR 0076 reads where an application runs and what is
  exposed into views. The gap of "deployed in" is closed by it, and the
  ingress's host is answered: the review answers 27 facts, 2 partly and 2
  missing of 31, with four known gaps. The cluster's cloud resource and the
  public address stay gaps of this run, which reads neither; a second run
  with the two readings on holds both. The recorded requests are unchanged.
- **2026-12-26.** ADR 0077 reads what a failure reaches and what the data
  answers of a review into views. The gap of the recovery objectives is closed
  by it, and three facts are added to the fourth question: what is affected at
  one and at two steps, what is possibly affected, and which areas are
  answered. The review answers 31 facts, 2 partly and 1 missing of 34, with
  three known gaps. The fact of the cluster's cloud resource is looked for in
  the view it names. The recorded requests are unchanged.
