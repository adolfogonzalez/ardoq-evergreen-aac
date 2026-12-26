# 0072. Let a deployment publish to no Ardoq environment

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

The platform reads an estate from its sources, pushes a model of it to Ardoq
and publishes what it read to Unity Catalog, where the canonical model
curates it (ADR 0015). Every run needed an Ardoq tenant: the settings refused
to load without an Ardoq address and token, and the sync built its Ardoq
client before it read a source.

The curated data answers questions on its own. The offline review (ADR 0071)
asks it the four architecture review questions with Ardoq stood in for, and
every answer it gives comes from the Gold views. An organisation that has its
sources and Databricks, and no Ardoq tenant yet, could use those views today
and could not run the platform to build them.

Running against a tenant that does not exist is not a state the code could
be left to fall into. Each push records what it did: the names it gave, the
components it found, the time of the last push, the environments that
drifted. A run that recorded any of that without a push would leave a sync
state that says Ardoq holds what it does not, and the first real push would
believe it.

## Decision

1. **One deployment setting names the publishing target.** `PUBLISH_TARGET`
   is `ardoq` or `none`. It is `ardoq` unless it is set, and then nothing of
   the platform changes: every request sent to Ardoq is the one sent before
   the setting existed, which `tests/test_offline_review.py` holds byte for
   byte against `tests/data/review_ardoq_requests.json`. It is a setting of
   the deployment, read with the other settings, and not a feature flag: a
   flag is read during a run and can change between two runs.
2. **The target is never a fallback.** It is read once, when the settings
   are loaded. A value that is neither word stops the start. A missing Ardoq
   address, token, default workspace or component type stops the start of a
   deployment whose target is `ardoq`, as before. No failed push, missing
   credential or unreachable tenant changes the target.
3. **With `none`, no Ardoq environment exists.** The settings read no Ardoq
   address, token or organisation label, so the process holds none. The sync
   builds no Ardoq client: there is no object through which a request could
   be sent, and asking the run for its client raises `PublishingOffError`.
4. **The run branches before the push; nothing stands in for Ardoq.** Each
   source is read, its tree is built and stamped by the steps that run
   before a push, written to Bronze, handed to the read model and staged
   for the canonical model. The aligner, the push, the flat catalogues'
   buffers, the links between workspaces, the masking of an environment and
   the readiness audit are not run. Nothing is recorded as pushed: no push
   time, no pushed name, no pending buffer, no drifted environment.
5. **Every record a run writes of itself says Ardoq was not updated.** Every
   audit event written while a sync or a threat-intelligence enrichment runs,
   `run.failure` included, carries `publish_target` `none`: the run binds it
   once (`AuditLogger.bound`), so an event added later carries it too. Every
   evidence envelope the sync signs carries `publishTarget` and the sentence
   "Ardoq was not updated: this deployment publishes to no Ardoq
   environment". The log says it at the start and at the end of a run. A
   run of the `ardoq` target writes none of these. Evidence the canonical
   job and the drift command sign is outside this rule under both targets:
   neither ever updated Ardoq.
6. **Every protection that does not need Ardoq holds.** A failed or partial
   read stages nothing for its source. The catalogue deletion breaker (more
   than 20% of a source's items missing at once) and the seven-day grace
   period run as they do. A tree is held to the same share against the
   sync's own record of it, the last Bronze copy
   (`src/ardoq_sync/sync/unpublished_trees.py`), because the aligner, which
   holds a tree to it where Ardoq is the target, compares with Ardoq. What
   it holds back is named in the sync state where the aligner names its own,
   and `--operation accept_orphans` is the operator's answer in both. A read
   that returns nothing empties a source only when the last copy holds
   nothing that is not found gone or accepted: a record of a kind that could
   not be listed, or one not read since an earlier run, is held, where "the
   breaker did not trip" would have let it go. A last copy that is there and
   cannot be read, or holds something other than a list of records, is
   never taken for a first run: the source is written nothing, the run
   audits `tree.last_copy.unreadable` and names it in the sync state on every
   run, and `--operation accept_orphans` sets the copy aside under another
   name so that the next read is the first.
   Masking follows what the deployment declares: with no environment to be
   masked, the masking settings of the read model are the declaration, and
   a deployment with environment masking switched on and no masked read
   model is refused. Evidence is signed as before.
7. **A source that needs a workspace only to push is still read.** A
   workspace setting that is not set reads as a name of the deployment's
   own, `unpublished` or `unpublished-<source>`. It is the address of
   nothing and keys the records of the run.
8. **The two targets never share a sync state.** A run with no target marks
   the state it starts (`publish_target: none`) before it writes anything
   else. Each target refuses the state of the other, before it reads a
   source or sends a request. `--adopt-publish-target <target>` starts the
   state over for the target the setting now names: it empties the state
   and the catalogues and keeps only the record of the archives made, so a
   deployment that moves to Ardoq pushes everything on its first run
   (Runbook 36). It does so for a state the other target wrote and for one
   that records nothing, whose catalogues may be what the other target
   left; a state in which the target now set has recorded something is left
   as it is, because the command is no way to reset a deployment in use.
   Every command that reads or changes the state for Ardoq (backup, restore,
   purge, deletion, archive, the migrations, the readiness check) checks
   whose state it is before it builds a client, and a reset of the state
   keeps the mark: the store knows no setting, so a reset that dropped the
   mark would hand the next Ardoq run the orphan marks of a deployment that
   published nowhere. The check and the kept mark are both there because
   each covers what the other cannot: the check stops a command of today,
   the mark a caller added later.
9. **What is done in Ardoq is refused, with the reason.** The command line
   refuses a readiness check, a workspace backup, restore, purge, deletion
   and archive, the migration wizard and the IriusRisk library migration and
   archive, before a client is built. A scheduled cycle makes no backup,
   says so, and runs the sync. The API answers 409 `ardoq-publishing-off`
   for the same operations and for the readiness result, and creates no job.
   The MCP readiness tool answers with the same reason.
10. **The trust boundary stands.** The API and the MCP server are told the
    target by a setting of their own, `ARDOQ_API_PUBLISH_TARGET`, which
    Terraform sets from `publish_target`. They hold no engine setting, no
    Ardoq token and build no secrets manager. The words and the rules are in
    `src/ardoq_sync/publish_target.py`, which imports nothing of the engine.
    Two settings can be set differently. The bootstrap writes both on every
    run, `ardoq` where the parameter file names no target, so neither keeps
    an old word. Where the sync publishes nowhere and is handed, by the
    API, an operation done in Ardoq, it refuses, says the two differ and
    audits `sync.publish_target.disagreement`. The other way round the sync
    cannot know: the API's 409 names its own setting as the reason, the API
    warns at its start, and `--verify-secrets` prints the sync's target for
    the operator to compare (Runbook 36).

## Consequences

- A deployment with `PUBLISH_TARGET` `none` builds the same curated rows as
  one that publishes, from the same records: the offline review compares
  every Gold view of the two runs and finds them equal apart from the
  identifiers and times of the run, and gives the same answers.
- The proof is offline. The Ardoq of the tests is a stand-in, and no
  deployment with no target has run against a Databricks workspace.
- A deployment that moves to Ardoq starts with an empty state, so its first
  run is a full push. That is the price of never recording a push that did
  not happen.
- The tree breaker of a deployment with no target counts the nodes of the
  last Bronze copy, where the aligner counts the components a source owns
  in Ardoq. The share is the same; the two counts can differ by what
  architects changed in Ardoq by hand.
- Evidence the canonical job and the drift command write (data quality,
  rotation, drift) says nothing of Ardoq in either mode: neither ever
  updated it.
- A sync state file deleted by hand leaves the catalogues behind, and the
  next run with no target then finds no item new. `--adopt-publish-target`,
  run before that next run, starts a state that records nothing over with
  its catalogues, and is the supported way to start over.
- A deployment that goes from Ardoq to no target and back starts over twice.
  The second state knows nothing of the first: buffered catalogue deletions
  and orphan marks are forgotten. Tree components a source dropped in
  between are found again as orphans by the aligner; catalogue items it
  dropped stay in Ardoq until an operator removes them (Runbook 36).
- `AuditLogger.bound` is class-wide: what a run binds is carried by every
  audit logger of the process. That is safe because the engine runs one
  sync at a time; a process that ran two at once would need a binding of
  its own for each.
- A copy set aside is never written over: the file is created exclusively
  under a name that is not taken, a counter added where two are set aside
  in one second.
- An unreadable last copy stops one source until an operator answers. That
  is chosen over reading it as a first run, which would write whatever the
  source returned with nothing to hold it to. A copy that holds a record
  with no id is unreadable too: nothing could name such a record as missing
  or accept it as gone.
- The bootstrap takes `ardoq.publishTarget`. With `none` it asks for no
  environment and refuses one that is given; the default workspace and the
  component type are optional.

## Alternatives considered

- **A null Ardoq target: an object with the client's methods that does
  nothing.** The run would stay one path. Rejected. The aligner would read
  the null target's empty answers as an empty workspace and report every
  push as made; the run would then record pushed names, orphan marks,
  trusted copies, a push time and link reconciliations for pushes that
  never happened, which is the state this record exists to prevent. The
  `ArdoqTarget` protocol the aligner uses covers ten of about fifty client
  methods, so the rest would need a second stand-in, and a method added
  later would be silently unanswered. A branch that is missed with no
  client raises; a method that is missed on a null client lies.
- **A feature flag.** Read at run time, it could differ between two runs of
  one deployment, and the second would continue the first one's state.
  Rejected for a setting read at the start.
- **Fall back to no target when Ardoq does not answer.** A production
  outage would silently stop delivery and say so only in a log. Rejected:
  a PROD failure stops delivery, as before.
- **One sync state for both targets, with what was pushed marked.** Every
  reader of the state would have to tell the two apart, for good. Rejected
  for two states and one command to move between them.
