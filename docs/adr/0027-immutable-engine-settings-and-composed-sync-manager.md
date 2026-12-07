# 0027. Pass the sync engine its settings as one immutable value and compose the sync manager

- **Status:** Accepted
- **Date:** 2026-12-01

## Context

Two things made the engine harder to change safely than it needed to be.

- **Settings were mutable class attributes.** `Config.load()` assigned about a
  hundred attributes on the `Config` class, and every part of the engine read
  them from there. A reader could not tell which settings a class depended on,
  two runs with different settings could not share a process, a dictionary read
  from `Config` could be changed in place by anything that held it, and each
  test that set a value had to copy and restore the whole class.
- **`SyncManager` was one class in three files.** It inherited from `TreeSync`,
  which inherited from `RunHandoff`, and the methods of each reached into
  private attributes that only the subclass's constructor set. The split kept
  each module under the size limit and nothing else: no part could be read or
  tested without the other two.

## Decision

- **`EngineSettings`** (`src/ardoq_sync/engine_settings.py`) is a frozen
  dataclass holding every setting of one run. `EngineSettings.from_sources`
  reads and validates them all and returns the value, or raises before any
  value exists. Its mappings are read-only views and its lists are tuples, at
  every depth, and `repr` leaves out every credential. The names, defaults and
  parsers of the settings are in `src/ardoq_sync/setting_parsers.py`.
- **Settings are passed in.** `main.py` loads the settings once per run, and
  once per cycle of `--continuous`, and passes them to `SyncManager`,
  `ArdoqMultiClient`, `MigrationManager`, the publisher factories and
  `discover_connectors`. Those pass them on: to `ArdoqClient`,
  `ArdoqModelMapper`, `ThreatEngine`, `CrossWorkspaceLinkReconciler`, the
  threat-intelligence enricher and each connector's `create` and constructor.
  `BackupManager` reads no setting; it is given an `ArdoqClient` that was built
  with them.
- **`Config` is a facade.** It holds no setting. `Config.<NAME>` reads the
  `EngineSettings` in force, and assigning one puts a new value in force with
  that setting changed. `Config.load()` builds a value and binds it for every
  thread; `Config.use(settings)` puts one in force for the calling context
  until its block ends. An object built without settings reads the ones in
  force each time it needs one, which is what the existing tests rely on. No
  module of the package other than `config.py` reads a setting from `Config`;
  a test fails if one does.
- **`SyncManager` is composed.** It inherits from nothing. It owns a
  `SyncRunState` and two collaborators that are given it: `TreeSyncRunner`
  builds, enriches and pushes the model trees and joins them, and
  `SyncHandoffPublisher` publishes and stages what the run produced. The
  manager's public attributes and methods, its audit events and its logger
  name are unchanged.
- **Sessions take no credentials from the machine.** A `BoundedSession` no
  longer lets a `~/.netrc` entry replace an `Authorization` header, and the
  tests that talk to a loopback server ignore the machine's proxy settings.

## Consequences

- Two `EngineSettings` values can drive two managers, clients or mappers in one
  process; `tests/test_engine_settings.py` holds that without touching `Config`.
- A list or dictionary read from the settings cannot be changed in place. Code
  that built on one now builds a copy; the canonical model's settings take
  plain copies of the two canonical registries.
- `main.py` still calls `Config.load()`, which binds the settings it returns.
  That binding is a fallback for code that is not handed settings, not the path
  a run takes; removing it would need every test that builds an object without
  settings to pass them.
- A connector's `create` takes `settings` as an optional third parameter. A
  connector written outside this repository to the old two-parameter signature
  must add it.
- The command line's parser moved to `src/ardoq_sync/cli_arguments.py` to keep
  `main.py` under the size limit, which `tests/test_source_hygiene.py` now
  checks for every module.

## Notes

- **2026-12-02.** `Config` refuses an assignment whose value is not the
  setting's type, with a `TypeError` that names the setting and the type and
  never the value. `None` is accepted for any setting and means unset, as tests
  that clear a setting rely on. A run's failures are recorded through two
  methods of `SyncRunState` that take its lock, where callers took it
  themselves.
- **2026-12-02 (second note).** Coverage must stay at or above 90%. CI installs
  the built wheel into virtual environments of its own, with and without the
  `api` extra, and runs the console scripts from outside the checkout;
  `ardoq-sync-api` reads its arguments before its settings so that it can be
  run there. `tests/test_governance_parity.py` and
  `tests/test_bootstrap_outputs.py` hold the README's layout table, the
  console-script entry points and the Terraform variables to the code.
