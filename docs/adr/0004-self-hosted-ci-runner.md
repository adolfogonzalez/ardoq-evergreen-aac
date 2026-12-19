# 0004. Run CI on a self-hosted macOS runner

- **Status:** Accepted
- **Date:** 2026-10-05

## Context

GitHub-hosted runners repeatedly failed to pick up jobs during a GitHub Actions
incident, blocking merges. The repository is private and has one maintainer.

## Decision

Run CI on a self-hosted Apple Silicon runner, selected by the `ardoq-sync`
label. Self-hosted jobs use Homebrew Python in a per-job virtualenv because
`actions/setup-python` macOS builds only install under `/Users/runner`.

## Consequences

- CI depends on the maintainer's machine being on and the runner service running.
- Tests run on macOS, while production may run on Linux.
- Self-hosted runners must never serve a public repository.
- Switching back needs only `runs-on: ubuntu-latest`; the workflow selects
  `setup-python` automatically on GitHub-hosted runners.

## Note, 2026-11-23

Amended by ADR 0025: pull requests run on ephemeral GitHub-hosted runners, so the
self-hosted runner never runs unmerged code; it still runs pushes to `main` and
manual runs.

## Note, 2026-12-07

With the repository published publicly under Apache-2.0, all CI jobs (`push`,
`pull_request` and `workflow_dispatch`) run exclusively on ephemeral
GitHub-hosted `ubuntu-latest` runners, enforcing the rule above that a
self-hosted runner never serves a public repository.

## Note, 2026-12-19

No job uses the self-hosted runner any more: see the note of this date in
ADR 0025.
