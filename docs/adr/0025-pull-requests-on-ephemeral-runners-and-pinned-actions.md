# 0025. Run pull requests on ephemeral GitHub-hosted runners, pin every action to a commit, and fail on an exploited exposure

- **Status:** Accepted
- **Date:** 2026-11-23

## Context

ADR 0004 moved every CI job to the maintainer's self-hosted Mac runner. A review
found three problems with what followed from it:

- A pull request runs code that has not been merged. On a persistent
  self-hosted runner that code runs on the maintainer's machine, where it can
  leave a process, a file or a modified tool behind for the next job, including
  the next push to `main`.
- `actions/checkout`, `actions/setup-python` and `hashicorp/setup-terraform`
  were referenced by moving tags (`@v7`, `@v4`), so a re-pointed tag would run
  new code on that machine without a change in this repository.
- The threat-intel exposure check reported exploited vulnerabilities but never
  failed the build, so a manifest naming one could merge.

## Decision

- Pull requests run on `ubuntu-latest`, an ephemeral GitHub-hosted runner that
  is discarded after the job. Pushes to `main` and manual runs keep the
  self-hosted runner of ADR 0004. The `test` and `terraform` jobs both choose
  the runner with one expression on `github.event_name`.
- Every action is pinned to a full commit SHA, with its version tag in a
  comment, and is updated by changing the SHA.
- The exposure check runs with `--fail-on exploited`, as the example check
  already did, so an exploited vulnerability in a manifest fails the build.

This amends ADR 0004: the self-hosted runner no longer runs pull-request code.

## Consequences

- Pull requests no longer queue behind the maintainer's machine, but they test
  on Linux, while pushes to `main` test on macOS; a platform difference shows up
  on whichever runs it.
- No pull request can reach the self-hosted machine, so it can stay registered
  for a private repository without running unreviewed code.
- Updating an action is a reviewed change to a SHA, not a silent tag move.
- A manifest that names an exploited vulnerability cannot merge while the
  snapshot says so; fixing the component or its declared technology clears it.

## Note, 2026-12-07

Extended to `push` and `workflow_dispatch` when publishing the repository
publicly: both `test` and `terraform` jobs in `.github/workflows/ci.yml` now
target `ubuntu-latest` directly.

## Note, 2026-12-19

Every run of CI, of a pull request, of `main` or started by hand, is on
`ubuntu-latest`; no job selects a self-hosted runner. A run on `main` used to
take the whole suite on one machine; it is now split across four runners as a
pull request's is, so every run has the same shape. The trade is hosted runner
minutes for each merge against a maintainer's machine that no longer runs CI
beside its own work.
