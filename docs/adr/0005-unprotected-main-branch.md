# 0005. Accept an unprotected main branch

- **Status:** Accepted
- **Date:** 2026-10-05

## Context

"Architecture as Code" recommends protected branches with mandatory review.
GitHub only offers branch protection on private repositories with a paid plan,
and the maintainer has decided not to pay for one.

## Decision

Leave `main` unprotected. Work still goes through pull requests with passing CI
by convention, as described in CONTRIBUTING.md.

## Consequences

- Nothing technically prevents a direct push to `main` or a merge with failing
  checks; this is a known gap in the control mapping matrix.
- Revisit if the repository becomes public, gains contributors, or the plan
  changes.
