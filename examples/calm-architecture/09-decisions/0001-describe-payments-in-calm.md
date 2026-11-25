---
status: accepted
date: 2026-12-03
elements: [payments-platform]
---

# Describe the payments platform in FINOS CALM

## Context and Problem Statement

The payments team models its architecture in FINOS CALM, which the bank's
other teams and tools read. The platform's governance data (owners, runtime
bindings, technologies, risks and the reference pattern it implements) has to
reach Ardoq without leaving plain CALM.

## Decision Outcome

Chosen option: keep the architecture in plain CALM 1.3 under `architectures/`
and carry the governance data in `ardoq-sync/*` decorators under `decorators/`.
