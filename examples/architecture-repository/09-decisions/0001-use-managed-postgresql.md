---
status: accepted
date: 2026-09-14
elements: [customer-database, azure-postgres-flexible]
---

# Use managed PostgreSQL for customer data

## Context and Problem Statement

Customer and order records need a relational store with point-in-time restore.

## Decision Outcome

Chosen option: Azure Database for PostgreSQL Flexible Server, zone-redundant,
because it meets the Tier 1 RPO without self-managed replication.
