# 0085. Keep what ServiceNow holds back

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

The sync deletes by absence. A component its source no longer returns is marked
and deleted seven days later, and an item the source no longer returns leaves the
stored catalogue after the same time. Both take the source's answer for whole.

ServiceNow leaves out of its answer each row the account may not read. The
answer is a success. So taking the right to read an application away from the
integration account deletes the application from Ardoq, with every reference
architects drew to it, while it still runs and is still in ServiceNow.

ServiceNow says so in one place. The header `X-Total-Count` counts the rows of
the query before the access rules apply. ADR 0084 found this on an instance and
held it against the tables of the architecture decisions. On the same instance
an account with the role `cmdb_read` alone is given 44 of 56 services, because
some classes that extend the service class have access rules of their own.

ADR 0056 gave a source a way to say that it could not list a kind. Components of
that kind are neither marked for deletion nor deleted, and each says since when
it was not read.

## Decision

### A short table deletes nothing of what it gives

ServiceNow applies the limit of a page before its access rules. So a page that
is not full lacks rows for one of two reasons: the table ends there, or rows
were held back. The count that comes with the page tells which. A table with one
page that gave fewer rows than its count leaves for it is short. Each page is
judged by its own count, so a row added or deleted while the table is read
stands for none held back.

A table with a page that is not full and has no count, or one that is no number,
is taken for short, since a gateway that drops the header would otherwise bring
the fault back. The source states each resource type its records can have as not
read whole, with the reason. The rule of ADR 0056 does the rest. Records that
were given are updated as they were read, and those of tables that were given
whole are deleted as before.

It has no flag. No operator wants a record deleted that the source still holds.

### Of a row whose class is unknown, what it cannot be

A table of a configuration item class also answers with the rows of the classes
that extend it. When it is short, nothing says of which class the missing row
is. The source states the types it cannot be: those of tables of another kind,
those it makes itself, and those of class tables that were given whole. The sync
takes every other type for not read that the tree, its last copy or the source's
own components in Ardoq have. Where that copy cannot be read, it deletes nothing
of the source in that run. A type that Ardoq alone still names is kept in the
run's state, so the next run holds it too and the summary says so.

### The stored catalogue asks the same question

An item whose type the read may lack records of is not missing. It stays without
a mark and is no part of the drop the deletion breaker is held against, so a
table held back does not stop the update of what was given. Its seven days start
at the first read that lacks it and gave its type whole, as a component's do.
Until now it left the catalogue while its component stayed. This holds for every
source that states a kind it could not list. A read of nothing at all trips the
breaker as before.

A source that reads several roots can lack a type under one of them alone. The
catalogue does not know an item's root, so such an item is not deleted either,
but it counts once in the drop the breaker is held against.

### What hangs on a kept record stays too

A record that is not in the tree takes no part in what the run works out from
the tree, and what the run no longer works out is removed. So the records the
run keeps of the last copy, of any source, still count in three places. The
software one gives a resource and its look-up of threat intelligence are worked
out with it. Its links to another workspace, by Discovery or by dog-tag, are
left alone: no link is stated for it, since the name it had may be another
component's by now, and no link of that kind to that workspace is deleted while
it is kept. While rows of installed software or of findings are held back, or
the source itself is held back by a breaker, no threat intelligence is removed
on the word of that read.

No resource is said to be missing from the CMDB while configuration items are
held back, since one of those may be its record. Such a resource keeps the
status it has.

### A long table is counted twice

The tables with a row for each install, subscription, vulnerable item or task
were read without a count (ADR 0032). They are now counted with their first page
and again at a page that is not full, which for a table given whole is its last.
Once one is known to be short, only the end is still counted. A page of hidden
rows alone used to be taken for the end of the table; the read now goes past it.

### Nothing ends it but a whole read

There is no age limit. Rows hidden for good keep the components of their table's
types until the rows are shared, and each run says which table is short, by how
many rows at least, and which kinds are kept for it.

## Consequences

- Narrowing what the account may read no longer deletes anything.
- A record deleted in ServiceNow stays in Ardoq for as long as another record of
  its table is hidden. The runbook says how to find and share the rows.
- Field values and references are written as they were read. A count or a status
  made from the rows of a short table, such as a server's vulnerability status,
  covers the rows that were given. The log names the table.
- A stale link of a kept record's kind stays for as long as the record is kept.
- An instance behind a gateway that drops the count deletes nothing until the
  header is let through. The log says so for each table.
- With the last copy lost, a kept record is not in the curated data and its
  links are not held, though its component stays.
- A long table read whole costs one request more, and up to one for each page
  before rows are first found missing.
- A rule that filters rows before the query runs takes them out of the count as
  well, as an instance showed on 2026-12-28. Such rows cannot be told from
  deleted ones.
- A software model bound to a product that is hidden is shown as a product of
  its own until the product is seen again.
- With no row held back, the requests to Ardoq are the same, byte for byte.

## Alternatives considered

- **Fail the source when a table is short.** One hidden row would stop every
  update of the main source.
- **Put the missing records back from the last copy.** Which records are hidden
  is not known, so a deleted one would come back with them.
- **Keep the class of the table alone.** The last record of a class that extends
  it would be deleted though the count shows that a row is missing.
- **Keep everything of the source when any table is short.** Applications and
  products are read from tables of their own, and can still be told to be gone.
- **Count each class with a request of its own.** One request for each class of
  the estate, and a class nobody knows of is not asked for.
