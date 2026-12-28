# 0084. Show the decisions that govern an application, and never what they say

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

An architecture decision is written, versioned and approved in ServiceNow
Enterprise Architecture and related there to what it is about. A design
repository holds decisions too, as files beside the design. A
reviewer of an application saw neither. The files were read and checked and
shown nowhere, and ServiceNow's artifacts were not read.

Three things make a wrong answer easy:

- ServiceNow keeps decisions, diagrams, standards and reference models in one
  table. What marks a decision depends on the release and on the instance, and
  an instance answers a query on a column it does not have with every row.
- An artifact has many versions. The newest is often a draft, and the approved
  one is what holds.
- An application without a decision looks the same as one whose decisions
  nobody read.

## Decision

### Read, and never say what a decision says

Behind `feature.servicenow_architecture_decisions.enabled`, off by default, the
ServiceNow source reads the artifacts, their versions and their related
entities with GET requests. It asks for the title, the owner, the states, the
version numbers, the category and the relations. It never asks for a document,
an attachment, a note, a comment or a description. ServiceNow stays the only
place where a decision is written or approved, and each decision carries the
address that opens it there.

### What marks a decision is a setting, held against every row

`SERVICENOW_DECISION_MARKER` names a column of the artifact or of the version
and its value. Without it nothing is read. The marker is in no query, since an
instance answers one on a column it does not have with every row: the column is
asked for and the reader holds each row against the marker. A row without the
column is no decision. Where no row has it, or no artifact the value, the setting
is wrong or no longer right, and the decisions are `Not read`: whoever set the
marker had seen a decision that carries it, and a renamed category must not read
as "there are none" and take every decision out of Ardoq. The marker cannot be a
column that holds what a decision says, such as a description or a note.

### The approved version, and a newer one beside it

The version shown is the one the artifact names as approved. Where a later one
exists its number and state stand beside it. Without an approved version the
newest is shown with its own state. A version the instance did not return is
`Not reported`, never approved. Where versions were held back from the account
and the artifact names none, no version is picked: the one held back can have
taken the place of the one that was given.

### A tie to what was read, and a list of what was not

A thing a decision is related to, that the run read, is a `GOVERNS`
relationship. One it did not read is counted and listed on the decision by its
table and ID, and by no name, since a name can be a server's.

### In Ardoq: one type and one reference

A decision is a component of the type Architecture Decision in the ServiceNow
workspace, with a `Governs` reference to each application, capability and
technology product. Nothing else it governs gets a reference there. The
reference type is the source's own, as ADR 0064 has it: a reference a whole read
no longer states is removed, and one a person drew stays.

### The decisions of a design are curated data only

They are staged beside the architecture source's tree, as findings are (ADR
0079), and are not sent to Ardoq. A decision of a design and one of ServiceNow
are never joined: only a title could join them.

### Three ties to an application, in words

A decision governs the application, a part of it, or a thing the data relates to
it one step away that is no application itself. The view says which. A decision
tied to no application is a row that says so.

### None is not the same as not read

Each application carries whether ServiceNow's decisions were read. The review
coverage has the area `decisions` and says `None found` only where they were.
ServiceNow leaves out the rows an account may not see, so a table that answers no
row at all is `Not read` as well.

It leaves out single rows too: who may read a decision is set on the decision.
Its count of the rows takes them in, so the reader compares the two. Where rows
were held back, the decisions that were given are shown, and the rest of the
question is `Not read`: no application is said to have none, and no decision and
no reference is removed from Ardoq. One diagram held back has this effect as
well, since nothing says that it is a diagram. Where a version was held back, a
decision that names no approved version, or one that was not given, has no
standing the run can tell: the views say `Not reported`, and Ardoq keeps the one
it holds.

## Consequences

- A reviewer reads the decisions of an application in its review pack, without
  an Ardoq tenant. The pack has two sections more, 41 in all, and is built
  with at most 70 statements, 45 for a caller without `intel.read` (ADR 0078
  says 68 and 43 of the 39 before them).
- Until an operator finds how their instance marks a decision, every review says
  that ServiceNow's decisions were not read. That is the intent.
- A failure travels along `GOVERNS` in neither direction, so the walk of what is
  affected (ADR 0077) is as it was.
- The owner of a decision is masked outside production (ADR 0061). Its title,
  states and versions are readable, so that testers can work with them, with an
  address or a host name inside a title, a category or a version masked. The path
  of a design's decision file is shown as it is written.
- An instance in which no artifact carries the marker is never said to have no
  decision, even where that is so.
- The marker of the company's own instance, the address of the Enterprise
  Architecture Workspace, and the type in an Ardoq tenant were not verified.

## Alternatives considered

- **Take a value nothing carries for "none".** It is right on the day before the
  first decision is written and wrong on every day after a category is renamed.
- **Take a category for the marker by default.** On an instance that names it
  otherwise the data would say that no decision exists.
- **Every version as a record.** It would show drafts and rejected versions as
  decisions beside the one that holds.
- **A `Connects` reference.** It says nothing of what the link means, and could
  not be removed without touching other links.
- **Copy the text into Ardoq.** It would make a second place to read, and soon to
  edit, what is approved in one.
- **Send the decisions of a design to Ardoq.** They are drafts beside a design as
  often as decisions, and they are read where they are written.
