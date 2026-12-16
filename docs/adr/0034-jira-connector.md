# 0034. Read Jira projects and epics as work on the estate, tied to an application by a label

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Ardoq shows what the estate is. It did not show what is being changed: which
applications have delivery work open against them, and how much. That work is
recorded in Jira, as projects and the epics in them.

Jira Cloud offers an unattended reader two ways to sign in: an OAuth 2.0 app,
whose access token lives an hour and is renewed with a refresh token that is
replaced on every use, and an API token of an account, sent with the account's
address as HTTP Basic credentials. The second is one secret that its owner can
revoke, as the Lucidchart key is (ADR 0026).

Jira has no field that names an application. It has labels, free text without
spaces, on every issue. The estate already carries one key that names an
application, the dog-tag (ADR 0022), and a GitHub repository already carries it
as a topic written `dog-tag-apm12345`, because a topic allows no other form.

Jira answers a project's lead with a name and an account ID. It gives the
lead's address only where that person's privacy settings allow it.

## Decision

- A `Jira` connector, behind `connector.jira.enabled`, reads one Jira Cloud site
  at `JIRA_BASE_URL` as the account `JIRA_USER_EMAIL` with `JIRA_API_TOKEN`, an
  API token from API Management, sent as HTTP Basic credentials. It is built
  only with a workspace of its own, `JIRA_ARDOQ_WORKSPACE_ID`. There is no
  project filter: what the account can read is the scope.
- Projects are listed with `GET /rest/api/3/project/search`, by offset, for at
  most 200 pages of 50. Epics are found with `GET /rest/api/3/search/jql` and
  the query `issuetype = Epic ORDER BY key`, following `nextPageToken` for at
  most 1,000 pages of 100. Only `summary`, `status`, `labels`, `project` and
  `duedate` are asked for. No request follows a redirect.
- A read is whole or the source fails for the run, as ADR 0016 requires: a
  network error after retries, any status but 200, a body that is not the
  expected JSON, a project or an epic without a key, or a listing that needs
  more pages than its bound.
- The tree is the site, its projects, then each project's epics. Stories, tasks
  and sub-tasks are not read: an epic is the unit a portfolio follows, and a
  site holds two orders of magnitude more issues than epics.
- An epic's labels of the form `dog-tag-<key>` are its dog-tag, read as a
  repository's topics are. A project carries the keys of all its epics. A label
  of that form that names no key is reported as an invalid dog-tag.
- A project's owner is its lead's address where Jira gives one, and is left
  empty where it does not. The lead's name is kept beside it.
- Jira records are work on the estate, not the estate. In the canonical model
  the site is a `DELIVERY_TOOL`, a project a `DELIVERY_PROJECT` and an epic a
  `DELIVERY_EPIC`, without a CSDM class. Identity resolution never matches
  them: an epic tagged with an application's dog-tag would otherwise join that
  application's entity. They are not scored for data quality, having no estate
  owner to ask, and Jira is in `NON_PRODUCT_SOURCES`, so nothing in it counts as
  a deployed product.
- The built-in registries give the site the component type `Delivery Tool`, a
  project `Project` and an epic `Initiative`.

## Consequences

- An unattended sync needs one more secret, which does not expire on its own
  unless its owner sets it to. The token reads as its account: a dedicated
  account with read access decides what is synced, and revoking the token fails
  the source at its next run without deleting what Ardoq holds.
- An application's open delivery work can be counted from the epics that carry
  its key. Work that nobody labelled is in Ardoq and tied to nothing; the
  project's own keys show which applications its epics name.
- An epic of a project the listing did not return, such as one created between
  the two reads, is left out of that run with a warning and placed by the next.
- A site whose epics use another issue type name returns none. The query is a
  constant, not a setting, until a site needs otherwise.
- Jira Data Center and Server answer different paths and are not read.

## Alternatives considered

- **OAuth 2.0 (3LO).** Rejected for an unattended job: a second, rotating
  secret to store, and a run that fails whenever the grant lapses.
- **Reading every issue.** Rejected: the volume is two orders of magnitude
  higher and a story says nothing about the portfolio that its epic does not.
- **A custom field for the application.** Rejected: it needs an administrator
  on every site and differs between them; a label needs nothing.
- **Matching a project to an application by name.** Rejected: project names
  are a team's own and match by accident.
