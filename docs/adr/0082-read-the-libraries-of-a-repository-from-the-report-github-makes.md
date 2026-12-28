# 0082. Read the libraries of a repository from the report GitHub makes, and follow its one redirect

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

The views of how an application is built (ADR 0075) hold the libraries a
repository's `package.json` names: by name, without a version, and for
JavaScript alone. For a Python, Java, .NET or Go application they hold
nothing, and nothing tells a reviewer whether that is a finding.

GitHub keeps a dependency graph of a repository from its manifests, lock files
and submissions, and makes a software bill of materials of it in one format,
SPDX 2.3 as JSON, for every language. The synchronous endpoint for it
was [announced](https://github.blog/changelog/2026-05-12-synchronous-sbom-api-deprecated/)
to close on 2026-11-13. What replaces it
([documentation](https://docs.github.com/en/rest/dependency-graph/sboms)) has
three steps:

1. `GET /repos/{owner}/{repo}/dependency-graph/sbom/generate-report` answers 201
   with an address in `sbom_url`;
2. `GET .../sbom/fetch-report/{sbom_uuid}` answers 202 while the report is made,
   and then 302;
3. the `Location` of the 302 is a file at another host, under an address signed
   for a short time.

The third step is the difficulty. Every session of the platform refuses
redirects, so that no answer can send a credential to another host.

## Decision

### Read the report, behind a flag

`feature.github_dependency_reports.enabled`, off by default. Off, no request, no
record and no byte sent to Ardoq differs. On, the GitHub connector asks for the
report of each repository after it has read everything else, with the token it
holds. The synchronous endpoint is not used.

### Follow one redirect, by hand

- From `sbom_url` only the ID at its end is taken. The next request is built from
  the ID, the configured API address and the repository's name.
- `Location` is followed once and only when it is `https`, names no user, uses
  the standard port, and its host is exactly
  `dgpproduction.blob.core.windows.net`.
- The file is asked for on a session of its own, which never held the token. A
  second redirect is refused.
- The address opens the file for whoever holds it. No log line and no record
  names it, nor the text of an exception, which may hold it. At the level
  DEBUG urllib3 itself logs the path and the query of each request; no caller
  of the platform sets that level.

**GitHub documents that it redirects and names no host.** The host above is the
one every report fetched for this record was at on 2026-12-27, all of public
repositories. It was chosen over a pattern such as any host of Azure Blob
Storage, where anybody may open an account. When GitHub moves the files, each repository says `Not
available: GitHub names a host for the report that is not the known one`, no
library of a report is shown as current, and the host has to be changed in
`src/ardoq_sync/connectors/github_dependencies.py`. That is the intended
failure: a gap that is stated. Runbook 38 says what the operator sees and does.

### Bounds

Four repositories at once; 15 questions for one report, 1 to 15 seconds apart as
`Retry-After` asks; a file of at most 16 MiB, asked for three times at most; 30
minutes for all. One request to the API is sent four times at most, with three
waits between, for whatever reason it is sent again. A refusal for asking too
often is waited out as GitHub says, at most 120 seconds, and a minute where it
names no wait. A 403 is such a refusal when its message names a rate limit, also
with requests left: GitHub refuses a burst so.

After the 30 minutes nothing more is asked and nothing more is waited for. The
sessions of the reader have no retries of urllib3's own, which would wait beside
that. What is under way when the time ends may last longer, because a timeout, 30
seconds at most, holds for the next bytes of an answer and not for the whole of
it. A file is read 64 bytes at a time with a look at the clock after each, so one
that trickles goes on until the 64 bytes are full: 64 reads of up to 30 seconds
at the worst. An answer of the API, and the headers of any answer, are read to
their end, however slowly they come.

The questions of the second
step count against the allowance every reader with the token shares, so the
reader stops when fewer than 500 of it are left.

### Each repository says what was read of it

`Read`, `Partly read`, `Not available` or `Not permitted`, with the reason in the
platform's words, and `Not read` where nobody asked. One repository's failure
fails no source and changes nothing of another. `Read` means that the report was
read whole. GitHub leaves out of a report what its graph does not support and
does not say so in it: the report of `elastic/elasticsearch`, a Java repository
built with Gradle, names 98 npm libraries and none of Maven. So every `Read` and
`Partly read` carries that limit in `dependency_status_reason`, in one fixed
sentence, which the review pack shows with the repository. Where GitHub's own
comment on a report says that exact versions could not be resolved, a second
fixed sentence says it; the comment itself is not repeated.

A package the report refers to and does not hold counts as one that could not be
read. A package of the type `github` that is not the repository itself is a
library; one of `githubactions` is an action of a workflow and is left out.

### The libraries are lines of the repository's own record

`src/ardoq_sync/application_build/libraries.py` defines four fields. None has a
name in Ardoq's attribute registry, so none is pushed; the libraries of
`package.json`, which are nodes, stay the ones Ardoq holds. A test runs the
whole sync with the flag on and off and compares every request with the recorded
ones.

A staged record larger than 64 KiB is set aside whole
(`MAX_PAYLOAD_BYTES`, `src/ardoq_sync/read_surface.py`), so a library is one
short text, and a record carries as many as fit beside its other fields, about
1,400, the nearest to the repository first. A run carries 64 MiB. A list that is
cut says `Partly read` with both numbers.

### Direct and transitive, no further than the report goes

A report hangs on the repository its direct dependencies, and also what GitHub
could not place: each line of a pinned `requirements.txt`, and the optional
binaries of a lock file. So being there proves nothing.

| Word | Evidence |
| :--- | :--- |
| `Transitive` | Only another library depends on it |
| `Direct` | It hangs on the repository, at one version, and the repository's `package.json` names it |
| `Direct or not placed` | Anything else |

### The views that are there

`vw_application_technologies_current` gains `library_ecosystem` and
`library_relationship`, and a library of a report is a row with its version. A
library `package.json` names has one row: the report's where the report names it,
else the one it had. `vw_application_repositories_current` gains the state, the
reason, the number reported and the number listed.
`vw_application_build_coverage_current` gains the area `libraries`, and
`things_not_read`, the repositories not read whole. It counts the libraries the
technologies view lists, those of `package.json` among them. An application with
a repository not read whole is answered in part in the review coverage (ADR
0077).

The area is there only where the newest reading of GitHub holds a repository that
says how its dependencies were read, which is where the reports were asked for.
With the flag off there is no such row, and both coverages hold the rows they
held before this decision, but for the corrections below; a test compares them
with rows recorded from the code before it. Each repository says `Not read` in its own view all the same. The
views name no order of their rows, and the order an engine gives them has
changed.

### A repository is an application's by its key, and by the link its design declares

Until now what a repository holds was given to the application whose key the
repository carries. A repository without one, which the design of an application
declares, was a linked row in one view and `None found` in the coverage. That was
wrong of the area `repository` before this decision too. Now the declared link of
today gives the languages and libraries of a repository to the application of the
element, in the technologies view and in both areas. A repository with the key of
one application and a link from another is of both, and its technologies say
`Ambiguous`. In the repositories view the application of the key has a row of its
own for it, `Not declared`, with what was read of its dependencies and why not.

A repository an element declares and no link of today leads to was read by nobody.
It counts in `things_not_read`, so `libraries` never says `None found` beside it.
The area `repository` says `Not read` for it where the design or GitHub was not
read in the newest run, and `None found` where the organisation that was read
shows no repository of that name, which `link_status` calls `Not found`. The
source lists one organisation, and of it what the token may see: the repository
may be in another.

### A key that ties a repository to nothing is a gap, and not none

A key two applications of the CMDB share links nothing, by the rule the model has
for every record: a repository that carries it is of neither. The coverage said
`None found` of both, which reads as a finding. It is not: GitHub was read, the
repository was read or refused, and whose it is cannot be told. So the coverage
counts a repository for each application whose key it carries when nothing ties
the two, in `things_not_read` of the areas `repository` and `libraries`, whatever
was read of it. With nothing else found both areas say `Not read`. The same holds
where a design alone holds the application, since the CMDB owns the links by key.

Nothing else changes: the model links what it linked, and the repository keeps its
one row, `Not attributed`, in its own view. A design that declares the repository
tells whose it is, of the application of that design alone; the other one that
carries the key still has the gap. So has an application that has left the CMDB
while the one that shared its key has the repository again, and a system only a
design holds beside the application of the CMDB: the repository is of the other
for sure, and nothing tells whether it is of this one too. `Not read` is the word the areas had, and no
word was added for this: the comments of `build_status` and `things_not_read` say
what it covers, and the question the review pack asks of `Not read` says that a
thing was not read or cannot be told to be of the application. It says so of
every area, though only a composition and a technology can be of the second kind:
the rules of the pack hold one question for one word of one column.

For this `things_not_read` is given for the area `repository` too, 0 where nothing
is missing. Above 0 beside `Found` it makes the composition of the application
answered in part in the review coverage (ADR 0077).

### What else changes with the flag off

Two more answers change with the declared link, whether the reports are asked for
or not:

- A technology a design declares and the linked repository holds too is no longer
  declared alone. TypeScript 5.4 in the design beside a repository written in
  TypeScript, whose version nobody reports, goes from `DECLARED ONLY` to
  `NOT COMPARED`.
- With a design that was not read in the newest run, the area `repository` of an
  application goes from `None found` to `Not read` where that design declares a
  repository without a key.

And two with the count of the area `repository`. It goes from `None found`
or `Not reported` to `Not read` for each application that carries the key of a
repository nothing ties to it. Where other repositories were found, it stays `Found`, and the review
coverage answers the composition in part and names `repository` as not read.

The version of a library is compared with none. A client library redis 4.6 is
not the Redis 7.2 a design declares, and the names are the same.

### Vulnerabilities stay with Dependabot

A report holds none, and none is derived from a version here.

## Consequences

- A reviewer sees names and versions for every ecosystem GitHub's graph supports,
  and for each repository whether that list can be trusted.
- With the flag off, which is the default, the coverage of an application changes
  in two cases only: a repository its design declares and no key ties to it now
  counts for the area `repository`, and one that carries its key and is tied to it
  by nothing counts there as not read. The comparison of its technologies and the
  rows of its repositories change with the same correction, as said above.
- Turned on, an application with a repository that was not read whole is answered
  in part for its technology, where it could say answered before.
- The pack asks about direct and unplaced libraries no design declares or no
  catalogue holds, and leaves the transitive ones out of both numbers.
- The token needs read access to the contents of the repositories, which reading
  `package.json` already needs.
- GitHub makes and keeps a report for each question, for up to a week. Nothing in
  a repository changes.

## Verified, and not

- Read live on 2026-12-27, with the shipped reader: eleven public repositories in
  Python, Java, .NET, Go and JavaScript, and with the GitHub source as a whole and
  the flag on the 16 of one public organisation (`docs/testing.md`).
- Observed there, and not in the documentation that was read: the host, `Retry-After` on the 202, 301
  for a renamed repository, one 404 for a repository without a graph and for one
  that does not exist, and an allowance of 100 reports a minute.
- GitHub [documents](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)
  that a 403 or a 429 refuses too many requests and that a minute is to be waited
  where no time is named. The message such a 403 carries was not seen live.
- Read the same day: three private repositories of one organisation, two whole and
  one whose dependency graph is off, `Not available`.
- Not seen: a 403, an organisation of hundreds of repositories, GHE.com and GitHub
  Enterprise Server.
- The new columns gave the same answers on DuckDB and on a Databricks SQL warehouse
  on 2026-12-27.
- A Go module path, or the scope of an npm package, may hold the name of the
  organisation. Masking replaces what has the shape of an address, a host name
  or an ID (ADR 0061) and leaves such a name readable.

## Alternatives considered

- **The synchronous endpoint.** One request and no redirect. It still answered on
  2026-12-27, past the day it was announced to close, and may stop on any day.
- **Let the session follow redirects.** The library drops the token when the host
  changes, and follows anywhere. Set aside: the host is what has to be checked.
- **Any host under `blob.core.windows.net`.** Set aside: anybody can own one.
- **The host as a setting.** Set aside: a wrong value would open the check, and a
  changed host has to be looked at by a person first.
- **Parse the manifests and lock files.** One parser for each language and tool,
  and the versions still not resolved for most.
- **Libraries as nodes, as for `package.json`.** Ardoq would receive thousands of
  components. Set aside: that is what must not happen.
- **A table of libraries.** It would lift the bound of a record. Set aside for
  now: a table, a batch and a retention of its own, for the few repositories
  with more than 1,400 libraries, which are stated.
- **Call everything the report hangs on the repository direct.** It is wrong for
  each line of a pinned list.
- **Compare the version with a declared technology.** It reported Redis 7.2 as
  differing from the client redis 4.6 in the first test. Removed.

## Note, 2026-12-27: a library is compared where it is the technology (ADR 0083)

"The version of a library is compared with none" holds for a library that is not
listed as a technology itself. One that is, such as FastAPI, is compared with the
version a design declares, and only such a library takes the status of the
catalogue entry of its name. The Python client redis is neither compared nor
approved: its status is `Cannot be told`.
