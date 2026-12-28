# 0075. Publish how an application is built, with what is declared beside what was discovered

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

An architecture review asks first what an application is made of: which
systems, containers and components, in which technologies and versions,
offering which interfaces. The curated model held the answer in records no
view read. An architecture element is staged with the technologies and the
interfaces its file declares. A repository is staged with a record of its
language and of each library. A Kubernetes workload is staged with the
images it runs. A CMDB configuration item carries the software the asset
management reports on it (ADR 0032), and a VMware machine its installed
software (ADR 0064). A cloud database knows the engine version it runs. The
entity the Gold layer publishes for each holds none of it, and the offline
review (ADR 0071) listed the technologies and versions among what the
curated data does not answer.

The sources do not say the same kind of thing, and they disagree. A file
declares what should run. A cloud service reports what does. A repository
names a library without its version. The tag of a container image is
whatever its publisher wrote. A review that takes the declared version for
the running one, or a tag for a version, or silently prefers one source,
reports something no source said.

## Decision

### Six Gold views, and no column on the entity

| View | Holds | Granted to |
|---|---|---|
| `vw_application_components_current` | Each system, container and component of an application, with its parent, depth and pattern | Every consumer |
| `vw_application_technologies_current` | One row for each technology found on an entity in one place, for four of the five places | Every consumer |
| `vw_application_installed_software_current` | The same, for software installed on a machine or a configuration item | The exposure readers |
| `vw_application_interfaces_current` | Each declared interface with its protocol and how a caller authenticates | Every consumer |
| `vw_application_repositories_current` | The link from an element to the repository it declares | Every consumer |
| `vw_application_build_coverage_current` | For each application, area and source: what was found, and if nothing, why | Every consumer |

They are views over the cleansed tables and the Gold views that exist. No
table, job, task, flag or call to a source is added, and the entity table
gains no column: a technology is a statement of a source about an entity,
and there are several.

Every row names the application by its enterprise entity ID and application
key, its basis, its source and its batch.

### Five places, a closed list

| Where found | Basis | Read from |
|---|---|---|
| `declared` | `declared` | The technologies an architecture file declares on an element |
| `repository` | `discovered` | The language and the libraries of a repository; no version |
| `container image` | `discovered` | The images a workload runs |
| `installed software` | `discovered` | What a VMware machine reports, and the software of a CMDB item |
| `cloud service` | `discovered` | The engine, runtime or platform a cloud resource reports |

### One rules file

`src/ardoq_sync/application_build/rules.json` holds the C4 levels that are a
part of a build, how far below an application its parts are looked for, the
relationship types that tie a record to an application, the names two
sources give one technology, and the cloud resource types that report what
they run, with the fields that hold the version. It is checked when read.
Every word of it that reaches a statement matches a pattern that admits no
quote and no backslash.

### A disagreement is reported, never resolved

The rows of one technology of one application are compared across the two
bases, and each row says how it stands.

Two versions are compared only when each is dotted numbers, read after one
leading `v` before a digit. Three parts of a version are compared, and one
is not:

- **The numbers**, each as a number, so `16.04` is `16.4`. They fit when
  they are the same or one has the first numbers of the other.
- **The epoch**, such as `1:`. Another epoch is a difference whatever
  follows it. An epoch on one side alone is compared with nothing: no
  source says with which epoch the other version would be written.
- **What follows a hyphen**, as a pre-release is written. `16.4-beta` is
  no `16.4`: Semantic Versioning 2.0.0 gives a pre-release a lower
  precedence than the normal version and says that it "might not satisfy
  the intended compatibility requirements" (item 9, read 2026-12-26 at
  semver.org/spec/v2.0.0.html). Numbers that fit agree only where this text
  is the same on both sides, in lower case. Where it is not, the rows say
  `NOT COMPARED`: neither is read as the earlier, and many sources write
  after a hyphen what is no pre-release (`v1.29.4-eks-036c24b`,
  `8.0.36-0ubuntu0.22.04.1`), which no rule here can tell from one.
- **What follows a plus is not compared.** The same text says that build
  metadata "MUST be ignored when determining version precedence" (item 10),
  so `2.3` agrees with `2.3+build1` and `1.29.4` with `v1.29.4+k3s1`.

A version is comparable only when it is written in ASCII digits and
letters, dots, hyphens, plus signs, underscores and tildes, with nothing
around it but ASCII spaces. One that ends in a line end, holds a tab, a
no-break or an ideographic space, or a letter of another alphabet, is
compared with nothing. Two engines do not read such a text alike: one
takes the end of a text before a last line end and another does not, one
cuts a no-break space with the others and another does not, and a letter
outside ASCII is lower-cased in more than one way. The statement therefore
uses no end anchor and no pattern dot, names the space it cuts, and
lower-cases ASCII letters only, so that DuckDB and a SQL warehouse give the
same answer for every text.

The version column shows every version whole, as read. A range (`>=16`,
`^16.0`, `~16`), a wildcard (`16.x`, `16.*`), a word (`latest`,
`Version 16`) and a form of a vendor alone (`8.0.mysql_aurora.3.05.2`) are
no dotted numbers and are compared with nothing.

| `version_comparison` | Says |
|---|---|
| `AGREES` | Every comparable version of the other basis has the same numbers, or one has the first numbers of the other, with the same epoch and the same text after a hyphen: 16 agrees with 16.4, and 1.3 does not agree with 1.33 |
| `DIFFERS` | A version of the other basis has another number or another epoch; `differs_from` names each, as read, with its place and source |
| `NOT COMPARED` | The technology is on both sides, and this row or every row of the other side gives no version, or one that is no dotted number; or the numbers fit and one side alone has an epoch, or the texts after a hyphen are not the same, as 16.4 and 16.4-beta |
| `DECLARED ONLY` | No discovering source that was read in the newest run names the technology. It says nothing of a source that was not read: the coverage view says which were |
| `DISCOVERED ONLY` | The architecture files were read in the newest run and declare no such technology |
| `NOT READ` | The row is of an older run; or the other basis names the technology in an older run only; or no source of the other basis was read in the newest run |

Both rows of a disagreement stay, each with its own version. None is
changed and none is taken for the right one. Only rows of the newest run
are compared: a row a source gave in an older run stays, with its batch, and
is neither said to differ nor used to call another row the only one. Two
names are one technology when they are equal in lower case or the rules
file lists one as the other; nothing is matched by likeness.

### A tag is not a version

An image is named by the last part of its path. Its tag is the column
`image_tag` and its digest `image_digest`; a colon before the last slash is
the port of a registry. The version of an image row is `Not reported`, and
the row never agrees or differs. What a VMware machine reports as installed
is shown as the text the source keeps, with no version cut from it.

### Whose technology

A row belongs to the application its entity is, is contained in down to the
depth of the rules, or is linked to by `REALIZED_BY`, `SUPPORTED_BY` or
`RUNS_ON`. Nothing is looked for below another application. An entity of
several applications gives a row for each, marked `Ambiguous`; one of none
is `Not attributed`. None is chosen.

### Installed software stays with the exposure readers

What is installed on which machine, with its version, is what the VMware
views keep to the exposure readers (ADR 0064). It is a view of its own,
granted as those are and named in no Genie space. The shared technologies
view is built from the other four places, not filtered afterwards, so no
`DIFFERS` in it can say what a machine runs.

### What a masked reader is served

In a masked DEV or QA deployment (ADR 0061) the entity IDs are pseudonyms
(ADR 0070) and a repository's name is masked. Its address and a container
image are masked whole as well, so that nothing one column hides is readable
in the one beside it: the registry host and the path of an image, the host
and the path of a repository. An image's tag and digest are columns of
their own and stay readable, as do versions and the name of a technology,
which a developer must be able to read. One limit follows: the technology
of an image row is the last part of the image path, so an image named after
the organisation's own build shows that name there.

### Nothing of vulnerability intelligence

No view holds a vulnerability, an identifier vulnerabilities are matched by,
an exploitation state, a risk score, a vulnerability response attribute or a
date of end of support. The API and the MCP server serve none of the views,
so the scope that guards intelligence there has nothing of these to guard;
in Unity Catalog the grant is the guard. The status and the replacement the
technology catalogue of an architecture repository gives a technology are
shown: they are the architecture's own statement.

### The repository link is data

`vw_application_repositories_current` holds each repository an element
declares, matched to the code host's record by the full name without regard
to case or to a trailing `.git`. A link is stated only between two readings
of the newest run: `Linked`, `Not found` when the code host holds none of
that name, and `Not declared` for a repository of the application no element
declares. Where the architecture files or the code host were not read in the
newest run, or never, every row says `Not read`, beside what the older
reading held; `code_host_batch_id` names the reading of the code host the
link was looked for in. The link reads the same whether or not a site's
match rules merge the element and the repository into one entity.

### One rule for an older reading

A status that rests on two sources is stated only where both were read in
the newest run of any source. It holds for the repository link, for the
comparison of versions, and for the catalogue status of a technology, which
is `Not read` where the architecture files were not read in the newest run.
The components and the interfaces are read from the architecture files
alone and rest on no second source; the coverage says when those files were
last read.

### None found, not reported, not read

The coverage view gives each Business Application a row for each area and
each source of the area. `Not read`: the source gave no batch in the newest
run, because it is switched off, failed or was never read; the row keeps the
batch of its last reading. `Found`. `Not reported`: the source holds the
application or a part of it and says nothing of this. `None found`: the
source was read and holds nothing of the application.

### The hand-off

The technologies and the interfaces an architecture file declares reach the
staged record whole; how a caller authenticates is kept and a credential
beside it is redacted. The Azure connector kept no property of a resource,
so the version a database server or a cluster reports was dropped. It now
keeps one field, `service_version`, for the resource types the rules name:
the first of the named properties that is one line of at most 50 printable
characters.

### Ardoq is sent nothing new

No component, reference, field, report or viewpoint is added or changed. No
Ardoq field is named for `service_version`. The offline review compares
every request to the stand-in with the recorded one, with its records as
they are and as they were before one of them was changed.

## Consequences

- A reviewer reads what an application is built from, where each statement
  is from, and where two of them disagree.
- A `DIFFERS` is a finding for the review: the file is stale or the service
  is not the one intended. The data does not say which.
- A technology two sources name differently shows as `DECLARED ONLY` beside
  `DISCOVERED ONLY` until the rules file lists the alias.
- Rows of a source that was not read in the newest run stay in the views
  with their older batch; the coverage says `Not read`, and so does the
  comparison of such a row and of the rows it would have been compared with.
- Sources read by separate job runs show each other as `Not read` between
  runs, in the coverage, the comparison and the repository link. The engine
  reads its sources in one run; a site that splits them compares nothing
  across the split.
- A version written as a range, a wildcard or a word is `NOT COMPARED`,
  never a difference. A release beside a pre-release of the same numbers,
  and a plain version beside one a distribution or a package wrote more
  after a hyphen, are `NOT COMPARED` too: a gap that is marked, where
  agreement would be a wrong answer. An epoch on one side alone is the same.
- A row of an older run names nothing it differs from: `differs_from` is
  empty wherever the comparison is `NOT READ`.
- The catalogue status of a component says `Not read` where the
  architecture files were not read in the newest run, also where another
  source still holds the entity and gives the row a newer batch. A row of
  the interfaces view is of the architecture files alone and carries the
  batch of that reading; it states nothing that rests on a second source.
- A component's parent is the entity one step nearer the application on the
  shortest way down; its basis is always `declared`, since a level is stated
  in a file or a design and never discovered.
- The offline review answers 26 of 31 facts where it answered 21 of 28, with
  five known gaps where there were seven. Its Azure database reports another
  version than the one declared, and the review finds it reported on both
  rows.
- The versions of libraries are not read by any source and stay a gap.
  Google Cloud and Oracle Cloud resources keep no version.

### Verified, and not

- **Read from the providers' documentation, 2026-12-26**: the properties an
  Azure PostgreSQL flexible server and a managed Kubernetes cluster report a
  version in, and the `Engine`, `EngineVersion`, `Version` and `Runtime` of
  the AWS resources the rules name.
- **Verified offline**: everything else, on the DuckDB model and against the
  Ardoq stand-in.
- **Not verified**: the views on a SQL warehouse; a version read from a real
  cloud account; images, languages and libraries from a real cluster and
  code host; the aliases against a real estate; the Genie space's answers.

## Alternatives considered

- **Technology columns on the entity.** One value where there are several
  statements. Rejected.
- **One row for each technology with the best version.** It resolves the
  disagreement the review is there to find. Rejected.
- **A precedence of sources.** Either side may be the stale one. Rejected.
- **Read a tag that looks like a version as one.** `3.1.0` on an image of
  the application's own build is the version of the application. Rejected.
- **Parse versions as semantic versions.** Real products do not follow the
  form. Rejected for dotted numbers, with everything else not compared; the
  specification is followed where it says what a hyphen and a plus mean.
- **Compare the numbers alone and leave out what follows a hyphen.** A
  pre-release then agrees with its release. Built, and replaced after an
  audit.
- **Order two pre-releases.** Only versions that follow the specification
  are ordered by it, and no source says that one does. Rejected.
- **Compare versions as texts, equal or cut at a dot.** A distribution's
  suffix, a package epoch and a range then read as a difference no source
  stated. Rejected.
- **Compare with a row of an older run.** A source that was switched off
  would keep a difference, or an agreement, alive. Rejected.
- **Match technology names by likeness.** Java is not JavaScript. Rejected
  for a list of aliases.
- **One technologies view with installed software in it.** Its comparison
  would tell every consumer what a machine runs. Rejected.
- **Join end of support by the name of a technology.** A match by likeness
  on a column that is intelligence. Rejected.
- **Rely on identity resolution for the repository link.** The rule that
  merges the two is off on most sites. Rejected for a view.
- **A flag on the views.** They read nothing new and are empty where nothing
  is held. Rejected.
- **Keep every property of an Azure resource.** Properties hold addresses,
  names and keys of configuration. Rejected for one bounded text.
- **Read library versions, a software bill of materials or a build
  manifest.** New reads of a source; out of what this record decides.

## Note, 2026-12-26: the statements of the six views ran on a SQL warehouse

`tests/test_sql_on_both_backends.py` ran whole on a Databricks SQL warehouse
on 2026-12-26, at commit `91374222`: 171 passed with 70,877 subtests in
1 hour 44 minutes 37 seconds, on DuckDB and on the warehouse alike. A first
run, at commit `1aa80ccf`, failed four comparisons of data quality between
the two back ends, none of them of these views: the DuckDB stand-in rounded
a double to its binary value where a warehouse rounds half up over the
digits the double is written with, so the overall score of one source was
90.5 on the stand-in and 90.6 on the warehouse. The stand-in was corrected
(the table of ADR 0058); no statement of the product changed. That is
evidence for the SQL only. No decision of this record changes.

## Note, 2026-12-27: libraries now have versions (ADR 0082)

This record set aside reading the versions of libraries as a new read of a
source. ADR 0082 decides on that read: behind
`feature.github_dependency_reports.enabled`, off by default, the report GitHub
makes of a repository's dependencies gives its libraries with their versions,
in any language. The technologies view gains `library_ecosystem` and
`library_relationship`, the repositories view what was read of each
repository's dependencies, and the coverage the area `libraries` and
`things_not_read`, where the reports are asked for. A library's version is
compared with none.

One answer of this record is corrected with it, whether the reports are asked for
or not. What a repository holds was given to the application whose key the
repository carries, so a repository only a design declares was `Linked` in one
view and `None found` in the coverage. It is now also of the application whose
design declares it, in the technologies view and the coverage. A technology such
a repository holds and the design declares goes from `DECLARED ONLY` to a
comparison, and the area `repository` from `None found` to `Not read` where that
design was not read in the newest run. The application whose key a repository
carries has a row for it in the repositories view also where only the design of
another application declares it: `Not declared` is said of the application's own
design. `Not found` says that the organisation that was read shows no repository
of that name.

The area `repository` also said `None found` of two applications that share the
key of a repository. A shared key ties nothing, and whose the repository is
cannot be told, so for each of them the area is now `Not read` when nothing else
was found, and `things_not_read` counts the repository. The rows of the
repositories view are as they were. The meaning of the other columns is
unchanged, and so are the decisions.

## Note, 2026-12-27: a library is a technology only where that is listed (ADR 0083)

A library took the catalogue status of an entry of its name, so the Python client
`redis` was `approved` with the server Redis. Now `libraries` in the rules lists
the packages that are the technology themselves. Any other library that bears an
entry's name or alias has the new catalogue status `Cannot be told` and no
replacement. A person of a design is no part of an application and is in no
list of its components. The other statuses, and the rule for every technology
that is no library, are unchanged.
