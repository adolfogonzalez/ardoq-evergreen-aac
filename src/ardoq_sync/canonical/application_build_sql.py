"""The statements of the views of how an application is built (ADR 0075).

Each body is built from the rules of ``ardoq_sync.application_build.rules``
and reads what the model already holds: the current entities and
relationships, the cross-reference of source records, the newest batch of a
source's cleansed table and the view of installed software. Nothing is read
from a source a second time and nothing is stored.

A technology is found in one of five places, and each place is one SELECT of
``_found``. A row is lifted to the applications of the entity it was found on:
the application itself, what it contains down to the depth the rules give, and
what it is linked to by the relationship types the rules name. An entity of
several applications gives a row for each, marked ambiguous.

The libraries of a repository come from the report of its code host where that
was read (ADR 0082), and from its package.json, by name alone, where it was not.
A repository is an application's through its own key, and through the link an
element of the application declares: ``reach`` holds both.

A declared version and a discovered one are compared and never reconciled:
``_compared`` counts, for each technology of an application, the rows of the
other basis and those whose version is another one. Two versions agree when
they are equal or when one is the other cut at a dot, so 16 agrees with 16.4.

Statement text is built only from constants, the checked rules and validated
names.
"""

from typing import Dict, List, Mapping, Sequence, Tuple

from ardoq_sync.application_build.libraries import (
    DEPENDENCY_STATUSES,
    DIRECT,
    LIBRARIES_FIELD,
    NPM,
    READ,
    REASON_FIELD,
    RELATIONSHIPS,
    REPORTED_FIELD,
    STATUS_FIELD,
    TRANSITIVE,
)
from ardoq_sync.application_build.rules import (
    BASIS_DECLARED,
    BASIS_DISCOVERED,
    CLOUD_SERVICE,
    CONTAINER_IMAGE,
    DECLARED,
    INSTALLED_SOFTWARE,
    KIND_LANGUAGE,
    KIND_LIBRARY,
    KIND_TECHNOLOGY,
    NOT_REPORTED,
    REPOSITORY,
    BuildRules,
    CloudService,
)
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.data_flow_views import AMBIGUOUS, ATTRIBUTED, NOT_ATTRIBUTED
from ardoq_sync.canonical.dog_tags import APM, all_sql
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.identity_keys import GITHUB_REPOSITORY_PREFIX
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.layout import ACTIVE, CanonicalSchemas
from ardoq_sync.canonical.relationships import CONTAINS
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.canonical.vmware_guest_views import VIEW_INSTALLED_SOFTWARE_CURRENT
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.models import TECHNOLOGY_STANDARD_TYPE

ARCHITECTURE_SOURCE = "ArchitectureAsCode"
GITHUB_SOURCE = "GitHub"
KUBERNETES_SOURCE = "Kubernetes"
SERVICENOW_SOURCE = "ServiceNow"
VMWARE_SOURCE = "VMware"
# The sources each area of the build is read from, besides the clouds the
# rules name for a cloud service.
IMAGE_SOURCES: Tuple[str, ...] = (KUBERNETES_SOURCE,)
INSTALLED_SOURCES: Tuple[str, ...] = (VMWARE_SOURCE, SERVICENOW_SOURCE)

AREA_COMPONENTS = "components"
AREA_INTERFACES = "interfaces"
AREA_LIBRARIES = "libraries"

AGREES = "AGREES"
DIFFERS = "DIFFERS"
DECLARED_ONLY = "DECLARED ONLY"
DISCOVERED_ONLY = "DISCOVERED ONLY"
NOT_COMPARED = "NOT COMPARED"
SIDE_NOT_READ = "NOT READ"
COMPARISONS: Tuple[str, ...] = (
    AGREES,
    DIFFERS,
    DECLARED_ONLY,
    DISCOVERED_ONLY,
    NOT_COMPARED,
    SIDE_NOT_READ,
)

LINKED = "Linked"
NOT_FOUND = "Not found"
NOT_DECLARED = "Not declared"
NOT_READ = "Not read"
LINK_STATUSES: Tuple[str, ...] = (LINKED, NOT_FOUND, NOT_READ, NOT_DECLARED)

FOUND = "Found"
NONE_FOUND = "None found"
STATUSES: Tuple[str, ...] = (FOUND, NONE_FOUND, NOT_REPORTED, NOT_READ)

UNCATALOGUED = "uncatalogued"
# Of a library that bears the name of an entry and that no rule says is it.
NOT_TOLD = "Cannot be told"
# A catalogue's statuses, least to most severe: the text order is that order.
_CATALOGUE_STATUSES: Tuple[str, ...] = ("approved", "deprecated", "prohibited")

# The records of a repository that name what it is written in and depends on,
# by the type the model holds, with what each is.
_LIBRARY_TYPE = "softwarelibrary"
_REPOSITORY_KINDS: Mapping[str, str] = {
    "programminglanguage": KIND_LANGUAGE,
    _LIBRARY_TYPE: KIND_LIBRARY,
}
# A record of the CMDB that is a product itself, and installed on nothing.
_PRODUCT_TYPE = "technologyproduct"

_SOURCE_TOKENS: Mapping[str, str] = {source: token for token, source in TOKEN_SOURCES.items()}
_NO_TEXT = "CAST(NULL AS STRING)"
# Every system, container and component has a CSDM class. A person of a design
# stands at the level of a system and has none (ADR 0083): it is no part.
_NO_PERSON = "e.csdm_class IS NOT NULL"
_FOUND_COLUMNS: Tuple[str, ...] = (
    "source_system",
    "source_record_id",
    "technology",
    "technology_kind",
    "technology_version",
    "where_found",
    "image",
    "image_tag",
    "image_digest",
    "library_ecosystem",
    "library_relationship",
    "batch_id",
)
# The columns only one place of the five fills.
_OF_ONE_PLACE: Tuple[str, ...] = (
    "image",
    "image_tag",
    "image_digest",
    "library_ecosystem",
    "library_relationship",
)
# One library of a repository's record, as ``libraries.Library.entry`` writes it:
# each part, and the version after the third space where there is one.
_LIBRARY_PARTS: Mapping[str, str] = {
    "library_ecosystem": "^([^ ]+) ",
    "relationship": "^[^ ]+ ([^ ]+) ",
    "technology": "^[^ ]+ [^ ]+ ([^ ]+)",
    "technology_version": "^[^ ]+ [^ ]+ [^ ]+ (.+)$",
}

# What was read of the dependencies of a repository.
_READ_OF_A_REPOSITORY: Tuple[str, ...] = (
    "dependency_status",
    "dependency_status_reason",
    "dependencies_reported",
    "dependencies_listed",
)


def _quoted_list(values: Sequence[str]) -> str:
    """The values as SQL literals. Each is a word of the checked rules or a
    constant of this module: none holds a quote or a backslash."""
    return ", ".join(f"'{value}'" for value in values)


def _token(source: str) -> str:
    """The token of a source's cleansed table; a source the model holds no
    table for is refused by name."""
    if source not in _SOURCE_TOKENS:
        raise ValueError(f"{source} is no source the canonical model holds a table for.")
    return _SOURCE_TOKENS[source]


def _latest(catalog: str, schemas: CanonicalSchemas, source: str) -> Tuple[str, str]:
    """A source's cleansed table and the newest batch it holds, as an expression."""
    token = _token(source)
    table = clean_table(catalog, schemas, token)
    latest = latest_source_batch_sql(
        KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[token]
    )
    return table, latest


def _text(document: str, path: str) -> str:
    # The spaces to cut are named: an engine left to choose cuts a no-break
    # space too, and another does not.
    return f"nullif(trim(BOTH ' ' FROM get_json_object({document}, '$.{path}')), '')"


def _listed(path: str) -> str:
    """A list of a record, each entry as the JSON text the document holds."""
    return f"from_json(get_json_object(attributes_json, '$.{path}'), 'ARRAY<STRING>')"


def _key(name: str, rules: BuildRules) -> str:
    """The name a technology is compared under: lower-cased, and the name the
    rules give for it where they list it."""
    written = f"lower(trim({name}))"
    if not rules.aliases:
        return written
    whens = " ".join(f"WHEN '{alias}' THEN '{known}'" for alias, known in rules.aliases)
    return f"CASE {written} {whens} ELSE {written} END"


def _library_technology(rules: BuildRules) -> str:
    """The technology a library is, by the rules, under the name it is compared
    by, or NULL: for one that is not listed, and for what is no library."""
    # A scope and a group are part of the name, so the whole of it is compared.
    whens = " ".join(f"WHEN '{library}' THEN '{name}'" for library, name in rules.libraries)
    return f"CASE lower(concat(library_ecosystem, '/', trim(technology))) {whens} END"


# A version that can be compared: dotted numbers, after a v some write first
# and an epoch, before a suffix that starts with a hyphen or a plus and holds
# ASCII letters, digits and five signs alone. The pattern has no end anchor
# and no dot: an engine that takes the end of a text before a last line end,
# or lower-cases a letter of another alphabet its own way, would answer
# otherwise than the next one. A version is comparable when the pattern takes
# all of it, so a line end, a tab, a space that is no ASCII space and a
# letter that is no ASCII letter each leave it not compared, on every engine.
# The ASCII spaces around a version are cut where it is read.
_COMPARABLE_VERSION = "^[vV]?([0-9]+:)?[0-9]+([.][0-9]+)*([-+][-+.0-9A-Za-z_~]*)?"


def _comparable(version: str) -> str:
    """Whether the pattern takes the whole of a version, which is never the
    empty text: a version is read as NULL where it holds nothing."""
    return f"regexp_replace({version}, '{_COMPARABLE_VERSION}', '') = ''"


def _written(version: str) -> str:
    """A comparable version in lower case: it holds no letter that is not
    ASCII, so every engine lowers it alike."""
    return f"lower({version})"


def _version_key(version: str) -> str:
    """A version as it is compared, or NULL where it cannot be: its dotted
    numbers between two dots, each number without the zeros written before it,
    so that 16.04 is 16.4 and .16. begins .16.4. and not .160. A number of
    zeros alone is left empty, which no other number is. A range, a wildcard,
    a word and a form of a vendor's own are not compared at all."""
    written = _written(version)
    numbers = f"regexp_replace(regexp_replace({written}, '^v?([0-9]+:)?', ''), '[-+].*', '')"
    return (
        f"CASE WHEN {_comparable(version)} "
        f"THEN regexp_replace(concat('.', {numbers}, '.'), '[.]0+', '.') END"
    )


def _version_epoch(version: str) -> str:
    """The epoch a comparable version is written with, without the zeros
    before it, or the empty text where it has none: 1:2.3 is not 2:2.3, and
    whether it is 2.3 no source says."""
    written = _written(version)
    epoch = f"regexp_replace(regexp_extract({written}, '^v?([0-9]+):', 1), '^0+', '')"
    return (
        f"CASE WHEN {_comparable(version)} AND {written} RLIKE '^v?[0-9]+:' "
        f"THEN concat('e', {epoch}) WHEN {_comparable(version)} THEN '' END"
    )


def _version_stage(version: str) -> str:
    """What a comparable version writes after its first hyphen, as a
    pre-release is written, or the empty text: 16.4-beta is not 16.4. What
    follows a plus is left out, as Semantic Versioning 2.0.0 leaves build
    metadata out of the precedence of two versions (item 10)."""
    written = f"regexp_replace({_written(version)}, '[+].*', '')"
    return f"CASE WHEN {_comparable(version)} THEN regexp_extract({written}, '^[^-]*-(.*)', 1) END"


def common(catalog: str, schemas: CanonicalSchemas, rules: BuildRules) -> str:
    """The common table expressions every view starts from: the current
    entities, the applications among them, and the applications each entity
    is lifted to, with how far below the application it was found."""
    entity = quoted(catalog, schemas.gold, VIEW_ENTITY_CURRENT)
    relationship = quoted(catalog, schemas.gold, VIEW_RELATIONSHIPS_CURRENT)
    log = batch_log_table(catalog, schemas)
    parts: List[str] = []
    levels: List[str] = [
        "SELECT application_id AS entity_id, application_id, 0 AS depth FROM applications"
    ]
    for depth in range(1, rules.containment_depth + 1):
        above = (
            "SELECT application_id AS entity_id, application_id FROM applications"
            if depth == 1
            else f"SELECT entity_id, application_id FROM part{depth - 1}"  # noqa: S608
        )
        parts.append(
            f"part{depth} AS (SELECT c.target_id AS entity_id, p.application_id "  # noqa: S608
            f"FROM ({above}) p JOIN contained c ON c.source_id = p.entity_id)"
        )
        levels.append(
            f"SELECT entity_id, application_id, {depth} AS depth FROM part{depth}"  # noqa: S608
        )
    linked = (
        "SELECT r.target_id AS entity_id, r.source_id AS application_id, "  # noqa: S608
        "CAST(NULL AS INT) AS depth FROM relationships r "
        "JOIN applications a ON a.application_id = r.source_id "
        "LEFT JOIN applications own ON own.application_id = r.target_id "
        f"WHERE r.relationship_type IN ({_quoted_list(rules.application_links)}) "
        "AND own.application_id IS NULL"
    )
    return (
        "WITH entities AS (SELECT enterprise_entity_id, entity_type, c4_level, dog_tag_apm, "  # noqa: S608
        "csdm_class, pattern_id, pattern_role, pattern_conformance, "
        f"contributing_sources FROM {entity} WHERE current_record_status = '{ACTIVE}' "
        "AND enterprise_entity_id = current_enterprise_entity_id), "
        "applications AS (SELECT enterprise_entity_id AS application_id, "
        "dog_tag_apm AS application_key FROM entities "
        f"WHERE csdm_class = '{BUSINESS_APPLICATION}'), "
        "relationships AS (SELECT relationship_type, source_enterprise_entity_id AS source_id, "
        f"target_enterprise_entity_id AS target_id FROM {relationship}), "
        # What an application contains is its part, unless that is an
        # application itself: nothing is looked for below another application.
        "contained AS (SELECT r.source_id, r.target_id FROM relationships r "
        "LEFT JOIN applications own ON own.application_id = r.target_id "
        f"WHERE r.relationship_type = '{CONTAINS}' AND own.application_id IS NULL), "
        f"{', '.join(parts)}, "
        "lifted AS (SELECT entity_id, application_id, min(depth) AS depth FROM ("
        f"{' UNION ALL '.join(levels)} UNION ALL {linked}) _l GROUP BY entity_id, application_id), "
        "lift AS (SELECT l.entity_id, l.application_id, a.application_key, l.depth, "
        "count(1) OVER (PARTITION BY l.entity_id) AS applications FROM lifted l "
        "JOIN applications a ON a.application_id = l.application_id), "
        # The newest run of any source: a reading older than it is no answer
        # about today.
        f"newest AS (SELECT max(_ingest_batch_id) AS batch_id FROM {log} "
        f"WHERE kind = '{KIND_RECORDS}')"
    )


def attribution(alias: str) -> str:
    """Whether a row's entity has one application, several or none."""
    return (
        f"CASE WHEN coalesce({alias}.applications, 0) > 1 THEN '{AMBIGUOUS}' "
        f"WHEN {alias}.application_id IS NOT NULL THEN '{ATTRIBUTED}' "
        f"ELSE '{NOT_ATTRIBUTED}' END"
    )


def _row(values: Mapping[str, str], table: str) -> str:
    """One SELECT of the technologies found, with every column of the set."""
    given = {name: _NO_TEXT for name in _OF_ONE_PLACE} | dict(values)
    columns = ", ".join(f"{given[name]} AS {name}" for name in _FOUND_COLUMNS)
    return f"SELECT {columns} FROM {table}"  # noqa: S608


def _stated(catalog: str, schemas: CanonicalSchemas, source: str, where: str, kind: str) -> str:
    """The technologies the records of ``source`` state of themselves, by name
    and version: what an architecture file declares, or what the CMDB says is
    installed on a configuration item."""
    table, latest = _latest(catalog, schemas, source)
    kept = f"_ingest_batch_id = {latest}"
    if where == INSTALLED_SOFTWARE:
        kept += f" AND lower(coalesce(entity_type, '')) <> '{_PRODUCT_TYPE}'"
    exploded = (
        "(SELECT source_system, source_record_id, _ingest_batch_id, "  # noqa: S608
        f"explode({_listed('technologies')}) AS stated FROM {table} WHERE {kept}) s"
    )
    return _row(
        {
            "source_system": "s.source_system",
            "source_record_id": "s.source_record_id",
            "technology": _text("s.stated", "name"),
            "technology_kind": f"'{kind}'",
            "technology_version": _text("s.stated", "version"),
            "where_found": f"'{where}'",
            "batch_id": "s._ingest_batch_id",
        },
        exploded,
    )


def _reported_libraries(catalog: str, schemas: CanonicalSchemas) -> str:
    """The libraries each repository's own record carries, from the report of
    its code host (ADR 0082): each once for each version."""
    table, latest = _latest(catalog, schemas, GITHUB_SOURCE)

    def part(name: str) -> str:
        return f"nullif(regexp_extract(entry, '{_LIBRARY_PARTS[name]}', 1), '')"

    words = " ".join(f"WHEN '{letter}' THEN '{word}'" for letter, word in RELATIONSHIPS)
    return (
        f"SELECT source_system, source_record_id, batch_id, {part('library_ecosystem')} "  # noqa: S608
        f"AS library_ecosystem, CASE {part('relationship')} {words} END AS library_relationship, "
        f"{part('technology')} AS technology, {part('technology_version')} AS technology_version "
        "FROM (SELECT source_system, source_record_id, _ingest_batch_id AS batch_id, "
        f"explode({_listed(f'extra_fields.{LIBRARIES_FIELD}')}) AS entry FROM {table} "
        f"WHERE _ingest_batch_id = {latest} "
        f"AND source_record_id LIKE '{GITHUB_REPOSITORY_PREFIX}%') _e"
    )


def _in_repositories(catalog: str, schemas: CanonicalSchemas) -> Tuple[str, str]:
    """The language and the libraries of each repository. The report of the code
    host gives the libraries with their versions. The records a repository's own
    record is connected to give its language, and the libraries its package.json
    names, without a version: such a library is left to the report where the
    report names it, and is direct, since the repository itself names it."""
    table, latest = _latest(catalog, schemas, GITHUB_SOURCE)
    kinds = " ".join(f"WHEN '{held}' THEN '{kind}'" for held, kind in _REPOSITORY_KINDS.items())
    is_library = f"lower(g.entity_type) = '{_LIBRARY_TYPE}'"
    joined = (
        "(SELECT source_system, source_record_id, _ingest_batch_id, "  # noqa: S608
        f"explode({_listed('connections')}) AS connected FROM {table} "
        f"WHERE _ingest_batch_id = {latest} "
        f"AND source_record_id LIKE '{GITHUB_REPOSITORY_PREFIX}%') r "
        f"JOIN {table} g ON g.source_record_id = r.connected "
        f"AND g._ingest_batch_id = {latest} "
        f"AND lower(coalesce(g.entity_type, '')) IN ({_quoted_list(list(_REPOSITORY_KINDS))}) "
        "LEFT JOIN (SELECT DISTINCT source_record_id, technology FROM reported_libraries "
        f"WHERE library_ecosystem = '{NPM}') k ON {is_library} "
        "AND k.source_record_id = r.source_record_id AND k.technology = g.natural_name "
        "WHERE k.technology IS NULL"
    )
    reported = {
        "source_system": "b.source_system",
        "source_record_id": "b.source_record_id",
        "technology": "b.technology",
        "technology_kind": f"'{KIND_LIBRARY}'",
        "technology_version": "b.technology_version",
        "where_found": f"'{REPOSITORY}'",
        "library_ecosystem": "b.library_ecosystem",
        "library_relationship": "b.library_relationship",
        "batch_id": "b.batch_id",
    }
    connected = {
        "source_system": "r.source_system",
        "source_record_id": "r.source_record_id",
        "technology": "g.natural_name",
        "technology_kind": f"CASE lower(g.entity_type) {kinds} END",
        "technology_version": _NO_TEXT,
        "where_found": f"'{REPOSITORY}'",
        "library_ecosystem": f"CASE WHEN {is_library} THEN '{NPM}' END",
        "library_relationship": f"CASE WHEN {is_library} THEN '{DIRECT}' END",
        "batch_id": "r._ingest_batch_id",
    }
    return _row(connected, joined), _row(reported, "reported_libraries b")


def _in_images(catalog: str, schemas: CanonicalSchemas, source: str) -> str:
    """Each image a workload runs. An image is named ``registry/path:tag`` or
    ``registry/path@digest``: the technology is the last part of the path, and
    the tag is shown as a tag. A colon before the last slash is the port of
    the registry and no tag."""
    table, latest = _latest(catalog, schemas, source)
    images = (
        "(SELECT source_system, source_record_id, _ingest_batch_id, trim(listed) AS image, "  # noqa: S608
        "regexp_replace(trim(listed), '@.*$', '') AS undigested FROM ("
        "SELECT source_system, source_record_id, _ingest_batch_id, "
        f"explode({_listed('extra_fields.images')}) AS listed FROM {table} "
        f"WHERE _ingest_batch_id = {latest}) _i WHERE nullif(trim(listed), '') IS NOT NULL) i"
    )
    named = "regexp_extract(regexp_replace(i.undigested, ':[^:/]+$', ''), '([^/]+)$', 1)"
    return _row(
        {
            "source_system": "i.source_system",
            "source_record_id": "i.source_record_id",
            "technology": f"coalesce(nullif({named}, ''), i.image)",
            "technology_kind": f"'{CONTAINER_IMAGE}'",
            "technology_version": _NO_TEXT,
            "where_found": f"'{CONTAINER_IMAGE}'",
            "image": "i.image",
            "image_tag": "nullif(regexp_extract(i.undigested, ':([^:/]+)$', 1), '')",
            "image_digest": "nullif(regexp_extract(i.image, '@(.+)$', 1), '')",
            "batch_id": "i._ingest_batch_id",
        },
        images,
    )


def _on_machines(catalog: str, schemas: CanonicalSchemas) -> str:
    """The software a machine reports as installed. A name and its version are
    one text as the source keeps them, so no version is told from the name."""
    software = quoted(catalog, schemas.gold, VIEW_INSTALLED_SOFTWARE_CURRENT)
    return _row(
        {
            "source_system": f"'{VMWARE_SOURCE}'",
            "source_record_id": "v.machine_source_record_id",
            "technology": "nullif(trim(v.software), '')",
            "technology_kind": f"'{INSTALLED_SOFTWARE}'",
            "technology_version": _NO_TEXT,
            "where_found": f"'{INSTALLED_SOFTWARE}'",
            "batch_id": "v.batch_id",
        },
        f"{software} v",
    )


def _in_cloud(catalog: str, schemas: CanonicalSchemas, service: CloudService) -> str:
    """What the resources of one type of a source report that they run."""
    table, latest = _latest(catalog, schemas, service.source)

    def field(path: str) -> str:
        return _text("c.attributes_json", f"extra_fields.{path}")

    technology = (
        f"'{service.technology}'"
        if service.technology is not None
        else field(str(service.technology_field))
    )
    versions = [field(path) for path in service.version_fields]
    version = (
        f"coalesce({', '.join(versions)})" if len(versions) > 1 else (versions or [_NO_TEXT])[0]
    )
    return _row(
        {
            "source_system": "c.source_system",
            "source_record_id": "c.source_record_id",
            "technology": technology,
            "technology_kind": f"'{service.kind}'",
            "technology_version": version,
            "where_found": f"'{CLOUD_SERVICE}'",
            "batch_id": "c._ingest_batch_id",
        },
        f"{table} c WHERE c._ingest_batch_id = {latest} "
        f"AND lower(coalesce(c.entity_type, '')) = '{service.resource_type}'",
    )


def _found(catalog: str, schemas: CanonicalSchemas, rules: BuildRules) -> str:
    """Every technology found, in the five places, as one set of rows."""
    selects = [
        _stated(catalog, schemas, ARCHITECTURE_SOURCE, DECLARED, KIND_TECHNOLOGY),
        *_in_repositories(catalog, schemas),
        *(_in_images(catalog, schemas, source) for source in IMAGE_SOURCES),
        _on_machines(catalog, schemas),
        _stated(catalog, schemas, SERVICENOW_SOURCE, INSTALLED_SOFTWARE, INSTALLED_SOFTWARE),
        *(_in_cloud(catalog, schemas, service) for service in rules.cloud_services),
    ]
    return " UNION ALL ".join(selects)


def _dependency_status(document: str, current: str) -> str:
    """What the newest run read a repository's dependencies as. One that was not
    asked about, or was in an older run alone, was not read."""
    status = _text(document, f"extra_fields.{STATUS_FIELD}")
    return (
        f"CASE WHEN {current} AND {status} IN ({_quoted_list(DEPENDENCY_STATUSES)}) "
        f"THEN {status} ELSE '{NOT_READ}' END"
    )


def _repository_rows(catalog: str, schemas: CanonicalSchemas) -> str:
    """The libraries the reports name, and the repositories: those the
    architecture files declare for an element and those the code host holds,
    each with what was read of its dependencies. The two are joined as identity
    resolution joins them: by the full name, without regard to case, and
    without the .git some write after it. A link is stated only between two
    readings of the newest run: with either source read earlier or never, the
    row says that it was not read, beside what the older reading held."""
    architecture, declared_in = _latest(catalog, schemas, ARCHITECTURE_SOURCE)
    github, read_in = _latest(catalog, schemas, GITHUB_SOURCE)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    name = f"substr(g.source_record_id, {len(GITHUB_REPOSITORY_PREFIX) + 1})"
    document = "g.attributes_json"
    current = f"coalesce({read_in} >= n.batch_id, false)"
    counted = f"try_cast({_text(document, f'extra_fields.{REPORTED_FIELD}')} AS INT)"
    declared = (
        "SELECT x.enterprise_entity_id AS element_id, "  # noqa: S608
        "regexp_replace(lower(trim(d.listed)), '[.]git$', '') AS repository_key, "
        "trim(d.listed) AS repository, d._ingest_batch_id AS batch_id FROM ("
        "SELECT source_system, source_record_id, _ingest_batch_id, "
        f"explode({_listed('repositories')}) AS listed FROM {architecture} "
        f"WHERE _ingest_batch_id = {declared_in}) d "
        f"JOIN {xref} x ON x.source_system = d.source_system "
        "AND x.source_record_id = d.source_record_id "
        "WHERE nullif(trim(d.listed), '') IS NOT NULL"
    )
    read = (
        f"SELECT lower({name}) AS repository_key, {name} AS repository, "  # noqa: S608
        "x.enterprise_entity_id AS repository_id, "
        f"{_text(document, 'extra_fields.html_url')} AS repository_url, "
        f"g._ingest_batch_id AS batch_id, {_dependency_status(document, current)} "
        f"AS dependency_status, CASE WHEN {current} "
        f"THEN {_text(document, f'extra_fields.{REASON_FIELD}')} END AS dependency_status_reason, "
        f"CASE WHEN {current} THEN {counted} END AS dependencies_reported, "
        f"CASE WHEN {current} AND {counted} IS NOT NULL THEN coalesce(c.listed, 0) END "
        f"AS dependencies_listed FROM {github} g CROSS JOIN newest n "
        f"JOIN {xref} x ON x.source_system = g.source_system "
        "AND x.source_record_id = g.source_record_id "
        "LEFT JOIN (SELECT source_record_id, count(1) AS listed FROM reported_libraries "
        "GROUP BY source_record_id) c ON c.source_record_id = g.source_record_id "
        f"WHERE g._ingest_batch_id = {read_in} "
        f"AND g.source_record_id LIKE '{GITHUB_REPOSITORY_PREFIX}%'"
    )
    # Both sources of a link, read in the newest run.
    both = (
        f"coalesce({declared_in} >= n.batch_id, false) AND coalesce({read_in} >= n.batch_id, false)"
    )
    read_of = ", ".join(f"r.{column}" for column in _READ_OF_A_REPOSITORY)
    return (
        f"reported_libraries AS ({_reported_libraries(catalog, schemas)}), "  # noqa: S608
        f"declared_repositories AS ({declared}), read_repositories AS ({read}), "
        "repository_rows AS ("
        "SELECT d.element_id, d.repository_key, "
        "coalesce(r.repository, d.repository) AS repository, "
        f"r.repository_id, r.repository_url, {read_of}, "
        f"CASE WHEN NOT ({both}) THEN '{NOT_READ}' "
        f"WHEN r.repository_key IS NOT NULL THEN '{LINKED}' ELSE '{NOT_FOUND}' END AS link_status, "
        f"'{BASIS_DECLARED}' AS basis, '{ARCHITECTURE_SOURCE}' AS source_system, d.batch_id, "
        f"{read_in} AS code_host_batch_id "
        "FROM declared_repositories d CROSS JOIN newest n "
        "LEFT JOIN read_repositories r ON r.repository_key = d.repository_key "
        f"UNION ALL SELECT {_NO_TEXT}, r.repository_key, r.repository, r.repository_id, "
        f"r.repository_url, {read_of}, "
        f"CASE WHEN NOT ({both}) THEN '{NOT_READ}' ELSE '{NOT_DECLARED}' END, "
        f"'{BASIS_DISCOVERED}', '{GITHUB_SOURCE}', r.batch_id, r.batch_id "
        "FROM read_repositories r CROSS JOIN newest n "
        "LEFT JOIN declared_repositories d ON d.repository_key = r.repository_key "
        "WHERE d.repository_key IS NULL)"
    )


def technology_rows(catalog: str, schemas: CanonicalSchemas, rules: BuildRules) -> str:
    """The common table expressions of the repositories and the technologies:
    each technology found, on the entity of its record, under the name and the
    version it is compared by, once for each application of the entity."""
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    carried = ", ".join(f"f.{name}" for name in _FOUND_COLUMNS)
    # A name does not tell a product from a client of it: redis 4.6 in a
    # repository is not the Redis 7.2 a design declares, and fastapi is FastAPI.
    # So a library is a technology only where the rules list it. The copy
    # another library brings is not the one a design speaks of.
    found = (
        "SELECT *, CASE WHEN technology_kind <> "  # noqa: S608
        f"'{KIND_LIBRARY}' OR (library_technology IS NOT NULL "
        f"AND library_relationship <> '{TRANSITIVE}') THEN technology_version END "
        f"AS compared_version FROM (SELECT *, {_library_technology(rules)} AS library_technology "
        f"FROM ({_found(catalog, schemas, rules)}) _t) _k"
    )
    return (
        f"{_repository_rows(catalog, schemas)}, found AS ({found}), "  # noqa: S608
        # A repository a declared link of today leads to is the application's of
        # that link too, whether or not it carries a key of its own.
        "reach AS (SELECT entity_id, application_id, application_key, "
        "count(1) OVER (PARTITION BY entity_id) AS applications FROM ("
        "SELECT entity_id, application_id, application_key FROM lift "
        "UNION SELECT m.repository_id, l.application_id, l.application_key "
        "FROM repository_rows m JOIN lift l ON l.entity_id = m.element_id "
        f"WHERE m.link_status = '{LINKED}') _r), "
        f"placed AS (SELECT x.enterprise_entity_id AS element_id, {carried}, "
        f"CASE f.where_found WHEN '{DECLARED}' THEN '{BASIS_DECLARED}' "
        f"ELSE '{BASIS_DISCOVERED}' END AS basis, "
        f"coalesce(f.library_technology, {_key('f.technology', rules)}) AS technology_key, "
        f"f.technology_kind <> '{KIND_LIBRARY}' OR f.library_technology IS NOT NULL "
        "AS is_the_technology, "
        f"{_version_key('f.compared_version')} AS version_key, "
        f"{_version_epoch('f.compared_version')} AS version_epoch, "
        f"{_version_stage('f.compared_version')} AS version_stage "
        f"FROM found f JOIN {xref} x ON x.source_system = f.source_system "
        "AND x.source_record_id = f.source_record_id WHERE f.technology IS NOT NULL), "
        "scoped AS (SELECT p.*, l.application_id, l.application_key, l.applications, "
        # A technology of no application is compared on its own entity.
        "coalesce(l.application_id, p.element_id) AS scope_id, "
        "coalesce(p.batch_id >= n.batch_id, false) AS read_now "
        "FROM placed p CROSS JOIN newest n LEFT JOIN reach l ON l.entity_id = p.element_id)"
    )


def _compared(side: str, other: str) -> str:
    """For each technology of a scope, by basis and version, the rows of the
    other basis and those among them whose version is another one. ``side``
    and ``other`` say which rows are compared and with which. Only rows of the
    newest run are compared: an older reading is no statement about today, and
    is counted apart so that a row is not called the only one beside it."""
    # Each key ends in a dot, so one begins the other only at a dot. A
    # version that is not compared has no key, and neither differs nor agrees.
    fits = (
        "(substr(a.version_key, 1, length(b.version_key)) = b.version_key "
        "OR substr(b.version_key, 1, length(a.version_key)) = a.version_key)"
    )
    # An epoch on one side alone settles nothing: no source says what the
    # version without one would be written with.
    one_sided = (
        "((a.version_epoch = '' OR b.version_epoch = '') AND a.version_epoch <> b.version_epoch)"
    )
    differs = (
        f"b.read_now AND NOT {one_sided} AND (a.version_epoch <> b.version_epoch OR NOT {fits})"
    )
    # Numbers that fit under one epoch agree only as the same release: a
    # pre-release is no release, and of two pre-releases neither is read as
    # the earlier. Numbers that do not fit differ, which is asked first.
    agrees = (
        "b.read_now AND a.version_epoch = b.version_epoch AND a.version_stage = b.version_stage"
    )
    other_version = (
        f"CASE WHEN {differs} THEN concat(b.technology_version, ' (', b.where_found, ', ', "
        "b.source_system, ')') END"
    )
    return (
        "SELECT a.scope_id, a.technology_key, a.basis, a.version_key, a.version_epoch, "  # noqa: S608
        "a.version_stage, "
        "count(CASE WHEN b.read_now THEN 1 END) AS counterparts, "
        "count(CASE WHEN NOT b.read_now THEN 1 END) AS unread, "
        "count(CASE WHEN b.read_now THEN b.version_key END) AS versioned, "
        f"count(CASE WHEN {differs} THEN 1 END) AS differing, "
        f"count(CASE WHEN {agrees} THEN 1 END) AS agreeing, "
        f"array_join(array_sort(collect_set({other_version})), '; ') AS differs_from "
        "FROM (SELECT DISTINCT scope_id, technology_key, basis, version_key, version_epoch, "
        "version_stage FROM scoped "
        f"WHERE {side} AND read_now) a LEFT JOIN (SELECT DISTINCT scope_id, technology_key, "
        "basis, version_key, version_epoch, version_stage, technology_version, where_found, "
        "source_system, read_now "
        f"FROM scoped WHERE {other}) b ON b.scope_id = a.scope_id "
        "AND b.technology_key = a.technology_key AND b.basis <> a.basis "
        "GROUP BY a.scope_id, a.technology_key, a.basis, a.version_key, a.version_epoch, "
        "a.version_stage"
    )


def _readings(catalog: str, schemas: CanonicalSchemas, sources: Mapping[str, Sequence[str]]) -> str:
    """For each basis, how many of its sources gave a batch in the newest run."""
    listed = " UNION ALL ".join(
        f"SELECT '{basis}' AS basis, {_latest(catalog, schemas, source)[1]} AS batch_id"  # noqa: S608
        for basis, named in sources.items()
        for source in named
    )
    return (
        "SELECT r.basis, count(CASE WHEN r.batch_id >= n.batch_id THEN 1 END) AS sources "  # noqa: S608
        f"FROM ({listed}) r CROSS JOIN newest n GROUP BY r.basis"
    )


def _catalogue(catalog: str, schemas: CanonicalSchemas, rules: BuildRules) -> str:
    """The technology catalogue of the architecture files, by the name a
    technology is compared under: its status and what replaces it."""
    table, latest = _latest(catalog, schemas, ARCHITECTURE_SOURCE)
    status = _text("attributes_json", "extra_fields.technology_status")
    replacement = _text("attributes_json", "extra_fields.technology_replacement")
    entries = (
        f"SELECT {_key('natural_name', rules)} AS technology_key, "  # noqa: S608
        f"CASE WHEN {status} IN ({_quoted_list(_CATALOGUE_STATUSES)}) THEN {status} END "
        f"AS catalogue_status, {replacement} AS catalogue_replacement "
        f"FROM {table} CROSS JOIN newest n WHERE _ingest_batch_id = {latest} "
        # A catalogue of an older run is not the catalogue of today.
        "AND _ingest_batch_id >= n.batch_id "
        f"AND lower(coalesce(entity_type, '')) = '{TECHNOLOGY_STANDARD_TYPE.lower()}' "
        "AND natural_name IS NOT NULL"
    )
    return (
        # Two entries under one name: the more severe status is shown.
        "SELECT technology_key, max(catalogue_status) AS catalogue_status, "  # noqa: S608
        f"max(catalogue_replacement) AS catalogue_replacement FROM ({entries}) _c "
        "GROUP BY technology_key"
    )


def technologies(
    catalog: str,
    schemas: CanonicalSchemas,
    rules: BuildRules,
    columns: Sequence[str],
    installed: bool,
) -> str:
    """The technologies of each application. With ``installed`` the software
    installed on its machines, each compared with what is declared; without,
    everything else, compared among itself, so that the rows every reader is
    given say nothing of what is installed where."""
    is_installed = f"where_found = '{INSTALLED_SOFTWARE}'"
    if installed:
        side, other = is_installed, f"where_found = '{DECLARED}'"
        discovering: Tuple[str, ...] = INSTALLED_SOURCES
    else:
        side = other = f"where_found <> '{INSTALLED_SOFTWARE}'"
        discovering = (GITHUB_SOURCE, *IMAGE_SOURCES, *rules.cloud_sources)
    sources = {BASIS_DECLARED: (ARCHITECTURE_SOURCE,), BASIS_DISCOVERED: discovering}
    comparison = (
        # A row of an older run is compared with nothing. A row whose other
        # basis names the technology in an older run only, or had no source
        # read in the newest run, is not called the only statement.
        f"CASE WHEN NOT s.read_now THEN '{SIDE_NOT_READ}' "
        "WHEN coalesce(c.counterparts, 0) = 0 THEN CASE "
        f"WHEN c.unread > 0 OR coalesce(o.sources, 0) = 0 THEN '{SIDE_NOT_READ}' "
        f"WHEN s.basis = '{BASIS_DECLARED}' THEN '{DECLARED_ONLY}' "
        f"ELSE '{DISCOVERED_ONLY}' END "
        f"WHEN c.versioned = 0 THEN '{NOT_COMPARED}' "
        f"WHEN c.differing > 0 THEN '{DIFFERS}' "
        # A version that neither differs nor agrees leaves the row unsettled,
        # and a row without a comparable version agrees with none.
        f"WHEN c.agreeing < c.versioned THEN '{NOT_COMPARED}' ELSE '{AGREES}' END"
    )
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "s.application_id",
        "application_key": "s.application_key",
        "application_attribution": attribution("s"),
        "element_enterprise_entity_id": "s.element_id",
        "technology": "s.technology",
        "technology_kind": "s.technology_kind",
        "technology_version": f"coalesce(s.technology_version, '{NOT_REPORTED}')",
        "where_found": "s.where_found",
        "basis": "s.basis",
        "source_system": "s.source_system",
        "image": "s.image",
        "image_tag": "s.image_tag",
        "image_digest": "s.image_digest",
        "library_ecosystem": "s.library_ecosystem",
        "library_relationship": "s.library_relationship",
        "version_comparison": comparison,
        # A row of an older run is compared with nothing, so it differs from none.
        "differs_from": "CASE WHEN s.read_now AND c.differing > 0 THEN c.differs_from END",
        "catalogue_status": (
            f"CASE WHEN k.technology_key IS NOT NULL AND NOT s.is_the_technology "
            f"THEN '{NOT_TOLD}' ELSE coalesce(k.catalogue_status, "
            f"CASE WHEN m.entries > 0 THEN '{UNCATALOGUED}' "
            f"WHEN coalesce(d.sources, 0) = 0 THEN '{NOT_READ}' ELSE '{NOT_REPORTED}' END) END"
        ),
        "catalogue_replacement": "CASE WHEN s.is_the_technology THEN k.catalogue_replacement END",
        "batch_id": "s.batch_id",
    }
    return (
        f"{common(catalog, schemas, rules)}, {technology_rows(catalog, schemas, rules)}, "  # noqa: S608
        f"compared AS ({_compared(side, other)}), "
        f"readings AS ({_readings(catalog, schemas, sources)}), "
        f"catalogue AS ({_catalogue(catalog, schemas, rules)}) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        f"FROM scoped s LEFT JOIN compared c ON c.scope_id = s.scope_id "
        "AND c.technology_key = s.technology_key AND c.basis = s.basis "
        "AND coalesce(c.version_key, '') = coalesce(s.version_key, '') "
        "AND coalesce(c.version_epoch, '') = coalesce(s.version_epoch, '') "
        "AND coalesce(c.version_stage, '') = coalesce(s.version_stage, '') "
        "LEFT JOIN catalogue k ON k.technology_key = s.technology_key "
        "LEFT JOIN readings o ON o.basis <> s.basis "
        f"LEFT JOIN readings d ON d.basis = '{BASIS_DECLARED}' "
        "CROSS JOIN (SELECT count(1) AS entries FROM catalogue) m "
        f"WHERE s.{side}"
    )


def _seen(catalog: str, schemas: CanonicalSchemas) -> str:
    """The newest run a source asserted each entity in."""
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    return (
        "SELECT enterprise_entity_id AS entity_id, max(last_seen_batch_id) AS batch_id "  # noqa: S608
        f"FROM {xref} GROUP BY enterprise_entity_id"
    )


def _declared_elements(catalog: str, schemas: CanonicalSchemas) -> str:
    """The entities an architecture file declares, with the worst catalogue
    status among the technologies each declares."""
    table, latest = _latest(catalog, schemas, ARCHITECTURE_SOURCE)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    status = _text("c.attributes_json", "technology_catalog_status")
    return (
        "SELECT x.enterprise_entity_id AS entity_id, "  # noqa: S608
        f"max({status}) AS catalogue_status FROM {table} c "
        f"JOIN {xref} x ON x.source_system = c.source_system "
        "AND x.source_record_id = c.source_record_id "
        f"WHERE c._ingest_batch_id = {latest} GROUP BY x.enterprise_entity_id"
    )


def components(
    catalog: str, schemas: CanonicalSchemas, rules: BuildRules, columns: Sequence[str]
) -> str:
    """The systems, containers and components: each entity of a C4 level the
    rules name, once for each application it is a part of."""
    levels = _quoted_list(rules.component_levels)
    declared_in = _latest(catalog, schemas, ARCHITECTURE_SOURCE)[1]
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "l.application_id",
        "application_key": "l.application_key",
        "application_attribution": attribution("l"),
        "element_enterprise_entity_id": "e.enterprise_entity_id",
        "parent_enterprise_entity_id": "coalesce(p.parent_id, q.parent_id)",
        "c4_level": "e.c4_level",
        "entity_type": "e.entity_type",
        "containment_depth": "l.depth",
        "pattern_id": "e.pattern_id",
        "pattern_role": "e.pattern_role",
        "pattern_conformance": f"coalesce(e.pattern_conformance, '{NOT_REPORTED}')",
        # What the files said in an older run is not their statement today,
        # though another source still holds the entity.
        "technology_catalog_status": (
            f"CASE WHEN {declared_in} >= n.batch_id "
            f"THEN coalesce(d.catalogue_status, '{NOT_REPORTED}') ELSE '{NOT_READ}' END"
        ),
        # A level is stated in a file or a design; no source discovers one.
        "basis": f"'{BASIS_DECLARED}'",
        "contributing_sources": "e.contributing_sources",
        "last_seen_batch_id": "s.batch_id",
    }
    return (
        f"{common(catalog, schemas, rules)}, "  # noqa: S608
        f"declared AS ({_declared_elements(catalog, schemas)}), "
        f"seen AS ({_seen(catalog, schemas)}), "
        # The parent is the one a step nearer the application, on the shortest
        # way down to the element; of several, the first by ID. The
        # relationships view holds them all.
        "parents AS (SELECT c.target_id AS entity_id, l.application_id, "
        "min(c.source_id) AS parent_id FROM contained c "
        "JOIN lift l ON l.entity_id = c.source_id "
        "JOIN lift lc ON lc.entity_id = c.target_id AND lc.application_id = l.application_id "
        "WHERE l.depth = lc.depth - 1 GROUP BY c.target_id, l.application_id), "
        "levelled AS (SELECT c.target_id AS entity_id, min(c.source_id) AS parent_id "
        "FROM contained c JOIN entities pe ON pe.enterprise_entity_id = c.source_id "
        f"WHERE pe.c4_level IN ({levels}) GROUP BY c.target_id) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        "FROM entities e CROSS JOIN newest n "
        "LEFT JOIN lift l ON l.entity_id = e.enterprise_entity_id "
        "LEFT JOIN declared d ON d.entity_id = e.enterprise_entity_id "
        "LEFT JOIN seen s ON s.entity_id = e.enterprise_entity_id "
        "LEFT JOIN parents p ON p.entity_id = e.enterprise_entity_id "
        "AND p.application_id = l.application_id "
        "LEFT JOIN levelled q ON q.entity_id = e.enterprise_entity_id "
        f"WHERE e.c4_level IN ({levels}) AND {_NO_PERSON}"
    )


def _interface_rows(catalog: str, schemas: CanonicalSchemas) -> str:
    """Each interface an architecture file declares, on the entity of its element."""
    table, latest = _latest(catalog, schemas, ARCHITECTURE_SOURCE)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    return (
        "SELECT x.enterprise_entity_id AS element_id, i.source_system, "  # noqa: S608
        f"{_text('i.stated', 'id')} AS interface_id, "
        f"{_text('i.stated', 'kind')} AS interface_kind, "
        f"{_text('i.stated', 'protocol')} AS interface_protocol, "
        f"{_text('i.stated', 'authentication')} AS interface_authentication, "
        f"{_text('i.stated', 'specPath')} AS interface_specification, "
        "i._ingest_batch_id AS batch_id FROM ("
        "SELECT source_system, source_record_id, _ingest_batch_id, "
        f"explode({_listed('security_interfaces')}) AS stated FROM {table} "
        f"WHERE _ingest_batch_id = {latest}) i "
        f"JOIN {xref} x ON x.source_system = i.source_system "
        "AND x.source_record_id = i.source_record_id "
        f"WHERE {_text('i.stated', 'id')} IS NOT NULL"
    )


def interfaces(
    catalog: str, schemas: CanonicalSchemas, rules: BuildRules, columns: Sequence[str]
) -> str:
    """The interfaces declared on the elements, once for each application."""
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "l.application_id",
        "application_key": "l.application_key",
        "application_attribution": attribution("l"),
        "element_enterprise_entity_id": "i.element_id",
        "interface_id": "i.interface_id",
        "interface_kind": f"coalesce(i.interface_kind, '{NOT_REPORTED}')",
        "interface_protocol": f"coalesce(i.interface_protocol, '{NOT_REPORTED}')",
        "interface_authentication": f"coalesce(i.interface_authentication, '{NOT_REPORTED}')",
        "interface_specification": "i.interface_specification",
        "basis": f"'{BASIS_DECLARED}'",
        "source_system": "i.source_system",
        "batch_id": "i.batch_id",
    }
    return (
        f"{common(catalog, schemas, rules)}, "  # noqa: S608
        f"stated AS ({_interface_rows(catalog, schemas)}) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        "FROM stated i LEFT JOIN lift l ON l.entity_id = i.element_id"
    )


def repositories(
    catalog: str, schemas: CanonicalSchemas, rules: BuildRules, columns: Sequence[str]
) -> str:
    """The link from an element to its repository, and the repositories of an
    application no element of it declares. A row is the application's through its
    element, or through the repository where the element has none."""
    carried = ", ".join(
        f"m.{name}"
        for name in ("repository", "repository_id", "repository_url", *_READ_OF_A_REPOSITORY)
    )
    placed = (
        "SELECT m.*, coalesce(le.application_id, lr.application_id) AS application_id, "  # noqa: S608
        "coalesce(le.application_key, lr.application_key) AS application_key, "
        "coalesce(le.applications, lr.applications, 0) AS applications "
        "FROM repository_rows m LEFT JOIN lift le ON le.entity_id = m.element_id "
        "LEFT JOIN lift lr ON lr.entity_id = m.repository_id AND le.entity_id IS NULL"
    )
    # A repository the design of another application declares is still of the one
    # whose key it carries, and that one is told what was read of it.
    keyed = (
        f"SELECT DISTINCT {_NO_TEXT} AS element_id, {carried}, "  # noqa: S608
        f"CASE m.link_status WHEN '{LINKED}' THEN '{NOT_DECLARED}' ELSE m.link_status END "
        f"AS link_status, '{BASIS_DISCOVERED}' AS basis, '{GITHUB_SOURCE}' AS source_system, "
        "m.code_host_batch_id AS batch_id, m.code_host_batch_id, "
        "l.application_id, l.application_key, l.applications "
        "FROM placed m JOIN lift l ON l.entity_id = m.repository_id "
        "LEFT JOIN placed o ON o.repository_key = m.repository_key "
        "AND o.application_id = l.application_id WHERE o.repository_key IS NULL"
    )
    listed = (
        f"element_id, {carried.replace('m.', '')}, link_status, basis, source_system, "
        "batch_id, code_host_batch_id, application_id, application_key, applications"
    )
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "m.application_id",
        "application_key": "m.application_key",
        "application_attribution": (
            f"CASE WHEN m.applications > 1 THEN '{AMBIGUOUS}' "
            f"WHEN m.application_id IS NOT NULL THEN '{ATTRIBUTED}' ELSE '{NOT_ATTRIBUTED}' END"
        ),
        "element_enterprise_entity_id": "m.element_id",
        "repository": "m.repository",
        "repository_enterprise_entity_id": "m.repository_id",
        "repository_url": "m.repository_url",
        "link_status": "m.link_status",
        "basis": "m.basis",
        "source_system": "m.source_system",
        "batch_id": "m.batch_id",
        "code_host_batch_id": "m.code_host_batch_id",
        "dependency_status": f"coalesce(m.dependency_status, '{NOT_READ}')",
        "dependency_status_reason": "m.dependency_status_reason",
        "dependencies_reported": "m.dependencies_reported",
        "dependencies_listed": "m.dependencies_listed",
    }
    return (
        f"{common(catalog, schemas, rules)}, {_repository_rows(catalog, schemas)}, "  # noqa: S608
        f"placed AS ({placed}), keyed AS ({keyed}) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        f"FROM (SELECT {listed} FROM placed UNION ALL SELECT {listed} FROM keyed) m"
    )


def area_sources(rules: BuildRules) -> Dict[str, Tuple[str, ...]]:
    """The sources each area of the build is read from, in the views' order."""
    architecture = (ARCHITECTURE_SOURCE,)
    return {
        AREA_COMPONENTS: architecture,
        DECLARED: architecture,
        REPOSITORY: (GITHUB_SOURCE,),
        AREA_LIBRARIES: (GITHUB_SOURCE,),
        CONTAINER_IMAGE: IMAGE_SOURCES,
        INSTALLED_SOFTWARE: INSTALLED_SOURCES,
        CLOUD_SERVICE: rules.cloud_sources,
        AREA_INTERFACES: architecture,
    }


def coverage(
    catalog: str, schemas: CanonicalSchemas, rules: BuildRules, columns: Sequence[str]
) -> str:
    """Each application once for each area of its build and each source the
    area is read from: whether the source was read in the newest run, and if
    it was, whether anything was found, and if nothing was, whether the source
    holds the application at all. The area of the libraries is there only
    where the reports of the repositories were asked for."""
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    listed = " UNION ALL ".join(
        f"SELECT '{area}' AS area, '{source}' AS source_system, "  # noqa: S608
        f"{_latest(catalog, schemas, source)[1]} AS batch_id"
        for area, sources in area_sources(rules).items()
        if area != AREA_LIBRARIES
        for source in sources
    )
    levels = _quoted_list(rules.component_levels)
    github, read_in = _latest(catalog, schemas, GITHUB_SOURCE)
    # The area of the libraries is there once the newest reading of the code host
    # asked for the reports. Where the switch is off nobody asked, and an area
    # that says Not read would take an answer away that was whole before.
    asked = (
        f"SELECT '{AREA_LIBRARIES}', '{GITHUB_SOURCE}', max(_ingest_batch_id) FROM {github} "  # noqa: S608
        f"WHERE _ingest_batch_id = {read_in} AND "
        f"{_text('attributes_json', f'extra_fields.{STATUS_FIELD}')} "
        f"IN ({_quoted_list(DEPENDENCY_STATUSES)}) HAVING count(1) > 0"
    )
    # The repositories an element of an application declares and no link of today
    # leads to: the code host showed none of that name, or one side was not read.
    astray = (
        "SELECT l.application_id, m.repository_key, m.link_status FROM repository_rows m "  # noqa: S608
        "JOIN lift l ON l.entity_id = m.element_id "
        "LEFT JOIN reach k ON k.entity_id = m.repository_id "
        "AND k.application_id = l.application_id WHERE k.entity_id IS NULL"
    )
    # The repositories that carry the key of an application and are tied to it by
    # nothing, as where two applications share the key: a shared key links none.
    # The code host was read, and whose they are cannot be told.
    untied = (
        "SELECT a.application_id, g.repository_key FROM ("  # noqa: S608
        f"SELECT source_system, source_record_id, "
        f"lower(substr(source_record_id, {len(GITHUB_REPOSITORY_PREFIX) + 1})) AS repository_key, "
        f"explode({all_sql(_token(GITHUB_SOURCE), APM)}) AS application_key FROM {github} "
        f"WHERE _ingest_batch_id = {read_in} "
        f"AND source_record_id LIKE '{GITHUB_REPOSITORY_PREFIX}%') g "
        "JOIN applications a ON a.application_key = g.application_key "
        f"JOIN {xref} x ON x.source_system = g.source_system "
        "AND x.source_record_id = g.source_record_id "
        "LEFT JOIN reach k ON k.entity_id = x.enterprise_entity_id "
        "AND k.application_id = a.application_id WHERE k.entity_id IS NULL"
    )
    # The repositories of each application that may hold more than was found.
    # Of the libraries: each one not read whole, and each astray. Of what a
    # repository is written in: each one whose link was not read, since of one
    # that is not found the code host has answered. Of both: each one untied.
    unread = (
        "SELECT application_id, area, count(DISTINCT repository_key) AS things FROM ("  # noqa: S608
        f"SELECT l.application_id, '{AREA_LIBRARIES}' AS area, r.repository_key "
        "FROM read_repositories r JOIN reach l ON l.entity_id = r.repository_id "
        f"WHERE r.dependency_status <> '{READ}' "
        f"UNION ALL SELECT application_id, '{AREA_LIBRARIES}', repository_key FROM astray "
        f"UNION ALL SELECT application_id, '{REPOSITORY}', repository_key FROM astray "
        f"WHERE link_status = '{NOT_READ}' "
        f"UNION ALL SELECT application_id, '{AREA_LIBRARIES}', repository_key FROM untied "
        f"UNION ALL SELECT application_id, '{REPOSITORY}', repository_key FROM untied"
        ") _u GROUP BY application_id, area"
    )
    facts = (
        "SELECT application_id, where_found AS area, source_system, count(1) AS facts FROM ("  # noqa: S608
        "SELECT DISTINCT application_id, element_id, where_found, source_system, "
        "technology_key, coalesce(version_key, '') AS version_key, "
        "coalesce(version_epoch, '') AS version_epoch, "
        "coalesce(version_stage, '') AS version_stage, "
        "coalesce(image, '') AS image FROM scoped) _f "
        "GROUP BY application_id, where_found, source_system "
        f"UNION ALL SELECT l.application_id, '{AREA_INTERFACES}', i.source_system, count(1) "
        "FROM stated i JOIN lift l ON l.entity_id = i.element_id "
        "GROUP BY l.application_id, i.source_system "
        # As many as the view of technologies lists, from a report or package.json.
        f"UNION ALL SELECT application_id, '{AREA_LIBRARIES}', source_system, count(1) "
        f"FROM scoped WHERE technology_kind = '{KIND_LIBRARY}' "
        "GROUP BY application_id, source_system "
        # The application is a system itself; its parts are what is below it.
        f"UNION ALL SELECT l.application_id, '{AREA_COMPONENTS}', '{ARCHITECTURE_SOURCE}', "
        "count(1) FROM lift l JOIN entities e ON e.enterprise_entity_id = l.entity_id "
        f"WHERE l.depth >= 1 AND e.c4_level IN ({levels}) AND {_NO_PERSON} "
        "GROUP BY l.application_id"
    )
    things = (
        "SELECT l.application_id, r.area, r.source_system, "  # noqa: S608
        "count(DISTINCT l.entity_id) AS things FROM reach l "
        f"JOIN {xref} x ON x.enterprise_entity_id = l.entity_id "
        "JOIN areas r ON r.source_system = x.source_system "
        # The record the CMDB holds of the application is no machine of it.
        f"WHERE NOT (r.area = '{INSTALLED_SOFTWARE}' AND l.entity_id = l.application_id) "
        "GROUP BY l.application_id, r.area, r.source_system"
    )
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "a.application_id",
        "application_key": "a.application_key",
        "build_area": "r.area",
        "source_system": "r.source_system",
        "build_status": (
            # A reading older than the newest run is no answer about today.
            f"CASE WHEN r.batch_id IS NULL OR r.batch_id < n.batch_id THEN '{NOT_READ}' "
            f"WHEN coalesce(f.facts, 0) > 0 THEN '{FOUND}' "
            # A repository that was not read may hold what no other does.
            f"WHEN u.things > 0 THEN '{NOT_READ}' "
            f"WHEN coalesce(t.things, 0) > 0 THEN '{NOT_REPORTED}' ELSE '{NONE_FOUND}' END"
        ),
        "facts_found": "coalesce(f.facts, 0)",
        "things_read": "coalesce(t.things, 0)",
        "things_not_read": (
            f"CASE WHEN r.area IN ('{AREA_LIBRARIES}', '{REPOSITORY}') "
            "AND r.batch_id >= n.batch_id "
            "THEN coalesce(u.things, 0) END"
        ),
        "last_read_batch_id": "r.batch_id",
    }
    return (
        f"{common(catalog, schemas, rules)}, {technology_rows(catalog, schemas, rules)}, "  # noqa: S608
        f"stated AS ({_interface_rows(catalog, schemas)}), "
        f"areas AS ({listed} UNION ALL {asked}), "
        f"facts AS ({facts}), things AS ({things}), "
        f"astray AS ({astray}), untied AS ({untied}), unread AS ({unread}) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        "FROM applications a CROSS JOIN areas r CROSS JOIN newest n "
        "LEFT JOIN facts f ON f.application_id = a.application_id AND f.area = r.area "
        "AND f.source_system = r.source_system "
        "LEFT JOIN things t ON t.application_id = a.application_id AND t.area = r.area "
        "AND t.source_system = r.source_system "
        "LEFT JOIN unread u ON u.application_id = a.application_id AND u.area = r.area"
    )
