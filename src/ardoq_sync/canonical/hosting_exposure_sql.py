"""The statements of the hosting and exposure views (ADR 0076).

Each function gives the body of one view of
``ardoq_sync.canonical.hosting_exposure_views``. Every fact is one a source
already staged: the current entities and relationships, and the newest batch of
each source's cleansed records. Nothing is worked out that the run did not
state: a link the run did not confirm has no end, and a value no source gave
is ``Not reported``.

Statement text is built only from constants, the checked rules and validated
names: a value of a record is never part of it.
"""

from typing import List, Mapping, Sequence, Tuple

from ardoq_sync.architecture.drift import PROVIDER_ID_FIELDS
from ardoq_sync.canonical import classification as classes
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.layout import ACTIVE, SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.relationships import CONTAINS, REALIZED_BY
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.hosting_exposure.rules import (
    ADDRESS_INTERNAL,
    ADDRESS_PUBLIC,
    BASIS_DECLARED,
    BASIS_OBSERVED,
    REQUIRES_ENTRY_POINTS,
    REQUIRES_PORTS,
    ROLE_ENTRY_POINT,
    ROLE_PUBLIC_ADDRESS,
    ROLE_RESOURCE,
    SERVICE_ADDRESS_FIELD,
    STATED,
    ExposureReason,
    HostingRules,
    HostingRulesError,
)
from ardoq_sync.source_descriptors import TRAIT_CLOUD, table_tokens_with

NOT_REPORTED = "Not reported"
NOT_READ = "Not read"
NONE_FOUND = "None found"
FOUND = "Found"
EXPOSED = "Internet exposed"
# The four answers on reach, by how much they say: the highest among a
# resource's records, and among an application's resources, is the one given.
# What was not read outranks what was read and not said, so that neither is
# ever hidden behind a resource that was read and found closed.
STATUS_RANK: Mapping[str, int] = {EXPOSED: 3, NOT_READ: 2, NOT_REPORTED: 1, NONE_FOUND: 0}
EXPOSURE_STATUSES: Tuple[str, ...] = tuple(STATUS_RANK)
YES, NO = "Yes", "No"

DEPLOYED_IN = "DEPLOYED_IN"
ARCHITECTURE_SOURCE = "ArchitectureAsCode"
KUBERNETES_SOURCE = "Kubernetes"
TERRAFORM_SOURCE = "TerraformCloud"
# The types of a cluster's records, case-folded as a cleansed table holds them.
CLUSTER_TYPE = "kubernetescluster"
INGRESS_TYPE = "kubernetesingress"
SERVICE_TYPE = "kubernetesservice"
LOAD_BALANCER = "LoadBalancer"
MANAGED_RESOURCE_TYPE = "terraformresource"
# Where an architecture element keeps the nodes it is deployed on.
DEPLOYED_ON_PATH = "$.deployedOn"
# What the exposure assessment writes on a cloud's record (ADR 0049).
_STATE_EXPOSED, _STATE_CLOSED = "Internet exposed", "Not exposed"

# The links between sources the run states on its records, by what each says.
LINK_CLUSTER_IS = "CLUSTER_IS_CLOUD_RESOURCE"
LINK_CLUSTER_RUNS_ON = "CLUSTER_RUNS_ON_INSTANCE"
LINK_MANAGED_AS = "MANAGED_AS_CODE"
LINK_TYPES: Tuple[str, ...] = (LINK_CLUSTER_IS, LINK_CLUSTER_RUNS_ON, LINK_MANAGED_AS)
# What the run concludes of a cluster's cloud footing, in its own words: that it
# confirmed the managed cluster, that it took the machines on the nodes' word
# without one, or that it found nothing the cluster stands on. The run writes
# the second with an apostrophe between its two parts, which no statement can
# quote: it is matched in its parts and shown without the mark.
CLUSTER_CONFIRMED: Tuple[str, ...] = ("Linked", "Partly linked", "Found, no reference type")
CLUSTER_ON_WORD_PARTS: Tuple[str, str] = ("Linked on the nodes", " word")
CLUSTER_ON_WORD = "".join(CLUSTER_ON_WORD_PARTS)
CLUSTER_NOTHING_FOUND: Tuple[str, ...] = (
    "Not confirmed",
    "Not in inventory",
    "Provider not read this run",
)
CLUSTER_STATUSES: Tuple[str, ...] = (*CLUSTER_CONFIRMED, CLUSTER_ON_WORD, *CLUSTER_NOTHING_FOUND)
# What a status that is none of the run's words is shown as: never its text.
NOT_RECOGNISED = "Not recognised"
MANAGED_LINKED = "Linked"
# The runtime provider a cluster or a managed resource names, and its source.
PROVIDER_SOURCES: Mapping[str, str] = {"aws": "AWS", "azure": "Azure", "gcp": "GCP", "oci": "OCI"}
# The type a provider's inventory lists a managed cluster under.
MANAGED_CLUSTER_TYPES: Mapping[str, Tuple[str, ...]] = {
    "azure": (
        "microsoft.containerservice/managedclusters",
        "microsoft.redhatopenshift/openshiftclusters",
        "microsoft.redhatopenshift/hcpopenshiftclusters",
    ),
    "aws": ("aws-eks-cluster",),
    "gcp": ("container.googleapis.com/cluster",),
    "oci": ("clusterscluster",),
}

LINK_TAGGED = "Tagged with the application key"
LINK_MAY_REACH = "Granted on a resource of the application"
LINK_RUNS_AS = "A resource of the application runs as it"
IDENTITY_LINKS: Tuple[str, ...] = (LINK_TAGGED, LINK_MAY_REACH, LINK_RUNS_AS)
# The applications an identity's own record names, of the resources that run as
# it, by the source that writes the list.
_RUNS_AS_APPLICATIONS: Mapping[str, str] = {
    "AwsIam": "aws_iam_resource_applications",
    "OCIIdentity": "oci_identity_resource_applications",
}
# The resources a Google Cloud service account's record names as running as it.
_GCP_IDENTITY_SOURCE, _GCP_RUNNERS = "GCPIdentity", "gcp_identity_runner_names"

PARTLY_READ = "Partly read"
HOSTING_STATUSES: Tuple[str, ...] = (FOUND, NONE_FOUND, PARTLY_READ, NOT_READ)


def _literals(values: Sequence[str]) -> str:
    """The values as SQL literals. Each is a word of the checked rules or a
    constant of this module; one that holds a quote or a backslash is refused,
    since the two back ends do not read an escaped one alike."""
    for value in values:
        if "'" in value or "\\" in value:
            raise HostingRulesError(f"{value!r} cannot be quoted in a statement.")
    return ", ".join(f"'{value}'" for value in values)


def _text(name: str) -> str:
    """A text field of a cleansed row's extra fields, or null."""
    return f"nullif(trim(get_json_object(attributes_json, '$.extra_fields.{name}')), '')"


def _texts(name: str) -> str:
    """A list field of a cleansed row's extra fields, as an array of text."""
    return f"from_json(get_json_object(attributes_json, '$.extra_fields.{name}'), 'ARRAY<STRING>')"


def _latest(catalog: str, schemas: CanonicalSchemas, source: str) -> Tuple[str, str]:
    """A source's cleansed table and its newest batch, one that held no record too."""
    token = SOURCE_TABLE_TOKENS.get(source)
    if token is None:
        raise HostingRulesError(f"The hosting rules name {source}, which is no source.")
    table = clean_table(catalog, schemas, token)
    latest = latest_source_batch_sql(
        KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[token]
    )
    return table, latest


def _newest(catalog: str, schemas: CanonicalSchemas, source: str) -> Tuple[str, str]:
    """A source's cleansed table and the condition that keeps its newest batch."""
    table, latest = _latest(catalog, schemas, source)
    return table, f"_ingest_batch_id = {latest}"


def _whole(value: str, pattern: str) -> str:
    """``value`` where the whole of it is of ``pattern``, else null. The match is
    compared with the value, since an end of text is not the same place to the
    two back ends when a line break ends it."""
    return f"CASE WHEN regexp_extract({value}, '{pattern}', 0) = {value} THEN {value} END"


# The account a cloud's record is in, read from the ID its provider gives it;
# an ID of another form gives none. Azure: the subscription an ID begins with.
# AWS: the twelve digits of the account in an ARN; an ARN without them, as a
# bucket's is, and a record without an ARN, as an instance's is, give none.
# Google Cloud: the project a full resource name begins with after its
# service, an ID or a number and never the wildcard of a name. Oracle Cloud:
# the compartment, which is the OCID of a compartment or of the tenancy
# (ocid1.<type>.<realm>.[region][.future use].<unique ID>).
_SCOPE_SQL: Mapping[str, str] = {
    "Azure": f"regexp_extract(lower({_text('azure_id')}), '^/subscriptions/([^/]+)/', 1)",
    "AWS": (
        "regexp_extract(get_json_object(attributes_json, '$.extra_fields.properties.Arn'), "
        "'^arn:[^:]*:[^:]*:[^:]*:([0-9]{12}):', 1)"
    ),
    "GCP": (
        f"regexp_extract({_text('full_name')}, "
        "'^//[^/]+/projects/([a-z0-9]|[a-z0-9][a-z0-9.:-]*[a-z0-9])/', 1)"
    ),
    "OCI": _whole(
        _text("compartment_id"),
        "^ocid1[.](compartment|tenancy)[.]oc[0-9]+[.][a-z0-9-]*([.][a-z0-9-]*)?[.][a-z0-9]+",
    ),
}


def account_scope(source: str) -> str:
    """The account a record of ``source`` is in, over a cleansed row; null where
    its ID names none."""
    return f"nullif({_SCOPE_SQL[source]}, '')"


def last_part(identifier: str) -> str:
    """The last part of an ID written with slashes. It is found from a slash
    on: a search for it from every place of a long ID is slow on the warehouse.
    An ID that holds anything but printable ASCII has none: no provider writes
    one, and the end of a text that a line break ends is not the same place to
    the two back ends."""
    found = f"regexp_extract({identifier}, '(?:^|/)([^/]+)/*$', 1)"
    return f"CASE WHEN regexp_extract({identifier}, '[^ -~]', 0) = '' THEN {found} END"


def cluster_status() -> str:
    """What the run concluded of a cluster's cloud footing, over the cluster's
    cleansed row: one of its own words, null where it compared nothing, and
    for any other text that it is none of them. The text of a record is never
    shown as a status."""
    said = _cluster_field("cloud_link_status")
    before, after = CLUSTER_ON_WORD_PARTS
    return (
        f"CASE WHEN {said} IS NULL THEN NULL "
        f"WHEN {said} IN ({_literals((*CLUSTER_CONFIRMED, *CLUSTER_NOTHING_FOUND))}) THEN {said} "
        f"WHEN {said} = concat('{before}', chr(39), '{after}') THEN '{CLUSTER_ON_WORD}' "
        f"ELSE '{NOT_RECOGNISED}' END"
    )


def public_host(rules: HostingRules, host: str) -> str:
    """Whether ``host``, as an ingress wrote it, is taken for public. A name of
    printable ASCII without a space is judged in lower case: public when it
    has a full stop and does not end as an internal name does, with or without
    the full stop that ends a whole name. A host that holds anything else, a
    space, a line break or a letter outside ASCII among it, is never judged
    internal: with those taken out it could end as an internal name it is not,
    so it is public wherever anything of it is left. The endings are compared
    as text and not as a pattern, and a line break is no part of a name judged
    by them: both back ends then read the end of a name alike."""
    # Refused here too: rules built in code pass no check of the file.
    _literals(rules.ingress.internal_suffixes)
    name = f"lower({host})"
    endings = [
        f"{name} LIKE '%{suffix}{stop}'"
        for suffix in rules.ingress.internal_suffixes
        for stop in ("", ".")
    ]
    internal = f"({' OR '.join(endings)})" if endings else "false"
    return (
        f"coalesce(CASE WHEN regexp_extract({host}, '[^!-~]', 0) <> '' "
        f"THEN regexp_replace({host}, '[^!-~]', '') <> '' "
        f"ELSE {name} LIKE '%.%' AND NOT {internal} END, false)"
    )


def _parts() -> str:
    """Each element with the application it is part of: the application itself,
    what realizes it or it contains, and what that contains, two levels down. An
    application inside another is its own."""

    def below(level: str) -> str:
        return (
            f"SELECT c.target_id AS entity_id, p.application_id FROM {level} p "  # noqa: S608
            f"JOIN relationships c ON c.source_id = p.entity_id "
            f"AND c.relationship_type = '{CONTAINS}' "
            "LEFT JOIN applications own ON own.application_id = c.target_id "
            "WHERE own.application_id IS NULL"
        )

    first = (
        "SELECT r.target_id AS entity_id, r.source_id AS application_id FROM relationships r "  # noqa: S608
        "JOIN applications a ON a.application_id = r.source_id "
        "LEFT JOIN applications own ON own.application_id = r.target_id "
        f"WHERE r.relationship_type IN ('{REALIZED_BY}', '{CONTAINS}') "
        "AND own.application_id IS NULL"
    )
    return (
        f"part_1 AS ({first}), part_2 AS ({below('part_1')}), part_3 AS ({below('part_2')}), "  # noqa: S608
        "parts AS (SELECT application_id AS entity_id, application_id FROM applications "
        "UNION SELECT entity_id, application_id FROM part_1 "
        "UNION SELECT entity_id, application_id FROM part_2 "
        "UNION SELECT entity_id, application_id FROM part_3)"
    )


def _deployed(catalog: str, schemas: CanonicalSchemas, xref: str) -> str:
    """Each element an architecture file deploys, with the node it is deployed on."""
    table, newest = _newest(catalog, schemas, ARCHITECTURE_SOURCE)
    nodes = f"from_json(get_json_object(attributes_json, '{DEPLOYED_ON_PATH}'), 'ARRAY<STRING>')"
    return (
        "SELECT a.enterprise_entity_id AS element_id, b.enterprise_entity_id AS node_id, "  # noqa: S608
        "max(d.batch_id) AS batch_id FROM (SELECT source_system, source_record_id, "
        f"_ingest_batch_id AS batch_id, explode({nodes}) AS node_record_id "
        f"FROM {table} WHERE {newest}) d "
        f"JOIN {xref} a ON a.source_system = d.source_system "
        "AND a.source_record_id = d.source_record_id "
        f"JOIN {xref} b ON b.source_system = d.source_system "
        "AND b.source_record_id = d.node_record_id "
        "WHERE a.enterprise_entity_id <> b.enterprise_entity_id "
        "GROUP BY a.enterprise_entity_id, b.enterprise_entity_id"
    )


def _common(catalog: str, schemas: CanonicalSchemas, rules: HostingRules) -> str:
    """The expressions every view starts from: the current entities, the
    applications among them, the current relationships, the parts of each
    application, what an architecture file deploys and what each application
    runs on."""
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    entity = quoted(catalog, schemas.gold, VIEW_ENTITY_CURRENT)
    relationship = quoted(catalog, schemas.gold, VIEW_RELATIONSHIPS_CURRENT)
    return (
        "WITH entities AS (SELECT enterprise_entity_id, entity_type, csdm_class, dog_tag_apm, "  # noqa: S608
        "region, hosting_site, hosting_unit, active_state, contributing_sources "
        f"FROM {entity} WHERE current_record_status = '{ACTIVE}' "
        "AND enterprise_entity_id = current_enterprise_entity_id), "
        "applications AS (SELECT enterprise_entity_id AS application_id, dog_tag_apm "
        f"FROM entities WHERE csdm_class = '{BUSINESS_APPLICATION}'), "
        "relationships AS (SELECT relationship_type, source_enterprise_entity_id AS source_id, "
        "target_enterprise_entity_id AS target_id, contributing_sources, last_seen_batch_id "
        f"FROM {relationship}), "
        f"{_parts()}, deployed AS ({_deployed(catalog, schemas, xref)}), "
        "hosted AS (SELECT r.source_id AS application_id, r.target_id AS entity_id "
        "FROM relationships r JOIN applications a ON a.application_id = r.source_id "
        f"WHERE r.relationship_type IN ({_literals(rules.relation_types)}) "
        "UNION SELECT p.application_id, d.node_id FROM deployed d "
        "JOIN parts p ON p.entity_id = d.element_id)"
    )


def _running(catalog: str, schemas: CanonicalSchemas, rules: HostingRules) -> str:
    """The records of the sources that report running resources, of each one's
    newest batch, with the account each is in."""
    kinds = {scope.source: scope.kind for scope in rules.account_scopes}
    unknown = sorted(set(kinds) - set(_SCOPE_SQL))
    if unknown:
        raise HostingRulesError(f"No account is read for {', '.join(unknown)}.")
    selects: List[str] = []
    for source in rules.running_sources:
        table, newest = _newest(catalog, schemas, source)
        scope = account_scope(source) if source in kinds else "CAST(NULL AS STRING)"
        kind = f"'{kinds[source]}'" if source in kinds else "CAST(NULL AS STRING)"
        selects.append(
            "SELECT source_system, source_record_id, parent_source_record_id, natural_name, "  # noqa: S608
            f"entity_type, {scope} AS account_scope, {kind} AS account_scope_kind, "
            f"{_text('managed_by_code')} AS managed_by_code, {_text('namespace')} AS namespace, "
            f"_ingest_batch_id AS batch_id FROM {table} WHERE {newest}"
        )
    return " UNION ALL ".join(selects)


def _first_source(rules: HostingRules, alias: str) -> str:
    """The place of a record's source in the rules' order: the first speaks for
    an entity several sources report."""
    whens = " ".join(
        f"WHEN '{source}' THEN {place}" for place, source in enumerate(rules.running_sources)
    )
    return f"CASE {alias}.source_system {whens} ELSE {len(rules.running_sources)} END"


def hosting(
    catalog: str, schemas: CanonicalSchemas, rules: HostingRules, columns: Sequence[str]
) -> str:
    """What each application runs on: a row for each relationship that leads from
    it to a running resource, and for each deployment an architecture file
    declares of a part of it."""
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    basis = " ".join(
        f"WHEN '{relation.relationship_type}' THEN '{relation.basis}'"
        for relation in rules.relations
    )
    rows = (
        "SELECT r.source_id AS application_id, r.source_id AS hosted_id, "  # noqa: S608
        "r.target_id AS resource_id, r.relationship_type AS hosting_relation, "
        f"CASE r.relationship_type {basis} END AS basis, r.contributing_sources, "
        "r.last_seen_batch_id FROM relationships r "
        "JOIN applications a ON a.application_id = r.source_id "
        f"WHERE r.relationship_type IN ({_literals(rules.relation_types)}) "
        "UNION ALL SELECT p.application_id, d.element_id, d.node_id, "
        f"'{DEPLOYED_IN}', '{BASIS_DECLARED}', array('{ARCHITECTURE_SOURCE}'), d.batch_id "
        "FROM deployed d LEFT JOIN parts p ON p.entity_id = d.element_id"
    )
    cluster = (
        f"CASE WHEN res.source_system = '{KUBERNETES_SOURCE}' THEN "
        f"CASE WHEN res.entity_type = '{CLUSTER_TYPE}' THEN res.natural_name "
        f"WHEN up.entity_type = '{CLUSTER_TYPE}' THEN up.natural_name "
        f"WHEN top.entity_type = '{CLUSTER_TYPE}' THEN top.natural_name END END"
    )
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "l.application_id",
        "hosted_enterprise_entity_id": "l.hosted_id",
        "resource_enterprise_entity_id": "l.resource_id",
        "hosting_relation": "l.hosting_relation",
        "basis": "l.basis",
        "resource_type": f"coalesce(res.entity_type, e.entity_type, '{NOT_REPORTED}')",
        "provider": f"coalesce(res.source_system, '{NOT_REPORTED}')",
        "account_scope_kind": "res.account_scope_kind",
        "account_scope": (
            f"CASE WHEN res.account_scope_kind IS NOT NULL "
            f"THEN coalesce(res.account_scope, '{NOT_REPORTED}') END"
        ),
        "region": f"coalesce(e.region, '{NOT_REPORTED}')",
        "hosting_site": f"coalesce(e.hosting_site, '{NOT_REPORTED}')",
        "hosting_unit": f"coalesce(e.hosting_unit, '{NOT_REPORTED}')",
        "active_state": f"coalesce(e.active_state, '{NOT_REPORTED}')",
        "cluster_name": cluster,
        "namespace": f"CASE WHEN res.source_system = '{KUBERNETES_SOURCE}' THEN res.namespace END",
        "managed_by_code": f"coalesce(res.managed_by_code, '{NOT_REPORTED}')",
        "contributing_sources": "l.contributing_sources",
        "last_seen_batch_id": "l.last_seen_batch_id",
    }
    listed = ", ".join(f"{select[name]} AS {name}" for name in columns)
    return (
        f"{_common(catalog, schemas, rules)}, "  # noqa: S608
        f"running AS ({_running(catalog, schemas, rules)}), "
        "located AS (SELECT x.enterprise_entity_id AS entity_id, r.source_system, "
        "r.source_record_id, r.parent_source_record_id, r.natural_name, r.entity_type, "
        "r.account_scope, r.account_scope_kind, r.managed_by_code, r.namespace, "
        "row_number() OVER (PARTITION BY x.enterprise_entity_id "
        f"ORDER BY {_first_source(rules, 'r')}, r.source_record_id) AS place "
        f"FROM running r JOIN {xref} x ON x.source_system = r.source_system "
        "AND x.source_record_id = r.source_record_id), "
        f"links AS ({rows}) "
        f"SELECT {listed} FROM links l "
        "LEFT JOIN entities e ON e.enterprise_entity_id = l.resource_id "
        "LEFT JOIN located res ON res.entity_id = l.resource_id AND res.place = 1 "
        "LEFT JOIN running up ON up.source_system = res.source_system "
        "AND up.source_record_id = res.parent_source_record_id "
        "LEFT JOIN running top ON top.source_system = up.source_system "
        "AND top.source_record_id = up.parent_source_record_id "
        # A tagged or realizing record that no running source reports, such as
        # an identity or a repository, is no place an application runs.
        f"WHERE l.hosting_relation = '{DEPLOYED_IN}' OR res.entity_id IS NOT NULL"
    )


def _cluster_field(name: str) -> str:
    """A text of what a cluster says of the cloud it stands on."""
    return (
        "nullif(trim(get_json_object(attributes_json, "
        f"'$.extra_fields.kubernetes_cluster.{name}')), '')"
    )


def cloud_ids(catalog: str, schemas: CanonicalSchemas) -> str:
    """Every record of a cloud's newest batch that carries the ID its provider
    knows it by, lower-cased as the run compares them, with the name the run
    knows a managed cluster by: the last part of its ID, and at AWS and Oracle
    Cloud the ID."""
    selects: List[str] = []
    for provider, source in PROVIDER_SOURCES.items():
        table, newest = _newest(catalog, schemas, source)
        identifier = _text(PROVIDER_ID_FIELDS[provider])
        name = identifier if provider == "aws" else last_part(identifier)
        selects.append(
            f"SELECT '{provider}' AS provider, source_system, source_record_id, entity_type, "  # noqa: S608
            f"lower({identifier}) AS provider_id, {name} AS provider_name "
            f"FROM {table} WHERE {newest} AND {identifier} IS NOT NULL"
        )
    return " UNION ALL ".join(selects)


def links(
    catalog: str, schemas: CanonicalSchemas, rules: HostingRules, columns: Sequence[str]
) -> str:
    """The links between two sources that the run states on its records: the
    cloud resource a cluster is, the machines it runs on, and the cloud
    resource a resource managed as code is."""
    del rules
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    kubernetes, newest = _newest(catalog, schemas, KUBERNETES_SOURCE)
    terraform, newest_code = _newest(catalog, schemas, TERRAFORM_SOURCE)
    managed_types = " OR ".join(
        f"(k.provider = '{provider}' AND c.entity_type IN ({_literals(kinds)}))"
        for provider, kinds in MANAGED_CLUSTER_TYPES.items()
    )
    clusters = (
        "SELECT source_system, source_record_id, _ingest_batch_id AS batch_id, "  # noqa: S608
        f"{_cluster_field('cloud_provider')} AS provider, "
        f"{cluster_status()} AS link_status, "
        f"coalesce({_cluster_field('cloud_cluster_id')}, "
        f"{_cluster_field('cloud_cluster_name')}) AS cloud_name, "
        "from_json(get_json_object(attributes_json, "
        "'$.extra_fields.kubernetes_cluster.cloud_node_ids'), 'ARRAY<STRING>') AS node_ids "
        f"FROM {kubernetes} WHERE {newest} AND entity_type = '{CLUSTER_TYPE}'"
    )
    # The run names the managed cluster only once it confirmed it, and a name
    # beside any other status is not taken. It is found again here by that
    # name: of two resources of the name, neither is taken.
    confirmed = (
        "SELECT k.source_record_id, min(c.source_system) AS to_system, "  # noqa: S608
        "min(c.source_record_id) AS to_record_id FROM clusters k JOIN cloud c "
        "ON c.provider = k.provider AND c.provider_name = k.cloud_name "
        f"AND ({managed_types}) WHERE k.cloud_name IS NOT NULL "
        f"AND k.link_status IN ({_literals(CLUSTER_CONFIRMED)}) "
        "GROUP BY k.source_record_id HAVING count(1) = 1"
    )
    is_resource = (
        f"SELECT '{LINK_CLUSTER_IS}' AS link_type, k.source_system, k.source_record_id, "  # noqa: S608
        "m.to_system, m.to_record_id, "
        f"coalesce(k.link_status, '{NOT_READ}') AS link_status, k.batch_id "
        "FROM clusters k LEFT JOIN confirmed m ON m.source_record_id = k.source_record_id"
    )
    runs_on = (
        f"SELECT '{LINK_CLUSTER_RUNS_ON}', n.source_system, n.source_record_id, "  # noqa: S608
        "c.source_system, c.source_record_id, n.link_status, n.batch_id "
        "FROM (SELECT source_system, source_record_id, provider, link_status, batch_id, "
        "explode(node_ids) AS node_id FROM clusters "
        f"WHERE link_status IN ({_literals((*CLUSTER_CONFIRMED, CLUSTER_ON_WORD))})) n "
        "JOIN cloud c ON c.provider = n.provider AND c.provider_id = lower(n.node_id)"
    )
    managed = (
        f"SELECT '{LINK_MANAGED_AS}', t.source_system, t.source_record_id, "  # noqa: S608
        "c.source_system, c.source_record_id, t.link_status, t.batch_id "
        "FROM (SELECT source_system, source_record_id, _ingest_batch_id AS batch_id, "
        f"{_text('cloud_provider')} AS provider, {_text('cloud_link_status')} AS link_status, "
        f"explode({_texts('cloud_resource_ids')}) AS resource_id FROM {terraform} "
        f"WHERE {newest_code} AND entity_type = '{MANAGED_RESOURCE_TYPE}') t "
        "JOIN cloud c ON c.provider = t.provider AND c.provider_id = lower(t.resource_id) "
        f"WHERE t.link_status = '{MANAGED_LINKED}'"
    )
    select: Mapping[str, str] = {
        "link_type": "s.link_type",
        "from_enterprise_entity_id": "a.enterprise_entity_id",
        "to_enterprise_entity_id": "b.enterprise_entity_id",
        "link_status": "s.link_status",
        "basis": f"'{BASIS_OBSERVED}'",
        "source_system": "s.source_system",
        "batch_id": "max(s.batch_id)",
    }
    listed = ", ".join(f"{select[name]} AS {name}" for name in columns)
    return (
        f"WITH cloud AS ({cloud_ids(catalog, schemas)}), clusters AS ({clusters}), "  # noqa: S608
        f"confirmed AS ({confirmed}), "
        f"stated AS ({is_resource} UNION ALL {runs_on} UNION ALL {managed}) "
        f"SELECT {listed} FROM stated s "
        f"JOIN {xref} a ON a.source_system = s.source_system "
        "AND a.source_record_id = s.source_record_id "
        f"LEFT JOIN {xref} b ON b.source_system = s.to_system "
        "AND b.source_record_id = s.to_record_id "
        "GROUP BY s.link_type, a.enterprise_entity_id, b.enterprise_entity_id, "
        "s.link_status, s.source_system"
    )


def _fits(rule: ExposureReason) -> str:
    """The condition under which a reachable resource is reachable for ``rule``."""
    conditions = [f"x.exposure_role = '{rule.role}'"]
    if rule.resource_types:
        conditions.append(f"x.resource_type IN ({_literals(rule.resource_types)})")
    if REQUIRES_PORTS in rule.requires:
        conditions.append("x.open_ports IS NOT NULL")
    if REQUIRES_ENTRY_POINTS in rule.requires:
        conditions.append("x.entry_points IS NOT NULL")
    return " AND ".join(conditions)


def _reasoned(rules: HostingRules, what: str) -> str:
    """The reason, or the word for how it is known, of the first rule a reachable resource fits."""
    whens = " ".join(
        f"WHEN {_fits(rule)} THEN '{rule.reason if what == 'reason' else rule.evidence_word}'"
        for rule in rules.reasons
    )
    return f"CASE WHEN x.exposure_status <> '{EXPOSED}' THEN NULL {whens} END"


def _cloud_exposure(catalog: str, schemas: CanonicalSchemas) -> str:
    """What the exposure assessment said of each cloud's resources, entry points
    and public addresses, and every other resource as one that was not read."""
    roles = _literals((ROLE_RESOURCE, ROLE_ENTRY_POINT, ROLE_PUBLIC_ADDRESS))
    status = (
        f"CASE WHEN exposure_role IS NULL THEN '{NOT_READ}' "
        f"WHEN state = '{_STATE_EXPOSED}' THEN '{EXPOSED}' "
        f"WHEN state = '{_STATE_CLOSED}' THEN '{NONE_FOUND}' ELSE '{NOT_REPORTED}' END"
    )
    selects: List[str] = []
    for token in table_tokens_with(TRAIT_CLOUD):
        table, newest = _newest(catalog, schemas, TOKEN_SOURCES[token])
        selects.append(
            "SELECT source_system, source_record_id, entity_type AS resource_type, "  # noqa: S608
            f"exposure_role, {status} AS exposure_status, public_address, "
            "CAST(NULL AS STRING) AS host_names, open_ports, source_range, exposure_path, "
            "entry_points, batch_id FROM (SELECT source_system, source_record_id, entity_type, "
            f"{_text('exposure_role')} AS exposure_role, {_text('internet_exposure')} AS state, "
            f"{_text('exposure_public_address')} AS public_address, "
            f"{_text('exposure_open_ports')} AS open_ports, "
            f"{_text('exposure_source_range')} AS source_range, "
            f"{_text('exposure_path')} AS exposure_path, "
            f"nullif(array_join({_texts('exposure_entry_points')}, ', '), '') AS entry_points, "
            f"{classes.class_sql(token)} AS entity_class, _ingest_batch_id AS batch_id "
            f"FROM {table} WHERE {newest}) "
            f"WHERE exposure_role IN ({roles}) "
            f"OR (exposure_role IS NULL AND entity_class = '{classes.CLOUD_RESOURCE}')"
        )
    return " UNION ALL ".join(selects)


def _cluster_exposure(
    catalog: str, schemas: CanonicalSchemas, rules: HostingRules
) -> Tuple[str, str]:
    """What a cluster's ingresses and load balancer services publish, and the
    host names of each ingress it reads. An ingress with a public host name is
    taken for reachable, and a service whose status states a public address is;
    one whose every address is internal is not, and of anything else the
    cluster's own answer does not say."""
    table, newest = _newest(catalog, schemas, KUBERNETES_SOURCE)
    public = public_host(rules, "h.host")
    hosts = (
        "SELECT h.source_record_id, "  # noqa: S608
        "array_join(array_sort(collect_set(h.host)), ', ') AS host_names, "
        f"count(CASE WHEN {public} THEN 1 END) AS public_hosts FROM ("
        f"SELECT source_record_id, explode({_texts('hosts')}) AS host FROM {table} "
        f"WHERE {newest} AND entity_type = '{INGRESS_TYPE}') h GROUP BY h.source_record_id"
    )
    unseen = ", ".join(
        f"CAST(NULL AS STRING) AS {name}"
        for name in ("open_ports", "source_range", "exposure_path", "entry_points")
    )
    address = f"get_json_object(k.attributes_json, '$.extra_fields.{SERVICE_ADDRESS_FIELD}')"
    return (
        "SELECT k.source_system, k.source_record_id, k.entity_type AS resource_type, "  # noqa: S608
        f"'{ROLE_ENTRY_POINT}' AS exposure_role, "
        f"CASE WHEN coalesce(h.public_hosts, 0) > 0 OR {address} = '{ADDRESS_PUBLIC}' "
        f"THEN '{EXPOSED}' WHEN {address} = '{ADDRESS_INTERNAL}' THEN '{NONE_FOUND}' "
        f"ELSE '{NOT_REPORTED}' END "
        "AS exposure_status, CAST(NULL AS STRING) AS public_address, h.host_names, "
        f"{unseen}, k._ingest_batch_id AS batch_id FROM {table} k "
        "LEFT JOIN hosts h ON h.source_record_id = k.source_record_id "
        f"WHERE k.{newest} AND (k.entity_type = '{INGRESS_TYPE}' "
        f"OR (k.entity_type = '{SERVICE_TYPE}' AND "
        f"get_json_object(k.attributes_json, '$.extra_fields.service_type') = '{LOAD_BALANCER}'))"
    ), hosts


def exposure(
    catalog: str, schemas: CanonicalSchemas, rules: HostingRules, columns: Sequence[str]
) -> str:
    """What the internet reaches, resource by resource, with the reason and one
    word for how it is known; and of every other resource whether none was found, the
    source did not say, or it was not read."""
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    cluster, hosts = _cluster_exposure(catalog, schemas, rules)
    ingress, service = rules.ingress, rules.load_balancer_reason
    of_cluster = f"x.source_system = '{KUBERNETES_SOURCE}'"
    reason = (
        f"CASE WHEN {of_cluster} AND x.exposure_status <> '{EXPOSED}' THEN NULL "
        f"WHEN {of_cluster} AND x.resource_type = '{SERVICE_TYPE}' THEN '{service}' "
        f"WHEN {of_cluster} THEN '{ingress.reason}' ELSE {_reasoned(rules, 'reason')} END"
    )
    known_by = (
        f"CASE WHEN {of_cluster} AND x.exposure_status <> '{EXPOSED}' THEN NULL "
        f"WHEN {of_cluster} AND x.resource_type = '{SERVICE_TYPE}' THEN '{STATED}' "
        f"WHEN {of_cluster} THEN '{ingress.evidence_word}' ELSE {_reasoned(rules, 'word')} END"
    )
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "h.application_id",
        "resource_enterprise_entity_id": "r.enterprise_entity_id",
        "provider": "x.source_system",
        "resource_type": "x.resource_type",
        "exposure_role": "x.exposure_role",
        "exposure_status": "x.exposure_status",
        "exposure_reason": reason,
        "evidence_word": known_by,
        "public_address": "x.public_address",
        "host_names": "x.host_names",
        "open_ports": "x.open_ports",
        "source_range": "x.source_range",
        "exposure_path": "x.exposure_path",
        "entry_points": "x.entry_points",
        "basis": f"'{BASIS_OBSERVED}'",
        "source_system": "x.source_system",
        "batch_id": "x.batch_id",
    }
    listed = ", ".join(f"{select[name]} AS {name}" for name in columns)
    return (
        f"{_common(catalog, schemas, rules)}, hosts AS ({hosts}), "  # noqa: S608
        f"read AS ({_cloud_exposure(catalog, schemas)} UNION ALL {cluster}) "
        f"SELECT {listed} FROM read x "
        f"JOIN {xref} r ON r.source_system = x.source_system "
        "AND r.source_record_id = x.source_record_id "
        "LEFT JOIN hosted h ON h.entity_id = r.enterprise_entity_id"
    )


def privilege(
    catalog: str,
    schemas: CanonicalSchemas,
    rules: HostingRules,
    columns: Sequence[str],
    permitted_view: str,
) -> str:
    """The identities tied to an application, each with the privilege its source
    gives it: one tagged with the application's key, one its source states a
    grant for on a resource of the application, and one a resource of the
    application runs as. A grant is one ``permitted_view`` lists: what an
    identity source connects for another reason, as a permission asked for or
    the scope of a policy, is none. A record is an identity when its source
    gave it a kind that is one."""
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    grants = quoted(catalog, schemas.gold, permitted_view)
    identities: List[str] = []
    runs_as: List[str] = []
    for source in rules.identity_sources:
        table, newest = _newest(catalog, schemas, source)
        identities.append(
            "SELECT source_system, source_record_id, "  # noqa: S608
            f"{_text('identity_kind')} AS identity_kind, "
            f"{_text('identity_privilege')} AS identity_privilege, "
            f"{_text('identity_high_privilege')} AS privilege_reason, "
            f"_ingest_batch_id AS batch_id FROM {table} WHERE {newest} "
            f"AND {_identity(rules)}"
        )
        named = _RUNS_AS_APPLICATIONS.get(source)
        if named is not None:
            runs_as.append(
                "SELECT k.source_system, k.source_record_id, a.application_id, "  # noqa: S608
                "CAST(NULL AS STRING) AS resource_id FROM (SELECT source_system, "
                f"source_record_id, explode({_texts(named)}) AS application_key "
                f"FROM {table} WHERE {newest}) k "
                "JOIN applications a ON a.dog_tag_apm = upper(k.application_key)"
            )
        if source == _GCP_IDENTITY_SOURCE:
            cloud, newest_cloud = _newest(catalog, schemas, PROVIDER_SOURCES["gcp"])
            name = _text(PROVIDER_ID_FIELDS["gcp"])
            runs_as.append(
                "SELECT k.source_system, k.source_record_id, h.application_id, "  # noqa: S608
                "h.entity_id AS resource_id FROM (SELECT source_system, source_record_id, "
                f"explode({_texts(_GCP_RUNNERS)}) AS runner FROM {table} WHERE {newest}) k "
                f"JOIN (SELECT source_system, source_record_id, lower({name}) AS provider_id "
                f"FROM {cloud} WHERE {newest_cloud}) c ON c.provider_id = lower(k.runner) "
                f"JOIN {xref} cx ON cx.source_system = c.source_system "
                "AND cx.source_record_id = c.source_record_id "
                "JOIN hosted h ON h.entity_id = cx.enterprise_entity_id"
            )
    tied = (
        f"SELECT h.application_id, h.entity_id AS identity_id, '{LINK_TAGGED}' AS identity_link, "  # noqa: S608
        "CAST(NULL AS STRING) AS resource_id FROM hosted h "
        "UNION ALL SELECT h.application_id, g.from_enterprise_entity_id, "
        f"'{LINK_MAY_REACH}', g.to_enterprise_entity_id FROM {grants} g "
        "JOIN hosted h ON h.entity_id = g.to_enterprise_entity_id"
    )
    if runs_as:
        tied += (
            " UNION ALL SELECT s.application_id, x.enterprise_entity_id, "  # noqa: S608
            f"'{LINK_RUNS_AS}', s.resource_id FROM ({' UNION ALL '.join(runs_as)}) s "
            f"JOIN {xref} x ON x.source_system = s.source_system "
            "AND x.source_record_id = s.source_record_id"
        )
    level = f"coalesce(i.identity_privilege, '{NOT_REPORTED}')"
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "t.application_id",
        "identity_enterprise_entity_id": "t.identity_id",
        "identity_link": "t.identity_link",
        "resource_enterprise_entity_id": "t.resource_id",
        "identity_kind": "i.identity_kind",
        "identity_privilege": level,
        "high_privilege": (
            f"CASE WHEN {level} = '{rules.high_privilege}' THEN '{YES}' "
            f"WHEN {level} IN ({_literals(rules.privilege_levels)}) THEN '{NO}' "
            f"ELSE '{NOT_REPORTED}' END"
        ),
        "privilege_reason": "i.privilege_reason",
        "basis": f"'{BASIS_OBSERVED}'",
        "source_system": "i.source_system",
        "batch_id": "i.batch_id",
    }
    listed = ", ".join(f"{select[name]} AS {name}" for name in columns)
    return (
        f"{_common(catalog, schemas, rules)}, "  # noqa: S608
        "identities AS (SELECT x.enterprise_entity_id AS identity_id, s.source_system, "
        "s.identity_kind, s.identity_privilege, s.privilege_reason, s.batch_id, "
        "row_number() OVER (PARTITION BY x.enterprise_entity_id "
        "ORDER BY s.source_system, s.source_record_id) AS place "
        f"FROM ({' UNION ALL '.join(identities) or _no_identity()}) s "
        f"JOIN {xref} x ON x.source_system = s.source_system "
        "AND x.source_record_id = s.source_record_id), "
        f"tied AS ({tied}) SELECT {listed} FROM (SELECT application_id, identity_id, "
        "identity_link, resource_id FROM tied GROUP BY application_id, identity_id, "
        "identity_link, resource_id) t "
        "JOIN identities i ON i.identity_id = t.identity_id AND i.place = 1"
    )


def _identity(rules: HostingRules) -> str:
    """The condition that keeps the records of an identity source that are
    identities: those its source gave a kind, but for the kinds that are a
    definition or a policy."""
    kind = _text("identity_kind")
    if not rules.not_identity_kinds:
        return f"{kind} IS NOT NULL"
    return f"{kind} NOT IN ({_literals(rules.not_identity_kinds)})"


def _no_identity() -> str:
    """No record at all, in the columns of an identity: for rules that name no
    identity source."""
    columns = ("source_system", "source_record_id", "identity_kind", "identity_privilege")
    nulls = ", ".join(f"CAST(NULL AS STRING) AS {name}" for name in columns)
    return (
        f"SELECT {nulls}, CAST(NULL AS STRING) AS privilege_reason, "  # noqa: S608
        "CAST(NULL AS STRING) AS batch_id WHERE false"
    )


def _count(status: str) -> str:
    return f"count(CASE WHEN j.exposure_status = '{status}' THEN 1 END)"


def summary(
    catalog: str,
    schemas: CanonicalSchemas,
    rules: HostingRules,
    columns: Sequence[str],
    hosting_view: str,
    exposure_view: str,
) -> str:
    """Each application once: how much is known of where it runs, and whether
    the internet reaches any of it. It reads the two detail views, and holds no
    address, host name, account or identity."""
    hosting_rows = quoted(catalog, schemas.gold, hosting_view)
    exposure_rows = quoted(catalog, schemas.gold, exposure_view)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    # Each running source with its newest batch and how many records of it are
    # of something other than an application: the CMDB that holds the
    # applications and nothing they run on was not read for running resources.
    sources = " UNION ALL ".join(
        f"SELECT '{source}' AS source, {latest} AS batch_id, "  # noqa: S608
        f"(SELECT count(1) FROM {table} c JOIN {xref} x ON x.source_system = c.source_system "
        "AND x.source_record_id = c.source_record_id "
        "LEFT JOIN applications a ON a.application_id = x.enterprise_entity_id "
        f"WHERE c._ingest_batch_id = {latest} AND a.application_id IS NULL) AS resources"
        for source, (table, latest) in (
            (source, _latest(catalog, schemas, source)) for source in rules.running_sources
        )
    )
    # A source is one the deployment reads when its newest batch holds such a
    # record, and was read when that batch is of the newest run of them all.
    read = "s.resources > 0 AND s.batch_id = n.batch_id"
    batches = (
        "SELECT count(CASE WHEN s.resources > 0 THEN 1 END) AS used, "  # noqa: S608
        f"count(CASE WHEN {read} THEN 1 END) AS read, "
        f"array_sort(collect_set(CASE WHEN {read} THEN s.source END)) AS sources "
        "FROM running_sources s CROSS JOIN "
        "(SELECT max(batch_id) AS batch_id FROM running_sources) n"
    )
    rank = " ".join(f"WHEN '{status}' THEN {place}" for status, place in STATUS_RANK.items())
    word = " ".join(f"WHEN {place} THEN '{status}'" for status, place in STATUS_RANK.items())
    judged = (
        "SELECT r.application_id, r.resource_id, "  # noqa: S608
        f"CASE coalesce(max(CASE x.exposure_status {rank} END), {STATUS_RANK[NOT_READ]}) "
        f"{word} END AS exposure_status, "
        # A reason given to what is not known to be reachable, such as a load
        # balancer service, is no reason an application is.
        f"collect_set(CASE WHEN x.exposure_status = '{EXPOSED}' THEN x.exposure_reason END) "
        f"AS reasons, collect_set(CASE WHEN x.exposure_status = '{EXPOSED}' "
        "THEN x.evidence_word END) AS words, "
        "max(x.batch_id) AS batch_id FROM resources r "
        "LEFT JOIN exposures x ON x.resource_id = r.resource_id "
        "GROUP BY r.application_id, r.resource_id"
    )
    counted = (
        f"SELECT j.application_id, count(1) AS running_resources, "  # noqa: S608
        f"{_count(EXPOSED)} AS exposed_resources, {_count(NONE_FOUND)} AS none_found_resources, "
        f"{_count(NOT_REPORTED)} AS not_reported_resources, "
        f"{_count(NOT_READ)} AS not_read_resources, "
        "array_sort(array_distinct(flatten(collect_list(j.reasons)))) AS exposure_reasons, "
        "array_sort(array_distinct(flatten(collect_list(j.words)))) AS evidence_words, "
        "max(j.batch_id) AS exposure_batch_id FROM judged j GROUP BY j.application_id"
    )
    placed = (
        "SELECT application_id, "  # noqa: S608
        f"array_sort(collect_set(CASE WHEN provider <> '{NOT_REPORTED}' THEN provider END)) "
        "AS providers, "
        f"array_sort(collect_set(CASE WHEN region <> '{NOT_REPORTED}' THEN region END)) "
        "AS regions, "
        f"count(DISTINCT CASE WHEN basis = '{BASIS_DECLARED}' THEN resource_id END) "
        "AS declared_resources, "
        "array_sort(array_distinct(flatten(collect_list(contributing_sources)))) "
        "AS contributing_sources, max(last_seen_batch_id) AS last_seen_batch_id "
        "FROM hostings GROUP BY application_id"
    )
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "a.application_id",
        "hosting_status": (
            f"CASE WHEN coalesce(c.running_resources, 0) > 0 THEN '{FOUND}' "
            f"WHEN batches.read = 0 THEN '{NOT_READ}' "
            f"WHEN batches.read < batches.used THEN '{PARTLY_READ}' "
            f"ELSE '{NONE_FOUND}' END"
        ),
        "hosting_sources_read": "coalesce(batches.sources, array())",
        "running_resources": "coalesce(c.running_resources, 0)",
        "declared_resources": "coalesce(p.declared_resources, 0)",
        "providers": "coalesce(p.providers, array())",
        "regions": "coalesce(p.regions, array())",
        "exposure_status": (
            f"CASE WHEN coalesce(c.exposed_resources, 0) > 0 THEN '{EXPOSED}' "
            f"WHEN coalesce(c.running_resources, 0) = 0 OR c.not_read_resources > 0 "
            f"THEN '{NOT_READ}' WHEN c.not_reported_resources > 0 THEN '{NOT_REPORTED}' "
            f"ELSE '{NONE_FOUND}' END"
        ),
        "exposed_resources": "coalesce(c.exposed_resources, 0)",
        "none_found_resources": "coalesce(c.none_found_resources, 0)",
        "not_reported_resources": "coalesce(c.not_reported_resources, 0)",
        "not_read_resources": "coalesce(c.not_read_resources, 0)",
        "exposure_reasons": "coalesce(c.exposure_reasons, array())",
        "evidence_words": "coalesce(c.evidence_words, array())",
        "basis": (
            f"CASE WHEN coalesce(c.running_resources, 0) = 0 THEN '{NOT_REPORTED}' "
            f"WHEN coalesce(p.declared_resources, 0) = c.running_resources "
            f"THEN '{BASIS_DECLARED}' ELSE '{BASIS_OBSERVED}' END"
        ),
        "contributing_sources": "coalesce(p.contributing_sources, array())",
        "last_seen_batch_id": "p.last_seen_batch_id",
    }
    listed = ", ".join(f"{select[name]} AS {name}" for name in columns)
    return (
        f"{_common(catalog, schemas, rules)}, "  # noqa: S608
        "hostings AS (SELECT application_enterprise_entity_id AS application_id, "
        "resource_enterprise_entity_id AS resource_id, provider, region, basis, "
        f"contributing_sources, last_seen_batch_id FROM {hosting_rows} "
        "WHERE application_enterprise_entity_id IS NOT NULL), "
        "resources AS (SELECT application_id, resource_id FROM hostings "
        "GROUP BY application_id, resource_id), "
        "exposures AS (SELECT resource_enterprise_entity_id AS resource_id, exposure_status, "
        f"exposure_reason, evidence_word, batch_id FROM {exposure_rows}), "
        f"judged AS ({judged}), counted AS ({counted}), placed AS ({placed}), "
        f"running_sources AS ({sources}), batches AS ({batches}) "
        f"SELECT {listed} FROM applications a CROSS JOIN batches "
        "LEFT JOIN counted c ON c.application_id = a.application_id "
        "LEFT JOIN placed p ON p.application_id = a.application_id"
    )
