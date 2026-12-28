"""Where an application runs and what the internet reaches, as Gold views (ADR 0076).

Five views, built from the rules of ``ardoq_sync.hosting_exposure.rules`` and
the statements of ``ardoq_sync.canonical.hosting_exposure_sql``:

- the hosting detail: each resource an application runs on, with its kind, its
  provider, the account it is in, its region or site and, for a workload, its
  cluster and namespace. It holds an account and is for the exposure readers;
- the links between sources the run states on its records: the cloud resource
  a cluster is, the machines it runs on, the cloud resource behind a resource
  managed as code;
- the exposure detail: each resource with whether the internet reaches it, the
  reason and one word for how it is known. It holds addresses and host names and is for
  the exposure readers;
- the privilege of the identities tied to an application: a list of its own,
  since what an identity may do is no statement of what the internet reaches;
- the application summary: each application once, with how much is known of
  where it runs and what is exposed. It holds no address, host name, account
  or identity and is for every consumer.

Every fact is one a source already staged. Nothing is guessed: a value no
source gave is ``Not reported``, and of exposure the views tell ``None found``
(read, and found closed) from ``Not reported`` (read, and the source did not
say) from ``Not read`` (nothing assessed the resource).

The views are refreshed with the other Gold views whatever the sync's feature
flags say: a fact a flag keeps the sync from stamping is absent, and the views
say so.
"""

from typing import Dict, Mapping, Sequence, Tuple

from ardoq_sync.canonical import hosting_exposure_sql as sql
from ardoq_sync.canonical.data_flow_views import VIEW_PERMITTED_ACCESS_CURRENT
from ardoq_sync.canonical.hosting_exposure_sql import (
    DEPLOYED_IN,
    EXPOSED,
    EXPOSURE_STATUSES,
    FOUND,
    HOSTING_STATUSES,
    IDENTITY_LINKS,
    LINK_CLUSTER_IS,
    LINK_CLUSTER_RUNS_ON,
    LINK_MANAGED_AS,
    NO,
    NONE_FOUND,
    NOT_READ,
    NOT_RECOGNISED,
    NOT_REPORTED,
    PARTLY_READ,
    YES,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.hosting_exposure import rules as hosting_rules
from ardoq_sync.hosting_exposure.rules import (
    BASIS_DECLARED,
    BASIS_OBSERVED,
    INFERRED,
    ROLE_ENTRY_POINT,
    ROLE_PUBLIC_ADDRESS,
    ROLE_RESOURCE,
    STATED,
    HostingRules,
)
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for

__all__ = [
    "DEPLOYED_IN",
    "EXPOSED",
    "EXPOSURE_STATUSES",
    "FOUND",
    "HOSTING_STATUSES",
    "IDENTITY_LINKS",
    "NONE_FOUND",
    "NOT_READ",
    "NOT_REPORTED",
    "HostingExposureViews",
    "view_bodies",
    "view_semantics",
]

VIEW_HOSTING_CURRENT = "vw_hosting_current"
VIEW_HOSTING_LINKS_CURRENT = "vw_hosting_links_current"
VIEW_INTERNET_EXPOSURE_CURRENT = "vw_internet_exposure_current"
VIEW_IDENTITY_PRIVILEGE_CURRENT = "vw_identity_privilege_current"
VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT = "vw_application_hosting_exposure_current"
# The two details first: the summary reads them.
HOSTING_EXPOSURE_VIEWS: Tuple[str, ...] = (
    VIEW_HOSTING_CURRENT,
    VIEW_HOSTING_LINKS_CURRENT,
    VIEW_INTERNET_EXPOSURE_CURRENT,
    VIEW_IDENTITY_PRIVILEGE_CURRENT,
    VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT,
)
# The views that hold an account, an address, a host name or an identity: for
# the exposure readers.
HOSTING_EXPOSURE_DETAIL_VIEWS: Tuple[str, ...] = (
    VIEW_HOSTING_CURRENT,
    VIEW_INTERNET_EXPOSURE_CURRENT,
    VIEW_IDENTITY_PRIVILEGE_CURRENT,
)
HOSTING_EXPOSURE_SHARED_VIEWS: Tuple[str, ...] = tuple(
    name for name in HOSTING_EXPOSURE_VIEWS if name not in HOSTING_EXPOSURE_DETAIL_VIEWS
)

HOSTING_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "hosted_enterprise_entity_id",
    "resource_enterprise_entity_id",
    "hosting_relation",
    "basis",
    "resource_type",
    "provider",
    "account_scope_kind",
    "account_scope",
    "region",
    "hosting_site",
    "hosting_unit",
    "active_state",
    "cluster_name",
    "namespace",
    "managed_by_code",
    "contributing_sources",
    "last_seen_batch_id",
)
HOSTING_LINKS_COLUMNS: Tuple[str, ...] = (
    "link_type",
    "from_enterprise_entity_id",
    "to_enterprise_entity_id",
    "link_status",
    "basis",
    "source_system",
    "batch_id",
)
INTERNET_EXPOSURE_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "resource_enterprise_entity_id",
    "provider",
    "resource_type",
    "exposure_role",
    "exposure_status",
    "exposure_reason",
    "evidence_word",
    "public_address",
    "host_names",
    "open_ports",
    "source_range",
    "exposure_path",
    "entry_points",
    "basis",
    "source_system",
    "batch_id",
)
IDENTITY_PRIVILEGE_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "identity_enterprise_entity_id",
    "identity_link",
    "resource_enterprise_entity_id",
    "identity_kind",
    "identity_privilege",
    "high_privilege",
    "privilege_reason",
    "basis",
    "source_system",
    "batch_id",
)
APPLICATION_HOSTING_EXPOSURE_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "hosting_status",
    "hosting_sources_read",
    "running_resources",
    "declared_resources",
    "providers",
    "regions",
    "exposure_status",
    "exposed_resources",
    "none_found_resources",
    "not_reported_resources",
    "not_read_resources",
    "exposure_reasons",
    "evidence_words",
    "basis",
    "contributing_sources",
    "last_seen_batch_id",
)
VIEW_COLUMNS: Mapping[str, Tuple[str, ...]] = {
    VIEW_HOSTING_CURRENT: HOSTING_COLUMNS,
    VIEW_HOSTING_LINKS_CURRENT: HOSTING_LINKS_COLUMNS,
    VIEW_INTERNET_EXPOSURE_CURRENT: INTERNET_EXPOSURE_COLUMNS,
    VIEW_IDENTITY_PRIVILEGE_CURRENT: IDENTITY_PRIVILEGE_COLUMNS,
    VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT: APPLICATION_HOSTING_EXPOSURE_COLUMNS,
}

_ENTITY = "Join to vw_canonical_entity_current on enterprise_entity_id."


def _listed(values: Sequence[str]) -> str:
    return ", ".join(values)


def _absence() -> str:
    return (
        f"{NONE_FOUND} when the resource was assessed and nothing lets the internet in; "
        f"{NOT_REPORTED} when it was assessed and the answer of the source does not say; "
        f"{NOT_READ} when nothing assessed it. None of the three says it is closed "
        f"but {NONE_FOUND}, and that one only of what the assessment reads."
    )


def _hosting_comments(rules: HostingRules) -> Dict[str, str]:
    relations = "; ".join(
        f"{relation.relationship_type} ({relation.basis})" for relation in rules.relations
    )
    scopes = "; ".join(f"{scope.kind} for {scope.source}" for scope in rules.account_scopes)
    return {
        "hosted_enterprise_entity_id": (
            "What runs there: the application itself, or the part of it an architecture "
            f"file deploys. {_ENTITY}"
        ),
        "hosting_relation": (
            f"How the row is known: {relations}, as the current relationships hold them; "
            f"{DEPLOYED_IN} ({BASIS_DECLARED}) where an architecture file deploys a part of "
            "an application on a node."
        ),
        "account_scope_kind": (
            f"What the account is called at the provider: {scopes}. Null for a resource "
            "outside a cloud."
        ),
        "account_scope": (
            "The subscription, account, project or compartment the resource is in, read "
            f"from the ID its provider gives it, or {NOT_REPORTED} where the record holds "
            "no such ID or one of another form: an AWS record without an ARN that names "
            "an account, as an instance or a bucket, is one. Null for a resource outside "
            "a cloud. An account ID: masked outside production."
        ),
        "region": f"The region or zone the sources of the resource agree on, or {NOT_REPORTED}.",
        "hosting_site": (
            f"The site or datacenter the resource is in, or {NOT_REPORTED}: stated for what "
            "runs outside a cloud."
        ),
        "hosting_unit": (
            f"The host cluster or group the resource is in at its site, or {NOT_REPORTED}."
        ),
        "active_state": f"Whether the resource is in use, as its sources say, or {NOT_REPORTED}.",
        "cluster_name": (
            "The Kubernetes cluster a workload, a namespace or a service is in. Null for "
            "what is no part of a cluster."
        ),
        "namespace": "The namespace a workload or a service is in. Null outside a cluster.",
        "managed_by_code": (
            "Whether infrastructure as code manages the resource, as the run stamped it "
            f"against the state it read, or {NOT_REPORTED} when the run compared nothing."
        ),
    }


def _link_comments() -> Dict[str, str]:
    return {
        "link_type": (
            f"What the link says: {LINK_CLUSTER_IS}, the cluster is that managed cluster of "
            f"the inventory of the cloud; {LINK_CLUSTER_RUNS_ON}, a node of the cluster is that "
            f"machine or machine group; {LINK_MANAGED_AS}, the resource managed as code is "
            "that cloud resource."
        ),
        "link_status": (
            "What the run concluded when it compared the two sources, one of its own "
            f"words: {_listed(sql.CLUSTER_STATUSES)}. A cluster the run never compared is "
            f"{NOT_READ}, and a status that is none of those words is {NOT_RECOGNISED}, "
            "never its text. A cluster is always listed, so that one without a cloud "
            "resource shows why."
        ),
    }


def _exposure_comments(rules: HostingRules) -> Dict[str, str]:
    reasons = _listed((*rules.reason_words, rules.ingress.reason, rules.load_balancer_reason))
    return {
        "exposure_role": (
            f"What the resource is in the path from the internet: {ROLE_RESOURCE}, "
            f"{ROLE_ENTRY_POINT} (a load balancer, a gateway, an ingress, a service of "
            f"type load balancer) or {ROLE_PUBLIC_ADDRESS}. Null where nothing assessed it."
        ),
        "exposure_status": f"{EXPOSED} when the internet reaches the resource; {_absence()}",
        "exposure_reason": (
            f"Why the row is {EXPOSED}, one of: {reasons}. A cluster names a load balancer "
            "service for this only when the status of the service states an address the "
            "internet routes to and the service names no sources of its own: a rule its cloud "
            f"puts before the address is not judged. It is {NONE_FOUND} when every address is "
            f"internal and {NOT_REPORTED} when none is stated yet, when only named sources are "
            "let in or when the status gives a host name, as AWS does, which does not say "
            "whether it is public; the exposure of the load balancer itself is then a row of "
            "its cloud. Null otherwise."
        ),
        "evidence_word": (
            f"{STATED} when a setting of the provider says so; {INFERRED} when it is "
            "concluded from a rule, a path or a host name. Null where there is no reason."
        ),
        "public_address": (
            "The address of a public address resource, where the inventory of its provider "
            "gives one. Null otherwise: no other address is kept."
        ),
        "host_names": (
            "The host names an ingress publishes, in order. Null otherwise. A name is "
            "judged in lower case: it is internal when it has no full stop or ends as an "
            "internal name does, public otherwise. A host that holds a space, a line "
            "break or anything else outside printable ASCII is never judged internal."
        ),
        "open_ports": "The ports a rule opens to any source. Null where no such rule was read.",
        "source_range": "The source range of the rule that opens them. Null otherwise.",
        "exposure_path": (
            "The path the assessment found from the internet to the resource, by the "
            "names of the resources on it. Null where none was found."
        ),
        "entry_points": (
            "The entry points in front of the resource, by name. Null where there is none."
        ),
    }


def _privilege_comments(rules: HostingRules) -> Dict[str, str]:
    return {
        "identity_enterprise_entity_id": (
            "The identity: a record of an identity source that its source gave a kind, "
            f"but for the kinds {_listed(rules.not_identity_kinds)}, which are a "
            f"definition or a policy and no identity. {_ENTITY}"
        ),
        "identity_link": (
            f"What ties the identity to the application, one of: {_listed(IDENTITY_LINKS)}. "
            "A grant is one its source states and vw_permitted_access_current lists: a "
            "permission asked for, the scope of a policy and a membership are none. A "
            "source that lists no grants gives no such row."
        ),
        "identity_kind": ("The kind of identity, in the words of its source."),
        "identity_privilege": (
            f"The level the permissions read at its source give it, one of: "
            f"{_listed(rules.privilege_levels)}, or {NOT_REPORTED}."
        ),
        "high_privilege": (
            f"{YES} when the level is {rules.high_privilege}; {NO} for another level; "
            f"{NOT_REPORTED} when its permissions were not read."
        ),
        "privilege_reason": (
            "What makes the identity highly privileged, as its source states it. Null otherwise."
        ),
    }


def _summary_comments() -> Dict[str, str]:
    return {
        "hosting_status": (
            f"{FOUND} when a running resource of the application is known. Otherwise "
            f"{NONE_FOUND} only when every source of running resources the deployment "
            f"reads was read in the newest run that read any of them; {PARTLY_READ} when "
            f"some were and some were not; {NOT_READ} when none was. "
            "hosting_sources_read names the ones read. The configuration database that "
            "holds the applications and nothing they run on was not read for running "
            "resources. A later run that read no source of running resources at all "
            "changes nothing here: last_seen_batch_id and the age of the data say how "
            "old the reading is."
        ),
        "hosting_sources_read": (
            "The sources of running resources read in the newest run that read any of "
            "them, in order: those whose newest batch is of that run and holds a record "
            "of something other than an application. Empty when none was."
        ),
        "running_resources": "The resources the application runs on, each counted once.",
        "declared_resources": (
            "How many of them a person or a record states, where the rest are found by "
            "the key of the application on a running resource."
        ),
        "providers": "The sources its resources are read from, in order.",
        "regions": "The regions its resources are in, in order.",
        "exposure_status": (
            f"{EXPOSED} when the internet reaches a resource of the application. "
            f"Otherwise the least that is known of any of them: {NOT_READ} when one was "
            f"not assessed or none is known; {NOT_REPORTED} when the source did not say of "
            f"one; {NONE_FOUND} only when every one was assessed and found closed."
        ),
        "exposed_resources": f"The resources that are {EXPOSED}.",
        "none_found_resources": f"The resources assessed and found closed ({NONE_FOUND}).",
        "not_reported_resources": (
            f"The resources assessed of which the source did not say ({NOT_REPORTED})."
        ),
        "not_read_resources": f"The resources nothing assessed ({NOT_READ}).",
        "exposure_reasons": (
            "The reasons its reachable resources are reachable for, in order, without the "
            "resources: the detail is in vw_internet_exposure_current."
        ),
        "evidence_words": f"How those reasons are known: {STATED}, {INFERRED}.",
    }


def _comments(rules: HostingRules) -> Dict[str, str]:
    return {
        "application_enterprise_entity_id": (
            "The Business Application. Null in a detail view for a resource no "
            f"application is linked to. {_ENTITY}"
        ),
        "resource_enterprise_entity_id": f"The resource. {_ENTITY}",
        "from_enterprise_entity_id": f"The cluster or the resource managed as code. {_ENTITY}",
        "to_enterprise_entity_id": (
            "The cloud resource it is or runs on. Null where the run did not confirm one, "
            f"or two are of the same name. {_ENTITY}"
        ),
        "resource_type": f"The type its source gives the resource, or {NOT_REPORTED}.",
        "provider": (
            "The source the record of the resource is from: a cloud, a virtualisation "
            f"platform, a cluster or the configuration database, or {NOT_REPORTED}."
        ),
        "basis": (
            f"What the row rests on: {BASIS_DECLARED}, when a person or a record says so; "
            f"{BASIS_OBSERVED}, when a source read it from what runs. In the summary, "
            f"{BASIS_DECLARED} when every resource is, {BASIS_OBSERVED} when one is "
            f"observed, {NOT_REPORTED} when none is known."
        ),
        "source_system": "The source the row was read from.",
        "batch_id": "The batch of that source the row was read from.",
        "contributing_sources": "The sources that state the row, in order.",
        "last_seen_batch_id": "The newest batch that stated it.",
        **_hosting_comments(rules),
        **_link_comments(),
        **_exposure_comments(rules),
        **_privilege_comments(rules),
        **_summary_comments(),
    }


def view_semantics(rules: HostingRules) -> Mapping[str, Semantics]:
    """Each view's comment and those of its columns, from the rules."""
    comments = _comments(rules)
    texts: Mapping[str, str] = {
        VIEW_HOSTING_CURRENT: (
            "Where each Business Application runs: a row for each resource it runs on, "
            "with its kind, provider, account, region or site and, for a "
            "workload, its cluster and namespace. A row is known from the key of the "
            "application on a running resource, from the configuration database or from an "
            "architecture file that deploys a part of the application on a node. A value "
            f"no source gave is {NOT_REPORTED} and is never guessed. Holds the account a "
            "resource is in, so the view is for the exposure readers."
        ),
        VIEW_HOSTING_LINKS_CURRENT: (
            "The links between two sources that the run states on its records: the cloud "
            "resource a Kubernetes cluster is, the machines it runs on, and the cloud "
            "resource behind a resource managed as code. Each cluster is listed with what "
            "the run concluded, so a cluster without a cloud resource shows why. Holds no "
            "address, account or name."
        ),
        VIEW_INTERNET_EXPOSURE_CURRENT: (
            "What the internet reaches, resource by resource, with the reason and one "
            f"word for how it is known: {STATED} by a setting of the provider or {INFERRED} from a "
            f"rule, a path or a host name. A resource that is not {EXPOSED} is "
            f"{NONE_FOUND}, {NOT_REPORTED} or {NOT_READ}, three different answers, and "
            "only the first says anything was found closed. What an identity may do is "
            "no exposure to the internet and is in vw_identity_privilege_current. Holds "
            "addresses, host names and rule details, so the view is for the exposure "
            "readers."
        ),
        VIEW_IDENTITY_PRIVILEGE_CURRENT: (
            "The identities tied to a Business Application, each with the privilege its "
            f"source gives it ({_listed(rules.identity_sources)}): a list of its own. A "
            "privilege says what an identity may do, never that the internet reaches "
            "anything, so it is in no view of exposure. For the exposure readers."
        ),
        VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT: (
            "Each Business Application once, with how much is known of where it runs and "
            "whether the internet reaches any of it. Read the status before the counts: "
            f"{NONE_FOUND}, {NOT_REPORTED} and {NOT_READ} are three different answers, "
            "and an application is never called closed because nothing was read. Holds "
            "no address, host name, account or identity: the detail is in "
            "vw_hosting_current and vw_internet_exposure_current."
        ),
    }
    return {
        name: semantics_for(texts[name], VIEW_COLUMNS[name], comments)
        for name in HOSTING_EXPOSURE_VIEWS
    }


VIEW_SEMANTICS: Mapping[str, Semantics] = view_semantics(hosting_rules.load_rules())


def view_bodies(
    catalog: str, schemas: CanonicalSchemas, rules: HostingRules | None = None
) -> Mapping[str, str]:
    """The five views' bodies, from ``rules`` or the rules that ship."""
    catalog, schemas = validated_names(catalog, schemas)
    known = rules or hosting_rules.load_rules()
    return {
        VIEW_HOSTING_CURRENT: sql.hosting(catalog, schemas, known, HOSTING_COLUMNS),
        VIEW_HOSTING_LINKS_CURRENT: sql.links(catalog, schemas, known, HOSTING_LINKS_COLUMNS),
        VIEW_INTERNET_EXPOSURE_CURRENT: sql.exposure(
            catalog, schemas, known, INTERNET_EXPOSURE_COLUMNS
        ),
        VIEW_IDENTITY_PRIVILEGE_CURRENT: sql.privilege(
            catalog,
            schemas,
            known,
            IDENTITY_PRIVILEGE_COLUMNS,
            VIEW_PERMITTED_ACCESS_CURRENT,
        ),
        VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT: sql.summary(
            catalog,
            schemas,
            known,
            APPLICATION_HOSTING_EXPOSURE_COLUMNS,
            VIEW_HOSTING_CURRENT,
            VIEW_INTERNET_EXPOSURE_CURRENT,
        ),
    }


class HostingExposureViews:
    """The views as a set of derived views the Gold task refreshes. They own no
    table and record nothing of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in HOSTING_EXPOSURE_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the views read the current entities and records as they are."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the views say nothing of a batch that is audited."""
