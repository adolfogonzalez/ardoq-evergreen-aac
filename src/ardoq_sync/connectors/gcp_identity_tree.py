"""Turns what the Google Cloud identity source read into nodes (ADR 0055).

Makes no request. The tree is the project, its service accounts by email and
each account's user-managed keys; an account of another project, or one Google
manages, is shown only when it holds something here that matters.

A read that was refused or narrowed changes what a node says. Where it would
leave a node out, the connector names the kind as one that was not read, so
it marks no component of Ardoq as gone.

No resource document is held here: each record carries the few values
``gcp_identity_facts.kept_document`` took from it.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync import identity_attributes as identity
from ardoq_sync.connectors import gcp_identity_facts as facts
from ardoq_sync.connectors import gcp_tags
from ardoq_sync.connectors import identity_values as values
from ardoq_sync.data_flows.rules import state_grants
from ardoq_sync.gcp_identity_attributes import (
    ACCOUNT_TYPE,
    EXTERNAL_ACCOUNT_TYPE,
    KEY_TYPE,
    PROJECT_TYPE,
    SOURCE,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import (
    DOG_TAG_FIELDS,
    DogTag,
    stamp_dog_tag_fields,
    topic_dog_tags,
)
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.numbers import is_ascii_digits

# The full resource name of a service account or key starts so, in Cloud Asset
# and in Policy Analyzer's activity report alike.
ACTIVITY_PREFIX = "//iam.googleapis.com/projects/"
TAGS_RECORD = "resourceManagerTags"
# The labels of a resource that runs as an account, read for its dog-tag only:
# no node of this source carries a label map.
RUNNER_LABELS = "runnerLabels"
MAX_DESCRIPTION_WORDS = 64
# On a record: whether Cloud Asset returned the resource's document.
DOCUMENT_READ = "documentRead"
ACCOUNT_DESCRIPTION = "Google Cloud service account"

Activity = Mapping[str, Optional[datetime]]


@dataclass(frozen=True)
class Reads:
    """What one run read. ``matched`` names, for each role in use, the
    permissions Cloud Asset found in it, and is None when that search was
    refused; ``ancestors_read`` is False when a folder or the organisation above
    the project could not be searched or a policy was not read whole; an
    activity that is None was not read. ``custom`` names each custom role in
    use with the permissions found in it, None when that was not read, and
    ``cut_roles`` and ``custom_cut`` the roles with more matching permissions
    than are read, in the one search and in the other.
    ``names_hidden`` is an estate that holds no person's name: people, groups,
    domains and federated identities are counted and not named, and a display
    name, which is free text, is not kept."""

    resources: Sequence[Mapping[str, Any]]
    policies: Sequence[Mapping[str, Any]]
    matched: Optional[Mapping[str, Sequence[str]]] = None
    ancestors_read: bool = True
    account_activity: Optional[Activity] = None
    key_activity: Optional[Activity] = None
    names_hidden: bool = False
    custom: Optional[Mapping[str, Sequence[str]]] = None
    cut_roles: Sequence[str] = ()
    custom_cut: Sequence[str] = ()


def node_id(kind: str, name: str) -> str:
    return f"gcpidentity-{kind}-{name}"


def _last(name: str) -> str:
    return name.rstrip("/").rsplit("/", 1)[-1]


def _document(record: Mapping[str, Any]) -> Mapping[str, Any]:
    document: object = record.get("document")
    return document if is_json_object(document) else {}


class Estate:
    """The accounts, keys, bindings and runners of one project, and its nodes."""

    def __init__(self, project_id: str, reads: Reads, now: datetime) -> None:
        self.project_id = project_id
        self.now = now
        self._reads = reads
        self._accounts: Dict[str, Mapping[str, Any]] = {}
        self._by_unique_id: Dict[str, str] = {}
        self._keys: Dict[str, List[Tuple[str, facts.Key]]] = {}
        self._runners: Dict[str, List[Mapping[str, Any]]] = {}
        # The names of the resources whose document names no account and that
        # run as one by Google's documented default.
        self._by_default: Set[str] = set()
        # Keys no account could be given, and resources that did not say which
        # account they run as: because their document was not returned, or
        # because they run as a default one and the rule that says which could
        # not be applied to what was read.
        self._unplaced_keys = 0
        # Accounts the search returned and did not name: the read is not whole.
        self.unread_accounts = 0
        self._unread_runners = 0
        self._defaulted_runners = 0
        # The number of the project read, when every result names the same one.
        numbers = {facts.project_number(record.get("project")) for record in reads.resources}
        numbers.discard("")
        self._project_number = numbers.pop() if len(numbers) == 1 else ""
        self._read_accounts()
        self._read_keys()
        self._read_runners()
        self._bindings = self._read_bindings()
        self._reach = facts.reach_of(
            self._bindings,
            facts.role_classes(reads.matched, reads.custom, reads.cut_roles, reads.custom_cut),
            reads.ancestors_read,
        )
        self._held: Dict[str, List[facts.Binding]] = {}
        # Who holds any role on a service account of this project.
        self._on_accounts: Set[str] = set()
        self._everyone: List[facts.Binding] = []
        self._sort_bindings()
        self._targets: Dict[str, Set[str]] = {}
        self._grants: Dict[str, List[facts.Binding]] = {}
        self._everywhere: Dict[str, List[str]] = {}
        # The accounts anyone may act as, with the grants that say so, and the
        # accounts that members this source does not read may act as, or that
        # they or everyone may be able to by a custom role that was not read.
        self._public_grants: Dict[str, List[facts.Binding]] = {}
        self._unread_targets: Set[str] = set()
        # Whom an account may be able to act as: it holds, on the other's own
        # policy, a custom role that was not read.
        self._maybe_targets: Dict[str, Set[str]] = {}
        # A role that acts as an account, or a custom role that was not read,
        # on an account the search did not name: whom it reaches is not known.
        # The accounts that hold one, and whether everyone or members that are
        # not read do.
        self._on_unnamed: Set[str] = set()
        self._anyone_on_unnamed = False
        self._read_impersonation()
        # Built once: every account may act as each of these.
        self._public_targets: FrozenSet[str] = frozenset(self._public_grants)
        self._high_accounts: Optional[Set[str]] = None
        self._unsure_accounts: Optional[Set[str]] = None
        self._members_unsure: Optional[bool] = None
        self.groups_hold_more = False

    @property
    def account_count(self) -> int:
        return len(self._accounts)

    @property
    def key_count(self) -> int:
        return sum(len(keys) for keys in self._keys.values())

    @property
    def unplaced_keys(self) -> int:
        return self._unplaced_keys

    @property
    def unread_runners(self) -> int:
        return self._unread_runners

    @property
    def defaulted_runners(self) -> int:
        return self._defaulted_runners

    @property
    def runners_read(self) -> bool:
        """Whether every resource that may run as an account said which."""
        return not self._unread_runners and not self._defaulted_runners

    @property
    def roles_classed(self) -> bool:
        """Whether the roles in use were classed by what they allow."""
        return self._reach.classes.known

    @property
    def unread_custom_roles(self) -> List[str]:
        """The custom roles in use whose permissions were not returned."""
        classes = self._reach.classes
        return sorted({b.role for b in self._bindings if classes.unread(b.role)})

    @property
    def _grants_whole(self) -> bool:
        """Whether every grant that lets its holder act as an account was found:
        a custom role that was not read, held on the project, above it or on an
        account, may be one."""
        classes = self._reach.classes
        if self._on_unnamed or self._anyone_on_unnamed:
            return False
        return self._reach.grants_whole and not any(
            classes.unread(b.role)
            for b in self._bindings
            if b.at_scope or b.asset_type == facts.ACCOUNT_ASSET
        )

    # --- What was read -----------------------------------------------------

    def _read_accounts(self) -> None:
        for record in self._reads.resources:
            if record.get("assetType") != facts.ACCOUNT_ASSET:
                continue
            document = _document(record)
            email = facts.text(document.get("email")) or _last(str(record.get("name", "")))
            if not facts.account_of(f"serviceAccount:{email}"):
                # Returned without the document that names it by its address.
                self.unread_accounts += 1
                continue
            self._accounts[email] = record
            unique_id = facts.text(document.get("uniqueId"))
            if is_ascii_digits(unique_id):
                self._by_unique_id[unique_id] = email

    def _account_named(self, name: str) -> str:
        """The account a resource path ends in, written by email or by unique ID."""
        last = _last(name)
        return last if last in self._accounts else self._by_unique_id.get(last, "")

    def _read_keys(self) -> None:
        for record in self._reads.resources:
            if record.get("assetType") != facts.KEY_ASSET:
                continue
            name = str(record.get("name", ""))
            email = self._account_named(str(record.get("parent", ""))) or self._account_named(
                name.rsplit("/keys/", 1)[0]
            )
            key = facts.key_of(name, _document(record), record.get(DOCUMENT_READ) is True)
            if key is None:
                continue
            if email:
                self._keys.setdefault(email, []).append((name, key))
            else:
                self._unplaced_keys += 1

    def _read_runners(self) -> None:
        for record in self._reads.resources:
            asset_type = str(record.get("assetType", ""))
            if asset_type not in facts.RUNS_AS_ASSET_TYPES:
                continue
            if record.get(DOCUMENT_READ) is not True:
                self._unread_runners += 1
                continue
            kept = _document(record)
            email: object = kept.get(facts.RUNS_AS_ACCOUNT)
            if isinstance(email, str) and email:
                self._runners.setdefault(email, []).append(record)
                if kept.get(facts.RUNS_AS_DEFAULT) is True:
                    self._by_default.add(facts.text(record.get("name")))
            elif kept.get(facts.RUNS_AS_UNDECIDED) is True:
                self._defaulted_runners += 1
        # By name, so that nothing an account says of them follows the order the
        # search happened to return them in.
        for runners in self._runners.values():
            runners.sort(key=lambda runner: facts.text(runner.get("name")))

    def _read_bindings(self) -> List[facts.Binding]:
        found: Dict[Tuple[str, str, str], facts.Binding] = {}
        for policy in self._reads.policies:
            resource = facts.text(policy.get("resource"))
            asset_type = facts.text(policy.get("assetType"))
            for binding in values.records_of(policy.get("bindings")):
                role = facts.text(binding.get("role"))
                conditional = bool(binding.get("conditional"))
                for member in values.texts_of(binding.get("members")):
                    if not (role and member and resource):
                        continue
                    key = (resource, role, member)
                    # Given both with and without a condition, the role is held
                    # without one, whichever the policy lists first.
                    if key not in found or (found[key].conditional and not conditional):
                        found[key] = facts.Binding(role, member, resource, asset_type, conditional)
        return [found[key] for key in sorted(found)]

    def _sort_bindings(self) -> None:
        for binding in self._bindings:
            email = facts.account_of(binding.member)
            if email:
                self._held.setdefault(email, []).append(binding)
                if binding.asset_type == facts.ACCOUNT_ASSET:
                    # Whether or not the account it is on was read by name.
                    self._on_accounts.add(email)
            elif facts.is_public(binding.member):
                # Everyone includes every service account; only a grant on the
                # project or above is counted as the account's own.
                if binding.at_scope:
                    self._everyone.append(binding)

    def _standing_for(self, member: str) -> List[str]:
        """The members a grant to ``member`` reaches. The holders of a basic
        role on the project read are those its policy names; of any other
        project they are not read, and the member stands for itself."""
        kind, value = facts.member_parts(member)
        if kind not in facts.PROJECT_ROLE_MEMBERS or value != self.project_id:
            return [member]
        role = f"roles/{kind.removeprefix('project').lower()}"
        # Whether the holders of the role by inheritance are among them is not
        # documented, so those who hold it on a folder or the organisation
        # above are taken to be; where the policies above were not read, the
        # member also stands for holders that were not read.
        holders = [
            binding.member
            for binding in self._bindings
            if binding.at_scope and binding.role == role
        ]
        return holders if self._reads.ancestors_read else [*holders, member]

    def _read_impersonation(self) -> None:
        """Who may act as each account of the project: through a policy on the
        account itself, or through a role on the project or above it that lets
        its holder act as every account beneath. A grant to everyone, and one to
        members that are not read, is kept apart: it reaches every account."""
        classes = self._reach.classes
        for binding in self._bindings:
            if not classes.acts(binding.role):
                if binding.asset_type == facts.ACCOUNT_ASSET and classes.unread(binding.role):
                    self._may_reach(binding)
                continue
            if binding.asset_type == facts.ACCOUNT_ASSET:
                named = self._account_named(binding.resource)
                if not named:
                    self._reaches_unnamed(binding)
                reached = [named] if named else []
            elif binding.at_scope:
                reached = list(self._accounts)
            else:
                continue
            holder = facts.account_of(binding.member)
            if holder and binding.at_scope:
                self._everywhere.setdefault(holder, []).append(binding.where)
            for target in reached:
                if target != holder:
                    self._grants.setdefault(target, []).append(binding)
            for member in self._standing_for(binding.member):
                # Who holds the role on the project itself is already said to
                # act as every account of it.
                if not (binding.at_scope and member == binding.member and holder):
                    self._reaches(member, binding, reached)

    def _may_reach(self, binding: facts.Binding) -> None:
        """Notes a custom role that was not read, held on an account's own
        policy: it may let its holder act as that account, so the holder is
        never called less for it. Held by everyone or by members that are not
        read, any account may be among its holders."""
        target = self._account_named(binding.resource)
        if not target:
            self._reaches_unnamed(binding)
            return
        for member in self._standing_for(binding.member):
            holder = facts.account_of(member)
            if holder and holder != target:
                self._maybe_targets.setdefault(holder, set()).add(target)
            elif facts.is_public(member) or facts.members_not_read(member):
                self._unread_targets.add(target)

    def _reaches_unnamed(self, binding: facts.Binding) -> None:
        """Notes a grant on an account the search returned without the document
        that names it, or did not return: the account may be any, a high
        privilege one among them, so its holder is never called less for it."""
        for member in self._standing_for(binding.member):
            holder = facts.account_of(member)
            if holder:
                self._on_unnamed.add(holder)
            elif facts.is_public(member) or facts.members_not_read(member):
                self._anyone_on_unnamed = True

    def _reaches(self, member: str, binding: facts.Binding, reached: Sequence[str]) -> None:
        """Notes that ``member`` may act as each account of ``reached``."""
        holder = facts.account_of(member)
        for target in reached:
            if target == holder:
                continue
            if holder:
                self._targets.setdefault(holder, set()).add(target)
            elif facts.is_public(member):
                self._public_grants.setdefault(target, []).append(binding)
            elif facts.members_not_read(member):
                self._unread_targets.add(target)

    # --- What each account says --------------------------------------------

    def _bindings_of(self, email: str) -> List[facts.Binding]:
        return [*self._held.get(email, ()), *self._everyone]

    def _targets_of(self, email: str) -> FrozenSet[str]:
        """The accounts ``email`` may act as: by a grant of its own, and by every
        grant to everyone."""
        own = self._targets.get(email)
        found = self._public_targets | own if own else self._public_targets
        return found - {email} if email in found else found

    def _known(self) -> Set[str]:
        return {*self._accounts, *self._held, *self._targets, *self._runners}

    def _reaching(self, seeds: Set[str], maybe: bool = False) -> Set[str]:
        """``seeds`` and every account that may act as one of them, through
        every step; with ``maybe``, also those that may be able to. Each grant
        is followed once, from the account acted as to its holder, and a grant
        to everyone once for all: the cost is that of the grants, not of the
        accounts squared."""
        known = self._known()
        holders: Dict[str, List[str]] = {}
        grants = [self._targets, self._maybe_targets] if maybe else [self._targets]
        for holder, targets in ((h, t) for held in grants for h, t in held.items()):
            for target in targets:
                holders.setdefault(target, []).append(holder)
        found = set(seeds)
        waiting = list(seeds)
        everyone = False
        while waiting:
            target = waiting.pop()
            more: Iterable[str] = holders.get(target, ())
            if target in self._public_targets and not everyone:
                # Anyone may act as it: every other account, once.
                everyone = True
                more = known
            for holder in more:
                if holder != target and holder not in found:
                    found.add(holder)
                    waiting.append(holder)
        return found

    def _high(self) -> Set[str]:
        """The accounts that are high privilege, by what each holds and then by
        whom each may act as, through every step."""
        if self._high_accounts is None:
            classes = self._reach.classes
            self._high_accounts = self._reaching(
                {
                    email
                    for email in self._known()
                    if any(b.at_scope and classes.high(b.role) for b in self._bindings_of(email))
                }
            )
        return self._high_accounts

    def _anyone_unsure(self, high: Set[str]) -> bool:
        """Whether members that are not read may act as a high privilege account
        or as one whose reach is not known; worked out once for every account."""
        if self._members_unsure is None:
            classes = self._reach.classes
            self._members_unsure = self._anyone_on_unnamed or any(
                target in high
                or target in self._unsure()
                or any(b.at_scope and classes.unread(b.role) for b in self._bindings_of(target))
                for target in self._unread_targets
            )
        return self._members_unsure

    def _unsure(self) -> Set[str]:
        """The accounts whose reach is not known: those that may act, through
        every step, as one holding a custom role that was not read on the
        project or above, and those that hold such a role on the own policy of
        an account that is high privilege or is itself one of these."""
        if self._unsure_accounts is None:
            classes = self._reach.classes
            holding = {
                email
                for email in self._known()
                if any(b.at_scope and classes.unread(b.role) for b in self._bindings_of(email))
            }
            # What an unread role on a high account's policy may give is as
            # much as that account holds.
            seeds = holding | self._high() if self._maybe_targets else holding
            # Nor is what a grant on an account that was not named may give.
            seeds = seeds | self._on_unnamed
            self._unsure_accounts = self._reaching(seeds, maybe=True) - holding
        return self._unsure_accounts

    def _dog_tag(
        self, record: Mapping[str, Any], email: str, extra: Dict[str, Any]
    ) -> Tuple[DogTag, bool]:
        """The account's own statement first: a ``dog-tag-apm12345`` word of its
        description or a tag bound to it. Else what the resources that run as it
        state, else a tag it inherits. With the tag, whether it is the account's
        own statement."""
        words = facts.text(record.get("description")).split()[:MAX_DESCRIPTION_WORDS]
        tags = gcp_tags.from_record(record.get(TAGS_RECORD))
        stated = stamp_dog_tag_fields(extra, {"dog-tag": topic_dog_tags(words)}, tags.own)
        if stated.raw:
            return stated, True
        labels: List[Mapping[str, Any]] = [
            runner[RUNNER_LABELS]
            for runner in self._runners.get(email, ())
            if is_json_object(runner.get(RUNNER_LABELS))
        ]
        used = stamp_dog_tag_fields(extra, *labels)
        if used.raw or not tags.inherited:
            return used, False
        return stamp_dog_tag_fields(extra, tags.inherited), False

    def _may_act_as(self, email: str) -> List[str]:
        """The accounts ``email`` may act as. The list says that more may exist
        when a grant may not have been read, or members that are not read, among
        whom it may be, may act as an account."""
        found = values.bounded(
            [
                *self._targets_of(email),
                *(f"every service account of {where}" for where in self._everywhere.get(email, ())),
            ]
        )
        if not self._grants_whole or self._unread_targets:
            found.append(facts.MORE_NOT_REPORTED)
        return found

    def _by_documented_default(self, runner: Mapping[str, Any]) -> bool:
        return facts.text(runner.get("name")) in self._by_default

    def _runner_text(self, runner: Mapping[str, Any]) -> str:
        """A resource as an account lists it: its kind and its name, and that it
        names no account where it runs as this one by the documented default.
        Its display name is free text, so an estate that holds no person's name
        lists it by the last part of its resource name."""
        last = _last(facts.text(runner.get("name")))
        name = last if self._reads.names_hidden else facts.text(runner.get("displayName")) or last
        shown = facts.redacted(f"{_last(facts.text(runner.get('assetType')))} {name}")
        return f"{shown} ({facts.BY_DEFAULT})" if self._by_documented_default(runner) else shown

    def _used_by_fields(self, email: str, kind: str) -> Dict[str, Any]:
        """The resources that run as an account. They are counted only when every
        resource that could run as it said which account it runs as."""
        runners = self._runners.get(email, ())
        names = sorted(
            {name for name in (facts.text(runner.get("name")) for runner in runners) if name}
        )
        whole = not self._unread_runners and not (
            self._defaulted_runners and kind == facts.DEFAULT_ACCOUNT_KIND
        )
        fields: Dict[str, Any] = {
            facts.RUNNER_NAMES_FIELD: names[: facts.MAX_RUNNER_NAMES],
            facts.RUNNER_TOTAL_FIELD: len(runners),
            facts.RUNNER_DEFAULTS_FIELD: sum(map(self._by_documented_default, runners)),
        }
        used = values.bounded([self._runner_text(runner) for runner in runners])
        if whole:
            fields["gcp_used_by_count"] = len(runners)
        else:
            used.append(facts.MORE_NOT_REPORTED)
        if used:
            fields["gcp_used_by"] = used
        return fields

    def _public_facts(self, email: str) -> List[str]:
        """That anyone may act as the account, once for each grant that says so."""
        return [
            f"{facts.PUBLIC_MAY_ACT}: {grant.member} holds {grant.text}"
            for grant in self._public_grants.get(email, ())
        ]

    def _public_access(self, public: bool) -> str:
        """Whether everyone holds a grant, said as none only of a whole read."""
        if public:
            return facts.PUBLIC
        whole = self._reach.ancestors and self._grants_whole
        return facts.NOT_PUBLIC if whole else identity.NOT_REPORTED

    def _project_fields(self) -> Dict[str, Any]:
        """What the project says: whether every resource named its account, and
        whether everyone holds a role on the project or above it."""
        fields: Dict[str, Any] = {
            facts.RUNNERS_READ_FIELD: self.runners_read,
            "gcp_public_access": self._public_access(bool(self._everyone)),
        }
        if self._everyone:
            fields["identity_high_privilege"] = values.bounded(
                [f"{binding.member} holds {binding.text}" for binding in self._everyone]
            )
        return fields

    def _googles_own(self, email: str, kind: str) -> bool:
        """Whether a high privilege account is one of Google's service agents
        that holds here only what Google gives its service: the agent of this
        project, with no role but the one Google's reference gives its domain,
        bound on the project itself. A role the estate gave it, on the project
        or on a service account, another service's role among them, and any
        role on a folder or the organisation above, its own included, is the
        estate's doing, and the agent is then classed like any other."""
        if kind != facts.GOOGLE_MANAGED or email in self._on_accounts:
            return False
        if not facts.agent_of_project(email, self._project_number):
            # An agent of another project, or one whose address does not say
            # whose it is, was put here by someone: it is classed as held.
            return False
        return all(
            binding.asset_type == facts.PROJECT_ASSET and facts.agents_own_role(email, binding.role)
            for binding in self._held.get(email, ())
            if binding.at_scope
        )

    def _ownership(self, tag: DogTag, stated: bool) -> str:
        """Who owns the account. One that states no dog-tag of its own takes
        those of the resources that run as it, the first in order as its
        application as every source does; when they name several, it says so."""
        if not tag.apm:
            # A resource that did not say which account it runs as may have
            # named this one's application.
            return identity.NO_OWNER if self.runners_read else identity.NOT_REPORTED
        return identity.OWNED if stated or len(tag.apm) == 1 else facts.SHARED_OWNERSHIP

    def _account_fields(self, email: str, high: Set[str]) -> Dict[str, Any]:
        record = self._accounts.get(email)
        kind = facts.account_kind(email, record is not None)
        held = self._bindings_of(email)
        extra: Dict[str, Any] = {"gcp_service_account": email, "identity_kind": kind}
        acts_as_high = sorted(self._targets_of(email) & high)
        # Members that are not read may act as a high privilege account, or as
        # one whose reach is not known, and this account may be one of them.
        unsure = self._anyone_unsure(high) or email in self._unsure()
        extra.update(
            facts.privilege_fields(
                held, acts_as_high, self._reach, unsure, self._public_facts(email)
            )
        )
        if extra.get("identity_privilege") == identity.NOT_REPORTED and (
            self._reach.group_level or unsure
        ):
            self.groups_hold_more = True
        if extra.get("identity_privilege") == identity.HIGH_PRIVILEGE and self._googles_own(
            email, kind
        ):
            extra["identity_privilege"] = facts.MANAGED_BY_GOOGLE
        may_act_as = self._may_act_as(email)
        if may_act_as:
            extra["gcp_can_impersonate"] = may_act_as
        extra.update(self._used_by_fields(email, kind))
        if record is None:
            # Of another project's account, or Google's, only what it holds here
            # was read: its keys, its use and its owner are someone else's.
            extra["identity_ownership"] = identity.NOT_APPLICABLE
            extra["identity_credential_status"] = identity.NOT_REPORTED
            extra["identity_activity"] = identity.NOT_REPORTED
            return extra
        extra["gcp_public_access"] = self._public_access(bool(self._public_grants.get(email)))
        document = _document(record)
        unique_id = facts.text(document.get("uniqueId"))
        if is_ascii_digits(unique_id):
            extra["gcp_service_account_id"] = unique_id
        state = facts.text(record.get("state"))
        if document.get("disabled") is True or state == "DISABLED":
            extra["identity_enabled"] = False
        elif record.get(DOCUMENT_READ) is True or state:
            # An account whose state was not returned is not said to be enabled.
            extra["identity_enabled"] = True
        extra["gcp_default_account"] = facts.default_account_status(
            kind,
            [binding.role for binding in held if binding.at_scope],
            self._reach.ancestors and not self._reach.group_writes,
        )
        extra.update(
            facts.account_key_fields(
                [key for _, key in self._keys.get(email, ())], self.now, not self._unplaced_keys
            )
        )
        extra.update(
            facts.impersonator_fields(
                self._grants.get(email, ()),
                self._grants_whole,
                self._reads.names_hidden,
                frozenset(self._accounts),
            )
        )
        name = f"{ACTIVITY_PREFIX}{self.project_id}/serviceAccounts/{email}"
        extra.update(facts.activity_fields(name, self._reads.account_activity, self.now))
        tag, stated = self._dog_tag(record, email, extra)
        extra["identity_ownership"] = self._ownership(tag, stated)
        return extra

    def _shown(self, email: str) -> bool:
        """Whether an account that is not the project's is an identity to show.
        Another project's account is shown when it holds a role on the project,
        or on a folder or the organisation above it, or any role on a service
        account here, or a resource here runs as it. A role above the project is
        known only when the policies above it were read; a run that could not
        read them names the kind as unread, so the components it made before
        are kept.

        Google's service agents are in every project, each with the role Google
        gives its service. One is left out only while every role it holds here
        is such a role and none is high privilege: a high grant is never hidden,
        nor is an account that only looks like an agent and holds anything else."""
        reaching = [binding for binding in self._held.get(email, ()) if binding.at_scope]
        acts = email in self._on_accounts or email in self._targets or email in self._runners
        if facts.is_service_agent(email):
            classes = self._reach.classes
            # By what it holds itself: a grant to everyone makes every account
            # high, and shows no agent for it.
            return acts or any(
                classes.high(binding.role) or not facts.agent_role(binding.role)
                for binding in reaching
            )
        return bool(reaching) or acts

    def _description(self, record: Optional[Mapping[str, Any]]) -> str:
        """A display name is free text: an estate that holds no person's name
        keeps the fixed description."""
        if record is None or self._reads.names_hidden:
            return ACCOUNT_DESCRIPTION
        return facts.redacted(record.get("displayName")) or ACCOUNT_DESCRIPTION

    def nodes(self) -> List[ResourceNode]:
        """Every node, a parent before its children, in an order one read always gives."""
        root = node_id("project", self.project_id)
        nodes: List[ResourceNode] = [
            ResourceNode(
                id=root,
                name=f"Google Cloud IAM ({self.project_id})",
                depth=0,
                source=SOURCE,
                description="Google Cloud project whose identities are read (root)",
                resource_type=PROJECT_TYPE,
                extra_fields=self._project_fields(),
            )
        ]
        high = self._high()
        outside = sorted(
            email for email in self._known() if email not in self._accounts and self._shown(email)
        )
        shown = {*self._accounts, *outside}
        for email in (*sorted(self._accounts), *outside):
            record = self._accounts.get(email)
            extra = self._account_fields(email, high)
            targets = self._targets_of(email) & shown
            # Each connection is an account this one is granted to act as.
            state_grants(extra, [node_id("account", target) for target in targets])
            nodes.append(
                ResourceNode(
                    id=node_id("account", email),
                    name=email,
                    depth=1,
                    source=SOURCE,
                    parent_id=root,
                    description=self._description(record),
                    resource_type=ACCOUNT_TYPE if record else EXTERNAL_ACCOUNT_TYPE,
                    extra_fields=extra,
                    connections=sorted(node_id("account", target) for target in targets),
                )
            )
            owned = {name: extra[name] for name in DOG_TAG_FIELDS if name in extra}
            for name, key in sorted(self._keys.get(email, ()), key=lambda item: item[0]):
                fields = facts.key_fields(key, self.now)
                fields["gcp_service_account"] = email
                fields.update(
                    facts.activity_fields(
                        f"{ACTIVITY_PREFIX}{self.project_id}/serviceAccounts/{email}"
                        f"/keys/{_last(name)}",
                        self._reads.key_activity,
                        self.now,
                    )
                )
                fields.update(owned)
                nodes.append(
                    ResourceNode(
                        id=node_id("key", f"{email}-{key.key_id or _last(name)[:64]}"),
                        name=f"{email} key {key.key_id[:12]}".strip(),
                        depth=2,
                        source=SOURCE,
                        parent_id=node_id("account", email),
                        description="Google Cloud service account key (user managed)",
                        resource_type=KEY_TYPE,
                        extra_fields=fields,
                    )
                )
        return nodes
