"""AWS IAM as a source: the identities an account's workloads and people sign in
with (ADR 0054).

Reads, with the access key every AWS source signs in with, an account's roles
and users: who answers for each, how its credentials stand, what its policies
allow, who may assume a role, which workloads run as it and when it was last
used. Only metadata is read: no secret, no access key ID and no external ID.
No mail address is kept, and a text from the account is bounded and cleaned of
control characters before a node carries it. A user is named by its user name
unless ``feature.identity_hide_names.enabled`` is on, and then by its kind and
the start of a digest of IAM's unique ID, which the node carries whole in a field.

The tree is the account, and under it each role, the root user and each user. It
is pushed to the workspace Microsoft Entra ID's identities are in (ADR 0047),
and the fields that mean the same in both are the same fields. An identity names
its application by the ``dog-tag`` tag every AWS resource carries.
"""

import logging
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from ardoq_sync.config import Config
from ardoq_sync.connectors import aws as inventory
from ardoq_sync.connectors import aws_iam_identity as identity
from ardoq_sync.connectors.aws_iam_reader import (
    AuthorizationDetails,
    CredentialReport,
    IamReader,
)
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.identity_values import (
    address_free_text,
    bounded,
    clean_node,
    moment_of,
    name_of,
    named,
    records_of,
    short_hash,
    text_of,
    texts_of,
)
from ardoq_sync.data_flows.rules import state_grants
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.identity_attributes import NOT_APPLICABLE
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_AWS_IAM
from ardoq_sync.utils.identity_names import (
    NAMES_HIDDEN_FIELD,
    PERSON_TYPES_FIELD,
    keyed_description,
    names_hidden,
    person_name,
    stable_label,
)
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log

SOURCE = "AwsIam"
ACCOUNT_TYPE = "AwsIamAccount"
ROLE_TYPE = "AwsIamRole"
USER_TYPE = "AwsIamUser"

MANAGED = "managed"
INLINE = "inline"
# IAM lets a user be in ten groups; a record that names more is not followed
# past this bound.
MAX_GROUPS = 50

_ROLE_DESCRIPTIONS: Mapping[str, str] = {
    identity.KIND_ROLE: "AWS IAM role",
    identity.KIND_AWS_MANAGED: "AWS IAM role AWS manages",
    identity.KIND_SSO: "AWS IAM role of an IAM Identity Center permission set",
}

Documents = Mapping[str, Optional[Dict[str, Any]]]


def account_node_id(account: str) -> str:
    return f"aws-iam-{account}"


# The unique ID IAM gives a role or a user (``AROA...``, ``AIDA...``).
_UNIQUE_ID = re.compile(r"[A-Z0-9]{16,128}")
USER_KIND = "IAM user"


def unique_id_of(record: Mapping[str, Any], key: str, arn: str) -> str:
    """IAM's unique ID of a role or a user: it names no person, and
    ``aws iam list-users`` and ``list-roles`` show it. A record without one is
    given a short hash of its ARN."""
    held = text_of(record.get(key))
    return held if _UNIQUE_ID.fullmatch(held) else short_hash(arn)


def identity_node_id(account: str, arn: str, unique_id: str = "") -> str:
    """An identity's node. A role is its account and the part of its ARN that
    names it, so a role made again under the same name is the same component.
    A user, and a role whose name holds a mail address, is its account and
    IAM's unique ID of it: the node's ID then names no person, whether or not
    names are shown."""
    resource = "".join(ch for ch in identity.resource_of(arn) if ch.isprintable())
    if unique_id and (resource.startswith("user/") or "@" in resource):
        resource = f"id/{unique_id}"
    return f"{account_node_id(account)}#{resource}"


# What stands for a name the estate chose, on the node of a user whose name is
# hidden: a group, a policy or a boundary is often named for the person.
NAME_HIDDEN = "name hidden"


def _aws_own(policy_arn: object) -> bool:
    """Whether a managed policy is one of AWS's own, whose name names nobody."""
    return (
        isinstance(policy_arn, str)
        and identity.resource_of(policy_arn) != ""
        and (policy_arn.split(":")[4:5] == ["aws"])
    )


def _held(
    record: Mapping[str, Any],
    inline_key: str,
    documents: Documents,
    through: str = "",
    hidden: bool = False,
) -> List[identity.Policy]:
    """The policies a role, a user or a group holds: those written into it and
    the managed ones attached to it. With ``hidden``, a policy the estate named
    is listed without its name; one of AWS's own keeps it."""
    prefix = f"{through} " if through else ""
    policies: List[identity.Policy] = []
    for policy in records_of(record.get(inline_key)):
        document: object = policy.get("PolicyDocument")
        policies.append(
            identity.Policy(
                f"{prefix}{INLINE}",
                NAME_HIDDEN if hidden else text_of(policy.get("PolicyName")),
                dict(document) if is_json_object(document) else None,
            )
        )
    for policy in records_of(record.get("AttachedManagedPolicies")):
        arn = policy.get("PolicyArn")
        unnamed = hidden and not _aws_own(arn)
        policies.append(
            identity.Policy(
                f"{prefix}{MANAGED}",
                NAME_HIDDEN if unnamed else text_of(policy.get("PolicyName")),
                documents.get(arn) if isinstance(arn, str) else None,
            )
        )
    return policies


def _boundary(record: Mapping[str, Any], hidden: bool = False) -> str:
    """The name of the policy that bounds what an identity's own may allow; with
    ``hidden``, that there is one, unless it is one of AWS's own."""
    boundary: object = record.get("PermissionsBoundary")
    arn: object = boundary.get("PermissionsBoundaryArn") if is_json_object(boundary) else None
    if not isinstance(arn, str):
        return ""
    name = identity.resource_of(arn).removeprefix("policy/")
    return NAME_HIDDEN if name and hidden and not _aws_own(arn) else name


class AwsIamConnector(SourceConnector):
    """Connector for an AWS account's IAM roles and users."""

    def __init__(
        self,
        reader: IamReader,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        super().__init__(source_name=SOURCE, flags=flags, settings=settings)
        self._reader = reader
        self._clock = clock
        self._roles = identity.RoleWorths({})
        self._shown: identity.PrincipalLabel = identity.part_of
        # By node ID, the name a release that cut inside a word gave a role
        # whose name differs now (ADR 0068).
        self._former_names: Dict[str, str] = {}

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_AWS_IAM, default=False):
            return None
        if not active.identity_ardoq_workspace_id:
            return None
        log = logging.getLogger(f"{__name__}.AwsIamConnector")
        if inventory.boto3 is None:
            log.warning("The AWS IAM connector is on but boto3 is not installed - skipping.")
            return None
        signed_in = inventory.sdk_session(active)
        if signed_in is None:
            return None
        boto_session, _ = signed_in
        # IAM is one service for the whole account: the session's region only
        # chooses the partition's endpoint.
        # Explicit timeouts and bounded retries: the SDK's defaults wait a
        # minute to connect.
        config = inventory.boto3.session.Config(**inventory.client_settings())
        reader = IamReader(
            boto_session.client("iam", config=config),
            boto_session.client("sts", config=config),
            log,
        )
        return cls(reader, flags=flags, settings=settings)

    def close(self) -> None:
        try:
            self._reader.close()
        finally:
            super().close()

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.identity_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        """IAM is synced as a model tree; the flat catalog path is unused."""
        return []

    def fetch_resource_tree(self) -> List[ResourceNode]:
        self._state(former_names={})
        caller = self._reader.caller()
        details = self._reader.authorization_details()
        report = self._reader.credential_report()
        nodes = self.tree(caller["account"], caller["arn"], details, report)
        self._state(former_names=self._former_names)
        self._log.info("Built the AWS IAM tree: %d nodes.", len(nodes))
        return nodes

    # --- The tree ------------------------------------------------------------

    def tree(
        self,
        account: str,
        caller_arn: str,
        details: AuthorizationDetails,
        report: Optional[CredentialReport],
    ) -> List[ResourceNode]:
        """The account, then its roles, its root user and its users, each kind in
        the order of its ARNs, so two reads of an unchanged account are equal."""
        self._sensitive_actions_ready()
        self._former_names = {}
        now = self._clock()
        root_id = account_node_id(account)
        # Read by the rename in place, which then gives the component of a user
        # who has left its stable label too: of a user, and of nothing else.
        account_fields: Dict[str, Any] = {
            NAMES_HIDDEN_FIELD: names_hidden(self._flags),
            PERSON_TYPES_FIELD: [USER_TYPE],
        }
        if report is not None and report.generated is not None:
            # IAM keeps a report four hours: what the users say of their
            # credentials is as of this time, not of the run's.
            account_fields["aws_iam_credential_report_time"] = report.generated.astimezone(
                timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
        nodes: List[ResourceNode] = [
            ResourceNode(
                id=root_id,
                name=f"AWS account {account}",
                depth=0,
                source=SOURCE,
                description="AWS account, as IAM describes its identities",
                resource_type=ACCOUNT_TYPE,
                extra_fields=account_fields,
            )
        ]
        roles = sorted(details.roles, key=lambda role: identity.arn_of(role.get("Arn")))
        users = sorted(details.users, key=lambda user: identity.arn_of(user.get("Arn")))
        # Whole or not at all: an identity left out would pass for one deleted.
        for record in (*roles, *users):
            if not identity.resource_of(identity.arn_of(record.get("Arn"))):
                raise APIError("AWS IAM: an identity was returned without an ARN.")
        groups = {text_of(group.get("GroupName")): group for group in details.groups}
        hidden = names_hidden(self._flags)
        ids: Dict[str, str] = {}
        labels: Dict[str, str] = {}
        for user in users:
            arn = identity.arn_of(user.get("Arn"))
            unique_id = unique_id_of(user, "UserId", arn)
            ids[arn] = identity_node_id(account, arn, unique_id)
            labels[arn] = stable_label(USER_KIND, unique_id)
        for role in roles:
            arn = identity.arn_of(role.get("Arn"))
            ids[arn] = identity_node_id(account, arn, unique_id_of(role, "RoleId", arn))

        def user_label(arn: str) -> str:
            """How a resource of IAM is named wherever a text of the tree names
            one, a trust policy's principal and a policy's resource alike: as
            its ARN names it, or, with names hidden, by the user's stable label
            and otherwise without what can name a person."""
            resource = identity.resource_of(arn) or identity.part_of(arn)
            if not hidden:
                return resource
            return labels.get(arn) or identity.without_person(resource)

        self._shown = user_label
        # What each role's own policies allow, by its ARN: an identity that may
        # assume or pass a named role is worth what that role is, and each
        # role's worth is worked out once for the tree.
        self._roles = identity.RoleWorths(
            {
                identity.arn_of(role.get("Arn")): identity.assess(
                    _held(role, "RolePolicyList", details.policies),
                    identity.Holder(identity.arn_of(role.get("Arn")), shown=user_label),
                )
                for role in roles
            }
        )
        # By node ID, what a release that cut a name inside a word called a
        # role or a user, before the node is cleaned (ADR 0068). A user's
        # component is found by its key (ADR 0056); its former name says how
        # the names beside it were told apart, and finds a component that
        # carries no key.
        before: Dict[str, str] = {}
        for role in roles:
            arn = identity.arn_of(role.get("Arn"))
            node = self._role_node(account, role, details.policies, now, user_label)
            node.id = ids[arn]
            before[node.id] = text_of(role.get("RoleName")) or identity.resource_of(arn)
            nodes.append(node)
        partition = identity.partition_of(caller_arn)
        nodes.append(self._root_user_node(account, partition, report, now))
        for user in users:
            arn = identity.arn_of(user.get("Arn"))
            node = self._user_node(account, user, groups, details.policies, report, now, hidden)
            node.id = ids[arn]
            before[node.id] = person_name(
                self._flags,
                USER_KIND,
                text_of(user.get("UserName")),
                unique_id_of(user, "UserId", arn),
            )
            if hidden:
                # The ARN ends in the user's name.
                node.extra_fields.pop("aws_iam_arn", None)
            nodes.append(node)
        self._connect(roles, ids, nodes)
        for node in nodes:
            clean_node(node)
        for node in nodes:
            if node.id in before:
                named(self._former_names, node.id, node.name, address_free_text(before[node.id]))
        return nodes

    @staticmethod
    def _sensitive_actions_ready() -> None:
        """Reads the packaged sensitive actions before a privilege is judged by
        them. A file that cannot be used fails this source, and no other, with
        what is wrong with it."""
        try:
            identity.sensitive_actions()
            identity.own_user_actions()
        except (ValueError, OSError) as error:
            raise APIError(
                f"AWS IAM: the sensitive actions file {identity.SENSITIVE_ACTIONS_FILE} "
                f"cannot be used: {sanitize_for_log(error)}"
            ) from error

    def _identity_fields(self, record: Mapping[str, Any], kind: str) -> Dict[str, Any]:
        """What a role and a user say alike: the ARN, the kind, the day it was
        made, its dog-tag and whether anyone answers for it."""
        extra: Dict[str, Any] = {
            "aws_iam_arn": identity.arn_of(record.get("Arn")),
            "identity_kind": kind,
        }
        # A date field holds a date or nothing: a day that was not returned, or
        # cannot be read, leaves it empty.
        created = moment_of(record.get("CreateDate"))
        if created is not None:
            extra["identity_created"] = created.date().isoformat()
        tags: object = record.get("Tags")
        # The tags themselves are not kept: an owner tag holds an address.
        tag = stamp_dog_tag_fields(extra, tags)
        extra["identity_ownership"] = (
            NOT_APPLICABLE if kind == identity.KIND_AWS_MANAGED else identity.ownership(tags, tag)
        )
        return extra

    def _role_node(
        self,
        account: str,
        role: Mapping[str, Any],
        documents: Documents,
        now: datetime,
        user_label: identity.UserLabel = identity.resource_of,
    ) -> ResourceNode:
        arn = identity.arn_of(role.get("Arn"))
        trust = identity.trust_fields(role.get("AssumeRolePolicyDocument"), account, user_label)
        kind = identity.role_kind(role.get("Path"), trust["aws_iam_trust"])
        extra = self._identity_fields(role, kind)
        extra["aws_iam_unique_id"] = unique_id_of(role, "RoleId", arn)
        extra.update(identity.role_credential_fields())
        extra.update(
            identity.privilege_fields(
                _held(role, "RolePolicyList", documents),
                _boundary(role),
                self._roles,
                identity.Holder(arn, shown=self._shown),
            )
        )
        extra.update(trust)
        extra.update(identity.role_activity_fields(role, now))
        profiles = bounded(
            [
                text_of(profile.get("InstanceProfileName"))
                for profile in records_of(role.get("InstanceProfileList"))
            ]
        )
        if profiles:
            extra["aws_iam_instance_profiles"] = profiles
        return ResourceNode(
            id=identity_node_id(account, arn),
            name=name_of(role.get("RoleName")) or identity.resource_of(arn),
            depth=1,
            source=SOURCE,
            parent_id=account_node_id(account),
            description=_ROLE_DESCRIPTIONS[kind],
            resource_type=ROLE_TYPE,
            extra_fields=extra,
        )

    def _user_node(
        self,
        account: str,
        user: Mapping[str, Any],
        groups: Mapping[str, Mapping[str, Any]],
        documents: Documents,
        report: Optional[CredentialReport],
        now: datetime,
        hidden: bool = False,
    ) -> ResourceNode:
        """A user's node. With ``hidden``, nothing on it is a name the estate
        chose: its groups are counted, and its groups, its own policies and its
        boundary are listed without their names."""
        arn = identity.arn_of(user.get("Arn"))
        name = text_of(user.get("UserName"))
        extra = self._identity_fields(user, identity.KIND_USER)
        extra["aws_iam_unique_id"] = unique_id_of(user, "UserId", arn)
        policies = _held(user, "UserPolicyList", documents, hidden=hidden)
        member_of = texts_of(user.get("GroupList"))[:MAX_GROUPS]
        for group_name in member_of:
            group = groups.get(text_of(group_name))
            through = "group" if hidden else f"group {text_of(group_name)}"
            if group is None:
                # A group the listing did not return: what it grants is not known.
                policies.append(identity.Policy(through, "", None))
            else:
                policies.extend(
                    _held(group, "GroupPolicyList", documents, through=through, hidden=hidden)
                )
        if member_of and hidden:
            extra["aws_iam_groups"] = [f"{len(member_of)} group(s), {NAME_HIDDEN}"]
        elif member_of:
            extra["aws_iam_groups"] = bounded([text_of(group_name) for group_name in member_of])
        # A policy may name the user who holds it by a policy variable.
        holder = identity.Holder(arn, name, text_of(user.get("UserId")), self._shown)
        extra.update(
            identity.privilege_fields(policies, _boundary(user, hidden), self._roles, holder)
        )
        extra.update(self._credentials(report, arn, name, now))
        unique_id = unique_id_of(user, "UserId", arn)
        return ResourceNode(
            id=identity_node_id(account, arn),
            name=person_name(self._flags, USER_KIND, name_of(user.get("UserName")), unique_id),
            depth=1,
            source=SOURCE,
            parent_id=account_node_id(account),
            # The key the component is found by when its name changes.
            description=keyed_description(USER_KIND, unique_id),
            resource_type=USER_TYPE,
            extra_fields=extra,
        )

    @staticmethod
    def _credentials(
        report: Optional[CredentialReport], arn: str, user: str, now: datetime
    ) -> Dict[str, Any]:
        """A user's credentials from its row of the report: the row that names
        both the user's ARN and its name. A report that was read and holds no
        such row was made before the user was, or its row was not whole:
        nothing is said of credentials it did not show."""
        row = None if report is None else report.row_of(arn, user)
        return identity.credential_fields(row, now)

    def _root_user_node(
        self,
        account: str,
        partition: str,
        report: Optional[CredentialReport],
        now: datetime,
    ) -> ResourceNode:
        root_arn = f"arn:{partition}:iam::{account}:root"
        extra: Dict[str, Any] = {
            "aws_iam_arn": root_arn,
            "identity_kind": identity.KIND_ROOT,
            "identity_ownership": NOT_APPLICABLE,
            **identity.root_privilege_fields(),
            **self._credentials(report, root_arn, identity.ROOT_ROW, now),
        }
        # The root user is in no listing: only its row of the credential report
        # says when it, and so the account, was made.
        row = None if report is None else report.row_of(root_arn, identity.ROOT_ROW)
        created = None if row is None else moment_of(row.get("user_creation_time"))
        if created is not None:
            extra["identity_created"] = created.date().isoformat()
        return ResourceNode(
            id=f"{account_node_id(account)}#root",
            name="Root user",
            depth=1,
            source=SOURCE,
            parent_id=account_node_id(account),
            description="The AWS account's root user",
            resource_type=USER_TYPE,
            extra_fields=extra,
        )

    @staticmethod
    def _connect(
        roles: Sequence[Mapping[str, Any]], ids: Mapping[str, str], nodes: List[ResourceNode]
    ) -> None:
        """Connects each role and user of the account to the roles whose trust
        policy names it. The account's own ``root`` ARN names the account, not
        its root user, and is no key of ``ids``."""
        by_id = {node.id: node for node in nodes}
        for role in roles:
            role_id = ids[identity.arn_of(role.get("Arn"))]
            for arn in identity.trusted_arns(role.get("AssumeRolePolicyDocument")):
                trusted = by_id.get(ids.get(arn, ""))
                if trusted is not None and trusted.id != role_id:
                    trusted.connections.append(role_id)
        for node in nodes:
            node.connections = sorted(set(node.connections))
            # Every connection made here is a role the node may assume.
            state_grants(node.extra_fields, node.connections)
