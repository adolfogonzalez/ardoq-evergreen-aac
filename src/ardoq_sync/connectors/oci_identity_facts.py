"""What the Oracle Cloud identity source says of a user, a group, a dynamic
group and a policy (ADR 0056).

Pure functions over the records the Identity API returned: no request is made
here. Each takes what was read and gives the fields an architect acts on, in the
words Microsoft Entra ID's fields already use (ADR 0047) wherever the meaning is
the same. Only metadata is kept: of a credential its kind, the day it was made
and the day it lapses, never its value, its fingerprint or its identifier.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence

from ardoq_sync.connectors import oci_policy as policy
from ardoq_sync.connectors import oci_tags
from ardoq_sync.connectors.identity_values import bounded as bounded
from ardoq_sync.connectors.identity_values import named as named
from ardoq_sync.identity_attributes import (
    ACTIVE,
    BROAD_READ,
    CREDENTIAL_WARNING_DAYS,
    EXPIRED,
    EXPIRES_SOON,
    HIGH_PRIVILEGE,
    NO_CREDENTIALS,
    NO_OWNER,
    NO_PERMISSIONS,
    NO_SIGN_IN,
    NOT_APPLICABLE,
    OWNED,
    STANDARD,
    UNUSED,
    UNUSED_AFTER_DAYS,
    VALID,
)
from ardoq_sync.identity_attributes import NOT_REPORTED as NOT_REPORTED
from ardoq_sync.utils.dog_tag import read_dog_tag
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.text import words_within

MAX_TEXT_LENGTH = 256
# A credential older than this is due to be replaced.
ROTATION_DAYS = 90
# The tags an owner is read from, free-form or in a tag namespace.
OWNER_TAGS = oci_tags.OWNER_TAGS

# Oracle Cloud renews what an instance or a function signs in with.
PLATFORM_MANAGED = "Managed by Oracle Cloud"
MFA_ENABLED = "MFA enabled"
# What the Identity API's flag tells when it is false: no factor it knows of is
# activated for the user. It was seen to be true for a user enrolled with an
# authenticator application in an identity domain; whether another factor sets
# it, and whether a sign-on policy demands one at sign-in, it does not tell, so
# this is not said to be a user without a second factor.
NO_MFA = "MFA not activated"
CURRENT = "Current"
ROTATION_DUE = "Rotation due"
RESOLVED = "Resolved"
# Resources were found, and the reader is not shown to see every resource of the
# tenancy: there may be more.
RESOLVED_IN_PART = "Resolved in part"
NOT_RESOLVED = "Not resolved"
READ = "Read"
TENANCY_ROOT = "Tenancy root"
# The OCIDs a resolved rule admits, kept whole for the links to the OCI source's
# components; a field of no Ardoq name, so it is not pushed. Beyond the bound the
# list is cut, which the count beside it shows.
MATCHED_IDS_FIELD = "oci_identity_matched_ids"
MAX_MATCHED_IDS = 2000
# On the tenancy: whether the dynamic groups were listed this run. A listing
# that was refused is not a tenancy without dynamic groups.
DYNAMIC_GROUPS_READ_FIELD = "oci_identity_dynamic_groups_read"

# The kinds of credential a user holds, as they are named on a node.
API_KEY = "API key"
AUTH_TOKEN = "auth token"  # noqa: S105 - the name of a kind of credential
CUSTOMER_SECRET_KEY = "customer secret key"  # noqa: S105 - the name of a kind of credential
OAUTH_CLIENT_CREDENTIAL = "OAuth client credential"
SMTP_CREDENTIAL = "SMTP credential"
DB_CREDENTIAL = "database credential"
# Where each kind's record holds the day it lapses; an API key has none.
EXPIRY_KEYS: Mapping[str, str] = {
    API_KEY: "",
    AUTH_TOKEN: "time_expires",
    CUSTOMER_SECRET_KEY: "time_expires",
    OAUTH_CLIENT_CREDENTIAL: "expires_on",
    SMTP_CREDENTIAL: "time_expires",
    DB_CREDENTIAL: "time_expires",
}
_GONE = frozenset({"DELETED", "DELETING"})
# A user's credentials by kind; None for a kind whose listing was refused.
Credentials = Mapping[str, Optional[Sequence[Mapping[str, Any]]]]
_INACTIVE = "INACTIVE"


def text_of(value: object) -> str:
    """``value`` as a bounded text with nothing in it that is not printed;
    anything that is not a text is empty. An address is left in: a name is
    read through this, and what stands before the ``@`` is what a user is
    called. A text a node carries whole goes through ``address_free_text``."""
    if not isinstance(value, str):
        return ""
    held = value.strip()[:MAX_TEXT_LENGTH]
    return "".join(character if character.isprintable() else "?" for character in held)


def name_of(value: object) -> str:
    """``text_of`` for the name of a component: a text longer than the bound
    ends between two words, never inside one (ADR 0068), and is empty when its
    first word is longer. The caller then names the node by its OCID."""
    return text_of(words_within(value.strip(), MAX_TEXT_LENGTH)) if isinstance(value, str) else ""


def moment_of(value: object) -> Optional[datetime]:
    """The moment a date or an ISO 8601 text names, in UTC, or None."""
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and value.strip():
        try:
            moment = datetime.fromisoformat(value.strip())
        except ValueError:
            return None
    else:
        return None
    # In UTC, so the day taken from it is the same wherever the offset was.
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).astimezone(
        timezone.utc
    )


# --- Whose it is -------------------------------------------------------------


def tag_sources(record: Mapping[str, Any]) -> oci_tags.TagMaps:
    """The tag maps a dog-tag is read from: a defined tag before a free-form
    one, by the rule every Oracle Cloud source shares."""
    return oci_tags.dog_tag_sources(record.get("freeform_tags"), record.get("defined_tags"))


def ownership_fields(record: Mapping[str, Any]) -> Dict[str, Any]:
    """Whether an identity names who answers for it: an owner tag, or the dog-tag
    of its application. The owner's address is never kept, only that there is
    one. A record with neither kind of tags is tags that were not returned."""
    freeform: object = record.get("freeform_tags")
    defined: object = record.get("defined_tags")
    if not is_json_object(freeform) and not is_json_object(defined):
        return {"identity_ownership": NOT_REPORTED}
    owner = bool(text_of(oci_tags.owner_of(freeform, defined)))
    tag = read_dog_tag(*tag_sources(record))
    named = owner or bool(tag.apm or tag.trmp)
    return {"identity_ownership": OWNED if named else NO_OWNER}


# --- Credentials -------------------------------------------------------------


def credential_metadata(kind: str, record: Mapping[str, Any]) -> Dict[str, Any]:
    """What is kept of one credential as it is read: its state, the day it was
    made and the day it lapses. Its value, its fingerprint, its identifier and
    its description are dropped here and reach no node."""
    keys = ("lifecycle_state", "time_created", EXPIRY_KEYS[kind])
    return {key: record.get(key) for key in keys if key}


def credential_fields(credentials: Credentials, now: datetime) -> Dict[str, Any]:
    """The count, the next expiry, the age and the standing of a user's API keys,
    auth tokens, customer secret keys, OAuth client credentials, SMTP
    credentials and database credentials. ``None`` for a kind is a listing that
    was refused: the user then says ``Not reported``, since a count of the kinds
    that were read would pass for all it holds.

    Every credential is one entry of the list, so the list and the count agree.
    A day that is given and cannot be read is never taken for no day: an expiry
    like that makes the standing ``Not reported``, and a credential in use with
    no day it was made makes the rotation ``Not reported`` unless one that has a
    day is already overdue."""
    if any(credentials.get(kind) is None for kind in EXPIRY_KEYS):
        return {
            "identity_credential_status": NOT_REPORTED,
            "oci_identity_credential_rotation": NOT_REPORTED,
        }
    described: List[str] = []
    expiries: List[datetime] = []
    made: List[datetime] = []
    count = inactive = undated = unread_expiries = 0
    for kind, expiry_key in EXPIRY_KEYS.items():
        for credential in credentials.get(kind) or ():
            state = text_of(credential.get("lifecycle_state")).upper()
            if state in _GONE:
                continue
            count += 1
            created = moment_of(credential.get("time_created"))
            given: object = credential.get(expiry_key) if expiry_key else None
            expires = moment_of(given)
            text = kind
            if created is not None:
                text += f" created {created.date().isoformat()}"
            if expires is not None:
                text += f" expires {expires.date().isoformat()}"
                expiries.append(expires)
            elif given is None:
                text += " expires never"
            else:
                unread_expiries += 1
                text += " expires not reported"
            if state == _INACTIVE:
                inactive += 1
                text += " (inactive)"
            elif created is not None:
                made.append(created)
            else:
                undated += 1
            described.append(text)
    fields: Dict[str, Any] = {"identity_credential_count": count}
    if not count:
        fields["identity_credential_status"] = NO_CREDENTIALS
        fields["oci_identity_credential_rotation"] = NO_CREDENTIALS
        return fields
    fields["identity_credentials"] = bounded(described)
    fields["oci_identity_inactive_credentials"] = inactive
    fields.update(_expiry_fields(expiries, count, unread_expiries, now))
    overdue = bool(made) and (now - min(made)).days > ROTATION_DAYS
    if made and (overdue or not undated):
        fields["oci_identity_oldest_credential"] = min(made).date().isoformat()
    if overdue:
        fields["oci_identity_credential_rotation"] = ROTATION_DUE
    elif undated:
        # One in use does not say when it was made: it may be the oldest.
        fields["oci_identity_credential_rotation"] = NOT_REPORTED
    else:
        # Every one in use is recent, or every one is switched off.
        fields["oci_identity_credential_rotation"] = CURRENT
    return fields


def _expiry_fields(
    expiries: Sequence[datetime], count: int, unread: int, now: datetime
) -> Dict[str, Any]:
    """How many credentials have lapsed, the next to lapse and the standing that
    gives. ``unread`` counts the expiries that were given and could not be read:
    with one, nothing is said of the standing."""
    live = sorted(expires for expires in expiries if expires > now)
    lapsed = sorted(expires for expires in expiries if expires <= now)
    fields: Dict[str, Any] = {"identity_expired_credentials": len(lapsed)}
    if unread:
        fields["identity_credential_status"] = NOT_REPORTED
        return fields
    if not expiries:
        fields["identity_credential_status"] = VALID
        return fields
    # The next credential to lapse; when every one has, the last that did.
    nearest = live[0] if live else lapsed[-1]
    fields["identity_credential_expires"] = nearest.date().isoformat()
    if not live and len(lapsed) == count:
        fields["identity_credential_status"] = EXPIRED
    elif live and (nearest - now).days <= CREDENTIAL_WARNING_DAYS:
        fields["identity_credential_status"] = EXPIRES_SOON
    else:
        fields["identity_credential_status"] = VALID
    return fields


# --- Sign-in -----------------------------------------------------------------


def mfa_fields(user: Mapping[str, Any]) -> Dict[str, Any]:
    """Whether a user who may sign in to the console with a password has a second
    factor. A user who signs in through another identity provider has it there,
    where this source does not read."""
    capabilities: object = user.get("capabilities")
    console: object = (
        capabilities.get("can_use_console_password") if is_json_object(capabilities) else None
    )
    activated: object = user.get("is_mfa_activated")
    if console is False:
        status = NOT_APPLICABLE
    elif text_of(user.get("identity_provider_id")) or not isinstance(activated, bool):
        status = NOT_REPORTED
    elif not isinstance(console, bool):
        status = NOT_REPORTED
    else:
        status = MFA_ENABLED if activated else NO_MFA
    return {"oci_identity_mfa": status}


def signs_in_dated(users: Sequence[Mapping[str, Any]]) -> bool:
    """Whether any user of the read carries the day it last signed in. The
    listing returns the field for every user, empty where there is none, so a
    read in which no user has one cannot tell "never signed in" from "not
    recorded here"."""
    return any(moment_of(user.get("last_successful_login_time")) is not None for user in users)


def sign_in_fields(user: Mapping[str, Any], now: datetime, dated: bool = True) -> Dict[str, Any]:
    """When the user last signed in and whether that is recent. ``dated`` is
    whether any user of the read carries a day (``signs_in_dated``): without one,
    and for a day that is given and cannot be read, the user says ``Not
    reported``. With one, a user that holds no day has no sign-in recorded."""
    given: object = user.get("last_successful_login_time")
    moment = moment_of(given)
    if moment is None:
        return {"identity_activity": NO_SIGN_IN if dated and given is None else NOT_REPORTED}
    return {
        "identity_last_used": moment.date().isoformat(),
        "identity_activity": UNUSED if (now - moment).days > UNUSED_AFTER_DAYS else ACTIVE,
    }


def common_fields(record: Mapping[str, Any]) -> Dict[str, Any]:
    """What every identity of the tenancy carries: the day it was made and
    whether it is active."""
    fields: Dict[str, Any] = {}
    created = moment_of(record.get("time_created"))
    if created is not None:
        fields["identity_created"] = created.date().isoformat()
    state = text_of(record.get("lifecycle_state")).upper()
    if state:
        fields["identity_enabled"] = state == "ACTIVE"
    return fields


# --- What it may do ----------------------------------------------------------


def privilege_fields(
    grants: Optional[Sequence[policy.Grant]],
    whole: bool = True,
    one_holder: bool = True,
    tags_decide: bool = False,
) -> Dict[str, Any]:
    """What the policy statements that name an identity let it do, and how far
    that reaches. ``High privilege`` is a statement that manages or uses every
    resource of the tenancy, one that manages who may do what there (policies,
    users, groups, dynamic groups, domains, credentials, identity providers or
    authentication policies), one that changes dynamic groups, or two that
    together change users and groups, and so put any user in any group. With
    ``tags_decide``, which is a statement somewhere whose condition reads a tag,
    so is one that lets its holder apply tags across the tenancy. ``Broad read``
    is one that reads every resource of the tenancy. A condition after ``where``
    and a ``deny`` statement narrow a grant and are not weighed: the level is the
    most the statements allow.

    ``None`` is policies that could not be read, and ``whole`` False is a read in
    part (a compartment refused, a statement that is not the documented grammar,
    a group whose members were not returned): unless something found is high,
    the identity then says ``Not reported``. So does one a statement grants a
    list of permissions, which is not classed. ``one_holder`` False is the
    statements of a policy, which name several holders: two of them are then not
    read as held together. The count is written only for a whole read: beside
    ``Not reported`` it would pass for all the identity holds."""
    held = list(grants or ())
    reasons = [grant.text for grant in held if grant.level == policy.HIGH]
    if one_holder:
        reasons += [
            f"Changes users and groups: {grant.text}" for grant in policy.membership_control(held)
        ]
    if tags_decide:
        reasons += [
            f"Applies the tags that conditions read: {grant.text}"
            for grant in held
            if grant.applies_tags
        ]
    fields: Dict[str, Any] = {}
    if grants is not None and whole:
        fields["identity_permission_count"] = len(held)
    if held:
        fields["identity_permissions"] = bounded([grant.text for grant in held])
    unread = grants is None or not whole or any(g.level == policy.UNKNOWN for g in held)
    if reasons:
        fields["identity_privilege"] = HIGH_PRIVILEGE
        fields["identity_high_privilege"] = bounded(reasons)
    elif unread:
        fields["identity_privilege"] = NOT_REPORTED
    elif any(grant.level == policy.BROAD_READ for grant in held):
        fields["identity_privilege"] = BROAD_READ
    else:
        fields["identity_privilege"] = STANDARD if held else NO_PERMISSIONS
    return fields


# --- Dynamic groups ----------------------------------------------------------


@dataclass(frozen=True)
class Inventory:
    """What the reader's search returned from every region the tenancy is
    subscribed to: each resource's OCID with its compartment's, the resource
    types the search lists, and whether the policies show the reader to see
    every resource of the tenancy. A search answers with what its caller may
    see and says nothing of the rest, so without that a short answer cannot be
    told from a whole one."""

    resources: Mapping[str, str]
    types: FrozenSet[str] = frozenset()
    sees_everything: bool = False


def _searched(clauses: Sequence[policy.Clause], inventory: Inventory) -> bool:
    """Whether the search lists every type the clauses name: by that name among
    its types, or by a resource of the type among what it returned. A type it
    does not list has no resource in the inventory whether or not one exists."""
    seen = {policy.ocid_type(ocid) for ocid in inventory.resources}
    return all(kind in inventory.types or kind in seen for kind in policy.clause_types(clauses))


def rule_fields(rule: Optional[str], inventory: Optional[Inventory]) -> Dict[str, Any]:
    """Which inventoried resources a dynamic group's matching rule admits.
    ``rule`` None is a rule that was not returned and ``inventory`` None a search
    that was not whole (a region failed or was not read, a bound was passed):
    both say ``Not reported``. So does a rule that names a type the search does
    not list, and one for which nothing was found while the reader is not shown
    to see every resource: a zero there would pass for a rule that admits
    nothing. Resources found by such a reader say ``Resolved in part``, with no
    count. A rule this source does not resolve (a tag, an inequality, a nested
    group, a text that is not the documented syntax) says ``Not resolved`` and
    names no resource."""
    if rule is None:
        return {"oci_identity_rule_resolution": NOT_REPORTED}
    fields: Dict[str, Any] = {"oci_identity_matching_rule": policy.shown_rule(rule)}
    clauses = policy.rule_clauses(rule)
    if clauses is None:
        fields["oci_identity_rule_resolution"] = NOT_RESOLVED
        return fields
    if inventory is None or not _searched(clauses, inventory):
        fields["oci_identity_rule_resolution"] = NOT_REPORTED
        return fields
    matched = policy.admitted(clauses, inventory.resources)
    if inventory.sees_everything:
        fields["oci_identity_rule_resolution"] = RESOLVED
        fields["oci_identity_matched_count"] = len(matched)
    elif matched:
        fields["oci_identity_rule_resolution"] = RESOLVED_IN_PART
    else:
        fields["oci_identity_rule_resolution"] = NOT_REPORTED
    if matched:
        fields["oci_identity_matched_resources"] = bounded(matched)
        fields[MATCHED_IDS_FIELD] = matched[:MAX_MATCHED_IDS]
    return fields
