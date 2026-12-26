"""What an estate is given differently by ADR 0056 while Oracle Cloud identity
and hidden names are both switched off. Each difference from before is stated
here beside what it replaced, and the changelog names the same ones:

1. a list on a Microsoft Entra ID component keeps a value that repeats and, when
   it is cut, ends by saying how many it leaves out;
2. a mail address in a dog-tag is replaced by a placeholder in the raw value and
   among the invalid tokens;
3. on an Oracle Cloud resource a defined tag that names an owner or a dog-tag is
   read in place of a free-form one: where a defined tag names the owner, every
   free-form owner tag, one that agrees or is empty too, is left off the
   resource's tags, and where both kinds carry a dog-tag the defined one is read
   alone, or the free-form one where the defined one holds delimiters alone;
4. Conditional Access policies that could not be listed are carried from the
   last read, marked as not read, where before they were taken for removed;
5. the run's state says when a kind a source may be refused was last read, and
   the last read itself is kept in a file of its own beside the state;
6. the warning that lists a tree's orphans names the components of the tree's
   own source that it no longer holds, where before it named every component
   of the workspace the tree lacked, another source's and those made by hand
   among them. What is marked and deleted is as it was: the source's own.

Everything else an Entra ID tenant gives is as it was: no key, no label, no
rename, and no word of Oracle Cloud identity. That is held against a record of
what the release before the shared identity fields (ADR 0054) gave for the same
tenant, tree and registry (``tests/data/entra_before_shared_identity_fields.json``):
the record, with the fifteen fields that were renamed for every identity source
renamed and the kind of each identity said in the shared list's words, is what
this release gives, to the last value. Any other difference fails.

One field is newer than that record and is no difference in what Ardoq is
given: a record that holds a grant lists the IDs of what it may reach in
``access_grants`` (ADR 0074), which is read by the curated model alone and is
registered as no Ardoq field. It is held here to be exactly the connections
the record had.
"""

import dataclasses
import json
import logging
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Tuple
from unittest.mock import MagicMock, patch

import test_connector_entra as entra
from _ardoq_doubles import one_environment
from _testsupport import FakeFlags, as_mock
from test_manager import bare_manager
from test_unread_kinds import Memory

from ardoq_sync.connectors import entra_identity, oci_tags
from ardoq_sync.connectors.entra_identity import MAX_LIST_LENGTH
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.data_flows.rules import ACCESS_GRANTS_FIELD
from ardoq_sync.entra_attributes import (
    ENTRA_ATTRIBUTE_FIELDS,
    ENTRA_FIELD_TYPES,
    ENTRA_TYPE_NAMES,
)
from ardoq_sync.identity_attributes import SHARED_IDENTITY_FIELDS
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync import identity_rename
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.unread_kinds import (
    NOT_READ_SINCE_FIELD,
    UNREAD_STATE_KEY,
    file_name,
    unread_summary,
)
from ardoq_sync.utils import identity_names
from ardoq_sync.utils.dog_tag import DOG_TAG_FIELDS, parse_dog_tag, stamp_dog_tag_fields
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_OCI_IDENTITY, FF_FEATURE_IDENTITY_HIDE_NAMES

CA = "EntraConditionalAccessPolicy"
BEFORE = Path(__file__).parent / "data" / "entra_before_shared_identity_fields.json"
# Taken when the modules are loaded, before any test runs: the fixture's records
# are shared by the tests of the connector, and a read fills in some of them.
ESTATE_AS_WRITTEN: Dict[str, Any] = json.loads(json.dumps(entra.estate()))
# The fields ADR 0054 renamed so that every identity source writes them: what a
# component was given under the first name it is now given under the second.
RENAMED: Dict[str, str] = {
    "entra_identity_kind": "identity_kind",
    "entra_created": "identity_created",
    "entra_account_enabled": "identity_enabled",
    "entra_ownership": "identity_ownership",
    "entra_credential_count": "identity_credential_count",
    "entra_credentials": "identity_credentials",
    "entra_credential_expires": "identity_credential_expires",
    "entra_credential_status": "identity_credential_status",
    "entra_expired_credentials": "identity_expired_credentials",
    "entra_permission_count": "identity_permission_count",
    "entra_permissions": "identity_permissions",
    "entra_privilege": "identity_privilege",
    "entra_high_privilege": "identity_high_privilege",
    "entra_last_sign_in": "identity_last_used",
    "entra_activity": "identity_activity",
}
# The kind, which only a managed identity said before, in the shared list's words.
KIND_NOW: Dict[str, str] = {
    "System assigned": "Managed identity, system assigned",
    "User assigned": "Managed identity, user assigned",
}
# The kind the two resource types that said none before now say.
KIND_ADDED: Dict[str, str] = {
    "EntraApplication": "App registration",
    "EntraServicePrincipal": "Service principal",
}
# The resource types of a principal, whose connections are grants it holds;
# what a registration asks for and what a policy is scoped to are none.
GRANTING_TYPES = ("EntraServicePrincipal", "EntraManagedIdentity")


def label_of_field(name: str) -> str:
    """The Ardoq field a field name is registered as: ``a_b`` as ``A_B``."""
    return "_".join(
        part.upper() if part in ("id", "api") else part.capitalize() for part in name.split("_")
    )


def as_now(record: Dict[str, Any]) -> Dict[str, Any]:
    """A node as the earlier release gave it, with the listed differences applied."""
    after = json.loads(json.dumps(record))
    fields: Dict[str, Any] = {}
    for name, value in after["extra_fields"].items():
        if name == "entra_identity_kind":
            value = KIND_NOW[value]
        fields[RENAMED.get(name, name)] = value
    added = KIND_ADDED.get(after["resource_type"])
    if added is not None:
        fields["identity_kind"] = added
    if after["resource_type"] in GRANTING_TYPES and after["connections"]:
        # Every connection of a service principal is a grant it holds.
        fields[ACCESS_GRANTS_FIELD] = sorted(set(after["connections"]))
    after["extra_fields"] = fields
    return after


CA_LISTING = "/v1.0/identity/conditionalAccess/policies"
WS = "ws-identity"


def before_bounded(values: List[str]) -> List[str]:
    """A list as it was bounded before: without repeats, cut without a word."""
    return sorted({value for value in values if value})[:MAX_LIST_LENGTH]


def before_oci_tags(
    free: Mapping[str, Any], defined: Mapping[str, Any]
) -> Tuple[str, Dict[str, Any]]:
    """The owner and the dog-tag fields as the OCI source read them before: a
    free-form owner first, and the dog-tag from every map together."""
    owner = ""
    if not any(free.get(name) for name in oci_tags.OWNER_TAGS):
        for _, space in sorted(defined.items()):
            for name in oci_tags.OWNER_TAGS:
                value = space.get(name)
                if not owner and isinstance(value, str) and value.strip():
                    owner = value.strip()
    else:
        owner = next(str(free[name]) for name in oci_tags.OWNER_TAGS if free.get(name))
    fields: Dict[str, Any] = {}
    stamp_dog_tag_fields(fields, free, *defined.values())
    return owner, fields


def now_oci_tags(free: Mapping[str, Any], defined: Mapping[str, Any]) -> Tuple[str, Dict[str, Any]]:
    fields: Dict[str, Any] = {}
    stamp_dog_tag_fields(fields, *oci_tags.dog_tag_sources(free, defined))
    return oci_tags.owner_of(free, defined), fields


OCI_READ = ("owner_email", "tags", *DOG_TAG_FIELDS)


def before_oci_resource(free: Mapping[str, Any], defined: Mapping[str, Any]) -> Dict[str, Any]:
    """What a resource of the OCI source said of its owner, its tags and its
    dog-tag before: the defined owner only where no free-form owner tag held a
    value, every free-form tag kept, and the dog-tag from every map together."""
    fields: Dict[str, Any] = {"tags": dict(free)}
    if not any(free.get(name) for name in oci_tags.OWNER_TAGS):
        owner, _ = before_oci_tags(free, defined)
        if owner:
            fields["owner_email"] = owner
    stamp_dog_tag_fields(fields, fields["tags"], *defined.values())
    return fields


def now_oci_resource(free: Mapping[str, Any], defined: Mapping[str, Any]) -> Dict[str, Any]:
    """The same, as the OCI source reads the resource now."""
    source = OCIConnector(MagicMock(), "ocid1.tenancy.oc1..aaaa1234")
    resource = {
        "identifier": "ocid1.bucket.oc1.eu.b1",
        "resource_type": "Bucket",
        "freeform_tags": dict(free),
        "defined_tags": dict(defined),
    }
    with patch.object(source, "fetch_data", return_value=[resource]):
        found = [node for node in source.fetch_resource_tree() if node.depth == 2]
    return {name: value for name, value in found[0].extra_fields.items() if name in OCI_READ}


class TestWhatDiffersWithBothFlagsOff(unittest.TestCase):
    def setUp(self) -> None:
        self.memory = Memory()

    def entra_run(self, held: Dict[str, Any], state: Dict[str, Any]) -> Tuple[Any, Dict[str, Any]]:
        """One run over an Entra ID tenant with every flag at its default."""
        source = entra.connector(entra.FakeSession(held))
        mgr = bare_manager([source], FakeFlags())
        mgr.state.unread_kinds = state
        self.memory.attach(mgr)
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        with (
            patch.object(source, "get_ardoq_workspace_id", return_value=WS),
            self.assertLogs(level=logging.INFO),
        ):
            mgr.trees.push_model_trees()
        return mgr, {record["id"]: record for record in self.memory.bronze["EntraID_tree"]}

    def test_each_difference_is_one_of_six_and_the_rest_is_as_it_was(self) -> None:
        flags = FakeFlags()
        self.assertFalse(flags.is_enabled(FF_CONNECTOR_OCI_IDENTITY, default=False))
        self.assertFalse(flags.is_enabled(FF_FEATURE_IDENTITY_HIDE_NAMES, default=False))

        with self.subTest("1: an Entra ID list keeps repeats and says what it leaves out"):
            twice = ["Reader", "Owner", "Reader", ""]
            self.assertEqual(before_bounded(twice), ["Owner", "Reader"])
            self.assertEqual(entra_identity.bounded(twice), ["Owner", "Reader", "Reader"])
            owners = [{"displayName": "Ada Byron"}, {"displayName": "Ada Byron"}]
            self.assertEqual(
                entra_identity.owner_fields(owners)["entra_owners"], ["Ada Byron", "Ada Byron"]
            )
            many = [f"role-{number:03d}" for number in range(MAX_LIST_LENGTH + 7)]
            self.assertEqual(before_bounded(many), many[:MAX_LIST_LENGTH])
            self.assertEqual(
                entra_identity.bounded(many), [*many[:MAX_LIST_LENGTH], "... and 7 more"]
            )
            # A list with no repeat and within the bound is as it was.
            unchanged: List[List[str]] = [[], ["b", "a"], many[:MAX_LIST_LENGTH]]
            for values in unchanged:
                self.assertEqual(entra_identity.bounded(values), before_bounded(values))

        with self.subTest("2: a mail address in a dog-tag is a placeholder"):
            tag = parse_dog_tag(["APM12345 jane.doe@corp.example.com"])
            # Before: raw "APM12345?jane.doe@corp.example.com", invalid the address.
            self.assertEqual(tag.raw, ("APM12345?<address>",))
            self.assertEqual(tag.invalid, ("<address>",))
            self.assertEqual(tag.apm, ("APM12345",))
            # A tag with no address is read as it was.
            plain = parse_dog_tag(["APM12345, TRMP00001; tbd", "@", "a@", "@b"])
            self.assertEqual(
                (plain.apm, plain.trmp, plain.invalid, plain.raw),
                (
                    ("APM12345",),
                    ("TRMP00001",),
                    ("@", "@b", "a@", "tbd"),
                    ("APM12345,?TRMP00001;?tbd", "@", "a@", "@b"),
                ),
            )

        with self.subTest("3: on an Oracle Cloud resource a defined tag is read first"):
            governed = {"Governance": {"Owner": "defined@example.com", "dog-tag": "APM10001"}}
            free = {"Owner": "free@example.com", "dog-tag": "APM99999"}
            owner_before, tag_before = before_oci_tags(free, governed)
            owner_now, tag_now = now_oci_tags(free, governed)
            self.assertEqual((owner_before, owner_now), ("free@example.com", "defined@example.com"))
            self.assertEqual(tag_before["dog_tag_apm_all"], ["APM10001", "APM99999"])
            self.assertEqual(tag_now["dog_tag_apm_all"], ["APM10001"])
            # Where the two do not both speak, nothing differs.
            same: List[Tuple[Dict[str, Any], Dict[str, Any]]] = [
                (free, {}),
                (free, {"Governance": {"Team": "x"}}),
                (free, {"Governance": {"Owner": "", "dog-tag": ""}}),
                ({}, governed),
                ({"env": "p"}, {"Zeta": {"dog-tag": "tbd-z"}, "Alpha": {"dog-tag": "tbd-a"}}),
                ({"dog-tag": "APM99999"}, {"Governance": {"Owner": "o@example.com"}}),
                ({"Owner": "free@example.com"}, {"Governance": {"dog-tag": "APM10001"}}),
                ({}, {}),
            ]
            same += [
                # A defined dog-tag of delimiters alone, with no free-form one.
                ({"env": "p"}, {"Governance": {"dog-tag": ","}}),
                # A defined owner, and no free-form tag an owner is read from.
                ({"env": "p", "dog-tag": "APM99999"}, {"Governance": {"Owner": "o@example.com"}}),
            ]
            for freeform, defined in same:
                self.assertEqual(
                    now_oci_tags(freeform, defined),
                    before_oci_tags(freeform, defined),
                    (freeform, defined),
                )
                self.assertEqual(
                    now_oci_resource(freeform, defined),
                    before_oci_resource(freeform, defined),
                    (freeform, defined),
                )

            # The source itself, where the two kinds both speak.
            self.assertEqual(
                before_oci_resource(free, governed),
                {
                    "tags": free,
                    "dog_tag_raw": "APM99999, APM10001",
                    "dog_tag_apm": "APM10001",
                    "dog_tag_apm_all": ["APM10001", "APM99999"],
                },
            )
            self.assertEqual(
                now_oci_resource(free, governed),
                {
                    "owner_email": "defined@example.com",
                    "tags": {"dog-tag": "APM99999"},
                    "dog_tag_raw": "APM10001",
                    "dog_tag_apm": "APM10001",
                    "dog_tag_apm_all": ["APM10001"],
                },
            )
            names_owner = {"Governance": {"Owner": "o@example.com"}}
            # An owner the two agree on, an empty free-form owner and an owner
            # tag of another name: the defined tag's is the owner, as before or
            # as the free-form tag said, and the free-form tag is left off.
            agreeing: List[Dict[str, Any]] = [
                {"Owner": "o@example.com", "env": "p"},
                {"Owner": "", "env": "p"},
                {"OwnerEmail": "f@example.com", "env": "p"},
            ]
            for freeform in agreeing:
                with self.subTest(freeform=freeform):
                    self.assertEqual(before_oci_resource(freeform, names_owner)["tags"], freeform)
                    self.assertEqual(
                        now_oci_resource(freeform, names_owner),
                        {"owner_email": "o@example.com", "tags": {"env": "p"}},
                    )
            # Before, only a free-form owner that held a value kept the defined
            # one from being the owner.
            self.assertNotIn("owner_email", before_oci_resource(agreeing[0], names_owner))
            for freeform in agreeing[1:]:
                self.assertEqual(
                    before_oci_resource(freeform, names_owner)["owner_email"], "o@example.com"
                )
            # A dog-tag the two agree on is said once, where it was said twice.
            both = ({"dog-tag": "APM10001"}, {"Governance": {"dog-tag": "APM10001"}})
            self.assertEqual(before_oci_resource(*both)["dog_tag_raw"], "APM10001, APM10001")
            self.assertEqual(now_oci_resource(*both)["dog_tag_raw"], "APM10001")
            # A defined dog-tag of delimiters alone states nothing: the
            # free-form one is read, where the two were joined.
            for nothing in (",", " ; ", "__", "|"):
                with self.subTest(nothing=nothing):
                    unset = ({"dog-tag": "APM99999"}, {"Governance": {"dog-tag": nothing}})
                    self.assertIn("dog_tag_invalid", before_oci_resource(*unset))
                    self.assertEqual(
                        now_oci_resource(*unset),
                        {
                            "tags": {"dog-tag": "APM99999"},
                            "dog_tag_raw": "APM99999",
                            "dog_tag_apm": "APM99999",
                            "dog_tag_apm_all": ["APM99999"],
                        },
                    )

        state: Dict[str, Any] = {}
        mgr, whole = self.entra_run(entra.estate(), state)
        policies = sorted(i for i, r in whole.items() if r["resource_type"] == CA)

        with self.subTest("5: the state keeps the last read of Conditional Access"):
            self.assertEqual(list(state), [f"{WS}|EntraID"])
            kept = state[f"{WS}|EntraID"]["kinds"]
            self.assertEqual(list(kept), [CA])
            self.assertEqual(sorted(kept[CA]), ["digest", "kept", "last_read"])
            self.assertEqual(list(self.memory.kinds), [file_name(f"{WS}|EntraID", CA)])
            last_read = json.loads(self.memory.kinds[file_name(f"{WS}|EntraID", CA)])
            self.assertEqual(sorted(r["id"] for r in last_read), policies)
            self.assertEqual(unread_summary(state[f"{WS}|EntraID"]), {})
            self.assertEqual(UNREAD_STATE_KEY, "unread_kinds")

        with self.subTest("4: refused Conditional Access is carried, marked as not read"):
            held = entra.estate()
            held[CA_LISTING] = 403
            mgr, refused = self.entra_run(held, state)
            # Before: the tree held no policy, and Ardoq's aged out as orphans.
            self.assertEqual(sorted(refused), sorted(whole))
            marked = sorted(
                i for i, r in refused.items() if NOT_READ_SINCE_FIELD in r["extra_fields"]
            )
            self.assertEqual(marked, policies)
            for policy in policies:
                self.assertIn("\nNot read since ", refused[policy]["description"])
                self.assertTrue(
                    refused[policy]["description"].startswith(whole[policy]["description"])
                )
            self.assertNotIn("EntraID", mgr.state.withheld_this_run)

        with self.subTest("6: the orphan warning names the tree's own source's components"):

            def in_workspace(name: str, owner: str) -> Dict[str, Any]:
                provenance = f"\n\nSource: {owner} | Type: Group" if owner else ""
                return {"_id": f"c-{name}", "name": name, "description": f"A group.{provenance}"}

            ardoq = MagicMock()
            ardoq.fetch_components.return_value = [
                in_workspace("Kept", "EntraID"),
                in_workspace("Gone from Entra", "EntraID"),
                in_workspace("Another source's", "AWS"),
                in_workspace("Made by hand", ""),
            ]
            tree = [ResourceNode(id="k", name="Kept", depth=0, source="EntraID")]
            day = datetime(2026, 12, 1, tzinfo=timezone.utc)
            with self.assertLogs("ardoq_sync.sync.aligner", logging.WARNING) as logs:
                ModelAligner(one_environment(ardoq)).align_workspace(WS, tree, "EntraID", {}, day)
            warned = [r.getMessage() for r in logs.records if "orphaned" in r.getMessage()]
            # Before: 3 orphaned component(s), the other source's and the
            # hand-made one named among them.
            self.assertEqual(len(warned), 1)
            self.assertIn("1 orphaned component(s) found. Orphans: ['Gone from Entra']", warned[0])
            # As before: nothing of another source or made by hand is deleted.
            ardoq.delete_owned_components.assert_not_called()

        with self.subTest("the rest is what the earlier release gave, renamed as listed"):
            before = json.loads(BEFORE.read_text(encoding="utf-8"))
            self.assertTrue(RENAMED)
            self.assertEqual(len(set(RENAMED.values())), len(RENAMED))
            self.assertEqual(sorted(RENAMED.values()), sorted(SHARED_IDENTITY_FIELDS))
            # The same tenant, read by this release.
            given = {
                node.id: json.loads(json.dumps(dataclasses.asdict(node)))
                for node in entra.tree(before["estate"]).values()
            }
            self.assertEqual(before["estate"], ESTATE_AS_WRITTEN)
            expected = {record["id"]: as_now(record) for record in before["tree"]}
            self.assertEqual(sorted(given), sorted(expected))
            for identifier in sorted(expected):
                self.assertEqual(given[identifier], expected[identifier], identifier)
            # Every listed difference is one the record shows.
            was = [name for record in before["tree"] for name in record["extra_fields"]]
            self.assertEqual(sorted(set(was) & set(RENAMED)), sorted(RENAMED))
            kinds = {r["extra_fields"].get("entra_identity_kind") for r in before["tree"]}
            self.assertTrue(kinds & set(KIND_NOW))
            types = {record["resource_type"] for record in before["tree"]}
            self.assertEqual(sorted(types & set(KIND_ADDED)), sorted(KIND_ADDED))

            # The registry: the same types, and each attribute under its field,
            # renamed as the fields are.
            registry = before["registry"]
            self.assertEqual(list(ENTRA_TYPE_NAMES), registry["types"])
            attributes = {
                RENAMED.get(name, name): (
                    label_of_field(RENAMED[name]) if name in RENAMED else label
                )
                for name, label in registry["attributes"].items()
            }
            self.assertEqual(dict(ENTRA_ATTRIBUTE_FIELDS), attributes)
            labels = {
                label: label_of_field(RENAMED[name])
                for name, label in registry["attributes"].items()
                if name in RENAMED
            }
            field_types = {
                labels.get(label, label): kind for label, kind in registry["field_types"].items()
            }
            self.assertEqual(dict(ENTRA_FIELD_TYPES), field_types)

        with self.subTest("an Entra ID tenant carries no key, label or word of Oracle Cloud"):
            nodes = list(entra.tree().values())
            text = json.dumps([vars(node) for node in nodes], default=str)
            for absent in (
                identity_names.KEY_LABEL,
                identity_names.NAMES_HIDDEN_FIELD,
                NOT_READ_SINCE_FIELD,
                "Not read since",
                "<address>",
                "... and ",
                "OCI",
                "oci_identity",
            ):
                self.assertNotIn(absent, text)
            # No component is looked for by a key, so none is renamed.
            self.assertFalse(identity_rename.carries_identities(nodes))
            self.assertEqual(
                identity_rename.plan_identity_renames(nodes, [], lambda _: "EntraID"), []
            )
            # A whole read is published as it is read: nothing is added to it.
            self.assertEqual(sorted(whole), sorted(node.id for node in nodes))
            by_id = {node.id: node for node in nodes}
            for identifier, record in whole.items():
                self.assertEqual(record["description"], by_id[identifier].description)
                self.assertEqual(record["name"], by_id[identifier].name)


if __name__ == "__main__":
    unittest.main()
