"""What the Oracle Cloud identity source says when it cannot be sure (ADR 0056):
a search that is not whole, a reader that may not see everything, a listing that
was refused, a statement or a date that is not what the documentation gives, and
what never reaches a field or a log. The fakes are those of the connector's own
tests, which answer as the tenancy did."""

import dataclasses
import json
import logging
import unittest
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from unittest.mock import patch

from _testsupport import FakeFlags, as_mock
from test_connector_oci_identity import (
    ADDRESS,
    ADMIN,
    ADMINISTRATORS,
    COMPARTMENT,
    EVERYONE,
    FUNCTION,
    INSTANCE,
    READER,
    RULE,
    TENANCY,
    FakeIdentity,
    FakeSearch,
    ServiceError,
    connector,
    dynamic_group,
    grants,
    group,
    policy_record,
    seen,
    tree,
    user,
)
from test_manager import bare_manager
from test_unread_kinds import Memory

from ardoq_sync.architecture.ardoq_blueprint import build_blueprint, workspace_requirements
from ardoq_sync.architecture.ardoq_use_cases import SERVICENOW_PRODUCTS
from ardoq_sync.connectors import oci_identity, oci_tags
from ardoq_sync.connectors import oci_identity_facts as facts
from ardoq_sync.connectors import oci_policy as policy
from ardoq_sync.oci_identity_attributes import PRODUCT_OCI_IDENTITY, RESOURCE_LINK_KEY
from ardoq_sync.sync import identity_rename
from ardoq_sync.sync.client import owner_of, resource_type_of
from ardoq_sync.sync.unread_kinds import unread_summary
from ardoq_sync.utils import identity_names
from ardoq_sync.utils.dog_tag import read_dog_tag, stamp_dog_tag_fields
from ardoq_sync.utils.flag_keys import FF_FEATURE_IDENTITY_HIDE_NAMES
from ardoq_sync.utils.json_types import is_json_array, is_json_object

ROOT = policy.Root(TENANCY, "contoso")
OTHER_REGION = "eu-frankfurt-1"
ESCAPE = "\x1b[31m"
OVERRIDE = "\u202e"
ADMIN_LABEL = identity_names.stable_label("OCI user", ADMIN)


def with_workload(rule: str = RULE) -> FakeIdentity:
    identity = FakeIdentity()
    identity.dynamic_groups = [dynamic_group(rule)]
    return identity


def workload(
    identity: FakeIdentity, search: Optional[FakeSearch] = None, **more: Any
) -> Dict[str, Any]:
    return tree(identity, search, **more)["payments-workload"].extra_fields


def level(statement: str, root: policy.Root = ROOT) -> str:
    grant = policy.parse_statement(statement, "p", root)
    assert grant is not None
    return grant.level


class TestRegions(unittest.TestCase):
    def test_every_subscribed_region_is_searched(self) -> None:
        identity = with_workload()
        identity.regions.append({"region_name": OTHER_REGION, "status": "READY"})
        searches = {
            "us-ashburn-1": FakeSearch({INSTANCE: COMPARTMENT}),
            OTHER_REGION: FakeSearch({FUNCTION: COMPARTMENT}),
        }
        fields = workload(identity, searches=searches)
        self.assertEqual(fields["oci_identity_rule_resolution"], "Resolved")
        self.assertEqual(fields["oci_identity_matched_resources"], [FUNCTION, INSTANCE])
        self.assertEqual([search.calls for search in searches.values()], [1, 1])

    def test_a_region_that_fails_or_is_not_ready_leaves_the_rule_not_reported(self) -> None:
        failing = FakeSearch()
        failing.fails = True
        cases: Dict[str, Dict[str, Any]] = {
            "a region's search fails": {"searches": {OTHER_REGION: failing}},
            "a region is not ready": {"status": "IN_PROGRESS"},
            "a region has no name": {"name": ""},
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                identity = with_workload()
                identity.regions.append(
                    {
                        "region_name": change.get("name", OTHER_REGION),
                        "status": change.get("status", "READY"),
                    }
                )
                with self.assertLogs(level=logging.WARNING) as logs:
                    fields = workload(identity, searches=change.get("searches"))
                self.assertEqual(fields["oci_identity_rule_resolution"], "Not reported")
                self.assertNotIn("oci_identity_matched_count", fields)
                self.assertNotIn(facts.MATCHED_IDS_FIELD, fields)
                self.assertNotIn(ADDRESS, "".join(logs.output))

    def test_a_region_whose_name_is_no_region_name_is_never_searched(self) -> None:
        # The name becomes part of the address a search client calls.
        unsafe = [
            "evil.example.com/",
            "us-ashburn-1.attacker.example",
            "us-ashburn-1/../x",
            "US-ASHBURN-1",
            "us ashburn 1",
            "us-ashburn-1\nx",
            "a" * 65,
        ]
        for name in unsafe:
            with self.subTest(name=name):
                identity = with_workload()
                identity.regions.append({"region_name": name, "status": "READY"})
                search = FakeSearch({INSTANCE: COMPARTMENT})
                with self.assertLogs(level=logging.WARNING) as logs:
                    fields = workload(identity, search)
                # No region is searched: the search would not be whole.
                self.assertEqual(search.calls, 0)
                self.assertEqual(fields["oci_identity_rule_resolution"], "Not reported")
                self.assertNotIn("oci_identity_matched_count", fields)
                self.assertNotIn(facts.MATCHED_IDS_FIELD, fields)
                self.assertNotIn("\n", "".join(record.getMessage() for record in logs.records))
        for name in ("us-ashburn-1", "eu-frankfurt-1", "a" * 64):
            self.assertTrue(oci_identity.is_region_name(name), name)
        for name in unsafe:
            self.assertFalse(oci_identity.is_region_name(name), name)

    def test_regions_that_cannot_be_listed_leave_the_rule_not_reported(self) -> None:
        for status in (404, 500):
            with self.subTest(status=status):
                identity = with_workload()
                identity.refused["list_region_subscriptions"] = status
                search = FakeSearch()
                with self.assertLogs(level=logging.WARNING):
                    fields = workload(identity, search)
                self.assertEqual(fields["oci_identity_rule_resolution"], "Not reported")
                self.assertEqual(search.calls, 0)

    def test_a_type_the_search_does_not_list_is_not_reported(self) -> None:
        # No gateway was returned, and the search does not list the type under
        # the name an OCID gives it: none found is not none there.
        unlisted = facts.rule_fields("resource.type = 'apigateway'", seen())
        self.assertEqual(unlisted["oci_identity_rule_resolution"], "Not reported")
        self.assertNotIn("oci_identity_matched_count", unlisted)
        by_id = facts.rule_fields("resource.id = 'ocid1.apigateway.oc1.iad.gone'", seen())
        self.assertEqual(by_id["oci_identity_rule_resolution"], "Not reported")
        # A function was returned, so the search is shown to list functions.
        shown = facts.rule_fields("resource.type = 'fnfunc'", seen())
        self.assertEqual(shown["oci_identity_matched_count"], 1)
        # A type it lists by that name is searched even with none returned.
        listed = facts.rule_fields("resource.type = 'bucket'", seen({INSTANCE: COMPARTMENT}))
        self.assertEqual(
            (listed["oci_identity_rule_resolution"], listed["oci_identity_matched_count"]),
            ("Resolved", 0),
        )

    def test_types_that_cannot_be_listed_are_shown_by_what_was_returned(self) -> None:
        search = FakeSearch()
        search.types_fail = True
        with self.assertLogs(level=logging.WARNING) as logs:
            fields = workload(with_workload(), search)
        self.assertIn("resource types the search lists were not read", "".join(logs.output))
        self.assertEqual(fields["oci_identity_matched_count"], 2)

    def test_an_inventory_beyond_the_bound_is_not_reported(self) -> None:
        with patch.object(oci_identity, "MAX_INVENTORY_RECORDS", 3):
            with self.assertLogs(level=logging.WARNING) as logs:
                fields = workload(with_workload())
        self.assertIn("more than the bounds allow", "".join(logs.output))
        self.assertEqual(fields["oci_identity_rule_resolution"], "Not reported")


class TestNarrowedSearch(unittest.TestCase):
    """A search answers with what its caller may see and says nothing of the rest."""

    def test_a_reader_shown_to_see_everything_counts_what_it_found(self) -> None:
        fields = workload(with_workload())
        self.assertEqual(
            (fields["oci_identity_rule_resolution"], fields["oci_identity_matched_count"]),
            ("Resolved", 2),
        )
        none = workload(with_workload("instance.id = 'ocid1.instance.oc1.iad.gone'"))
        self.assertEqual(
            (none["oci_identity_rule_resolution"], none["oci_identity_matched_count"]),
            ("Resolved", 0),
        )

    def test_a_reader_not_shown_to_see_everything_never_counts(self) -> None:
        def unknown_reader(identity: FakeIdentity) -> Dict[str, Any]:
            return {"reader": "ocid1.user.oc1..someone"}

        def narrowed(identity: FakeIdentity) -> Dict[str, Any]:
            identity.policies[TENANCY][0]["statements"] = [
                "Allow group ardoq-sync-readonly to inspect all-resources in tenancy "
                "where target.compartment.name = 'Payments'"
            ]
            return {}

        def scoped(identity: FakeIdentity) -> Dict[str, Any]:
            identity.policies[TENANCY][0]["statements"] = [
                "Allow group ardoq-sync-readonly to inspect all-resources in compartment Payments"
            ]
            return {}

        def denied(identity: FakeIdentity) -> Dict[str, Any]:
            identity.policies[TENANCY][0]["statements"].append(
                "Deny group ardoq-sync-readonly to inspect instances in tenancy"
            )
            return {}

        def members_unread(identity: FakeIdentity) -> Dict[str, Any]:
            identity.refused["list_user_group_memberships"] = 404
            return {}

        def statement_unread(identity: FakeIdentity) -> Dict[str, Any]:
            identity.policies[TENANCY][0]["statements"].append("Permit everything")
            return {}

        for change in (unknown_reader, narrowed, scoped, denied, members_unread, statement_unread):
            with self.subTest(case=change.__name__):
                identity = with_workload()
                found = workload(identity, **change(identity))
                self.assertEqual(found["oci_identity_rule_resolution"], "Resolved in part")
                self.assertNotIn("oci_identity_matched_count", found)
                self.assertEqual(found["oci_identity_matched_resources"], [FUNCTION, INSTANCE])
                identity = with_workload("instance.id = 'ocid1.instance.oc1.iad.gone'")
                nothing = workload(identity, **change(identity))
                # A zero here would pass for a rule that admits nothing.
                self.assertEqual(nothing["oci_identity_rule_resolution"], "Not reported")
                self.assertNotIn("oci_identity_matched_count", nothing)

    def test_everyone_seeing_everything_shows_the_reader_too(self) -> None:
        identity = with_workload()
        identity.policies[TENANCY][0]["statements"] = [
            "Allow any-group to inspect all-resources in tenancy"
        ]
        self.assertEqual(workload(identity)["oci_identity_rule_resolution"], "Resolved")


class TestUnreadKinds(unittest.TestCase):
    """A listing that was refused says nothing of what Ardoq holds of its kind."""

    def setUp(self) -> None:
        self.memory = Memory()

    def unread(self, identity: FakeIdentity) -> List[str]:
        source = connector(identity)
        with patch.object(oci_identity, "StructuredSearchDetails", dict):
            source.fetch_resource_tree()
        return sorted(source.read_report().unread_resource_types)

    def test_a_whole_read_names_no_kind(self) -> None:
        self.assertEqual(self.unread(FakeIdentity()), [])

    def test_a_refused_listing_names_its_kind(self) -> None:
        cases = {
            "list_dynamic_groups": ["OciDynamicGroup"],
            "list_domains": ["OciIdentityDomain"],
            "list_policies": ["OciPolicy"],
            "list_compartments": ["OciPolicy"],
            "list_policies_below": ["OciPolicy"],
        }
        for operation, expected in cases.items():
            with self.subTest(operation=operation):
                identity = FakeIdentity()
                identity.compartments = [{"id": COMPARTMENT, "name": "Payments"}]
                identity.refused[operation] = 404
                with self.assertLogs(level=logging.WARNING):
                    self.assertEqual(self.unread(identity), expected)

    def test_compartments_beyond_the_bound_leave_the_policies_unread(self) -> None:
        identity = FakeIdentity()
        identity.compartments = [{"id": COMPARTMENT, "name": "Payments"}]
        with patch.object(oci_identity, "MAX_COMPARTMENTS", 0):
            with self.assertLogs(level=logging.WARNING):
                self.assertEqual(self.unread(identity), ["OciPolicy"])

    def test_one_group_s_refused_members_leave_the_others_connected(self) -> None:
        identity = FakeIdentity()
        answer = identity.list_user_group_memberships

        def refuse_one(compartment_id: str, **request: Any) -> Any:
            if request["group_id"] == EVERYONE:
                raise ServiceError(404)
            return answer(compartment_id, **request)

        with patch.object(identity, "list_user_group_memberships", refuse_one):
            with self.assertLogs(level=logging.WARNING):
                nodes = tree(identity)
        admin = nodes["ada"]
        # The group it is known to be in stays connected and is high; that it
        # is in no other group is not known.
        self.assertEqual(admin.connections, [f"ociidentity-group-{ADMINISTRATORS}"])
        self.assertEqual(admin.extra_fields["identity_privilege"], "High privilege")
        self.assertNotIn("oci_identity_groups", admin.extra_fields)
        self.assertNotIn("identity_permission_count", admin.extra_fields)
        reader = nodes["svc-reader"].extra_fields
        self.assertEqual(reader["identity_privilege"], "Not reported")
        self.assertEqual(nodes["Administrators"].extra_fields["oci_identity_member_count"], 1)
        self.assertNotIn("oci_identity_member_count", nodes["All Domain Users"].extra_fields)

    def test_groups_beyond_the_bound_say_their_members_are_not_reported(self) -> None:
        identity = FakeIdentity()
        with patch.object(oci_identity, "MAX_MEMBERSHIP_GROUPS", 1):
            with self.assertLogs(level=logging.WARNING) as logs:
                nodes = tree(identity)
        self.assertIn("the members of 2 of 3 groups are not reported", "".join(logs.output))
        self.assertEqual(identity.calls.count("list_user_group_memberships"), 1)
        counted = [
            name
            for name in ("Administrators", "All Domain Users", "ardoq-sync-readonly")
            if "oci_identity_member_count" in nodes[name].extra_fields
        ]
        self.assertEqual(len(counted), 1)
        self.assertEqual(nodes["svc-reader"].extra_fields["identity_privilege"], "Not reported")

    def run_with(self, identity: FakeIdentity, state: Dict[str, Any]) -> Any:
        """One run of the tree runner over the tenancy, with the state of the last."""
        source = connector(identity)
        mgr = bare_manager([source], FakeFlags())
        mgr.state.unread_kinds = state
        self.memory.attach(mgr)
        as_mock(mgr.state.ardoq.fetch_components).return_value = []
        with (
            patch.object(oci_identity, "StructuredSearchDetails", dict),
            patch.object(source, "get_ardoq_workspace_id", return_value="ws-identity"),
            self.assertLogs(level=logging.INFO),
        ):
            mgr.trees.push_model_trees()
        return mgr

    def bronze(self, mgr: Any) -> Dict[str, Dict[str, Any]]:
        self.assertTrue(as_mock(mgr.state.store.write_source_raw).called)
        return {record["name"]: record for record in self.memory.bronze["OCIIdentity_tree"]}

    def test_dynamic_groups_refused_run_after_run_hide_nothing_else(self) -> None:
        key = "ws-identity|OCIIdentity"
        state: Dict[str, Any] = {}
        first = self.bronze(self.run_with(with_workload(), state))
        self.assertEqual(first["payments-workload"]["resource_type"], "OciDynamicGroup")
        self.assertEqual(unread_summary(state[key]), {})
        last_read = state[key]["kinds"]["OciDynamicGroup"]["last_read"][:10]

        since = ""
        for run in range(2):
            identity = with_workload()
            identity.refused["list_dynamic_groups"] = 404
            # The tenancy goes on changing while the listing stays refused.
            identity.users.append(user(f"ocid1.user.oc1..new{run}", f"new-user-{run}"))
            mgr = self.run_with(identity, state)
            records = self.bronze(mgr)
            self.assertEqual(sorted(records), sorted([*first, f"new-user-{run}"]))
            self.assertNotIn("OCIIdentity", mgr.state.withheld_this_run)
            self.assertIn("OCIIdentity", mgr.state.pushed_trees)
            carried = records["payments-workload"]
            self.assertEqual(carried["extra_fields"]["not_read_since"], last_read)
            self.assertIn(f"Not read since {last_read}", carried["description"])
            marked = [n for n, r in records.items() if "not_read_since" in r["extra_fields"]]
            self.assertEqual(marked, ["payments-workload"])
            # Ardoq is pushed the same tree, the note with it.
            pushed = {n.name: n for n in as_mock(mgr.state.ardoq.push_model_tree).call_args.args[0]}
            self.assertIn(f"Not read since {last_read}", pushed["payments-workload"].description)
            # The whole group as it was read, the OCIDs its rule admitted with it,
            # and what the run says of a group it did not read.
            before, now = first["payments-workload"], records["payments-workload"]
            self.assertEqual(
                now["extra_fields"][facts.MATCHED_IDS_FIELD],
                before["extra_fields"][facts.MATCHED_IDS_FIELD],
            )
            self.assertEqual(now["connections"], before["connections"])
            self.assertEqual(
                pushed["payments-workload"].extra_fields["oci_identity_resource_link_status"],
                "Not reported",
            )
            summary = unread_summary(state[key])
            since = since or summary["OciDynamicGroup"]
            self.assertEqual(summary, {"OciDynamicGroup": since})
            as_mock(mgr.state.ardoq.delete_owned_components).assert_not_called()

        # The listing returns without the group: it is gone, and nothing is unread.
        back = self.bronze(self.run_with(FakeIdentity(), state))
        self.assertNotIn("payments-workload", back)
        self.assertEqual(unread_summary(state[key]), {})
        self.assertFalse([r for r in back.values() if "not_read_since" in r["extra_fields"]])

    def test_a_reader_never_allowed_a_listing_holds_nothing_back(self) -> None:
        state: Dict[str, Any] = {}
        identity = FakeIdentity()
        for operation in ("list_dynamic_groups", "list_domains", "list_policies"):
            identity.refused[operation] = 404
        mgr = self.run_with(identity, state)
        records = self.bronze(mgr)
        self.assertIn("ada", records)
        self.assertNotIn("OCIIdentity", mgr.state.withheld_this_run)
        self.assertIn("OCIIdentity", mgr.state.pushed_trees)
        self.assertEqual(
            sorted(unread_summary(state["ws-identity|OCIIdentity"])),
            ["OciDynamicGroup", "OciIdentityDomain", "OciPolicy"],
        )

    def test_the_kinds_a_refusal_can_leave_unread_are_the_optional_ones(self) -> None:
        self.assertEqual(
            connector(FakeIdentity()).read_report().optional_resource_types,
            frozenset({"OciDynamicGroup", "OciIdentityDomain", "OciPolicy"}),
        )


class TestGrantLookups(unittest.TestCase):
    """Finding a group's grants costs what it holds, not a pass over every grant."""

    def test_the_index_answers_as_a_search_of_every_grant_does(self) -> None:
        held = grants(
            "Allow group Administrators to manage all-resources in tenancy",
            "Allow group 'Default'/'Readers', Other/Readers to read buckets in tenancy",
            "Allow group id ocid1.group.oc1..AAAA to use instances in tenancy",
            "Allow dynamic-group Readers to read buckets in tenancy",
            "Allow dynamic-group id ocid1.dynamicgroup.oc1..bbbb to use keys in tenancy",
            "Allow any-user to inspect compartments in tenancy",
            "Admit group Readers of tenancy other to read buckets in tenancy",
            "Allow group readers to inspect users in tenancy",
        )
        index = policy.GrantIndex(held)
        subjects = [
            (kind, name, ocid)
            for kind in (policy.GROUP, policy.DYNAMIC_GROUP)
            for name in ("Readers", "READERS", "Administrators", "Other", "nobody", "")
            for ocid in ("", "ocid1.group.oc1..aaaa", "OCID1.DYNAMICGROUP.OC1..BBBB")
        ]
        matched = 0
        for kind, name, ocid in subjects:
            with self.subTest(kind=kind, name=name, ocid=ocid):
                searched = [grant for grant in held if grant.names(kind, name, ocid)]
                self.assertEqual(index.named(kind, name, ocid), searched)
                matched += len(searched)
        self.assertGreater(matched, 10)

    def test_many_groups_and_many_statements_are_not_multiplied(self) -> None:
        size = 300
        identity = FakeIdentity()
        for number in range(size):
            ocid = f"ocid1.group.oc1..g{number:04d}"
            identity.groups.append(group(ocid, f"team-{number:04d}"))
            identity.members[ocid] = []
        identity.policies[TENANCY].append(
            policy_record(
                "ocid1.policy.oc1..many",
                "many",
                [
                    f"Allow group team-{number:04d} to read buckets in tenancy"
                    for number in range(size)
                ],
            )
        )
        calls: List[int] = []
        names = policy.Grant.names

        def counted(grant: policy.Grant, kind: str, name: str, ocid: str) -> bool:
            calls.append(1)
            return names(grant, kind, name, ocid)

        with (
            patch.object(policy.Grant, "names", counted),
            patch.object(oci_identity, "MAX_MEMBERSHIP_GROUPS", size + 10),
        ):
            nodes = tree(identity)
        # Every group has its one grant, and the policy is connected to them all.
        self.assertEqual(nodes["team-0299"].extra_fields["identity_permission_count"], 1)
        self.assertEqual(len(nodes["many"].connections), size)
        # Searched for, that was a pass over 300 grants for each of 300 groups,
        # twice: here it is far below one pass per group.
        self.assertLess(len(calls), 10 * size)


class TestTags(unittest.TestCase):
    """A defined tag is believed over a free-form one only where it states a value."""

    def test_an_empty_defined_dog_tag_does_not_silence_a_free_form_one(self) -> None:
        free = {"dog-tag": "APM20002"}
        empties: List[object] = ["", "   ", None, [], {}]
        for empty in empties:
            with self.subTest(empty=empty):
                defined: Dict[str, Any] = {
                    "Governance": {"dog-tag": empty, "Owner": "payments-team"}
                }
                self.assertEqual(oci_tags.dog_tag_sources(free, defined), [free])
                self.assertEqual(
                    read_dog_tag(*oci_tags.dog_tag_sources(free, defined)).apm, ("APM20002",)
                )
        # One that states a value, well-formed or not, is read alone.
        for stated in ("APM10001", "tbd"):
            defined = {"Governance": {"dog-tag": stated}}
            self.assertEqual(oci_tags.dog_tag_sources(free, defined), [defined["Governance"]])
        self.assertEqual(oci_tags.dog_tag_sources(free, None), [free])
        self.assertEqual(oci_tags.dog_tag_sources(None, None), [])

    def test_the_identity_source_reads_the_free_form_tag_past_an_empty_defined_one(self) -> None:
        identity = with_workload()
        identity.dynamic_groups[0]["defined_tags"] = {"Governance": {"dog-tag": ""}}
        identity.dynamic_groups[0]["freeform_tags"] = {"dog-tag": "APM20002"}
        self.assertEqual(workload(identity)["dog_tag_apm"], "APM20002")
        identity.dynamic_groups[0]["defined_tags"] = {"Governance": {"dog-tag": "APM10001"}}
        self.assertEqual(workload(identity)["dog_tag_apm"], "APM10001")

    def test_without_a_conflict_the_tags_are_read_as_they_were(self) -> None:
        # Before: the free-form tags, then each namespace in the order the
        # service gave it. Where only one of the two carries a dog-tag the
        # fields are those, whatever the namespaces are called.
        defined = {"Zeta": {"dog-tag": "APM30003"}, "Alpha": {"dog-tag": "APM10001 bad"}}
        cases: List[Tuple[Dict[str, Any], Dict[str, Any]]] = [
            ({"dog-tag": "APM20002, TRMP00001"}, {}),
            ({"dog-tag": "APM20002"}, {"Governance": {"Owner": "team"}}),
            ({"team": "x"}, defined),
            ({}, defined),
            ({}, {}),
        ]
        for free, spaces in cases:
            with self.subTest(free=free, spaces=spaces):
                before: Dict[str, Any] = {}
                stamp_dog_tag_fields(before, free, *spaces.values())
                now: Dict[str, Any] = {}
                stamp_dog_tag_fields(now, *oci_tags.dog_tag_sources(free, spaces))
                self.assertEqual(now, before)
        ordered: Dict[str, Any] = {}
        stamp_dog_tag_fields(ordered, *oci_tags.dog_tag_sources({}, defined))
        self.assertEqual(ordered["dog_tag_raw"], "APM30003, APM10001?bad")


class TestNames(unittest.TestCase):
    def test_a_person_is_named_as_the_cloud_names_them_without_a_domain(self) -> None:
        self.assertEqual(identity_names.local_part(ADDRESS), "ada")
        self.assertEqual(identity_names.local_part(" svc-payments "), "svc-payments")
        self.assertEqual(identity_names.local_part(f"a{OVERRIDE}b@x"), "a?b")
        self.assertEqual(identity_names.local_part("@handle"), "")
        self.assertEqual(identity_names.person_name(None, "OCI user", ADDRESS, ADMIN), "ada")
        # A name that is only a domain names nobody: the label stands in.
        self.assertEqual(
            identity_names.person_name(None, "OCI user", "@handle", ADMIN), ADMIN_LABEL
        )

    def test_the_label_names_nobody_and_is_the_same_each_time(self) -> None:
        ocid = "ocid1.user.oc1..AAAAbbbb1234CCCCdddd5678"
        label = identity_names.stable_label("OCI user", ocid)
        # The start of a digest of the OCID: no part of the OCID itself.
        self.assertRegex(label, r"^OCI user [0-9a-f]{12}$")
        self.assertEqual(label, identity_names.stable_label("OCI user", ocid))
        self.assertNotEqual(label, identity_names.stable_label("OCI user", ocid + "x"))
        self.assertNotIn(label.split()[-1], ocid.lower())
        self.assertEqual(identity_names.stable_label("OCI user", ""), "OCI user")
        hidden = FakeFlags(**{FF_FEATURE_IDENTITY_HIDE_NAMES: True})
        self.assertTrue(identity_names.names_hidden(hidden))
        self.assertFalse(identity_names.names_hidden(FakeFlags()))
        self.assertFalse(identity_names.names_hidden(None))
        self.assertEqual(
            identity_names.person_name(hidden, "OCI user", ADDRESS, ADMIN), ADMIN_LABEL
        )

    def test_a_user_carries_its_name_and_never_its_address(self) -> None:
        nodes = tree()
        self.assertIn("ada", nodes)
        self.assertIn("svc-reader", nodes)
        text = json.dumps([vars(node) for node in nodes.values()], default=str)
        self.assertNotIn(ADDRESS, text)
        self.assertNotIn("example.com", text)

    def test_with_names_hidden_a_user_is_a_label_and_its_key_still_finds_it(self) -> None:
        hidden = FakeFlags(**{FF_FEATURE_IDENTITY_HIDE_NAMES: True})
        first = tree(flags=hidden)
        self.assertEqual(first, tree(flags=hidden))
        users = {n.name: n for n in first.values() if n.resource_type == "OciUser"}
        reader_label = identity_names.stable_label("OCI user", READER)
        self.assertEqual(sorted(users), sorted([ADMIN_LABEL, reader_label]))
        self.assertEqual(users[ADMIN_LABEL].extra_fields["oci_id"], ADMIN)
        text = json.dumps([vars(node) for node in first.values()], default=str)
        self.assertNotIn("ada", text.replace("metadata", ""))
        self.assertNotIn("svc-reader", text)
        # A group and a policy name no person and keep their names.
        self.assertIn("Administrators", first)
        self.assertIn("Tenant Admin Policy", first)
        # The same person has the same key under either name, and no other has it.
        shown = tree()
        key = identity_names.description_key(shown["ada"].description)
        self.assertEqual(key, identity_names.identity_key(ADMIN))
        self.assertEqual(identity_names.description_key(users[ADMIN_LABEL].description), key)
        self.assertEqual(identity_names.label_of(shown["ada"].description), ADMIN_LABEL)
        self.assertNotEqual(identity_names.description_key(shown["svc-reader"].description), key)
        self.assertNotIn(ADMIN, shown["ada"].description)
        keyed = [n.name for n in shown.values() if identity_names.description_key(n.description)]
        self.assertEqual(sorted(keyed), ["ada", "svc-reader"])
        # The tree says whether it was read with names hidden, for the rename.
        self.assertEqual(identity_rename.hides_names(list(first.values())), ["OCIIdentity"])
        self.assertEqual(identity_rename.hides_names(list(shown.values())), [])
        # And which of its types is a person: a user who left is given the label,
        # and a group someone added a key line to is left as it is.
        people = {"OCIIdentity": {"OciUser"}}
        self.assertEqual(identity_rename.person_types(list(first.values())), people)
        gone = identity_names.keyed_description("OCI user", "ocid1.user.oc1..gone")
        held = [
            {
                "_id": "c1",
                "name": "grace",
                "description": f"{gone}\n\nSource: OCIIdentity | Type: OciUser",
            },
            {
                "_id": "c2",
                "name": "Old admins",
                "description": f"{gone}\n\nSource: OCIIdentity | Type: OciGroup",
            },
        ]
        for components, renamed in ((held[:1], [("c1", "grace")]), (held[1:], [])):
            plan = identity_rename.plan_identity_renames(
                list(first.values()), components, owner_of, resource_type_of
            )
            self.assertEqual([(r.component_id, r.old_name) for r in plan], renamed)
            self.assertTrue(
                all(
                    r.new_name == identity_names.stable_label("OCI user", "ocid1.user.oc1..gone")
                    for r in plan
                )
            )


class TestBlueprint(unittest.TestCase):
    """An estate without Oracle Cloud identity is told nothing of it, and nothing
    it was told before changes."""

    # Every name the blueprint holds only for this product (the test below
    # checks the list is whole).
    ORACLE = (
        "OCIIdentity",
        "oci_identity",
        "OCI_Identity",
        "ociIdentity",
        "Oracle Cloud Identity",
        "OCI Dynamic Group",
        "OCI Group",
        "OCI Identity Domain",
        "OCI Policy",
        "OCI Tenancy",
        "OCI User",
        "Admits",
        "OCI Users Without MFA",
        "OCI user without MFA",
        "Credentials Due for Rotation",
        "Dynamic Group Members",
        "MFA not activated",
    )
    OTHERS = tuple(name for name in SERVICENOW_PRODUCTS if name != PRODUCT_OCI_IDENTITY)

    def told(self, products: Sequence[str]) -> str:
        """Everything an estate with ``products`` is told: the blueprint and what
        readiness asks of each workspace, with and without threat intelligence."""
        return json.dumps(
            [
                build_blueprint(products=products),
                [dataclasses.asdict(r) for r in workspace_requirements(products=products)],
                [
                    dataclasses.asdict(r)
                    for r in workspace_requirements(threat_intel=False, products=products)
                ],
            ],
            default=str,
        )

    # How many of the other subsets are sampled, whatever the number of
    # products: a step that grew with them doubled the sample with each one.
    SAMPLED = 800

    def subsets(self) -> List[Tuple[str, ...]]:
        """Each product alone, each beside identity, all of them, none, and a
        fixed sample of the rest, spread over all of them by an odd step so
        that no product is in every one: none holds Oracle Cloud identity."""
        count = len(self.OTHERS)
        step = 2**count // self.SAMPLED | 1
        sample = [
            tuple(name for bit, name in enumerate(self.OTHERS) if mask >> bit & 1)
            for mask in range(3, 2**count, step)
        ]
        return [
            (),
            self.OTHERS,
            *((name,) for name in self.OTHERS),
            *(("identity", name) for name in self.OTHERS if name != "identity"),
            *sample,
        ]

    def strings(self, value: object, found: Set[str]) -> Set[str]:
        if is_json_object(value):
            for key, held in value.items():
                found.add(str(key))
                self.strings(held, found)
        elif is_json_array(value):
            for held in value:
                self.strings(held, found)
        elif isinstance(value, str):
            found.add(value)
        return found

    def test_no_estate_without_the_product_is_told_anything_of_oracle_cloud_identity(self) -> None:
        subsets = self.subsets()
        self.assertGreaterEqual(len(subsets), min(self.SAMPLED, 2 ** len(self.OTHERS)))
        for products in subsets:
            told = self.told(products)
            self.assertEqual([name for name in self.ORACLE if name in told], [], products)

    def test_the_names_looked_for_are_all_the_product_adds(self) -> None:
        everything = (*self.OTHERS, PRODUCT_OCI_IDENTITY)
        added = self.strings(json.loads(self.told(everything)), set()) - self.strings(
            json.loads(self.told(self.OTHERS)), set()
        )
        self.assertGreater(len(added), 25)
        for text in sorted(added):
            with self.subTest(text=text):
                self.assertTrue(any(name in text for name in self.ORACLE), text)
        alone = self.told((PRODUCT_OCI_IDENTITY,))
        for name in self.ORACLE:
            with self.subTest(name=name):
                self.assertIn(name, alone)
        # Beside any other product it is told them all: the estates without it
        # are told none of the names that are there to be found.
        for other in self.OTHERS:
            told = self.told((PRODUCT_OCI_IDENTITY, other))
            for name in self.ORACLE:
                with self.subTest(other=other, name=name):
                    self.assertIn(name, told)

    def test_identity_alone_asks_for_no_link_type_and_names_one_source(self) -> None:
        (identity,) = [
            r for r in workspace_requirements(products=("identity",)) if r.role == "identity"
        ]
        self.assertNotIn("OCIIdentity", identity.sources)
        self.assertNotIn(RESOURCE_LINK_KEY, [entry.key for entry in identity.reference_types])
        (both,) = [
            r
            for r in workspace_requirements(products=("identity", PRODUCT_OCI_IDENTITY))
            if r.role == "identity"
        ]
        self.assertEqual(both.sources, (*identity.sources, "OCIIdentity"))
        self.assertIn(RESOURCE_LINK_KEY, [entry.key for entry in both.reference_types])

    def test_a_use_case_lists_its_products_as_it_did_and_this_one_only_when_on(self) -> None:
        def products(use_case: str, *on: str) -> Optional[List[str]]:
            use_cases = build_blueprint(products=on)["useCases"]
            return next((u.get("products") for u in use_cases if u["id"] == use_case), None)

        # A use case names every product it draws on, on or not, as before.
        self.assertEqual(products("UC-15", "ham"), ["ham", "sam"])
        self.assertEqual(products("UC-15", "sam"), ["ham", "sam"])
        without = products("UC-19", "identity")
        assert without is not None
        self.assertIn("identity", without)
        # This one is named only while it is on.
        self.assertNotIn(PRODUCT_OCI_IDENTITY, without)
        self.assertEqual(products("UC-19", PRODUCT_OCI_IDENTITY), [*without, PRODUCT_OCI_IDENTITY])
        self.assertEqual(
            products("UC-19", "identity", PRODUCT_OCI_IDENTITY), [*without, PRODUCT_OCI_IDENTITY]
        )
        self.assertIsNone(products("UC-19"))


if __name__ == "__main__":
    unittest.main()
