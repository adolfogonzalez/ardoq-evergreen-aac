"""The Resource Manager tags the GCP source reads from Cloud Asset search (ADR 0038).

The results here hold what a live search returned on 2026-12-17 for a project with
a tag bound to it and a bucket with a tag of its own: namespaced keys and values,
``tags`` for a direct binding, ``effective_tags`` for every tag in force.
"""

import unittest
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags

from ardoq_sync.connectors import gcp, gcp_tags
from ardoq_sync.connectors.gcp import SEARCH_READ_MASK, TAGS_RECORD, GCPConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.feature_flags import FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS

PROJECT = "my-project"
KEY = f"{PROJECT}/dog-tag"
PROJECT_RESOURCE = "//cloudresourcemanager.googleapis.com/projects/1234"
BUCKET = "//storage.googleapis.com/my-bucket"
VM = "//compute.googleapis.com/projects/my-project/zones/z/instances/vm"


def tag(key: str, value: str) -> SimpleNamespace:
    return SimpleNamespace(tag_key=key, tag_value=f"{key}/{value}", tag_key_id="tagKeys/1")


def in_force(attached: str, *tags: SimpleNamespace) -> SimpleNamespace:
    return SimpleNamespace(attached_resource=attached, effective_tags=list(tags))


def result(
    name: str,
    labels: Optional[Dict[str, str]] = None,
    tags: Optional[List[SimpleNamespace]] = None,
    effective: Optional[List[SimpleNamespace]] = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        name=name,
        asset_type="t",
        display_name=name.rsplit("/", 1)[-1],
        location="us-central1",
        labels=labels or {},
        versioned_resources=[],
        tags=tags or [],
        effective_tags=effective or [],
    )


def field_mask(paths: List[str]) -> SimpleNamespace:
    return SimpleNamespace(paths=paths)


INHERITED = in_force(PROJECT_RESOURCE, tag(KEY, "APM10002"))


class GcpTagsCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        # The mask's module comes with the Google client, which the tests do not need.
        masks = SimpleNamespace(FieldMask=field_mask)
        patcher = patch.object(gcp, "field_mask_pb2", masks)
        patcher.start()
        self.addCleanup(patcher.stop)

    def connector(self, results: List[Any], on: bool = True) -> GCPConnector:
        self.client = MagicMock()
        self.client.search_all_resources.return_value = iter(results)
        flags = FakeFlags(**({FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS: True} if on else {}))
        return GCPConnector(self.client, PROJECT, flags=flags)

    def node(self, found: SimpleNamespace, on: bool = True) -> ResourceNode:
        nodes = self.connector([found], on).fetch_resource_tree()
        return next(n for n in nodes if n.depth == 2)

    def mask(self) -> List[str]:
        return list(self.client.search_all_resources.call_args.kwargs["request"]["read_mask"].paths)


class TestTheSearch(GcpTagsCase):
    def test_the_flag_adds_the_two_tag_fields_to_the_one_request(self) -> None:
        self.node(result(VM))
        self.assertEqual(self.mask(), [*SEARCH_READ_MASK, *gcp_tags.SEARCH_FIELDS])
        self.assertEqual(self.client.search_all_resources.call_count, 1)

    def test_off_nothing_is_asked_for_and_no_node_changes(self) -> None:
        found = result(VM, effective=[INHERITED])
        node = self.node(found, on=False)
        self.assertEqual(self.mask(), list(SEARCH_READ_MASK))
        for name in (gcp_tags.TAGS_FIELD, gcp_tags.INHERITED_FIELD, "dog_tag_apm"):
            self.assertNotIn(name, node.extra_fields)
        self.assertNotIn(TAGS_RECORD, self.connector([found], on=False).fetch_data()[0])


class TestTheFields(GcpTagsCase):
    def test_an_inherited_tag_is_carried_by_short_name_and_marked_inherited(self) -> None:
        fields = self.node(result(VM, effective=[INHERITED])).extra_fields
        self.assertEqual(fields[gcp_tags.TAGS_FIELD], {"dog-tag": "APM10002"})
        self.assertEqual(fields[gcp_tags.INHERITED_FIELD], ["dog-tag"])

    def test_a_tag_of_the_resources_own_is_not_marked_inherited(self) -> None:
        own = tag(KEY, "APM10003,TRMP20002")
        fields = self.node(
            result(BUCKET, tags=[own], effective=[in_force(BUCKET, own)])
        ).extra_fields
        self.assertEqual(fields[gcp_tags.TAGS_FIELD], {"dog-tag": "APM10003,TRMP20002"})
        self.assertNotIn(gcp_tags.INHERITED_FIELD, fields)

    def test_own_and_inherited_keys_are_both_carried(self) -> None:
        own = tag(f"{PROJECT}/tier", "gold")
        fields = self.node(
            result(BUCKET, tags=[own], effective=[in_force(BUCKET, own), INHERITED])
        ).extra_fields
        self.assertEqual(fields[gcp_tags.TAGS_FIELD], {"dog-tag": "APM10002", "tier": "gold"})
        self.assertEqual(fields[gcp_tags.INHERITED_FIELD], ["dog-tag"])

    def test_a_resource_without_tags_gains_no_field(self) -> None:
        fields = self.node(result(VM)).extra_fields
        self.assertNotIn(gcp_tags.TAGS_FIELD, fields)
        self.assertNotIn(gcp_tags.INHERITED_FIELD, fields)


class TestTheDogTag(GcpTagsCase):
    def test_an_inherited_tag_fills_in_for_a_resource_that_states_none(self) -> None:
        fields = self.node(result(VM, effective=[INHERITED])).extra_fields
        self.assertEqual(fields["dog_tag_apm"], "APM10002")

    def test_a_label_is_never_overridden_or_added_to_by_an_inherited_tag(self) -> None:
        found = result(VM, labels={"dog-tag": "apm10001__trmp20001"}, effective=[INHERITED])
        fields = self.node(found).extra_fields
        self.assertEqual(fields["dog_tag_apm_all"], ["APM10001"])
        self.assertEqual(fields["dog_tag_trmp_all"], ["TRMP20001"])

    def test_a_tag_of_its_own_holds_upper_case_and_commas(self) -> None:
        own = tag(KEY, "APM10003,TRMP20002")
        fields = self.node(
            result(BUCKET, tags=[own], effective=[in_force(BUCKET, own)])
        ).extra_fields
        self.assertEqual(fields["dog_tag_apm"], "APM10003")
        self.assertEqual(fields["dog_tag_trmp_all"], ["TRMP20002"])

    def test_a_label_and_a_tag_of_its_own_are_read_together(self) -> None:
        own = tag(KEY, "APM10003")
        found = result(
            BUCKET, labels={"dog-tag": "apm10001"}, tags=[own], effective=[in_force(BUCKET, own)]
        )
        self.assertEqual(self.node(found).extra_fields["dog_tag_apm_all"], ["APM10001", "APM10003"])

    def test_an_invalid_label_is_still_the_resources_own_statement(self) -> None:
        found = result(VM, labels={"dog-tag": "nonsense"}, effective=[INHERITED])
        fields = self.node(found).extra_fields
        self.assertNotIn("dog_tag_apm", fields)
        self.assertEqual(fields["dog_tag_invalid"], ["nonsense"])


class TestUnexpectedShapes(unittest.TestCase):
    def test_a_result_without_the_fields_has_no_tags(self) -> None:
        self.assertEqual(gcp_tags.resource_tags(SimpleNamespace()).fields(), {})
        self.assertEqual(
            gcp_tags.resource_tags(SimpleNamespace(tags="x", effective_tags=7)).fields(), {}
        )

    def test_a_tag_without_a_key_or_a_value_is_left_out(self) -> None:
        tags = [
            SimpleNamespace(tag_key="", tag_value="p/k/v"),
            SimpleNamespace(tag_key="p/k", tag_value=""),
            SimpleNamespace(tag_key=None, tag_value=None),
            SimpleNamespace(tag_key="p/tier", tag_value="p/tier/a/b"),
            SimpleNamespace(tag_key="bare", tag_value="other/bare/v"),
        ]
        found = gcp_tags.resource_tags(SimpleNamespace(tags=tags, effective_tags=[]))
        self.assertEqual(dict(found.own), {"tier": "a/b", "bare": "v"})

    def test_names_and_counts_are_bounded(self) -> None:
        long = "k" * 1000
        many = [tag(f"p/k{i}", "v") for i in range(gcp_tags.MAX_TAGS + 20)]
        found = gcp_tags.resource_tags(
            SimpleNamespace(tags=[tag(f"p/{long}", long)], effective_tags=[in_force("x", *many)])
        )
        self.assertTrue(all(len(k) <= gcp_tags.MAX_TEXT for k in found.own))
        self.assertLessEqual(len(found.own) + len(found.inherited), gcp_tags.MAX_TAGS)

    def test_a_record_of_another_shape_holds_no_tags(self) -> None:
        for record in (None, "x", {"own": "x", "inherited": 3}, {"own": {"": "v", "k": ""}}):
            with self.subTest(record=record):
                self.assertEqual(gcp_tags.from_record(record).fields(), {})

    def test_a_record_round_trips(self) -> None:
        tags = gcp_tags.ResourceTags({"a": "1"}, {"b": "2"})
        self.assertEqual(gcp_tags.from_record(gcp_tags.as_record(tags)), tags)


if __name__ == "__main__":
    unittest.main()
