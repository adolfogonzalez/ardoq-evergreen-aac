"""The Gold view of the clouds' messaging services, run on the five tasks
(ADR 0062).

The records are the ones the sync stages: a tree the AWS source built and the
messaging stamp linked, loaded by the real tasks into DuckDB, and read back
through the view's own SQL.
"""

import json
import unittest
from typing import Any, Dict, List, Set

from _testsupport import FakeFlags
from test_canonical_resolution_scenarios import SCHEMAS, run_id
from test_canonical_security_findings_views import FindingsScenario
from test_messaging import AWS_ESTATE, ON, RULES, aws_client

from ardoq_sync.canonical import messaging_views as views
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.messaging import model
from ardoq_sync.messaging.stamps import stamp_messaging
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.unread_kinds import stated_unread
from ardoq_sync.utils.exceptions import ValidationError


def staged(flags: Any = ON, without: str = "") -> List[ResourceNode]:
    """The AWS tree as the run stages it; ``without`` leaves one type out."""
    estate = {name: held for name, held in AWS_ESTATE.items() if name != without}
    connector = AWSConnector(aws_client(estate=estate), "us-east-2", flags=flags)
    nodes = connector.resource_tree_from(connector.fetch_data())
    if flags is ON:
        unread, scopes = stated_unread(
            connector.read_report().unread_resource_types,
            connector.read_report().unread_resource_types_by_root,
        )
        stamp_messaging(nodes, "AWS", RULES, unread, scopes)
    return nodes


def messaging_names(nodes: List[ResourceNode]) -> Set[str]:
    """The resources of a staged tree whose type the model names as messaging."""
    types = {kind for source, kind, _ in model.MESSAGING_TYPE_ROWS if source == "AWS"}
    return {
        node.name
        for node in nodes
        if node.resource_type in types and node.depth == model.RESOURCE_DEPTH
    }


def rows(scenario: FindingsScenario) -> Dict[str, Dict[str, Any]]:
    return {row["resource_name"]: row for row in scenario.gold(views.VIEW_MESSAGING_CURRENT)}


class TestTheViewOverOneRead(unittest.TestCase):
    scenario: FindingsScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = FindingsScenario()
        cls.scenario.sync(0, {"AWS": staged()})

    def test_each_messaging_resource_is_a_row_and_no_other_resource_is(self) -> None:
        found = rows(self.scenario)
        expected = messaging_names(staged())
        self.assertTrue(expected)
        self.assertEqual(set(found), expected)
        self.assertNotIn("landing", found)
        self.assertNotIn("handler", found)
        self.assertNotIn("AWS-SQS-Queue", found)

    def test_a_row_holds_the_fields_ardoq_is_sent_under_the_same_names(self) -> None:
        row = rows(self.scenario)["work"]
        self.assertEqual(tuple(row), views.VIEW_MESSAGING_COLUMNS)
        said = {name: value for name, value in row.items() if value is not None}
        self.assertEqual(
            said,
            {
                "provider": "AWS",
                "source_record_id": "aws-us-east-2#AWS-SQS-Queue#https://sqs/work",
                "resource_name": "work",
                "resource_type": "aws-sqs-queue",
                "dog_tag_apm": "APM00062",
                "messaging_kind": "Queue",
                "messaging_service": "Amazon SQS",
                "messaging_tier": "Standard",
                "messaging_retention_hours": 96,
                "messaging_encryption": "Provider-managed key",
                "messaging_dead_letter_target": "work-dlq",
                "messaging_dead_letter": "Configured",
                "messaging_attention": "None",
                "messaging_read_status": "Read",
                "batch_id": run_id(0),
            },
        )

    def test_a_number_is_a_number_and_a_gap_can_be_asked_for(self) -> None:
        found = rows(self.scenario)
        self.assertEqual(found["clicks"]["messaging_partitions"], 2)
        self.assertEqual(found["clicks"]["messaging_consumer_count"], 2)
        self.assertEqual(found["payments"]["messaging_capacity"], 3)
        gaps = {
            name: row["messaging_attention"]
            for name, row in found.items()
            if row["messaging_attention"] not in ("None", None)
        }
        self.assertEqual(
            gaps,
            {
                "quiet": "No consumer recorded",
                "alone": "No dead-letter target",
                # The subscription that mails a person: named by its ARN.
                "arn:aws:sns:us-east-2:111122223333:events:2": "No dead-letter target",
            },
        )
        self.assertEqual(found["to-lake"]["messaging_delivery_target"], "landing")

    def test_no_address_of_a_person_is_staged_in_any_table_or_file(self) -> None:
        warehouse = self.scenario.warehouse
        held = [warehouse.rows(name) for name in sorted(warehouse.tables)]
        text = json.dumps([held, self.scenario.volume.files], default=str)
        # The subscription that mails a person is staged, and its address is not.
        self.assertIn("arn:aws:sns:us-east-2:111122223333:events:2", text)
        self.assertEqual(
            AWS_ESTATE["AWS::SNS::Subscription"]["arn:aws:sns:us-east-2:111122223333:events:2"][
                "Endpoint"
            ],
            "person@example.com",
        )
        self.assertNotIn("person@example.com", text)


class TestTheViewAcrossReads(unittest.TestCase):
    def test_it_is_empty_while_the_internals_are_off_and_follows_the_newest_batch(self) -> None:
        scenario = FindingsScenario()
        scenario.sync(0, {"AWS": staged(FakeFlags())})
        self.assertEqual(rows(scenario), {})
        scenario.sync(1, {"AWS": staged()})
        self.assertEqual(set(rows(scenario)), messaging_names(staged()))
        self.assertEqual({row["batch_id"] for row in rows(scenario).values()}, {run_id(1)})
        scenario.sync(2, {"AWS": staged(without="AWS::SNS::Topic")})
        later = rows(scenario)
        self.assertNotIn("events", later)
        self.assertNotIn("quiet", later)
        self.assertEqual({row["batch_id"] for row in later.values()}, {run_id(2)})


class TestTheDefinition(unittest.TestCase):
    def test_every_published_field_is_a_described_column(self) -> None:
        for name in model.MESSAGING_ATTRIBUTES:
            self.assertIn(name, views.VIEW_MESSAGING_COLUMNS)
        for name in model.WORKING_FIELDS:
            self.assertNotIn(name, views.VIEW_MESSAGING_COLUMNS)
        described = views.VIEW_SEMANTICS[views.VIEW_MESSAGING_CURRENT]
        self.assertEqual(tuple(c for c, _ in described.columns), views.VIEW_MESSAGING_COLUMNS)

    def test_the_kind_column_names_every_kind_and_no_word_that_is_none(self) -> None:
        described = dict(views.VIEW_SEMANTICS[views.VIEW_MESSAGING_CURRENT].columns)
        comment = described[model.KIND_FIELD]
        named = {word.strip() for word in comment.split("one of ", 1)[1].rstrip(".").split(",")}
        self.assertEqual(named, {kind.kind for kind in RULES.kinds()})
        self.assertEqual(named, set(model.MESSAGING_KINDS))

    def test_the_view_is_in_the_gold_schema_and_owns_no_table(self) -> None:
        made = views.MessagingViews("arch", SCHEMAS)
        self.assertEqual(made.tables(), ())
        self.assertEqual(
            [(r.schema, r.name) for r, _, _ in made.views()],
            [(SCHEMAS.gold, name) for name in views.MESSAGING_VIEWS],
        )
        made.materialise()
        made.evaluate(run_id(0))

    def test_a_name_that_is_no_identifier_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.view_bodies("arch`; DROP", SCHEMAS)
        with self.assertRaises(ValidationError):
            views.MessagingViews("arch", CanonicalSchemas(gold="gold; --"))

    def test_the_body_takes_no_parameter_and_reads_every_cloud(self) -> None:
        (body,) = views.view_bodies("arch", SCHEMAS).values()
        self.assertNotIn(":", body.replace("'$.", ""))
        for token in views.MESSAGING_SOURCE_TOKENS:
            self.assertIn(f"`{token}_clean`", body)


if __name__ == "__main__":
    unittest.main()
