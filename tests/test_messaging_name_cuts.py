"""A messaging resource's name is cut between two words, and the component an
earlier release pushed under a name cut inside one is renamed in place
(ADR 0068): the name an AWS document gives a resource, the name of what an
Azure namespace holds, which ends with a digest of its ID when it is long,
the former names each connector states, and the three kinds of environment a
run renames in."""

import copy
import dataclasses
import hashlib
import unittest
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional, Tuple
from unittest.mock import MagicMock, patch

import test_security_findings as findings_tests
from _testsupport import ConfigSandbox, FakeFlags
from test_cut_name_rename import across, parts_in, renames_sent, text_held, words
from test_masked_client import DEV, MASKING_ON, PROD, WS, Deployment
from test_messaging import (
    AWS_ESTATE,
    BUS,
    ON,
    RULES,
    SNS_ARN,
    SUBSCRIPTION,
    FakeArm,
    arm_listings,
    aws_client,
    graph_rows,
    read_azure,
)

from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.messaging.azure_reader import name_cut_inside_a_word as azure_name_before
from ardoq_sync.messaging.azure_reader import shown_name
from ardoq_sync.messaging.rules import MAX_TEXT_CHARS, name_cut_inside_a_word, resource_name
from ardoq_sync.messaging.stamps import stamp_messaging
from ardoq_sync.models import MAX_QUALIFIED_NAME_LENGTH, ResourceNode
from ardoq_sync.security_findings.model import MAX_RESOURCE_NAME_IN_TITLE
from ardoq_sync.sync.cut_name_rename import former_names_of
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_CLOUD_SECURITY_FINDINGS,
    FF_FEATURE_MESSAGING_INTERNALS,
)
from ardoq_sync.utils.text import words_within

HOST = "web01.corp.example.com"
MAIL = "jane.doe@example.com"
ADDRESS = "10.20.30.40"
VALUES = (HOST, MAIL, ADDRESS)
NO_BREAK_SPACE = "\u00a0"
BOTH = FakeFlags(**{FF_FEATURE_MESSAGING_INTERNALS: True, FF_FEATURE_CLOUD_SECURITY_FINDINGS: True})
TOPIC = RULES.kind("AWS", "AWS-SNS-Topic")
QUEUE = RULES.kind("AWS", "AWS-SQS-Queue")
# What is left of a name before the digest that ends it.
ROOM = MAX_QUALIFIED_NAME_LENGTH - 11


def digest(identifier: str) -> str:
    return hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:8]


def long_name(value: str = HOST, kept: int = 7, lead: str = "Topic ") -> str:
    """A name longer than a messaging name may be, with ``value`` across the bound."""
    return across(value, kept, MAX_TEXT_CHARS, lead=lead)


class TestTheNameADocumentGives(unittest.TestCase):
    def names(self, name: object) -> Tuple[str, str]:
        assert TOPIC is not None
        document = {"TopicName": name}
        return resource_name(TOPIC, document), name_cut_inside_a_word(TOPIC, document)

    def test_a_name_within_the_bound_is_as_before(self) -> None:
        for length in (1, 2, MAX_TEXT_CHARS - 1, MAX_TEXT_CHARS):
            whole = words(length).strip() or "a"
            with self.subTest(length=length):
                self.assertEqual(self.names(whole), (whole, whole))
        self.assertEqual(self.names("  events  "), ("events", "events"))
        self.assertEqual(self.names("x" * MAX_TEXT_CHARS), ("x" * MAX_TEXT_CHARS,) * 2)

    def test_a_longer_name_ends_at_the_last_space_within_the_bound(self) -> None:
        for kept in range(1, len(HOST)):
            whole = long_name(kept=kept)
            name, former = self.names(whole)
            with self.subTest(kept=kept):
                self.assertEqual(name, words_within(whole, MAX_TEXT_CHARS))
                self.assertEqual(parts_in(HOST, name), [])
                self.assertEqual(former, whole[:MAX_TEXT_CHARS])
        spaced = long_name().replace(" ", NO_BREAK_SPACE)
        self.assertEqual(parts_in(HOST, self.names(spaced)[0]), [])

    def test_one_word_too_long_names_nothing(self) -> None:
        token = "x" * (MAX_TEXT_CHARS + 1)
        self.assertEqual(self.names(token), ("", token[:MAX_TEXT_CHARS]))

    def test_what_is_no_text_and_a_rule_without_a_name_name_nothing(self) -> None:
        for held in (None, 7, ["a"], {"a": 1}, "", "   "):
            with self.subTest(held=held):
                self.assertEqual(self.names(held), ("", ""))
        assert QUEUE is not None
        self.assertEqual(QUEUE.name_path, "")
        # A property without a name is not what a rule without a path reads.
        document = {"QueueName": long_name(), "": long_name()}
        self.assertEqual(
            (resource_name(QUEUE, document), name_cut_inside_a_word(QUEUE, document)), ("", "")
        )


def aws_estate(**topics: str) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """The estate of the messaging tests with a topic for each of ``topics``,
    by its key the name its document gives it."""
    estate = copy.deepcopy(AWS_ESTATE)
    for key, name in topics.items():
        arn = f"{SNS_ARN}:{key}"
        estate["AWS::SNS::Topic"][arn] = {"TopicArn": arn, "TopicName": name}
    return estate


def aws_read(**topics: str) -> Tuple[AWSConnector, List[ResourceNode]]:
    connector = AWSConnector(aws_client(estate=aws_estate(**topics)), "us-east-2", flags=ON)
    nodes = connector.resource_tree_from(connector.fetch_data())
    return connector, nodes


def topic_id(key: str) -> str:
    return f"aws-us-east-2#AWS-SNS-Topic#{SNS_ARN}:{key}"


class TestTheAwsConnector(ConfigSandbox):
    def test_a_topic_is_named_between_words_and_states_what_it_was(self) -> None:
        whole = long_name()
        connector, nodes = aws_read(long=whole)
        by_id = {node.id: node for node in nodes}
        self.assertEqual(by_id[topic_id("long")].name, words_within(whole, MAX_TEXT_CHARS))
        self.assertEqual(former_names_of(connector), {topic_id("long"): whole[:MAX_TEXT_CHARS]})
        # Its ID is the document's, whatever it is called.
        self.assertEqual(by_id[topic_id("events")].name, "events")

    def test_one_word_too_long_is_named_as_any_other_resource_by_its_identifier(self) -> None:
        token = "x" * (MAX_TEXT_CHARS + 1)
        connector, nodes = aws_read(wide=token)
        named = {node.id: node.name for node in nodes}
        self.assertEqual(named[topic_id("wide")], f"{SNS_ARN}:wide")
        self.assertEqual(former_names_of(connector), {topic_id("wide"): token[:MAX_TEXT_CHARS]})

    def test_names_within_the_bound_state_nothing(self) -> None:
        connector, nodes = aws_read(edge="x" * MAX_TEXT_CHARS)
        self.assertEqual(former_names_of(connector), {})
        # Nor an empty one for a resource that is no messaging resource.
        self.assertEqual(dict(connector.read_report().former_names), {})
        self.assertIn("x" * MAX_TEXT_CHARS, {node.name for node in nodes})

    def test_a_field_that_names_the_topic_says_its_new_name(self) -> None:
        whole = long_name()
        estate = aws_estate(long=whole)
        arn = f"{SNS_ARN}:long:1"
        estate["AWS::SNS::Subscription"][arn] = {
            "Arn": arn,
            "TopicArn": f"{SNS_ARN}:long",
            "Protocol": "sqs",
            "Endpoint": "arn:aws:sqs:us-east-2:111122223333:work",
        }
        connector = AWSConnector(aws_client(estate=estate), "us-east-2", flags=ON)
        nodes = connector.resource_tree_from(connector.fetch_data())
        stamp_messaging(nodes, "AWS", RULES)
        taker = next(node for node in nodes if node.id.endswith(arn))
        self.assertEqual(
            taker.extra_fields["messaging_source"], words_within(whole, MAX_TEXT_CHARS)
        )

    def test_each_read_says_its_own_former_names(self) -> None:
        connector, _ = aws_read(long=long_name())
        self.assertEqual(len(former_names_of(connector)), 1)
        with self.assertLogs(level="WARNING"):
            connector.client = None
            connector.fetch_data()
        self.assertEqual(former_names_of(connector), {})


class TestTheNameOfWhatANamespaceHolds(unittest.TestCase):
    ID = f"{BUS}/queues/q"

    def test_a_name_within_the_bound_is_as_before(self) -> None:
        for length in (1, MAX_QUALIFIED_NAME_LENGTH - 14 - 1, MAX_QUALIFIED_NAME_LENGTH - 14):
            name = "q" * length
            with self.subTest(length=length):
                whole = f"ns-bus/queues/{name}"
                self.assertEqual(shown_name("ns-bus", "queues", name, self.ID), whole)
                self.assertEqual(azure_name_before("ns-bus", "queues", name, self.ID), whole)

    def test_a_longer_name_of_one_word_keeps_the_steps_that_fit_and_a_digest(self) -> None:
        name = "q" * (MAX_QUALIFIED_NAME_LENGTH - 14 + 1)
        self.assertEqual(
            shown_name("ns-bus", "queues", name, self.ID), f"ns-bus/queues [{digest(self.ID)}]"
        )
        whole = f"ns-bus/queues/{name}"
        self.assertEqual(
            azure_name_before("ns-bus", "queues", name, self.ID),
            f"{whole[:ROOM]} [{digest(self.ID)}]",
        )
        self.assertEqual(len(azure_name_before("ns-bus", "queues", name, self.ID)), 250)

    def test_a_value_the_old_cut_fell_in_is_in_the_name_whole_or_not_at_all(self) -> None:
        for kept in range(1, 16):
            name = f"{'a.' * ((ROOM - 14 - kept) // 2)}{'b' * ((ROOM - 14 - kept) % 2)}{HOST}.tail"
            before = azure_name_before("ns-bus", "queues", name, self.ID)
            now = shown_name("ns-bus", "queues", name, self.ID)
            with self.subTest(kept=kept):
                self.assertTrue(before.startswith(f"ns-bus/queues/{name}"[:ROOM]))
                if kept >= 4:
                    self.assertNotEqual(parts_in(HOST, before), [])
                self.assertEqual(parts_in(HOST, now), [])
                self.assertEqual(now, f"ns-bus/queues [{digest(self.ID)}]")

    def test_a_name_with_spaces_is_cut_between_two_words(self) -> None:
        name = across(HOST, 7, ROOM - 14, lead="my queue ")
        now = shown_name("ns-bus", "queues", name, self.ID)
        self.assertEqual(now, f"{words_within(f'ns-bus/queues/{name}', ROOM)} [{digest(self.ID)}]")
        self.assertTrue(now.startswith("ns-bus/queues/my queue a"))
        self.assertEqual(parts_in(HOST, now), [])
        self.assertLessEqual(len(now), MAX_QUALIFIED_NAME_LENGTH)

    def test_what_is_above_it_is_left_out_when_it_alone_is_too_long(self) -> None:
        above = "n" * MAX_QUALIFIED_NAME_LENGTH
        self.assertEqual(
            shown_name(above, "queues", "q", self.ID),
            f"queues [{digest(self.ID)}]",
        )
        fits = "n" * (ROOM - len("/queues"))
        self.assertEqual(
            shown_name(fits, "queues", "q" * 20, self.ID), f"{fits}/queues [{digest(self.ID)}]"
        )

    def test_under_a_name_that_ends_with_a_digest_it_is_not_named_as_what_it_is_under(
        self,
    ) -> None:
        above = f"ns-hubs/eventhubs [{digest('hub')}]"
        for name in ("g" * 256, "g " * 128):
            with self.subTest(name=name[:2]):
                now = shown_name(above, "consumergroups", name, self.ID)
                self.assertTrue(now.startswith(f"{above}/consumergroups"), now)
                self.assertLessEqual(len(now), MAX_QUALIFIED_NAME_LENGTH)
        spaced = shown_name(above, "consumergroups", "g " * 128, self.ID)
        self.assertTrue(spaced.startswith(f"{above}/consumergroups/g g"))
        # The steps above it do not fit and hold a space: the listing alone.
        wide = f"{'n' * 120} {'n' * 120}"
        self.assertEqual(
            shown_name(wide, "queues", "q" * 20, self.ID), f"queues [{digest(self.ID)}]"
        )
        # The cut falls just after the steps: no part of the name is kept.
        edge = "n" * (ROOM - len("/queues/") + 1)
        self.assertEqual(
            shown_name(edge, "queues", "q q" + "q" * 20, self.ID),
            f"{edge}/queues [{digest(self.ID)}]",
        )
        self.assertEqual(
            shown_name(edge + "n", "queues", "q q" + "q" * 20, self.ID),
            f"queues [{digest(self.ID)}]",
        )
        fits = "n" * (ROOM - len("/queues/") - 1)
        self.assertEqual(
            shown_name(fits, "queues", "q q" + "q" * 20, self.ID),
            f"{fits}/queues/q [{digest(self.ID)}]",
        )

    def test_a_name_that_begins_with_a_space_leaves_no_step_open(self) -> None:
        name = " " + "q" * MAX_QUALIFIED_NAME_LENGTH
        self.assertEqual(
            shown_name("ns-bus", "queues", name, self.ID), f"ns-bus/queues [{digest(self.ID)}]"
        )

    def test_two_resources_cut_alike_are_told_apart_by_their_ids(self) -> None:
        name = "q" * 300
        first = shown_name("ns-bus", "queues", name, f"{BUS}/queues/{name}")
        second = shown_name("ns-bus", "queues", name + "x", f"{BUS}/queues/{name}x")
        self.assertNotEqual(first, second)
        self.assertEqual(first, shown_name("ns-bus", "queues", name, f"{BUS}/queues/{name}"))


def long_entity(value: str, lead: str) -> str:
    """The name of a queue or a topic of ``ns-bus`` that the old cut ended
    inside ``value``: one word, as Azure's names are."""
    room = ROOM - len("ns-bus/queues/") - len(lead) - 7
    return f"{lead}{'a.' * (room // 2)}{'b' * (room % 2)}{value}.and.the.rest.of.it"


LONG_QUEUE = long_entity(HOST, "orders.")
LONG_TOPIC = long_entity(ADDRESS, "events.")


def long_listings() -> Dict[str, Any]:
    """The namespaces of the messaging tests with a queue and a topic whose
    names are longer than a component's may be, and a subscription of that
    topic."""
    listings = arm_listings()
    listings[f"{BUS}/queues"].append({"name": LONG_QUEUE, "properties": {}})
    listings[f"{BUS}/topics"].append({"name": LONG_TOPIC, "properties": {}})
    listings[f"{BUS}/topics/{LONG_TOPIC}/subscriptions"] = [{"name": "audit", "properties": {}}]
    return listings


def _graph_answer(*_: object) -> MagicMock:
    return MagicMock(data=graph_rows(), skip_token=None)


class AzureRead(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        for name in ("QueryRequest", "QueryRequestOptions"):
            patcher = patch(f"ardoq_sync.connectors.azure.{name}", MagicMock())
            patcher.start()
            self.addCleanup(patcher.stop)

    def connector(self) -> AzureConnector:
        client = MagicMock()
        client.resources.side_effect = _graph_answer
        credential = MagicMock()
        credential.get_token.return_value = SimpleNamespace(token="t")  # noqa: S106
        connector = AzureConnector(client, SUBSCRIPTION, flags=ON, credential=credential)
        self.addCleanup(connector.close)
        return connector

    def read(
        self, listings: Mapping[str, Any], connector: Optional[AzureConnector] = None
    ) -> Tuple[AzureConnector, List[ResourceNode]]:
        connector = connector or self.connector()
        with patch("ardoq_sync.connectors.azure.PagedReader", return_value=FakeArm(listings)):
            data = connector.fetch_data()
        return connector, connector.resource_tree_from(data)


def of_type(nodes: List[ResourceNode], kind: str) -> Dict[str, ResourceNode]:
    return {node.name: node for node in nodes if node.resource_type.endswith(kind)}


class TestTheAzureConnector(AzureRead):
    def test_the_reader_states_the_former_name_of_each_record_by_its_id(self) -> None:
        _, read, _ = read_azure(long_listings())
        queue, topic = f"{BUS}/queues/{LONG_QUEUE}", f"{BUS}/topics/{LONG_TOPIC}"
        audit = f"{topic}/subscriptions/audit"
        self.assertEqual(sorted(read.former_names), sorted([queue, topic, audit]))
        names = {record["id"]: record["name"] for record in read.records}
        self.assertEqual(names[queue], f"ns-bus/queues [{digest(queue)}]")
        self.assertEqual(names[topic], f"ns-bus/topics [{digest(topic)}]")
        # Named under its topic as the topic is named now.
        self.assertEqual(names[audit], f"ns-bus/topics [{digest(topic)}]/subscription/audit")
        was = f"ns-bus/topics/{LONG_TOPIC}"[:ROOM] + f" [{digest(topic)}]"
        self.assertEqual(read.former_names[topic], was)
        # And was named under what the topic was named then.
        self.assertEqual(
            read.former_names[audit], f"{was}/subscription/audit"[:ROOM] + f" [{digest(audit)}]"
        )
        for record in read.records:
            self.assertNotIn(read.former_names.get(record["id"], "none"), str(record))

    def test_a_read_of_names_within_the_bound_states_none(self) -> None:
        _, read, _ = read_azure(arm_listings())
        self.assertEqual(read.former_names, {})
        connector, _ = self.read(arm_listings())
        self.assertEqual(former_names_of(connector), {})

    def test_the_connector_states_them_by_node_and_each_read_anew(self) -> None:
        connector, nodes = self.read(long_listings())
        former = former_names_of(connector)
        by_id = {node.id: node for node in nodes}
        self.assertEqual(len(former), 3)
        for node_id, was in former.items():
            self.assertNotEqual(by_id[node_id].name, was)
            self.assertEqual(parts_in(HOST, by_id[node_id].name), [])
            self.assertEqual(parts_in(ADDRESS, by_id[node_id].name), [])
        self.assertNotEqual(
            [part for was in former.values() for value in VALUES for part in parts_in(value, was)],
            [],
        )
        # The next read holds none of them.
        again, _ = self.read(arm_listings(), connector)
        self.assertEqual(former_names_of(again), {})

    def test_a_node_s_id_is_not_made_of_its_name(self) -> None:
        _, nodes = self.read(long_listings())
        queues = of_type(nodes, "namespaces/queues")
        long = next(node for name, node in queues.items() if name.startswith("ns-bus/queues ["))
        resource_id = f"{BUS}/queues/{LONG_QUEUE}"
        expected = hashlib.sha256(resource_id.encode("utf-8")).hexdigest()
        self.assertTrue(long.id.startswith(f"{SUBSCRIPTION}#eastus2#"))
        self.assertTrue(expected.startswith(long.id.rsplit("#", 1)[-1]))

    def test_a_read_that_lists_nothing_forgets_the_read_before(self) -> None:
        connector, _ = self.read(long_listings())
        resources, read, _ = read_azure(long_listings())
        connector._credential = None  # pyright: ignore[reportPrivateUsage]
        with self.assertLogs("ardoq_sync.connectors.azure", level="WARNING"):
            connector.fetch_data()
        connector.resource_tree_from([*resources, *read.records])
        self.assertEqual(former_names_of(connector), {})

    def test_a_tree_built_from_another_read_states_no_former_name(self) -> None:
        resources, read, _ = read_azure(long_listings())
        connector = AzureConnector(MagicMock(), SUBSCRIPTION, flags=ON)
        connector.resource_tree_from([*resources, *read.records])
        self.assertEqual(former_names_of(connector), {})


class TestAFindingOnARenamedResource(findings_tests.WithoutCloudSdks, AzureRead):
    """A finding is named after its resource: where the read renames the
    resource, the finding was pushed under the name the resource had."""

    def test_on_an_aws_topic_now_named_by_its_identifier(self) -> None:
        token = "x" * (MAX_TEXT_CHARS + 1)
        arn = f"{SNS_ARN}:wide"
        connector = AWSConnector(aws_client(estate=aws_estate(wide=token)), "us-east-2", flags=BOTH)
        connector.security_findings_client = {
            "us-east-2": findings_tests._Hub(
                [{"Findings": [findings_tests.aws_finding(Resources=[{"Id": arn}])]}]
            )
        }
        nodes = connector.resource_tree_from(connector.fetch_data())
        finding = nodes[-1]
        self.assertEqual(finding.parent_id, topic_id("wide"))
        self.assertEqual(finding.name, f"S3.8 on {arn}")
        former = former_names_of(connector)
        self.assertEqual(former[topic_id("wide")], token[:MAX_TEXT_CHARS])
        self.assertEqual(former[finding.id], f"S3.8 on {'x' * MAX_RESOURCE_NAME_IN_TITLE}")

    def test_on_an_azure_queue_now_named_with_a_digest(self) -> None:
        queue = f"{BUS}/queues/{LONG_QUEUE}"
        row = findings_tests.azure_row(resourceId=queue, title="Rotate keys")

        def answer(request: Any, *_: object) -> Any:
            query = getattr(request, "query", None)
            if not isinstance(query, str):
                return _graph_answer()
            if "summarize" in query:
                return SimpleNamespace(
                    data=[{"subscriptionId": SUBSCRIPTION, "total": 3}], skip_token=None
                )
            return SimpleNamespace(data=[row], skip_token=None)

        connector = self.connector()
        connector.client.resources.side_effect = answer
        connector._flags = BOTH  # pyright: ignore[reportPrivateUsage]
        _, nodes = self.read(long_listings(), connector)
        finding = nodes[-1]
        named = f"ns-bus/queues [{digest(queue)}]"
        self.assertEqual(finding.name, f"Rotate keys on {named}")
        former = former_names_of(connector)
        was = former[str(finding.parent_id)]
        self.assertTrue(was.startswith(f"ns-bus/queues/{LONG_QUEUE[:40]}"))
        self.assertEqual(former[finding.id], f"Rotate keys on {was[:MAX_RESOURCE_NAME_IN_TITLE]}")


class TestRenamedInPlaceInEveryEnvironment(Deployment):
    """A messaging resource pushed under a name cut inside a word is renamed
    by the next run where it stands: same ``_id``, what people added kept,
    nothing deleted, and a run after that renames nothing."""

    def setUp(self) -> None:
        super().setUp()
        for name in ("QueryRequest", "QueryRequestOptions"):
            patcher = patch(f"ardoq_sync.connectors.azure.{name}", MagicMock())
            patcher.start()
            self.addCleanup(patcher.stop)

    def azure(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        client = MagicMock()
        client.resources.side_effect = _graph_answer
        credential = MagicMock()
        credential.get_token.return_value = SimpleNamespace(token="t")  # noqa: S106
        connector = AzureConnector(client, SUBSCRIPTION, flags=ON, credential=credential)
        self.addCleanup(connector.close)
        arm = FakeArm(long_listings())
        with patch("ardoq_sync.connectors.azure.PagedReader", return_value=arm):
            nodes = connector.resource_tree_from(connector.fetch_data())
        stamp_messaging(nodes, "Azure", RULES)
        return nodes, former_names_of(connector), "Azure"

    def aws(self) -> Tuple[List[ResourceNode], Dict[str, str], str]:
        connector, nodes = aws_read(
            host=long_name(HOST, kept=5),
            mail=long_name(MAIL, lead="Tell "),
            wide="x" * (MAX_TEXT_CHARS + 1),
        )
        stamp_messaging(nodes, "AWS", RULES)
        return nodes, former_names_of(connector), "AWS"

    def as_earlier(
        self, nodes: List[ResourceNode], former: Mapping[str, str]
    ) -> List[ResourceNode]:
        return [dataclasses.replace(n, name=former.get(n.id, n.name)) for n in nodes]

    def by_hand(self, priority: int) -> None:
        server = self.servers[priority]
        first, second = sorted(self.ids(priority))[:2]
        server.references[f"r-hand-{priority}"] = {
            "_id": f"r-hand-{priority}",
            "rootWorkspace": WS,
            "source": first,
            "target": second,
            "type": 2,
        }
        for component in server.components_in(WS):
            component.setdefault("customFields", {})["Owner_Note"] = "kept by hand"

    def links(self, priority: int) -> List[Tuple[str, str, str]]:
        return sorted(
            (str(r.get("source")), str(r.get("target")), str(r.get("type")))
            for r in self.servers[priority].references.values()
        )

    def renamed_in_place(
        self, cloud: str, flags: Optional[Mapping[str, bool]], *priorities: int
    ) -> None:
        self.deploy(*priorities)
        nodes, former, source = self.azure() if cloud == "azure" else self.aws()
        renamed = len(former)
        self.assertEqual(renamed, 3)
        marks = self.run_once(flags, self.as_earlier(nodes, former), {}, source=source)
        before = {priority: self.ids(priority) for priority in priorities}
        names_before = {priority: set(self.held(priority)) for priority in priorities}
        for priority in priorities:
            self.assertEqual(len(before[priority]), len(nodes))
            self.by_hand(priority)
            self.servers[priority].batch_requests.clear()
        links = {priority: self.links(priority) for priority in priorities}

        marks = self.run_once(flags, nodes, marks, days=1, source=source, former_names=dict(former))
        self.assertEqual(marks, {})
        after_names: Dict[int, set[str]] = {}
        for priority in priorities:
            server = self.servers[priority]
            with self.subTest(environment=priority):
                self.assertEqual(self.ids(priority), before[priority])
                self.assertEqual(self.deletes(priority), [])
                self.assertEqual(len(renames_sent(server)), renamed)
                # Every reference stands between the components it stood between.
                self.assertEqual(self.links(priority), links[priority])
                for component in server.components_in(WS):
                    self.assertEqual(component["customFields"]["Owner_Note"], "kept by hand")
                after_names[priority] = set(self.held(priority))
                self.assertEqual(len(names_before[priority] - after_names[priority]), renamed)
                held = text_held(server.components_in(WS))
                if priority == DEV and flags:
                    for value in VALUES:
                        self.assertEqual(parts_in(value, held), [])
                else:
                    self.assertLessEqual({n.name for n in nodes}, after_names[priority])
            server.batch_requests.clear()

        sent: Dict[int, Tuple[List[Tuple[str, str]], List[Dict[str, Any]]]] = {}
        for day in (2, 3):
            for priority in priorities:
                self.servers[priority].request_log.clear()
            marks = self.run_once(
                flags, nodes, marks, days=day, source=source, former_names=dict(former)
            )
            self.assertEqual(marks, {})
            for priority in priorities:
                server = self.servers[priority]
                with self.subTest(environment=priority, day=day):
                    self.assertEqual(renames_sent(server), [])
                    self.assertEqual(self.deletes(priority), [])
                    self.assertEqual(self.ids(priority), before[priority])
                    self.assertEqual(set(self.held(priority)), after_names[priority])
                    now = (list(server.request_log), list(server.batch_requests))
                    self.assertEqual(sent.setdefault(priority, now), now)
                    self.assertTrue(now[0])
                server.batch_requests.clear()

    def test_azure_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place("azure", None, PROD)

    def test_azure_in_a_masked_primary(self) -> None:
        self.renamed_in_place("azure", MASKING_ON, DEV)

    def test_azure_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place("azure", MASKING_ON, PROD, DEV)

    def test_aws_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place("aws", None, PROD)

    def test_aws_in_a_masked_primary(self) -> None:
        self.renamed_in_place("aws", MASKING_ON, DEV)

    def test_aws_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place("aws", MASKING_ON, PROD, DEV)

    def test_a_masked_environment_that_showed_a_pseudonym_now_shows_the_words(self) -> None:
        # A name kept as text is shown as a pseudonym when it is longer than
        # a component's name may be, as every name cut at the bound was.
        self.deploy(DEV)
        nodes, former, source = self.aws()
        marks = self.run_once(MASKING_ON, self.as_earlier(nodes, former), {}, source=source)
        self.assertEqual([name for name in self.held(DEV) if " a a a" in name], [])
        self.run_once(MASKING_ON, nodes, marks, days=1, source=source, former_names=dict(former))
        readable = [name for name in self.held(DEV) if " a a a" in name]
        self.assertEqual(len(readable), 2)
        self.assertEqual([part for value in VALUES for part in parts_in(value, str(readable))], [])

    def test_without_the_former_names_the_components_would_be_made_anew(self) -> None:
        self.deploy(PROD)
        nodes, former, source = self.azure()
        marks = self.run_once(None, self.as_earlier(nodes, former), {}, source=source)
        before = self.ids(PROD)
        self.run_once(None, nodes, marks, days=1, source=source)
        self.assertEqual(len(set(self.ids(PROD)) - set(before)), len(former))
