"""A security finding's name is cut between two words, and the component an
earlier release pushed under a name cut inside one is renamed in place
(ADR 0068): the title, the name of its resource that ends it, the former
names each cloud's connector states, and the three kinds of environment a run
renames in. A finding component has an owner of its own (ADR 0048), so the
rename finds it by that owner."""

import dataclasses
import logging
import unittest
from datetime import date
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from unittest.mock import MagicMock, patch

import test_security_findings as findings_tests
from _testsupport import ConfigSandbox, FakeFlags, make_node
from test_cut_name_rename import across, parts_in, renames_sent, text_held, words
from test_manager import StubConnector
from test_masked_client import DEV, MASKING_ON, PROD, WS, Deployment
from test_security_findings import (
    AZURE_VM,
    GCP_BUCKET,
    OCI_BUCKET,
    ON,
    aws_finding,
    azure_row,
    gcp_finding,
    mappings,
    oci_problem,
    titled,
)

from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.models import ResourceNode, qualify_duplicate_names, with_digest
from ardoq_sync.security_findings import catalog, readers
from ardoq_sync.security_findings.attach import with_findings
from ardoq_sync.security_findings.model import (
    MAX_RESOURCE_NAME_IN_TITLE,
    MAX_TITLE_LENGTH,
    Finding,
    finding_names,
    finding_of,
    resource_cut_inside_a_word,
    stamp_findings,
    title_cut_inside_a_word,
)
from ardoq_sync.sync.client import node_owner, under_their_owners
from ardoq_sync.sync.cut_name_rename import former_names_of
from ardoq_sync.utils.text import words_within

LOG = logging.getLogger("tests.finding_name_cuts")
TODAY = date(2026, 12, 22)
HOST = "web01.corp.example.com"
MAIL = "jane.doe@example.com"
ADDRESS = "10.20.30.40"
NO_BREAK_SPACE = "\u00a0"
BUCKET = "ardoq-sync-tf-test-98aec9"
OWNER = catalog.findings_owner("AWS")


def long_title(value: str = HOST, kept: int = 7, lead: str = "Rotate ") -> str:
    """A title longer than its bound with ``value`` across it."""
    return across(value, kept, MAX_TITLE_LENGTH, lead=lead)


def long_resource(value: str = HOST, kept: int = 7, lead: str = "vm ") -> str:
    """A resource's name longer than its bound in a finding's name, with
    ``value`` across it."""
    return across(value, kept, MAX_RESOURCE_NAME_IN_TITLE, lead=lead)


def found(title: str, finding_id: str = "f-1") -> Finding:
    finding = finding_of(titled(title, Id=finding_id), mappings().providers["aws"])
    assert finding is not None
    return finding


class TestTheTitle(unittest.TestCase):
    def test_a_title_within_the_bound_is_as_before_and_has_no_former_title(self) -> None:
        for length in (1, 2, MAX_TITLE_LENGTH - 1, MAX_TITLE_LENGTH):
            whole = words(length).strip() or "a"
            with self.subTest(length=length):
                finding = found(whole)
                self.assertEqual((finding.title, finding.former_title), (whole, ""))
        odd = "Caf\u00e9 R&D \u2014 (EU)"
        self.assertEqual((found(odd).title, found(odd).former_title), (odd, ""))

    def test_a_longer_title_ends_at_the_last_space_within_the_bound(self) -> None:
        for kept in range(1, len(HOST)):
            whole = long_title(kept=kept)
            finding = found(whole)
            with self.subTest(kept=kept):
                self.assertEqual(finding.title, words_within(whole, MAX_TITLE_LENGTH))
                self.assertLessEqual(len(finding.title), MAX_TITLE_LENGTH)
                self.assertEqual(parts_in(HOST, finding.title), [])
                self.assertEqual(finding.former_title, whole[:MAX_TITLE_LENGTH])
                self.assertEqual(finding.former_title, title_cut_inside_a_word(whole))

    def test_a_word_that_ends_on_the_bound_is_kept_and_states_no_former_title(self) -> None:
        whole = f"{words(MAX_TITLE_LENGTH - len(HOST))}{HOST} tail"
        finding = found(whole)
        self.assertEqual((finding.title, finding.former_title), (whole[:MAX_TITLE_LENGTH], ""))

    def test_a_former_title_that_ended_in_a_space_is_stated_as_it_was(self) -> None:
        whole = f"{words(MAX_TITLE_LENGTH - 2)}b tail"
        self.assertEqual(whole[MAX_TITLE_LENGTH - 1], " ")
        finding = found(whole)
        self.assertEqual(finding.title, whole[: MAX_TITLE_LENGTH - 1])
        self.assertEqual(finding.former_title, whole[:MAX_TITLE_LENGTH])

    def test_any_space_is_a_place_to_cut(self) -> None:
        whole = long_title().replace(" ", NO_BREAK_SPACE)
        finding = found(whole)
        self.assertEqual(parts_in(HOST, finding.title), [])
        self.assertTrue(finding.title.endswith("a"))

    def test_one_word_too_long_is_no_title_and_the_finding_is_called_by_its_id(self) -> None:
        token = "x" * (MAX_TITLE_LENGTH + 1)
        finding = found(token, "f-9")
        self.assertEqual((finding.title, finding.former_title), ("f-9", token[:MAX_TITLE_LENGTH]))
        # As a finding without a title always was, with nothing to rename from.
        untitled = found("", "f-9")
        self.assertEqual((untitled.title, untitled.former_title), ("f-9", ""))

    def test_an_id_longer_than_the_bound_is_cut_at_it_as_before(self) -> None:
        # An identifier, not words: it is cut where it always was.
        long_id = "arn:aws:securityhub:" + "i" * MAX_TITLE_LENGTH
        for title in ("", "x" * (MAX_TITLE_LENGTH + 1)):
            with self.subTest(title=title[:3]):
                self.assertEqual(found(title, long_id).title, long_id[:MAX_TITLE_LENGTH])
        self.assertEqual(found("", long_id).former_title, "")

    def test_a_copy_is_chosen_whatever_its_former_title(self) -> None:
        # Of two copies of one finding the same is kept in either order.
        records = [titled(long_title(lead="A ")), titled(long_title(lead="B "))]
        names = {
            stamp_findings(findings_tests.aws_tree(), "aws", order, mappings(), TODAY, LOG)[0].name
            for order in (records, records[::-1])
        }
        self.assertEqual(len(names), 1)

    def test_the_copy_kept_is_the_one_an_earlier_release_kept(self) -> None:
        # Two titles of one finding, alike in severity and time: the earlier
        # release kept the one that sorts first as it cut them, at the bound.
        # The other sorts first as they are cut now, and nothing was ever
        # pushed under its former name.
        lead = words(MAX_TITLE_LENGTH - 40)
        first = f"{lead}aaa {'b ' * 10}{'x' * 60} end"
        second = f"{lead}{'z' * 120} end"
        self.assertLess(first[:MAX_TITLE_LENGTH], second[:MAX_TITLE_LENGTH])
        self.assertLess(
            words_within(second, MAX_TITLE_LENGTH), words_within(first, MAX_TITLE_LENGTH)
        )
        records = [titled(first), titled(second)]
        for order in (records, records[::-1]):
            former: Dict[str, str] = {}
            tree = findings_tests.aws_tree()
            added = stamp_findings(tree, "aws", order, mappings(), TODAY, LOG, former_names=former)
            with self.subTest(first=order is records):
                self.assertEqual(
                    added[0].name, f"{words_within(first, MAX_TITLE_LENGTH)} on bucket"
                )
                self.assertEqual(former, {added[0].id: f"{first[:MAX_TITLE_LENGTH]} on bucket"})


def finding_of_title(title: str, former: str = "") -> Finding:
    return Finding("f-1", (), title, catalog.HIGH, "", "", "", "", former_title=former)


class TestTheNameOfAFinding(unittest.TestCase):
    def names(self, resource: str, title: str = "S3.8", former: str = "") -> Tuple[str, str]:
        return finding_names(finding_of_title(title, former), resource, "node-1")

    def test_a_resource_within_the_bound_is_named_as_before(self) -> None:
        for length in (1, MAX_RESOURCE_NAME_IN_TITLE - 1, MAX_RESOURCE_NAME_IN_TITLE):
            resource = "r" * length
            with self.subTest(length=length):
                self.assertEqual(self.names(resource), (f"S3.8 on {resource}",) * 2)
        self.assertEqual(self.names("my bucket"), ("S3.8 on my bucket",) * 2)
        # A resource without a name: as it always was, to the character.
        self.assertEqual(self.names(""), ("S3.8 on ",) * 2)
        self.assertEqual(self.names("\x00"), ("S3.8 on ",) * 2)

    def test_a_longer_resource_name_ends_at_the_last_space_within_the_bound(self) -> None:
        for kept in range(1, len(HOST)):
            resource = long_resource(kept=kept)
            name, former = self.names(resource)
            with self.subTest(kept=kept):
                shown = words_within(resource, MAX_RESOURCE_NAME_IN_TITLE)
                self.assertEqual(name, f"S3.8 on {shown}")
                self.assertEqual(parts_in(HOST, name), [])
                self.assertEqual(former, f"S3.8 on {resource[:MAX_RESOURCE_NAME_IN_TITLE]}")
                self.assertEqual(former, f"S3.8 on {resource_cut_inside_a_word(resource)}")

    def test_the_resource_is_cleaned_before_it_is_cut(self) -> None:
        resource = "b\r\n" + "x" * 300
        self.assertEqual(self.names(resource), ("S3.8 on b", "S3.8 on b " + "x" * 98))

    def test_one_word_too_long_is_left_out_and_a_digest_of_the_node_tells_it_apart(self) -> None:
        resource = "x" * (MAX_RESOURCE_NAME_IN_TITLE + 1)
        name, former = self.names(resource)
        self.assertEqual(name, with_digest("S3.8", "node-1"))
        self.assertEqual(name, "S3.8 [35971be6]")
        self.assertEqual(former, f"S3.8 on {'x' * MAX_RESOURCE_NAME_IN_TITLE}")
        other, _ = finding_names(finding_of_title("S3.8"), resource, "node-2")
        self.assertNotEqual(other, name)

    def test_the_former_name_is_made_of_the_former_title(self) -> None:
        whole = long_title()
        finding = found(whole)
        name, former = finding_names(finding, "bucket", "node-1")
        self.assertEqual(name, f"{finding.title} on bucket")
        self.assertEqual(former, f"{whole[:MAX_TITLE_LENGTH]} on bucket")

    def test_the_former_name_ends_with_the_name_the_resource_had(self) -> None:
        # A resource renamed in place by the same run: the finding was pushed
        # under the name the resource had then, cut where it was then.
        finding = finding_of_title("S3.8")
        for before, ending in (
            ("queue of web01.corp", "queue of web01.corp"),
            ("b\r\n" + "x" * 300, "b " + "x" * 98),
            ("", ""),
        ):
            with self.subTest(before=before[:8]):
                self.assertEqual(
                    finding_names(finding, "queue of", "node-1", before),
                    ("S3.8 on queue of", f"S3.8 on {ending}"),
                )
        # A resource whose name did not change is named as it is.
        self.assertEqual(finding_names(finding, "queue", "node-1", None)[1], "S3.8 on queue")

    def test_a_finding_on_a_renamed_resource_states_the_name_it_was_pushed_under(self) -> None:
        former: Dict[str, str] = {}
        added = stamp_findings(
            findings_tests.aws_tree(),
            "aws",
            [aws_finding()],
            mappings(),
            TODAY,
            LOG,
            former_names=former,
            resources_before={"bucket": "bucket of web01.corp", "another": "unused"},
        )
        self.assertEqual(added[0].name, "S3.8 on bucket")
        self.assertEqual(former, {added[0].id: "S3.8 on bucket of web01.corp"})
        # Through the read, as a connector hands it what was stated so far.
        stated: Dict[str, str] = {}
        with_findings(
            "aws",
            findings_tests.aws_tree(),
            FakeFlags(**ON),
            LOG,
            lambda _: [aws_finding()],
            today=TODAY,
            state_former_names=stated.update,
            resources_before={"bucket": "bucket of web01.corp"},
        )
        self.assertEqual(stated, former)

    def test_a_control_failing_on_two_long_named_resources_gives_two_names(self) -> None:
        tree = [make_node("root", "AWS", 0, "AWS")]
        records: List[object] = []
        for number in range(2):
            tree.append(
                make_node(
                    f"b{number}",
                    f"{number}" + "x" * MAX_RESOURCE_NAME_IN_TITLE,
                    2,
                    "AWS",
                    parent_id="root",
                    resource_type="AWS-S3-Bucket",
                    extra_fields={"identifier": f"bucket-{number}"},
                )
            )
            records.append(
                aws_finding(Id=f"f-{number}", Resources=[{"Id": f"arn:aws:s3:::bucket-{number}"}])
            )
        former: Dict[str, str] = {}
        added = stamp_findings(tree, "aws", records, mappings(), TODAY, LOG, former_names=former)
        names = [node.name for node in added]
        self.assertEqual(len(set(names)), 2)
        self.assertEqual(qualify_duplicate_names([*tree, *added]), 0)
        self.assertEqual([node.name for node in added], names)
        self.assertEqual(sorted(former), sorted(node.id for node in added))


def stamped(
    records: List[object], tree: Optional[List[ResourceNode]] = None
) -> Tuple[List[ResourceNode], Dict[str, str]]:
    """A tree with its findings, and the former names the read states."""
    former: Dict[str, str] = {}
    nodes = with_findings(
        "aws",
        findings_tests.aws_tree() if tree is None else tree,
        FakeFlags(**ON),
        LOG,
        lambda _: records,
        today=TODAY,
        state_former_names=former.update,
    )
    return nodes, former


class TestWhatAReadStates(unittest.TestCase):
    def test_a_finding_named_within_its_bounds_states_no_former_name(self) -> None:
        nodes, former = stamped([aws_finding()])
        self.assertEqual((nodes[-1].name, former), ("S3.8 on bucket", {}))

    def test_a_finding_whose_name_changed_states_what_it_was_by_its_node(self) -> None:
        whole = long_title()
        nodes, former = stamped([titled(whole)])
        finding = nodes[-1]
        self.assertEqual(finding.name, f"{words_within(whole, MAX_TITLE_LENGTH)} on bucket")
        self.assertEqual(former, {finding.id: f"{whole[:MAX_TITLE_LENGTH]} on bucket"})
        # Nothing of it is on the node, which is pushed and kept as it is.
        self.assertNotIn(whole[:MAX_TITLE_LENGTH], str(finding.extra_fields))

    def test_the_node_s_id_is_not_made_of_its_name(self) -> None:
        short, _ = stamped([titled("Rotate keys")])
        long, _ = stamped([titled(long_title())])
        self.assertEqual(short[-1].id, long[-1].id)
        self.assertEqual(long[-1].parent_id, "bucket")

    def test_nothing_is_stated_with_the_flag_off_or_to_nobody(self) -> None:
        former: Dict[str, str] = {}
        tree = findings_tests.aws_tree()
        nodes = with_findings(
            "aws",
            tree,
            FakeFlags(),
            LOG,
            lambda _: [titled(long_title())],
            state_former_names=former.update,
        )
        self.assertEqual((nodes, former), (tree, {}))
        unstated = with_findings(
            "aws", findings_tests.aws_tree(), FakeFlags(**ON), LOG, lambda _: [titled(long_title())]
        )
        self.assertEqual(unstated[-1].resource_type, catalog.FINDING_TYPE)


class TestSeveralReadersOfOneTree(unittest.TestCase):
    def test_each_adds_its_former_names_to_the_others(self) -> None:
        stub = StubConnector()
        stub._state_more_former_names({"a": "A"})  # pyright: ignore[reportPrivateUsage]
        stub._state_more_former_names({})  # pyright: ignore[reportPrivateUsage]
        report = stub.read_report()
        stub._state_more_former_names({"b": "B"})  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(former_names_of(stub), {"a": "A", "b": "B"})
        # The report is replaced, never changed: one read before stays as it was.
        self.assertEqual(report.former_names, {"a": "A"})
        stub._state(untyped_resources=2)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(former_names_of(stub), {"a": "A", "b": "B"})
        self.assertEqual(stub.read_report().untyped_resources, 2)
        stub._state(former_names={})  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(former_names_of(stub), {})


def _private(name: str) -> Any:
    """A double of the findings tests, which that module keeps to itself."""
    return getattr(findings_tests, name)


Built = Tuple[SourceConnector, Callable[[], List[ResourceNode]]]


class TestEveryCloud(findings_tests.WithoutCloudSdks, ConfigSandbox):
    """Each cloud's connector states the former names of its findings, and
    states none at the start of a read."""

    def stated(self, build: Callable[[], Built]) -> None:
        connector, read = build()
        nodes = read()
        finding = nodes[-1]
        self.assertEqual(finding.resource_type, catalog.FINDING_TYPE)
        former = former_names_of(connector)
        self.assertEqual(list(former), [finding.id])
        self.assertNotEqual(parts_in(HOST, former[finding.id]), [])
        self.assertEqual(parts_in(HOST, finding.name), [])
        self.assertNotEqual(former[finding.id], finding.name)
        self.assertFalse(former[finding.id].endswith(" on as it was"))
        # A read that starts states none of the read before it.
        with self.assertLogs(level="WARNING"):
            unbuilt: Any = connector
            unbuilt.client = None
            self.assertEqual(connector.fetch_data(), [])
        self.assertEqual(former_names_of(connector), {})
        # A resource the same read renamed: its finding was under its old name.
        again, read_again = build()
        again._state_more_former_names(  # pyright: ignore[reportPrivateUsage]
            {str(finding.parent_id): "as it was"}
        )
        read_again()
        self.assertTrue(former_names_of(again)[finding.id].endswith(" on as it was"))

    def test_aws(self) -> None:
        def build() -> Built:
            connector = AWSConnector(MagicMock(), "us-east-2", flags=FakeFlags(**ON))
            hub = _private("_Hub")([{"Findings": [titled(long_title())]}])
            connector.security_findings_client = {"us-east-2": hub}
            bucket = {
                "TypeName": "AWS::S3::Bucket",
                "Identifier": BUCKET,
                "Properties": {"BucketName": BUCKET},
            }
            return connector, lambda: connector.resource_tree_from([bucket])

        self.stated(build)

    def test_azure(self) -> None:
        def answer(request: Any) -> Any:
            data: List[Dict[str, Any]] = [azure_row(title=long_title())]
            if "summarize" in request.query:
                data = [{"subscriptionId": "S1", "total": 3}]
            return SimpleNamespace(data=data, skip_token=None)

        def build() -> Built:
            graph = MagicMock()
            graph.resources.side_effect = answer
            connector = AzureConnector(graph, "s1", flags=FakeFlags(**ON))
            machine = {
                "id": AZURE_VM,
                "name": "vm1",
                "type": "Microsoft.Compute",
                "location": "westus",
            }
            return connector, lambda: connector.resource_tree_from([machine])

        self.stated(build)

    def test_gcp(self) -> None:
        def build() -> Built:
            connector = GCPConnector(MagicMock(), "p-1", flags=FakeFlags(**ON))
            connector.security_findings_client = _private("_Credentials")()
            http = _private("_Http")([findings_tests.page([gcp_finding(category=long_title())])])

            def read() -> List[ResourceNode]:
                with patch.object(readers, "create_session_with_retries", return_value=http):
                    return connector.resource_tree_from(
                        [{"name": GCP_BUCKET, "assetType": "storage.googleapis.com/Bucket"}]
                    )

            return connector, read

        self.stated(build)

    def test_oci(self) -> None:
        def build() -> Built:
            connector = OCIConnector(MagicMock(), "ocid1.tenancy.oc1..t", flags=FakeFlags(**ON))
            connector.security_findings_client = _private("_Guard")(
                [findings_tests.problems([oci_problem(detector_rule_id=long_title())])]
            )
            bucket = {"identifier": OCI_BUCKET, "display_name": "assets", "resource_type": "Bucket"}
            return connector, lambda: connector.resource_tree_from([bucket])

        self.stated(build)


class TestTheOwnerARenameLooksUnder(unittest.TestCase):
    def test_a_finding_is_looked_for_under_the_owner_of_findings(self) -> None:
        nodes, _ = stamped([aws_finding()])
        handed = under_their_owners(nodes)
        self.assertEqual([node.source for node in handed[:-1]], ["AWS"] * (len(nodes) - 1))
        self.assertEqual(handed[-1].source, OWNER)
        self.assertEqual(handed[-1].source, node_owner("AWS", catalog.FINDING_TYPE))
        # Copies: the tree that is pushed is as it was.
        self.assertEqual(nodes[-1].source, "AWS")
        self.assertIs(handed[0], nodes[0])
        self.assertEqual(dataclasses.replace(handed[-1], source="AWS"), nodes[-1])


def estate() -> Tuple[List[ResourceNode], Dict[str, str]]:
    """An account with two resources and their findings: one whose title, and
    one whose resource's name, an earlier release cut inside a value, and one
    named within its bounds. The tree as it is read now and the former names
    the read states."""
    tree = [
        make_node("aws-us-east-2", "AWS (us-east-2)", 0, "AWS", resource_type="AWSAccount"),
        make_node(
            "bucket",
            BUCKET,
            1,
            "AWS",
            parent_id="aws-us-east-2",
            resource_type="AWS-S3-Bucket",
            extra_fields={"identifier": BUCKET},
        ),
        make_node(
            "share",
            long_resource(ADDRESS, lead="share of "),
            1,
            "AWS",
            parent_id="aws-us-east-2",
            resource_type="AWS-S3-Bucket",
            extra_fields={"identifier": "share-bucket"},
        ),
    ]
    here, there = [{"Id": f"arn:aws:s3:::{BUCKET}"}], [{"Id": "arn:aws:s3:::share-bucket"}]
    records: List[object] = [
        titled(long_title(HOST), Id="f-host", Resources=here),
        titled(long_title(MAIL, lead="Tell "), Id="f-mail", Resources=here),
        titled("Block public access", Id="f-short", Resources=here),
        titled("Encrypt at rest", Id="f-share", Resources=there),
    ]
    return stamped(records, tree)


RENAMED = 3
VALUES = (HOST, MAIL, ADDRESS)


class TestRenamedInPlaceInEveryEnvironment(Deployment):
    """A finding pushed under a name cut inside a word is renamed by the next
    run where it stands: same ``_id``, what people added kept, nothing deleted
    although the run replaces the findings whole, and a run after that renames
    nothing."""

    def as_earlier(
        self, nodes: List[ResourceNode], former: Mapping[str, str]
    ) -> List[ResourceNode]:
        return [dataclasses.replace(n, name=former.get(n.id, n.name)) for n in nodes]

    def run_whole(
        self,
        flags: Optional[Mapping[str, bool]],
        nodes: List[ResourceNode],
        marks: Dict[str, str],
        days: int = 0,
        former: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, str]:
        """A run that read the findings whole, as the tree stage aligns it."""
        return self.run_once(
            flags,
            nodes,
            marks,
            days=days,
            source="AWS",
            replaced=(OWNER,),
            former_names=dict(former or {}),
        )

    def by_hand(self, priority: int) -> None:
        """A reference and a field people added in an environment."""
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

    def renamed_in_place(self, flags: Optional[Mapping[str, bool]], *priorities: int) -> None:
        self.deploy(*priorities)
        nodes, former = estate()
        self.assertEqual(len(former), RENAMED)
        marks = self.run_whole(flags, self.as_earlier(nodes, former), {})
        before = {priority: self.ids(priority) for priority in priorities}
        names_before = {priority: set(self.held(priority)) for priority in priorities}
        parents = {
            priority: {c["_id"]: c.get("parent") for c in self.servers[priority].components_in(WS)}
            for priority in priorities
        }
        for priority in priorities:
            self.assertEqual(len(before[priority]), len(nodes))
            self.by_hand(priority)
            self.servers[priority].batch_requests.clear()

        marks = self.run_whole(flags, nodes, marks, 1, former)
        self.assertEqual(marks, {})
        after_names: Dict[int, set[str]] = {}
        for priority in priorities:
            server = self.servers[priority]
            with self.subTest(environment=priority):
                self.assertEqual(self.ids(priority), before[priority])
                self.assertEqual(self.deletes(priority), [])
                self.assertEqual(len(renames_sent(server)), RENAMED)
                self.assertIn(f"r-hand-{priority}", server.references)
                for component in server.components_in(WS):
                    self.assertEqual(component["customFields"]["Owner_Note"], "kept by hand")
                # Each finding is still under its resource.
                self.assertEqual(
                    {c["_id"]: c.get("parent") for c in server.components_in(WS)},
                    parents[priority],
                )
                after_names[priority] = set(self.held(priority))
                self.assertEqual(len(names_before[priority] - after_names[priority]), RENAMED)
                held = text_held(server.components_in(WS))
                if priority == DEV and flags:
                    for value in VALUES:
                        self.assertEqual(parts_in(value, held), [])
                else:
                    self.assertLessEqual({n.name for n in nodes}, after_names[priority])
            server.batch_requests.clear()

        # A run after it: nothing is renamed, deleted or made.
        sent: Dict[int, Tuple[List[Tuple[str, str]], List[Dict[str, Any]]]] = {}
        for day in (2, 3):
            for priority in priorities:
                self.servers[priority].request_log.clear()
            marks = self.run_whole(flags, nodes, marks, day, former)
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

    def test_in_a_primary_that_holds_real_names(self) -> None:
        self.renamed_in_place(None, PROD)

    def test_in_a_masked_primary(self) -> None:
        self.renamed_in_place(MASKING_ON, DEV)

    def test_in_a_masked_secondary_beside_its_primary(self) -> None:
        self.renamed_in_place(MASKING_ON, PROD, DEV)

    def test_a_former_name_a_masked_environment_shows_as_the_name_leaves_no_mark(self) -> None:
        # The former name of the second finding ends in the space the cut fell
        # after, and another bucket is named as the address itself: masked, the
        # former name and the name are one text, so the masked environment has
        # nothing to rename. The primary renames; no mark is made of the old
        # name, which no environment holds a component under any more.
        address = "10.20.30.40"
        root = make_node("aws-us-east-2", "AWS", 0, "AWS", resource_type="AWSAccount")
        buckets = [
            make_node(
                key,
                name,
                1,
                "AWS",
                parent_id=root.id,
                resource_type="AWS-S3-Bucket",
                extra_fields={"identifier": key},
            )
            for key, name in (
                ("named-bucket", f" {address} "),
                ("long-bucket", f"{'a ' * 44}{address} tail of it"),
            )
        ]
        records: List[object] = [
            titled("Rotate keys", Id=f"f-{node.id}", Resources=[{"Id": f"arn:aws:s3:::{node.id}"}])
            for node in buckets
        ]
        nodes, stated = stamped(records, [root, *buckets])
        self.assertEqual(len(stated), 1)
        (was,) = stated.values()
        self.assertTrue(was.endswith(" "))
        self.deploy(PROD, DEV)
        marks = self.run_whole(MASKING_ON, self.as_earlier(nodes, stated), {})
        before = {priority: self.ids(priority) for priority in (PROD, DEV)}
        for priority in (PROD, DEV):
            self.servers[priority].batch_requests.clear()
        for day in (1, 2):
            marks = self.run_whole(MASKING_ON, nodes, marks, day, stated)
            self.assertEqual(marks, {})
            for priority in (PROD, DEV):
                self.assertEqual(self.ids(priority), before[priority])
                self.assertEqual(self.deletes(priority), [])
        self.assertEqual(len(renames_sent(self.servers[PROD])), 1)
        self.assertEqual(renames_sent(self.servers[DEV]), [])

    def test_an_earlier_release_left_a_part_of_a_value_in_a_masked_environment(self) -> None:
        # What the cut between words is for: the old name kept a part.
        self.deploy(DEV)
        nodes, former = estate()
        self.run_whole(MASKING_ON, self.as_earlier(nodes, former), {})
        held = text_held(self.servers[DEV].components_in(WS))
        self.assertNotEqual([part for value in VALUES for part in parts_in(value, held)], [])

    def test_without_the_former_names_the_findings_are_deleted_and_made_anew(self) -> None:
        self.deploy(PROD)
        nodes, former = estate()
        marks = self.run_whole(None, self.as_earlier(nodes, former), {})
        before = self.ids(PROD)
        self.run_whole(None, nodes, marks, 1)
        self.assertEqual(len(set(self.ids(PROD)) - set(before)), RENAMED)
        self.assertEqual(len(self.deletes(PROD)), RENAMED)

    def test_a_steady_estate_with_no_long_name_is_sent_no_rename(self) -> None:
        self.deploy(PROD)
        nodes, former = stamped([aws_finding()])
        self.assertEqual(former, {})
        marks = self.run_whole(None, nodes, {})
        self.servers[PROD].batch_requests.clear()
        self.run_whole(None, nodes, marks, 1, former)
        self.assertEqual((renames_sent(self.servers[PROD]), self.deletes(PROD)), ([], []))
