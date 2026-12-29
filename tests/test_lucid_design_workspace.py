"""The architects' C4 designs in Lucidchart and their Ardoq workspace (ADR 0065):
the conventions a shape follows, the workspace no other source shares, the
comparison of the designs with what runs, and the links from a design element to
what it designs."""

import contextlib
import dataclasses
import importlib
import io
import json
import logging
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from unittest.mock import MagicMock, patch

from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse, make_node
from test_connector_lucidchart import (
    BASE,
    DOC_A,
    FakeLucid,
    contents,
    document,
    line,
    page,
    shape,
    unpaced,
)
from test_diagrams import EXAMPLE_REPOSITORY
from test_manager import StubConnector, TreeStub, as_mock, bare_manager
from test_product_diagrams import inventory
from test_security_findings_alignment import Workspace
from test_unread_kinds import Memory

from ardoq_sync import lucid_design_attributes as design
from ardoq_sync.architecture import design_consistency as consistency
from ardoq_sync.architecture import diagrams
from ardoq_sync.architecture.ardoq_use_cases import SERVICENOW_PRODUCTS
from ardoq_sync.architecture.product_diagrams import (
    LUCID_PRODUCTS_FILE,
    render_product_diagrams,
    synthesize_product_catalog,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors import lucidchart_design
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import ReadReport
from ardoq_sync.connectors.lucidchart import SHAPE_TYPE, LucidchartConnector, node_id
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.feature_manifest import FLAG_NEEDS
from ardoq_sync.models import FOUND_GONE_FIELD, ResourceNode
from ardoq_sync.store.state_file import RESTORES_STATE_KEY
from ardoq_sync.sync import design_workspace, posture
from ardoq_sync.sync.aligner import WITHHELD_STATE_KEY, ModelAligner
from ardoq_sync.sync.ardoq_readiness import products_switched_on
from ardoq_sync.sync.client import ArdoqClient, node_owner, owner_of
from ardoq_sync.sync.design_workspace import ANY_KIND, DesignWorkspace, design_link_plans
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.link_sets import UnreadKinds, keep_unread
from ardoq_sync.sync.link_steps import LINK_STEPS_BY_NAME, reconcile_links
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.run_records import link_view
from ardoq_sync.sync.runtime_resources import RuntimeResourceIndex
from ardoq_sync.sync.servicenow_links import dog_tag_link_plans
from ardoq_sync.sync.tree_copy import TreeCopy
from ardoq_sync.sync.unread_kinds import NOT_READ_SINCE_FIELD, not_read_link_line
from ardoq_sync.utils.bounded_lists import more, without_more
from ardoq_sync.utils.exceptions import ConfigurationError, IntegrationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_LUCIDCHART,
    FF_FEATURE_ALIGNER_ORPHAN_DELETION,
    FF_FEATURE_ARDOQ_READINESS_AUDIT,
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
    FF_FEATURE_MODEL_ALIGNER,
)

ON = {FF_CONNECTOR_LUCIDCHART: True, FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: True}
LOG = logging.getLogger("tests.lucid_design_workspace")
ARM_ID = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/hub"


def labelled(line_id: str, start: str, end: str, text: str) -> Dict[str, Any]:
    drawn = line(line_id, start, end)
    drawn["textAreas"] = [{"label": "t0", "text": text}]
    return drawn


def read(shapes: List[Dict[str, Any]], lines: Sequence[Dict[str, Any]] = (), on: bool = True):
    fake = FakeLucid()
    fake.documents(document(DOC_A))
    fake.serve(DOC_A, contents(DOC_A, page("p1", shapes=shapes, lines=list(lines))))
    reader = unpaced(
        LucidchartConnector("secret-key", BASE, session=fake.session, design_workspace=on)
    )
    return {node.id: node for node in reader.fetch_resource_tree()}


def shape_node(nodes: Dict[str, ResourceNode], shape_id: str) -> ResourceNode:
    return nodes[node_id("shape", DOC_A, "p1", shape_id)]


class TestConventions(unittest.TestCase):
    def test_a_shape_at_a_c4_level_is_a_design_element_with_its_fields(self) -> None:
        nodes = read(
            [
                shape(
                    "s1",
                    "Payments API",
                    data={
                        "C4 Level": "Container",
                        "Dog-Tag": "APM00042",
                        "Design Kind": "API",
                        "Technology": "Java 21\non AKS",
                    },
                )
            ]
        )
        node = shape_node(nodes, "s1")
        self.assertEqual(node.resource_type, "LucidDesignContainer")
        self.assertEqual(node.c4_level, "Container")
        self.assertEqual(node.description, "Lucidchart shape")
        self.assertEqual(node.extra_fields["dog_tag_apm"], "APM00042")
        self.assertEqual(node.extra_fields[design.KIND_FIELD], "api")
        self.assertEqual(node.extra_fields[design.TECHNOLOGY_FIELD], "Java 21 on AKS")
        self.assertNotIn(design.ISSUES_FIELD, node.extra_fields)

    def test_the_network_and_integration_kinds_are_named(self) -> None:
        for kind in ("network", "subnet", "firewall", "private_link", "queue", "event_stream"):
            self.assertIn(kind, design.DESIGN_KINDS)
        fields, resource_type = lucidchart_design.design_fields(
            {"c4_level": "InfrastructureNode", "design-kind": "Load Balancer"},
            "InfrastructureNode",
        )
        self.assertEqual(fields, {design.KIND_FIELD: "load_balancer"})
        self.assertEqual(resource_type, "LucidDesignInfrastructureNode")

    def test_a_binding_names_one_resource_of_a_provider(self) -> None:
        nodes = read(
            [
                shape(
                    "s1",
                    "Hub network",
                    data={
                        "c4_level": "InfrastructureNode",
                        "design_kind": "network",
                        "provider": "Azure",
                        "resource_id": ARM_ID,
                    },
                )
            ]
        )
        fields = shape_node(nodes, "s1").extra_fields
        self.assertEqual(fields[design.BINDING_PROVIDER_FIELD], "azure")
        self.assertEqual(fields[design.BINDING_RESOURCE_FIELD], ARM_ID)

    def test_what_does_not_follow_the_conventions_is_named_and_never_guessed(self) -> None:
        cases = {
            "c4_level is not a C4 level": {"c4_level": "Level 2"},
            "c4_level is not set": {"design_kind": "api"},
            "design_kind is not one of the kinds the conventions name": {
                "c4_level": "Container",
                "design_kind": "blob",
            },
            "provider is not one of aws, azure, gcp, oci, vmware": {
                "c4_level": "Container",
                "provider": "alibaba",
                "resource_id": "x",
            },
            "provider is set without resource_id": {"c4_level": "Container", "provider": "aws"},
            "resource_id is too long": {
                "c4_level": "Container",
                "provider": "aws",
                "resource_id": "x" * 1000,
            },
            # Cut by the connector at its own bound, then stripped to under 1,000.
            "resource_id is too long ": {
                "c4_level": "Container",
                "provider": "aws",
                "resource_id": " " * 40 + "x" * 1200,
            },
        }
        for issue, data in cases.items():
            with self.subTest(issue=issue):
                node = shape_node(read([shape("s1", "A", data=data)]), "s1")
                self.assertEqual(node.extra_fields[design.ISSUES_FIELD], issue.strip())
                self.assertNotIn(design.BINDING_PROVIDER_FIELD, node.extra_fields)
                if "c4_level is" in issue:
                    self.assertEqual(node.resource_type, SHAPE_TYPE)

    def test_the_longest_resource_id_is_one_short_of_the_bound(self) -> None:
        longest = "x" * (lucidchart_design.MAX_RESOURCE_ID_LENGTH - 1)
        data = {"c4_level": "Container", "provider": "aws", "resource_id": longest}
        fields = shape_node(read([shape("s1", "A", data=data)]), "s1").extra_fields
        self.assertEqual(fields[design.BINDING_RESOURCE_FIELD], longest)
        self.assertNotIn(design.ISSUES_FIELD, fields)
        # Handed over at the bound, it may have been cut there, though it is
        # shorter once the spaces around it are stripped.
        cut = " " + "x" * (lucidchart_design.MAX_RESOURCE_ID_LENGTH - 1)
        fields, _ = lucidchart_design.design_fields(
            {"c4_level": "Container", "provider": "aws", "resource_id": cut}, "Container"
        )
        self.assertEqual(fields[design.ISSUES_FIELD], "resource_id is too long")
        self.assertNotIn(design.BINDING_RESOURCE_FIELD, fields)

    def test_an_architects_text_is_plain_text_that_reads_as_it_is_written(self) -> None:
        hostile = "<b>calls</b> &amp; \u202e=1+1\u2066"
        nodes = read(
            [
                shape("a", "Web", data={"c4_level": "Container", "technology": hostile}),
                shape("b", "API", data={"c4_level": "Container", "technology": "=1+1"}),
            ],
            [labelled("l1", "a", "b", hostile), labelled("l2", "b", "a", "<i>@SUM(A1)</i>")],
        )
        web, api = shape_node(nodes, "a").extra_fields, shape_node(nodes, "b").extra_fields
        self.assertEqual(web[design.TECHNOLOGY_FIELD], "calls & =1+1")
        self.assertEqual(web[design.RELATIONSHIPS_FIELD], "to API: calls & =1+1")
        # A field never starts as a formula in a spreadsheet it is exported to;
        # only the start of a cell is read as one, so a label inside is as written.
        self.assertEqual(api[design.TECHNOLOGY_FIELD], "'=1+1")
        self.assertEqual(api[design.RELATIONSHIPS_FIELD], "to Web: @SUM(A1)")
        for field in (web, api):
            self.assertFalse(
                field[design.RELATIONSHIPS_FIELD].startswith(("=", "+", "-", "@", "'"))
            )
        self.assertEqual(lucidchart_design.relationships_text([("=A1", "x")]), "to =A1: x")

    def test_a_technology_is_kept_whole_with_its_apostrophe_or_named_as_too_long(self) -> None:
        bound = lucidchart_design.MAX_TECHNOLOGY_LENGTH
        longest = "=" + "x" * (bound - 2)
        data = {"c4_level": "Container", "technology": longest}
        kept = shape_node(read([shape("s1", "A", data=data)]), "s1").extra_fields
        self.assertEqual(kept[design.TECHNOLOGY_FIELD], "'" + longest)
        self.assertNotIn(design.ISSUES_FIELD, kept)
        # One character more with its apostrophe, or a value the connector may
        # have cut, and none of it is written: masking finds a host or an ID
        # only whole.
        for technology in (longest + "x", "Java on " + "db.example.com " * 80):
            with self.subTest(length=len(technology)):
                data = {"c4_level": "Container", "technology": technology}
                fields = shape_node(read([shape("s1", "A", data=data)]), "s1").extra_fields
                self.assertNotIn(design.TECHNOLOGY_FIELD, fields)
                self.assertEqual(fields[design.ISSUES_FIELD], "technology is too long")

    def test_a_shape_without_any_design_key_stays_a_drawing(self) -> None:
        node = shape_node(read([shape("s1", "A note", data={"owner": "team"})]), "s1")
        self.assertEqual(node.resource_type, SHAPE_TYPE)
        self.assertFalse(set(node.extra_fields) & set(design.DESIGN_ATTRIBUTES))

    def test_the_lines_that_leave_a_shape_are_kept_with_their_labels(self) -> None:
        level = {"c4_level": "Container"}
        nodes = read(
            [shape("a", "Web", data=level), shape("b", "API", data=level), shape("c", "DB")],
            [
                labelled("l1", "a", "b", "Calls <b>JSON/HTTPS</b>\x07"),
                line("l2", "a", "c"),
                line("l3", "a", None),
            ],
        )
        self.assertEqual(
            shape_node(nodes, "a").extra_fields[design.RELATIONSHIPS_FIELD],
            "to API: Calls JSON/HTTPS; to DB",
        )
        self.assertNotIn(design.RELATIONSHIPS_FIELD, shape_node(nodes, "b").extra_fields)
        self.assertEqual(len(shape_node(nodes, "a").connections), 2)

    def test_a_long_list_of_lines_keeps_whole_entries_and_counts_the_rest(self) -> None:
        lines = [(f"host{n}.corp.example.com", "x" * 200) for n in range(9)]
        text = lucidchart_design.relationships_text(lines)
        self.assertLessEqual(len(text), lucidchart_design.MAX_RELATIONSHIPS_LENGTH)
        listed, count = without_more(text)
        entries = listed.split("; ")
        self.assertEqual(count, " " + more(len(lines) - len(entries)))
        self.assertEqual(entries, [f"to {host}: {label}" for host, label in lines[: len(entries)]])

    def test_a_long_label_is_cut_between_two_words(self) -> None:
        words = " ".join(f"db{n}.corp.example.com" for n in range(20))
        label = lucidchart_design.line_label({"textAreas": [{"text": words}]})
        self.assertLessEqual(len(label), lucidchart_design.MAX_LABEL_LENGTH)
        self.assertTrue(words.startswith(label + " "))
        self.assertEqual(lucidchart_design.line_label({"textAreas": [{"text": "x" * 300}]}), "")

    def test_a_line_text_past_the_raw_bound_is_read_up_to_a_space_before_it(self) -> None:
        # Markup that strips to nothing, then a host across the bound: a cut
        # inside the host would leave a part of it that masking cannot find.
        bound = lucidchart_design.MAX_RAW_LENGTH
        markup = "<i>" * ((bound - 8) // 3)
        self.assertEqual(len(markup), bound - 8)
        text = f"{markup} web01.corp.example.com and more"
        label = lucidchart_design.line_label({"textAreas": [{"text": text}]})
        self.assertEqual(label, "")
        # Within the bound, the host is read whole.
        shorter = text[27:]
        self.assertLessEqual(len(shorter), bound)
        whole = lucidchart_design.line_label({"textAreas": [{"text": shorter}]})
        self.assertEqual(whole, "web01.corp.example.com and more")

    def test_a_malformed_line_text_is_no_label(self) -> None:
        self.assertEqual(lucidchart_design.line_label({"textAreas": "x"}), "")
        self.assertEqual(lucidchart_design.line_label({"textAreas": [1, {"text": 2}]}), "")

    def test_with_the_flag_off_the_tree_is_what_it_was(self) -> None:
        data = {"c4_level": "Container", "design_kind": "api", "provider": "aws"}
        shapes = [shape("a", "Web", data=data), shape("b", "API", data=data)]
        nodes = read(shapes, [labelled("l1", "a", "b", "Calls")], on=False)
        node = shape_node(nodes, "a")
        self.assertEqual(node.resource_type, SHAPE_TYPE)
        self.assertEqual(node.c4_level, "Container")
        self.assertFalse(set(node.extra_fields) & set(design.DESIGN_ATTRIBUTES))
        fake = FakeLucid()
        fake.documents(document(DOC_A))
        fake.serve(
            DOC_A, contents(DOC_A, page("p1", shapes=shapes, lines=[labelled("l", "a", "b", "C")]))
        )
        reader = unpaced(LucidchartConnector("secret-key", BASE, session=fake.session))
        reader.fetch_data()
        kept = reader._last_pages
        assert kept is not None
        self.assertEqual(kept[DOC_A][0]["lines"], [{"id": "l", "from": "a", "to": "b"}])


class TestItsOwnWorkspace(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.LUCIDCHART_API_KEY = "secret-key"
        Config.LUCIDCHART_BASE_URL = BASE
        Config.LUCIDCHART_ARDOQ_WORKSPACE_ID = "ws-design"
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        Config.AZURE_ARDOQ_WORKSPACE_ID = "ws-azure"

    def created(self) -> Optional[Any]:
        return LucidchartConnector.create(FakeFlags(**ON), session=MagicMock())

    def test_a_workspace_of_its_own_is_accepted(self) -> None:
        created = self.created()
        assert isinstance(created, LucidchartConnector)
        self.assertTrue(created._design)
        self.assertIsNone(lucidchart_design.isolation_problem(Config.current()))

    def test_the_default_workspace_is_refused_and_the_run_stops(self) -> None:
        Config.LUCIDCHART_ARDOQ_WORKSPACE_ID = None
        with self.assertRaises(ConfigurationError) as refused:
            self.created()
        self.assertIn("LUCIDCHART_ARDOQ_WORKSPACE_ID is not set", str(refused.exception))

    def test_another_sources_workspace_is_refused_without_naming_an_id(self) -> None:
        for setting in ("ARDOQ_WORKSPACE_ID", "AZURE_ARDOQ_WORKSPACE_ID"):
            with self.subTest(setting=setting):
                Config.LUCIDCHART_ARDOQ_WORKSPACE_ID = getattr(Config, setting)
                with self.assertRaises(ConfigurationError) as refused:
                    self.created()
                self.assertIn(f"the workspace {setting} names", str(refused.exception))
                self.assertNotIn("ws-", str(refused.exception))

    def test_a_route_that_sends_both_to_one_workspace_is_refused(self) -> None:
        Config.ARDOQ_WORKSPACE_ROUTES = {2: {"ws-design": "ws-shared", "ws-azure": "ws-shared"}}
        with self.assertRaises(ConfigurationError) as refused:
            self.created()
        self.assertIn("in Ardoq environment 2", str(refused.exception))
        Config.ARDOQ_WORKSPACE_ROUTES = {2: {"ws-design": "ws-design-qa", "ws-azure": "ws-qa"}}
        self.assertIsNotNone(self.created())

    def test_with_the_flag_off_a_shared_workspace_is_as_before(self) -> None:
        Config.LUCIDCHART_ARDOQ_WORKSPACE_ID = None
        created = LucidchartConnector.create(
            FakeFlags(**{FF_CONNECTOR_LUCIDCHART: True}), session=MagicMock()
        )
        assert isinstance(created, LucidchartConnector)
        self.assertFalse(created._design)
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-default")


def element(
    node: str, name: str, level: str = "Container", connections: Sequence[str] = (), **fields: Any
) -> ResourceNode:
    return make_node(
        node,
        name,
        2,
        "Lucidchart",
        resource_type=design.DESIGN_RESOURCE_TYPES[level],
        c4_level=level,
        extra_fields=dict(fields),
        connections=list(connections),
    )


def estate(missing: Sequence[str] = (), **counts: int) -> consistency.RunningEstate:
    return consistency.RunningEstate(counts=dict(counts), missing=tuple(missing))


def kinds(comparison: consistency.Comparison) -> List[Any]:
    return [(f.kind, f.subject, f.counterpart) for f in comparison.findings]


class TestComparison(unittest.TestCase):
    def test_the_three_kinds_of_difference(self) -> None:
        nodes = [
            element("a", "Web", dog_tag_apm="APM00001", connections=["b", "c"]),
            element("b", "API", dog_tag_apm="APM00002"),
            element("c", "Ledger", dog_tag_apm="APM00003"),
            element("d", "Planned", dog_tag_apm="APM00009"),
        ]
        running = estate(APM00001=3, APM00002=1, APM00003=2, APM00004=5)
        running.names["APM00004"] = "Legacy billing"
        running.relationships = {("APM00002", "APM00003"), ("APM00001", "APM00002")}
        comparison = consistency.compare(nodes, running)
        self.assertEqual(
            kinds(comparison),
            [
                (design.DESIGNED_NOT_RUNNING, "APM00009", "Planned"),
                (design.RUNNING_NOT_DESIGNED, "APM00004", "Legacy billing"),
                (design.RELATIONSHIP_NOT_RUNNING, "APM00001", "APM00003"),
                (design.RELATIONSHIP_NOT_DESIGNED, "APM00002", "APM00003"),
            ],
        )
        self.assertEqual(comparison.statuses["a"], (design.RUNNING, 3))
        self.assertEqual(comparison.statuses["d"], (design.NOT_RUNNING, 0))
        self.assertTrue(comparison.whole)

    def test_a_relationship_is_compared_without_its_direction(self) -> None:
        nodes = [
            element("a", "Web", dog_tag_apm="APM00001"),
            element("b", "API", dog_tag_apm="APM00002", connections=["a"]),
        ]
        running = estate(APM00001=1, APM00002=1)
        running.relationships = {consistency.pair("APM00001", "APM00002")}
        self.assertEqual(consistency.compare(nodes, running).findings, [])

    def test_a_relationship_to_what_is_not_both_designed_and_running_is_not_listed(self) -> None:
        nodes = [
            element("a", "Web", dog_tag_apm="APM00001", connections=["b"]),
            element("b", "Planned", dog_tag_apm="APM00002"),
        ]
        running = estate(APM00001=1, APM00003=1)
        running.relationships = {("APM00001", "APM00003")}
        found = {f.kind for f in consistency.compare(nodes, running).findings}
        self.assertEqual(found, {design.DESIGNED_NOT_RUNNING, design.RUNNING_NOT_DESIGNED})

    def test_nothing_is_called_not_running_while_a_running_source_is_missing(self) -> None:
        nodes = [
            element("a", "Web", dog_tag_apm="APM00001", connections=["b"]),
            element("b", "API", dog_tag_apm="APM00002"),
            element("c", "Planned", dog_tag_apm="APM00009"),
        ]
        comparison = consistency.compare(nodes, estate(["Azure"], APM00001=1, APM00002=1))
        self.assertEqual(comparison.findings, [])
        self.assertEqual(comparison.statuses["c"], (design.NOT_OBSERVABLE, 0))
        self.assertFalse(comparison.whole)
        self.assertIn("not read this run: Azure", comparison.summary())
        root = consistency.finding_nodes(comparison)[0]
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART)

    def test_a_kind_a_running_source_could_not_list_is_said_not_read(self) -> None:
        nodes = [
            element("a", "Web", dog_tag_apm="APM00001", connections=["b"]),
            element("b", "API", dog_tag_apm="APM00002"),
        ]
        running = estate(APM00001=1)
        running.unread = {"AWS": ("AWS::EC2::Subnet", "AWS::EC2::VPC")}
        comparison = consistency.compare(nodes, running)
        self.assertFalse(comparison.whole)
        self.assertEqual(comparison.findings, [])
        self.assertEqual(comparison.statuses["a"], (design.RUNNING, 1))
        self.assertEqual(comparison.statuses["b"], (design.NOT_OBSERVABLE, 0))
        self.assertIn(
            "AWS kinds not read this run: AWS::EC2::Subnet, AWS::EC2::VPC", comparison.summary()
        )
        root = consistency.finding_nodes(comparison)[0]
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART)

    def test_a_bound_element_is_judged_by_the_drift_engines_status(self) -> None:
        bound = {design.BINDING_PROVIDER_FIELD: "azure", design.BINDING_RESOURCE_FIELD: ARM_ID}
        nodes = [element(n, n, "InfrastructureNode", **bound) for n in ("a", "b", "c", "d")]
        comparison = consistency.compare(
            nodes,
            estate(),
            {"a": posture.IN_SYNC, "b": posture.PHANTOM, "c": posture.NOT_OBSERVABLE},
        )
        self.assertEqual(comparison.statuses["a"], (design.RUNNING, 1))
        self.assertEqual(comparison.statuses["b"], (design.NOT_RUNNING, 0))
        self.assertEqual(comparison.statuses["c"], (design.NOT_OBSERVABLE, 0))
        self.assertEqual(comparison.statuses["d"], (design.NOT_OBSERVABLE, 0))
        self.assertEqual(kinds(comparison), [(design.DESIGNED_NOT_RUNNING, "b", ARM_ID)])
        self.assertEqual(consistency.DRIFT_PHANTOM, posture.PHANTOM)
        self.assertEqual(consistency.DRIFT_NOT_OBSERVABLE, posture.NOT_OBSERVABLE)

    def test_a_name_or_an_id_is_written_whole_and_a_list_of_names_counts_the_rest(
        self,
    ) -> None:
        long_id = ARM_ID + "/" + "x" * 300
        long_name = "Payments " + "gateway " * 30
        bound = {design.BINDING_PROVIDER_FIELD: "azure", design.BINDING_RESOURCE_FIELD: long_id}
        nodes = [
            element("b", long_name.strip(), "InfrastructureNode", **bound),
            *(element(f"p{n}", f"Planned {n}", dog_tag_apm="APM00009") for n in range(5)),
        ]
        running = estate(APM00004=1)
        running.names["APM00004"] = long_name.strip()
        comparison = consistency.compare(nodes, running, {"b": posture.PHANTOM})
        self.assertEqual(
            kinds(comparison),
            [
                (design.DESIGNED_NOT_RUNNING, long_name.strip(), long_id),
                (
                    design.DESIGNED_NOT_RUNNING,
                    "APM00009",
                    f"Planned 0, Planned 1, Planned 2 {more(2)}",
                ),
                (design.RUNNING_NOT_DESIGNED, "APM00004", long_name.strip()),
            ],
        )
        names = [node.name for node in consistency.finding_nodes(comparison)[1:]]
        # A name too long for a record's name is cut between two of its words.
        head = f"{design.DESIGNED_NOT_RUNNING}: "
        self.assertTrue(names[0].startswith(head + "Payments gateway"), names[0])
        self.assertLessEqual(len(names[0]), consistency.MAX_NAME)
        self.assertTrue((long_name.strip() + " ").startswith(names[0][len(head) :] + " "))
        self.assertEqual(names[1], f"{design.DESIGNED_NOT_RUNNING}: APM00009")
        unspaced = [element("u", "x" * 300, "InfrastructureNode", **bound)]
        lone = consistency.compare(unspaced, estate(), {"u": posture.PHANTOM})
        self.assertEqual(consistency.finding_nodes(lone)[1].name, design.DESIGNED_NOT_RUNNING)

    def test_the_kinds_not_read_are_named_whole_with_a_count_of_the_rest(self) -> None:
        running = estate(APM00001=1)
        running.unread = {"AWS": tuple(f"AWS::EC2::Kind{n}" for n in range(5))}
        self.assertIn(
            f"AWS kinds not read this run: AWS::EC2::Kind0, AWS::EC2::Kind1, AWS::EC2::Kind2 "
            f"{more(2)}",
            consistency.compare([], running).summary(),
        )

    def test_an_element_that_names_nothing_says_so(self) -> None:
        comparison = consistency.compare([element("a", "Web")], estate())
        self.assertEqual(comparison.statuses["a"], (design.NO_KEY, 0))

    def test_shapes_that_are_no_design_element_take_no_part(self) -> None:
        drawing = make_node(
            "s",
            "Note",
            2,
            "Lucidchart",
            resource_type=SHAPE_TYPE,
            extra_fields={"dog_tag_apm": "APM00001"},
        )
        comparison = consistency.compare([drawing], estate(APM00001=1))
        self.assertEqual(comparison.statuses, {})
        self.assertEqual(kinds(comparison), [(design.RUNNING_NOT_DESIGNED, "APM00001", "")])

    def test_the_differences_listed_are_bounded_and_all_are_counted(self) -> None:
        counts = {f"APM{n:05d}": 1 for n in range(consistency.MAX_FINDINGS_PER_KIND + 7)}
        comparison = consistency.compare([], consistency.RunningEstate(counts=counts))
        self.assertEqual(len(comparison.findings), consistency.MAX_FINDINGS_PER_KIND)
        self.assertEqual(comparison.totals[design.RUNNING_NOT_DESIGNED], len(counts))
        self.assertIn("507 running, not designed", comparison.summary())

    def test_a_design_read_that_may_be_partial_proves_only_what_it_holds(self) -> None:
        bound = {design.BINDING_PROVIDER_FIELD: "azure", design.BINDING_RESOURCE_FIELD: "/gone"}
        nodes = [
            element("a", "Web", dog_tag_apm="APM00001", connections=["b"]),
            element("b", "API", dog_tag_apm="APM00002"),
            element("p", "Planned", dog_tag_apm="APM00003"),
            element("g", "Gone network", **bound),
        ]
        running = estate(APM00001=1, APM00002=1, APM00004=2, APM00005=1)
        running.relationships.add(consistency.pair("APM00001", "APM00004"))
        running.relationships.add(consistency.pair("APM00004", "APM00005"))
        partial = consistency.compare(nodes, running, {"g": posture.PHANTOM}, design_whole=False)
        self.assertFalse(partial.whole)
        self.assertEqual(
            kinds(partial),
            [
                (design.DESIGNED_NOT_RUNNING, "Gone network", "/gone"),
                (design.DESIGNED_NOT_RUNNING, "APM00003", "Planned"),
                (design.RELATIONSHIP_NOT_RUNNING, "APM00001", "APM00002"),
            ],
        )
        self.assertIn(consistency.DESIGN_HELD_BACK, partial.summary())
        self.assertEqual(partial.statuses["a"], (design.RUNNING, 1))
        self.assertEqual(partial.statuses["p"], (design.NOT_RUNNING, 0))
        root = consistency.finding_nodes(partial)[0]
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART)
        whole = consistency.compare(nodes, running, {"g": posture.PHANTOM})
        self.assertIn((design.RUNNING_NOT_DESIGNED, "APM00004", ""), kinds(whole))
        self.assertIn((design.RUNNING_NOT_DESIGNED, "APM00005", ""), kinds(whole))
        self.assertNotIn(consistency.DESIGN_HELD_BACK, whole.summary())

    def test_one_difference_found_twice_is_one_record_and_counted_once(self) -> None:
        bound = {design.BINDING_PROVIDER_FIELD: "azure", design.BINDING_RESOURCE_FIELD: "/gone"}
        # One element drawn on two pages of a C4 design: the same name and binding.
        nodes = [element("p1", "Hub network", **bound), element("p2", "Hub network", **bound)]
        comparison = consistency.compare(
            nodes, estate(), {"p1": posture.PHANTOM, "p2": posture.PHANTOM}
        )
        self.assertEqual(comparison.totals, {design.DESIGNED_NOT_RUNNING: 1})
        records = consistency.finding_nodes(comparison)
        self.assertEqual(len(records), 2)
        self.assertEqual(
            records[0].extra_fields[design.TOTAL_FIELDS[design.DESIGNED_NOT_RUNNING]], 1
        )

    def test_the_provider_of_a_binding_is_part_of_what_a_difference_is(self) -> None:
        nodes = [
            element(
                node,
                "Hub network",
                **{design.BINDING_PROVIDER_FIELD: provider, design.BINDING_RESOURCE_FIELD: "hub"},
            )
            for node, provider in (("a", "aws"), ("o", "oci"))
        ]
        comparison = consistency.compare(
            nodes, estate(), {"a": posture.PHANTOM, "o": posture.PHANTOM}
        )
        self.assertEqual(comparison.totals, {design.DESIGNED_NOT_RUNNING: 2})
        _, first, second = consistency.finding_nodes(comparison)
        self.assertNotEqual(first.id, second.id)
        self.assertNotEqual(
            first.extra_fields[design.FINDING_DETAIL_FIELD],
            second.extra_fields[design.FINDING_DETAIL_FIELD],
        )

    def test_a_key_whose_every_element_is_bound_and_running_is_not_called_not_running(
        self,
    ) -> None:
        bound = {design.BINDING_PROVIDER_FIELD: "azure", design.BINDING_RESOURCE_FIELD: ARM_ID}
        nodes = [
            element("n", "Hub network", dog_tag_apm="APM00001", connections=["m"], **bound),
            element("m", "Spoke", dog_tag_apm="APM00002"),
        ]
        comparison = consistency.compare(nodes, estate(APM00002=1), {"n": posture.IN_SYNC})
        self.assertEqual(comparison.statuses["n"], (design.RUNNING, 1))
        # No running record carries APM00001, but the one element that names it
        # runs. Its line is no difference either: no running record carries the
        # key, so no running connection could have joined it to anything.
        self.assertEqual(kinds(comparison), [])
        # A second element of the key that is bound to nothing is not accounted for.
        nodes.append(element("x", "Planned part", dog_tag_apm="APM00001"))
        again = consistency.compare(nodes, estate(APM00002=1), {"n": posture.IN_SYNC})
        self.assertIn(
            (design.DESIGNED_NOT_RUNNING, "APM00001", "Hub network, Planned part"), kinds(again)
        )

    def test_the_differences_are_records_with_stable_ids_and_the_key(self) -> None:
        nodes = [element("d", "Planned", dog_tag_trmp="TRMP00009")]
        first = consistency.finding_nodes(consistency.compare(nodes, estate(APM00004=1)))
        again = consistency.finding_nodes(consistency.compare(nodes, estate(APM00004=1)))
        self.assertEqual([n.id for n in first], [n.id for n in again])
        root, designed, running = first
        self.assertEqual((root.depth, root.resource_type), (0, design.CONSISTENCY_TYPE))
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_WHOLE)
        self.assertEqual(designed.parent_id, root.id)
        self.assertEqual(designed.resource_type, design.FINDING_TYPE)
        self.assertEqual(designed.name, "Designed, not running: TRMP00009")
        self.assertEqual(designed.extra_fields["dog_tag_trmp"], "TRMP00009")
        self.assertEqual(running.extra_fields["dog_tag_apm"], "APM00004")
        self.assertEqual(
            running.extra_fields[design.FINDING_KIND_FIELD], design.RUNNING_NOT_DESIGNED
        )
        self.assertEqual(len({n.id for n in first}), 3)


class FakeConnector(StubConnector):
    def __init__(self, source_name: str, workspace: str, design_workspace: bool = False) -> None:
        super().__init__(source_name, workspace=workspace)
        # What the Lucidchart connector was built to read, and what it left out.
        self.design_workspace = design_workspace
        self.design_kits_skipped = 0


class FakeRun:
    """A run whose flags can change under it; the stage is to read none of them."""

    def __init__(self, settings: Optional[EngineSettings] = None, on: bool = True) -> None:
        self.flags = FakeFlags(**ON) if on else FakeFlags()
        self.settings = settings or EngineSettings()
        self.log = LOG


def connectors(on: bool = True, **workspaces: str) -> List[Any]:
    """Connectors by source; the Lucidchart one built to read designs when ``on``."""
    return [
        FakeConnector(source, workspace, design_workspace=on and source == "Lucidchart")
        for source, workspace in workspaces.items()
    ]


def stage(on: bool = True, settings: Optional[EngineSettings] = None, **workspaces: str):
    made = DesignWorkspace(FakeRun(settings, on))
    workspaces = workspaces or {
        "Lucidchart": "ws-design",
        "Azure": "ws-azure",
        "ServiceNow": "ws-snow",
    }
    made.start_run(connectors(on, **workspaces))
    return made


class DesignStub(TreeStub):
    """A Lucidchart connector that was built to read designs."""

    design_workspace = True
    design_kits_skipped = 0


VIRTUAL_MACHINE = "Microsoft.Compute/virtualMachines"


def azure_tree() -> List[ResourceNode]:
    return [
        make_node("sub", "Subscription", 0, "Azure", resource_type="AzureSubscription"),
        make_node(
            "vnet",
            "hub",
            2,
            "Azure",
            parent_id="sub",
            resource_type="Microsoft.Network/virtualNetworks",
            extra_fields={"azure_id": ARM_ID, "dog_tag_apm": "APM00001"},
            connections=["vm"],
        ),
        make_node(
            "vm",
            "api-vm",
            2,
            "Azure",
            parent_id="sub",
            resource_type="Microsoft.Compute/virtualMachines",
            extra_fields={"azure_id": "/subscriptions/s1/vm", "dog_tag_apm": "APM00002"},
        ),
    ]


def servicenow_tree() -> List[ResourceNode]:
    return [
        make_node(
            "app1",
            "Web shop",
            2,
            "ServiceNow",
            resource_type="BusinessApplication",
            extra_fields={"dog_tag_apm": "APM00001"},
        ),
        make_node(
            "app4",
            "Legacy billing",
            2,
            "ServiceNow",
            resource_type="BusinessApplication",
            extra_fields={"dog_tag_apm": "APM00004"},
        ),
    ]


def design_tree() -> List[ResourceNode]:
    return [
        make_node("doc", "Designs", 0, "Lucidchart", resource_type="LucidchartDocument"),
        element("a", "Web", dog_tag_apm="APM00001", connections=["b"]),
        element("b", "API", dog_tag_apm="APM00002"),
        element(
            "n",
            "Hub network",
            "InfrastructureNode",
            **{
                design.BINDING_PROVIDER_FIELD: "azure",
                design.BINDING_RESOURCE_FIELD: ARM_ID.upper(),
            },
        ),
        element(
            "g",
            "Gone network",
            "InfrastructureNode",
            **{design.BINDING_PROVIDER_FIELD: "azure", design.BINDING_RESOURCE_FIELD: "/gone"},
        ),
    ]


class TestTheRunStage(unittest.TestCase):
    def pushed(self) -> Dict[str, List[ResourceNode]]:
        return {
            "Azure": [link_view(n) for n in azure_tree()],
            "ServiceNow": [link_view(n) for n in servicenow_tree()],
        }

    def test_the_design_tree_is_compared_stamped_and_given_its_differences(self) -> None:
        made = stage()
        made.observe("Azure", azure_tree())
        made.observe("ServiceNow", servicenow_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, self.pushed())
        by_id = {node.id: node for node in nodes}
        self.assertEqual(by_id["a"].extra_fields[design.RUNNING_STATUS_FIELD], design.RUNNING)
        self.assertEqual(by_id["a"].extra_fields[design.RUNNING_COUNT_FIELD], 2)
        self.assertEqual(by_id["n"].extra_fields[design.RUNNING_STATUS_FIELD], design.RUNNING)
        self.assertEqual(by_id["g"].extra_fields[design.RUNNING_STATUS_FIELD], design.NOT_RUNNING)
        self.assertNotIn(design.RUNNING_STATUS_FIELD, by_id["doc"].extra_fields)
        findings = [n for n in nodes if n.resource_type == design.FINDING_TYPE]
        self.assertEqual(
            sorted(n.name for n in findings),
            ["Designed, not running: Gone network", "Running, not designed: APM00004"],
        )
        running = next(n for n in findings if "APM00004" in n.name)
        self.assertEqual(running.extra_fields[design.FINDING_COUNTERPART_FIELD], "Legacy billing")
        root = by_id[design.CONSISTENCY_NODE_ID]
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_WHOLE)

    def test_a_running_source_that_was_not_read_makes_the_comparison_partial(self) -> None:
        made = stage()
        made.observe("ServiceNow", servicenow_tree())
        nodes = [element("x", "Planned", dog_tag_apm="APM00777")]
        made.stamp("Lucidchart", nodes, {})
        self.assertEqual(nodes[0].extra_fields[design.RUNNING_STATUS_FIELD], design.NOT_OBSERVABLE)
        root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART)
        self.assertIn("not read this run: Azure", root.extra_fields[design.FINDING_DETAIL_FIELD])
        self.assertFalse(
            [
                n
                for n in nodes
                if n.extra_fields.get(design.FINDING_KIND_FIELD) == design.DESIGNED_NOT_RUNNING
            ]
        )

    def test_a_read_that_named_no_kind_it_holds_is_compared_in_part(self) -> None:
        # Something of no type was read and no kind is stated, as when the read
        # named no type at all and the last Bronze copy is lost.
        made = stage()
        made.observe("Azure", [], (), held_since="2026-12-02")
        made.observe("ServiceNow", servicenow_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, {"ServiceNow": [link_view(n) for n in servicenow_tree()]})
        root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART)
        self.assertIn(
            f"Azure kinds not read this run: {ANY_KIND}",
            root.extra_fields[design.FINDING_DETAIL_FIELD],
        )
        self.assertEqual(
            made._unread_of(["Azure"]).line_for(("Azure", None, "api-vm")),
            not_read_link_line("2026-12-02"),
        )

    def test_what_a_source_kept_of_a_kind_it_could_not_list_is_not_taken_as_running(
        self,
    ) -> None:
        made = stage()
        azure = azure_tree()
        # The machines were not listed: the one in the tree is the last read,
        # carried forward, and the other a record kept of one found gone.
        azure[2].extra_fields[NOT_READ_SINCE_FIELD] = "2026-12-01"
        azure.append(
            make_node(
                "old",
                "old-vm",
                2,
                "Azure",
                parent_id="sub",
                resource_type=VIRTUAL_MACHINE,
                extra_fields={"dog_tag_apm": "APM00010", FOUND_GONE_FIELD: "2026-12-10"},
            )
        )
        made.observe("Azure", azure, {VIRTUAL_MACHINE})
        made.observe("ServiceNow", servicenow_tree())
        machine = {
            design.BINDING_PROVIDER_FIELD: "azure",
            design.BINDING_RESOURCE_FIELD: "/subscriptions/s1/vm",
        }
        nodes = [*design_tree(), element("v", "API machine", "InfrastructureNode", **machine)]
        pushed = {
            "Azure": [link_view(n) for n in azure],
            "ServiceNow": [link_view(n) for n in servicenow_tree()],
        }
        made.stamp("Lucidchart", nodes, pushed)
        status = {n.id: n.extra_fields.get(design.RUNNING_STATUS_FIELD) for n in nodes}
        # Read this run: the network, by its key and by its binding.
        self.assertEqual(status["a"], design.RUNNING)
        self.assertEqual(status["n"], design.RUNNING)
        # Only the carried machine holds the key or the resource; a binding to no
        # resource may name one of the kind that was not listed.
        self.assertEqual(status["b"], design.NOT_OBSERVABLE)
        self.assertEqual(status["v"], design.NOT_OBSERVABLE)
        self.assertEqual(status["g"], design.NOT_OBSERVABLE)
        findings = sorted(n.name for n in nodes if n.resource_type == design.FINDING_TYPE)
        self.assertEqual(findings, ["Running, not designed: APM00004"])
        root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART)
        self.assertIn(
            f"Azure kinds not read this run: {VIRTUAL_MACHINE}",
            root.extra_fields[design.FINDING_DETAIL_FIELD],
        )

    def test_the_tree_stage_names_the_kinds_unread_under_every_root_or_some(self) -> None:
        for report in (
            ReadReport(unread_resource_types=frozenset({VIRTUAL_MACHINE})),
            ReadReport(unread_resource_types_by_root={"sub": frozenset({VIRTUAL_MACHINE})}),
        ):
            with self.subTest(report=report):
                azure = TreeStub(azure_tree(), "Azure", workspace="ws-azure")
                azure.report = report
                lucid = DesignStub(design_tree(), "Lucidchart", workspace="ws-design")
                trees: Any = bare_manager([lucid, azure], FakeFlags(**ON)).trees
                trees.run.design.start_run([lucid, azure])
                read = azure_tree()
                read[2].extra_fields[NOT_READ_SINCE_FIELD] = "2026-12-01"
                trees.observe(azure, read)
                nodes = [element("p", "Planned", dog_tag_apm="APM00777")]
                trees.run.design.stamp("Lucidchart", nodes, {})
                self.assertEqual(
                    nodes[0].extra_fields[design.RUNNING_STATUS_FIELD], design.NOT_OBSERVABLE
                )
                found = [n.name for n in nodes if n.resource_type == design.FINDING_TYPE]
                self.assertEqual(found, ["Running, not designed: APM00001"])
                detail = nodes[1].extra_fields[design.FINDING_DETAIL_FIELD]
                self.assertIn(f"Azure kinds not read this run: {VIRTUAL_MACHINE}", detail)
                self.assertNotIn("not read this run: Azure", detail)

    def test_a_run_without_a_running_source_calls_nothing_not_running(self) -> None:
        made = stage(Lucidchart="ws-design")
        nodes = [element("x", "Planned", dog_tag_apm="APM00777")]
        made.stamp("Lucidchart", nodes, {})
        self.assertEqual(nodes[0].extra_fields[design.RUNNING_STATUS_FIELD], design.NOT_OBSERVABLE)
        self.assertEqual(len(nodes), 2)
        self.assertIn(
            design_workspace.NO_RUNNING_SOURCE, nodes[1].extra_fields[design.FINDING_DETAIL_FIELD]
        )

    def test_a_running_source_the_run_left_out_makes_the_comparison_partial(self) -> None:
        # By its source, as a source filter or a restore leaves it out; by its
        # connector's class or module, as one that could not be built is recorded.
        for name in ("ServiceNow", "ServiceNowConnector", "servicenow"):
            with self.subTest(name=name):
                made = DesignWorkspace(FakeRun())
                made.start_run(
                    connectors(Lucidchart="ws-design", Azure="ws-azure"), [name, "GitHub"]
                )
                made.observe("Azure", azure_tree())
                # Only the CMDB holds the application this element designs.
                nodes = [*design_tree(), element("x", "Legacy billing", dog_tag_apm="APM00004")]
                made.stamp("Lucidchart", nodes, {"Azure": self.pushed()["Azure"]})
                status = {n.id: n.extra_fields.get(design.RUNNING_STATUS_FIELD) for n in nodes}
                self.assertEqual(status["x"], design.NOT_OBSERVABLE)
                self.assertEqual(status["b"], design.RUNNING)
                root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
                self.assertEqual(
                    root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART
                )
                detail = root.extra_fields[design.FINDING_DETAIL_FIELD]
                self.assertIn("not read this run: ServiceNow", detail)
                self.assertNotIn("GitHub", detail)
                self.assertNotIn("Designed, not running: Legacy", repr([n.name for n in nodes]))
        # Every running source left out: none of them was read.
        made = DesignWorkspace(FakeRun())
        made.start_run(connectors(Lucidchart="ws-design"), ["Azure", "ServiceNow"])
        nodes = [element("x", "Planned", dog_tag_apm="APM00777")]
        made.stamp("Lucidchart", nodes, {})
        self.assertIn(
            "not read this run: Azure, ServiceNow",
            nodes[1].extra_fields[design.FINDING_DETAIL_FIELD],
        )
        self.assertNotIn(
            design_workspace.NO_RUNNING_SOURCE, nodes[1].extra_fields[design.FINDING_DETAIL_FIELD]
        )

    def test_a_running_source_left_out_is_known_by_its_name_module_or_class(self) -> None:
        connector_of = {
            "AWS": ("aws", "AWSConnector"),
            "Azure": ("azure", "AzureConnector"),
            "GCP": ("gcp", "GCPConnector"),
            "OCI": ("oci", "OCIConnector"),
            "VMware": ("vmware", "VMwareConnector"),
            "Kubernetes": ("kubernetes", "KubernetesConnector"),
            "ServiceNow": ("servicenow", "ServiceNowConnector"),
        }
        self.assertEqual(sorted(connector_of), sorted(design_workspace.RUNNING_SOURCES))
        for source, (module, name) in connector_of.items():
            with self.subTest(source=source):
                found = getattr(importlib.import_module(f"ardoq_sync.connectors.{module}"), name)
                self.assertTrue(issubclass(found, SourceConnector))
                for recorded in (source, module, name):
                    self.assertEqual(design_workspace.running_source_named(recorded), source)
        for other in ("GitHub", "GitHubConnector", "aws_iam", "AWSIAMConnector", "Lucidchart"):
            self.assertIsNone(design_workspace.running_source_named(other))

    def test_a_source_of_the_run_that_says_nothing_of_what_runs_is_not_waited_for(self) -> None:
        made = stage(Lucidchart="ws-design", Azure="ws-azure", ServiceNow="ws-snow", GitHub="ws-gh")
        made.observe("Azure", azure_tree())
        made.observe("ServiceNow", servicenow_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, self.pushed())
        root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_WHOLE)

    def test_a_running_read_a_breaker_holds_back_makes_the_comparison_partial(self) -> None:
        made = stage()
        made.observe("Azure", azure_tree())
        made.observe("ServiceNow", servicenow_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, self.pushed(), withheld=["Azure", "GitHub"])
        status = {n.id: n.extra_fields.get(design.RUNNING_STATUS_FIELD) for n in nodes}
        # What the read held runs; what it lacks may only not have been read.
        self.assertEqual(status["b"], design.RUNNING)
        self.assertEqual(status["g"], design.NOT_OBSERVABLE)
        root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART)
        detail = root.extra_fields[design.FINDING_DETAIL_FIELD]
        self.assertIn("held back this run as a read that may be partial: Azure", detail)
        self.assertNotIn("not read this run", detail)
        self.assertNotIn("GitHub", detail)
        self.assertFalse(
            [
                n
                for n in nodes
                if n.extra_fields.get(design.FINDING_KIND_FIELD) == design.DESIGNED_NOT_RUNNING
            ]
        )
        # One that was held back and not read is named once.
        made = stage()
        made.observe("ServiceNow", servicenow_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, {}, withheld=["Azure"])
        root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
        detail = root.extra_fields[design.FINDING_DETAIL_FIELD]
        self.assertIn("held back this run as a read that may be partial: Azure", detail)
        self.assertNotIn("not read this run: Azure", detail)

    def test_a_word_withheld_at_an_earlier_push_is_named_apart_from_this_run(self) -> None:
        standing = "withheld at an earlier push and not answered: Azure"
        made = stage()
        made.observe("Azure", azure_tree())
        made.observe("ServiceNow", servicenow_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, self.pushed(), unanswered=["Azure", "GitHub"])
        status = {n.id: n.extra_fields.get(design.RUNNING_STATUS_FIELD) for n in nodes}
        self.assertEqual(status["b"], design.RUNNING)
        self.assertEqual(status["g"], design.NOT_OBSERVABLE)
        root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART)
        detail = root.extra_fields[design.FINDING_DETAIL_FIELD]
        self.assertIn(standing, detail)
        self.assertNotIn("held back this run", detail)
        self.assertNotIn("not read this run", detail)
        self.assertNotIn("GitHub", detail)
        # Withheld again this run, it is named as this run's, once.
        made = stage()
        made.observe("Azure", azure_tree())
        made.observe("ServiceNow", servicenow_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, self.pushed(), withheld=["Azure"], unanswered=["Azure"])
        root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
        detail = root.extra_fields[design.FINDING_DETAIL_FIELD]
        self.assertIn("held back this run as a read that may be partial: Azure", detail)
        self.assertNotIn("not answered", detail)
        # Standing, and not read: named once, as not read.
        made = stage()
        made.observe("ServiceNow", servicenow_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, {}, unanswered=["Azure"])
        root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
        detail = root.extra_fields[design.FINDING_DETAIL_FIELD]
        self.assertIn(standing, detail)
        self.assertNotIn("not read this run: Azure", detail)

    def test_a_new_run_forgets_the_last(self) -> None:
        made = stage()
        made.observe("Azure", azure_tree())
        made.observe("ServiceNow", servicenow_tree())
        made.start_run(connectors(Lucidchart="ws-design", Azure="ws-azure"))
        made.observe("Azure", [])
        nodes = [element("a", "Web", dog_tag_apm="APM00001")]
        made.stamp("Lucidchart", nodes, {})
        self.assertEqual(nodes[0].extra_fields[design.RUNNING_STATUS_FIELD], design.NOT_RUNNING)

    def test_only_the_design_tree_is_stamped_and_only_running_sources_are_observed(self) -> None:
        made = stage()
        made.observe(
            "GitHub",
            [make_node("r", "repo", 2, "GitHub", extra_fields={"dog_tag_apm": "APM00050"})],
        )
        made.observe("Azure", [])
        made.observe("ServiceNow", [])
        other = azure_tree()
        made.stamp("Azure", other, {})
        self.assertEqual(len(other), 3)
        nodes = [element("a", "Web", dog_tag_apm="APM00001")]
        made.stamp("Lucidchart", nodes, {})
        self.assertEqual([n.name for n in nodes[2:]], ["Designed, not running: APM00001"])

    def test_with_the_flag_off_nothing_is_done(self) -> None:
        made = stage(on=False)
        made.observe("Azure", azure_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, self.pushed())
        self.assertEqual(len(nodes), 5)
        self.assertNotIn(design.RUNNING_STATUS_FIELD, nodes[1].extra_fields)
        lucid = FakeConnector("Lucidchart", "ws-azure")
        self.assertFalse(made.goes_after_running(lucid))  # type: ignore[arg-type]
        self.assertFalse(made.refuses(lucid))  # type: ignore[arg-type]
        pushed = {"Lucidchart": nodes, **self.pushed()}
        self.assertIs(made.without_designs(pushed), pushed)
        links = MagicMock()
        self.assertEqual(made.reconcile(links, pushed, RuntimeResourceIndex()), 0)
        links.push_link_targets.assert_not_called()

    def test_a_comparison_that_fails_says_so_in_a_record_and_stamps_nothing(self) -> None:
        made = stage()
        nodes = design_tree()
        broken: Any = {"Azure": [object()]}
        with self.assertLogs(LOG, "ERROR") as logs:
            made.stamp("Lucidchart", nodes, broken)
        self.assertIn("could not be compared", logs.output[0])
        self.assertEqual(len(nodes), 6)
        for node in nodes[:5]:
            self.assertNotIn(design.RUNNING_STATUS_FIELD, node.extra_fields)
        record = nodes[5]
        self.assertEqual((record.id, record.depth), (design.CONSISTENCY_NODE_ID, 0))
        self.assertEqual(record.resource_type, design.CONSISTENCY_TYPE)
        self.assertEqual(
            record.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARISON_FAILED
        )
        self.assertNotIn(design.ELEMENTS_COMPARED_FIELD, record.extra_fields)

    def test_a_read_a_breaker_holds_back_is_compared_in_part(self) -> None:
        made = stage()
        made.observe("Azure", azure_tree())
        made.observe("ServiceNow", servicenow_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, self.pushed(), held_back=True)
        names = [n.name for n in nodes if n.resource_type == design.FINDING_TYPE]
        self.assertEqual(names, ["Designed, not running: Gone network"])
        root = next(n for n in nodes if n.id == design.CONSISTENCY_NODE_ID)
        self.assertEqual(root.extra_fields[design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART)
        self.assertIn(consistency.DESIGN_HELD_BACK, root.extra_fields[design.FINDING_DETAIL_FIELD])

    def test_one_run_follows_the_decision_it_started_with(self) -> None:
        run = FakeRun()
        made = DesignWorkspace(run)
        made.start_run(connectors(Lucidchart="ws-design", Azure="ws-azure"))
        # The flag is turned off while the run extracts.
        run.flags = FakeFlags()
        self.assertTrue(made.enabled)
        made.observe("Azure", azure_tree())
        nodes = [element("a", "Web", dog_tag_apm="APM00001")]
        made.stamp("Lucidchart", nodes, {})
        self.assertEqual(nodes[0].extra_fields[design.RUNNING_STATUS_FIELD], design.RUNNING)

    def test_a_flag_turned_on_after_the_connector_was_built_changes_nothing(self) -> None:
        run = FakeRun(on=False)
        made = DesignWorkspace(run)
        made.start_run(connectors(False, Lucidchart="ws-azure", Azure="ws-azure"))
        run.flags = FakeFlags(**ON)
        self.assertFalse(made.enabled)
        made.observe("Azure", azure_tree())
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, self.pushed())
        self.assertEqual(len(nodes), 5)
        pushed = {"Lucidchart": nodes, **self.pushed()}
        self.assertIs(made.without_designs(pushed), pushed)

    def test_the_comparisons_records_have_an_owner_of_their_own(self) -> None:
        made = stage()
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, self.pushed())
        self.assertEqual(made.rewritten_owners("Lucidchart"), (design.CONSISTENCY_OWNER,))
        self.assertEqual(made.rewritten_owners("Azure"), ())
        self.assertEqual(made.retired_owners("Lucidchart"), ())
        for node in nodes:
            recorded = node.resource_type in design.CONSISTENCY_RESOURCE_TYPES
            self.assertEqual(
                node_owner(node.source, node.resource_type),
                design.CONSISTENCY_OWNER if recorded else "Lucidchart",
            )
        # A run with the designs off writes none and retires those there are.
        off = stage(on=False)
        self.assertEqual(off.retired_owners("Lucidchart"), (design.CONSISTENCY_OWNER,))
        self.assertEqual(off.retired_owners("Azure"), ())
        self.assertEqual(off.rewritten_owners("Lucidchart"), ())

    def test_a_shared_workspace_refuses_the_designs_in_either_direction(self) -> None:
        with self.assertLogs(LOG, "ERROR") as logs:
            made = stage(Lucidchart="ws-design", Azure="ws-azure", Declared="ws-design")
        self.assertIn("also the workspace of Declared", logs.output[0])
        self.assertNotIn("ws-design", logs.output[0])
        lucid, azure = connectors(Lucidchart="ws-design", Azure="ws-azure")
        self.assertTrue(made.refuses(lucid))
        self.assertFalse(made.refuses(azure))
        # Two IDs that differ in case alone are taken for one workspace.
        with self.assertLogs(LOG, "ERROR"):
            made = stage(Lucidchart="WS-Design", Azure="ws-design")
        self.assertTrue(made.refuses(lucid))
        routed = dataclasses.replace(
            EngineSettings(),
            ardoq_workspace_routes={3: {"ws-design": "ws-one", "ws-azure": "ws-one"}},
        )
        with self.assertLogs(LOG, "ERROR"):
            made = stage(settings=routed, Lucidchart="ws-design", Azure="ws-azure")
        self.assertTrue(made.refuses(lucid))
        self.assertFalse(stage().refuses(lucid))

    def test_the_designs_go_after_what_runs(self) -> None:
        made = stage()
        lucid, azure = connectors(Lucidchart="ws-design", Azure="ws-azure")
        self.assertTrue(made.goes_after_running(lucid))
        self.assertFalse(made.goes_after_running(azure))

    def test_a_running_sources_links_see_the_design_workspace_and_nothing_in_it(self) -> None:
        made = stage()
        pushed = {"Lucidchart": design_tree(), **self.pushed()}
        seen = made.without_designs(pushed)
        self.assertEqual(sorted(seen), ["Azure", "Lucidchart", "ServiceNow"])
        self.assertEqual(list(seen["Lucidchart"]), [])
        self.assertEqual(len(pushed["Lucidchart"]), 5)
        self.assertNotIn("Lucidchart", made.without_designs(self.pushed()))

    def test_references_an_earlier_run_left_into_the_design_workspace_are_deleted(self) -> None:
        made = stage()
        tagged = [
            make_node(
                "old", "Old drawing", 2, "Lucidchart", extra_fields={"dog_tag_apm": "APM00001"}
            )
        ]
        pushed = {"Lucidchart": tagged, "ServiceNow": servicenow_tree()}
        workspaces = {"Lucidchart": "ws-design", "ServiceNow": "ws-snow"}
        owners = pushed["ServiceNow"]
        fields = ("dog_tag_apm", "dog_tag_apm_all")
        before = dog_tag_link_plans(owners, pushed, workspaces.get, fields)
        self.assertEqual(len(before["ws-design"].links), 1)
        plans = dog_tag_link_plans(owners, made.without_designs(pushed), workspaces.get, fields)
        # A plan that owns Lucidchart and links nothing: the reconciler deletes
        # every reference into the design workspace that it finds.
        self.assertEqual(plans["ws-design"].owners, {"Lucidchart"})
        self.assertEqual(plans["ws-design"].links, [])


class TestARun(ConfigSandbox):
    """The tree runner pushes the designs after what runs, to their own workspace."""

    def run_trees(
        self, on: bool = True, design_workspace: str = "ws-design", built: Optional[bool] = None
    ) -> Any:
        """A run with the flag ``on`` now, and a Lucidchart connector ``built`` to
        read designs or not when the run began: as the flag says, unless told."""
        built = on if built is None else built
        self.design = design_tree()
        flags = {"feature.model_aligner.enabled": False}
        if on:
            flags.update(ON)
        self.manager = bare_manager(
            [
                (DesignStub if built else TreeStub)(
                    self.design, "Lucidchart", workspace=design_workspace
                ),
                TreeStub(azure_tree(), "Azure", workspace="ws-azure"),
                TreeStub(servicenow_tree(), "ServiceNow", workspace="ws-snow"),
            ],
            FakeFlags(**flags),
        )
        self.manager.trees.push_model_trees()
        return self.manager

    def pushes(self) -> List[Any]:
        return [
            call.args for call in as_mock(self.manager.state.ardoq.push_model_tree).call_args_list
        ]

    def test_the_designs_are_pushed_last_with_their_differences_to_their_workspace(self) -> None:
        manager = self.run_trees()
        pushes = self.pushes()
        self.assertEqual(
            [workspace for _, workspace in pushes], ["ws-snow", "ws-azure", "ws-design"]
        )
        pushed_types = {node.resource_type for node in pushes[-1][0]}
        self.assertIn(design.FINDING_TYPE, pushed_types)
        self.assertIn(design.CONSISTENCY_TYPE, pushed_types)
        # No tree but the designs' holds a record of the designs or of the comparison.
        for nodes, _ in pushes[:-1]:
            self.assertFalse([n for n in nodes if n.source == "Lucidchart"])
        written = {
            call.args[0]: call.args[1]
            for call in as_mock(manager.state.store.write_source_raw).call_args_list
        }
        self.assertIn("Running, not designed: APM00004", repr(written["Lucidchart_tree"]))
        self.assertNotIn("design_finding_kind", repr(written["Azure_tree"]))

    def test_a_workspace_shared_with_a_running_source_is_not_pushed_to(self) -> None:
        with self.assertLogs("test.SyncManager", level="ERROR") as logs:
            manager = self.run_trees(design_workspace="ws-azure")
        self.assertIn("also the workspace of Azure", "\n".join(logs.output))
        self.assertEqual([workspace for _, workspace in self.pushes()], ["ws-snow", "ws-azure"])
        self.assertEqual([n.source for n in self.pushes()[1][0]], ["Azure"] * 3)
        self.assertIn("Lucidchart", manager.state.push_failures)
        self.assertEqual(len(self.design), 5)

    def test_a_flag_that_changed_since_the_connector_was_built_changes_nothing(self) -> None:
        self.run_trees(on=False, built=True)
        self.assertEqual(
            [workspace for _, workspace in self.pushes()], ["ws-snow", "ws-azure", "ws-design"]
        )
        self.assertIn(design.CONSISTENCY_TYPE, {n.resource_type for n in self.pushes()[-1][0]})
        self.run_trees(on=True, built=False, design_workspace="ws-azure")
        self.assertEqual(len(self.pushes()), 3)
        self.assertEqual(len(self.design), 5)

    def test_with_the_flag_off_the_run_is_what_it_was(self) -> None:
        self.run_trees(on=False, design_workspace="ws-azure")
        pushes = self.pushes()
        self.assertEqual(
            sorted(workspace for _, workspace in pushes), ["ws-azure", "ws-azure", "ws-snow"]
        )
        self.assertEqual(len(self.design), 5)
        self.assertFalse(
            [
                n
                for n in self.design
                if set(n.extra_fields)
                & set(design.DESIGN_ATTRIBUTES)
                - {design.BINDING_PROVIDER_FIELD, design.BINDING_RESOURCE_FIELD}
            ]
        )


def compared(
    elements: int, running: int, missing: Sequence[str] = (), held_back: bool = False
) -> List[ResourceNode]:
    """A design tree of ``elements`` planned applications, compared with an
    estate of ``running`` other ones: every one of both is a difference. With
    ``held_back`` the read of the designs is one a breaker holds back."""
    nodes = [make_node("doc", "Designs", 0, "Lucidchart", resource_type="LucidchartDocument")]
    nodes += [element(f"e{n}", f"Planned {n}", dog_tag_apm=f"APM{n:05d}") for n in range(elements)]
    counts = {f"APM{n:05d}": 1 for n in range(50000, 50000 + running)}
    comparison = consistency.compare(
        nodes,
        consistency.RunningEstate(counts=counts, missing=tuple(missing)),
        design_whole=not held_back,
    )
    consistency.stamp_statuses(nodes, comparison)
    return nodes + consistency.finding_nodes(comparison)


class TestTheRecordsThroughTheAligner(unittest.TestCase):
    """The comparison's records are replaced whole by each run that makes one, and
    are never among the components the deletion breaker counts."""

    def setUp(self) -> None:
        self.ardoq = Workspace()
        self.aligner = ModelAligner(self.ardoq)
        self.marks: Optional[Dict[str, str]] = {}
        self.day = 0

    def run_with(self, nodes: List[ResourceNode], on: bool = True, days: int = 1) -> None:
        """One run, with the owners the run stage names for it."""
        made = stage(on=on)
        now = datetime(2026, 12, 18, tzinfo=timezone.utc) + timedelta(days=self.day)
        updated = self.aligner.align_workspace(
            "ws-design",
            nodes,
            "Lucidchart",
            self.marks,
            now,
            made.retired_owners("Lucidchart"),
            rewritten=made.rewritten_owners("Lucidchart"),
        )
        self.day += days
        if self.marks is not None:
            assert updated is not None
            self.marks = updated

    def status(self) -> Optional[str]:
        root = self.ardoq.components.get(design.CONSISTENCY_NODE_NAME, {})
        return root.get("fields", {}).get(design.COMPARISON_STATUS_FIELD)

    def records(self) -> List[str]:
        return sorted(
            name
            for name, component in self.ardoq.components.items()
            if owner_of(component["description"]) == design.CONSISTENCY_OWNER
        )

    def test_many_standing_differences_do_not_hide_designs_that_went_missing(self) -> None:
        self.run_with(compared(20, 60))
        self.assertEqual(len(self.records()), 81)
        # Six of twenty designs gone at once is more than the breaker allows,
        # whatever the eighty-one records of the comparison add to the workspace.
        self.run_with(compared(14, 60))
        self.assertEqual(len(self.aligner.last_withheld), 6)
        self.assertEqual(self.marks, {})

    def test_differences_that_close_at_once_trip_no_breaker_and_go_in_that_run(self) -> None:
        self.run_with(compared(10, 30))
        self.assertEqual(len(self.records()), 41)
        # A running source was not read: nothing is called not running any more.
        self.run_with(compared(10, 30, missing=("ServiceNow",)))
        self.assertEqual(self.aligner.last_withheld, [])
        self.assertEqual(self.marks, {})
        self.assertEqual(len(self.records()), 31)
        root = self.ardoq.components[design.CONSISTENCY_NODE_NAME]
        self.assertEqual(root["fields"][design.COMPARISON_STATUS_FIELD], design.COMPARED_IN_PART)
        self.assertEqual(len(self.ardoq.components), 42)

    def test_a_comparison_that_failed_leaves_its_record_and_no_difference(self) -> None:
        self.run_with(compared(10, 30))
        failed = [*compared(10, 0)[:11], consistency.failure_node()]
        self.run_with(failed)
        self.assertEqual(self.records(), [design.CONSISTENCY_NODE_NAME])
        root = self.ardoq.components[design.CONSISTENCY_NODE_NAME]
        self.assertEqual(root["fields"][design.COMPARISON_STATUS_FIELD], design.COMPARISON_FAILED)
        self.assertEqual(len(self.ardoq.components), 12)

    def test_closed_differences_go_while_the_breaker_withholds_the_designs(self) -> None:
        self.run_with(compared(20, 60))
        # Six designs went missing and every difference of the estate closed.
        self.run_with(compared(14, 0))
        self.assertEqual(len(self.aligner.last_withheld), 6)
        self.assertEqual(len(self.records()), 15)
        self.assertEqual(len(self.ardoq.components), 36)

    def test_a_held_back_read_says_nothing_runs_without_a_design(self) -> None:
        self.run_with(compared(10, 30))
        self.assertEqual(len(self.records()), 41)
        # Four designs are missing from a read the breaker holds back: the thirty
        # running applications may be designed in what was not read.
        self.run_with(compared(6, 30, held_back=True))
        self.assertEqual(self.status(), design.COMPARED_IN_PART)
        self.assertEqual([name for name in self.records() if "Running, not designed" in name], [])
        # What the designs that were read prove is still listed, and nothing stale.
        self.assertEqual(len(self.records()), 7)
        root = self.ardoq.components[design.CONSISTENCY_NODE_NAME]["fields"]
        self.assertIn(consistency.DESIGN_HELD_BACK, root[design.FINDING_DETAIL_FIELD])
        self.assertEqual(root[design.TOTAL_FIELDS[design.RUNNING_NOT_DESIGNED]], 0)
        # The read is whole again: the differences return.
        self.run_with(compared(10, 30))
        self.assertEqual(self.status(), design.COMPARED_WHOLE)
        self.assertEqual(len(self.records()), 41)
        self.assertEqual(
            len([name for name in self.records() if "Running, not designed" in name]), 30
        )

    def test_closed_differences_go_with_orphan_deletion_off(self) -> None:
        self.marks = None
        self.run_with(compared(10, 30))
        self.run_with(compared(10, 30, missing=("ServiceNow",)))
        self.assertEqual(len(self.records()), 31)
        self.assertEqual(self.status(), design.COMPARED_IN_PART)
        self.assertEqual(len(self.ardoq.components), 42)

    def test_a_read_without_a_design_leaves_no_record_of_a_comparison(self) -> None:
        self.run_with(compared(10, 30))
        self.assertEqual(self.status(), design.COMPARED_WHOLE)
        self.run_with([])
        # The breaker holds the designs; nothing says they were compared.
        self.assertEqual(len(self.aligner.last_withheld), 11)
        self.assertEqual(self.records(), [])
        self.assertIsNone(self.status())
        self.assertEqual(len(self.ardoq.components), 11)

    def test_a_delete_that_fails_is_logged_and_tried_again(self) -> None:
        self.run_with(compared(10, 30))
        self.ardoq.fail_deletes = True
        with self.assertLogs(level="ERROR") as logs:
            self.run_with(compared(10, 0))
        self.assertIn("the run rewrote failed", "\n".join(logs.output))
        self.assertEqual(len(self.records()), 41)
        self.ardoq.fail_deletes = False
        self.run_with(compared(10, 0))
        self.assertEqual(len(self.records()), 11)

    def test_with_the_designs_off_the_records_go_with_the_orphans_after_the_grace(self) -> None:
        self.run_with(compared(10, 30))
        drawings = compared(10, 0)[:11]
        self.run_with(drawings, on=False, days=7)
        self.assertEqual(self.aligner.last_withheld, [])
        assert self.marks is not None
        self.assertEqual(len(self.marks), 41)
        self.assertEqual(len(self.records()), 41)
        self.run_with(drawings, on=False)
        self.assertEqual(self.records(), [])
        self.assertEqual(len(self.ardoq.components), 11)


class TestTheRunSaysWhichRecordsItReplaces(ConfigSandbox):
    def owners(
        self,
        built: bool,
        tripped: Sequence[str] = (),
        tree: Optional[List[ResourceNode]] = None,
        state: Optional[Dict[str, Any]] = None,
        withholding: Sequence[str] = (),
        deletion: bool = True,
        sources: Optional[Set[str]] = None,
        not_built: Sequence[str] = (),
        azure: Optional[List[ResourceNode]] = None,
        unconfirmed: Sequence[str] = (),
        aligner_on: bool = True,
    ) -> Any:
        """One run through the manager. The aligner withholds the orphans of the
        sources ``withholding`` names, and cannot confirm that those
        ``unconfirmed`` names hold nothing in Ardoq; ``sources`` limits the run
        as a source filter does; a connector ``not_built``, named as discovery
        records it, is none of the run's; ``azure`` is Azure's read."""
        nodes = design_tree() if tree is None else tree
        stub = (DesignStub if built else TreeStub)(nodes, "Lucidchart", "ws-design")
        built_connectors = [
            stub,
            TreeStub(azure_tree() if azure is None else azure, "Azure", workspace="ws-azure"),
            TreeStub(servicenow_tree(), "ServiceNow", workspace="ws-snow"),
        ]
        mgr = bare_manager(
            [c for c in built_connectors if f"{c.source_name}Connector" not in not_built],
            FakeFlags(
                **{
                    FF_FEATURE_ALIGNER_ORPHAN_DELETION: deletion,
                    FF_FEATURE_MODEL_ALIGNER: aligner_on,
                }
            ),
        )
        mgr.state.discovery_failures = set(not_built)
        if sources is not None:
            mgr._apply_source_filter(sources)
        as_mock(mgr.state.store.load_state).return_value = dict(state or {})
        lifecycle: Any = mgr.state.lifecycle
        lifecycle.tripped_sources = frozenset(tripped)
        with patch("ardoq_sync.sync.manager_trees.ModelAligner") as aligner_cls:
            aligner = aligner_cls.return_value

            def align(_workspace: str, _nodes: Any, source: str, *_: Any, **__: Any) -> Any:
                aligner.last_withheld = ["vm"] if source in withholding else []
                aligner.last_source_absent = source not in unconfirmed
                return {}

            aligner.align_workspace.side_effect = align
            aligner.last_withheld = []
            aligner.last_spared = []
            mgr.run()
        (call,) = [
            call
            for call in aligner_cls.return_value.align_workspace.call_args_list
            if call.args[2] == "Lucidchart"
        ]
        self.pushed_nodes: List[ResourceNode] = call.args[1]
        return call.args[5], call.args[6], call.kwargs.get("rewritten", ())

    def root_status(self) -> Any:
        root = next(n for n in self.pushed_nodes if n.id == design.CONSISTENCY_NODE_ID)
        return root.extra_fields[design.COMPARISON_STATUS_FIELD]

    def root_detail(self) -> str:
        root = next(n for n in self.pushed_nodes if n.id == design.CONSISTENCY_NODE_ID)
        return str(root.extra_fields[design.FINDING_DETAIL_FIELD])

    def status_of(self, node_id: str) -> Any:
        node = next(n for n in self.pushed_nodes if n.id == node_id)
        return node.extra_fields.get(design.RUNNING_STATUS_FIELD)

    def test_with_the_aligner_off_no_record_of_an_earlier_comparison_is_deleted(self) -> None:
        self.assertEqual(self.owners(built=True, deletion=False)[2], (design.CONSISTENCY_OWNER,))
        self.assertEqual(self.owners(built=True, aligner_on=False)[2], ())

    def test_the_run_tells_the_comparison_when_a_breaker_holds_the_designs_back(self) -> None:
        self.owners(built=True)
        self.assertEqual(self.root_status(), design.COMPARED_WHOLE)
        names = [n.name for n in self.pushed_nodes]
        self.assertIn("Running, not designed: APM00004", names)
        # The catalogue's breaker, in this run.
        self.owners(built=True, tripped=("Lucidchart",))
        self.assertEqual(self.root_status(), design.COMPARED_IN_PART)
        self.assertFalse([n.name for n in self.pushed_nodes if "Running, not designed" in n.name])
        # The aligner's breaker, at the last push of the designs, not answered since.
        withheld = {"ws-design|Lucidchart": {"names": ["Web"], "at": "2026-12-19T00:00:00+00:00"}}
        self.owners(built=True, state={WITHHELD_STATE_KEY: withheld})
        self.assertEqual(self.root_status(), design.COMPARED_IN_PART)

    def test_the_run_tells_the_comparison_when_a_breaker_holds_a_running_read_back(self) -> None:
        last = {"names": ["api-vm"], "at": "2026-12-19T00:00:00+00:00"}
        cases: Dict[str, Tuple[Dict[str, Any], str]] = {
            # The aligner withholds Azure's orphans at its push in this run.
            "the aligner, this run": (
                {"withholding": ("Azure",)},
                "held back this run as a read that may be partial: Azure",
            ),
            # It withheld them at the last push, and this run, with orphan
            # deletion off, could not answer it.
            "the aligner, unanswered": (
                {"state": {WITHHELD_STATE_KEY: {"ws-azure|Azure": last}}, "deletion": False},
                "withheld at an earlier push and not answered: Azure",
            ),
        }
        for case, (how, named) in cases.items():
            with self.subTest(case=case):
                self.owners(built=True, **how)
                self.assertEqual(self.root_status(), design.COMPARED_IN_PART)
                self.assertIn(named, self.root_detail())
                self.assertNotIn("ServiceNow", self.root_detail())
        # This run's push of Azure withheld nothing: the last run's word is answered.
        self.owners(built=True, state={WITHHELD_STATE_KEY: {"ws-azure|Azure": last}})
        self.assertEqual(self.root_status(), design.COMPARED_WHOLE)

    def test_a_running_read_the_catalogues_breaker_holds_back_is_not_observed(self) -> None:
        self.owners(built=True, tripped=("Azure",))
        self.assertEqual(self.root_status(), design.COMPARED_IN_PART)
        self.assertIn("held back this run as a read that may be partial: Azure", self.root_detail())
        # Web's key is the CMDB's too; only Azure's read holds API's.
        self.assertEqual(self.status_of("a"), design.RUNNING)
        self.assertEqual(self.status_of("b"), design.NOT_OBSERVABLE)
        self.assertEqual(self.status_of("g"), design.NOT_OBSERVABLE)

    def test_a_running_read_the_run_holds_back_without_a_breaker_is_named(self) -> None:
        # Azure was read, so it is not called unread, but its read may be partial.
        with self.subTest(case="an empty read it could not confirm"):
            self.owners(built=True, azure=[], unconfirmed=("Azure",))
            self.assertEqual(self.root_status(), design.COMPARED_IN_PART)
            self.assertIn(
                "held back this run as a read that may be partial: Azure", self.root_detail()
            )
            self.assertNotIn("not read this run", self.root_detail())
            self.assertEqual(self.status_of("b"), design.NOT_OBSERVABLE)

        def keep_all_but_azure(_copy: Any, connector: SourceConnector, _nodes: Any) -> bool:
            return connector.source_name != "Azure"

        # A kind Azure could not list left nothing that can be kept of it.
        with (
            self.subTest(case="a kind with nothing kept"),
            patch.object(TreeCopy, "keep_as_read", autospec=True, side_effect=keep_all_but_azure),
        ):
            self.owners(built=True)
            self.assertEqual(self.root_status(), design.COMPARED_IN_PART)
            self.assertIn(
                "held back this run as a read that may be partial: Azure", self.root_detail()
            )
            self.assertNotIn("not read this run", self.root_detail())

    def test_a_running_source_the_run_left_out_is_named(self) -> None:
        restoring = {RESTORES_STATE_KEY: {"ws-snow": "2026-12-19T00:00:00+00:00"}}
        cases: Dict[str, Dict[str, Any]] = {
            "a source filter": {"sources": {"lucidchart", "azure"}},
            "an unfinished restore": {"state": restoring},
            "a connector that could not be built": {"not_built": ("ServiceNowConnector",)},
        }
        for case, how in cases.items():
            with self.subTest(case=case):
                self.owners(built=True, **how)
                self.assertEqual(self.root_status(), design.COMPARED_IN_PART)
                self.assertIn("not read this run: ServiceNow", self.root_detail())
                self.assertNotIn("Running, not designed", repr(self.pushed_nodes))
        # A connector of no running source that could not be built is waited for by none.
        self.owners(built=True, not_built=("GitHubConnector",))
        self.assertEqual(self.root_status(), design.COMPARED_WHOLE)

    def test_a_run_that_compared_rewrites_the_records(self) -> None:
        self.assertEqual(self.owners(built=True), ((), (), (design.CONSISTENCY_OWNER,)))

    def test_a_read_a_breaker_held_back_is_compared_and_rewrites_them_too(self) -> None:
        self.assertEqual(
            self.owners(built=True, tripped=("Lucidchart",)),
            ((), (), (design.CONSISTENCY_OWNER,)),
        )

    def test_a_read_without_a_design_rewrites_them_to_nothing(self) -> None:
        self.assertEqual(self.owners(built=True, tree=[]), ((), (), (design.CONSISTENCY_OWNER,)))

    def test_a_run_with_the_designs_off_retires_them(self) -> None:
        retired = ((design.CONSISTENCY_OWNER,), (), ())
        self.assertEqual(self.owners(built=False), retired)
        self.assertEqual(self.owners(built=False, tree=[]), retired)


class TestLinks(unittest.TestCase):
    def setUp(self) -> None:
        self.index = RuntimeResourceIndex()
        self.azure = azure_tree()
        self.index.add_tree("Azure", self.azure)
        self.pushed: Dict[str, List[ResourceNode]] = {
            "Azure": self.azure,
            "ServiceNow": servicenow_tree(),
            "Lucidchart": design_tree(),
        }
        self.workspaces = {"Azure": "ws-azure", "ServiceNow": "ws-snow", "Lucidchart": "ws-design"}

    def named(self, source: str) -> Optional[FakeConnector]:
        workspace = self.workspaces.get(source)
        return FakeConnector(source, workspace) if workspace is not None else None

    def plans(self) -> Dict[str, Any]:
        return design_link_plans(self.pushed, self.index, self.workspaces.get)

    def test_an_element_is_linked_to_its_application_and_its_bound_resource(self) -> None:
        plans = self.plans()
        self.assertEqual(sorted(plans), ["ws-azure", "ws-snow"])
        self.assertNotIn("ws-design", plans)
        self.assertEqual(
            [(link.source.id, link.target.id) for link in plans["ws-azure"].links], [("n", "vnet")]
        )
        self.assertEqual(
            [(link.source.id, link.target.id) for link in plans["ws-snow"].links], [("a", "app1")]
        )
        self.assertEqual(plans["ws-azure"].owners, {"Azure"})

    def test_a_binding_to_what_is_not_there_is_a_difference_and_never_unresolved(self) -> None:
        plans = self.plans()
        # "Gone network" is bound to no resource of the tree: one wrong ID must not
        # keep the stale links of every other design in place.
        self.assertEqual([plan.unresolved for plan in plans.values()], [[], []])
        self.assertNotIn("g", [link.source.id for link in plans["ws-azure"].links])
        made = stage()
        made.observe("Azure", self.azure)
        made.observe("ServiceNow", self.pushed["ServiceNow"])
        nodes = design_tree()
        made.stamp("Lucidchart", nodes, self.pushed)
        self.assertIn("Designed, not running: Gone network", [node.name for node in nodes])

    def test_a_source_that_was_not_pushed_has_no_plan_and_keeps_its_links(self) -> None:
        del self.pushed["Azure"]
        plans = design_link_plans(self.pushed, RuntimeResourceIndex(), self.workspaces.get)
        self.assertEqual(sorted(plans), ["ws-snow"])

    def test_a_key_two_applications_hold_links_neither(self) -> None:
        self.pushed["ServiceNow"].append(
            make_node(
                "dup",
                "Web shop (copy)",
                2,
                "ServiceNow",
                resource_type="BusinessApplication",
                extra_fields={"dog_tag_apm": "APM00001"},
            )
        )
        self.assertEqual(self.plans()["ws-snow"].links, [])

    def test_the_links_start_in_the_design_workspace(self) -> None:
        made = stage()
        links = MagicMock()
        links.connector_named.side_effect = self.named
        links.settings.lucidchart_design_reference_type = 20
        links.push_link_targets.return_value = 1
        self.assertEqual(made.reconcile(links, self.pushed, self.index), 1)
        _, source_workspace, targets = links.push_link_targets.call_args.args
        self.assertEqual(source_workspace, "ws-design")
        self.assertEqual([workspace for workspace, _ in targets], ["ws-azure", "ws-snow"])
        self.assertEqual(targets[0][1][0].reference_type, 20)

    def test_without_a_reference_type_no_reference_is_written(self) -> None:
        made = stage()
        links = MagicMock()
        links.connector_named.side_effect = self.named
        links.settings.lucidchart_design_reference_type = None
        with self.assertLogs(LOG, "WARNING") as logs:
            self.assertEqual(made.reconcile(links, self.pushed, self.index), 0)
        self.assertIn("LUCIDCHART_DESIGN_REFERENCE_TYPE", logs.output[0])
        links.push_link_targets.assert_not_called()

    def test_nothing_is_linked_when_the_designs_were_not_pushed(self) -> None:
        made = stage()
        links = MagicMock()
        del self.pushed["Lucidchart"]
        self.assertEqual(made.reconcile(links, self.pushed, self.index), 0)
        links.push_link_targets.assert_not_called()


DAY = datetime(2026, 12, 1, 8, tzinfo=timezone.utc)
VM_ID = "/subscriptions/s1/vm"


def bound_design() -> List[ResourceNode]:
    """A design whose one element is bound to the Azure machine of ``azure_tree``."""
    return [
        make_node("doc", "Designs", 0, "Lucidchart", resource_type="LucidchartDocument"),
        make_node(
            "v",
            "API machine",
            1,
            "Lucidchart",
            parent_id="doc",
            resource_type=design.DESIGN_RESOURCE_TYPES["InfrastructureNode"],
            c4_level="InfrastructureNode",
            extra_fields={
                design.BINDING_PROVIDER_FIELD: "azure",
                design.BINDING_RESOURCE_FIELD: VM_ID,
            },
        ),
    ]


def estate_tree() -> List[ResourceNode]:
    """``azure_tree`` with enough beside it that one resource gone trips no breaker."""
    return [
        *azure_tree(),
        *(
            make_node(
                f"st{n}",
                f"store-{n}",
                2,
                "Azure",
                parent_id="sub",
                resource_type="Microsoft.Storage/storageAccounts",
                extra_fields={"azure_id": f"/subscriptions/s1/st{n}"},
            )
            for n in range(6)
        ),
    ]


def without_machine() -> List[ResourceNode]:
    return [node for node in estate_tree() if node.resource_type != VIRTUAL_MACHINE]


def machine_estate(count: int) -> List[ResourceNode]:
    """A subscription of ``count`` machines, each running the application its
    number names."""
    return [
        make_node("sub", "Subscription", 0, "Azure", resource_type="AzureSubscription"),
        *(
            make_node(
                f"vm{n}",
                f"vm-{n}",
                2,
                "Azure",
                parent_id="sub",
                resource_type=VIRTUAL_MACHINE,
                extra_fields={"azure_id": f"/subscriptions/s1/vm{n}", "dog_tag_apm": f"APM{n:05d}"},
            )
            for n in range(count)
        ),
    ]


class TestALinkToAKindNotRead(ConfigSandbox):
    """Runs of the tree stage and the design links against the fake Ardoq: a
    reference from a design to a component of a kind its source could not list
    stays as it was, saying so, and goes only once a read that lists the kind
    whole no longer finds the component."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        Config.LUCIDCHART_DESIGN_REFERENCE_TYPE = 7
        self.server = FakeArdoq()
        self.azure = self.server.create_workspace("Azure")
        self.designs = self.server.create_workspace("Designs")
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )
        self.memory = Memory()
        self.unread: Dict[str, Any] = {}
        self.marks: Dict[str, Any] = {}
        self.withheld: Dict[str, Any] = {}

    def run_on(
        self,
        day: int,
        tree: List[ResourceNode],
        unread: Sequence[str] = (),
        optional: Sequence[str] = (),
        designs: Optional[List[ResourceNode]] = None,
        deletion: bool = True,
        untyped: int = 0,
        bronze: str = "kept",
    ) -> Any:
        azure = TreeStub(tree, "Azure", workspace=self.azure)
        azure._report = dataclasses.replace(
            azure._report, optional_resource_types=frozenset(optional)
        )
        azure._report = dataclasses.replace(
            azure._report, unread_resource_types=frozenset(unread), untyped_resources=untyped
        )
        read = bound_design() if designs is None else designs
        lucid = DesignStub(read, "Lucidchart", workspace=self.designs)
        flags = FakeFlags(**{**ON, FF_FEATURE_ALIGNER_ORPHAN_DELETION: deletion})
        manager = bare_manager([lucid, azure], flags)
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.unread_kinds = self.unread
        manager.state.orphan_marks = self.marks
        manager.state.withheld = self.withheld
        manager.state.canonical = MagicMock()
        manager.state.audit = MagicMock()
        manager.handoff.keep_canonical = MagicMock()  # type: ignore[method-assign]
        self.memory.attach(manager)
        if bronze == "lost":
            self.memory.bronze.pop("Azure_tree", None)
        elif bronze == "unreadable":
            as_mock(manager.state.store.read_source_raw).side_effect = IntegrationError("down")
        with patch("ardoq_sync.sync.manager_trees.utc_now", return_value=DAY + timedelta(days=day)):
            manager.trees.push_model_trees()
            reconcile_links([LINK_STEPS_BY_NAME["design"]], manager.trees.run)
        self.assertFalse(manager.state.push_failures)
        return manager

    def links(self) -> List[Dict[str, Any]]:
        return [r for r in self.server.references_in(self.designs) if r.get("type") == 7]

    def machine(self) -> Optional[Dict[str, Any]]:
        return self.server.component_named(self.azure, "api-vm")

    def linked_to_the_machine(self) -> Dict[str, Any]:
        machine = self.machine()
        assert machine is not None
        (link,) = self.links()
        self.assertEqual(link["target"], machine["_id"])
        return dict(link)

    def test_a_kind_refused_keeps_the_link_saying_so_until_it_is_listed_whole(self) -> None:
        # Not carried: no read of the kind was kept. Carried: the last read is in
        # the tree, saying so, and takes no part in making a link.
        for case, optional in (("not carried", ()), ("carried", (VIRTUAL_MACHINE,))):
            with self.subTest(case=case):
                self.setUp()
                self.run_on(0, estate_tree(), optional=optional)
                before = self.linked_to_the_machine()
                self.assertEqual(before["description"], design.RESOURCE_LINK_NAME)
                with (
                    self.assertLogs("ardoq_sync.sync.client.ArdoqClient", "WARNING") as warned,
                    self.assertLogs("ardoq_sync.audit", "INFO") as audit,
                ):
                    self.run_on(1, without_machine(), unread=[VIRTUAL_MACHINE], optional=optional)
                self.assertIn(
                    "1 kept to components of a kind their source could not list this run",
                    "\n".join(warned.output),
                )
                spared = [
                    event
                    for event in (json.loads(r.getMessage()) for r in audit.records)
                    if event["event"] == "cross_workspace_links.spared"
                ]
                self.assertEqual(
                    [(e["workspace_id"], e["reference_type"], e["count"]) for e in spared],
                    [(self.designs, "7", "1")],
                )
                after = self.linked_to_the_machine()
                described = after.pop("description")
                self.assertEqual(after, {k: v for k, v in before.items() if k != "description"})
                head, line = described.split("\n")
                self.assertEqual(head, design.RESOURCE_LINK_NAME)
                self.assertTrue(line.startswith("Not read since "), line)
                self.assertTrue(line.endswith("this reference is kept as it was."), line)
                # Listed whole, and the machine is not there: the link goes as any
                # other whose resource the tree lacks, the machine's grace aside.
                self.run_on(2, without_machine(), optional=optional)
                self.assertEqual(self.links(), [])
                self.assertIsNotNone(self.machine())

    def test_a_read_of_something_of_no_type_keeps_every_link_into_its_source(self) -> None:
        # The read may lack a component of any kind, whatever the last Bronze
        # copy held: kept, lost or unreadable, the link to the machine stays.
        for bronze in ("kept", "lost", "unreadable"):
            with self.subTest(bronze=bronze):
                self.setUp()
                self.run_on(0, estate_tree())
                before = self.linked_to_the_machine()
                manager = self.run_on(1, without_machine(), untyped=1, bronze=bronze)
                self.assertTrue(manager.trees.run.gaps.holds_every_type("Azure"))
                after = self.linked_to_the_machine()
                described = after.pop("description")
                self.assertEqual(after, {k: v for k, v in before.items() if k != "description"})
                if bronze != "unreadable":
                    # A source whose links keep what they had is not reconciled.
                    self.assertEqual(
                        described,
                        f"{design.RESOURCE_LINK_NAME}\n"
                        f"{not_read_link_line((DAY + timedelta(days=1)).date().isoformat())}",
                    )
                # A read that names a type for everything, without the machine.
                self.run_on(2, without_machine())
                self.assertEqual(self.links(), [])

    def test_a_link_kept_so_and_made_again_no_longer_says_so(self) -> None:
        self.run_on(0, estate_tree())
        before = self.linked_to_the_machine()
        self.run_on(1, without_machine(), unread=[VIRTUAL_MACHINE])
        self.assertIn("\n", self.linked_to_the_machine()["description"])
        self.run_on(2, estate_tree())
        self.assertEqual(self.linked_to_the_machine(), before)

    def test_a_link_to_a_kind_that_was_read_goes_while_another_kind_is_not_read(self) -> None:
        self.run_on(0, estate_tree())
        self.assertEqual(len(self.links()), 1)
        # The machine is not there and its kind was listed; the networks were not.
        self.run_on(1, without_machine(), unread=["Microsoft.Network/virtualNetworks"])
        self.assertEqual(self.links(), [])

    def read_billing(self, day: int, machines: int, deletion: bool = True) -> Dict[str, str]:
        """One run of ``machines`` machines against a design of Billing: the
        comparison's status and detail, and Billing's status."""
        designs = [
            make_node("doc", "Designs", 0, "Lucidchart", resource_type="LucidchartDocument"),
            element("e9", "Billing", dog_tag_apm="APM00009"),
        ]
        self.run_on(day, machine_estate(machines), designs=designs, deletion=deletion)
        root = next(n for n in designs if n.id == design.CONSISTENCY_NODE_ID)
        return {
            "status": str(root.extra_fields[design.COMPARISON_STATUS_FIELD]),
            "detail": str(root.extra_fields[design.FINDING_DETAIL_FIELD]),
            "billing": str(designs[1].extra_fields[design.RUNNING_STATUS_FIELD]),
        }

    def test_a_running_read_the_aligners_breaker_withholds_is_compared_in_part(self) -> None:
        read = self.read_billing
        self.assertEqual(read(0, 10)["status"], design.COMPARED_WHOLE)
        # Six of ten machines gone at once: the aligner withholds Azure's orphans,
        # and the machine that runs Billing may only not have been read.
        with self.assertLogs("ardoq_sync.sync.aligner", "WARNING") as logs:
            held = read(1, 4)
        self.assertIn("orphan deletion withheld", "\n".join(logs.output))
        self.assertEqual(held["status"], design.COMPARED_IN_PART)
        self.assertIn("held back this run as a read that may be partial: Azure", held["detail"])
        self.assertEqual(held["billing"], design.NOT_OBSERVABLE)
        self.assertNotIn("Designed, not running", repr(self.server.components_in(self.designs)))
        # The machines are back: the read is whole, and so is the comparison.
        whole = read(2, 10)
        self.assertEqual(whole["status"], design.COMPARED_WHOLE)
        self.assertEqual(whole["billing"], design.RUNNING)

    def test_a_word_withheld_at_an_earlier_push_is_named_until_it_is_answered(self) -> None:
        held = "held back this run as a read that may be partial: Azure"
        standing = "withheld at an earlier push and not answered: Azure"
        self.read_billing(0, 10)
        with self.assertLogs("ardoq_sync.sync.aligner", "WARNING"):
            this_run = self.read_billing(1, 4)
        self.assertIn(held, this_run["detail"])
        self.assertNotIn(standing, this_run["detail"])
        # Orphan deletion is turned off: no push answers the word the aligner
        # gave, so it stands, though this run's read is whole again, and it is
        # named for what it is, not as this run's.
        for day, machines in ((2, 4), (3, 10)):
            with self.subTest(day=day, machines=machines):
                later = self.read_billing(day, machines, deletion=False)
                self.assertEqual(later["status"], design.COMPARED_IN_PART)
                self.assertIn(standing, later["detail"])
                self.assertNotIn("held back this run", later["detail"])
        # Turned back on, the next push of a whole read answers it.
        answered = self.read_billing(4, 10)
        self.assertEqual(answered["status"], design.COMPARED_WHOLE)
        self.assertEqual(answered["billing"], design.RUNNING)


class TestWhichLinksAKindNotReadKeeps(unittest.TestCase):
    def test_a_kind_unread_everywhere_or_where_a_component_cannot_be_placed(self) -> None:
        unread = UnreadKinds(
            {"Azure": {VIRTUAL_MACHINE: "Not read since 2026-12-01: x"}},
            {"Azure": {VIRTUAL_MACHINE: frozenset({"listed-vm"})}},
        )
        line = "Not read since 2026-12-01: x"
        self.assertEqual(unread.line_for(("Azure", VIRTUAL_MACHINE, "api-vm")), line)
        self.assertEqual(unread.line_for(("Azure", VIRTUAL_MACHINE, None)), line)
        # It stood under a root that listed the kind whole this run.
        self.assertIsNone(unread.line_for(("Azure", VIRTUAL_MACHINE, "listed-vm")))
        self.assertIsNone(unread.line_for(("Azure", "Microsoft.Network/virtualNetworks", "hub")))
        self.assertIsNone(unread.line_for(("AWS", VIRTUAL_MACHINE, "api-vm")))
        self.assertIsNone(unread.line_for((None, None, "api-vm")))
        everywhere = UnreadKinds({"Azure": {VIRTUAL_MACHINE: line}})
        self.assertEqual(everywhere.line_for(("Azure", VIRTUAL_MACHINE, "listed-vm")), line)

    def test_a_source_that_names_its_kinds_in_no_set_case_is_matched_in_any(self) -> None:
        line = "Not read since 2026-12-01: x"
        lower = ("Azure", VIRTUAL_MACHINE.lower(), "api-vm")
        folded = UnreadKinds({"Azure": {VIRTUAL_MACHINE: line}}, folded=("Azure",))
        self.assertEqual(folded.line_for(lower), line)
        self.assertEqual(folded.line_for(("Azure", VIRTUAL_MACHINE.upper(), "api-vm")), line)
        # Another source's kinds that differ in case are two kinds.
        self.assertIsNone(UnreadKinds({"Azure": {VIRTUAL_MACHINE: line}}).line_for(lower))
        whole = UnreadKinds(
            {"Azure": {VIRTUAL_MACHINE: line}},
            {"Azure": {VIRTUAL_MACHINE: frozenset({"listed-vm"})}},
            folded=("Azure",),
        )
        self.assertIsNone(whole.line_for(("Azure", VIRTUAL_MACHINE.lower(), "listed-vm")))

    def test_only_what_is_not_linked_is_kept_and_described(self) -> None:
        existing = {("d", "vm"): "r1", ("d", "hub"): "r2", ("d", "back"): "r3"}
        ends = {
            "vm": ("Azure", VIRTUAL_MACHINE, "api-vm"),
            "hub": ("Azure", "Microsoft.Network/virtualNetworks", "hub"),
            "back": ("Azure", VIRTUAL_MACHINE, "back-vm"),
        }
        descriptions = {"r1": "Designs", "r2": "Designs", "r3": "Designs\nNot read since x: y"}
        unread = UnreadKinds({"Azure": {VIRTUAL_MACHINE: "Not read since 2026-12-01: z"}})
        stale, kept, described = keep_unread(
            existing, {("d", "back")}, {("d", "vm"), ("d", "hub")}, descriptions, ends, unread
        )
        self.assertEqual(stale, {("d", "hub")})
        self.assertEqual(kept, {("d", "vm")})
        self.assertEqual(
            described,
            [("r3", "Designs"), ("r1", "Designs\nNot read since 2026-12-01: z")],
        )

    def test_the_tree_stage_hands_the_links_what_stood_where_a_kind_was_listed(self) -> None:
        azure = TreeStub(azure_tree(), "Azure", workspace="ws-azure")
        azure._report = dataclasses.replace(
            azure._report, unread_resource_types_by_root={"sub": frozenset({VIRTUAL_MACHINE})}
        )
        lucid = DesignStub(design_tree(), "Lucidchart", workspace="ws-design")
        trees: Any = bare_manager([lucid, azure], FakeFlags(**ON)).trees
        trees.run.design.start_run([lucid, azure])
        trees.run.state.unread_kinds["ws-azure|Azure"] = {
            "kinds": {VIRTUAL_MACHINE: {"last_read": "2026-11-30T08:00:00+00:00"}}
        }
        with patch.object(
            trees.run.gaps, "listed_whole", return_value={VIRTUAL_MACHINE: {"listed-vm": "sub"}}
        ):
            trees.observe(azure, without_machine())
        unread = trees.run.design._unread_of(["Azure"])
        line = unread.line_for(("Azure", VIRTUAL_MACHINE, "api-vm"))
        self.assertTrue(line.startswith("Not read since 2026-11-30: "), line)
        self.assertIsNone(unread.line_for(("Azure", VIRTUAL_MACHINE, "listed-vm")))
        self.assertEqual(trees.run.design._unread_of(["ServiceNow"]), UnreadKinds())

    def test_nothing_is_linked_to_what_a_source_did_not_read_this_run(self) -> None:
        azure = azure_tree()
        azure[2].extra_fields[NOT_READ_SINCE_FIELD] = "2026-12-01"
        snow = servicenow_tree()
        snow[0].extra_fields[NOT_READ_SINCE_FIELD] = "2026-12-01"
        index = RuntimeResourceIndex()
        index.add_tree("Azure", azure)
        machine = {design.BINDING_PROVIDER_FIELD: "azure", design.BINDING_RESOURCE_FIELD: VM_ID}
        pushed = {
            "Azure": azure,
            "ServiceNow": snow,
            "Lucidchart": [*design_tree(), element("v", "API machine", **machine)],
        }
        workspaces = {"Azure": "ws-azure", "ServiceNow": "ws-snow"}
        plans = design_link_plans(pushed, index, workspaces.get)
        linked = [(link.source.id, link.target.id) for link in plans["ws-azure"].links]
        # The network was read this run; the machine is the last read, carried.
        self.assertEqual(linked, [("n", "vnet")])
        self.assertEqual(plans["ws-snow"].links, [])


class TestTheFieldsFollowTheConnectorsDecision(ConfigSandbox):
    """The flag is read once, as the Lucidchart connector is built. The fields the
    Ardoq clients own, and what the readiness check after the pushes asks for,
    follow that decision, though the flag is switched once it is read."""

    REGISTRY = dict(design.DESIGN_ATTRIBUTE_FIELDS)

    def handed(
        self, on_when_built: Optional[bool], sources: Optional[Sequence[str]] = None
    ) -> EngineSettings:
        """The settings the Ardoq clients are built with, the connector built with
        the flag ``on_when_built``, or none built when None; ``sources`` limits
        the run as ``--sources`` does."""
        _, flags, clients = self.built(on_when_built, sources)
        self.assertEqual(flags.calls.count(FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE), 1)
        settings: EngineSettings = clients.call_args.kwargs["settings"]
        return settings

    def built(
        self, on_when_built: Optional[bool], sources: Optional[Sequence[str]] = None
    ) -> Tuple[SyncManager, FakeFlags, MagicMock]:
        """A manager whose Lucidchart connector is built with the flag
        ``on_when_built``, which is switched as soon as it is read, its flags, and
        the double its Ardoq clients were built from. The readiness check is on."""
        flags = FakeFlags(
            **{
                FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: bool(on_when_built),
                FF_FEATURE_ARDOQ_READINESS_AUDIT: True,
            }
        )

        def discover(read: Any, *_: Any) -> List[Any]:
            built = read.is_enabled(FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE, default=False)
            flags._overrides[FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE] = not built
            if on_when_built is None:
                return []
            return [
                FakeConnector("Lucidchart", "ws-design", design_workspace=built),
                FakeConnector("Azure", "ws-azure"),
            ]

        clients = MagicMock()
        seams = {
            "DatabricksStore": MagicMock(),
            "discover_connectors": MagicMock(side_effect=discover),
            "build_enricher": MagicMock(return_value=None),
            "build_publisher": MagicMock(return_value=None),
            "build_read_model_publisher": MagicMock(return_value=None),
            "ArdoqMultiClient": clients,
        }
        full = dataclasses.replace(
            EngineSettings(),
            attribute_registry=self.REGISTRY,
            attribute_registry_defaults=frozenset(self.REGISTRY),
        )
        with contextlib.ExitStack() as stack:
            for name, seam in seams.items():
                stack.enter_context(patch(f"ardoq_sync.sync.manager.{name}", seam))
            stack.enter_context(
                patch(
                    "ardoq_sync.canonical.orchestrator.build_canonical_publisher",
                    return_value=None,
                )
            )
            manager = SyncManager(flags, sources, settings=full)
        return manager, flags, clients

    def test_the_fields_follow_the_connector_and_not_the_flag_read_again(self) -> None:
        self.assertEqual(self.handed(True).attribute_registry, self.REGISTRY)
        self.assertEqual(self.handed(False).attribute_registry, {})

    def test_without_a_lucidchart_connector_the_sync_owns_none_of_them(self) -> None:
        self.assertEqual(self.handed(None).attribute_registry, {})

    def test_a_run_that_leaves_the_designs_out_still_owns_them(self) -> None:
        # The connector was built to read the designs; leaving it out of one run
        # does not hand their fields back.
        self.assertEqual(self.handed(True, ["Azure"]).attribute_registry, self.REGISTRY)
        self.assertEqual(self.handed(False, ["Azure"]).attribute_registry, {})

    def test_the_readiness_check_asks_for_what_the_run_wrote(self) -> None:
        # The flag is switched after the connector read it, before the check.
        for on in (True, False):
            with self.subTest(on=on):
                manager, flags, _ = self.built(on)
                with patch("ardoq_sync.sync.ardoq_readiness.ArdoqReadinessAuditor") as auditor:
                    manager.handoff.record_ardoq_readiness()
                products = auditor.call_args.kwargs["products"]
                self.assertEqual(design.PRODUCT_DESIGN in products, on)
                self.assertEqual(flags.calls.count(FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE), 1)
                self.assertIn(FF_FEATURE_ARDOQ_READINESS_AUDIT, flags.calls)


class TestRegistries(unittest.TestCase):
    def test_a_design_element_takes_its_levels_type_and_a_drawing_keeps_its_own(self) -> None:
        container = element("a", "API")
        self.assertIn(
            "Lucidchart_LucidDesignContainer", ArdoqModelMapper.type_registry_keys(container)
        )
        self.assertEqual(DEFAULT_TYPE_REGISTRY["Lucidchart_LucidDesignContainer"], "Container")
        self.assertEqual(DEFAULT_TYPE_REGISTRY["Lucidchart_LucidchartShape"], "Diagram Element")
        self.assertEqual(DEFAULT_TYPE_REGISTRY["Lucidchart_LucidDesignFinding_1"], "Design Finding")
        self.assertEqual(
            DEFAULT_TYPE_REGISTRY["Lucidchart_LucidDesignConsistency_0"], "Design Consistency"
        )

    def test_the_fields_are_the_syncs_only_while_the_flag_is_on(self) -> None:
        registry = {name: DEFAULT_ATTRIBUTE_REGISTRY[name] for name in design.DESIGN_ATTRIBUTES}
        self.assertEqual(registry, design.DESIGN_ATTRIBUTE_FIELDS)
        # With the VMware dependencies and the ServiceNow decisions off, their
        # reference types are none of the sync's either (ADR 0064, ADR 0084):
        # left unset, only these fields are at stake.
        full = dataclasses.replace(
            EngineSettings(),
            attribute_registry=registry,
            attribute_registry_defaults=frozenset(registry),
            vmware_dependency_reference_type=None,
            servicenow_decision_reference_type=None,
        )
        on = ardoq_settings(FakeFlags(**ON), full)
        self.assertIs(on, full)
        for flags in (FakeFlags(), FakeFlags(**{FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: True})):
            with self.subTest(flags=flags._overrides):
                off = ardoq_settings(flags, full)
                self.assertEqual(off.attribute_registry, {})
                self.assertEqual(off.attribute_registry_defaults, frozenset())
        # A field the operator published under one of the names stays the operator's.
        published = dataclasses.replace(
            full, attribute_registry_defaults=frozenset(registry) - {design.KIND_FIELD}
        )
        kept = ardoq_settings(FakeFlags(), published)
        self.assertEqual(kept.attribute_registry, {design.KIND_FIELD: "Design_Kind"})

    def test_the_designs_are_switched_on_as_a_product(self) -> None:
        self.assertIn(design.PRODUCT_DESIGN, SERVICENOW_PRODUCTS)

    def test_a_check_of_its_own_asks_for_the_designs_only_with_the_connector_on(self) -> None:
        # The readiness audit run by itself has no connector's decision to
        # follow: the designs are the Lucidchart connector's reading, so the
        # design flag alone switches nothing on.
        self.assertEqual(
            FLAG_NEEDS[FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE], FF_CONNECTOR_LUCIDCHART
        )
        alone = FakeFlags(**{FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: True})
        self.assertNotIn(design.PRODUCT_DESIGN, products_switched_on(alone))
        self.assertIn(design.PRODUCT_DESIGN, products_switched_on(FakeFlags(**ON)))
        # A run follows what its connector decided, whatever the flags say now.
        decided = {FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: True}
        self.assertIn(design.PRODUCT_DESIGN, products_switched_on(alone, decided))


class TestGeneratedPackages(unittest.TestCase):
    """The Standard Import packages draw in Lucidchart what Ardoq's own integration
    draws from a viewpoint, so a repository that uses it builds none."""

    def run_cli(self, *argv: str) -> "tuple[int, str]":
        out = io.StringIO()
        with redirect_stdout(out):
            code = diagrams.main([str(EXAMPLE_REPOSITORY), *argv])
        return code, out.getvalue()

    def test_without_the_option_the_package_is_built_as_before(self) -> None:
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        self.assertEqual(self.run_cli("--out", out_dir)[0], 0)
        self.assertIn(diagrams.LUCID_WORKSPACE_FILE, os.listdir(out_dir))

    def test_with_the_option_no_package_is_built_and_the_rest_is_unchanged(self) -> None:
        with_package = tempfile.mkdtemp()
        without = tempfile.mkdtemp()
        for made in (with_package, without):
            self.addCleanup(shutil.rmtree, made, ignore_errors=True)
        self.run_cli("--out", with_package)
        self.assertEqual(self.run_cli("--out", without, "--no-lucid")[0], 0)
        self.assertEqual(
            sorted(os.listdir(without)),
            sorted(set(os.listdir(with_package)) - {diagrams.LUCID_WORKSPACE_FILE}),
        )
        self.assertEqual(self.run_cli("--out", without, "--no-lucid", "--check")[0], 0)

    def test_a_package_left_checked_in_is_reported_as_left_over(self) -> None:
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        self.run_cli("--out", out_dir)
        code, out = self.run_cli("--out", out_dir, "--no-lucid", "--check")
        self.assertEqual(code, 1)
        self.assertIn("workspace.lucid is no view of the model any more; delete it", out)

    def test_the_product_views_take_the_same_switch(self) -> None:
        catalog = synthesize_product_catalog(inventory())
        self.assertIn(LUCID_PRODUCTS_FILE, render_product_diagrams(catalog))
        without = render_product_diagrams(catalog, lucid_package=False)
        self.assertNotIn(LUCID_PRODUCTS_FILE, without)
        self.assertEqual(
            set(without), set(render_product_diagrams(catalog)) - {LUCID_PRODUCTS_FILE}
        )


class FakeResponseIsUsed(unittest.TestCase):
    def test_the_documented_line_shape_is_what_the_fake_returns(self) -> None:
        # Lucid's Document Contents reference: a line holds id, endpoint1,
        # endpoint2, textAreas, customData and linkedData.
        self.assertEqual(
            sorted(labelled("l", "a", "b", "t")),
            ["customData", "endpoint1", "endpoint2", "id", "linkedData", "textAreas"],
        )
        self.assertEqual(FakeResponse(200, []).status_code, 200)


if __name__ == "__main__":
    unittest.main()
