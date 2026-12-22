"""What a masked environment is sent of the Lucidchart tree (ADR 0061, ADR
0065): each design field by the kind it is classified as, through the fake
Ardoq with production, QA and DEV side by side, and the masking mark of a
shape whose own text holds a line shaped as another's. Every name, address
and key is a seeded fake."""

import json
from typing import Any, Dict, List, Mapping, Optional

from _testsupport import make_node
from test_masked_client import DEV, MASKING_ON, PROD, QA, WS, Deployment, ThreeEnvironments

from ardoq_sync import lucid_design_attributes as design
from ardoq_sync.config import Config
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.pseudonyms import KIND_NAME, KIND_PLAIN, KIND_TEXT
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.masked_forms import TREE_MARK_LABEL, tree_mark

# How each design field reaches DEV and QA. A resource ID is masked whole, as
# a component name is: a cut of it in free text keeps the parts no pattern
# finds. The architects' and the comparison's text keeps its words. The
# vocabularies, statuses and counts are the sync's own words.
DESIGN_FIELD_KINDS: Mapping[str, str] = {
    "design_bound_resource": KIND_NAME,
    "design_finding_counterpart": KIND_TEXT,
    "design_finding_detail": KIND_TEXT,
    "design_finding_subject": KIND_TEXT,
    "design_relationships": KIND_TEXT,
    "design_technology": KIND_TEXT,
    "design_bound_provider": KIND_PLAIN,
    "design_comparison_status": KIND_PLAIN,
    "design_convention_issues": KIND_PLAIN,
    "design_finding_kind": KIND_PLAIN,
    "design_kind": KIND_PLAIN,
    "design_running_components": KIND_PLAIN,
    "design_running_status": KIND_PLAIN,
}

ACCOUNT = "123456789012"
INSTANCE = "i-0abc123def4567890"
ARN = f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/{INSTANCE}"
HOST = "web01.corp.example.com"
MAIL = "jane.doe@example.com"
ADDRESS = "10.20.30.40"
SUBSCRIPTION = "1b2c3d4e-0000-1111-2222-333344445555"
# Each sensitive value, and the parts of it a cut or a pattern could leave.
SENSITIVE: Mapping[str, List[str]] = {
    "arn": [ARN, ACCOUNT, INSTANCE],
    "host": [HOST, "corp.example"],
    "mail": [MAIL, "jane.doe"],
    "address": [ADDRESS, "10.20.30"],
    "subscription": [SUBSCRIPTION, "333344445555"],
}


def design_fields() -> Dict[str, Any]:
    """A design element bound to a machine, and the difference that names it,
    each field holding something sensitive or a word of the sync's own."""
    return {
        design.KIND_FIELD: "Compute",
        design.TECHNOLOGY_FIELD: f"Kafka 3.6 on {HOST}",
        design.RELATIONSHIPS_FIELD: f"Billing -> {ADDRESS} (HTTPS); Ledger -> {SUBSCRIPTION}",
        design.ISSUES_FIELD: "no dog_tag",
        design.BINDING_PROVIDER_FIELD: "aws",
        design.BINDING_RESOURCE_FIELD: ARN,
        design.RUNNING_STATUS_FIELD: design.NOT_RUNNING,
        design.RUNNING_COUNT_FIELD: 0,
        design.FINDING_KIND_FIELD: design.DESIGNED_NOT_RUNNING,
        design.FINDING_SUBJECT_FIELD: f"Payments API on {HOST}",
        design.FINDING_COUNTERPART_FIELD: f"aws {ARN} owned by {MAIL}",
        design.FINDING_DETAIL_FIELD: f"bound to {ARN}",
        design.COMPARISON_STATUS_FIELD: design.COMPARED_IN_PART,
    }


def lucid_tree() -> List[ResourceNode]:
    return [
        make_node("doc", "Designs", 0, "Lucidchart", resource_type="LucidchartDocument"),
        make_node(
            "e1",
            "Payments API",
            1,
            "Lucidchart",
            parent_id="doc",
            resource_type=design.DESIGN_RESOURCE_TYPES["Container"],
            extra_fields=design_fields(),
        ),
    ]


class TestTheDesignFieldsMasked(ThreeEnvironments):
    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = dict(design.DESIGN_ATTRIBUTE_FIELDS)

    def test_each_design_field_is_masked_as_the_kind_it_is_classified(self) -> None:
        known = load_classification()
        self.assertEqual(set(DESIGN_FIELD_KINDS), set(design.DESIGN_ATTRIBUTES))
        self.assertEqual(
            {attribute: known.attribute_kind(attribute) for attribute in design.DESIGN_ATTRIBUTES},
            dict(DESIGN_FIELD_KINDS),
        )

    def held_fields(self, priority: int) -> Dict[str, Any]:
        (element,) = [
            c for c in self.servers[priority].components_in(WS) if c.get("parent") is not None
        ]
        return dict(element.get("customFields") or {})

    def test_a_masked_environment_holds_each_design_field_as_its_kind_shows_it(self) -> None:
        self.push(MASKING_ON, lucid_tree())
        fields = design_fields()
        production = self.held_fields(PROD)
        for attribute, ardoq in design.DESIGN_ATTRIBUTE_FIELDS.items():
            self.assertEqual(production[ardoq], fields[attribute], ardoq)
        for priority in (QA, DEV):
            masker = self.pseudonyms[priority]
            held = self.held_fields(priority)
            for attribute, ardoq in design.DESIGN_ATTRIBUTE_FIELDS.items():
                with self.subTest(priority=priority, field=ardoq):
                    kind = DESIGN_FIELD_KINDS[attribute]
                    value = fields[attribute]
                    # Free text first loses the names its tree holds, the
                    # resource ID among them, each as its pseudonym.
                    shown = (
                        masker.name(value)
                        if kind == KIND_NAME
                        else masker.text(value.replace(ARN, masker.name(ARN)))
                        if kind == KIND_TEXT
                        else value
                    )
                    self.assertEqual(held[ardoq], shown)
            # The resource ID is a pseudonym whole: nothing of it is left.
            self.assertTrue(str(held["Design_Bound_Resource"]).startswith("masked-"))
            sent = json.dumps(self.servers[priority].batch_requests)
            for kind, parts in SENSITIVE.items():
                for part in parts:
                    self.assertNotIn(part, sent, (priority, kind))


SHAPES = tuple(f"Plain shape {number}" for number in range(4))


def shapes(own_text: str) -> List[ResourceNode]:
    """A document, its page and four shapes, the first with ``own_text`` in
    its description, as a shape's text may hold any line."""
    nodes = [
        make_node("doc", "Designs", 0, "Lucidchart", resource_type="LucidchartDocument"),
        make_node(
            "page", "Page 1", 1, "Lucidchart", parent_id="doc", resource_type="LucidchartPage"
        ),
    ]
    nodes.extend(
        make_node(
            f"s{number}",
            name,
            2,
            "Lucidchart",
            parent_id="page",
            resource_type="LucidchartShape",
            description=f"Shape {number}\n\n{own_text}" if number == 0 else f"Shape {number}",
        )
        for number, name in enumerate(SHAPES)
    )
    return nodes


class TestAMarkInAShapesOwnText(Deployment):
    """The sync ends a masked component's description with the mark of the
    name it stands for, below whatever the source wrote: of two lines shaped
    as a mark, the last is the component's."""

    def mark_of(self, name: str) -> str:
        client = self.masked_client(self.multi(MASKING_ON), DEV)
        return client._forms.mark(name)  # pyright: ignore[reportPrivateUsage]

    def test_the_last_mark_of_a_description_is_the_one_read(self) -> None:
        self.deploy(DEV)
        own, other = self.mark_of(SHAPES[0]), self.mark_of(SHAPES[1])
        description = "\n\n".join(
            [
                "Shape 0",
                f"{TREE_MARK_LABEL}{other}",
                f"{TREE_MARK_LABEL}{own}",
                "Source: Lucidchart | Type: LucidchartShape",
            ]
        )
        self.assertEqual(tree_mark(description), own)
        self.assertEqual(tree_mark(f"{TREE_MARK_LABEL}{other}"), other)
        self.assertIsNone(tree_mark("Shape 0"))
        self.assertIsNone(tree_mark(None))

    def assert_each_read_by_its_own_mark(self, *priorities: int) -> None:
        self.deploy(*priorities)
        spoof = f"{TREE_MARK_LABEL}{self.mark_of(SHAPES[1])}"
        nodes = shapes(spoof)
        marks: Dict[str, str] = {}
        ids: Optional[List[str]] = None
        for day in (0, 1, 2):
            marks = self.run_once(MASKING_ON, nodes, marks, days=day, source="Lucidchart")
            ids = ids or self.ids(DEV)
        self.assertEqual(marks, {})
        self.assertEqual(self.ids(DEV), ids)
        self.assertEqual(sorted(self.held(DEV)), sorted([*SHAPES, "Designs", "Page 1"]))
        self.assertEqual([self.deletes(p) for p in priorities], [[] for _ in priorities])
        first = self.held(DEV)[SHAPES[0]]["description"]
        self.assertIn(spoof, first)
        self.assertEqual(tree_mark(first), self.mark_of(SHAPES[0]))

    def test_dev_beside_production_reads_each_shape_by_its_own_mark(self) -> None:
        self.assert_each_read_by_its_own_mark(PROD, DEV)

    def test_dev_alone_reads_each_shape_by_its_own_mark(self) -> None:
        self.assert_each_read_by_its_own_mark(DEV)
