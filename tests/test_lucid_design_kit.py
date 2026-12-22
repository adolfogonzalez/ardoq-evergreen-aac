"""The ready-made C4 shapes for Lucidchart (ADR 0065): every shape of the kit is
read by the Lucidchart connector as a design element with nothing to correct,
the kit offers every level and kind the conventions name, and the package that
is checked in is the one the data file yields."""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, Dict, List, Tuple

from _lucid_schema import schema_errors
from test_connector_lucidchart import (
    BASE,
    DOC_A,
    DOC_B,
    FakeLucid,
    contents,
    document,
    page,
    shape,
    unpaced,
)
from test_lucid_design_workspace import FakeRun, connectors

from ardoq_sync import lucid_design_attributes as design
from ardoq_sync.architecture import design_kit, diagrams
from ardoq_sync.architecture import lucid_import as lucid
from ardoq_sync.architecture.design_consistency import is_design_element
from ardoq_sync.connectors.lucidchart import LucidchartConnector, node_id
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.design_workspace import DesignWorkspace
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_INVALID_FIELD

REPO_ROOT = Path(__file__).resolve().parents[1]
CHECKED_IN = REPO_ROOT / "examples" / "lucid-design-kit"
ARN = "arn:aws:sqs:eu-west-1:000000000000:orders"

Shape = Dict[str, Any]


def kit_shapes() -> List[Shape]:
    """Every shape of the packaged kit, as Standard Import holds it."""
    pages = lucid.document(design_kit.packaged_kit())["pages"]
    return [item for kit_page in pages for item in kit_page["shapes"]]


def data_of(kit_shape: Shape) -> Dict[str, str]:
    return {pair["key"]: pair["value"] for pair in kit_shape["customData"]}


def copied(filled: Dict[str, str]) -> Dict[str, Any]:
    """A page of an architect's own, holding every shape of the kit as copied into
    it with ``filled`` typed into each one's custom data. The page is not the
    kit's, so it carries no marker. Built from Lucid's published document
    contents, not recorded."""
    drawn = [
        shape(item["id"], item["text"], data={**data_of(item), **filled}) for item in kit_shapes()
    ]
    return page("p1", shapes=drawn)


def kit_pages() -> List[Dict[str, Any]]:
    """The kit document as Get Document Contents is documented to return it: each
    page with its shapes and its own ``customData``, pairs of ``name`` and
    ``value``. The package is written in the import format, whose pairs are of
    ``key`` and ``value``; that the ``key`` imported is the ``name`` returned is
    the one step here that Lucid's documentation does not state and that no live
    import has confirmed (docs/testing.md)."""
    pages: List[Dict[str, Any]] = []
    built = lucid.document(design_kit.packaged_kit())["pages"]
    for index, kit_page in enumerate(built):
        returned = page(
            kit_page["id"],
            kit_page["title"],
            index,
            shapes=[
                shape(item["id"], item["text"], data=data_of(item)) for item in kit_page["shapes"]
            ],
        )
        returned["customData"] = [
            {"name": pair["key"], "value": pair["value"]} for pair in kit_page["customData"]
        ]
        pages.append(returned)
    return pages


def reader_of(documents: Dict[str, List[Dict[str, Any]]], on: bool = True) -> LucidchartConnector:
    fake = FakeLucid()
    fake.documents(*(document(document_id) for document_id in documents))
    for document_id, pages in documents.items():
        fake.serve(document_id, contents(document_id, *pages))
    return unpaced(
        LucidchartConnector("secret-key", BASE, session=fake.session, design_workspace=on)
    )


def read_back(filled: Dict[str, str]) -> List[Tuple[Shape, ResourceNode]]:
    """The kit's shapes as the connector reads them from an architect's page."""
    nodes = {node.id: node for node in reader_of({DOC_A: [copied(filled)]}).fetch_resource_tree()}
    return [(item, nodes[node_id("shape", DOC_A, "p1", item["id"])]) for item in kit_shapes()]


class TestTheKitAndTheReaderAgree(unittest.TestCase):
    def test_every_shape_is_a_design_element_with_nothing_to_correct(self) -> None:
        for item, node in read_back({design_kit.DOG_TAG_KEY: "APM00042"}):
            preset = data_of(item)
            with self.subTest(shape=item["text"]):
                self.assertNotIn(design.ISSUES_FIELD, node.extra_fields)
                self.assertNotIn(DOG_TAG_INVALID_FIELD, node.extra_fields)
                self.assertEqual(
                    node.resource_type, design.DESIGN_RESOURCE_TYPES[preset["c4_level"]]
                )
                self.assertEqual(
                    node.extra_fields.get(design.KIND_FIELD), preset["design_kind"] or None
                )
                self.assertEqual(node.extra_fields[DOG_TAG_APM_FIELD], "APM00042")

    def test_a_shape_as_it_is_shipped_has_nothing_to_correct_either(self) -> None:
        for item, node in read_back({}):
            with self.subTest(shape=item["text"]):
                self.assertNotIn(design.ISSUES_FIELD, node.extra_fields)
                self.assertNotIn(DOG_TAG_INVALID_FIELD, node.extra_fields)
                self.assertNotIn(DOG_TAG_APM_FIELD, node.extra_fields)
                self.assertNotIn(design.TECHNOLOGY_FIELD, node.extra_fields)
                self.assertNotIn(design.BINDING_PROVIDER_FIELD, node.extra_fields)

    def test_the_fields_left_empty_are_read_once_filled(self) -> None:
        filled = {"technology": "Amazon SQS", "provider": "aws", "resource_id": ARN}
        for item, node in read_back(filled):
            with self.subTest(shape=item["text"]):
                self.assertNotIn(design.ISSUES_FIELD, node.extra_fields)
                self.assertEqual(node.extra_fields[design.TECHNOLOGY_FIELD], "Amazon SQS")
                self.assertEqual(node.extra_fields[design.BINDING_PROVIDER_FIELD], "aws")
                self.assertEqual(node.extra_fields[design.BINDING_RESOURCE_FIELD], ARN)

    def test_every_shape_carries_each_field_of_the_conventions_in_one_order(self) -> None:
        self.assertEqual(
            design_kit.KIT_FIELDS,
            (
                "c4_level",
                "dog_tag",
                design.DESIGN_KIND_KEY,
                design.TECHNOLOGY_KEY,
                design.PROVIDER_KEY,
                design.RESOURCE_ID_KEY,
            ),
        )
        for item in kit_shapes():
            with self.subTest(shape=item["text"]):
                self.assertEqual(
                    tuple(pair["key"] for pair in item["customData"]), design_kit.KIT_FIELDS
                )
                preset = data_of(item)
                for empty in ("dog_tag", "technology", "provider", "resource_id"):
                    self.assertEqual(preset[empty], "")

    def test_the_kit_offers_every_level_and_every_kind(self) -> None:
        presets = [data_of(item) for item in kit_shapes()]
        self.assertEqual({preset["c4_level"] for preset in presets}, set(design.C4_LEVELS))
        self.assertEqual(
            {preset["design_kind"] for preset in presets} - {""}, set(design.DESIGN_KINDS)
        )
        # Each level is also there without a kind, for what the kinds do not name.
        self.assertTrue(
            {"Component", "Code", "DeploymentNode", "InfrastructureNode"}
            <= {preset["c4_level"] for preset in presets if not preset["design_kind"]}
        )


class TestTheKitDocumentIsNotADesign(unittest.TestCase):
    """The kit shared with the integration user by mistake designs nothing: its
    pages are marked, and a document with a marked page is left out of the read."""

    def test_each_page_of_the_package_is_marked_and_no_shape_is(self) -> None:
        marker = {"key": design.DESIGN_KIT_MARKER_KEY, "value": design.DESIGN_KIT_MARKER_VALUE}
        for kit_page in lucid.document(design_kit.packaged_kit())["pages"]:
            with self.subTest(page=kit_page["title"]):
                # Without "global", which would copy the pair onto every shape.
                self.assertEqual(kit_page["customData"], [marker])
        for item in kit_shapes():
            self.assertNotIn(design.DESIGN_KIT_MARKER_KEY, data_of(item))

    def test_the_kit_yields_no_record_no_node_and_one_log_line(self) -> None:
        reader = reader_of({DOC_A: kit_pages()})
        with self.assertLogs(level="WARNING") as logs:
            records = reader.fetch_data()
            nodes = reader.resource_tree_from(records)
        self.assertEqual((records, nodes), ([], []))
        self.assertEqual(reader.design_kits_skipped, 1)
        skipped = [entry for entry in logs.output if "C4 design kit itself" in entry]
        self.assertEqual(len(skipped), 1)
        self.assertIn("Skipped 1 Lucidchart document(s)", skipped[0])
        self.assertIn(DOC_A, skipped[0])

    def test_a_design_beside_the_kit_is_read_and_the_kit_is_not(self) -> None:
        filled = {design_kit.DOG_TAG_KEY: "APM00042"}
        reader = reader_of({DOC_A: kit_pages(), DOC_B: [copied(filled)]})
        nodes = reader.fetch_resource_tree()
        self.assertEqual(reader.design_kits_skipped, 1)
        self.assertEqual([node.id for node in nodes if DOC_A in node.id], [])
        elements = [node for node in nodes if is_design_element(node)]
        self.assertEqual(len(elements), len(kit_shapes()))
        for node in elements:
            self.assertNotIn(design.ISSUES_FIELD, node.extra_fields)
            self.assertEqual(node.extra_fields[DOG_TAG_APM_FIELD], "APM00042")

    def test_the_marker_is_known_however_its_key_is_written_and_only_with_its_value(self) -> None:
        for name, value, kit in (
            ("Ardoq-Sync Design Kit", design.DESIGN_KIT_MARKER_VALUE, True),
            (design.DESIGN_KIT_MARKER_KEY, f" {design.DESIGN_KIT_MARKER_VALUE}\n", True),
            # Any other value hides no document: not a page an architect marked.
            (design.DESIGN_KIT_MARKER_KEY, "0", False),
            (design.DESIGN_KIT_MARKER_KEY, "yes", False),
            (design.DESIGN_KIT_MARKER_KEY, "", False),
            ("design_kit_notes", "1", False),
        ):
            with self.subTest(name=name, value=value):
                marked = page("p1", shapes=[shape("s1", "A", data={"c4_level": "Code"})])
                marked["customData"] = [{"name": name, "value": value}]
                reader = reader_of({DOC_A: [marked]})
                self.assertEqual(bool(reader.fetch_resource_tree()), not kit)
                self.assertEqual(reader.design_kits_skipped, 1 if kit else 0)

    def test_the_reader_takes_only_the_pairs_the_contents_api_documents(self) -> None:
        # A page as documented: these fields and no other.
        marked = page("p1", shapes=[shape("s1", "A", data={"c4_level": "Code"})])
        self.assertEqual(
            sorted(marked), ["customData", "id", "index", "items", "linkedData", "title"]
        )
        # The import format's pair, of "key" and "value", is no pair of the
        # contents API's and is read as none: neither as the marker nor as data.
        marked["customData"] = [
            {"key": design.DESIGN_KIT_MARKER_KEY, "value": design.DESIGN_KIT_MARKER_VALUE}
        ]
        marked["items"]["shapes"][0]["customData"] = [{"key": "c4_level", "value": "Code"}]
        reader = reader_of({DOC_A: [marked]})
        nodes = reader.fetch_resource_tree()
        self.assertEqual(reader.design_kits_skipped, 0)
        self.assertTrue(nodes)
        self.assertEqual([node for node in nodes if is_design_element(node)], [])

    def test_with_the_design_workspace_off_the_kit_is_a_drawing_like_any_other(self) -> None:
        reader = reader_of({DOC_A: kit_pages()}, on=False)
        nodes = reader.fetch_resource_tree()
        self.assertEqual(reader.design_kits_skipped, 0)
        self.assertTrue(nodes)
        self.assertEqual([node for node in nodes if is_design_element(node)], [])

    def test_the_comparison_names_the_kit_it_left_out(self) -> None:
        reader = reader_of(
            {DOC_A: kit_pages(), DOC_B: [copied({design_kit.DOG_TAG_KEY: "APM00042"})]}
        )
        nodes = reader.fetch_resource_tree()
        designs = connectors(Lucidchart="ws-design")
        designs[0].design_kits_skipped = reader.design_kits_skipped
        stage = DesignWorkspace(FakeRun())
        stage.start_run(designs)
        with self.assertLogs(level="INFO") as logs:
            stage.stamp(design.SOURCE, nodes, {})
        (root,) = [node for node in nodes if node.id == design.CONSISTENCY_NODE_ID]
        note = "1 design kit document(s) skipped"
        self.assertIn(note, root.extra_fields[design.FINDING_DETAIL_FIELD])
        self.assertEqual(len([entry for entry in logs.output if note in entry]), 1)

    def test_a_run_without_a_kit_says_nothing_of_one(self) -> None:
        nodes = reader_of({DOC_B: [copied({})]}).fetch_resource_tree()
        stage = DesignWorkspace(FakeRun())
        stage.start_run(connectors(Lucidchart="ws-design"))
        stage.stamp(design.SOURCE, nodes, {})
        (root,) = [node for node in nodes if node.id == design.CONSISTENCY_NODE_ID]
        self.assertNotIn("design kit", root.extra_fields[design.FINDING_DETAIL_FIELD])


class TestThePackage(unittest.TestCase):
    def run_cli(self, *argv: str) -> Tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = diagrams.main(list(argv))
        return code, out.getvalue()

    def refused(self, *argv: str) -> str:
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as stopped:
            diagrams.main(list(argv))
        self.assertEqual(stopped.exception.code, 2)
        return err.getvalue()

    def test_the_document_follows_the_standard_import_schema(self) -> None:
        built = lucid.document(design_kit.packaged_kit())
        self.assertEqual(schema_errors(built), [])
        self.assertEqual(
            [kit_page["title"] for kit_page in built["pages"]],
            ["C4 model", "Networking", "Cloud integrations"],
        )
        self.assertTrue(all(not kit_page["lines"] for kit_page in built["pages"]))

    def test_the_package_checked_in_is_the_one_the_kit_yields(self) -> None:
        code, out = self.run_cli("--design-kit", "--out", str(CHECKED_IN), "--check")
        self.assertEqual((code, out.strip()[:12]), (0, "1 diagram(s)"))
        self.assertEqual(os.listdir(CHECKED_IN).count(design_kit.KIT_PACKAGE_FILE), 1)

    def test_two_builds_are_the_same_bytes(self) -> None:
        self.assertEqual(design_kit.render_design_kit(), design_kit.render_design_kit())

    def test_a_package_that_differs_fails_the_check(self) -> None:
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        self.assertEqual(self.run_cli("--design-kit", "--out", out_dir)[0], 0)
        other = lucid.render_package(
            (lucid.View("Other", (lucid.Node("n", "Other", data=(("c4_level", "Code"),)),)),)
        )
        (Path(out_dir) / design_kit.KIT_PACKAGE_FILE).write_bytes(other)
        code, out = self.run_cli("--design-kit", "--out", out_dir, "--check")
        self.assertEqual(code, 1)
        self.assertIn("does not match the design kit", out)

    def test_a_kit_file_of_ones_own_is_used_in_place_of_the_packaged_one(self) -> None:
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        kit = Path(out_dir) / "kit.json"
        kit.write_text(json.dumps(own_kit()), encoding="utf-8")
        self.assertEqual(self.run_cli(str(kit), "--design-kit", "--out", out_dir)[0], 0)
        written = lucid.package_document((Path(out_dir) / design_kit.KIT_PACKAGE_FILE).read_bytes())
        assert written is not None
        self.assertEqual([kit_page["title"] for kit_page in json.loads(written)["pages"]], ["Mine"])

    def test_the_option_goes_with_no_other_view(self) -> None:
        for extra in (("--products",), ("--no-lucid",), ("--name", "X")):
            with self.subTest(extra=extra):
                self.assertIn(
                    "--design-kit takes only",
                    self.refused("--design-kit", "--out", "unused", *extra),
                )

    def test_a_kit_file_that_cannot_be_read_stops_the_command(self) -> None:
        missing = os.path.join(tempfile.gettempdir(), "no-such-design-kit.json")
        message = self.refused(missing, "--design-kit", "--out", "unused")
        self.assertIn("could not be read: FileNotFoundError", message)
        self.assertNotIn(missing, message)

    def test_other_shapes_still_leave_an_empty_value_out(self) -> None:
        built = lucid.document(
            (lucid.View("V", (lucid.Node("n", "N", data=(("a", ""), ("b", "x"))),)),)
        )
        self.assertEqual(built["pages"][0]["shapes"][0]["customData"], [{"key": "b", "value": "x"}])


def own_kit(**changes: Any) -> Dict[str, Any]:
    kit: Dict[str, Any] = {
        "version": 1,
        "name": "Mine",
        "pages": [{"title": "Mine", "shapes": [{"title": "Thing", "c4_level": "Container"}]}],
    }
    kit.update(changes)
    return kit


def one_shape(**shape_keys: Any) -> Dict[str, Any]:
    return own_kit(pages=[{"title": "Mine", "shapes": [shape_keys]}])


class TestAKitFile(unittest.TestCase):
    def refused(self, kit: object) -> str:
        with self.assertRaises(design_kit.DesignKitError) as raised:
            design_kit.load_kit(kit if isinstance(kit, str) else json.dumps(kit))
        return str(raised.exception)

    def test_a_kit_of_ones_own_is_read(self) -> None:
        (view,) = design_kit.load_kit(json.dumps(own_kit()))
        (node,) = view.items
        assert isinstance(node, lucid.Node)
        self.assertEqual((view.title, node.title, node.kind), ("Mine", "Thing", "Container"))
        self.assertEqual(node.data, design_kit.shape_data("Container"))

    def test_what_is_not_a_kit_is_refused(self) -> None:
        cases: List[Tuple[object, str]] = [
            ("{", "not valid JSON"),
            ("[]", "must be a JSON object"),
            (own_kit(version=2), "must have version 1"),
            (own_kit(extra=1), "keys the kit does not know: extra"),
            (own_kit(name=""), "needs a title"),
            (own_kit(pages=[]), "pages must be a list of 1 to 20 objects"),
            (own_kit(pages=["page"]), "pages must be a list of 1 to 20 objects"),
            (own_kit(pages=[{"title": "P", "shapes": []}]), "Page 1's shapes must be a list"),
            (own_kit(pages=[{"title": "P", "shapes": [{}], "x": 1}]), "Page 1 has keys"),
            (one_shape(title="T"), "needs a c4_level"),
            (one_shape(title="T", c4_level="Planet"), "needs a c4_level"),
            (one_shape(title="T", c4_level="Code", design_kind="moon"), "design_kind"),
            (one_shape(title="T", c4_level="Code", colour="red"), "does not know: colour"),
            (one_shape(title="x" * 81, c4_level="Code"), "needs a title of 1 to 80"),
            (one_shape(title="a\u0007b", c4_level="Code"), "character that is not printed"),
            (one_shape(title=7, c4_level="Code"), "needs a title"),
            (" " * (design_kit.MAX_KIT_BYTES + 1), "larger than"),
        ]
        for kit, expected in cases:
            with self.subTest(expected=expected):
                self.assertIn(expected, self.refused(kit))

    def test_a_refusal_never_repeats_what_the_file_held(self) -> None:
        message = self.refused(one_shape(title="T", c4_level="Code", design_kind="s3cret"))
        self.assertNotIn("s3cret", message)


if __name__ == "__main__":
    unittest.main()
