import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import time
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from unittest.mock import MagicMock, patch

from _calm_support import CalmCase, architecture, shop_nodes, shop_relationships
from _calm_support import flow as calm_flow
from _calm_support import members as calm_members
from _calm_support import transition as calm_transition
from _lucid_schema import SCHEMA, SCHEMA_PATH, document_of, schema_errors
from _testsupport import ConfigSandbox, FakeResponse
from jsonschema import Draft202012Validator

from ardoq_sync.architecture import diagrams
from ardoq_sync.architecture import lucid_import as lucid
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.connectors.lucidchart import LucidchartConnector
from ardoq_sync.utils.json_types import is_json_array, is_json_object

EXAMPLE_REPOSITORY = Path(__file__).resolve().parents[1] / "examples" / "architecture-repository"


class TestDiagrams(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.parsed = ArchitectureAsCodeConnector(
            str(EXAMPLE_REPOSITORY), "ws", today=date(2026, 11, 1)
        ).load_manifest()

    def test_every_view_is_generated(self):
        self.assertEqual(
            sorted(diagrams.render_all(self.parsed)),
            [
                "c4-component-e_customer_api.mmd",
                "c4-container-e_customer_platform.mmd",
                "c4-context.mmd",
                "c4-deployment-e_prod_eu_west.mmd",
                "workspace.dsl",
                "workspace.lucid",
            ],
        )

    def test_output_is_reproducible(self):
        self.assertEqual(diagrams.render_all(self.parsed), diagrams.render_all(self.parsed))

    def test_relationships_roll_up_to_the_visible_ancestor(self):
        context = diagrams.mermaid_views(self.parsed)["c4-context.mmd"]
        # The component-level payment call appears as a system-level relationship.
        self.assertIn('Rel(e_customer_platform, e_payment_provider, "Uses")', context)
        self.assertIn("System_Ext(e_payment_provider", context)

    def test_boundary_views_only_show_elements_they_relate_to(self):
        component = diagrams.mermaid_views(self.parsed)["c4-component-e_customer_api.mmd"]
        self.assertNotIn("e_customer_portal", component)
        self.assertIn('Rel(e_order_controller, e_customer_database, "Uses")', component)

    def test_structurizr_hosts_containers_on_deployment_nodes(self):
        dsl = diagrams.structurizr_workspace(self.parsed)
        self.assertIn("e_azure_postgres_flexible = deploymentNode", dsl)
        self.assertIn("containerInstance e_customer_database", dsl)
        self.assertIn('e_payment_provider = softwareSystem "Payment Provider"', dsl)
        self.assertIn('"External"', dsl)

    def test_text_cannot_break_out_of_quoted_strings(self):
        self.assertEqual(diagrams.label_text('a "b" {c}\\d\nnew'), "a b c d new")

    def test_aliases_stay_unique_when_ids_collide_after_sanitising(self):
        parsed = ArchitectureAsCodeConnector("x", "ws").parse_manifest(
            {
                "schemaVersion": 2,
                "components": [
                    {"id": "a-b", "name": "A", "type": "T", "c4Level": "Context"},
                    {"id": "a.b", "name": "B", "type": "T", "c4Level": "Context"},
                ],
            }
        )
        context = diagrams.mermaid_views(parsed)["c4-context.mmd"]
        self.assertIn("System(e_a_b,", context)
        self.assertIn("System(e_a_b_2,", context)

    def test_a_free_name_resumes_where_its_base_left_off(self):
        # The names are those the first-free search from 2 gives, an id that cleans to
        # another's suffixed name included, found without rescanning every suffix.
        used: Set[str] = set()
        counters: Dict[str, int] = {}
        names: List[str] = []
        for base in ("e_a", "e_a", "e_a_2", "e_a", "e_a", "e_a_3"):
            names.append(diagrams._free_name(base, "", used, counters))
            used.add(names[-1])
        self.assertEqual(names, ["e_a", "e_a_2", "e_a_2_2", "e_a_3", "e_a_4", "e_a_3_2"])
        started = time.perf_counter()
        used, counters = set(), {}
        for _ in range(20000):
            used.add(diagrams._free_name("e_x", ".mmd", used, counters))
        self.assertIn("e_x_20000.mmd", used)
        self.assertLess(time.perf_counter() - started, 2)

    def test_checked_in_example_diagrams_match_the_model(self):
        out_dir = os.path.join(EXAMPLE_REPOSITORY, "11-diagrams")
        views = diagrams.render_all(self.parsed, "Customer Platform")
        self.assertEqual(diagrams.stale_views(views, out_dir, diagrams.MODEL_VIEW_FILE), [])

    def test_a_view_the_model_no_longer_yields_is_stale(self):
        # The view of a removed system stayed checked in.
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir)
        views = diagrams.render_all(self.parsed, "Customer Platform")
        diagrams.write_views(views, out_dir)
        for name in ("c4-container-e_gone.mmd", "c4-products-landscape.mmd", "notes.md"):
            Path(out_dir, name).write_text("x", encoding="utf-8")
        self.assertEqual(
            diagrams.stale_views(views, out_dir, diagrams.MODEL_VIEW_FILE),
            ["c4-container-e_gone.mmd"],
        )
        self.assertEqual(diagrams.stale_views(views, out_dir), [])

    @unittest.skipIf(not hasattr(os, "symlink"), "symlinks unavailable")
    def test_a_symlinked_diagram_file_is_never_written_through(self):
        for name in ("c4-context.mmd", "workspace.lucid"):
            out_dir = tempfile.mkdtemp()
            outside = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
            self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
            target = os.path.join(outside, "victim.txt")
            Path(target).write_text("keep", encoding="utf-8")
            os.symlink(target, os.path.join(out_dir, name))
            with self.subTest(name=name), self.assertRaisesRegex(OSError, "symlink"):
                diagrams.write_views(diagrams.render_all(self.parsed), out_dir)
            self.assertEqual(Path(target).read_text(encoding="utf-8"), "keep")

    @unittest.skipIf(not hasattr(os, "symlink"), "symlinks unavailable")
    def test_a_symlinked_output_directory_is_refused(self):
        real = tempfile.mkdtemp()
        holder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, real, ignore_errors=True)
        self.addCleanup(shutil.rmtree, holder, ignore_errors=True)
        link = os.path.join(holder, "11-diagrams")
        os.symlink(real, link)
        with self.assertRaisesRegex(OSError, "symlink"):
            diagrams.write_views(diagrams.render_all(self.parsed), link)
        self.assertEqual(os.listdir(real), [])

    @unittest.skipIf(not hasattr(os, "symlink"), "symlinks unavailable")
    def test_the_check_reads_nothing_through_a_symlink(self):
        views = diagrams.render_all(self.parsed)
        real = tempfile.mkdtemp()
        holder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, real, ignore_errors=True)
        self.addCleanup(shutil.rmtree, holder, ignore_errors=True)
        diagrams.write_views(views, real)
        self.assertEqual(diagrams.stale_views(views, real, diagrams.MODEL_VIEW_FILE), [])
        # The same, current files behind a symlinked folder: nothing is vouched for.
        link = os.path.join(holder, "11-diagrams")
        os.symlink(real, link)
        self.assertEqual(diagrams.stale_views(views, link, diagrams.MODEL_VIEW_FILE), sorted(views))
        # One view replaced by a symlink to a current copy of itself.
        for name in ("c4-context.mmd", "workspace.lucid"):
            copy = os.path.join(holder, name)
            shutil.copy(os.path.join(real, name), copy)
            os.remove(os.path.join(real, name))
            os.symlink(copy, os.path.join(real, name))
        self.assertEqual(
            diagrams.stale_views(views, real, diagrams.MODEL_VIEW_FILE),
            ["c4-context.mmd", "workspace.lucid"],
        )
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = diagrams.main(
                [str(EXAMPLE_REPOSITORY), "--out", real, "--name", "Customer Platform", "--check"]
            )
        self.assertNotEqual(code, 0)

    def test_a_generated_package_no_generator_yields_any_more_is_left_over(self):
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        for name in ("workspace.lucid", "workspace.dsl", "products-workspace.lucid", "notes.md"):
            Path(out_dir, name).write_bytes(b"old")
        self.assertEqual(
            diagrams.orphan_views({}, out_dir, diagrams.MODEL_VIEW_FILE),
            ["workspace.dsl", "workspace.lucid"],
        )
        self.assertEqual(
            diagrams.orphan_views({}, out_dir, diagrams.PRODUCT_VIEW_FILE),
            ["products-workspace.lucid"],
        )

    def test_a_longer_file_is_not_read_past_the_view_it_should_hold(self):
        path = os.path.join(tempfile.mkdtemp(), "c4-context.mmd")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), ignore_errors=True)
        Path(path).write_text("abc" + "x" * 10_000, encoding="utf-8")
        sizes: List[Optional[int]] = []

        class Recording(io.StringIO):
            def read(self, size: Optional[int] = -1) -> str:
                sizes.append(size)
                return super().read(size)

        with patch("builtins.open", return_value=Recording("abc" + "x" * 10_000)):
            self.assertFalse(diagrams._is_current(path, "abc"))
        self.assertEqual(sizes, [4])
        Path(path).write_text("abc", encoding="utf-8")
        self.assertTrue(diagrams._is_current(path, "abc"))

    def test_check_mode_reports_stale_files_without_writing(self):
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        out = io.StringIO()
        with redirect_stdout(out):
            code = diagrams.main([str(EXAMPLE_REPOSITORY), "--out", out_dir, "--check"])
        self.assertEqual(code, 1)
        self.assertEqual(os.listdir(out_dir), [])
        with redirect_stdout(io.StringIO()):
            diagrams.main([str(EXAMPLE_REPOSITORY), "--out", out_dir])
            self.assertEqual(
                diagrams.main([str(EXAMPLE_REPOSITORY), "--out", out_dir, "--check"]), 0
            )


def package_document(package: bytes) -> Dict[str, Any]:
    with zipfile.ZipFile(io.BytesIO(package)) as archive:
        loaded: Dict[str, Any] = json.loads(archive.read("document.json"))
    return loaded


class TestLucidWorkspace(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.parsed = ArchitectureAsCodeConnector(
            str(EXAMPLE_REPOSITORY), "ws", today=date(2026, 11, 1)
        ).load_manifest()
        package = diagrams.render_all(self.parsed, "Customer Platform")["workspace.lucid"]
        assert isinstance(package, bytes)
        self.package = package
        self.document = package_document(package)

    def shapes_by_element(self, page: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        found: Dict[str, Dict[str, Any]] = {}
        for shape in page["shapes"]:
            data = {pair["key"]: pair["value"] for pair in shape["customData"]}
            if "elementId" in data:
                found.setdefault(data["elementId"], shape)
        return found

    def test_a_generated_package_reads_back_through_the_lucidchart_connector(self):
        # What Lucid makes of an import is its own; this stands for the three things
        # it does that matter here: an import's custom data is the contents' custom
        # data, a container holds the shapes drawn inside it, and a line's endpoints
        # are the shapes it was attached to.
        tagged = next(
            r for r in self.parsed.records if self.parsed.c4_levels.get(r["id"]) == "Container"
        )
        tagged.setdefault("fields", {}).update(
            {
                "dog_tag": "APM00042, APM00043, TRMP00007",
                "owner_email": "orders@example.com",
                "application_criticality": "High",
                "data_sensitivity": "Confidential",
            }
        )
        package = diagrams.render_all(self.parsed, "Customer Platform")["workspace.lucid"]
        assert isinstance(package, bytes)
        document = package_document(package)

        def inside(inner: Dict[str, Any], outer: Dict[str, Any]) -> bool:
            a, b = inner["boundingBox"], outer["boundingBox"]
            return (
                inner is not outer
                and b["x"] <= a["x"]
                and b["y"] <= a["y"]
                and a["x"] + a["w"] <= b["x"] + b["w"]
                and a["y"] + a["h"] <= b["y"] + b["h"]
            )

        def as_contents(page: Dict[str, Any], index: int) -> Dict[str, Any]:
            shapes: List[Dict[str, Any]] = []
            for shape in page["shapes"]:
                item: Dict[str, Any] = {
                    "id": shape["id"],
                    "class": shape["type"],
                    "textAreas": [
                        {"label": "Text", "text": shape.get("text", "")},
                        {"label": "Title", "text": shape.get("containerTitle", {}).get("text", "")},
                    ],
                    "customData": [
                        {"name": pair["key"], "value": pair["value"]}
                        for pair in shape["customData"]
                    ],
                }
                if shape["type"] == "rectangleContainer":
                    held = [s["id"] for s in page["shapes"] if inside(s, shape)]
                    item["contains"] = {"shapes": held, "groups": [], "lines": []}
                shapes.append(item)
            lines = [
                {
                    "id": line["id"],
                    "endpoint1": {"connectedTo": line["endpoint1"]["shapeId"]},
                    "endpoint2": {"connectedTo": line["endpoint2"]["shapeId"]},
                }
                for line in page["lines"]
            ]
            return {
                "id": page["id"],
                "title": page["title"],
                "index": index,
                "items": {"shapes": shapes, "lines": lines, "groups": []},
            }

        pages = [as_contents(page, index) for index, page in enumerate(document["pages"])]
        session = MagicMock()
        session.post.return_value = FakeResponse(200, [{"documentId": "doc-1", "title": "C4"}])
        session.get.return_value = FakeResponse(200, {"pages": pages})
        reader = LucidchartConnector("key", "https://api.lucid.co", session=session)
        nodes = reader.fetch_resource_tree()
        by_element: Dict[str, List[Any]] = {}
        for node in nodes:
            data: Dict[str, str] = node.extra_fields.get("custom_data") or {}
            if "elementId" in data:
                by_element.setdefault(data["elementId"], []).append(node)

        drawn = by_element[tagged["id"]]
        self.assertGreaterEqual(len(drawn), 2)
        for node in drawn:
            fields = node.extra_fields
            self.assertEqual(node.c4_level, "Container")
            self.assertEqual(fields["dog_tag_apm"], "APM00042")
            self.assertEqual(fields["dog_tag_apm_all"], ["APM00042", "APM00043"])
            self.assertEqual(fields["dog_tag_trmp"], "TRMP00007")
            self.assertNotIn("dog_tag_invalid", fields)
            self.assertEqual(fields["owner_email"], "orders@example.com")
            self.assertEqual(fields["application_criticality"], "High")
            self.assertEqual(fields["data_sensitivity"], "Confidential")
        ids = {node.id: node for node in nodes}
        # Drawn inside its system's boundary on the container view, and wired there.
        nested = [n for n in drawn if ids[str(n.parent_id)].resource_type == "LucidchartShape"]
        self.assertTrue(nested)
        self.assertEqual(
            ids[str(nested[0].parent_id)].extra_fields["shape_class"], "rectangleContainer"
        )
        self.assertEqual(nested[0].depth, ids[str(nested[0].parent_id)].depth + 1)
        connected = [n for n in nodes if n.connections]
        self.assertTrue(connected)
        for node in connected:
            for target in node.connections:
                self.assertEqual(str(ids[target].parent_id).split(":")[1], node.id.split(":")[1])
        # Every level the model declares comes back as that level.
        levels = {n.c4_level for n in nodes if n.c4_level}
        self.assertLessEqual({"Context", "Container", "Component"}, levels)

    def test_the_archive_holds_only_a_fixed_document_json(self):
        with zipfile.ZipFile(io.BytesIO(self.package)) as archive:
            members = archive.infolist()
        self.assertEqual([m.filename for m in members], ["document.json"])
        member = members[0]
        self.assertEqual(member.date_time, (1980, 1, 1, 0, 0, 0))
        self.assertEqual(member.create_system, 0)
        self.assertEqual(member.external_attr, lucid.ZIP_EXTERNAL_ATTR)
        self.assertNotEqual(member.external_attr, 0)
        self.assertEqual(member.compress_type, zipfile.ZIP_DEFLATED)

    def test_the_document_holds_only_documented_keys_and_one_page_per_view(self):
        self.assertEqual(sorted(self.document), ["documentSettings", "pages", "version"])
        self.assertEqual(self.document["version"], 1)
        self.assertNotIn("product", self.document)
        self.assertEqual(
            [page["title"] for page in self.document["pages"]],
            [
                "System Context",
                "Containers: Customer Platform",
                "Components: Customer API",
                "Deployment: Production EU West",
            ],
        )

    def test_item_ids_follow_lucid_s_rule_and_are_unique(self):
        seen: List[str] = []
        for page in self.document["pages"]:
            seen.append(page["id"])
            seen.extend(shape["id"] for shape in page["shapes"])
            seen.extend(line["id"] for line in page["lines"])
        self.assertEqual(len(seen), len(set(seen)))
        for item_id in seen:
            self.assertRegex(item_id, r"^[A-Za-z0-9._~-]{1,36}$")

    def test_shapes_have_integer_bounding_boxes_and_boundaries_sit_behind(self):
        for page in self.document["pages"]:
            for shape in page["shapes"]:
                box = shape["boundingBox"]
                self.assertEqual(sorted(box), ["h", "w", "x", "y"])
                self.assertTrue(all(type(box[k]) is int for k in box))
                if shape["type"] == "rectangleContainer":
                    self.assertLess(shape["zIndex"], lucid.ELEMENT_Z_INDEX)
                    self.assertIn("text", shape["containerTitle"])
                else:
                    self.assertEqual(shape["type"], "rectangle")
                    self.assertEqual(shape["zIndex"], lucid.ELEMENT_Z_INDEX)
            for line in page["lines"]:
                self.assertEqual(line["zIndex"], lucid.LINE_Z_INDEX)

    def test_boundaries_enclose_their_members(self):
        container_page = self.document["pages"][1]
        shapes = self.shapes_by_element(container_page)
        boundary = next(s for s in container_page["shapes"] if s["type"] == "rectangleContainer")
        outer = boundary["boundingBox"]
        inner = shapes["customer-portal"]["boundingBox"]
        self.assertGreaterEqual(inner["x"], outer["x"])
        self.assertGreaterEqual(inner["y"], outer["y"])
        self.assertLessEqual(inner["x"] + inner["w"], outer["x"] + outer["w"])
        self.assertLessEqual(inner["y"] + inner["h"], outer["y"] + outer["h"])

    def test_relationships_roll_up_and_join_shapes_on_their_page(self):
        context = self.document["pages"][0]
        shapes = self.shapes_by_element(context)
        platform, provider = shapes["customer-platform"], shapes["payment-provider"]
        joined = {
            (line["endpoint1"]["shapeId"], line["endpoint2"]["shapeId"]): line
            for line in context["lines"]
        }
        line = joined[(platform["id"], provider["id"])]
        self.assertEqual(line["endpoint1"]["type"], "shapeEndpoint")
        self.assertEqual(line["endpoint2"]["type"], "shapeEndpoint")
        self.assertEqual(line["text"][0]["text"], "Uses")
        for page in self.document["pages"]:
            ids = {shape["id"] for shape in page["shapes"]}
            for each in page["lines"]:
                self.assertIn(each["endpoint1"]["shapeId"], ids)
                self.assertIn(each["endpoint2"]["shapeId"], ids)

    def test_external_elements_are_styled_apart_and_carry_their_data(self):
        context = self.document["pages"][0]
        shapes = self.shapes_by_element(context)
        external = shapes["payment-provider"]
        internal = shapes["customer-platform"]
        self.assertEqual(external["style"], lucid.STYLES[lucid.STYLE_EXTERNAL])
        self.assertNotEqual(internal["style"], external["style"])
        data = {pair["key"]: pair["value"] for pair in internal["customData"]}
        self.assertEqual(data["elementId"], "customer-platform")
        self.assertEqual(data["c4Level"], "Context")
        portal = self.shapes_by_element(self.document["pages"][1])["customer-portal"]
        portal_data = {pair["key"]: pair["value"] for pair in portal["customData"]}
        self.assertEqual(portal_data["technology"], "nginx")

    def test_dog_tags_reach_the_shape_s_custom_data(self):
        parsed = ArchitectureAsCodeConnector("x", "ws").parse_manifest(
            {
                "schemaVersion": 2,
                "components": [
                    {
                        "id": "shop",
                        "name": "Shop",
                        "type": "System",
                        "c4Level": "Context",
                        "fields": {"dog_tag": "apm00042, TRMP00007"},
                    }
                ],
            }
        )
        package = diagrams.lucid_workspace(parsed)
        assert package is not None
        shape = package_document(package)["pages"][0]["shapes"][0]
        data = {pair["key"]: pair["value"] for pair in shape["customData"]}
        self.assertEqual((data["dogTagApm"], data["dogTagTrmp"]), ("APM00042", "TRMP00007"))
        self.assertNotIn("technology", data)

    def test_the_deployment_page_nests_nodes_and_instances(self):
        deployment = self.document["pages"][3]
        kinds = [shape["type"] for shape in deployment["shapes"]]
        self.assertGreaterEqual(kinds.count("rectangleContainer"), 2)
        depths = sorted({s["zIndex"] for s in deployment["shapes"] if s["type"] != "rectangle"})
        self.assertEqual(depths[0], 0)
        self.assertGreater(len(depths), 1)
        self.assertIn("customer-database", self.shapes_by_element(deployment))

    def test_the_package_is_byte_for_byte_reproducible(self):
        again = diagrams.render_all(self.parsed, "Customer Platform")["workspace.lucid"]
        self.assertEqual(again, self.package)
        self.assertEqual(
            hashlib.sha256(lucid.document_json([lucid.View("x")])).hexdigest(),
            hashlib.sha256(lucid.document_json([lucid.View("x")])).hexdigest(),
        )

    def test_text_is_escaped_and_json_is_ascii(self):
        views = [
            lucid.View(
                "Page <1>",
                (lucid.Node("a", "<script>x</script> & caf\u00e9", kind="k<b>"),),
            )
        ]
        encoded = lucid.document_json(views)
        encoded.decode("ascii")
        shape = json.loads(encoded)["pages"][0]["shapes"][0]
        self.assertIn("&lt;script&gt;x&lt;/script&gt; &amp; caf\u00e9", shape["text"])
        self.assertIn("[k&lt;b&gt;]", shape["text"])

    def test_an_oversized_document_is_refused_before_anything_is_written(self):
        many = tuple(lucid.Node(f"n{i}", f"Element {i}") for i in range(50))
        with patch.object(lucid, "MAX_DOCUMENT_BYTES", 1024):
            with self.assertRaises(lucid.LucidPackageTooLarge):
                lucid.render_package([lucid.View("Big", many)])
            out_dir = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stopped:
                diagrams.main([str(EXAMPLE_REPOSITORY), "--out", out_dir])
        self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(os.listdir(out_dir), [])

    def test_a_model_without_views_writes_no_package(self):
        self.assertIsNone(
            diagrams.lucid_workspace(
                ArchitectureAsCodeConnector("x", "ws").parse_manifest(
                    {"schemaVersion": 2, "components": []}
                )
            )
        )
        with self.assertRaises(lucid.LucidImportError):
            lucid.document([])

    def test_an_archive_of_the_same_document_compressed_otherwise_is_current(self):
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        views = diagrams.render_all(self.parsed, "Customer Platform")
        diagrams.write_views(views, out_dir)
        path = Path(out_dir, "workspace.lucid")
        other = io.BytesIO()
        with zipfile.ZipFile(other, "w") as archive:
            archive.writestr(
                "document.json",
                lucid.package_document(self.package) or b"",
                compress_type=zipfile.ZIP_DEFLATED,
                compresslevel=1,
            )
        path.write_bytes(other.getvalue())
        self.assertNotEqual(path.read_bytes(), self.package)
        self.assertEqual(diagrams.stale_views(views, out_dir), [])
        self.assertEqual(diagrams.write_views(views, out_dir), [])
        self.assertEqual(path.read_bytes(), other.getvalue())

    def test_an_archive_of_another_document_or_no_archive_is_stale(self):
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        views = diagrams.render_all(self.parsed, "Customer Platform")
        path = Path(out_dir, "workspace.lucid")
        for content in (
            lucid.package(b'{"version":1,"pages":[]}'),
            b"not a zip",
            b"",
        ):
            path.write_bytes(content)
            with self.subTest(content=content[:8]):
                self.assertIn("workspace.lucid", diagrams.stale_views(views, out_dir))
        self.assertEqual(diagrams.write_views(views, out_dir), sorted(views))
        self.assertEqual(path.read_bytes(), self.package)
        self.assertEqual(diagrams.stale_views(views, out_dir), [])

    def test_archives_with_extra_or_oversized_members_are_no_package(self):
        extra = io.BytesIO()
        with zipfile.ZipFile(extra, "w") as archive:
            archive.writestr("document.json", b"{}")
            archive.writestr("images/x.png", b"x")
        self.assertIsNone(lucid.package_document(extra.getvalue()))
        with patch.object(lucid, "MAX_DOCUMENT_BYTES", 4):
            self.assertIsNone(lucid.package_document(lucid.package(b"{}" * 8)))
        self.assertIsNone(lucid.package_document(b"x" * (lucid.MAX_PACKAGE_BYTES + 1)))
        self.assertFalse(lucid.same_package(b"x", b"y"))

    def test_a_text_file_that_is_not_utf8_is_stale(self):
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        views = diagrams.render_all(self.parsed, "Customer Platform")
        diagrams.write_views(views, out_dir)
        Path(out_dir, "c4-context.mmd").write_bytes(b"\xff\xfe")
        self.assertEqual(diagrams.stale_views(views, out_dir), ["c4-context.mmd"])

    def test_a_binary_view_that_is_no_package_is_compared_by_bytes(self):
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir, ignore_errors=True)
        views: Dict[str, diagrams.ViewContent] = {"blob.bin": b"abc"}
        self.assertEqual(diagrams.write_views(views, out_dir), ["blob.bin"])
        self.assertEqual(diagrams.write_views(views, out_dir), [])
        self.assertEqual(diagrams.stale_views({"blob.bin": b"abd"}, out_dir), ["blob.bin"])

    def test_the_layout_wraps_nodes_in_rows(self):
        nodes = tuple(lucid.Node(f"n{i}", f"N{i}") for i in range(lucid.COLUMNS + 1))
        page = lucid.document([lucid.View("Grid", nodes)])["pages"][0]
        ys = sorted({shape["boundingBox"]["y"] for shape in page["shapes"]})
        self.assertEqual(len(ys), 2)
        self.assertTrue(re.fullmatch(r"p1", page["id"]))


if __name__ == "__main__":
    unittest.main()


class TestStandardImportSchema(ConfigSandbox):
    """The generated packages against the pinned schema of Lucid's format."""

    def setUp(self):
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        parsed = ArchitectureAsCodeConnector(
            str(EXAMPLE_REPOSITORY), "ws", today=date(2026, 11, 1)
        ).load_manifest()
        package = diagrams.render_all(parsed, "Customer Platform")["workspace.lucid"]
        assert isinstance(package, bytes)
        self.document = document_of(package)

    def first(self, shape_type: str) -> Dict[str, Any]:
        for page in self.document["pages"]:
            for shape in page["shapes"]:
                if shape["type"] == shape_type:
                    found: Dict[str, Any] = shape
                    return found
        raise AssertionError(f"no {shape_type} was generated")

    def first_line(self) -> Dict[str, Any]:
        for page in self.document["pages"]:
            if page["lines"]:
                found: Dict[str, Any] = page["lines"][0]
                return found
        raise AssertionError("no line was generated")

    def test_the_schema_is_valid_ascii_draft_2020_12(self):
        self.assertEqual(SCHEMA["$schema"], "https://json-schema.org/draft/2020-12/schema")
        Draft202012Validator.check_schema(SCHEMA)
        self.assertTrue(SCHEMA_PATH.read_text(encoding="utf-8").isascii())

    def test_every_object_of_the_schema_is_closed(self):
        def objects(node: object, pointer: str = "#") -> List[str]:
            found: List[str] = []
            if is_json_object(node):
                if node.get("type") == "object" and node.get("additionalProperties") is not False:
                    found.append(pointer)
                for key, value in node.items():
                    found.extend(objects(value, f"{pointer}/{key}"))
            elif is_json_array(node):
                for index, value in enumerate(node):
                    found.extend(objects(value, f"{pointer}/{index}"))
            return found

        self.assertEqual(objects(SCHEMA), [])

    def test_the_generated_workspace_is_valid(self):
        self.assertEqual(schema_errors(self.document), [])
        # Every kind of object the schema describes is in the document it passed.
        self.first("rectangle")
        self.assertTrue(self.first("rectangleContainer")["magnetize"])
        self.assertIn("text", self.first_line())

    def test_the_checked_in_workspace_is_valid(self):
        for root in (EXAMPLE_REPOSITORY, EXAMPLE_REPOSITORY.parent / "calm-architecture"):
            with self.subTest(root=str(root)):
                package = Path(root, "11-diagrams", "workspace.lucid").read_bytes()
                self.assertEqual(schema_errors(document_of(package)), [])

    def test_a_key_the_schema_does_not_list_is_refused(self):
        places = {
            "document": self.document,
            "page": self.document["pages"][0],
            "shape": self.first("rectangle"),
            "style": self.first("rectangle")["style"],
            "fill": self.first("rectangle")["style"]["fill"],
            "stroke": self.first("rectangle")["style"]["stroke"],
            "bounding box": self.first("rectangle")["boundingBox"],
            "container": self.first("rectangleContainer"),
            "container title": self.first("rectangleContainer")["containerTitle"],
            "line": self.first_line(),
            "endpoint": self.first_line()["endpoint1"],
        }
        for name, place in places.items():
            with self.subTest(place=name):
                place["fontColor"] = "#ffffff"
                self.assertTrue(schema_errors(self.document))
                del place["fontColor"]
                self.assertEqual(schema_errors(self.document), [])

    def test_a_container_takes_no_rounding(self):
        self.assertNotIn("rounding", self.first("rectangleContainer")["style"])
        self.assertIn("rounding", self.first("rectangle")["style"])
        self.first("rectangleContainer")["style"]["rounding"] = 10
        self.assertTrue(schema_errors(self.document))

    def test_an_endpoint_names_its_shape_and_may_name_a_position_on_it(self):
        endpoint = self.first_line()["endpoint1"]
        # Lucid's reference makes the position optional; without one on either end
        # the line is a smart line, which is what the generators write.
        self.assertNotIn("position", endpoint)
        endpoint["position"] = {"x": 0.5, "y": 1}
        self.assertEqual(schema_errors(self.document), [])
        for position in ({"x": 0.5}, {"x": 1.5, "y": 0}, {"x": 0, "y": -0.1}, 0.5):
            with self.subTest(position=position):
                endpoint["position"] = position
                self.assertTrue(schema_errors(self.document))
        del endpoint["position"]
        del endpoint["shapeId"]
        self.assertTrue(schema_errors(self.document))

    def test_what_lucid_requires_is_required(self):
        for path, key in (
            ((), "version"),
            ((), "pages"),
            (("pages", 0), "id"),
            (("pages", 0), "title"),
        ):
            with self.subTest(key=key):
                document = json.loads(json.dumps(self.document))
                place: Any = document
                for part in path:
                    place = place[part]
                del place[key]
                self.assertTrue(schema_errors(document))
        for value in ("S 1", "x" * 37, ""):
            with self.subTest(id=value):
                document = json.loads(json.dumps(self.document))
                document["pages"][0]["id"] = value
                self.assertTrue(schema_errors(document))


class TestFlowSequenceDiagrams(CalmCase):
    """A FINOS CALM flow is drawn as a Mermaid sequence diagram (ADR 0029)."""

    def views(
        self, *flows: Dict[str, Any], nodes: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, str]:
        relationships = [
            *shop_relationships(),
            calm_members("customer-uses-both", "interacts", "customer", ["api", "db"]),
        ]
        self.bundle(architecture(nodes=nodes, relationships=relationships, flows=list(flows)))
        return diagrams.mermaid_views(self.parse())

    def test_participants_appear_in_order_and_messages_in_sequence(self) -> None:
        checkout = calm_flow(
            "checkout",
            calm_transition("api-to-db", 2, direction="destination-to-source"),
            calm_transition("customer-uses-both", 1),
        )
        self.assertEqual(
            self.views(checkout)["flow-checkout.mmd"].splitlines(),
            [
                "sequenceDiagram",
                f"%% {diagrams.GENERATED_NOTICE}",
                "title Checkout",
                "participant e_customer as Customer",
                "participant e_api as Api",
                "participant e_db as Db",
                "e_customer->>e_api: 1. Step 1",
                "e_customer->>e_db: 1. Step 1",
                "e_db->>e_api: 2. Step 2",
            ],
        )

    def test_labels_cannot_end_a_statement_open_a_comment_or_carry_markup(self) -> None:
        nodes = shop_nodes()
        nodes[2]["name"] = "Api; note over x"
        unsafe = calm_flow(
            "checkout",
            calm_transition("api-to-db", 1, description='Pay #35; %%x <b>"y"</b> {z}'),
            name=";;;",
        )
        view = self.views(unsafe, nodes=nodes)["flow-checkout.mmd"]
        self.assertIn("participant e_api as Api note over x\n", view)
        self.assertIn("e_api->>e_db: 1. Pay 35 x b y /b z\n", view)
        self.assertIn("title flow-checkout\n", view)
        for line in view.splitlines()[2:]:
            label = line.split(": ", 1)[1] if "->>" in line else line.split(" as ", 1)[-1]
            self.assertNotRegex(label, r"[;#%<>\"{}]")

    def test_flow_file_names_never_collide_and_are_model_views(self) -> None:
        views = self.views(
            calm_flow("a.b", calm_transition("api-to-db", 1)),
            calm_flow("a_b", calm_transition("api-to-db", 1)),
        )
        flows = sorted(name for name in views if name.startswith("flow-"))
        self.assertEqual(flows, ["flow-a_b.mmd", "flow-a_b_2.mmd"])
        for name in flows:
            self.assertRegex(name, diagrams.MODEL_VIEW_FILE)
