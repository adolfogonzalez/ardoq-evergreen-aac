"""FINOS CALM documents and bundles: closed keys, one identifier namespace, offline
URI resolution, the reading budgets, and the projection onto C4 (ADR 0029)."""

import contextlib
import io
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple
from unittest.mock import patch

from _calm_support import (
    CALM_1_2,
    MAIN,
    CalmCase,
    Json,
    architecture,
    ccc,
    connects,
    control,
    decorator,
    flow,
    members,
    node,
    requirement,
    shop_nodes,
    shop_relationships,
    transition,
)

from ardoq_sync.architecture import calm_decorators, calm_model, repository
from ardoq_sync.architecture.c4 import C4Error
from ardoq_sync.connectors import architecture_as_code
from ardoq_sync.connectors.architecture_as_code import (
    ArchitectureManifestError,
    component_node_id,
)
from ardoq_sync.models import CALM_UNIQUE_ID_FIELD

REPO_ROOT = Path(__file__).resolve().parents[1]


def _on_document(document: Json) -> None:
    document["extra-key"] = 1


def _on_node(document: Json) -> None:
    document["nodes"][2]["extra-key"] = 1


def _on_details(document: Json) -> None:
    document["nodes"][2]["details"] = {"extra-key": "x"}


def _on_interface(document: Json) -> None:
    document["nodes"][2]["interfaces"] = [{"unique-id": "api-http", "port": 80, "extra-key": 1}]


def _on_relationship(document: Json) -> None:
    document["relationships"][2]["extra-key"] = 1


def _on_members(document: Json) -> None:
    document["relationships"][0]["relationship-type"]["composed-of"]["extra-key"] = 1


def _on_flow(document: Json) -> None:
    document["flows"] = [flow("checkout", transition("api-to-db", 1), **{"extra-key": 1})]


def _on_transition(document: Json) -> None:
    document["flows"] = [flow("checkout", transition("api-to-db", 1, **{"extra-key": 1}))]


def _on_control(document: Json) -> None:
    document["nodes"][3]["controls"] = {
        "encryption": {**control(requirement(ccc("CN02"))), "extra-key": 1}
    }


def _on_requirement(document: Json) -> None:
    document["nodes"][3]["controls"] = {
        "encryption": control({**requirement(ccc("CN02")), "extra-key": 1})
    }


class ClosedKeysTest(CalmCase):
    def test_an_unknown_key_anywhere_fails_naming_it(self) -> None:
        changes: List[Tuple[str, Callable[[Json], None]]] = [
            ("document", _on_document),
            ("node", _on_node),
            ("details", _on_details),
            ("interface", _on_interface),
            ("relationship", _on_relationship),
            ("relationship members", _on_members),
            ("flow", _on_flow),
            ("transition", _on_transition),
            ("control", _on_control),
            ("requirement", _on_requirement),
        ]
        for where, change in changes:
            with self.subTest(where=where):
                document = architecture()
                change(document)
                self.bundle(document)
                with self.assertRaisesRegex(C4Error, "extra-key") as raised:
                    self.load()
                if where in ("node", "relationship"):
                    self.assertIn("goes in a decorator", str(raised.exception))

    def test_an_options_relationship_is_refused(self) -> None:
        options: Json = {"unique-id": "choice", "relationship-type": {"options": [[]]}}
        self.bundle(architecture(relationships=[*shop_relationships(), options]))
        with self.assertRaisesRegex(C4Error, "options relationship"):
            self.load()

    def test_a_node_needs_a_description_and_a_known_type_label(self) -> None:
        bare = {"unique-id": "api", "node-type": "service", "name": "Api"}
        self.bundle(architecture(nodes=[bare], relationships=[]))
        with self.assertRaisesRegex(C4Error, "description is required"):
            self.load()
        self.bundle(architecture(nodes=[node("api", "bad/type")], relationships=[]))
        with self.assertRaisesRegex(C4Error, "node-type"):
            self.load()

    def test_a_relationship_holds_exactly_one_known_kind(self) -> None:
        choices: List[Json] = [{}, {"connects": {}, "interacts": {}}, {"links": {}}]
        for kinds in choices:
            with self.subTest(kinds=sorted(kinds)):
                broken: Json = {"unique-id": "r", "relationship-type": kinds}
                self.bundle(architecture(relationships=[broken]))
                with self.assertRaisesRegex(C4Error, "relationship-type"):
                    self.load()

    def test_an_interface_port_and_protocol_are_checked(self) -> None:
        for interface, fragment in (
            ({"unique-id": "i", "port": 70000}, "port"),
            ({"unique-id": "i", "port": True}, "port"),
            ({"unique-id": "i", "protocol": "GOPHER"}, "protocol"),
            ({"unique-id": "i", "host": "a b"}, "host"),
        ):
            with self.subTest(interface=interface):
                nodes = shop_nodes()
                nodes[2]["interfaces"] = [interface]
                self.bundle(architecture(nodes=nodes))
                with self.assertRaisesRegex(C4Error, fragment):
                    self.load()

    def test_a_definition_interface_has_calms_three_keys_and_reads_protocol_from_config(
        self,
    ) -> None:
        self.write("specs/api.yaml", "openapi: 3.1.0\n")
        nodes = shop_nodes()
        base: Json = {"unique-id": "i", "definition-url": "specs/api.yaml"}
        nodes[2]["interfaces"] = [{**base, "config": {}, "protocol": "HTTPS"}]
        self.bundle(architecture(nodes=nodes))
        with self.assertRaisesRegex(C4Error, "unsupported keys: \\['protocol'\\]"):
            self.load()
        nodes[2]["interfaces"] = [{**base, "config": {"protocol": "HTTPS"}}]
        self.bundle(architecture(nodes=nodes))
        interfaces = self.load().manifest["interfaces"]
        self.assertEqual([i["protocol"] for i in interfaces if i["id"] == "i"], ["HTTPS"])
        nodes[2]["interfaces"] = [{**base, "config": {"protocol": "GOPHER"}}]
        self.bundle(architecture(nodes=nodes))
        with self.assertRaisesRegex(C4Error, "config.protocol"):
            self.load()

    def test_a_flow_needs_a_description(self) -> None:
        described = flow("checkout", transition("api-to-db", 1))
        del described["description"]
        self.bundle(architecture(flows=[described]))
        with self.assertRaisesRegex(C4Error, "flow 'checkout'.description"):
            self.load()


class IdentityTest(CalmCase):
    def test_an_invalid_unique_id_fails(self) -> None:
        for bad in ("bad id", "a" * 101, "-leading", "x/y"):
            with self.subTest(bad=bad[:20]):
                self.bundle(architecture(nodes=[node(bad)], relationships=[]))
                with self.assertRaisesRegex(C4Error, "is not valid; use up to 100"):
                    self.load()
        self.bundle(architecture(nodes=[node("a" * 100)], relationships=[]))
        self.assertIn("a" * 100, self.load().model.nodes)

    def test_a_unique_id_repeated_across_files_or_kinds_fails(self) -> None:
        self.bundle()
        self.write("architectures/second.calm.json", architecture([node("api")], []))
        with self.assertRaisesRegex(C4Error, "Duplicate unique-id 'api'"):
            self.load()
        os.remove(os.path.join(self.root, "architectures/second.calm.json"))
        clash = connects("db", "api", "db")
        self.bundle(architecture(relationships=[*shop_relationships(), clash]))
        with self.assertRaisesRegex(C4Error, "Duplicate unique-id 'db'"):
            self.load()

    def test_every_dangling_reference_fails(self) -> None:
        cases: List[Tuple[Json, str]] = [
            (connects("r", "api", "ghost"), "unknown node 'ghost'"),
            (members("r", "interacts", "ghost", ["api"]), "unknown node 'ghost'"),
            (members("r", "composed-of", "shop", ["ghost"]), "unknown node 'ghost'"),
            (members("r", "deployed-in", "ghost", ["api"]), "unknown node 'ghost'"),
            (
                {
                    "unique-id": "r",
                    "description": "The r.",
                    "relationship-type": {
                        "connects": {
                            "source": {"node": "api"},
                            "destination": {"node": "db", "interfaces": ["nope"]},
                        }
                    },
                },
                "does not declare",
            ),
        ]
        for relationship, fragment in cases:
            with self.subTest(fragment=fragment, relationship=relationship["unique-id"]):
                self.bundle(architecture(relationships=[*shop_relationships(), relationship]))
                with self.assertRaisesRegex(C4Error, fragment):
                    self.load()
        self.bundle(architecture(flows=[flow("checkout", transition("ghost", 1))]))
        with self.assertRaisesRegex(C4Error, "unknown relationship 'ghost'"):
            self.load()

    def test_a_node_composed_into_two_containers_or_into_itself_fails(self) -> None:
        nodes = [*shop_nodes(), node("other", "system")]
        twice = members("other-parts", "composed-of", "other", ["api"])
        self.bundle(architecture(nodes=nodes, relationships=[*shop_relationships(), twice]))
        with self.assertRaisesRegex(C4Error, "composed into two containers"):
            self.load()
        itself = members("loop", "deployed-in", "api", ["api"])
        self.bundle(architecture(relationships=[*shop_relationships(), itself]))
        with self.assertRaisesRegex(C4Error, "inside itself"):
            self.load()

    def test_a_host_composed_into_a_context_element_fails_naming_it(self) -> None:
        nodes = [*shop_nodes(), node("cluster")]
        relationships = [
            members("shop-parts", "composed-of", "shop", ["cluster", "db"]),
            members("customer-uses-api", "interacts", "customer", ["api"]),
            connects("api-to-db", "api", "db", protocol="JDBC"),
            members("api-on-cluster", "deployed-in", "cluster", ["api"]),
        ]
        self.bundle(architecture(nodes=nodes, relationships=relationships))
        with self.assertRaisesRegex(
            architecture_as_code.ArchitectureManifestError,
            "DeploymentNode 'cluster' cannot have Context",
        ):
            self.parse()

    def test_a_composition_cycle_fails(self) -> None:
        nodes = [node("a"), node("b")]
        relationships = [
            members("a-holds-b", "composed-of", "a", ["b"]),
            members("b-holds-a", "composed-of", "b", ["a"]),
        ]
        self.bundle(architecture(nodes=nodes, relationships=relationships))
        with self.assertRaisesRegex(C4Error, "cycle"):
            self.load()

    def test_a_cycle_of_nodes_whose_levels_a_decorator_sets_fails(self) -> None:
        nodes = [node("a"), node("b"), node("c")]
        relationships = [
            members("a-holds-b", "composed-of", "a", ["b"]),
            members("b-holds-c", "composed-of", "b", ["c"]),
            members("c-holds-a", "composed-of", "c", ["a"]),
        ]
        levels = [
            decorator(f"{n}-level", "governance", [n], {"c4Level": "Component"}) for n in "abc"
        ]
        self.bundle(architecture(nodes=nodes, relationships=relationships), *levels)
        with self.assertRaisesRegex(C4Error, "form a cycle at node 'a'"):
            self.load()

    def test_the_messages_of_all_flows_are_bounded(self) -> None:
        relationships = [
            *shop_relationships(),
            members("customer-uses-both", "interacts", "customer", ["api", "db"]),
        ]
        flows = [
            flow("browse", transition("customer-uses-both", 1)),
            flow("checkout", transition("customer-uses-api", 1), transition("api-to-db", 2)),
        ]
        self.bundle(architecture(relationships=relationships, flows=flows))
        with patch.object(calm_model, "MAX_FLOW_MESSAGES", 4):
            flows_read = self.load().model.flows
            self.assertEqual(sum(len(f.messages) for f in flows_read), 4)
        with (
            patch.object(calm_model, "MAX_FLOW_MESSAGES", 3),
            self.assertRaisesRegex(C4Error, "more than 3 messages"),
        ):
            self.load()

    def test_a_transition_needs_a_connection_and_its_own_sequence_number(self) -> None:
        self.bundle(architecture(flows=[flow("checkout", transition("shop-parts", 1))]))
        with self.assertRaisesRegex(C4Error, "connects or interacts"):
            self.load()
        repeated = flow("checkout", transition("api-to-db", 1), transition("customer-uses-api", 1))
        self.bundle(architecture(flows=[repeated]))
        with self.assertRaisesRegex(C4Error, r"repeats sequence-number \[1\]"):
            self.load()
        self.bundle(architecture(flows=[flow("checkout", transition("api-to-db", 0))]))
        with self.assertRaisesRegex(C4Error, "positive integer"):
            self.load()
        hosted = architecture(
            nodes=[*shop_nodes(), node("cluster", "network")],
            relationships=[
                *shop_relationships(),
                members("api-on-cluster", "deployed-in", "cluster", ["api"]),
            ],
            flows=[flow("deploy", transition("api-on-cluster", 1))],
        )
        self.bundle(hosted)
        with self.assertRaisesRegex(
            C4Error, "names deployed-in relationship 'api-on-cluster'; a transition needs"
        ):
            self.load()


class OfflineTest(CalmCase):
    def nodes_with_controls(self, *requirements: Json) -> List[Json]:
        nodes = shop_nodes()
        nodes[3]["controls"] = {"data-protection": control(*requirements)}
        return nodes

    def test_an_unpinned_schema_fails(self) -> None:
        for schema in (
            "https://calm.finos.org/release/1.1/meta/calm.json",
            "https://calm.finos.org/release/1.3/meta/calm.json#",
            "file:///etc/calm.json",
        ):
            with self.subTest(schema=schema):
                self.bundle(architecture(schema=schema))
                with self.assertRaisesRegex(C4Error, "not a pinned CALM release"):
                    self.load()

    def test_a_url_that_is_not_pinned_is_never_fetched_and_fails(self) -> None:
        for url in ("https://standards.example.com/x", "http://x", "file:///etc/passwd"):
            with self.subTest(url=url):
                self.bundle(architecture(nodes=self.nodes_with_controls(requirement(url))))
                with self.assertRaisesRegex(C4Error, "is not pinned"):
                    self.load()

    def test_a_pinned_url_resolves_to_its_file_inside_the_bundle(self) -> None:
        url = "https://standards.example.com/key-management"
        self.write(
            "controls/pinned-urls.json",
            {"pinnedUrls": [{"url": url, "path": "controls/key.requirement.json"}]},
        )
        self.write(
            "controls/key.requirement.json",
            {"control-id": "CCC.Core.CN11", "name": "Keys", "description": "Protect keys."},
        )
        self.bundle(architecture(nodes=self.nodes_with_controls(requirement(url))))
        source = self.load()
        self.assertEqual(source.model.ccc_control_ids, ("CCC.Core.CN11",))
        key = os.path.join(self.root, "controls", "key.requirement.json")
        status = os.stat(key)
        # Recorded as the file was when it was resolved, before it was read.
        self.assertEqual(source.model.referenced_files[key], (status.st_size, status.st_mtime_ns))

    def test_a_pinned_url_file_is_checked(self) -> None:
        cases: List[Tuple[Any, str]] = [
            ({"pinnedUrls": [{"url": "http://x.example", "path": "a.json"}]}, "https URL"),
            ({"pinnedUrls": [{"url": "https://x.example", "path": "../a.json"}]}, "relative"),
            ({"pinnedUrls": [{"url": "https://x.example", "path": 3}]}, "relative"),
            ({"pinnedUrls": [{"url": "https://x.example", "path": "missing.json"}]}, "not a file"),
            ({"pinnedUrls": "x"}, "must be a list"),
            ({"pinnedUrls": [], "extra-key": 1}, "extra-key"),
        ]
        for content, fragment in cases:
            with self.subTest(fragment=fragment):
                self.write("controls/pinned-urls.json", content)
                self.bundle()
                with self.assertRaisesRegex(C4Error, fragment):
                    self.load()
        self.write("a.json", {"x": 1})
        twice = [{"url": "https://x.example", "path": "a.json"}] * 2
        self.write("controls/pinned-urls.json", {"pinnedUrls": twice})
        with self.assertRaisesRegex(C4Error, "pinned twice"):
            self.load()
        self.write("controls/pinned-urls.yaml", "pinnedUrls: []\n")
        with self.assertRaisesRegex(C4Error, "one pinned-URL file"):
            self.load()

    def test_a_requirement_names_a_control_of_the_pinned_catalogue_or_a_local_document(
        self,
    ) -> None:
        self.bundle(architecture(nodes=self.nodes_with_controls(requirement(ccc("CN12")))))
        with self.assertRaisesRegex(C4Error, "not a control of the CCC core catalogue"):
            self.load()
        self.write("controls/local.requirement.json", {"control-id": "PAY-01", "name": "x"})
        local = requirement("controls/local.requirement.json")
        self.bundle(architecture(nodes=self.nodes_with_controls(local)))
        with self.assertRaisesRegex(C4Error, "description"):
            self.load()
        self.write(
            "controls/local.requirement.json",
            {"control-id": "PAY-01", "name": "x", "description": "y", "owner": "z"},
        )
        with self.assertRaisesRegex(C4Error, "owner"):
            self.load()

    def test_a_config_url_that_leaves_the_bundle_fails(self) -> None:
        # A valid configuration outside the root: only containment can refuse it.
        elsewhere = tempfile.TemporaryDirectory(dir=os.path.dirname(self.root))
        self.addCleanup(elsewhere.cleanup)
        outside = os.path.join(elsewhere.name, "backup.json")
        with open(outside, "w", encoding="utf-8") as handle:
            json.dump({"backupRetentionDays": 30}, handle)
        climbing = os.path.relpath(outside, self.root)
        self.assertTrue(climbing.startswith("../"))
        for config_url in (climbing, outside, f"controls/../{climbing}", ""):
            with self.subTest(config_url=config_url):
                entry = {"requirement-url": ccc("CN14"), "config-url": config_url}
                self.bundle(architecture(nodes=self.nodes_with_controls(entry)))
                with self.assertRaisesRegex(C4Error, r"\.config-url") as refused:
                    self.load()
                self.assertNotIn("backupRetentionDays", str(refused.exception))

    def test_identifiers_and_adrs_are_labels_never_resolved(self) -> None:
        labels = {
            "$id": "https://architecture.example.com/payments",
            "adrs": ["https://adr.example.com/0001", "docs/adr/0002-missing.md"],
        }
        self.bundle({**architecture(), **labels})
        self.assertIn("api", self.load().model.nodes)
        for key, value, fragment in (
            ("$id", "http://architecture.example.com/x", "https URI or a relative path"),
            ("$id", "../elsewhere", "https URI or a relative path"),
            ("adrs", ["file:///etc/passwd"], "https URI or a relative path"),
            ("adrs", "docs/adr/0001.md", "must be a list"),
        ):
            with self.subTest(key=key, value=value):
                self.bundle({**architecture(), key: value})
                with self.assertRaisesRegex(C4Error, fragment):
                    self.load()

    def test_node_details_name_files_inside_the_bundle(self) -> None:
        self.write("details/api.calm.json", architecture(nodes=[node("inner")], relationships=[]))
        for key in ("detailed-architecture", "required-pattern"):
            for url, fragment in (
                ("details/api.calm.json", None),
                ("https://patterns.example.com/api.json", "is not pinned"),
                ("../details/api.calm.json", "relative"),
                ("details/missing.json", "is not a file inside"),
            ):
                with self.subTest(key=key, url=url):
                    nodes = shop_nodes()
                    nodes[2]["details"] = {key: url}
                    self.bundle(architecture(nodes=nodes))
                    if fragment is None:
                        self.assertIn("api", self.load().model.nodes)
                        continue
                    with self.assertRaisesRegex(C4Error, fragment):
                        self.load()

    def test_a_requirement_has_exactly_one_configuration(self) -> None:
        both: Json = {"requirement-url": ccc("CN14"), "config": {}, "config-url": "c.json"}
        neither: Json = {"requirement-url": ccc("CN14")}
        for entry in (both, neither):
            with self.subTest(keys=sorted(entry)):
                self.bundle(architecture(nodes=self.nodes_with_controls(entry)))
                with self.assertRaisesRegex(C4Error, "exactly one of config-url and config"):
                    self.load()

    def test_a_symlinked_file_or_directory_on_the_way_is_refused(self) -> None:
        self.write("real/api.yaml", "openapi: 3.1.0\n")
        os.symlink(os.path.join(self.root, "real", "api.yaml"), os.path.join(self.root, "a.yaml"))
        os.symlink(os.path.join(self.root, "real"), os.path.join(self.root, "linked"))
        for url in ("a.yaml", "linked/api.yaml"):
            with self.subTest(url=url):
                nodes = shop_nodes()
                nodes[2]["interfaces"] = [
                    {"unique-id": "api-spec", "definition-url": url, "config": {}}
                ]
                self.bundle(architecture(nodes=nodes))
                with self.assertRaisesRegex(C4Error, "symlink"):
                    self.load()

    def test_a_symlinked_bundle_folder_is_refused(self) -> None:
        self.bundle()
        with tempfile.TemporaryDirectory() as elsewhere:
            os.symlink(elsewhere, os.path.join(self.root, "controls"))
            with self.assertRaisesRegex(C4Error, "symlink"):
                self.load()

    def test_an_oversized_file_and_a_bundle_over_its_budgets_fail(self) -> None:
        self.bundle()
        with patch.object(repository, "MAX_FILE_BYTES", 100):
            with self.assertRaisesRegex(C4Error, f"{MAIN} exceeds the 100-byte size limit"):
                self.load()
        size = os.path.getsize(os.path.join(self.root, MAIN))
        self.write(
            "architectures/second.calm.json", architecture(nodes=[node("ledger")], relationships=[])
        )
        with patch.object(repository, "MAX_REPOSITORY_BYTES", size + 10):
            with self.assertRaisesRegex(
                C4Error,
                f"exceeds the {size + 10}-byte size limit at architectures/second.calm.json",
            ):
                self.load()
        self.write("decorators/notes.md", "Prose.\n")
        with patch.object(repository, "MAX_REPOSITORY_FILES", 1):
            with self.assertRaisesRegex(C4Error, "more than 1 files; the next is "):
                self.load()

    def test_the_limits_are_the_documented_ones(self) -> None:
        # The tests below patch each limit; these are the values FR-003 and NFR-PERF-24 give.
        self.assertEqual(
            (
                calm_model.MAX_NODES,
                calm_model.MAX_RELATIONSHIPS,
                calm_model.MAX_FLOWS,
                calm_model.MAX_TRANSITIONS,
                calm_model.MAX_FLOW_MESSAGES,
            ),
            (10_000, 50_000, 1_000, 1_000, 100_000),
        )
        self.assertEqual(
            (
                repository.MAX_FILE_BYTES,
                repository.MAX_REPOSITORY_BYTES,
                repository.MAX_REPOSITORY_FILES,
                repository.MAX_DIRECTORY_DEPTH,
            ),
            (5 * 1024 * 1024, 50 * 1024 * 1024, 5_000, 10),
        )

    def test_too_many_nodes_fail_in_a_document_and_across_documents(self) -> None:
        self.bundle()
        with patch.object(calm_model, "MAX_NODES", 3):
            with self.assertRaisesRegex(C4Error, "nodes must be a list of at most 3"):
                self.load()
        self.write(
            "architectures/second.calm.json", architecture(nodes=[node("ledger")], relationships=[])
        )
        with patch.object(calm_model, "MAX_NODES", 4):
            with self.assertRaisesRegex(C4Error, "more than 4 nodes in all"):
                self.load()

    def test_too_many_relationships_fail_in_a_document_and_across_documents(self) -> None:
        self.bundle()
        with patch.object(calm_model, "MAX_RELATIONSHIPS", 2):
            with self.assertRaisesRegex(C4Error, "relationships must be a list of at most 2"):
                self.load()
        ledger = architecture(
            nodes=[node("ledger"), node("audit")],
            relationships=[connects("ledger-to-audit", "ledger", "audit")],
        )
        self.write("architectures/second.calm.json", ledger)
        with patch.object(calm_model, "MAX_RELATIONSHIPS", 3):
            with self.assertRaisesRegex(C4Error, "more than 3 relationships in all"):
                self.load()

    def test_too_many_flows_or_transitions_fail(self) -> None:
        flows = [
            flow("browse", transition("customer-uses-api", 1)),
            flow("pay", transition("api-to-db", 1)),
        ]
        self.bundle(architecture(flows=flows))
        with patch.object(calm_model, "MAX_FLOWS", 1):
            with self.assertRaisesRegex(C4Error, "flows must be a list of at most 1"):
                self.load()
        self.bundle(architecture(flows=flows[:1]))
        self.write(
            "architectures/second.calm.json",
            architecture(
                nodes=[node("ledger"), node("audit")],
                relationships=[connects("ledger-to-audit", "ledger", "audit")],
                flows=[flow("post", transition("ledger-to-audit", 1))],
            ),
        )
        with patch.object(calm_model, "MAX_FLOWS", 1):
            with self.assertRaisesRegex(C4Error, "more than 1 flows in all"):
                self.load()
        steps = flow("pay", transition("api-to-db", 1), transition("customer-uses-api", 2))
        self.bundle(architecture(flows=[steps]))
        with patch.object(calm_model, "MAX_TRANSITIONS", 1):
            with self.assertRaisesRegex(C4Error, "transitions must be a list of 1-1"):
                self.load()

    def test_architectures_of_different_releases_fail(self) -> None:
        self.bundle()
        self.write("architectures/old.calm.json", architecture([node("legacy")], [], CALM_1_2))
        with self.assertRaisesRegex(C4Error, "different CALM releases"):
            self.load()

    def test_a_bundle_holding_a_c4_section_is_refused(self) -> None:
        self.bundle()
        self.write("01-context/system.json", {"schemaVersion": 2, "elements": []})
        with self.assertRaisesRegex(C4Error, "not both"):
            self.load()

    def test_a_bundle_folder_accepts_only_declarations_and_prose(self) -> None:
        self.bundle()
        self.write("decorators/script.sh", "echo\n")
        with self.assertRaisesRegex(C4Error, "accepts only"):
            self.load()

    def test_a_decorator_read_as_a_single_document_is_refused(self) -> None:
        path = self.write(
            "decorator.json", decorator("g", "governance", ["api"], {"owner": "a@example.com"})
        )
        with self.assertRaisesRegex(ArchitectureManifestError, "not a pinned CALM release"):
            self.parse(path)

    def test_a_single_document_reads_beside_its_own_files(self) -> None:
        self.write("specs/api.yaml", "openapi: 3.1.0\n")
        nodes = shop_nodes()
        nodes[2]["interfaces"] = [
            {"unique-id": "api-spec", "definition-url": "specs/api.yaml", "config": {}}
        ]
        relationships = [
            *shop_relationships(),
            connects("web", "customer", "api", protocol="HTTPS"),
        ]
        relationships[3]["relationship-type"]["connects"]["destination"]["interfaces"] = [
            "api-spec"
        ]
        path = self.write("solo.calm.json", architecture(nodes=nodes, relationships=relationships))
        parsed = self.parse(path)
        assert parsed.calm is not None
        self.assertEqual(parsed.calm.version, "1.3")
        self.assertEqual(parsed.interfaces["api"][0]["specPath"], "specs/api.yaml")

    def test_a_strict_yaml_document_is_read(self) -> None:
        path = self.write(
            "solo.calm.yaml",
            f"$schema: {CALM_1_2}\n"
            "nodes:\n"
            "  - unique-id: api\n"
            "    node-type: service\n"
            "    name: Api\n"
            "    description: ''\n",
        )
        parsed = self.parse(path)
        assert parsed.calm is not None
        self.assertEqual((parsed.calm.version, parsed.c4_levels["api"]), ("1.2", "Container"))

    def test_manifests_and_modular_repositories_read_as_before(self) -> None:
        sources = sorted((REPO_ROOT / "examples" / "architecture-as-code").glob("*.json"))
        self.assertTrue(sources)
        for source in [*sources, REPO_ROOT / "examples" / "architecture-repository"]:
            with self.subTest(source=source.name):
                self.assertIsNone(self.parse(str(source)).calm)

    def test_the_validation_command_names_the_calm_form(self) -> None:
        self.bundle()
        out = io.StringIO()
        with patch.object(sys, "argv", ["validate", self.root]), contextlib.redirect_stdout(out):
            self.assertEqual(architecture_as_code.main(), 0)
        self.assertIn("Architecture CALM 1.3 bundle is valid", out.getvalue())


class ProjectionTest(CalmCase):
    def levels_model(self) -> Json:
        nodes = [
            *shop_nodes(),
            node("cache"),
            node("cache-client"),
            node("vnet", "network"),
            node("prod", "environment"),
            node("cluster", "kubernetes-cluster"),
            node("batch"),
        ]
        relationships = [
            *shop_relationships(),
            members("api-parts", "composed-of", "api", ["cache"]),
            members("cache-parts", "composed-of", "cache", ["cache-client"]),
            members("prod-parts", "composed-of", "prod", ["cluster"]),
            members("hosting", "deployed-in", "cluster", ["api"]),
        ]
        return architecture(nodes=nodes, relationships=relationships)

    def test_each_node_takes_its_level_and_type_from_the_table(self) -> None:
        self.bundle(self.levels_model())
        parsed = self.parse()
        self.assertEqual(
            dict(parsed.c4_levels),
            {
                "customer": "Context",
                "shop": "Context",
                "api": "Container",
                "db": "Container",
                "cache": "Component",
                "cache-client": "Code",
                "vnet": "InfrastructureNode",
                "prod": "DeploymentNode",
                "cluster": "DeploymentNode",
                "batch": "Container",
            },
        )
        types = {r["id"]: r["type"] for r in parsed.records}
        self.assertEqual(
            (types["customer"], types["shop"], types["db"], types["prod"]),
            ("Person", "Software System", "Database", "environment"),
        )
        self.assertNotIn("customer", parsed.external)
        self.assertEqual(
            [(m.element_id, m.node_id) for m in parsed.deployments], [("api", "cluster")]
        )
        self.assertEqual(self.record(parsed, "cache")["parentId"], "api")

    def test_a_governance_decorator_overrides_the_level_and_the_type(self) -> None:
        governance = decorator(
            "batch-governance",
            "governance",
            ["batch"],
            {"c4Level": "Context", "componentType": "Batch Job", "external": True},
        )
        self.bundle(self.levels_model(), governance)
        parsed = self.parse()
        self.assertEqual(parsed.c4_levels["batch"], "Context")
        self.assertEqual(self.record(parsed, "batch")["type"], "Batch Job")
        self.assertIn("batch", parsed.external)

    def test_references_are_one_per_target_and_type(self) -> None:
        relationships = [*shop_relationships(), connects("api-to-db-again", "api", "db")]
        self.bundle(architecture(relationships=relationships))
        parsed = self.parse()
        self.assertEqual(
            self.record(parsed, "api")["relationships"], [{"target": "db", "typeId": "Uses"}]
        )
        self.assertEqual(
            self.record(parsed, "customer")["relationships"], [{"target": "api", "typeId": "Uses"}]
        )

    def test_flows_add_flows_to_between_the_containers_they_connect(self) -> None:
        nodes = [*shop_nodes(), node("handler")]
        relationships = [
            *shop_relationships(),
            members("api-parts", "composed-of", "api", ["handler"]),
            connects("handler-to-db", "handler", "db"),
            connects("handler-to-api", "handler", "api"),
        ]
        checkout = flow(
            "checkout",
            transition("customer-uses-api", 1),
            transition("handler-to-db", 2),
            transition("handler-to-api", 3),
            transition("api-to-db", 4, direction="destination-to-source"),
        )
        self.bundle(architecture(nodes=nodes, relationships=relationships, flows=[checkout]))
        parsed = self.parse()
        flows_to = {
            (record["id"], reference["target"])
            for record in parsed.records
            for reference in record.get("relationships", [])
            if reference["typeId"] == "Flows To"
        }
        self.assertEqual(flows_to, {("customer", "api"), ("api", "db"), ("db", "api")})
        assert parsed.calm is not None
        (model_flow,) = parsed.calm.flows
        self.assertEqual(
            [(m.sequence, m.source, m.target) for m in model_flow.messages],
            [(1, "customer", "api"), (2, "handler", "db"), (3, "handler", "api"), (4, "db", "api")],
        )

    def interfaced(self, interface: Json, *extra: Json, protocol: str = "JDBC") -> None:
        nodes = shop_nodes()
        nodes[3]["interfaces"] = [interface]
        relationships = shop_relationships()
        relationships[2] = connects("api-to-db", "api", "db", protocol=protocol)
        relationships[2]["relationship-type"]["connects"]["destination"]["interfaces"] = [
            interface["unique-id"]
        ]
        self.bundle(architecture(nodes=nodes, relationships=relationships), *extra)

    def test_an_interface_takes_its_protocol_by_precedence(self) -> None:
        self.interfaced({"unique-id": "db-port", "port": 5432})
        self.assertEqual(self.parse().interfaces["db"][0]["protocol"], "JDBC")
        self.interfaced({"unique-id": "db-port", "port": 5432, "protocol": "TCP"})
        self.assertEqual(self.parse().interfaces["db"][0]["protocol"], "TCP")
        security = decorator(
            "db-security",
            "security",
            ["db"],
            {"interfaces": {"db-port": {"protocol": "TLS", "exposure": "partner"}}},
        )
        self.interfaced({"unique-id": "db-port", "port": 5432, "protocol": "TCP"}, security)
        declared = self.parse().interfaces["db"][0]
        self.assertEqual(
            (declared["protocol"], declared["exposure"], declared["kind"]),
            ("TLS", "partner", "protocol"),
        )

    def test_an_interface_without_any_protocol_fails(self) -> None:
        nodes = shop_nodes()
        nodes[3]["interfaces"] = [{"unique-id": "db-port", "port": 5432}]
        self.bundle(architecture(nodes=nodes))
        with self.assertRaisesRegex(ArchitectureManifestError, "has no protocol"):
            self.parse()

    def test_mtls_is_the_authentication_of_an_mtls_interface(self) -> None:
        self.interfaced({"unique-id": "db-port", "port": 5432}, protocol="mTLS")
        declared = self.parse().interfaces["db"][0]
        self.assertEqual((declared["protocol"], declared["authentication"]), ("mTLS", "mTLS"))

    def test_a_definition_interface_is_an_api_with_its_specification(self) -> None:
        self.write("specs/db.yaml", "openapi: 3.1.0\n")
        governance = decorator("db-governance", "governance", ["db"], {"exposure": "public"})
        self.interfaced(
            {"unique-id": "db-api", "definition-url": "specs/db.yaml", "config": {}},
            governance,
            protocol="HTTPS",
        )
        declared = self.parse().interfaces["db"][0]
        self.assertEqual(
            (declared["kind"], declared["specPath"], declared["exposure"]),
            ("api", "specs/db.yaml", "public"),
        )

    def test_each_node_carries_its_unique_id_and_keeps_its_tree_node_id(self) -> None:
        self.bundle()
        parsed = self.parse()
        self.assertEqual(self.record(parsed, "api")["fields"][CALM_UNIQUE_ID_FIELD], "api")
        self.assertEqual(component_node_id("api"), "architecture-as-code-api")

    def test_node_controls_imply_nfrs_and_a_contradiction_fails(self) -> None:
        nodes = shop_nodes()
        nodes[3]["controls"] = {
            "data-protection": control(
                requirement(ccc("CN01")),
                requirement(ccc("CN02")),
                requirement(ccc("CN14"), backupRetentionDays=35),
            )
        }
        self.bundle(architecture(nodes=nodes))
        self.assertEqual(
            self.parse().nfr["db"],
            {"encryptionInTransit": True, "encryptionAtRest": True, "backupRetentionDays": 35},
        )
        governance = decorator(
            "db-governance", "governance", ["db"], {"nfr": {"encryptionAtRest": False}}
        )
        self.bundle(architecture(nodes=nodes), governance)
        with self.assertRaisesRegex(ArchitectureManifestError, "implies nfr.encryptionAtRest"):
            self.parse()

    def test_a_config_url_supplies_the_backup_retention(self) -> None:
        self.write("controls/backup.config.json", {"backupRetentionDays": 14})
        nodes = shop_nodes()
        nodes[3]["controls"] = {
            "backups": control(
                {"requirement-url": ccc("CN14"), "config-url": "controls/backup.config.json"}
            )
        }
        self.bundle(architecture(nodes=nodes))
        self.assertEqual(self.parse().nfr["db"], {"backupRetentionDays": 14})
        self.write("controls/backup.config.json", ["not", "an", "object"])
        with self.assertRaisesRegex(ArchitectureManifestError, "configuration object"):
            self.parse()

    def test_the_projected_manifest_is_valid_json_of_schema_version_2(self) -> None:
        self.bundle()
        manifest: Dict[str, Any] = self.load().manifest
        self.assertEqual(manifest["schemaVersion"], 2)
        self.assertEqual(json.loads(json.dumps(manifest)), manifest)
        self.assertEqual(
            [c["id"] for c in manifest["components"]], ["api", "customer", "db", "shop"]
        )
        self.assertEqual(MAIN, "architectures/main.calm.json")

    def test_conflicting_connects_protocols_on_one_interface_fail_regardless_of_order(self) -> None:
        for http_id in ("a-http", "z-http"):
            with self.subTest(http_id=http_id):
                nodes = shop_nodes()
                nodes[2]["interfaces"] = [{"unique-id": "pub-if", "host": "api.local", "port": 443}]
                r1 = connects("m-mtls", "customer", "api", protocol="mTLS")
                r1["relationship-type"]["connects"]["destination"]["interfaces"] = ["pub-if"]
                r2 = connects(http_id, "db", "api", protocol="HTTP")
                r2["relationship-type"]["connects"]["destination"]["interfaces"] = ["pub-if"]
                self.bundle(
                    architecture(nodes=nodes, relationships=[*shop_relationships(), r1, r2])
                )
                with self.assertRaisesRegex(C4Error, "conflicting connects protocols"):
                    self.load()

    def test_standard_calm_interfaces_rego_controls_and_custom_ref_types_work(self) -> None:
        from ardoq_sync.engine_settings import EngineSettings

        self.write("controls/policy.rego", "package calm\ndefault allow = true\n")
        self.write(
            "controls/seg.requirement.json",
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "control-id": "SEG-01",
                "name": "Segmentation",
                "description": "Segmented network.",
                "type": "object",
                "properties": {"zone": {"type": "string"}},
            },
        )
        nodes = shop_nodes()
        nodes[2]["interfaces"] = [
            {
                "unique-id": "api-url",
                "type": "url-interface",
                "url": "https://api.example.com",
                "path": "/v1",
                "audience": "partner",
                "protocol": "HTTPS",
            }
        ]
        nodes[3]["controls"] = {
            "seg": control(requirement("controls/seg.requirement.json", zone="a"))
        }
        checkout = flow("checkout", transition("customer-uses-api", 1), transition("api-to-db", 2))
        self.bundle(architecture(nodes=nodes, flows=[checkout]))
        connector = architecture_as_code.ArchitectureAsCodeConnector(
            self.root,
            "ws",
            enforce_risk_policy=False,
            settings=EngineSettings(
                calm_reference_type_uses=101,
                calm_reference_type_flows_to=202,
            ),
        )
        parsed = connector.load_manifest()
        api_rels = self.record(parsed, "api")["relationships"]
        self.assertIn({"target": "db", "typeId": 101}, api_rels)
        self.assertIn({"target": "db", "typeId": 202}, api_rels)

    def test_only_ids_that_collide_with_a_risk_node_are_refused(self) -> None:
        for free in ("risk-engine", "pattern-matcher", "technology-radar"):
            with self.subTest(free=free):
                self.bundle(architecture(nodes=[node(free)], relationships=[]))
                self.assertEqual([record["id"] for record in self.parse().records], [free])
        self.bundle(architecture(nodes=[node("risk-register")], relationships=[]))
        with self.assertRaisesRegex(ArchitectureManifestError, "risk register's node"):
            self.parse()
        self.bundle(architecture(nodes=[node("api"), node("risk-RISK-0001")], relationships=[]))
        self.write(
            "decorators/risk.json",
            {
                "unique-id": "dec-risk",
                "type": "ardoq-sync/security",
                "target": [MAIN],
                "applies-to": ["api"],
                "data": {
                    "risks": [
                        {
                            "id": "RISK-0001",
                            "category": "data-protection",
                            "statement": "A risk.",
                            "likelihood": "low",
                            "impact": "low",
                            "riskOwner": "team",
                            "reviewCadence": "quarterly",
                            "controlRefs": ["policy/a-control"],
                        }
                    ]
                },
            },
        )
        with self.assertRaisesRegex(ArchitectureManifestError, "node of risk 'RISK-0001'"):
            self.parse()

    def test_array_form_decorator_file_is_loaded(self) -> None:
        self.bundle(architecture())
        self.write(
            "decorators/combined.json",
            [
                {
                    "$schema": "https://calm.finos.org/release/1.3/meta/decorators.json",
                    "unique-id": "dec-gov-1",
                    "type": "ardoq-sync/governance",
                    "target": [MAIN],
                    "applies-to": ["shop"],
                    "data": {"owner": "payments@example.com"},
                },
                {
                    "$schema": "https://calm.finos.org/release/1.3/meta/decorators.json",
                    "unique-id": "dec-gov-2",
                    "type": "ardoq-sync/governance",
                    "target": [MAIN],
                    "applies-to": ["api"],
                    "data": {"owner": "api@example.com"},
                },
            ],
        )
        parsed = self.parse()
        self.assertEqual(
            self.record(parsed, "shop")["fields"]["owner_email"], "payments@example.com"
        )
        self.assertEqual(self.record(parsed, "api")["fields"]["owner_email"], "api@example.com")

    def test_an_empty_decorator_array_holds_no_decorators_and_a_long_one_is_refused(self) -> None:
        self.bundle(architecture())
        self.write("decorators/none.json", [])
        self.assertNotIn("owner_email", self.record(self.parse(), "shop").get("fields", {}))
        with patch.object(calm_decorators, "MAX_DECORATORS_PER_FILE", 1):
            self.write(
                "decorators/two.json",
                [
                    {
                        "unique-id": f"dec-{index}",
                        "type": "ardoq-sync/governance",
                        "target": [MAIN],
                        "applies-to": ["shop"],
                        "data": {"owner": f"team{index}@example.com"},
                    }
                    for index in range(2)
                ],
            )
            with self.assertRaisesRegex(ArchitectureManifestError, "more than 1 decorators"):
                self.parse()

    def test_the_published_decorator_schema_pointer_is_accepted(self) -> None:
        self.bundle(architecture())
        self.write(
            "decorators/owner.json",
            {
                "$schema": (
                    "https://calm.finos.org/release/1.3/meta/decorators.json#/defs/decorator"
                ),
                "unique-id": "dec-owner",
                "type": "ardoq-sync/governance",
                "target": [MAIN],
                "applies-to": ["shop"],
                "data": {"owner": "payments@example.com"},
            },
        )
        self.assertEqual(
            self.record(self.parse(), "shop")["fields"]["owner_email"], "payments@example.com"
        )
