"""Live contract verification against a real Ardoq instance.

Every other test in this suite runs against assumptions (see _fake_ardoq.py).
Only this module can confirm those assumptions are what Ardoq implements, and it
is skipped unless you point it at a real instance:

    export ARDOQ_CONTRACT_URL=https://your-org.ardoq.com
    export ARDOQ_CONTRACT_TOKEN=...
    export ARDOQ_CONTRACT_WORKSPACE=<a scratch workspace id>
    export ARDOQ_CONTRACT_ALLOW_WRITES=yes      # only for the write checks
    pytest tests/test_contract_ardoq.py -v

Read-only checks need URL and TOKEN. The write checks additionally need
WORKSPACE and ALLOW_WRITES, and they create components named with a
"contract-test-" prefix. Point them at a scratch workspace, never production.

The report checks (assumption A16, ADR 0031) are read-only. They list the reports
of the organisation and, when one exists, read and run the first; name one to
read a report of your choosing:

    export ARDOQ_CONTRACT_REPORT_ID=<report id>

The restore check (assumption A9) and the reference-pattern check (ADR 0012)
also need a component type that exists in that workspace; the pattern
check needs a reference type as well:

    export ARDOQ_CONTRACT_COMPONENT_TYPE=<component type id>
    export ARDOQ_CONTRACT_REFERENCE_TYPE=<reference type id or label>

The custom field checks (assumptions A10 to A12, ADR 0024) need the API keys of two
Text fields that component type carries in that workspace:

    export ARDOQ_CONTRACT_TEXT_FIELD=<api key>
    export ARDOQ_CONTRACT_SECOND_TEXT_FIELD=<another api key>

The delete checks (assumptions A13 and A14) need the component type and a
reference type. Every write check removes what it created when its class ends,
references first and components from the deepest up.

Each assertion below is annotated with the assumption it settles.
"""

import os
import unittest
import uuid
from typing import Any, Dict, List, Optional

from _testsupport import ConfigValues

from ardoq_sync.models import ResourceNode, pattern_node_id
from ardoq_sync.sync.ardoq_reports import ArdoqReports
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.mapper import CONFORMS_TO_DESCRIPTION, ArdoqModelMapper
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.security import create_session_with_retries

URL = os.getenv("ARDOQ_CONTRACT_URL")
TOKEN = os.getenv("ARDOQ_CONTRACT_TOKEN")
WORKSPACE = os.getenv("ARDOQ_CONTRACT_WORKSPACE", "")
ALLOW_WRITES = os.getenv("ARDOQ_CONTRACT_ALLOW_WRITES", "").lower() in ("1", "yes", "true")

TEST_PREFIX = "contract-test-"

requires_instance = unittest.skipUnless(
    URL and TOKEN, "set ARDOQ_CONTRACT_URL and ARDOQ_CONTRACT_TOKEN to run"
)
requires_writes = unittest.skipUnless(
    URL and TOKEN and WORKSPACE and ALLOW_WRITES,
    "set ARDOQ_CONTRACT_WORKSPACE and ARDOQ_CONTRACT_ALLOW_WRITES=yes to run",
)
COMPONENT_TYPE = os.getenv("ARDOQ_CONTRACT_COMPONENT_TYPE")
requires_component_type = unittest.skipUnless(
    COMPONENT_TYPE,
    "set ARDOQ_CONTRACT_COMPONENT_TYPE to run the checks that create components",
)
TEXT_FIELD = os.getenv("ARDOQ_CONTRACT_TEXT_FIELD", "")
SECOND_TEXT_FIELD = os.getenv("ARDOQ_CONTRACT_SECOND_TEXT_FIELD", "")
requires_text_fields = unittest.skipUnless(
    TEXT_FIELD and SECOND_TEXT_FIELD,
    "set ARDOQ_CONTRACT_TEXT_FIELD and ARDOQ_CONTRACT_SECOND_TEXT_FIELD to run",
)


def _reference_type():
    value = os.getenv("ARDOQ_CONTRACT_REFERENCE_TYPE", "1")
    try:
        return int(value)
    except ValueError:
        return value


def remove_created(client: ArdoqClient, prefix: str) -> None:
    """Deletes what a test class created, its references first and then its components
    from the deepest up, so no request relies on what Ardoq does to the references
    (A13) or the children (A14) of a deleted component."""
    created = {
        str(c["_id"]): c
        for c in client.fetch_components(WORKSPACE)
        if str(c.get("name", "")).startswith(prefix)
    }
    if not created:
        return
    references = [
        r
        for r in client.fetch_references(WORKSPACE)
        if r.get("source") in created or r.get("target") in created
    ]
    if references:
        client.push_batch(
            [
                {"op": "delete", "type": "reference", "match": {"where": {"_id": r["_id"]}}}
                for r in references
            ],
            WORKSPACE,
            deletion_reason="contract-test cleanup",
            trigger="operator",
        )

    def depth(component_id: str) -> int:
        level, seen = 0, {component_id}
        parent = created[component_id].get("parent")
        while parent in created and parent not in seen:
            seen.add(parent)
            level += 1
            parent = created[parent].get("parent")
        return level

    levels: Dict[int, List[str]] = {}
    for component_id in created:
        levels.setdefault(depth(component_id), []).append(component_id)
    for level in sorted(levels, reverse=True):
        client.push_batch(
            [
                {"op": "delete", "type": "component", "match": {"where": {"_id": cid}}}
                for cid in levels[level]
            ],
            WORKSPACE,
            deletion_reason="contract-test cleanup",
            trigger="operator",
        )


def live_client() -> ArdoqClient:
    return ArdoqClient(
        base_url_override=URL,
        token_override=TOKEN,
        org_override=os.getenv("ARDOQ_CONTRACT_ORG"),
        session=create_session_with_retries(),
    )


@requires_instance
class TestReadContract(unittest.TestCase):
    """Confirms assumptions A7 (response shape) and A8 (authentication)."""

    client: ArdoqClient

    @classmethod
    def setUpClass(cls):
        cls.client = live_client()

    def test_workspace_listing_is_a_list_of_objects_with_ids(self):
        workspaces = self.client.fetch_workspaces()
        self.assertIsInstance(workspaces, list)
        if workspaces:
            self.assertIn("_id", workspaces[0])

    def test_component_reads_are_paginated_and_shaped_as_expected(self):
        if not WORKSPACE:
            self.skipTest("ARDOQ_CONTRACT_WORKSPACE not set")
        components = self.client.fetch_components(WORKSPACE)
        self.assertIsInstance(components, list)
        for component in components[:5]:
            self.assertIn("_id", component)
            self.assertIn("name", component)

    def test_references_expose_source_target_and_type(self):
        if not WORKSPACE:
            self.skipTest("ARDOQ_CONTRACT_WORKSPACE not set")
        for reference in self.client.fetch_references(WORKSPACE)[:5]:
            for field in ("source", "target", "type"):
                self.assertIn(field, reference)

    def test_reference_type_is_an_integer_or_a_label(self):
        """
        Settles the open question behind Config.ARDOQ_REFERENCE_TYPE_*: whether
        `type` is a numeric model id or a named label. Whichever this reports is
        the value the configuration must supply.
        """
        if not WORKSPACE:
            self.skipTest("ARDOQ_CONTRACT_WORKSPACE not set")
        references = self.client.fetch_references(WORKSPACE)
        if not references:
            self.skipTest("workspace has no references to inspect")
        observed = {type(r.get("type")).__name__ for r in references}
        print(f"\nOBSERVED reference `type` python types: {sorted(observed)}")
        print(f"OBSERVED sample values: {[r.get('type') for r in references[:5]]}")
        self.assertTrue(observed <= {"int", "str"}, observed)

    def test_metamodel_exposes_component_types(self):
        if not WORKSPACE:
            self.skipTest("ARDOQ_CONTRACT_WORKSPACE not set")
        metamodel = self.client.fetch_metamodel(WORKSPACE)
        self.assertIn("componentTypes", metamodel)
        print(f"\nOBSERVED componentTypes container: {type(metamodel['componentTypes']).__name__}")


@requires_instance
class TestReportContract(unittest.TestCase):
    """Confirms assumption A16: the three report requests and their shapes. It
    sends only GET requests."""

    reports: ArdoqReports
    report_id: Optional[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.reports = ArdoqReports(live_client())
        cls.report_id = os.getenv("ARDOQ_CONTRACT_REPORT_ID") or None

    def _report_id(self) -> str:
        if self.report_id:
            return self.report_id
        listed = self.reports.list_reports()
        if not listed:
            self.skipTest("the organisation holds no report to read")
        return str(listed[0]["_id"])

    def test_the_list_is_objects_with_an_id_a_name_and_columns(self) -> None:
        for report in self.reports.list_reports():
            self.assertIsInstance(report["_id"], str)
            self.assertIsInstance(report["name"], str)
            columns: List[Dict[str, Any]] = report.get("columns") or []
            for column in columns:
                self.assertIn("key", column)
                self.assertIn("label", column)

    def test_a_list_by_name_returns_only_that_name(self) -> None:
        name = str(self.reports.get_report(self._report_id())["name"])
        listed = self.reports.list_reports(name)
        self.assertTrue(listed)
        self.assertEqual({report["name"] for report in listed}, {name})

    def test_one_definition_is_read_by_its_id(self) -> None:
        report_id = self._report_id()
        definition = self.reports.get_report(report_id)
        self.assertEqual(definition["_id"], report_id)
        self.assertIsInstance(definition["name"], str)

    def test_a_run_returns_rows_keyed_by_column_key(self) -> None:
        run = self.reports.run_report(self._report_id())
        keys = {column["key"] for column in run.columns}
        self.assertTrue(keys)
        for row in run.rows[:50]:
            self.assertLessEqual(set(row), keys)


@requires_writes
class TestBatchWriteContract(unittest.TestCase):
    """
    Confirms assumptions A1-A6: batch shape, upsert matching, batchId resolution
    and the request-scoped lifetime of a batchId.
    """

    @classmethod
    def setUpClass(cls):
        cls.client = live_client()
        cls.run_id = uuid.uuid4().hex[:8]
        cls.addClassCleanup(remove_created, cls.client, f"{TEST_PREFIX}{cls.run_id}-")

    client: ArdoqClient
    run_id: str

    def _name(self, suffix: str) -> str:
        return f"{TEST_PREFIX}{self.run_id}-{suffix}"

    def _component_op(
        self, batch_id: str, name: str, parent: Optional[str] = None
    ) -> Dict[str, Any]:
        data = {"rootWorkspace": WORKSPACE, "name": name}
        if parent:
            data["parent"] = parent
        return {
            "op": "upsert",
            "type": "component",
            "batchId": batch_id,
            "match": {"type": "component", "where": {"rootWorkspace": WORKSPACE, "name": name}},
            "data": data,
        }

    def _find(self, name: str) -> Optional[Dict[str, Any]]:
        return next(
            (c for c in self.client.fetch_components(WORKSPACE) if c.get("name") == name), None
        )

    def _found(self, name: str, message: str) -> Dict[str, Any]:
        component = self._find(name)
        if component is None:
            self.fail(message)
        return component

    def test_component_upsert_creates_then_matches(self):
        name = self._name("upsert")
        self.client.push_batch([self._component_op("b1", name)], WORKSPACE)
        created = self._found(name, "upsert did not create the component")

        self.client.push_batch([self._component_op("b1", name)], WORKSPACE)
        again = self._found(name, "the replayed upsert removed the component")
        self.assertEqual(created["_id"], again["_id"], "upsert created a duplicate")

    def test_batch_id_resolves_a_parent_within_one_request(self):
        parent_name, child_name = self._name("parent"), self._name("child")
        self.client.push_batch(
            [
                self._component_op("p", parent_name),
                self._component_op("c", child_name, parent="p"),
            ],
            WORKSPACE,
        )
        parent = self._found(parent_name, "the parent was not created")
        child = self._found(child_name, "the child was not created")
        self.assertEqual(
            child.get("parent"),
            parent["_id"],
            "batchId did not resolve to the parent's real component id",
        )

    def test_reference_upsert_matches_on_its_endpoints(self):
        a_name, b_name = self._name("ref-a"), self._name("ref-b")
        raw_ref_type = os.getenv("ARDOQ_CONTRACT_REFERENCE_TYPE", "1")
        ref_type: Any = raw_ref_type
        try:
            ref_type = int(raw_ref_type)
        except ValueError:
            pass

        operations = [
            self._component_op("a", a_name),
            self._component_op("b", b_name),
            {
                "op": "upsert",
                "type": "reference",
                "match": {
                    "uniqueBy": ["source", "target", "type"],
                    "where": {"source": "a", "target": "b", "type": ref_type},
                },
                "data": {
                    "rootWorkspace": WORKSPACE,
                    "source": "a",
                    "target": "b",
                    "type": ref_type,
                    "description": "contract test",
                },
            },
        ]
        self.client.push_batch(operations, WORKSPACE)

        a = self._found(a_name, "the reference source was not created")
        b = self._found(b_name, "the reference target was not created")
        matching = [
            r
            for r in self.client.fetch_references(WORKSPACE)
            if r.get("source") == a["_id"] and r.get("target") == b["_id"]
        ]
        self.assertEqual(len(matching), 1, "reference upsert did not create exactly one row")

        self.client.push_batch(operations, WORKSPACE)
        matching_again = [
            r
            for r in self.client.fetch_references(WORKSPACE)
            if r.get("source") == a["_id"] and r.get("target") == b["_id"]
        ]
        self.assertEqual(len(matching_again), 1, "reference upsert duplicated on replay")

    def test_a_batch_id_does_not_survive_into_a_later_request(self):
        """
        The assumption the chunking logic is built on. If this fails, batchIds
        are broader than request-scoped and the chunker can be simplified.
        """
        parent_name, child_name = self._name("scope-p"), self._name("scope-c")
        self.client.push_batch([self._component_op("scoped", parent_name)], WORKSPACE)

        orphan = self._component_op("x", child_name, parent="scoped")
        try:
            self.client.push_batch([orphan], WORKSPACE)
        except Exception as e:
            print(
                f"\nOBSERVED: cross-request batchId rejected ({type(e).__name__}) - "
                f"request-scoped, as assumed"
            )
            return

        child = self._find(child_name)
        parent = self._find(parent_name)
        resolved = bool(child and parent and child.get("parent") == parent["_id"])
        print(f"\nOBSERVED: cross-request batchId accepted; resolved={resolved}")
        self.assertFalse(
            resolved,
            "batchIds survive across requests - the chunking logic can be simplified",
        )


@requires_writes
@requires_component_type
class TestDeleteContract(unittest.TestCase):
    """Checks assumption A13, that a deleted component's references go with it, and
    reports what Ardoq does to the child of a deleted parent (A14), which Ardoq does
    not document."""

    @classmethod
    def setUpClass(cls):
        cls.client = live_client()
        cls.run_id = uuid.uuid4().hex[:8]
        cls.addClassCleanup(remove_created, cls.client, f"{TEST_PREFIX}{cls.run_id}-")

    client: ArdoqClient
    run_id: str

    def _name(self, suffix: str) -> str:
        return f"{TEST_PREFIX}{self.run_id}-{suffix}"

    def _component(self, batch_id: str, name: str, parent: Optional[str] = None):
        data = {"rootWorkspace": WORKSPACE, "name": name, "typeId": COMPONENT_TYPE}
        if parent:
            data["parent"] = parent
        return {"op": "create", "type": "component", "batchId": batch_id, "data": data}

    def _id_of(self, name: str) -> str:
        (found,) = [c for c in self.client.fetch_components(WORKSPACE) if c.get("name") == name]
        return str(found["_id"])

    def _delete(self, component_id: str) -> None:
        self.client.push_batch(
            [{"op": "delete", "type": "component", "match": {"where": {"_id": component_id}}}],
            WORKSPACE,
            deletion_reason="contract-test",
            trigger="operator",
        )

    def test_a_deleted_component_takes_its_references_with_it(self):
        source, target = self._name("del-source"), self._name("del-target")
        self.client.push_batch(
            [
                self._component("s", source),
                self._component("t", target),
                {
                    "op": "create",
                    "type": "reference",
                    "data": {"source": "s", "target": "t", "type": _reference_type()},
                },
            ],
            WORKSPACE,
            atomic=True,
        )
        target_id = self._id_of(target)
        self._delete(target_id)
        dangling = [
            r for r in self.client.fetch_references(WORKSPACE) if r.get("target") == target_id
        ]
        self.assertEqual(dangling, [], "A13: a reference outlived its deleted target")

    def test_what_a_deleted_parent_does_to_its_child(self):
        parent, child = self._name("del-parent"), self._name("del-child")
        self.client.push_batch(
            [self._component("p", parent), self._component("c", child, parent="p")],
            WORKSPACE,
            atomic=True,
        )
        try:
            self._delete(self._id_of(parent))
        except APIError as error:
            print(f"\nOBSERVED A14: Ardoq refused to delete a parent alone: {error}")
            return
        survivors = [c for c in self.client.fetch_components(WORKSPACE) if c.get("name") == child]
        outcome = "deleted" if not survivors else f"kept, parent={survivors[0].get('parent')}"
        print(f"\nOBSERVED A14: the child of a deleted parent was {outcome}")
        self.assertLessEqual(len(survivors), 1)


@requires_writes
@requires_component_type
class TestRestoreContract(unittest.TestCase):
    """
    Confirms assumption A9, which a restore depends on: one request may create a
    component, create a second one under the first by batchId, and update an
    existing component by its Ardoq ID, and a create never merges into a component
    that has the same name.
    """

    @classmethod
    def setUpClass(cls):
        cls.client = live_client()
        cls.run_id = uuid.uuid4().hex[:8]
        cls.addClassCleanup(remove_created, cls.client, f"{TEST_PREFIX}{cls.run_id}-")

    client: ArdoqClient
    run_id: str

    def _name(self, suffix: str) -> str:
        return f"{TEST_PREFIX}{self.run_id}-{suffix}"

    def _named(self, name: str) -> List[Dict[str, Any]]:
        return [c for c in self.client.fetch_components(WORKSPACE) if c.get("name") == name]

    def _create(self, batch_id: str, name: str, parent: Optional[str] = None) -> Dict[str, Any]:
        data = {"rootWorkspace": WORKSPACE, "name": name, "typeId": COMPONENT_TYPE}
        if parent:
            data["parent"] = parent
        return {"op": "create", "type": "component", "batchId": batch_id, "data": data}

    def test_create_and_update_by_id_in_one_atomic_request(self):
        existing_name, parent_name = self._name("existing"), self._name("restored-parent")
        child_name = self._name("restored-child")
        self.client.push_batch([self._create("e", existing_name)], WORKSPACE, atomic=True)
        (existing,) = self._named(existing_name)

        self.client.push_batch(
            [
                self._create("p", parent_name),
                self._create("c", child_name, parent="p"),
                {
                    "op": "update",
                    "type": "component",
                    "match": {"where": {"_id": existing["_id"]}},
                    "data": {"description": "restored", "parent": "p"},
                },
            ],
            WORKSPACE,
            atomic=True,
        )
        (parent,) = self._named(parent_name)
        (child,) = self._named(child_name)
        (updated,) = self._named(existing_name)
        self.assertEqual(child.get("parent"), parent["_id"])
        self.assertEqual(
            (updated["_id"], updated.get("description"), updated.get("parent")),
            (existing["_id"], "restored", parent["_id"]),
        )

    def test_a_create_never_merges_into_a_component_of_the_same_name(self):
        name = self._name("twin")
        self.client.push_batch(
            [self._create("a", name), self._create("b", name)], WORKSPACE, atomic=True
        )
        self.assertEqual(len(self._named(name)), 2)


@requires_writes
@requires_component_type
@requires_text_fields
class TestCustomFieldContract(unittest.TestCase):
    """
    Confirms assumptions A10 to A12, which ADR 0024 depends on: the workspace context
    lists each type's writable fields, an upsert's customFields change only the
    fields they name, so a Survey answer survives a sync, and a null empties a field.
    """

    @classmethod
    def setUpClass(cls):
        cls.client = live_client()
        cls.run_id = uuid.uuid4().hex[:8]
        cls.addClassCleanup(remove_created, cls.client, f"{TEST_PREFIX}{cls.run_id}-")

    client: ArdoqClient
    run_id: str

    def _upsert(self, name: str, fields: Dict[str, Any]) -> None:
        self.client.push_batch(
            [
                {
                    "op": "upsert",
                    "type": "component",
                    "batchId": "f",
                    "match": {
                        "type": "component",
                        "where": {"rootWorkspace": WORKSPACE, "name": name},
                    },
                    "data": {
                        "rootWorkspace": WORKSPACE,
                        "typeId": COMPONENT_TYPE,
                        "name": name,
                        "customFields": fields,
                    },
                }
            ],
            WORKSPACE,
        )

    def _fields(self, name: str) -> Dict[str, Any]:
        (component,) = [c for c in self.client.fetch_components(WORKSPACE) if c["name"] == name]
        fields: Dict[str, Any] = component.get("customFields") or {}
        return fields

    def test_the_context_lists_the_writable_fields_of_each_type(self):
        fields = self.client.fetch_workspace_fields(WORKSPACE)
        self.assertIsNotNone(fields, "the workspace context lists no fields")
        assert fields is not None
        self.assertTrue({TEXT_FIELD, SECOND_TEXT_FIELD} <= fields.writable(str(COMPONENT_TYPE)))

    def test_an_upsert_changes_only_the_fields_it_names(self):
        name = f"{TEST_PREFIX}{self.run_id}-fields"
        self._upsert(name, {TEXT_FIELD: "a", SECOND_TEXT_FIELD: "kept"})
        self._upsert(name, {TEXT_FIELD: "b"})
        fields = self._fields(name)
        self.assertEqual((fields.get(TEXT_FIELD), fields.get(SECOND_TEXT_FIELD)), ("b", "kept"))

    def test_a_null_empties_a_field(self):
        name = f"{TEST_PREFIX}{self.run_id}-cleared"
        self._upsert(name, {TEXT_FIELD: "a"})
        self._upsert(name, {TEXT_FIELD: None})
        self.assertIn(self._fields(name).get(TEXT_FIELD), (None, ""))


@requires_writes
@requires_component_type
class TestPatternPublishingContract(unittest.TestCase):
    """
    Confirms that the batch the mapper builds for a reference pattern (a pattern
    component, a building-block child, a solution and a bound element, with two
    ConformsTo references) is accepted, and that replaying it creates no duplicates.
    """

    client: ArdoqClient
    names: Dict[str, str]

    @classmethod
    def setUpClass(cls):
        cls.client = live_client()
        run_id = uuid.uuid4().hex[:8]
        cls.addClassCleanup(remove_created, cls.client, f"{TEST_PREFIX}{run_id}-")
        cls.names = {
            key: f"{TEST_PREFIX}{run_id}-{key}"
            for key in ("pattern", "block", "solution", "element")
        }

    def _nodes(self):
        pattern_id = f"contract-{self.names['pattern'][-8:]}"
        root = pattern_node_id(pattern_id)
        return [
            ResourceNode(id=root, name=self.names["pattern"], depth=0, source="Contract"),
            ResourceNode(
                id=pattern_node_id(pattern_id, "app"),
                name=self.names["block"],
                depth=1,
                source="Contract",
                parent_id=root,
            ),
            ResourceNode(
                id="contract-solution",
                name=self.names["solution"],
                depth=0,
                source="Contract",
                pattern_id=pattern_id,
                pattern_conformance="Compliant",
            ),
            ResourceNode(
                id="contract-element",
                name=self.names["element"],
                depth=1,
                source="Contract",
                parent_id="contract-solution",
                pattern_id=pattern_id,
                pattern_role="app",
                pattern_conformance="Compliant",
            ),
        ]

    def _ops(self) -> List[Dict[str, Any]]:
        settings: Dict[str, Any] = {
            "ARDOQ_COMPONENT_TYPE_ID": COMPONENT_TYPE,
            "ARDOQ_FALLBACK_COMPONENT_TYPE_ID": COMPONENT_TYPE,
            "ARDOQ_REFERENCE_TYPE_CONTAINS": _reference_type(),
            "ARDOQ_REFERENCE_TYPE_CONFORMS_TO": _reference_type(),
            "TYPE_REGISTRY": {},
            # Custom fields need workspace configuration; the shape check leaves them out.
            "ATTRIBUTE_REGISTRY": {},
        }
        with ConfigValues(**settings):
            return ArdoqModelMapper().build_ops(self._nodes(), WORKSPACE)

    def _ids(self):
        components = {c.get("name"): c["_id"] for c in self.client.fetch_components(WORKSPACE)}
        return {key: components.get(name) for key, name in self.names.items()}

    def _conforms_to(self, ids: Dict[str, Any]) -> List[Dict[str, Any]]:
        pairs = {(ids["solution"], ids["pattern"]), (ids["element"], ids["block"])}
        return [
            r
            for r in self.client.fetch_references(WORKSPACE)
            if (r.get("source"), r.get("target")) in pairs
            and r.get("description") == CONFORMS_TO_DESCRIPTION
        ]

    def test_pattern_batch_is_accepted_and_replay_is_idempotent(self):
        ops = self._ops()
        self.assertEqual(
            len([op for op in ops if op["data"].get("description") == CONFORMS_TO_DESCRIPTION]),
            2,
        )
        self.client.push_batch(ops, WORKSPACE)
        first = self._ids()
        self.assertTrue(all(first.values()), f"components missing after push: {first}")
        self.assertEqual(len(self._conforms_to(first)), 2)

        self.client.push_batch(self._ops(), WORKSPACE)
        second = self._ids()
        self.assertEqual(first, second, "replay created new components")
        self.assertEqual(len(self._conforms_to(second)), 2, "replay duplicated a reference")


@requires_writes
@requires_component_type
class TestCalmRenameContract(unittest.TestCase):
    """Confirms assumption A15 for ADR 0029: ``components.update`` mutates ``name``
    in place so a subsequent upsert by ``(rootWorkspace, name)`` keeps the same
    ``_id``, and an intra-batch ``A <-> B`` swap succeeds atomically."""

    client: ArdoqClient
    run_id: str

    @classmethod
    def setUpClass(cls):
        cls.client = live_client()
        cls.run_id = uuid.uuid4().hex[:8]
        cls.addClassCleanup(remove_created, cls.client, f"{TEST_PREFIX}{cls.run_id}-")

    def _name(self, suffix: str) -> str:
        return f"{TEST_PREFIX}{self.run_id}-{suffix}"

    def _upsert_op(self, batch_id: str, name: str, description: str) -> Dict[str, Any]:
        return {
            "op": "upsert",
            "type": "component",
            "batchId": batch_id,
            "match": {
                "type": "component",
                "where": {"rootWorkspace": WORKSPACE, "name": name},
            },
            "data": {
                "rootWorkspace": WORKSPACE,
                "typeId": COMPONENT_TYPE,
                "name": name,
                "description": description,
            },
        }

    @staticmethod
    def _rename_op(component_id: str, new_name: str) -> Dict[str, Any]:
        return {
            "op": "update",
            "type": "component",
            "match": {"type": "component", "where": {"_id": component_id}},
            "data": {"name": new_name},
        }

    def _by_name(self) -> Dict[str, Dict[str, Any]]:
        prefix = f"{TEST_PREFIX}{self.run_id}-"
        return {
            str(c["name"]): c
            for c in self.client.fetch_components(WORKSPACE)
            if str(c.get("name", "")).startswith(prefix)
        }

    def test_update_renames_in_place_and_intra_batch_swap_keeps_identities(self):
        name_a, name_b, name_c = (
            self._name("alpha"),
            self._name("beta"),
            self._name("gamma"),
        )
        self.client.push_batch(
            [self._upsert_op("a", name_a, "v1"), self._upsert_op("b", name_b, "v1")],
            WORKSPACE,
        )
        initial = self._by_name()
        id_a, id_b = initial[name_a]["_id"], initial[name_b]["_id"]

        self.client.push_batch([self._rename_op(id_a, name_c)], WORKSPACE, atomic=True)
        self.client.push_batch([self._upsert_op("a2", name_c, "v2")], WORKSPACE)
        after_rename = self._by_name()
        self.assertNotIn(name_a, after_rename)
        self.assertEqual(after_rename[name_c]["_id"], id_a)
        self.assertEqual(after_rename[name_c].get("description"), "v2")

        self.client.push_batch(
            [self._rename_op(id_a, name_b), self._rename_op(id_b, name_c)],
            WORKSPACE,
            atomic=True,
        )
        after_swap = self._by_name()
        self.assertEqual(after_swap[name_b]["_id"], id_a)
        self.assertEqual(after_swap[name_c]["_id"], id_b)

    def _create_op(self, batch_id: str, name: str) -> Dict[str, Any]:
        return {
            "op": "create",
            "type": "component",
            "batchId": batch_id,
            "data": {"rootWorkspace": WORKSPACE, "name": name, "typeId": COMPONENT_TYPE},
        }

    def test_a_refused_operation_leaves_nothing_of_its_request(self):
        """The first part of A15, which the test double encodes and the renames
        and a restore rely on: one request is applied whole or not at all."""
        kept, moved = self._name("rollback-kept"), self._name("rollback-moved")
        self.client.push_batch([self._upsert_op("k", kept, "v1")], WORKSPACE)
        kept_id = self._by_name()[kept]["_id"]
        with self.assertRaises(APIError):
            self.client.push_batch(
                [
                    self._create_op("new", self._name("rollback-new")),
                    self._rename_op(kept_id, moved),
                    # No component has this ID, so the request is refused here.
                    self._rename_op("0" * 24, self._name("rollback-nobody")),
                ],
                WORKSPACE,
                atomic=True,
            )
        after = self._by_name()
        self.assertNotIn(self._name("rollback-new"), after)
        self.assertNotIn(moved, after)
        self.assertEqual(after[kept]["_id"], kept_id)

    def test_an_upsert_by_a_name_two_components_hold_is_refused(self):
        """The second part of A15: with two components of one name, an upsert that
        matches on the name has no one component to update."""
        name = self._name("twin")
        self.client.push_batch(
            [self._create_op("a", name), self._create_op("b", name)], WORKSPACE, atomic=True
        )
        with self.assertRaises(APIError):
            self.client.push_batch([self._upsert_op("u", name, "changed")], WORKSPACE)
        twins = [c for c in self.client.fetch_components(WORKSPACE) if c.get("name") == name]
        self.assertEqual(len(twins), 2)
        self.assertNotIn("changed", [c.get("description") for c in twins])

    def test_a_rename_onto_a_name_another_component_keeps_is_refused(self):
        """The third part of A15: a rename that would leave two components of one
        name is refused, where the swap above, which leaves none, is accepted."""
        first, second = self._name("holder"), self._name("mover")
        self.client.push_batch(
            [self._upsert_op("h", first, "v1"), self._upsert_op("m", second, "v1")], WORKSPACE
        )
        before = self._by_name()
        with self.assertRaises(APIError):
            self.client.push_batch(
                [self._rename_op(before[second]["_id"], first)], WORKSPACE, atomic=True
            )
        after = self._by_name()
        self.assertEqual(after[first]["_id"], before[first]["_id"])
        self.assertEqual(after[second]["_id"], before[second]["_id"])


if __name__ == "__main__":
    unittest.main()
