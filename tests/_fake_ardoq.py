"""A stateful in-memory Ardoq, served through a real ``requests`` transport adapter.

WHAT THIS PROVES AND WHAT IT DOES NOT
-------------------------------------
This file encodes our *assumptions* about the Ardoq v2 API. Tests against it
prove the pipeline is internally consistent - operations we emit are ones we can
read back, a backup round-trips, a restore converges - but they cannot confirm
those assumptions are what Ardoq actually implements. Only a recorded real
response or a live call can do that (see test_contract_ardoq.py).

Every assumption is listed here so there is a single place to correct when the
real contract is confirmed; the tests will then show exactly what breaks.

  A1. POST /api/v2/batch takes {"components": {"create", "update", "upsert",
      "delete"}, "references": {...}} (documented at
      https://developer.ardoq.com/api-guides/batch/about/). Creates and upserts
      are applied first, then updates, then deletes. Aliases are not modelled.
  A2. `batchId` is a correlation id scoped to ONE request. A reference naming a
      batchId that is not defined in the same request cannot be resolved.
  A3. Component upsert is {"batchId", "uniqueBy": ["name", "rootWorkspace"], "body"}.
  A4. Reference upsert is {"uniqueBy": ["source", "target", "type"], "body"}; a
      reference belongs to its source component's workspace, so its body has no
      rootWorkspace. A `description` in the body was confirmed by the live
      contract test on 2026-11-01, with a numeric reference type.
  A5. Delete is {"id": oid} or a smart delete {"match": {...}} for zero or more
      rows, and never removes a dependency of the same request's upserts.
  A6. `parent`, `source` and `target` accept either a batchId from the same
      request or an existing component _id.
  A7. Collection reads return {"values": [...]} and honour limit/offset.
  A8. Every request carries an Authorization header.
  A10. A component upsert that creates a record needs a `typeId`, and may not set a
      calculated or read-only custom field, as a create and an update may not.
  A11. A `batchId` is a non-empty string without whitespace that names one record
      of its request.
  A9. A create is {"batchId"?, "body"} and always makes a new record; a component
      body needs rootWorkspace, name and typeId. An update is {"id",
      "ifVersionMatch", "body"}, names an existing record by its _id and changes
      only the fields in its body. A request that upserts components (or
      references) may not also create or update them. From the batch request
      schema in Ardoq's OpenAPI document and the operations guide; not yet
      confirmed by the live contract test.
  A10. A component's custom fields travel in its body's `customFields` object (the
      batch request schema), and an upsert or update changes only the fields it
      names, leaving the others, such as Survey answers, as they were. Confirmed
      by the live contract test on 2026-11-22.
  A11. A custom field sent as null is emptied. Confirmed by the live contract
      test on 2026-11-22.
  A12. GET /api/v2/workspaces/{id}/context returns `customFields` (each with its
      `apiKey`, `calculated` and `readOnly`) and `componentTypes` (each with its
      `typeId`, `name` and the `customFields` API keys it may carry), as Ardoq's
      OpenAPI document describes; confirmed by the live contract test on
      2026-11-22. A workspace without a context set here answers 404, as an Ardoq
      without the resource would.
  A13. Deleting a component removes every reference whose source or target it
      is: a reference cannot outlive either end. Inferred, not documented by
      Ardoq; test_contract_ardoq checks it live.
  A14. What deleting a component does to a child that is not deleted with it is
      not documented. The fake refuses such a request (400), so the tests show
      the engine never relies on either answer; test_contract_ardoq reports what
      a live Ardoq does.
  A15. A batch request is atomic: if any operation fails validation, no earlier
      mutation in the request persists. Component upserts with
      uniqueBy=["name", "rootWorkspace"] fail when more than one existing
      component in the workspace shares that name, and a batch whose component
      updates leave a renamed component sharing (rootWorkspace, name) with
      another component is rejected (while intra-batch A <-> B swaps succeed).
  A16. GET /api/v2/reports returns {"values": [{"_id", "name", "columns": [{"key",
      "label"}]}]}, filtered by an exact `name` when one is given;
      GET /api/v2/reports/{id} returns one definition; GET
      /api/v2/reports/{id}/run/objects returns {"_meta": {"columns": [...]},
      "values": [row, ...]} with each row keyed by column key when
      keyFormat=key and by label otherwise, a column without a value left out.
      A list or a run that has more names its next page in `_links.next.href`.
      From Ardoq's developer guide on 2026-12-05 (ADR 0031); the page size and
      the query a next link carries are the fake's own. Not yet confirmed by
      the live contract test.
  A17. Two component upserts of one request that address one (rootWorkspace,
      name) under two batchIds are refused. What a live Ardoq does with them is
      not documented and was not tried; the fake refuses, so the tests show the
      engine never sends two records to one component (ADR 0061).
  A18. GET /api/v2/references also takes `targetWorkspace`, and gives then the
      references whose target is in that workspace. A record says who made it in
      `_meta.createdBy`. Both are from Ardoq's OpenAPI document (ADR 0086) and
      not yet confirmed by the live contract test. The fake writes the second
      only when a test names a `user`.
"""

import copy
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse

import requests
from requests.adapters import HTTPAdapter

from ardoq_sync.utils.json_types import is_json_object

DEFAULT_MODEL_ID = "model-1"


class UnresolvedBatchIdError(Exception):
    """A reference named a batchId that this request never defined (assumption A2)."""


class OrphaningDeleteError(ValueError):
    """A delete would leave a surviving child without its parent (assumption A14)."""


Store = Dict[str, Dict[str, Any]]


class _Undo:
    """What one batch request changed in one store, so that a refused request
    leaves the store as it found it (assumption A15). It keeps each record as it
    was when the request first touched it, where a deep copy of the whole store
    for every request, applied or not, made a push of N components cost N
    squared. Only a refused request pays for a copy of the store now."""

    def __init__(self, store: Store) -> None:
        self._store = store
        # Record id -> the record before the request, None for one it made.
        self._before: Dict[str, Optional[Dict[str, Any]]] = {}
        self._order: Optional[List[str]] = None

    def keep(self, key: str) -> None:
        """Call before the request writes, changes or removes ``key``. A copy one
        level deep is enough: a write replaces a record's values and never
        changes one of them in place."""
        if key not in self._before:
            held = self._store.get(key)
            self._before[key] = None if held is None else dict(held)

    def keep_removed(self, key: str) -> None:
        """Call before the request removes ``key``: a record put back would
        otherwise come last, so the order is kept as well."""
        if self._order is None:
            self._order = list(self._store)
        self.keep(key)

    def restored(self) -> Store:
        """The store as it was before the request, in the order it had."""
        held = dict(self._store)
        made: Set[str] = set()
        for key, before in self._before.items():
            if before is None:
                made.add(key)
            else:
                held[key] = before
        order = list(self._store) if self._order is None else self._order
        return {key: held[key] for key in order if key not in made}


@dataclass
class _Batch:
    """What lives as long as one batch request: its batchIds (A2), what it
    changed (A15) and the look-ups its upserts read. The look-ups are read from
    the stores once a request, never kept between two, because tests write to
    ``components`` and ``references`` directly."""

    components: _Undo
    references: _Undo
    seq: int
    ids: Dict[str, str] = field(default_factory=lambda: {})
    # (rootWorkspace, name) -> the keys of the components that hold it.
    by_name: Optional[Dict[Tuple[str, str], List[str]]] = None
    # (source, target, type) -> the key of the first reference that holds it.
    by_ends: Optional[Dict[Tuple[Any, Any, Any], str]] = None


def _ends(reference: Dict[str, Any]) -> Tuple[Any, Any, Any]:
    """What a reference upsert is unique by (A4)."""
    return reference.get("source"), reference.get("target"), reference.get("type")


def _hashable(key: Tuple[Any, ...]) -> bool:
    """Whether ``key`` can be looked up: a reference type sent as a list or an
    object cannot, and is compared record by record as before."""
    try:
        hash(key)
    except TypeError:
        return False
    return True


class FakeArdoq:
    """In-memory Ardoq workspace store with batch-API semantics."""

    def __init__(self) -> None:
        self.workspaces: Dict[str, Dict[str, Any]] = {}
        self.components: Store = {}
        self.references: Store = {}
        self.component_types: List[Dict[str, str]] = [
            {"_id": "ct-general", "name": "General"},
            {"_id": "ct-fallback", "name": "Fallback"},
        ]
        # The model's reference types, as a list of {"id", "name"}; None leaves
        # them out of the model, as before a test gives any.
        self.reference_types: Optional[List[Dict[str, Any]]] = None
        # A12: the context each workspace answers with, when a test gives it one.
        self.contexts: Dict[str, Dict[str, Any]] = {}
        self.max_batch_operations: Optional[int] = None
        self.batch_requests: List[Dict[str, Any]] = []
        self.unauthenticated_requests: List[str] = []
        # A16: report id -> {"_id", "name", "columns", "rows"}; rows are keyed by
        # column key.
        self.reports: Dict[str, Dict[str, Any]] = {}
        self.report_page_size = 100
        # Query parameters a next link leaves out, as a server may: the reader must
        # send them again itself.
        self.report_link_drops: Set[str] = set()
        # Every request served, as (method, path), so a test can prove a reader
        # sent nothing but GET.
        self.request_log: List[Tuple[str, str]] = []
        self.read_only = False
        # A18: who makes what is created from here on; None leaves it unsaid.
        self.user: Optional[str] = None
        self._seq = 0

    def add_report(
        self, name: str, columns: List[Tuple[str, str]], rows: Optional[List[Dict[str, Any]]] = None
    ) -> str:
        """Adds a report with ``columns`` as (key, label) and ``rows`` keyed by key."""
        report_id = self._next_id("report")
        self.reports[report_id] = {
            "_id": report_id,
            "name": name,
            "columns": [{"key": key, "label": label} for key, label in columns],
            "rows": list(rows or []),
        }
        return report_id

    def _report_page(
        self,
        request: requests.PreparedRequest,
        path: str,
        params: Dict[str, List[str]],
        rows: List[Dict[str, Any]],
        extra: Dict[str, Any],
    ) -> requests.Response:
        offset = int(params.get("offset", ["0"])[0])
        end = offset + self.report_page_size
        links: Dict[str, Any] = {}
        if end < len(rows):
            query = "&".join(
                [f"offset={end}"]
                + [
                    f"{key}={values[0]}"
                    for key, values in sorted(params.items())
                    if key != "offset" and key not in self.report_link_drops
                ]
            )
            links["next"] = {"href": f"{path}?{query}"}
        return _response(request, 200, {**extra, "values": rows[offset:end], "_links": links})

    def _reports(
        self, request: requests.PreparedRequest, path: str, params: Dict[str, List[str]]
    ) -> requests.Response:
        parts = path.split("/")[4:]
        if not parts:
            name = params.get("name", [None])[0]
            definitions = [
                {key: value for key, value in report.items() if key != "rows"}
                for report in self.reports.values()
                if name is None or report["name"] == name
            ]
            return self._report_page(request, path, params, definitions, {})
        report = self.reports.get(parts[0])
        if report is None:
            return _response(request, 404, {"message": "Not found"})
        if len(parts) == 1:
            return _response(
                request, 200, {key: value for key, value in report.items() if key != "rows"}
            )
        if parts[1:] != ["run", "objects"]:
            return _response(request, 404, {"message": "Not found"})
        by_key = params.get("keyFormat", ["label"])[0] == "key"
        labels = {column["key"]: column["label"] for column in report["columns"]}
        rows = [
            {(key if by_key else labels.get(key, key)): value for key, value in row.items()}
            for row in report["rows"]
        ]
        return self._report_page(
            request, path, params, rows, {"_meta": {"columns": report["columns"]}}
        )

    def _check_writable_fields(self, workspace_id: str, body: Dict[str, Any]) -> None:
        context = self.contexts.get(workspace_id)
        custom = body.get("customFields")
        if context is None or not is_json_object(custom):
            return
        non_writable = {
            str(entry["apiKey"])
            for entry in context.get("customFields") or ()
            if is_json_object(entry)
            and entry.get("apiKey")
            and (entry.get("calculated") or entry.get("readOnly"))
        }
        forbidden = sorted(set(custom) & non_writable)
        if forbidden:
            raise ValueError(
                f"Cannot write calculated or read-only customFields: {', '.join(forbidden)}"
            )

    # ---------------- state helpers ----------------

    def _made(self) -> Dict[str, Any]:
        return {} if self.user is None else {"_meta": {"createdBy": self.user}}

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def create_workspace(self, name: str) -> str:
        ws_id = self._next_id("ws")
        self.workspaces[ws_id] = {"_id": ws_id, "name": name, "componentModel": DEFAULT_MODEL_ID}
        return ws_id

    def components_in(self, workspace_id: str) -> List[Dict[str, Any]]:
        return [c for c in self.components.values() if c.get("rootWorkspace") == workspace_id]

    def references_in(self, workspace_id: str) -> List[Dict[str, Any]]:
        return [r for r in self.references.values() if r.get("rootWorkspace") == workspace_id]

    def component_named(self, workspace_id: str, name: str) -> Optional[Dict[str, Any]]:
        for comp in self.components_in(workspace_id):
            if comp.get("name") == name:
                return comp
        return None

    # ---------------- batch application ----------------

    def _apply_batch(self, request: Dict[str, Any]) -> None:
        self.batch_requests.append(request)
        batch = _Batch(_Undo(self.components), _Undo(self.references), self._seq)
        try:
            self._apply_batch_inner(request, batch)
        except Exception:
            # Copies, as the snapshot the fake once took of every request was:
            # a record a test still holds from before a refused request is no
            # longer the one in the store, so writing to it changes nothing.
            self.components = copy.deepcopy(batch.components.restored())
            self.references = copy.deepcopy(batch.references.restored())
            self._seq = batch.seq
            raise

    def _apply_batch_inner(self, request: Dict[str, Any], batch: _Batch) -> None:
        unknown = set(request) - {"components", "references"}
        if unknown:
            raise ValueError(f"Unsupported batch request keys: {sorted(unknown)}")
        components: Dict[str, Any] = request.get("components") or {}
        references: Dict[str, Any] = request.get("references") or {}
        if self.max_batch_operations is not None:
            total_ops = sum(
                len(section.get(action) or ())
                for section in (components, references)
                for action in ("create", "update", "upsert", "delete")
            )
            if total_ops > self.max_batch_operations:
                raise ValueError(
                    f"Batch has {total_ops} operations, over limit {self.max_batch_operations}."
                )
        for name, section in (("components", components), ("references", references)):
            actions = set(section) - {"create", "update", "upsert", "delete"}
            if actions:
                raise ValueError(f"Unsupported {name} actions: {sorted(actions)}")
            # A9: an upsert may not share a request with a create or an update.
            if "upsert" in section and ("create" in section or "update" in section):
                raise ValueError(f"A request may not upsert and create or update {name}.")

        # A17: two upserts of one request that address one component by its name
        # under two batchIds are two records written to one; a real workspace
        # would keep the second and lose the first without a word.
        addressed: Dict[Tuple[str, str], Any] = {}
        for entry in components.get("upsert", []):
            body: Dict[str, Any] = entry.get("body") or {}
            key = (str(body.get("rootWorkspace")), str(body.get("name")))
            if addressed.setdefault(key, entry.get("batchId")) != entry.get("batchId"):
                raise ValueError(
                    f"Two upserts of one request address component {key[1]!r} in workspace "
                    f"{key[0]!r} (assumption A17)."
                )

        # A2: batchIds live only for the duration of this request.
        protected: Set[str] = set()
        renamed_targets: Set[Tuple[str, str]] = set()
        for entry in components.get("create", []):
            protected.add(self._create_component(entry, batch))
        for entry in components.get("upsert", []):
            protected.add(self._upsert_component(entry, batch))
        for entry in components.get("update", []):
            comp_id, renamed_to = self._update_component(entry, batch)
            protected.add(comp_id)
            if renamed_to is not None:
                renamed_targets.add(renamed_to)
        for entry in references.get("create", []):
            protected.update(self._create_reference(entry, batch))
        for entry in references.get("upsert", []):
            protected.update(self._upsert_reference(entry, batch))
        for entry in references.get("update", []):
            protected.update(self._update_reference(entry, batch))
        # A5: deletes never remove a dependency of this request's upserts.
        for comp_id in list(protected):
            parent = self.components.get(comp_id, {}).get("parent")
            while parent and parent not in protected:
                protected.add(parent)
                parent = self.components.get(parent, {}).get("parent")

        deleted = {
            comp_id
            for entry in components.get("delete", [])
            for comp_id in self._matching(self.components, entry)
            if comp_id not in protected
        }
        # Read through even when nothing is deleted: a ``parent`` a test planted
        # that cannot be looked up (a list, an object) refuses the request here.
        orphans = sorted(
            comp_id
            for comp_id, component in self.components.items()
            if comp_id not in deleted and component.get("parent") in deleted
        )
        if orphans:
            raise OrphaningDeleteError(
                f"Deleting a parent of {', '.join(orphans)} without them (assumption A14)."
            )
        for entry in references.get("delete", []):
            for ref_id in self._matching(self.references, entry):
                batch.references.keep_removed(ref_id)
                self.references.pop(ref_id, None)
        for comp_id in deleted:
            batch.components.keep_removed(comp_id)
            self.components.pop(comp_id, None)
        # A13: a reference goes with either of its ends. Read through even when
        # nothing is deleted, for a planted ``source`` or ``target`` as above.
        for ref_id in [
            ref_id
            for ref_id, reference in self.references.items()
            if reference.get("source") in deleted or reference.get("target") in deleted
        ]:
            batch.references.keep_removed(ref_id)
            del self.references[ref_id]
        # A15: a rename update may not leave two components sharing (rootWorkspace, name).
        for ws_id, target_name in sorted(renamed_targets):
            holders = [c for c in self.components_in(ws_id) if c.get("name") == target_name]
            if len(holders) > 1:
                raise ValueError(
                    f"Duplicate component name {target_name!r} in workspace {ws_id!r} (A15)."
                )

    @staticmethod
    def _matching(store: Dict[str, Dict[str, Any]], entry: Dict[str, Any]) -> List[str]:
        """A5: delete by {"id": oid} or by {"match": {...}} (zero or more rows)."""
        if "id" in entry:
            return [entry["id"]] if entry["id"] in store else []
        match = entry.get("match")
        if not is_json_object(match) or not match:
            raise ValueError(f"Delete needs an id or a match: {entry}")
        return [
            key
            for key, row in store.items()
            if all(row.get(field) == value for field, value in match.items())
        ]

    def _resolve(self, value: Any, batch_ids: Dict[str, str]) -> Any:
        """Resolves a batchId to a real component id (assumptions A2, A6)."""
        if value is None:
            return None
        if value in batch_ids:
            return batch_ids[value]
        if value in self.components:
            return value
        raise UnresolvedBatchIdError(
            f"'{value}' is neither a batchId defined in this request nor a known component id"
        )

    def _create_component(self, entry: Dict[str, Any], batch: _Batch) -> str:
        # A9: a create never matches an existing component.
        body = dict(entry.get("body") or {})
        missing = [name for name in ("rootWorkspace", "name", "typeId") if not body.get(name)]
        if missing:
            raise ValueError(f"Component create body needs {', '.join(missing)}.")
        self._check_writable_fields(str(body["rootWorkspace"]), body)
        if body.get("parent") is not None:
            body["parent"] = self._resolve(body["parent"], batch.ids)
        comp_id = self._next_id("c")
        body.update({"_id": comp_id, **self._made()})
        batch.components.keep(comp_id)
        self.components[comp_id] = body
        if entry.get("batchId"):
            self._define(batch.ids, entry["batchId"], comp_id)
        return comp_id

    @staticmethod
    def _updated(store: Dict[str, Dict[str, Any]], entry: Dict[str, Any]) -> Dict[str, Any]:
        """A9: the record an update names, after checking the entry's shape."""
        if entry.get("ifVersionMatch") != "latest" and not isinstance(
            entry.get("ifVersionMatch"), int
        ):
            raise ValueError("An update needs ifVersionMatch.")
        if entry.get("id") not in store:
            raise ValueError(f"No record '{entry.get('id')}' to update.")
        return store[entry["id"]]

    def _update_component(
        self, entry: Dict[str, Any], batch: _Batch
    ) -> Tuple[str, Optional[Tuple[str, str]]]:
        record = self._updated(self.components, entry)
        batch.components.keep(entry["id"])
        body = dict(entry.get("body") or {})
        unknown = set(body) - {
            "name",
            "description",
            "parent",
            "customFields",
            "color",
            "shape",
            "icon",
            "image",
        }
        if unknown:
            raise ValueError(f"Component update cannot set: {sorted(unknown)}")
        workspace_id = str(record.get("rootWorkspace") or "")
        old_name = record.get("name")
        self._check_writable_fields(workspace_id, body)
        if body.get("parent") is not None:
            body["parent"] = self._resolve(body["parent"], batch.ids)
        self._apply_body(record, body)
        new_name = record.get("name")
        renamed_to = (
            (workspace_id, str(new_name))
            if "name" in body and isinstance(new_name, str) and new_name != old_name
            else None
        )
        return str(record["_id"]), renamed_to

    @staticmethod
    def _apply_body(record: Dict[str, Any], body: Dict[str, Any]) -> None:
        """A10 and A11: the body's fields over the record's, its customFields merged
        field by field, a null one kept as emptied."""
        fields = body.pop("customFields", None)
        record.update(body)
        if is_json_object(fields):
            record["customFields"] = {**(record.get("customFields") or {}), **fields}

    def _create_reference(self, entry: Dict[str, Any], batch: _Batch) -> Tuple[str, str]:
        body = dict(entry.get("body") or {})
        if "rootWorkspace" in body or body.get("type") is None:
            raise ValueError("A reference create body needs a type and no rootWorkspace.")
        source = self._resolve(body.get("source"), batch.ids)
        target = self._resolve(body.get("target"), batch.ids)
        ref_id = self._next_id("r")
        body.update(
            {
                "_id": ref_id,
                **self._made(),
                "source": source,
                "target": target,
                "rootWorkspace": self.components[source].get("rootWorkspace"),
            }
        )
        batch.references.keep(ref_id)
        self.references[ref_id] = body
        return source, target

    def _update_reference(self, entry: Dict[str, Any], batch: _Batch) -> Tuple[str, str]:
        record = self._updated(self.references, entry)
        batch.references.keep(entry["id"])
        body = dict(entry.get("body") or {})
        unknown = set(body) - {"source", "target", "description", "displayText", "customFields"}
        if unknown:
            raise ValueError(f"Reference update cannot set: {sorted(unknown)}")
        for end in ("source", "target"):
            if end in body:
                body[end] = self._resolve(body[end], batch.ids)
        record.update(body)
        record["rootWorkspace"] = self.components[record["source"]].get("rootWorkspace")
        return record["source"], record["target"]

    def _named(self, batch: _Batch) -> Dict[Tuple[str, str], List[str]]:
        """The request's look-up of components by workspace and name, read from
        the store when its first upsert asks: its creates are in it by then."""
        if batch.by_name is None:
            batch.by_name = {}
            for key, record in self.components.items():
                self._file(batch.by_name, key, record)
        return batch.by_name

    @staticmethod
    def _file(
        by_name: Dict[Tuple[str, str], List[str]],
        key: str,
        record: Dict[str, Any],
        remove: bool = False,
    ) -> None:
        """Files ``key`` under the workspace and name ``record`` holds, or takes
        it from there. An upsert asks for both as text, so a record that holds
        either as anything else is never the one it means, and is not filed: a
        list or an object could not be."""
        workspace, name = record.get("rootWorkspace"), record.get("name")
        if not (isinstance(workspace, str) and isinstance(name, str)):
            return
        keys = by_name.setdefault((workspace, name), [])
        if remove and key in keys:
            keys.remove(key)
        elif not remove and key not in keys:
            keys.append(key)

    def _upsert_component(self, entry: Dict[str, Any], batch: _Batch) -> str:
        # A3: only name + rootWorkspace identity is modelled here.
        if sorted(entry.get("uniqueBy") or []) != ["name", "rootWorkspace"]:
            raise ValueError(f"Unsupported component uniqueBy: {entry.get('uniqueBy')}")
        body = dict(entry.get("body") or {})
        workspace_id = body.get("rootWorkspace")
        if not workspace_id or not body.get("name"):
            raise ValueError("Component upsert body needs rootWorkspace and name.")

        self._check_writable_fields(str(workspace_id), body)
        asked = (str(workspace_id), str(body["name"]))
        by_name = self._named(batch)
        held = by_name.get(asked, [])
        matches = [self.components[key] for key in held]
        if len(matches) > 1:
            raise ValueError(
                f"Ambiguous component upsert for name {body['name']!r} in workspace "
                f"{workspace_id!r} (assumption A15)."
            )
        existing = matches[0] if matches else None
        if existing is None and not body.get("typeId"):
            # A10: an upsert that creates is a create, and a component needs a type.
            raise ValueError("Component upsert that creates needs a typeId.")
        comp_id = existing["_id"] if existing else self._next_id("c")

        if body.get("parent") is not None:
            body["parent"] = self._resolve(body["parent"], batch.ids)

        record = dict(existing or self._made())
        self._apply_body(record, body)
        record["_id"] = comp_id
        batch.components.keep(comp_id)
        replaced = self.components.get(comp_id)
        if replaced is not None:
            self._file(by_name, comp_id, replaced, remove=True)
        self.components[comp_id] = record
        self._file(by_name, comp_id, record)

        if entry.get("batchId"):
            self._define(batch.ids, entry["batchId"], comp_id)
        return comp_id

    @staticmethod
    def _define(batch_ids: Dict[str, str], batch_id: Any, comp_id: str) -> None:
        """A11: a batchId names one record of its request; it is a non-empty string
        without whitespace, and naming a second record with it is refused."""
        if not isinstance(batch_id, str) or not batch_id or batch_id != "".join(batch_id.split()):
            raise ValueError(f"Invalid batchId: {batch_id!r}")
        if batch_ids.get(batch_id, comp_id) != comp_id:
            raise ValueError(f"batchId '{batch_id}' is defined twice in one request.")
        batch_ids[batch_id] = comp_id

    def _first_with(self, batch: _Batch, ends: Tuple[Any, Any, Any]) -> Optional[str]:
        """The key of the first reference in the store with the source, target and
        type of ``ends``, from the request's look-up, which is read from the store
        when its first upsert asks: its creates are in it by then."""
        if not _hashable(ends):
            return next((k for k, held in self.references.items() if _ends(held) == ends), None)
        if batch.by_ends is None:
            batch.by_ends = {}
            for key, held in self.references.items():
                if _hashable(_ends(held)):
                    batch.by_ends.setdefault(_ends(held), key)
        return batch.by_ends.get(ends)

    def _upsert_reference(self, entry: Dict[str, Any], batch: _Batch) -> Tuple[str, str]:
        # A4: identity is source + target + type; the workspace is the source's.
        if sorted(entry.get("uniqueBy") or []) != ["source", "target", "type"]:
            raise ValueError(f"Unsupported reference uniqueBy: {entry.get('uniqueBy')}")
        body = dict(entry.get("body") or {})
        if "rootWorkspace" in body:
            raise ValueError("A reference body must not carry rootWorkspace.")
        source = self._resolve(body.get("source"), batch.ids)
        target = self._resolve(body.get("target"), batch.ids)
        ends = (source, target, body.get("type"))
        body.update(
            {
                "source": source,
                "target": target,
                "rootWorkspace": self.components[source].get("rootWorkspace"),
            }
        )

        key = self._first_with(batch, ends)
        if key is not None:
            batch.references.keep(key)
            self.references[key].update(body)
            return source, target

        ref_id = self._next_id("r")
        body.update({"_id": ref_id, **self._made()})
        batch.references.keep(ref_id)
        self.references[ref_id] = body
        if batch.by_ends is not None and _hashable(ends):
            batch.by_ends.setdefault(ends, ref_id)
        return source, target

    # ---------------- HTTP surface ----------------

    def handle(self, request: requests.PreparedRequest) -> requests.Response:
        # PreparedRequest carries url as Optional[str] and body as bytes|str;
        # normalise both once so the routing below is plain string work.
        parsed = urlparse(str(request.url or ""))
        path: str = parsed.path
        params: Dict[str, List[str]] = parse_qs(parsed.query)

        if not request.headers.get("Authorization"):
            self.unauthenticated_requests.append(f"{request.method} {path}")
            return _response(request, 401, {"message": "Unauthorized"})
        self.request_log.append((str(request.method), path))
        if self.read_only and request.method != "GET":
            return _response(request, 405, {"message": "This Ardoq accepts only reads"})

        if request.method == "GET" and (
            path == "/api/v2/reports" or path.startswith("/api/v2/reports/")
        ):
            return self._reports(request, path, params)

        if request.method == "POST" and path == "/api/v2/batch":
            raw_body = request.body or "{}"
            body = (
                raw_body.decode("utf-8")
                if isinstance(raw_body, (bytes, bytearray))
                else str(raw_body)
            )
            payload = json.loads(body)
            try:
                self._apply_batch(payload)
            except (UnresolvedBatchIdError, ValueError) as e:
                return _response(request, 400, {"message": str(e)})
            return _response(request, 200, {"status": "ok"})

        if request.method == "GET" and path == "/api/v2/workspaces":
            return _response(request, 200, {"values": list(self.workspaces.values())})

        if request.method == "GET" and path.endswith("/context"):
            context = self.contexts.get(path.split("/")[-2])
            if context is None:
                return _response(request, 404, {"message": "Not found"})
            return _response(request, 200, context)

        if request.method == "GET" and path.startswith("/api/v2/workspaces/"):
            ws_id = path.rsplit("/", 1)[-1]
            if ws_id not in self.workspaces:
                return _response(request, 404, {"message": "Not found"})
            return _response(request, 200, self.workspaces[ws_id])

        if request.method == "DELETE" and path.startswith("/api/v2/workspaces/"):
            ws_id = path.rsplit("/", 1)[-1]
            if self.workspaces.pop(ws_id, None) is None:
                return _response(request, 404, {"message": "Not found"})
            for store in (self.components, self.references):
                for key in [k for k, v in store.items() if v.get("rootWorkspace") == ws_id]:
                    del store[key]
            return _response(request, 204, None)

        if request.method == "GET" and path.startswith("/api/v2/models/"):
            model: Dict[str, Any] = {"componentTypes": self.component_types}
            if self.reference_types is not None:
                model["referenceTypes"] = self.reference_types
            return _response(request, 200, model)

        if request.method == "GET" and path == "/api/v2/components":
            return self._collection(request, params, self.components)

        if request.method == "GET" and path == "/api/v2/references":
            return self._collection(request, params, self.references)

        return _response(request, 404, {"message": f"No route for {request.method} {path}"})

    def _collection(
        self,
        request: requests.PreparedRequest,
        params: Dict[str, List[str]],
        store: Dict[str, Dict[str, Any]],
    ) -> requests.Response:
        rows = list(store.values())
        if "rootWorkspace" in params:
            rows = [r for r in rows if r.get("rootWorkspace") == params["rootWorkspace"][0]]
        if "targetWorkspace" in params:
            inside = {
                key
                for key, held in self.components.items()
                if held.get("rootWorkspace") == params["targetWorkspace"][0]
            }
            rows = [r for r in rows if r.get("target") in inside]
        limit = int(params.get("limit", ["1000"])[0])
        offset = int(params.get("offset", ["0"])[0])
        return _response(request, 200, {"values": rows[offset : offset + limit]})


def _response(request: requests.PreparedRequest, status: int, payload: Any) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = b"" if payload is None else json.dumps(payload).encode("utf-8")
    response.headers["Content-Type"] = "application/json"
    response.url = request.url or ""
    response.request = request
    return response


class FakeArdoqAdapter(HTTPAdapter):
    """Routes a requests.Session to a FakeArdoq without opening a socket."""

    def __init__(self, server: FakeArdoq) -> None:
        self.server = server
        super().__init__()

    # The transport options are ignored: nothing leaves the process.
    def send(
        self,
        request: requests.PreparedRequest,
        stream: bool = False,
        timeout: Any = None,
        verify: Any = True,
        cert: Any = None,
        proxies: Any = None,
    ) -> requests.Response:
        return self.server.handle(request)


BASE_URL = "https://ardoq.test"


def fake_session(server: FakeArdoq) -> requests.Session:
    session = requests.Session()
    session.mount(BASE_URL, FakeArdoqAdapter(server))
    return session
