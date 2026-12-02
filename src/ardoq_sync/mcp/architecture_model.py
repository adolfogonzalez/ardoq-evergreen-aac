"""Reads a C4 architecture repository or manifest, or a FINOS CALM document or
bundle, from a local path, offline: it is validated as the sync validates it, and
nothing is fetched, pushed or stored.

This module and the protocol are all a server over a local model needs, so it
imports nothing of the API's data source, engine settings or web framework.
"""

import asyncio
import os
import threading
from dataclasses import dataclass, field
from datetime import date
from typing import (
    Annotated,
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Literal,
    Mapping,
    Optional,
    Tuple,
)

from pydantic import BaseModel, ConfigDict, Field

from ardoq_sync.architecture.c4 import C4Error, refuse_symlink_path
from ardoq_sync.architecture.calm_model import CalmFlow
from ardoq_sync.architecture.manifest_parser import (
    ArchitectureManifestError,
    ParsedManifest,
    load_manifest_path,
)
from ardoq_sync.architecture.policy_config import PolicyConfigError, PolicyReport
from ardoq_sync.architecture.policy_engine import evaluate
from ardoq_sync.architecture.repository import MAX_DIRECTORY_DEPTH, MAX_REPOSITORY_FILES
from ardoq_sync.mcp.protocol import Caller, Tool, ToolError
from ardoq_sync.models import C4Level
from ardoq_sync.utils.security import sanitize_for_log

TOOL_NAME = "inspect_architecture_model"
MAX_ITEMS = 200
MAX_CACHED_PATHS = 8
SECTION_SUMMARY = "summary"
SECTION_DEPLOYMENTS = "deployments"
SECTION_RISKS = "risks"
SECTION_PATTERNS = "patterns"
SECTION_FLOWS = "flows"
SECTION_CONTROLS = "controls"
LEVEL_SECTIONS = {
    "systems": C4Level.CONTEXT.value,
    "containers": C4Level.CONTAINER.value,
    "components": C4Level.COMPONENT.value,
}
SECTIONS = (
    SECTION_SUMMARY,
    *LEVEL_SECTIONS,
    SECTION_DEPLOYMENTS,
    SECTION_RISKS,
    SECTION_PATTERNS,
    SECTION_FLOWS,
    SECTION_CONTROLS,
)
MAX_ERROR_LENGTH = 500

Fingerprint = Tuple[Tuple[str, int, int, int], ...]
WatchedStatus = Tuple[Tuple[str, Optional[Tuple[int, int]]], ...]


class ArchitectureInspection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    section: Literal[
        "summary",
        "systems",
        "containers",
        "components",
        "deployments",
        "risks",
        "patterns",
        "flows",
        "controls",
    ] = "summary"
    limit: Annotated[int, Field(ge=1, le=MAX_ITEMS)] = 50


@dataclass
class _ParsedModel:
    """One model as it was last read, and its policy report for each day asked."""

    fingerprint: Fingerprint
    parsed: ParsedManifest
    watched: Tuple[str, ...] = ()
    watched_status: Optional[WatchedStatus] = None
    reports: Dict[date, PolicyReport] = field(default_factory=dict[date, PolicyReport])


_parsed: Dict[str, _ParsedModel] = {}
_parsed_lock = threading.Lock()


def _model_files(path: str) -> Iterator[Tuple[str, os.stat_result]]:
    """The files the loader reads from ``path``, bounded by repository depth and file
    count limits. Symlinks on ``path`` itself are refused; symlinks inside a directory
    are recorded via ``lstat`` so the loader can refuse them with its own error."""
    try:
        refuse_symlink_path(path, "Architecture path")
    except C4Error as e:
        raise ToolError(
            f"The architecture model is not valid: {sanitize_for_log(e, MAX_ERROR_LENGTH)}"
        ) from e
    if not os.path.isdir(path):
        yield path, os.lstat(path)
        return
    files_seen = 0
    stack: List[Tuple[str, int]] = [(path, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > MAX_DIRECTORY_DEPTH:
            raise ToolError(
                "The architecture model is not valid: directory nesting exceeds "
                f"{MAX_DIRECTORY_DEPTH} levels."
            )
        subdirectories: List[str] = []
        with os.scandir(current) as entries:
            for entry in sorted(entries, key=lambda found: found.name):
                if entry.name.startswith("."):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    subdirectories.append(entry.path)
                    continue
                try:
                    status = os.lstat(entry.path)
                except FileNotFoundError:
                    continue
                files_seen += 1
                if files_seen > MAX_REPOSITORY_FILES:
                    raise ToolError(
                        "The architecture model is not valid: repository exceeds "
                        f"{MAX_REPOSITORY_FILES} files."
                    )
                yield entry.path, status
        stack.extend((folder, depth + 1) for folder in reversed(subdirectories))


def fingerprint(path: str) -> Fingerprint:
    """File statuses under ``path`` without reading file contents."""
    return tuple(
        sorted(
            (
                (name, status.st_mode, status.st_size, status.st_mtime_ns)
                for name, status in _model_files(path)
            ),
            key=lambda item: item[0],
        )
    )


def _watched_files(path: str, parsed: ParsedManifest) -> Tuple[str, ...]:
    """External ``specPath`` and CALM referenced files resolved by the loader."""
    base = os.path.realpath(path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path)))
    specs = {
        os.path.realpath(os.path.join(base, declaration["specPath"]))
        for declarations in parsed.interfaces.values()
        for declaration in declarations
        if declaration.get("specPath")
    }
    referenced = set(parsed.calm.referenced_files if parsed.calm is not None else ())
    return tuple(sorted(specs | referenced))


def _statuses(names: Tuple[str, ...]) -> Dict[str, Optional[Tuple[int, int]]]:
    found: Dict[str, Optional[Tuple[int, int]]] = {}
    for name in names:
        try:
            status = os.stat(name)
        except OSError:
            found[name] = None
            continue
        found[name] = (status.st_size, status.st_mtime_ns)
    return found


def file_status(names: Tuple[str, ...]) -> WatchedStatus:
    """Each watched file's ``(size, mtime_ns)``, or ``None`` when absent."""
    statuses = _statuses(names)
    return tuple((name, statuses[name]) for name in names)


def _held_status(watched: Tuple[str, ...], parsed: ParsedManifest) -> Optional[WatchedStatus]:
    statuses = _statuses(watched)
    recorded: Mapping[str, Tuple[int, int]] = (
        parsed.calm.referenced_files if parsed.calm is not None else {}
    )
    if any(status is None for status in statuses.values()) or any(
        statuses.get(name) != status for name, status in recorded.items()
    ):
        return None
    return tuple((name, statuses[name]) for name in watched)


def _read(path: str) -> ParsedManifest:
    try:
        return load_manifest_path(path, enforce_risk_policy=False)
    except ArchitectureManifestError as e:
        raise ToolError(
            f"The architecture model is not valid: {sanitize_for_log(e, MAX_ERROR_LENGTH)}"
        ) from e


def _load(path: str) -> _ParsedModel:
    """Returns the cached model when unchanged; parses outside the cache lock on miss."""
    try:
        current = fingerprint(path)
    except OSError as e:
        raise ToolError(
            f"The architecture model cannot be read: {sanitize_for_log(e, MAX_ERROR_LENGTH)}"
        ) from e
    with _parsed_lock:
        held = _parsed.get(path)
    if (
        held is not None
        and held.fingerprint == current
        and held.watched_status is not None
        and file_status(held.watched) == held.watched_status
    ):
        return held
    with _parsed_lock:
        _parsed.pop(path, None)
    parsed = _read(path)
    watched = _watched_files(path, parsed)
    fresh = _ParsedModel(current, parsed, watched, _held_status(watched, parsed))
    with _parsed_lock:
        if len(_parsed) >= MAX_CACHED_PATHS and path not in _parsed:
            _parsed.pop(next(iter(_parsed)))
        _parsed[path] = fresh
    return fresh


def _element(parsed: ParsedManifest, record: Mapping[str, Any]) -> Dict[str, Any]:
    element_id = str(record.get("id"))
    shown: Dict[str, Any] = {
        "id": record.get("id"),
        "name": record.get("name"),
        "type": record.get("type"),
        "description": record.get("description"),
        "external": record.get("id") in parsed.external,
        "technologies": [t.name for t in parsed.technologies.get(element_id, [])],
    }
    governance = parsed.ai_governance.get(element_id)
    if governance is not None:
        # The element's AI governance declaration, as it was validated (ADR 0030).
        shown["aiGovernance"] = governance.to_dict()
    return shown


def _elements(parsed: ParsedManifest, level: str) -> List[Dict[str, Any]]:
    return [
        _element(parsed, record)
        for record in parsed.records
        if parsed.c4_levels.get(str(record.get("id"))) == level
    ]


def _flows(flows: List[CalmFlow], limit: int) -> List[Dict[str, Any]]:
    budget = limit
    items: List[Dict[str, Any]] = []
    for flow in flows[:limit]:
        messages = flow.messages[:budget]
        budget -= len(messages)
        shown = CalmFlow(
            flow.unique_id, flow.name, flow.description, flow.document, messages
        ).to_dict()
        shown["message_count"] = len(flow.messages)
        shown["messages_truncated"] = len(messages) < len(flow.messages)
        items.append(shown)
    return items


def _policy(model: _ParsedModel, today: date) -> Dict[str, Any]:
    with _parsed_lock:
        report = model.reports.get(today)
    if report is None:
        try:
            report = evaluate(model.parsed, today)
        except PolicyConfigError as e:
            raise ToolError(
                f"The model's policies are not valid: {sanitize_for_log(e, MAX_ERROR_LENGTH)}"
            ) from e
        with _parsed_lock:
            model.reports.clear()
            model.reports[today] = report
    return {
        "passed": report.passed,
        "violations": [violation.to_dict() for violation in report.violations],
        "pattern_conformance": report.pattern_conformance,
        "aigfControlIds": list(report.aigf_control_ids),
    }


def _inspect_model(model: _ParsedModel, section: str, limit: int, today: date) -> Dict[str, Any]:
    parsed = model.parsed
    if section == SECTION_SUMMARY:
        levels = list(parsed.c4_levels.values())
        return {
            "valid": True,
            "schema_version": parsed.schema_version,
            "elements": len(parsed.records),
            "by_c4_level": {level: levels.count(level) for level in sorted(set(levels))},
            "deployments": len(parsed.deployments),
            "risks": len(parsed.risks),
            "elevated_risks": sum(1 for risk in parsed.risks if risk.is_elevated),
            "pattern_bindings": len(parsed.pattern_bindings),
            "calm_version": parsed.calm.version if parsed.calm is not None else None,
            "ai_governed_elements": len(parsed.ai_governance),
            # The FINOS AIGF mitigations the model's CALM controls cite (ADR 0030).
            "declaredAigfControlIds": (
                list(parsed.calm.aigf_control_ids) if parsed.calm is not None else []
            ),
        }
    if section == SECTION_FLOWS:
        flows = parsed.calm.flows if parsed.calm is not None else []
        return {
            "items": _flows(flows, limit),
            "matched": len(flows),
            "truncated": len(flows) > limit,
        }
    if section in LEVEL_SECTIONS:
        items = _elements(parsed, LEVEL_SECTIONS[section])
    elif section == SECTION_DEPLOYMENTS:
        items = [
            {"element_id": mapping.element_id, "node_id": mapping.node_id}
            for mapping in parsed.deployments
        ]
    elif section == SECTION_CONTROLS:
        items = [control.to_dict() for control in parsed.calm.controls] if parsed.calm else []
    elif section == SECTION_RISKS:
        items = [
            {
                "id": risk.id,
                "category": risk.category,
                "statement": risk.statement,
                "likelihood": risk.likelihood,
                "impact": risk.impact,
                "owner": risk.risk_owner,
                "elevated": risk.is_elevated,
                "component_ids": list(risk.component_ids),
                "control_refs": list(risk.control_refs),
            }
            for risk in parsed.risks
        ]
    else:
        policy = _policy(model, today)
        conformance: List[Dict[str, Any]] = policy["pattern_conformance"]
        violations: List[Dict[str, Any]] = policy["violations"]
        return {
            "passed": policy["passed"],
            "pattern_conformance": conformance[:limit],
            "violations": violations[:limit],
            "aigfControlIds": policy["aigfControlIds"],
            "truncated": len(conformance) > limit or len(violations) > limit,
        }
    return {"items": items[:limit], "matched": len(items), "truncated": len(items) > limit}


def inspect(path: str, section: str, limit: int, today: date) -> Dict[str, Any]:
    """One ``section`` of the model at ``path``, at most ``limit`` items of it."""
    return _inspect_model(_load(path), section, limit, today)


def tool(path: str, today: Callable[[], date] = date.today) -> Tool:
    """The tool that inspects the model at ``path``; ``today`` dates its policy
    exceptions."""
    cached: Dict[str, _ParsedModel] = {}
    lock = threading.Lock()

    def _load_scoped() -> _ParsedModel:
        try:
            current = fingerprint(path)
        except OSError as e:
            raise ToolError(
                f"The architecture model cannot be read: {sanitize_for_log(e, MAX_ERROR_LENGTH)}"
            ) from e
        with lock:
            held = cached.get(path)
        if (
            held is not None
            and held.fingerprint == current
            and held.watched_status is not None
            and file_status(held.watched) == held.watched_status
        ):
            return held
        with lock:
            cached.clear()
        parsed = _read(path)
        watched = _watched_files(path, parsed)
        fresh = _ParsedModel(current, parsed, watched, _held_status(watched, parsed))
        with lock:
            cached[path] = fresh
        return fresh

    def _inspect_scoped(section: str, limit: int, ref_date: date) -> Dict[str, Any]:
        return _inspect_model(_load_scoped(), section, limit, ref_date)

    async def inspect_architecture_model(
        arguments: ArchitectureInspection, caller: Caller
    ) -> object:
        return await asyncio.to_thread(_inspect_scoped, arguments.section, arguments.limit, today())

    return Tool(
        TOOL_NAME,
        "Inspect the local architecture model",
        "Validates the C4 architecture model or FINOS CALM source at the configured "
        "local path and returns one section of it: a summary, its systems, containers, "
        "components, deployments or risks, its CALM flows or controls, or its policy "
        "and pattern conformance results.",
        ArchitectureInspection,
        inspect_architecture_model,
    )
