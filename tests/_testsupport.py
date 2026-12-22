"""Shared helpers for the unit test suite.

Deliberately importable by both `pytest` and `python -m unittest discover`, so it
uses plain unittest constructs rather than pytest fixtures.
"""

import json
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import Mock

import requests

from ardoq_sync.architecture.patterns import (
    ReferencePattern,
    parse_pattern_definition,
    resolve_patterns,
)
from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.gated_defaults import GATED_DEFAULTS
from ardoq_sync.sync.link_sets import LinkReconciliation, LinkSet
from ardoq_sync.utils.feature_flags import FLAG_NEEDS

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class ConfigSandbox(unittest.TestCase):
    """
    Base class that puts back the settings ``Config`` had before the test.

    Config is a process-wide facade over one immutable settings value; without
    this, a test that sets Config.TYPE_REGISTRY leaks into every test that runs
    after it and makes the suite order-dependent.
    """

    def setUp(self) -> None:
        super().setUp()
        self.addCleanup(Config.bind, Config.current())


class ConfigValues:
    """``Config`` with the given settings, by their upper-case names, for every
    thread: until the ``with`` block ends, or from ``start`` to ``stop``."""

    def __init__(self, **values: Any) -> None:
        self._values = {name.lower(): value for name, value in values.items()}
        self._before: Optional[EngineSettings] = None

    def start(self) -> None:
        self._before = Config.current()
        Config.bind(replace(self._before, **self._values))

    def stop(self) -> None:
        if self._before is not None:
            Config.bind(self._before)
            self._before = None

    def __enter__(self) -> None:
        self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


def setting(name: str, value: Any) -> ConfigValues:
    """``Config.<name>`` as ``value`` until the block ends."""
    return ConfigValues(**{name: value})


def same_workspace(workspace_id: str) -> str:
    """A client's workspace resolution without per-environment workspace IDs."""
    return workspace_id


def as_mock(value: object) -> Mock:
    """``value`` as the mock a test put in its place; fails when it is not one."""
    if not isinstance(value, Mock):
        raise AssertionError(f"{value!r} is not a mock")
    return value


class FakeFlags:
    """Feature flag client stub. Unlisted flags fall through to the caller's default."""

    def __init__(self, **overrides: bool) -> None:
        self._overrides = overrides
        self.calls: List[str] = []

    def is_enabled(self, flag_key: str, default: bool = False) -> bool:
        self.calls.append(flag_key)
        return self._overrides.get(flag_key, default)

    def close(self) -> None:
        pass


def every_gated_flag_on() -> Dict[str, bool]:
    """Every gated flag on, with each flag one of them needs (``FLAG_NEEDS``): a
    gated flag whose needed flag is off is not in effect."""
    gated = {flag for flag, _ in GATED_DEFAULTS}
    return {
        flag: True for flag in gated | {FLAG_NEEDS[flag] for flag in gated if flag in FLAG_NEEDS}
    }


class FakeResponse(requests.Response):
    """A requests.Response with a canned payload, status and Link header."""

    def __init__(
        self,
        status_code: int = 200,
        payload: Any = None,
        raise_for_status: Optional[Exception] = None,
        links: Optional[Dict[str, Dict[str, str]]] = None,
    ) -> None:
        super().__init__()
        self.status_code = status_code
        self._payload = payload
        self._raise = raise_for_status
        # requests parses the Link header into this shape.
        self._links = links or {}
        try:
            text = json.dumps(payload) if payload is not None else ""
        except TypeError:
            # payload may be an Exception used to simulate a decode failure.
            text = ""
        self._content = text.encode("utf-8")
        # Read whole, as a session gives an answer that was not asked as a
        # stream: closing it has no connection to give back.
        self._content_consumed = True
        self.encoding = "utf-8"

    @property
    def links(self) -> Dict[str, Dict[str, str]]:
        return self._links

    def json(self, **kwargs: Any) -> Any:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload

    def raise_for_status(self) -> None:
        if self._raise is not None:
            raise self._raise
        super().raise_for_status()


def make_node(
    node_id: str = "n1",
    name: str = "Node",
    depth: int = 0,
    source: str = "Source",
    **kwargs: Any,
) -> ResourceNode:
    """ResourceNode builder so tests state only the fields they care about."""
    return ResourceNode(id=node_id, name=name, depth=depth, source=source, **kwargs)


def stored(data: Dict[str, Any]) -> Dict[str, Any]:
    """A component body as Ardoq keeps it: its own keys and its custom fields side by
    side, so a test asks for either by name."""
    own = {key: value for key, value in data.items() if key != "customFields"}
    return {**own, **(data.get("customFields") or {})}


def component(comp_id: str, name: str, **extra: Any) -> Dict[str, Any]:
    return {"_id": comp_id, "name": name, **extra}


def reference(ref_id: str, source: str, target: str, ref_type: Any = 1) -> Dict[str, Any]:
    return {"_id": ref_id, "source": source, "target": target, "type": ref_type}


def backup_path(workspace_id: str, kind: str, stamp: str, root: str = "/dbfs/backups") -> str:
    """Builds a path matching the naming scheme BackupManager parses."""
    return f"{root}/{workspace_id}_backup_{kind}_{stamp}.json"


def repository_with_library(test: unittest.TestCase, patterns_dir: str = "patterns") -> Path:
    """A copy of the example repository that holds the example pattern library.

    Its pattern-conformance policy names the library as ``patternsDir``. The copy
    is removed when ``test`` ends.
    """
    temp = Path(tempfile.mkdtemp())
    test.addCleanup(shutil.rmtree, temp, ignore_errors=True)
    root = temp / "arch"
    shutil.copytree(EXAMPLES / "architecture-repository", root)
    shutil.copytree(EXAMPLES / "reference-architectures", root / patterns_dir)
    set_patterns_dir(root, patterns_dir)
    return root


def set_patterns_dir(repository: Path, patterns_dir: str) -> None:
    """Points the repository's pattern-conformance policy at ``patterns_dir``."""
    policies = repository / "policies" / "resiliency.json"
    document = json.loads(policies.read_text(encoding="utf-8"))
    for policy in document["policies"]:
        if policy["kind"] == "pattern-conformance":
            policy["patternsDir"] = patterns_dir
    policies.write_text(json.dumps(document), encoding="utf-8")


def parse_reference_pattern(raw: Any, where: str) -> ReferencePattern:
    """One pattern, resolved as a library holding only it would resolve it."""
    definition = parse_pattern_definition(raw, where)
    return resolve_patterns({definition.id: definition})[definition.id]


def echo_targets(
    _source: str, targets: Sequence[Tuple[str, Sequence[LinkSet]]]
) -> List[List[LinkReconciliation]]:
    """A ``reconcile_link_targets`` side effect: every link resolved, so each set
    reports only what its caller could not turn into links."""
    return [
        [LinkReconciliation(unresolved=list(link_set.known_unresolved)) for link_set in sets]
        for _, sets in targets
    ]


def target_calls(ardoq: object) -> List[Tuple[str, str, LinkSet]]:
    """``(source workspace, target workspace, link set)`` for every set the mock
    client was asked to reconcile through ``reconcile_link_targets``, in order."""
    client: Any = ardoq
    reconcile = as_mock(client.reconcile_link_targets)
    return [
        (call.args[0], workspace, link_set)
        for call in reconcile.call_args_list
        for workspace, sets in call.args[1]
        for link_set in sets
    ]


def echo_known_unresolved(*_: Any, **kwargs: Any) -> LinkReconciliation:
    """A ``reconcile_cross_workspace_links`` side effect: every link resolved, so the
    reconciliation reports only what the caller could not turn into links."""
    return LinkReconciliation(unresolved=list(kwargs.get("known_unresolved", ())))
