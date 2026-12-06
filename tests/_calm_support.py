"""Builders for FINOS CALM documents and bundles in tests (ADR 0029).

The default architecture is a shop: a customer actor interacting with an API that,
with its database, is composed into a system, and a JDBC connection between them.

``NetworkGuard`` blocks every way a test could reach the network and records each
attempt, so a test fails even when the code under it swallows the refusal.
"""

import contextlib
import json
import os
import socket
import tempfile
import unittest
from collections.abc import Generator
from typing import Any, Dict, List, Optional
from unittest.mock import patch

from ardoq_sync.architecture import calm_loader
from ardoq_sync.architecture.calm_loader import CalmSource
from ardoq_sync.connectors.architecture_as_code import (
    ArchitectureAsCodeConnector,
    ParsedManifest,
)
from ardoq_sync.engine_settings import EngineSettings

CALM_1_2 = "https://calm.finos.org/release/1.2/meta/calm.json"
CALM_1_3 = "https://calm.finos.org/release/1.3/meta/calm.json"
DECORATOR_SCHEMA = "https://ardoq-sync.internal/calm/decorator/v1/{}.json"
CCC_PREFIX = "https://ccc.finos.org/catalogs/core/core/controls/v2025.10/"
MAIN = "architectures/main.calm.json"

Json = Dict[str, Any]


def ccc(number: str) -> str:
    return f"{CCC_PREFIX}CCC.Core.{number}"


def node(unique_id: str, node_type: str = "service", **extra: Any) -> Json:
    return {
        "unique-id": unique_id,
        "node-type": node_type,
        "name": unique_id.replace("-", " ").title(),
        "description": f"The {unique_id}.",
        **extra,
    }


def connects(unique_id: str, source: str, destination: str, **extra: Any) -> Json:
    return {
        "unique-id": unique_id,
        "description": f"The {unique_id}.",
        "relationship-type": {
            "connects": {"source": {"node": source}, "destination": {"node": destination}}
        },
        **extra,
    }


def members(unique_id: str, kind: str, holder: str, nodes: List[str], **extra: Any) -> Json:
    key = "actor" if kind == "interacts" else "container"
    return {
        "unique-id": unique_id,
        "description": f"The {unique_id}.",
        "relationship-type": {kind: {key: holder, "nodes": nodes}},
        **extra,
    }


def requirement(url: str, **config: Any) -> Json:
    return {"requirement-url": url, "config": config}


def control(*requirements: Json) -> Json:
    return {"description": "A control.", "requirements": list(requirements)}


def transition(relationship: str, sequence: int, **extra: Any) -> Json:
    return {
        "relationship-unique-id": relationship,
        "sequence-number": sequence,
        "description": f"Step {sequence}",
        **extra,
    }


def flow(unique_id: str, *transitions: Json, **extra: Any) -> Json:
    return {
        "unique-id": unique_id,
        "name": unique_id.replace("-", " ").title(),
        "description": "A flow.",
        "transitions": list(transitions),
        **extra,
    }


def shop_nodes() -> List[Json]:
    return [node("customer", "actor"), node("shop", "system"), node("api"), node("db", "database")]


def shop_relationships() -> List[Json]:
    return [
        members("shop-parts", "composed-of", "shop", ["api", "db"]),
        members("customer-uses-api", "interacts", "customer", ["api"]),
        connects("api-to-db", "api", "db", protocol="JDBC"),
    ]


def architecture(
    nodes: Optional[List[Json]] = None,
    relationships: Optional[List[Json]] = None,
    schema: str = CALM_1_3,
    **extra: Any,
) -> Json:
    return {
        "$schema": schema,
        "nodes": shop_nodes() if nodes is None else nodes,
        "relationships": shop_relationships() if relationships is None else relationships,
        **extra,
    }


def decorator(
    unique_id: str,
    kind: str,
    applies_to: List[str],
    data: Json,
    target: str = MAIN,
    pinned: bool = True,
) -> Json:
    """An ``ardoq-sync/<kind>`` decorator; ``pinned`` adds the CALM 1.3 keys."""
    document: Json = {
        "unique-id": unique_id,
        "type": f"ardoq-sync/{kind}",
        "target": [target],
        "applies-to": applies_to,
        "data": data,
    }
    if pinned:
        document["$schema"] = DECORATOR_SCHEMA.format(kind)
        document["target-type"] = ["architecture"]
    return document


class NetworkGuard:
    """Refuses name lookups, connections and datagrams, recording each attempt."""

    _SOCKET_FUNCTIONS = ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection")
    _SOCKET_METHODS = ("connect", "connect_ex", "sendto")

    def __init__(self) -> None:
        self.attempts: List[str] = []

    def _refuse(self, name: str) -> Any:
        def refused(*args: Any, **kwargs: Any) -> Any:
            self.attempts.append(name)
            raise OSError(f"network access refused in a test: {name}")

        return refused

    @contextlib.contextmanager
    def blocking(self) -> Generator[None]:
        with contextlib.ExitStack() as stack:
            for name in self._SOCKET_FUNCTIONS:
                stack.enter_context(patch.object(socket, name, self._refuse(name)))
            for name in self._SOCKET_METHODS:
                stack.enter_context(patch.object(socket.socket, name, self._refuse(name)))
            yield


@contextlib.contextmanager
def no_network() -> Generator[NetworkGuard]:
    """Blocks the network for the block, then fails if anything tried it."""
    guard = NetworkGuard()
    with guard.blocking():
        yield guard
    if guard.attempts:
        raise AssertionError(f"A CALM source tried the network: {guard.attempts}")


class OfflineCase(unittest.TestCase):
    """Every test runs with the network blocked, and fails in tearDown on any attempt,
    whether or not the code under test caught the refusal."""

    def setUp(self) -> None:
        super().setUp()
        self.network = NetworkGuard()
        blocking = self.network.blocking()
        blocking.__enter__()
        self.addCleanup(blocking.__exit__, None, None, None)

    def tearDown(self) -> None:
        self.assertEqual(self.network.attempts, [], "a CALM source tried the network")
        super().tearDown()


class CalmCase(OfflineCase):
    """A temporary bundle root and the ways to read it."""

    def setUp(self) -> None:
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = os.path.realpath(folder.name)

    def write(self, relative: str, content: Any) -> str:
        path = os.path.join(self.root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content if isinstance(content, str) else json.dumps(content))
        return path

    def bundle(self, document: Optional[Json] = None, *decorators: Json) -> None:
        self.write(MAIN, architecture() if document is None else document)
        for item in decorators:
            self.write(f"decorators/{item['unique-id']}.json", item)

    def load(self) -> CalmSource:
        return calm_loader.load_calm_bundle(self.root)

    def parse(self, path: Optional[str] = None) -> ParsedManifest:
        connector = ArchitectureAsCodeConnector(
            path or self.root, "ws", enforce_risk_policy=False, settings=EngineSettings()
        )
        return connector.load_manifest()

    @staticmethod
    def record(parsed: ParsedManifest, element_id: str) -> Json:
        return next(r for r in parsed.records if r["id"] == element_id)
