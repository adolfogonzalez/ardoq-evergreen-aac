"""The sources of the offline review (ADR 0071): the real connectors, each over
recorded answers instead of its source.

``data/review_records/`` holds a small invented estate of one application, the
Payments Platform of ``examples/calm-architecture`` (application key APM00042):
what ServiceNow, Azure, Collibra, GitHub and a Kubernetes cluster would answer
for it. Every record is made up; none names a real system, person or account,
and host names are under ``example.com``. What a connector reads by its real
name is real: Azure resource types and the Kubernetes label keys a flavour
and a region are told by.
They join as real records do: by the application key each carries where its
source keeps one (a CMDB field, a tag, a label, a topic, an attribute), and by
the resource IDs the architecture binds its elements to.

Each connector here is the one the sync runs, built by hand because discovery
reads credentials. It is given a session that answers from the recorded file
and has no way to reach a network.
"""

import base64
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, cast
from unittest.mock import MagicMock

import requests
from _testsupport import EXAMPLES, FakeResponse
from test_connector_servicenow import FakeTableApi, row

from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.collibra import CollibraConnector
from ardoq_sync.connectors.github import GITHUB_API_BASE_URL, GitHubConnector
from ardoq_sync.connectors.kubernetes import KubernetesConnector
from ardoq_sync.connectors.kubernetes_clusters import parse_clusters
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.setting_parsers import ServiceNowTables

RECORDS = Path(__file__).parent / "data" / "review_records"
# The reference application: the example architecture and its application key.
ARCHITECTURE = EXAMPLES / "calm-architecture"
# The reference pattern library the example's pattern binding names.
PATTERNS = EXAMPLES / "reference-architectures"
APPLICATION_KEY = "APM00042"
APPLICATION_NAME = "Payments Platform"
SERVICENOW_INSTANCE = "https://servicenow.review.example.com"
COLLIBRA_URL = "https://collibra.review.example.com"
# What the cluster's entry holds where a deployment keeps a bearer token: a
# word that opens nothing, since no cluster is asked.
NO_TOKEN = "recorded-answers-only"  # noqa: S105 - not a credential

Answer = Callable[[str, Mapping[str, Any]], FakeResponse]


def recorded(source: str) -> Dict[str, Any]:
    """The recorded answers of ``source``, as the file holds them."""
    document: Dict[str, Any] = json.loads((RECORDS / f"{source}.json").read_text("ascii"))
    return document


class RecordedSession:
    """What a connector is handed in place of an HTTP session: every ``get`` is
    answered by ``answer`` from the recorded file. It is no ``requests.Session``,
    so a connector that reads on worker threads shares it as it is, and it
    holds no adapter that could open a connection."""

    def __init__(self, answer: Answer) -> None:
        self._answer = answer
        self.headers: Dict[str, str] = {}
        self.asked: List[str] = []

    def get(
        self, url: str, params: Optional[Mapping[str, Any]] = None, **_: object
    ) -> FakeResponse:
        self.asked.append(url)
        return self._answer(url, params or {})

    def close(self) -> None:
        """Nothing is open."""


def _session(answer: Answer) -> requests.Session:
    return cast(requests.Session, RecordedSession(answer))


def architecture(workspace: str, settings: EngineSettings) -> SourceConnector:
    """The example architecture, read from the files of the repository."""
    return ArchitectureAsCodeConnector(
        str(ARCHITECTURE), workspace, enforce_risk_policy=False, settings=settings
    )


def servicenow(flags: Any, settings: EngineSettings) -> SourceConnector:
    """ServiceNow over the recorded tables, a page at a time, as the Table API
    answers: only the fields a request names."""
    tables: Mapping[str, List[Mapping[str, Any]]] = recorded("servicenow")["tables"]
    api = FakeTableApi({name: [row(**fields) for fields in rows] for name, rows in tables.items()})
    return ServiceNowConnector(
        _session(lambda url, params: api.get(url, cast(Mapping[str, str], params))),
        SERVICENOW_INSTANCE,
        ServiceNowTables(),
        flags=flags,
        settings=settings,
    )


def azure(flags: Any, settings: EngineSettings) -> SourceConnector:
    """Azure over the recorded Resource Graph rows, in one page."""
    held = recorded("azure")
    client = MagicMock()
    client.resources.return_value = SimpleNamespace(data=held["resources"], skip_token=None)
    return AzureConnector(client, held["subscription"], flags=flags, settings=settings)


def _collibra_answer(held: Mapping[str, Any]) -> Answer:
    def answer(url: str, params: Mapping[str, Any]) -> FakeResponse:
        endpoint = url.rsplit("/", 1)[1]
        rows: List[Dict[str, Any]] = list(held.get(endpoint, []))
        if endpoint == "relations" and "relationTypeId" in params:
            rows = [r for r in rows if r["type"]["id"] == params["relationTypeId"]]
        if endpoint == "attributes":
            rows = [r for r in rows if r["type"]["id"] in params["typeIds"]]
        if endpoint == "assets" and "typeIds" in params:
            rows = [r for r in rows if r["type"]["id"] in params["typeIds"]]
        start = int(params.get("offset", 0) or 0)
        page = sorted(rows, key=lambda r: str(r["id"]))[max(start, 0) :]
        # A cursor read is answered whole, with the offset the API reports for one.
        offset = -1 if "cursor" in params else start
        return FakeResponse(200, {"results": page, "offset": offset, "total": len(rows)})

    return answer


def collibra(flags: Any, settings: EngineSettings) -> SourceConnector:
    """Collibra over the recorded answers of its Core API, by endpoint."""
    held = recorded("collibra")
    return CollibraConnector(
        _session(_collibra_answer(held)),
        COLLIBRA_URL,
        flags=flags,
        sensitivity_type_ids=[held["sensitivityTypeId"]],
        dog_tag_type_ids=[held["dogTagTypeId"]],
        settings=settings,
        relation_rules=settings.collibra_relation_types,
    )


def _github_answer(held: Mapping[str, Any]) -> Answer:
    organization = held["organization"]
    packages: Mapping[str, Any] = held["packageJson"]

    def answer(url: str, params: Mapping[str, Any]) -> FakeResponse:
        path = url.removeprefix(GITHUB_API_BASE_URL)
        if path == f"/orgs/{organization}/repos":
            first = int(params.get("page", 1)) == 1
            return FakeResponse(200, held["repositories"] if first else [])
        for full_name, manifest in packages.items():
            if path == f"/repos/{full_name}/contents/package.json":
                text = json.dumps(manifest).encode("ascii")
                return FakeResponse(200, {"content": base64.b64encode(text).decode("ascii")})
        return FakeResponse(404, {"message": "Not Found"})

    return answer


def github(flags: Any, settings: EngineSettings) -> SourceConnector:
    """GitHub over the recorded repositories and their package.json files."""
    held = recorded("github")
    return GitHubConnector(
        _session(_github_answer(held)), held["organization"], flags=flags, settings=settings
    )


def kubernetes(flags: Any, settings: EngineSettings) -> SourceConnector:
    """One Kubernetes cluster over the recorded answers of its API server."""
    held = recorded("kubernetes")
    cluster = {**held["cluster"], "token": NO_TOKEN}
    answers: Mapping[str, Any] = held["answers"]

    def answer(url: str, params: Mapping[str, Any]) -> FakeResponse:
        path = url.removeprefix(cluster["server"])
        return FakeResponse(200, answers.get(path, {"items": [], "metadata": {}}))

    return KubernetesConnector(
        _session(answer), parse_clusters(json.dumps([cluster])), flags=flags, settings=settings
    )


def connectors(flags: Any, settings: EngineSettings, workspace: str) -> List[SourceConnector]:
    """Every source of the review, the architecture first. ``workspace`` is the
    architecture's; each other connector takes its own from ``settings``."""
    return [
        architecture(workspace, settings),
        servicenow(flags, settings),
        azure(flags, settings),
        collibra(flags, settings),
        github(flags, settings),
        kubernetes(flags, settings),
    ]
