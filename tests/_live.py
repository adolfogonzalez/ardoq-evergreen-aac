"""What the opt-in live tests share.

A live test runs the product's own code against a real system and is skipped
unless its environment variables are set, so the suite passes without them and CI
runs it skipped. Nothing here reads a credential from a file: a test signs in as
whoever runs it (the Azure identity of the session, or a service principal's
OAuth client named in the environment), and no token is logged.
"""

import json
import os
import secrets
import time
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional
from urllib.parse import quote

import requests

from ardoq_sync.store.catalog_files import PUBLISH_DIRNAME
from ardoq_sync.store.sql_warehouse import AZURE_DATABRICKS_SCOPE, validate_workspace_url
from ardoq_sync.store.stage_batches import STAGE_DIRNAME, StagedBatch
from ardoq_sync.utils.azure_auth import TokenCredential
from ardoq_sync.utils.databricks_auth import workspace_credential
from ardoq_sync.utils.security import create_session_with_retries

DATABRICKS_HOST = "ARDOQ_LIVE_DATABRICKS_HOST"
DATABRICKS_WAREHOUSE_ID = "ARDOQ_LIVE_DATABRICKS_WAREHOUSE_ID"
DATABRICKS_CATALOG = "ARDOQ_LIVE_UNITY_CATALOG"
DATABRICKS_CLIENT_ID = "ARDOQ_LIVE_DATABRICKS_CLIENT_ID"
DATABRICKS_CLIENT_SECRET = "ARDOQ_LIVE_DATABRICKS_CLIENT_SECRET"  # noqa: S105 - a variable's name
REDIS_URL = "ARDOQ_LIVE_REDIS_URL"
REDIS_AUTH = "ARDOQ_LIVE_REDIS_AUTH"
# Entrio's API (ADR 0059): its host and a key of the tenant asked.
ENTRIO_BASE_URL = "ARDOQ_LIVE_ENTRIO_BASE_URL"
ENTRIO_API_KEY = "ARDOQ_LIVE_ENTRIO_API_KEY"  # noqa: S105 - a variable's name
# The name each deployed sample estate was created under.
ESTATE_AWS = "ARDOQ_LIVE_ESTATE_AWS"
ESTATE_AZURE = "ARDOQ_LIVE_ESTATE_AZURE"
ESTATE_GCP = "ARDOQ_LIVE_ESTATE_GCP"
ESTATE_GITHUB = "ARDOQ_LIVE_ESTATE_GITHUB"
ESTATE_KUBERNETES = "ARDOQ_LIVE_ESTATE_KUBERNETES"
ESTATE_OCI = "ARDOQ_LIVE_ESTATE_OCI"
# The logs observed connections are read from (ADR 0080, ADR 0087), each with a
# workload that is known to have called another in the window read: Azure's by
# resource ID, and by host name for what an application called; AWS's by instance
# ID; Google Cloud's as project/zone/name; Oracle Cloud's by OCID.
AZURE_TELEMETRY_WORKSPACE = "ARDOQ_LIVE_AZURE_TELEMETRY_WORKSPACE"
AZURE_COMPONENT = "ARDOQ_LIVE_AZURE_COMPONENT"
AZURE_COMPONENT_CALLED = "ARDOQ_LIVE_AZURE_COMPONENT_CALLED"
AZURE_TRAFFIC_WORKSPACE = "ARDOQ_LIVE_AZURE_TRAFFIC_WORKSPACE"
AZURE_MACHINE = "ARDOQ_LIVE_AZURE_MACHINE"
AZURE_MACHINE_CALLED = "ARDOQ_LIVE_AZURE_MACHINE_CALLED"
AWS_FLOW_LOG_REGION = "ARDOQ_LIVE_AWS_FLOW_LOG_REGION"
AWS_FLOW_LOG_GROUP = "ARDOQ_LIVE_AWS_FLOW_LOG_GROUP"
AWS_INSTANCE = "ARDOQ_LIVE_AWS_INSTANCE"
AWS_INSTANCE_CALLED = "ARDOQ_LIVE_AWS_INSTANCE_CALLED"
GCP_FLOW_LOG_DATASET = "ARDOQ_LIVE_GCP_FLOW_LOG_DATASET"
GCP_INSTANCE = "ARDOQ_LIVE_GCP_INSTANCE"
GCP_INSTANCE_CALLED = "ARDOQ_LIVE_GCP_INSTANCE_CALLED"
OCI_FLOW_LOG = "ARDOQ_LIVE_OCI_FLOW_LOG"
OCI_COMPARTMENT = "ARDOQ_LIVE_OCI_COMPARTMENT"
OCI_INSTANCE = "ARDOQ_LIVE_OCI_INSTANCE"
OCI_INSTANCE_CALLED = "ARDOQ_LIVE_OCI_INSTANCE_CALLED"
# GitHub's dependency reports (ADR 0082): a token that may read, and the public
# repositories to ask about, as owner/name with a comma between two.
GITHUB_TOKEN = "ARDOQ_LIVE_GITHUB_TOKEN"  # noqa: S105 - a variable's name
GITHUB_REPOSITORIES = "ARDOQ_LIVE_GITHUB_REPOSITORIES"
# What the engine finds its settings by (the vault behind the gateway).
ENGINE_SETTINGS = ("AZURE_SUBSCRIPTION_ID", "RESOURCE_GROUP_NAME", "APIM_SERVICE_NAME")

REQUEST_TIMEOUT_SECONDS = 120
_JSONL = ".jsonl"


def setting(name: str) -> str:
    return os.getenv(name, "").strip()


def have(*names: str) -> bool:
    return all(setting(name) for name in names)


def unique_prefix() -> str:
    """A name no other run has: every live test creates under one and removes it."""
    return f"live_{secrets.token_hex(4)}"


class LiveError(AssertionError):
    """A live system answered a request of the test itself with an error."""


class Workspace:
    """The Databricks REST API as the signed-in identity, for what a test itself
    creates and removes. The product's own clients carry the calls under test."""

    def __init__(self, host: str, credential: TokenCredential) -> None:
        self.host = validate_workspace_url(host)
        self._credential = credential
        self._session = create_session_with_retries()

    @classmethod
    def from_environment(cls) -> "Workspace":
        host = setting(DATABRICKS_HOST)
        credential = workspace_credential(
            host, setting(DATABRICKS_CLIENT_ID) or None, setting(DATABRICKS_CLIENT_SECRET) or None
        )
        return cls(host, credential)

    @property
    def credential(self) -> TokenCredential:
        return self._credential

    def close(self) -> None:
        self._session.close()

    def send(
        self,
        method: str,
        path: str,
        body: Optional[Mapping[str, Any]] = None,
        data: Optional[bytes] = None,
        missing_ok: bool = False,
    ) -> requests.Response:
        token = self._credential.get_token(AZURE_DATABRICKS_SCOPE).token
        headers = {"Authorization": f"Bearer {token}"}
        if data is not None:
            headers["Content-Type"] = "application/octet-stream"
        response = self._session.request(
            method,
            f"{self.host}{path}",
            headers=headers,
            json=body,
            data=data,
            timeout=REQUEST_TIMEOUT_SECONDS,
            allow_redirects=False,
        )
        if response.status_code == 404 and missing_ok:
            return response
        if response.status_code >= 300:
            raise LiveError(f"{method} {path}: status {response.status_code} {response.text[:500]}")
        return response

    def call(
        self, method: str, path: str, body: Optional[Mapping[str, Any]] = None
    ) -> Dict[str, Any]:
        response = self.send(method, path, body)
        if not response.content:
            return {}
        answer: Any = response.json()
        if not isinstance(answer, dict):
            raise LiveError(f"{method} {path}: not a JSON object")
        return dict(answer)  # pyright: ignore[reportUnknownArgumentType]

    def wait(
        self,
        path: str,
        state_of: Callable[[Dict[str, Any]], Any],
        done: Iterable[str],
        seconds: int,
        every: float = 10.0,
    ) -> str:
        """Reads ``path`` until ``state_of`` its answer is one of ``done``."""
        ends = frozenset(done)
        deadline = time.monotonic() + seconds
        while True:
            state = str(state_of(self.call("GET", path)))
            if state in ends:
                return state
            if time.monotonic() >= deadline:
                raise LiveError(f"GET {path}: still {state} after {seconds} seconds")
            time.sleep(every)


def _fs(kind: str, path: str) -> str:
    return f"/api/2.0/fs/{kind}{quote(path)}"


class LiveVolume:
    """A Unity Catalog volume through the Files API, with the methods of the store
    the canonical tasks call: the real counterpart of the tests' in-memory volume.
    The warehouse reads the files it writes with ``read_files``, as it does in a
    deployment, where the job writes them through the volume's mount."""

    def __init__(self, workspace: Workspace, base: str) -> None:
        self.dbfs_base_path = base.rstrip("/")
        self._workspace = workspace

    def _write(self, path: str, rows: Iterable[Any]) -> str:
        text = "".join(json.dumps(row, default=str, separators=(",", ":")) + "\n" for row in rows)
        self._workspace.send("PUT", _fs("directories", os.path.dirname(path)))
        self._workspace.send("PUT", _fs("files", path) + "?overwrite=true", data=text.encode())
        return path

    def _listed(self, folder: str) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        token = ""
        while True:
            suffix = f"?page_token={quote(token)}" if token else ""
            response = self._workspace.send(
                "GET", _fs("directories", folder) + suffix, None, None, True
            )
            if response.status_code == 404:
                return entries
            page: Dict[str, Any] = response.json()
            entries.extend(page.get("contents") or [])
            token = str(page.get("next_page_token") or "")
            if not token:
                return entries

    def _remove_folder(self, folder: str) -> None:
        for entry in self._listed(folder):
            if entry.get("is_directory"):
                self._remove_folder(str(entry["path"]))
            else:
                self._workspace.send("DELETE", _fs("files", str(entry["path"])), missing_ok=True)
        self._workspace.send("DELETE", _fs("directories", folder), missing_ok=True)

    def write_publish_batch(self, run_id: str, source_name: str, rows: Iterable[Any]) -> str:
        return self._write(
            f"{self.dbfs_base_path}/{PUBLISH_DIRNAME}/{run_id}/{source_name}{_JSONL}", rows
        )

    def remove_publish_batch(self, run_id: str) -> None:
        self._remove_folder(f"{self.dbfs_base_path}/{PUBLISH_DIRNAME}/{run_id}")

    def write_stage_batch(self, batch_id: str, name: str, rows: Iterable[Any]) -> str:
        return self._write(f"{self.dbfs_base_path}/{STAGE_DIRNAME}/{batch_id}/{name}{_JSONL}", rows)

    def list_stage_batches(self) -> List[StagedBatch]:
        found: List[StagedBatch] = []
        for batch in self._listed(f"{self.dbfs_base_path}/{STAGE_DIRNAME}"):
            if not batch.get("is_directory"):
                continue
            for entry in self._listed(str(batch["path"])):
                name = str(entry.get("name") or "")
                if name.endswith(_JSONL):
                    found.append(
                        StagedBatch(str(batch["name"]), name[: -len(_JSONL)], str(entry["path"]))
                    )
        return sorted(found)

    def read_stage_batch(self, path: str) -> Iterator[Any]:
        for line in self._workspace.send("GET", _fs("files", path)).text.splitlines():
            if line:
                yield json.loads(line)

    def remove_stage_batch(self, path: str) -> None:
        self._workspace.send("DELETE", _fs("files", path), missing_ok=True)

    def begin_stage_run(self, batch_id: str) -> None:
        """A run's files are staged together from here; kept as they are written."""

    def commit_stage_run(self, batch_id: str) -> None:
        """Nothing to publish: a file is where it is read from once written."""

    def abort_stage_run(self, batch_id: str) -> None:
        """Nothing of an interrupted run stays staged."""
        for batch in self.list_stage_batches():
            if batch.batch_id == batch_id:
                self.remove_stage_batch(batch.path)

    def staged(self) -> List[str]:
        return [batch.path for batch in self.list_stage_batches()]

    def upload(self, path: str, content: bytes) -> str:
        self._workspace.send("PUT", _fs("directories", os.path.dirname(path)))
        self._workspace.send("PUT", _fs("files", path) + "?overwrite=true", data=content)
        return path
