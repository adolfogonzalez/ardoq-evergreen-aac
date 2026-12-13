"""The pinned JSON Schema of the Standard Import documents the generators write."""

import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from jsonschema import Draft202012Validator

_FOLDER = Path(__file__).resolve().parents[1] / "schemas/lucid"
SCHEMA_PATH = _FOLDER / "lucid-standard-import.schema.json"
SCHEMA: Dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def schema_errors(document: Any) -> List[str]:
    """What the schema reports for ``document``; empty when it is valid."""
    # Typed loosely: jsonschema's stubs leave the validator's instance type open.
    validator: Any = Draft202012Validator(SCHEMA)
    return sorted(
        f"{'/'.join(str(part) for part in error.absolute_path)}: {error.message}"
        for error in validator.iter_errors(document)
    )


def document_of(package: bytes) -> Dict[str, Any]:
    """The ``document.json`` of a ``.lucid`` package."""
    with zipfile.ZipFile(io.BytesIO(package)) as archive:
        loaded: Dict[str, Any] = json.loads(archive.read("document.json"))
    return loaded
