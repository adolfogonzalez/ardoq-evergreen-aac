"""The sync engine: the manager, the Ardoq clients, the mapper and what they use.

The names below are loaded when first asked for, not when the package is. A
module of this package that holds no credential, such as the evidence view
names the API and the MCP server read, can then be imported without loading the
manager and the Ardoq clients into a process that must not hold them.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .aligner import ModelAligner
    from .backup import BackupManager
    from .client import ArdoqClient
    from .manager import SyncManager
    from .mapper import ArdoqModelMapper
    from .multi_client import ArdoqMultiClient

_MODULES = {
    "SyncManager": "manager",
    "ArdoqModelMapper": "mapper",
    "ModelAligner": "aligner",
    "ArdoqClient": "client",
    "ArdoqMultiClient": "multi_client",
    "BackupManager": "backup",
}

__all__ = [
    "SyncManager",
    "ArdoqModelMapper",
    "ModelAligner",
    "ArdoqClient",
    "ArdoqMultiClient",
    "BackupManager",
]


def __getattr__(name: str) -> Any:
    module = _MODULES.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(import_module(f"{__name__}.{module}"), name)
