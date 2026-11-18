"""Optional dependencies, typed the same whether or not they are installed.

Connector SDKs are optional extras. A ``try: import`` with a ``None`` fallback
needs a ``# type: ignore`` only when the SDK is installed, so the type check
would depend on the environment. Loading through ``optional`` types every
optional name as ``Any`` in every environment; callers check for ``None``.
"""

import importlib
from typing import Any, Optional


def optional(module: str, attribute: Optional[str] = None) -> Any:
    """The module, or one of its attributes, or None when it is not installed."""
    try:
        loaded = importlib.import_module(module)
    except ImportError:
        return None
    if attribute is None:
        return loaded
    # An SDK too old to have the attribute is treated like a missing SDK.
    return getattr(loaded, attribute, None)
