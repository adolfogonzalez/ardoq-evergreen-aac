"""The Ardoq use-case blueprint and its setup guide, for scripts/bootstrap_platform.py.

``--export-ardoq-blueprint`` writes ``.bootstrap/ardoq-use-case-blueprint.json`` and
``.bootstrap/ardoq-use-case-setup-guide.md`` (ADR 0031). Both come from the
use-case catalogue of the ardoq_sync package, which imports only the standard
library, so a checkout runs them before anything is installed: the checkout's
``src`` is put on the path when it holds the catalogue, so the script and the
catalogue it describes are always the same version. The parameter file gives only
names, so neither file holds a secret, a Key Vault identifier, a URL or an ID.
"""

# One script split by responsibility: underscore names are private to the
# bootstrap package, not to each file.
# pyright: reportPrivateUsage=false

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if (_SRC_DIR / "ardoq_sync" / "architecture" / "ardoq_blueprint.py").is_file() and str(
    _SRC_DIR
) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from _bootstrap_artefacts import OUTPUT_DIR, Writer
from _bootstrap_schema import PlatformParameters

from ardoq_sync.architecture.ardoq_blueprint import (
    ROLE_NAMES,
    build_blueprint,
    products_on,
    render_blueprint,
    render_guide,
)

BLUEPRINT_FILE = f"{OUTPUT_DIR}/ardoq-use-case-blueprint.json"
GUIDE_FILE = f"{OUTPUT_DIR}/ardoq-use-case-setup-guide.md"


def workspace_names(parameters: PlatformParameters) -> Dict[str, str]:
    """The workspace names the parameter file gives in place of the blueprint's."""
    names: Dict[str, str] = {}
    for role in ROLE_NAMES:
        name = parameters.get(("ardoq", "readiness", "workspaceNames", role))
        if isinstance(name, str) and name:
            names[role] = name
    return names


def expected_reports(parameters: PlatformParameters) -> Optional[List[str]]:
    """The report names the parameter file gives in place of the blueprint's, or None."""
    names = parameters.get(("ardoq", "readiness", "expectedReports"))
    return [str(name) for name in names] if names else None


def servicenow_products(parameters: PlatformParameters) -> Tuple[str, ...]:
    """The ServiceNow products the parameter file says are switched on (ADR 0032)."""
    names = parameters.get(("ardoq", "readiness", "servicenowProducts"))
    return products_on([str(name) for name in names]) if names else ()


def blueprint_for(parameters: PlatformParameters) -> Dict[str, Any]:
    return build_blueprint(
        workspace_names(parameters),
        expected_reports(parameters),
        products=servicenow_products(parameters),
    )


def export_blueprint(writer: Writer, parameters: PlatformParameters) -> None:
    """Writes the blueprint and its guide; the writer keeps an existing file
    without ``--overwrite`` and writes nothing on a dry run."""
    blueprint = blueprint_for(parameters)
    writer.file(BLUEPRINT_FILE, render_blueprint(blueprint))
    writer.file(GUIDE_FILE, render_guide(blueprint))
