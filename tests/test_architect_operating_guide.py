"""docs/architect_operating_guide.md stays plain ASCII, linked from the README, the
overview and the Architecture-as-Code guide, and in step with the code it explains:
every workspace and named value, environment, CSDM domain, Genie persona and metric
view, survey answer field, managed reference type and flag the platform defines,
and the orphan and overwrite rules of the sync. Every link, anchor and cited path
must resolve."""

import re
import unittest
from pathlib import Path
from typing import Dict, List, Set

from test_bootstrap_platform import bootstrap, field_specs

from ardoq_sync.architecture.ardoq_blueprint import ENVIRONMENT_LABELS
from ardoq_sync.architecture_decisions import GOVERNS_REFERENCE_SETTING
from ardoq_sync.azure_migrate_fields import DEPENDENCY_REFERENCE_SETTING
from ardoq_sync.canonical.dq_dimensions import DIMENSIONS
from ardoq_sync.canonical.dq_exceptions import ANOMALY_CODES
from ardoq_sync.canonical.genie_metric_views import METRIC_VIEWS, canonical_metric_views
from ardoq_sync.canonical.genie_ontology import PERSONAS, genie_space
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.csdm import CSDM_CLASS_DOMAINS, CSDM_DOMAINS
from ardoq_sync.engine_settings import SETTING_NAMES
from ardoq_sync.registries import RegistryManager
from ardoq_sync.store.read_model_tables import platform_sync_slo
from ardoq_sync.sync import (
    aws_iam_links,
    gcp_identity_links,
    link_reconciler,
    servicenow_links,
    terraform_links,
)
from ardoq_sync.sync.lifecycle import GC_SAFETY_THRESHOLD_PERCENT
from ardoq_sync.sync.mapper import RESERVED_PAYLOAD_KEYS, SURVEY_ANSWER_FIELDS
from ardoq_sync.utils import flag_keys

REPO_ROOT = Path(__file__).resolve().parent.parent
GUIDE = REPO_ROOT / "docs" / "architect_operating_guide.md"
README = REPO_ROOT / "README.md"
OVERVIEW = REPO_ROOT / "docs" / "ardoq_sync_documentation.md"
ARCHITECTURE_AS_CODE = REPO_ROOT / "docs" / "architecture_as_code.md"
README_LINK = "(docs/architect_operating_guide.md)"
DOCS_LINK = "(architect_operating_guide.md)"
RAW_URL = (
    "https://raw.githubusercontent.com/adolfogonzalez/ardoq-evergreen-aac/main/docs/"
    "architect_operating_guide.md"
)
DISCIPLINES = ("Enterprise Architect", "Solution Architect", "Infrastructure", "Data Architect")
EXECUTIVES = ("CIO", "CTO", "CISO", "CDO", "CFO")
# The descriptions the link reconciler gives its four kinds of reference.
RECONCILER_DESCRIPTIONS = (
    "Implemented by repository",
    "Threat-modelled by",
    "Realized by runtime resource",
    "Threatens",
)
LINK_FLAGS = (
    flag_keys.FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS,
    flag_keys.FF_FEATURE_ARCHITECTURE_THREAT_MODEL_LINKS,
    flag_keys.FF_FEATURE_ARCHITECTURE_RUNTIME_LINKS,
    flag_keys.FF_FEATURE_THREAT_ENGINE_LINKS,
    flag_keys.FF_FEATURE_SERVICENOW_RUNTIME_LINKS,
    flag_keys.FF_FEATURE_DOG_TAG_LINKS,
    flag_keys.FF_FEATURE_TERRAFORM_STATE_LINKS,
)
SYNC_FLAGS = (
    flag_keys.FF_FEATURE_MODEL_ALIGNER,
    flag_keys.FF_FEATURE_ALIGNER_ORPHAN_DELETION,
    flag_keys.FF_FEATURE_CANONICAL_DATA_MODEL,
    flag_keys.FF_FEATURE_CLEAR_UNSOURCED_FIELDS,
)
_FENCE = re.compile(r"^```[^\n]*\n.*?^```[ \t]*$", re.MULTILINE | re.DOTALL)
_HEADING = re.compile(r"^#{1,6} (.+?)[ \t]*$", re.MULTILINE)
_LINK = re.compile(r"\]\(([^)\s]+)\)")
_CODE_SPAN = re.compile(r"`([^`]+)`")
_ROOTS = ("src/", "tests/", "docs/", "examples/", "schemas/", "infra/", "scripts/")


def guide() -> str:
    return GUIDE.read_text(encoding="utf-8")


def prose(text: str) -> str:
    """``text`` without its fenced blocks, whose lines are code, not Markdown."""
    return _FENCE.sub("", text)


def slug(heading: str) -> str:
    """The anchor GitHub gives a heading: lower case, punctuation dropped, spaces
    as hyphens."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def anchors(text: str) -> Set[str]:
    return {slug(heading) for heading in _HEADING.findall(prose(text))}


def section(text: str, heading: str) -> str:
    """The lines of ``text`` from ``heading`` to the next heading of its level."""
    level = heading.split(" ", 1)[0]
    start = text.index(f"\n{heading}") + 1
    end = text.find(f"\n{level} ", start + len(heading))
    return text[start:] if end == -1 else text[start:end]


def table_row(text: str, first_cell: str) -> str:
    """The table row whose first cell is ``first_cell``."""
    prefix = f"| {first_cell} |"
    rows = [line for line in text.splitlines() if line.startswith(prefix)]
    if not rows:
        raise AssertionError(f"No table row starts with {prefix!r}")
    return rows[0]


WORKSPACE_KEYS = frozenset(
    {
        "ace",
        "ansible",
        "architecture",
        "architecture_scorecard",
        "aws",
        "azure",
        "b2bi",
        "collibra",
        "databricks",
        "default",
        "gcp",
        "github",
        "identity",
        "iriusrisk",
        "jira",
        "kubernetes",
        "lucidchart",
        "oci",
        "product_reference",
        "servicenow",
        "terraform_cloud",
        "vmware",
    }
)


CONNECTOR_FLAGS = frozenset(
    {
        "connector.ansible.enabled",
        "connector.architecture_as_code.enabled",
        "connector.architecture_scorecard.enabled",
        "connector.aws.enabled",
        "connector.aws_iam.enabled",
        "connector.azure.enabled",
        "connector.b2bi.enabled",
        "connector.collibra.enabled",
        "connector.databricks.enabled",
        "connector.entra_id.enabled",
        "connector.entrio.enabled",
        "connector.gcp.enabled",
        "connector.gcp_identity.enabled",
        "connector.github.enabled",
        "connector.ibm_ace.enabled",
        "connector.iriusrisk.enabled",
        "connector.jira.enabled",
        "connector.kubernetes.enabled",
        "connector.lucidchart.enabled",
        "connector.oci.enabled",
        "connector.oci_identity.enabled",
        "connector.product_reference.enabled",
        "connector.servicenow.enabled",
        "connector.terraform_cloud.enabled",
        "connector.vmware.enabled",
    }
)


MANAGED_REFERENCE_SETTINGS = frozenset(
    {
        "ARCHITECTURE_REPOSITORY_REFERENCE_TYPE",
        "ARCHITECTURE_RUNTIME_REFERENCE_TYPE",
        "ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE",
        "AWS_IAM_RESOURCE_REFERENCE_TYPE",
        "GCP_IDENTITY_RESOURCE_REFERENCE_TYPE",
        "KUBERNETES_CLOUD_REFERENCE_TYPE",
        "LUCIDCHART_DESIGN_REFERENCE_TYPE",
        "OCI_IDENTITY_RESOURCE_REFERENCE_TYPE",
        "SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE",
        "SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE",
        "SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE",
        "TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE",
        "THREAT_ENGINE_REFERENCE_TYPE",
    }
)


class GuideFileTest(unittest.TestCase):
    def test_the_guide_exists_and_every_line_is_ascii(self) -> None:
        self.assertTrue(GUIDE.is_file())
        offenders = [
            number for number, line in enumerate(guide().splitlines(), 1) if not line.isascii()
        ]
        self.assertEqual(offenders, [], "Use plain ASCII: --, ->, >=, straight quotes.")

    def test_there_are_a_flowchart_and_a_sequence_diagram(self) -> None:
        blocks = re.findall(r"^```mermaid\n(.*?)^```", guide(), re.MULTILINE | re.DOTALL)
        self.assertGreaterEqual(len(blocks), 2)
        kinds = {block.split(None, 1)[0] for block in blocks}
        self.assertTrue({"flowchart", "sequenceDiagram"} <= kinds, kinds)

    def test_every_numbered_section_is_present(self) -> None:
        headings = _HEADING.findall(prose(guide()))
        for number in range(1, 9):
            with self.subTest(section=number):
                self.assertTrue(any(h.startswith(f"{number}. ") for h in headings))


class WorkspacesAndEnvironmentsTest(unittest.TestCase):
    def test_every_workspace_and_named_value_has_its_row(self) -> None:
        workspaces = list(field_specs.WORKSPACES)
        self.assertEqual(sorted(key for key, _, _ in workspaces), sorted(WORKSPACE_KEYS))
        ownership = section(guide(), "### 3.1 Ownership and source of truth")
        metamodels = section(guide(), "### 3.2 CSDM 5.0 classes and workspace metamodels")
        for key, named_value, _ in workspaces:
            with self.subTest(workspace=key):
                self.assertIn(f"| `{key}` | `{named_value}` |", ownership)
                table_row(metamodels, f"`{key}`")

    def test_guardrail_two_names_every_synced_workspace(self) -> None:
        guardrail = section(guide(), "#### Guardrail 2: enforce mainline read-only and")
        for key, _, _ in field_specs.WORKSPACES:
            with self.subTest(workspace=key):
                self.assertIn(f"`{key}`", guardrail)

    def test_environments_keep_their_priorities(self) -> None:
        text = guide()
        for name, priority in bootstrap.ENVIRONMENT_PRIORITIES.items():
            with self.subTest(environment=name):
                self.assertIn(f"`{name}={priority}`", text)
                self.assertIn(f"| {ENVIRONMENT_LABELS[priority]} | {priority} |", text)

    def test_every_connector_flag_is_documented(self) -> None:
        connectors = [
            value for name, value in vars(flag_keys).items() if name.startswith("FF_CONNECTOR_")
        ]
        self.assertEqual(sorted(connectors), sorted(CONNECTOR_FLAGS))
        for flag in (*connectors, *LINK_FLAGS, *SYNC_FLAGS):
            with self.subTest(flag=flag):
                self.assertIn(f"`{flag}`", guide())


class CsdmGenieAndMetricViewsTest(unittest.TestCase):
    def test_each_csdm_domain_lists_its_classes(self) -> None:
        metamodels = section(guide(), "### 3.2 CSDM 5.0 classes and workspace metamodels")
        for domain in CSDM_DOMAINS:
            row = table_row(metamodels, domain)
            classes = [c for c, d in CSDM_CLASS_DOMAINS.items() if d == domain]
            for csdm_class in classes:
                with self.subTest(domain=domain, csdm_class=csdm_class):
                    self.assertIn(csdm_class, row)

    def test_every_metric_view_and_measure_is_documented(self) -> None:
        views = [view for _, view in canonical_metric_views("main", CanonicalSchemas())]
        views.append(platform_sync_slo("main", "ardoq_read"))
        self.assertEqual(sorted(view.name for view in views), sorted(METRIC_VIEWS))
        catalogue = section(guide(), "### 5.1 The ten governed metric views")
        for view in views:
            row = table_row(catalogue, f"`{view.name}`")
            for measure in view.measures:
                with self.subTest(view=view.name, measure=measure.name):
                    self.assertIn(f"`{measure.name}`", row)

    def test_each_genie_space_lists_what_it_certifies(self) -> None:
        spaces = section(guide(), "### 5.2 Genie spaces and their guardrails")
        for persona in PERSONAS:
            row = table_row(spaces, f"`{persona}`")
            document = genie_space(persona, "main", CanonicalSchemas(), "ardoq_read")
            sources = document["data_sources"]
            names: List[str] = [
                str(source["identifier"]).rsplit(".", 1)[-1]
                for source in (*sources["tables"], *sources["metric_views"])
            ]
            self.assertTrue(names)
            for name in names:
                with self.subTest(persona=persona, source=name):
                    self.assertIn(f"`{name}`", row)

    def test_genie_guardrails_are_stated(self) -> None:
        spaces = section(guide(), "### 5.2 Genie spaces and their guardrails")
        for phrase in (
            "enterprise_entity_id = current_enterprise_entity_id",
            "DEFAULT_POLICY",
            "UNSPECIFIED",
            "UNCLASSIFIED",
            "currency_code",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, spaces)


class SyncRulesTest(unittest.TestCase):
    def test_protected_and_reserved_fields_are_named(self) -> None:
        for name in (*SURVEY_ANSWER_FIELDS, *RESERVED_PAYLOAD_KEYS):
            with self.subTest(field=name):
                self.assertIn(f"`{name}`", guide())

    def test_the_field_rules_are_stated(self) -> None:
        reconcile = section(guide(), "### 2.1 How the 6-hour sync reconciles mainline")
        for phrase in (
            "`customFields`",
            "GET /api/v2/workspaces/{id}/context",
            "calculated or read-only",
            "held back",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, reconcile)
        case = section(guide(), "#### Case 2: editing mapped fields")
        for phrase in ("RegistryManager.merged_attributes", "ArdoqModelMapper.owned_fields"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, case)
        self.assertIn("`trmp`", section(guide(), "### 4.1 Enterprise Architects (EA)"))

    def test_the_orphan_window_and_the_deletion_breaker(self) -> None:
        text = guide()
        self.assertIn(f"GC_STALE_DAYS_LIMIT = {GC_STALE_DAYS_LIMIT}", text)
        self.assertIn(f"{GC_STALE_DAYS_LIMIT} days", text)
        self.assertIn(f"GC_SAFETY_THRESHOLD_PERCENT = {GC_SAFETY_THRESHOLD_PERCENT:.2f}", text)
        self.assertIn(f"{GC_SAFETY_THRESHOLD_PERCENT:.0%}", text)
        for phrase in ("aligner.deletion_breaker.tripped", "--operation accept_orphans"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)

    def test_every_case_of_the_matrix_is_explained(self) -> None:
        matrix = section(guide(), "### 2.2 What happens when: the exact matrix")
        for number in range(1, 8):
            with self.subTest(case=number):
                self.assertRegex(matrix, rf"(?m)^\| {number} \| ")
                self.assertRegex(matrix, rf"(?m)^#### Case {number}: ")
        for phrase in (
            '{"rootWorkspace": workspace_id, "name": node.name}',
            "Source: <source> | Type: <resource_type>",
            "owner_of",
            "_remove_own_orphans",
            "Scenario",
            "mainline",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, matrix)

    def test_the_four_guardrails_are_specified(self) -> None:
        guardrails = section(
            guide(),
            "### 2.3 Keeping Ardoq clean when architects do not always follow directions",
        )
        for number in range(1, 5):
            with self.subTest(guardrail=number):
                self.assertRegex(guardrails, rf"(?m)^#### Guardrail {number}: ")
        for phrase in (
            "metamodel",
            "ARDOQ_FALLBACK_COMPONENT_TYPE_ID",
            "not in target workspace metamodel",
            "Reader on mainline",
            "Scenario",
            "15th",
            "orphaned component(s) found",
            "--fail-on-drift",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, guardrails)

    def test_every_managed_reference_type_has_its_row(self) -> None:
        # The VMware dependencies' type and that of what a decision governs are
        # those of references a source's own tree states, which the case's
        # first lines cover with the others of the tree; the rows are the links
        # drawn between workspaces.
        tree_types = {DEPENDENCY_REFERENCE_SETTING.upper(), GOVERNS_REFERENCE_SETTING.upper()}
        managed = sorted(
            name
            for name in SETTING_NAMES
            if name.endswith("_REFERENCE_TYPE") and name not in tree_types
        )
        self.assertEqual(managed, sorted(MANAGED_REFERENCE_SETTINGS))
        case = section(guide(), "#### Case 4: deleting a synced component or a managed")
        self.assertIn("with the references the tree\n  declares", case)
        for name in tree_types:
            with self.subTest(tree_type=name):
                self.assertIn(name, SETTING_NAMES)
                self.assertIn(f"`{name}`", guide())
                self.assertNotIn(name, case)
        for name in managed:
            with self.subTest(reference_type=name):
                self.assertRegex(case, rf"(?m)^\| \d+ \| `{name}` \| ")
        reconciler = Path(link_reconciler.__file__).read_text(encoding="utf-8")
        descriptions = (
            *RECONCILER_DESCRIPTIONS,
            servicenow_links.DISCOVERY_DESCRIPTION,
            servicenow_links.APP_DESCRIPTION,
            servicenow_links.PRODUCT_DESCRIPTION,
            terraform_links.MANAGED_DESCRIPTION,
            aws_iam_links.RUNS_AS_DESCRIPTION,
            gcp_identity_links.RUNS_AS_DESCRIPTION,
        )
        for description in descriptions:
            with self.subTest(description=description):
                if description in RECONCILER_DESCRIPTIONS:
                    self.assertIn(f'"{description}"', reconciler)
                self.assertIn(f"`{description}`", case)

    def test_identity_survivorship_and_default_fields_match_the_registries(self) -> None:
        text = guide()
        identity = section(text, "### 3.5 Identity: when records become one entity")
        for rule, settings in RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY.items():
            with self.subTest(rule=rule):
                self.assertIn(f"| {settings['priority']} | `{rule}` |", identity)
        survivorship = section(text, "### 3.4 Canonical survivorship: who wins each attribute")
        for attribute in RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY:
            with self.subTest(attribute=attribute):
                self.assertIn(f"`{attribute}`", survivorship)
        for field in RegistryManager.DEFAULT_ATTRIBUTE_REGISTRY.values():
            with self.subTest(field=field):
                self.assertIn(f"`{field}`", text)

    def test_every_anomaly_code_and_dimension_is_documented(self) -> None:
        text = guide()
        for code in ANOMALY_CODES:
            with self.subTest(code=code):
                self.assertIn(f"`{code}`", text)
        for dimension in DIMENSIONS:
            with self.subTest(dimension=dimension):
                self.assertIn(f"`{dimension}_score`", text)
        self.assertIn("GET /api/v1/data-quality-exceptions", text)


class AudienceTest(unittest.TestCase):
    def test_each_discipline_has_its_playbook(self) -> None:
        headings = _HEADING.findall(prose(guide()))
        for number, discipline in enumerate(DISCIPLINES, 1):
            with self.subTest(discipline=discipline):
                self.assertTrue(
                    any(h.startswith(f"4.{number} {discipline}") for h in headings), headings
                )

    def test_each_executive_has_a_playbook(self) -> None:
        headings = _HEADING.findall(prose(guide()))
        for executive in EXECUTIVES:
            with self.subTest(executive=executive):
                self.assertTrue(any(re.match(rf"5\.\d {executive} ", h) for h in headings))

    def test_the_arb_operating_model_is_complete(self) -> None:
        arb = section(guide(), "## 6. Architecture Review Board Operating Model and Pre-Flight")
        for phrase in (
            "Automated fast-track",
            "Standard ARB review",
            "Exception and waiver review",
            "pre-ARB automated checklist",
            "live review protocol",
            "Post-ARB graduation",
            "expires",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, arb)


class LinksTest(unittest.TestCase):
    def test_every_relative_link_and_anchor_resolves(self) -> None:
        text = guide()
        own = anchors(text)
        targets: Dict[Path, Set[str]] = {}
        links = [link for link in _LINK.findall(prose(text)) if "://" not in link]
        self.assertGreater(len(links), 40)
        for link in links:
            path, _, anchor = link.partition("#")
            with self.subTest(link=link):
                if not path:
                    self.assertIn(anchor, own)
                    continue
                target = (GUIDE.parent / path).resolve()
                self.assertTrue(target.exists(), f"{link} does not exist")
                if anchor and target.suffix == ".md":
                    if target not in targets:
                        targets[target] = anchors(target.read_text(encoding="utf-8"))
                    self.assertIn(anchor, targets[target])

    def test_every_cited_path_exists(self) -> None:
        paths = [
            span
            for span in _CODE_SPAN.findall(prose(guide()))
            if span.startswith(_ROOTS) and not any(c in span for c in " *<>|=")
        ]
        self.assertGreater(len(paths), 20)
        for path in paths:
            with self.subTest(path=path):
                self.assertTrue((REPO_ROOT / path.rstrip("/")).exists(), path)

    def test_the_slug_matches_github(self) -> None:
        self.assertEqual(
            slug("3. The 14-Workspace Ownership, CSDM 5.0, Survivorship and Metamodel Matrix"),
            "3-the-14-workspace-ownership-csdm-50-survivorship-and-metamodel-matrix",
        )
        self.assertEqual(
            slug("Reference Architectures & Resiliency Patterns"),
            "reference-architectures--resiliency-patterns",
        )


class RepositoryLinksTest(unittest.TestCase):
    def test_the_readme_badge_and_callout_come_before_the_architecture(self) -> None:
        readme = README.read_text(encoding="utf-8")
        before = readme[: readme.index("\n## Architecture at a glance")]
        self.assertIn("[![Architect Guide](https://img.shields.io/badge/guide-", before)
        self.assertGreaterEqual(before.count(README_LINK), 2)
        self.assertIn(f"[Download Raw Markdown (.md)]({RAW_URL})", before)
        self.assertIn(f"[Read the Architect Operating Guide]{README_LINK}", before)

    def test_the_guide_is_the_first_document_in_the_readme(self) -> None:
        documentation = section(README.read_text(encoding="utf-8"), "## Documentation")
        rows = [line for line in documentation.splitlines() if line.startswith("| [")]
        self.assertTrue(rows)
        self.assertTrue(rows[0].startswith(f"| [Architect operating guide]{README_LINK} |"))

    def test_the_overview_and_the_architecture_guide_link_it(self) -> None:
        who = section(OVERVIEW.read_text(encoding="utf-8"), "## 7. Who Uses What")
        self.assertIn(DOCS_LINK, who)
        self.assertIn(DOCS_LINK, ARCHITECTURE_AS_CODE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
