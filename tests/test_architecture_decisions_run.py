"""Architecture decisions through one whole run of the sync, offline (ADR 0084).

The reference estate of the offline review (ADR 0071) is run with the real
manager and the stand-in for Ardoq, once with ServiceNow holding decisions and
the feature on, and once as it ships:

- the review pack of the reference application shows the decisions of both
  sources with where each stands, and those tied to no application apart;
- with the feature off the pack holds the design's decision and says of
  ServiceNow's that they were not read;
- the stand-in is given ServiceNow's decisions as components and never the
  design's, nor anything of what a decision says.
"""

import functools
import json
import unittest
from typing import Any, Dict, List, Mapping, cast
from unittest.mock import patch

import _review_sources as sources
from _review_run import FLAGS_ON, ReviewRun, run_review
from _servicenow_decision_rows import ARTIFACT, RELATED, VERSION, artifact, related, version
from test_connector_servicenow import FakeTableApi, row
from test_offline_review import the_run
from test_review_pack_reference import KEY, pack_of, sections_of

from ardoq_sync.architecture import ardoq_blueprint
from ardoq_sync.architecture_decisions import GOVERNS_REFERENCE_NAME, PRODUCT_DECISIONS
from ardoq_sync.canonical.architecture_decisions_sql import (
    GOVERNS_APPLICATION,
    GOVERNS_PART,
    GOVERNS_RELATED,
    UNTIED,
    UNTIED_NOT_FOUND,
)
from ardoq_sync.canonical.impact_coverage_sql import (
    ANSWERED,
    PART_DECISIONS,
    PART_SERVICENOW_DECISIONS,
    PARTLY_ANSWERED,
)
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.impact_coverage.rules import AREA_DECISIONS
from ardoq_sync.setting_parsers import (
    ServiceNowDecisionMarker,
    ServiceNowDecisionRead,
    ServiceNowTables,
)
from ardoq_sync.utils.flag_keys import FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS

READ = ServiceNowDecisionRead(
    ServiceNowDecisionMarker(False, "architectural_category.name", "architecture decision")
)
DESIGNED = "Describe the payments platform in FINOS CALM"
# The rows of the review's own ServiceNow: the application, the product its
# database is an instance of, and the server it runs on.
PAYMENTS = "0a42payments0000000000000000app1"
POSTGRESQL = "0b16postgresql000000000000prod1"
SERVER = "0d01settlement00000000000000srv1"


def decision_tables() -> Dict[str, List[Any]]:
    return {
        ARTIFACT: [
            artifact("d1", "Settle payments once a day", "v1"),
            artifact("d2", "Keep payments in PostgreSQL", "v2"),
            artifact("d3", "Patch the settlement server monthly"),
            artifact("d4", "Retire the old ledger", "v5"),
        ],
        VERSION: [
            version("v1", "d1", "1", "approved"),
            version("v2", "d2", "1", "approved"),
            version("v3", "d2", "2", "draft"),
            version("v4", "d3", "1", "submitted"),
            version("v5", "d4", "1", "approved"),
        ],
        RELATED: [
            related("e1", "d1", PAYMENTS),
            related("e2", "d2", POSTGRESQL, "sn_tech_product"),
            related("e3", "d2", PAYMENTS),
            related("e4", "d3", SERVER, "cmdb_ci_linux_server"),
            related("e5", "d4", "0f99gone000000000000000000000001"),
        ],
    }


def _servicenow(flags: Any, settings: EngineSettings) -> SourceConnector:
    """The review's ServiceNow with decisions in it."""
    tables: Mapping[str, List[Mapping[str, Any]]] = sources.recorded("servicenow")["tables"]
    api = FakeTableApi(
        {
            **{name: [row(**fields) for fields in rows] for name, rows in tables.items()},
            **decision_tables(),
        }
    )
    session = sources.RecordedSession(
        lambda url, params: api.get(url, cast(Mapping[str, str], params))
    )
    return ServiceNowConnector(
        cast(Any, session),
        sources.SERVICENOW_INSTANCE,
        ServiceNowTables()._replace(decisions=READ),
        flags=flags,
        settings=settings,
    )


@functools.cache
def the_run_with_decisions() -> ReviewRun:
    """The run with the feature on, in a workspace that has its type and fields."""
    provisioned = functools.partial(ardoq_blueprint.requirement_for, products=(PRODUCT_DECISIONS,))
    with (
        patch("_review_sources.servicenow", _servicenow),
        patch("_review_run.requirement_for", provisioned),
    ):
        return run_review(flags_on=(*FLAGS_ON, FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS))


def area_of(sections: Mapping[str, Any]) -> Dict[str, Any]:
    (found,) = [
        held
        for held in sections["review_coverage"]["rows"]
        if held["review_area"] == AREA_DECISIONS
    ]
    return dict(found)


class TestThePackShowsThem(unittest.TestCase):
    def test_a_reviewer_reads_every_decision_of_the_application_with_its_state(self) -> None:
        run = the_run_with_decisions()
        self.assertEqual(list(run.failed), [])
        sections = sections_of(pack_of(run))
        shown = {
            held["decision_title"]: (
                held["decision_tie"],
                held["decision_state"],
                held["decision_version"],
                held["newer_version_state"],
                held["owner_email"],
                held["source_system"],
            )
            for held in sections["decisions"]["rows"]
        }
        owner = "pat.doe@example.com"
        self.assertEqual(
            shown,
            {
                "Settle payments once a day": (
                    GOVERNS_APPLICATION,
                    "Approved",
                    "1.0",
                    None,
                    owner,
                    "ServiceNow",
                ),
                "Keep payments in PostgreSQL": (
                    GOVERNS_APPLICATION,
                    "Approved",
                    "1.0",
                    "Draft",
                    owner,
                    "ServiceNow",
                ),
                "Patch the settlement server monthly": (
                    GOVERNS_PART,
                    "Submitted",
                    "1.0",
                    None,
                    owner,
                    "ServiceNow",
                ),
                DESIGNED: (
                    GOVERNS_APPLICATION,
                    "accepted",
                    None,
                    None,
                    None,
                    "ArchitectureAsCode",
                ),
            },
        )
        self.assertNotIn(GOVERNS_RELATED, {ties[0] for ties in shown.values()})
        for held in sections["decisions"]["rows"]:
            if held["source_system"] == "ServiceNow":
                self.assertTrue(
                    held["decision_address"].startswith(f"{sources.SERVICENOW_INSTANCE}/"), held
                )
            else:
                self.assertTrue(held["decision_file"].endswith(".md"), held)
        self.assertEqual({held["application_key"] for held in sections["decisions"]["rows"]}, {KEY})

    def test_one_tied_to_no_application_is_apart_and_is_asked_of(self) -> None:
        pack = pack_of(the_run_with_decisions())
        (untied,) = sections_of(pack)["untied_decisions"]["rows"]
        self.assertEqual(
            (untied["decision_title"], untied["untied_reason"], untied["targets_not_found"]),
            ("Retire the old ledger", UNTIED_NOT_FOUND, 1),
        )
        (asked,) = [q for q in pack["questions"] if q["section"] == "untied_decisions"]
        self.assertEqual((asked["status"], asked["rows"]), (UNTIED, 1))

    def test_the_coverage_says_whether_they_were_read(self) -> None:
        on = area_of(sections_of(pack_of(the_run_with_decisions())))
        self.assertEqual(
            (on["coverage_status"], on["answered_by"], on["not_read"]),
            (ANSWERED, [PART_DECISIONS], []),
        )
        # As it ships the design is read and ServiceNow is not asked.
        pack = pack_of(the_run())
        off = area_of(sections_of(pack))
        self.assertEqual(
            (off["coverage_status"], off["answered_by"], off["not_read"]),
            (PARTLY_ANSWERED, [PART_DECISIONS], [PART_SERVICENOW_DECISIONS]),
        )
        self.assertEqual(
            [held["decision_title"] for held in sections_of(pack)["decisions"]["rows"]],
            [DESIGNED],
        )


class TestWhatArdoqIsSent(unittest.TestCase):
    def test_servicenow_s_decisions_are_components_and_the_design_s_is_not(self) -> None:
        run = the_run_with_decisions()
        workspace = run.workspaces["servicenow"]
        held = {str(c["_id"]): str(c["name"]) for c in run.server.components_in(workspace)}
        self.assertLessEqual(
            {str(rows["name"]["value"]) for rows in decision_tables()[ARTIFACT]},
            set(held.values()),
        )
        self.assertEqual(
            sorted(
                (held[str(r["source"])], held[str(r["target"])])
                for r in run.server.references_in(workspace)
                if r.get("type") == GOVERNS_REFERENCE_NAME
                or str(r.get("displayText")) == GOVERNS_REFERENCE_NAME
            ),
            [
                ("Keep payments in PostgreSQL", "Payments Platform"),
                ("Keep payments in PostgreSQL", "PostgreSQL"),
                ("Settle payments once a day", "Payments Platform"),
            ],
        )
        for _, _, body in run.requests:
            self.assertNotIn(DESIGNED.encode("ascii"), body)
            self.assertNotIn(b"The words of the decision", body)
            self.assertNotIn(b"The text of this version", body)

    def test_nothing_of_a_decision_s_text_reaches_the_curated_data(self) -> None:
        run = the_run_with_decisions()
        text = json.dumps([run.gold(view) for view in run.gold_views()], default=str)
        self.assertIn("Settle payments once a day", text)
        for words in ("The words of the decision", "The text of this version", "A comment"):
            self.assertNotIn(words, text)


if __name__ == "__main__":
    unittest.main()
