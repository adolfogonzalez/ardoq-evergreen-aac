"""The run's names, vendors and corrections (ADR 0059): what is stamped on the
ServiceNow records, what is written for Entrio, what is read from it and what
is planned for ServiceNow."""

import dataclasses
import datetime as dt
import json
import logging
import os
import shutil
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

import requests
from _fake_entrio import API_KEY, BASE_URL, CLEAN_NAMES, VERSIONS, FakeEntrio
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse, as_mock, make_node
from test_canonical_servicenow import snow
from test_manager import TreeStub, bare_manager

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.entrio import EntrioConnector
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.connectors.servicenow_names import (
    WRITTEN_TABLE,
    CorrectionRefused,
    SignInRefused,
    refused_request,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.entrio.client import EntrioApiClient
from ardoq_sync.entrio.names import (
    APPLICATION_SOURCING,
    IN_HOUSE,
    KIND_APPLICATION,
    KIND_DISCOVERY,
    KIND_PRODUCT,
    KIND_VENDOR,
    NAME_KIND,
    SAM_PUBLISHER,
    SOURCE_PRODUCT,
    SOURCE_VENDOR,
    SOURCE_VERSION,
    name_key,
)
from ardoq_sync.entrio.portfolio import EXPORT_FOLDER
from ardoq_sync.entrio.settings import EntrioEnrichmentSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync import entrio_enrichment as enrichment
from ardoq_sync.sync import name_corrections
from ardoq_sync.sync.entrio_enrichment import (
    ANSWERS_STREAM,
    CORRECTION_AGES_STREAM,
    CORRECTIONS_STREAM,
    HISTORY_STREAM,
    PROFILES_STREAM,
    SOLUTIONS_STREAM,
    VERSIONS_STREAM,
    EntrioEnrichment,
    build_entrio_enrichment,
    cleansed_roots,
    stamp_names,
    vendor_nodes,
)
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_ENTRIO_VENDOR_PROFILE,
    FF_FEATURE_MODEL_ALIGNER,
    FF_FEATURE_SERVICENOW_NAME_WRITE_BACK,
)

NOW = dt.datetime(2026, 12, 20, tzinfo=dt.timezone.utc)
# The portfolio view's rows, as a warehouse answers them.
VIEW_ROWS: List[List[Any]] = [
    ["product", "MICRO FOCUS LLC", "LoadRunner", "12.6", "", ""],
    ["application", "Atlassian", "JIRA", "", "COTS", ""],
    ["application", "", "Payments Hub", "", "In-House", ""],
    ["vendor", "MICRO FOCUS LLC", "", "", "", "product;"],
    ["vendor", "Atlassian", "", "", "", "application;"],
]
JIRA_KEY = name_key(KIND_APPLICATION, "Atlassian", "JIRA")
# The roots three source trees hang from: an account, a tenant, a host.
ROOTS: Dict[str, str] = {
    "AWS": "AWS account 123456789012",
    "Entra ID": "Contoso Ltd (jane.doe@contoso.example tenant)",
    "VMware": "vcenter01.corp.internal",
}
ATLASSIAN_KEY = name_key(KIND_VENDOR, "Atlassian", "")


def record(sys_id: str, kind: str, **fields: Any) -> ResourceNode:
    """A ServiceNow record's node, holding its own sys_id as the connector leaves it."""
    node = snow(sys_id, kind, **fields)
    node.extra_fields["sys_id"] = sys_id
    return node


def tree() -> List[ResourceNode]:
    """The applications and the product of the portfolio, as the connector names them."""
    apps, products = {WRITTEN_TABLE: "cmdb_ci_business_app"}, {WRITTEN_TABLE: "sn_tech_product"}
    product = {NAME_KIND: KIND_PRODUCT, SOURCE_VENDOR: "MICRO FOCUS LLC", **products}
    jira = {NAME_KIND: KIND_APPLICATION, SOURCE_VENDOR: "Atlassian", SOURCE_PRODUCT: "JIRA", **apps}
    payments = {NAME_KIND: KIND_APPLICATION, SOURCE_PRODUCT: "Payments Hub", **apps}
    return [
        record("p1", "TechnologyProduct", **product, **{SOURCE_PRODUCT: "LoadRunner"}),
        record("a1", "BusinessApplication", **jira),
        record("a2", "BusinessApplication", **payments, **{APPLICATION_SOURCING: IN_HOUSE}),
        record("s1", "cmdb_ci_server"),
    ]


class Warehouse:
    """A warehouse that answers the portfolio read and records what it was asked."""

    def __init__(self, rows: Sequence[Sequence[Any]] = VIEW_ROWS) -> None:
        self.rows = [list(row) for row in rows]
        self.asked: List[Tuple[str, Mapping[str, str]]] = []
        self.error: Optional[Exception] = None

    def execute(self, statement: str, parameters: Mapping[str, str]) -> List[List[Any]]:
        self.asked.append((statement, parameters))
        if self.error is not None:
            raise self.error
        return self.rows


class Writer:
    """Takes corrections as the ServiceNow connector does; refuses the IDs told to."""

    def __init__(self, refuse: Sequence[str] = (), unanswered: Sequence[str] = ()) -> None:
        self.sent: List[Tuple[str, str, str, Dict[str, str]]] = []
        self.refuse = set(refuse)
        # The records ServiceNow gives no answer for.
        self.unanswered = set(unanswered)
        self.asked = 0
        self.down = False
        self.reason = "ServiceNow answered 'ignored' and did not take the row."
        # The HTTP status ServiceNow answers a record's request with, by record;
        # "*" is every record.
        self.http: Dict[str, int] = {}

    def send_name_correction(
        self, staging_table: str, target_table: str, sys_id: str, values: Mapping[str, str]
    ) -> None:
        self.asked += 1
        if self.down or sys_id in self.unanswered:
            raise requests.ConnectionError("no route")
        status = self.http.get(sys_id, self.http.get("*"))
        if status == 401:
            raise SignInRefused("ServiceNow import failed: 401")
        if status is not None:
            raise refused_request(status)
        if sys_id in self.refuse:
            raise CorrectionRefused(self.reason)
        self.sent.append((staging_table, target_table, sys_id, dict(values)))


class EnrichmentCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.store = DatabricksStore(self.base, os.path.join(self.base, "state.json"))
        self.warehouse = Warehouse()
        self.entrio = FakeEntrio()
        self.entrio.org_ids = {JIRA_KEY: "E-100", ATLASSIAN_KEY: "E-100"}
        self.now = NOW

    def settings(self, **options: Any) -> EngineSettings:
        return dataclasses.replace(
            Config.current(),
            unity_catalog_catalog="arch",
            entrio_enrichment=EntrioEnrichmentSettings(**options),
        )

    def build(
        self, vendors: bool = False, write_back: bool = False, **options: Any
    ) -> EntrioEnrichment:
        return EntrioEnrichment(
            self.settings(**options),
            self.store,
            lambda: self.warehouse,  # type: ignore[arg-type, return-value]
            lambda: EntrioApiClient(self.entrio, BASE_URL, API_KEY),
            vendors=vendors,
            write_back=write_back,
            clock=lambda: self.now,
        )

    def stream(self, name: str) -> List[Dict[str, Any]]:
        return list(self.store.stream_catalog(name))

    def exports(self) -> List[str]:
        folder = os.path.join(self.base, EXPORT_FOLDER)
        return sorted(os.listdir(folder)) if os.path.isdir(folder) else []

    def stamped(self, subject: EntrioEnrichment) -> Dict[str, Dict[str, Any]]:
        """A second run's stamps: what the first learned is loaded, then given."""
        subject.start_run()
        nodes = tree()
        subject.stamp(nodes)
        return {node.id: node.extra_fields for node in nodes}


class TestBuilding(EnrichmentCase):
    def test_off_nothing_is_built_and_nothing_changes(self) -> None:
        self.assertIsNone(
            build_entrio_enrichment(
                FakeFlags(),
                self.store,
                lambda: self.warehouse,  # type: ignore[arg-type, return-value]
                self.settings(),
            )
        )
        nodes = tree()
        before = [dict(node.extra_fields) for node in nodes]
        self.assertEqual(stamp_names(nodes, None), 0)
        self.assertEqual(vendor_nodes(nodes, None), [])
        self.assertEqual([node.extra_fields for node in nodes], before)

    def test_on_it_is_built_with_the_flags_of_its_parts(self) -> None:
        flags = FakeFlags(
            **{FF_FEATURE_ENTRIO_NAME_NORMALISATION: True, FF_FEATURE_ENTRIO_VENDOR_PROFILE: True}
        )
        built = build_entrio_enrichment(
            flags,
            self.store,
            lambda: self.warehouse,  # type: ignore[arg-type, return-value]
            self.settings(),
        )
        assert built is not None
        self.assertIn(FF_FEATURE_SERVICENOW_NAME_WRITE_BACK, flags.calls)

    def test_an_override_file_that_is_wrong_stops_the_start(self) -> None:
        path = os.path.join(self.base, "overrides.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('{"overrides": [{"kind": "person"}]}')
        with self.assertRaises(ConfigurationError):
            self.build(overrides_path=path)


class TestWithNothingAsked(EnrichmentCase):
    def test_by_default_no_file_is_written_and_entrio_is_not_asked(self) -> None:
        subject = self.build()
        subject.start_run()
        subject.refresh()
        self.assertEqual(self.exports(), [])
        self.assertEqual(self.entrio.calls, [])
        statuses = {row["match_status"] for row in self.stream(ANSWERS_STREAM)}
        self.assertEqual(statuses, {"Not sent"})
        fields = self.stamped(subject)
        self.assertEqual(fields["servicenow-a1"]["name_match_status"], "Not sent")
        self.assertEqual(fields["servicenow-a1"]["name_correction"], "None")
        self.assertNotIn("name_match_status", fields["servicenow-s1"])

    def test_before_any_run_a_record_says_not_reported(self) -> None:
        fields = self.stamped(self.build())
        self.assertEqual(fields["servicenow-a2"]["name_match_status"], "Not reported")

    def test_the_portfolio_is_read_from_the_gold_view_by_name(self) -> None:
        subject = self.build()
        subject.start_run()
        subject.refresh()
        ((statement, parameters),) = self.warehouse.asked
        self.assertIn("IDENTIFIER(:view)", statement)
        gold = Config.current().canonical_schemas.gold
        self.assertEqual(parameters, {"view": f"`arch`.`{gold}`.`vw_entrio_portfolio`"})


class TestTheFile(EnrichmentCase):
    def test_a_file_and_its_manifest_are_written_once_for_one_portfolio(self) -> None:
        subject = self.build(transport="file")
        subject.start_run()
        subject.refresh()
        csv_name, manifest_name = self.exports()
        self.assertTrue(csv_name.endswith(".csv") and manifest_name.endswith(".manifest.json"))
        with open(os.path.join(self.base, EXPORT_FOLDER, manifest_name), encoding="utf-8") as held:
            manifest = json.load(held)
        self.assertEqual(manifest["rows"], 5)
        self.assertEqual(manifest["file"], csv_name)
        subject.start_run()
        subject.refresh()
        self.assertEqual(self.exports(), [csv_name, manifest_name])
        self.assertEqual(self.entrio.calls, [])

    def test_once_written_a_name_is_sent_until_an_answer_is_read(self) -> None:
        subject = self.build(transport="file")
        subject.start_run()
        subject.refresh()
        fields = self.stamped(subject)
        self.assertEqual(fields["servicenow-a2"]["name_match_status"], "Sent")

    def test_only_the_kinds_let_out_are_in_the_file(self) -> None:
        subject = self.build(transport="file", names_sent=("vendor", "product"))
        subject.start_run()
        subject.refresh()
        with open(os.path.join(self.base, EXPORT_FOLDER, self.exports()[0]), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("MICRO FOCUS LLC", text)
        self.assertIn("LoadRunner", text)
        self.assertNotIn("Payments Hub", text)
        # The vendor of nothing but an application stays, as applications do.
        self.assertNotIn("Atlassian", text)
        statuses = {row["name_key"]: row["match_status"] for row in self.stream(ANSWERS_STREAM)}
        self.assertEqual(statuses[ATLASSIAN_KEY], "Not sent")
        self.assertEqual(statuses[JIRA_KEY], "Not sent")
        self.assertEqual(sorted(statuses.values()).count("Sent"), 2)

    def test_a_vendor_does_not_leave_without_a_kind_of_record_that_names_it(self) -> None:
        subject = self.build(transport="file", names_sent=("vendor",))
        subject.start_run()
        subject.refresh()
        self.assertEqual(self.exports(), [])
        statuses = {row["match_status"] for row in self.stream(ANSWERS_STREAM)}
        self.assertEqual(statuses, {"Not sent"})

    def test_a_view_that_cannot_be_read_writes_nothing_and_raises_nothing(self) -> None:
        self.warehouse.error = RuntimeError("warehouse down")
        subject = self.build(transport="file", answers="api")
        subject.start_run()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.refresh()
        self.assertEqual(self.exports(), [])
        # No name is asked about; the versions do not hang on the portfolio.
        self.assertEqual(self.entrio.paths(), ["auth/getToken", "web_api/getVersions"])

    def test_without_a_catalog_nothing_is_read(self) -> None:
        subject = EntrioEnrichment(
            dataclasses.replace(self.settings(transport="file"), unity_catalog_catalog=None),
            self.store,
            lambda: self.warehouse,  # type: ignore[arg-type, return-value]
            lambda: EntrioApiClient(self.entrio, BASE_URL, API_KEY),
        )
        subject.start_run()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.refresh()
        self.assertEqual(self.warehouse.asked, [])


class TestTheAnswers(EnrichmentCase):
    def test_the_documented_answer_reaches_each_record(self) -> None:
        subject = self.build(transport="file", answers="api")
        subject.start_run()
        subject.refresh()
        fields = self.stamped(subject)
        self.assertEqual(
            {
                key: fields["servicenow-p1"][key]
                for key in ("normalised_vendor_name", "normalised_product_name", "name_correction")
            },
            {
                "normalised_vendor_name": "OpenText",
                "normalised_product_name": "OpenText Loadrunner by OpenText",
                "name_correction": "Pending",
            },
        )
        jira = fields["servicenow-a1"]
        self.assertEqual(jira["name_match_reason"], "Correct Name; Correct Name")
        self.assertEqual(jira["name_match_source"], "Entrio")
        self.assertEqual(jira["entrio_id"], "E-100")
        in_house = fields["servicenow-a2"]
        self.assertEqual(in_house["name_match_status"], "No match")
        self.assertEqual(in_house["name_correction"], "None")
        self.assertEqual(in_house[APPLICATION_SOURCING], IN_HOUSE)

    def test_only_opaque_keys_are_sent_to_entrio(self) -> None:
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        bodies: List[Dict[str, Any]] = [
            sent["json"] for _, _, sent in self.entrio.calls if sent.get("json")
        ]
        self.assertEqual(len(bodies), 1)
        (body,) = bodies
        self.assertEqual(list(body), ["orgIds"])
        self.assertTrue(all(len(key) == 32 for key in body["orgIds"]))
        self.assertNotIn("Atlassian", json.dumps(body))

    def test_when_entrio_fails_what_was_known_is_kept(self) -> None:
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        before = self.stream(ANSWERS_STREAM)
        self.entrio.queued.append(
            FakeResponse(status_code=500, raise_for_status=requests.HTTPError("boom"))
        )
        subject.start_run()
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.refresh()
        self.assertEqual(self.stream(ANSWERS_STREAM), before)

    def test_an_override_wins_and_needs_no_entrio(self) -> None:
        path = os.path.join(self.base, "overrides.json")
        row = {
            "kind": "application",
            "vendor": "",
            "product": "Payments Hub",
            "normalisedVendor": "",
            "normalisedProduct": "Payments Platform",
            "reason": "Renamed in 2026",
        }
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"overrides": [row]}, handle)
        fields = self.stamped(self.build(overrides_path=path))
        self.assertEqual(fields["servicenow-a2"]["normalised_product_name"], "Payments Platform")
        self.assertEqual(fields["servicenow-a2"]["name_match_source"], "Override")
        self.assertEqual(fields["servicenow-a2"]["name_correction"], "Pending")
        self.assertEqual(self.entrio.calls, [])

    def test_a_store_that_cannot_be_read_leaves_the_overrides_alone(self) -> None:
        subject = self.build()
        with open(os.path.join(self.base, f"{ANSWERS_STREAM}_catalog.jsonl"), "w") as handle:
            handle.write("{not json\n")
        subject.start_run()
        nodes = tree()
        subject.stamp(nodes)
        self.assertEqual(nodes[1].extra_fields["name_match_status"], "Not reported")


class TestVendors(EnrichmentCase):
    def run_twice(self) -> Tuple[EntrioEnrichment, List[ResourceNode]]:
        subject = self.build(vendors=True, answers="api")
        subject.start_run()
        subject.refresh()
        subject.start_run()
        nodes = tree()
        subject.stamp(nodes)
        return subject, nodes

    def test_a_vendor_s_profile_is_kept_without_its_description(self) -> None:
        self.run_twice()
        (profile,) = self.stream(PROFILES_STREAM)
        self.assertEqual(profile["vendor_hq_location"], "Sydney-Australia")
        self.assertEqual(profile["vendor_latest_event_type"], "Acquisitions")
        self.assertNotIn("never kept", json.dumps(profile))
        self.assertNotIn("A Person", json.dumps(profile))

    def test_a_record_is_told_of_its_vendor(self) -> None:
        _, nodes = self.run_twice()
        jira = nodes[1].extra_fields
        self.assertEqual(jira["vendor_hq_location"], "Sydney-Australia")
        self.assertEqual(jira["vendor_latest_event_date"], "2026-12-10")
        self.assertNotIn("vendor_hq_location", nodes[0].extra_fields)

    def test_each_vendor_is_a_node_its_records_link_to(self) -> None:
        subject, nodes = self.run_twice()
        added = subject.vendor_nodes(nodes)
        group, atlassian, opentext = added
        self.assertEqual((group.resource_type, group.depth), ("ServiceNowGroup", 1))
        self.assertEqual([node.name for node in (atlassian, opentext)], ["Atlassian", "OpenText"])
        self.assertEqual(atlassian.parent_id, group.id)
        self.assertEqual(atlassian.resource_type, "Vendor")
        self.assertEqual(atlassian.extra_fields["vendor_application_count"], 1)
        self.assertEqual(opentext.extra_fields["vendor_product_count"], 1)
        self.assertEqual(atlassian.extra_fields["vendor_website"], "https://www.atlassian.com")
        self.assertIn(atlassian.id, nodes[1].connections)
        self.assertEqual(nodes[2].connections, [])
        self.assertEqual([node.id for node in subject.vendor_nodes(nodes)], [n.id for n in added])
        self.assertEqual(nodes[1].connections.count(atlassian.id), 1)

    def test_with_the_profile_off_no_vendor_is_added_or_read(self) -> None:
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        nodes = tree()
        subject.stamp(nodes)
        self.assertEqual(subject.vendor_nodes(nodes), [])
        self.assertNotIn("web_api/companies/GetCompanyById", self.entrio.paths())
        self.assertEqual(self.stream(PROFILES_STREAM), [])

    def test_alerts_that_cannot_be_read_leave_the_profile(self) -> None:
        subject = self.build(vendors=True, answers="api")
        subject.start_run()
        self.entrio.alerts = "not a list"  # type: ignore[assignment]
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.refresh()
        (profile,) = self.stream(PROFILES_STREAM)
        self.assertEqual(profile["vendor_hq_location"], "Sydney-Australia")
        self.assertNotIn("vendor_latest_event_type", profile)


class TestCorrections(EnrichmentCase):
    def pending(self, writer: Optional[Writer], **options: Any) -> EntrioEnrichment:
        subject = self.build(write_back=True, answers="api", **options)
        subject.start_run()
        subject.refresh()
        subject.start_run()
        subject.stamp(tree())
        subject.refresh(writer)  # type: ignore[arg-type]
        return subject

    def test_a_dry_run_plans_and_sends_nothing(self) -> None:
        writer = Writer()
        self.pending(writer)
        self.assertEqual(writer.sent, [])
        plan = self.stream(CORRECTIONS_STREAM)
        self.assertEqual([row["state"] for row in plan], ["Planned", "Planned"])
        self.assertEqual(
            {(row["source_table"], row["record_sys_id"]) for row in plan},
            {("cmdb_ci_business_app", "a1"), ("sn_tech_product", "p1")},
        )
        self.assertIn("u_normalised_product_name", plan[0]["fields"])

    def test_applying_sends_each_to_the_staging_table(self) -> None:
        writer = Writer(refuse=["p1"])
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            self.pending(writer, write_back_mode="apply", write_back_staging_table="u_names")
        ((staging, target, sys_id, values),) = writer.sent
        self.assertEqual((staging, target, sys_id), ("u_names", "cmdb_ci_business_app", "a1"))
        self.assertEqual(values["normalised_product_name"], "Atlassian Jira Software by Atlassian")
        self.assertEqual(values["name_match_status"], "Matched")
        states = {row["record_sys_id"]: row["state"] for row in self.stream(CORRECTIONS_STREAM)}
        self.assertEqual(states, {"a1": "Written", "p1": "Refused"})

    def test_no_more_than_the_bound_is_sent_in_a_run(self) -> None:
        writer = Writer()
        with patch.object(name_corrections, "MAX_WRITES_PER_RUN", 1):
            self.pending(writer, write_back_mode="apply", write_back_staging_table="u_names")
        self.assertEqual(len(writer.sent), 1)
        states = sorted(row["state"] for row in self.stream(CORRECTIONS_STREAM))
        self.assertEqual(states, ["Planned", "Written"])

    def test_without_a_whole_servicenow_read_nothing_is_sent(self) -> None:
        self.pending(None, write_back_mode="apply", write_back_staging_table="u_names")
        self.assertEqual(
            [row["state"] for row in self.stream(CORRECTIONS_STREAM)], ["Planned", "Planned"]
        )

    def test_with_the_write_back_off_nothing_is_planned(self) -> None:
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        subject.start_run()
        subject.stamp(tree())
        writer = Writer()
        subject.refresh(writer)
        self.assertEqual(writer.sent, [])
        self.assertEqual(self.stream(CORRECTIONS_STREAM), [])

    def test_a_record_whose_fields_hold_the_names_is_written_not_pending(self) -> None:
        subject = self.build(write_back=True, answers="api")
        subject.start_run()
        subject.refresh()
        subject.start_run()
        nodes = tree()
        nodes[1].extra_fields.update(
            written_normalised_vendor_name="Atlassian",
            written_normalised_product_name="Atlassian Jira Software by Atlassian",
        )
        subject.stamp(nodes)
        self.assertEqual(nodes[1].extra_fields["name_correction"], "Written")
        self.assertNotIn("written_normalised_vendor_name", nodes[1].extra_fields)
        subject.refresh(Writer())
        self.assertEqual([row["record_sys_id"] for row in self.stream(CORRECTIONS_STREAM)], ["p1"])


class ServiceNowTree(ServiceNowConnector):
    """The ServiceNow connector with a tree that is given, not read."""

    def __init__(self, nodes: List[ResourceNode]) -> None:
        SourceConnector.__init__(self, source_name="ServiceNow")
        self.nodes = nodes

    def fetch_data(self) -> List[Dict[str, Any]]:
        return []

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.nodes

    def get_ardoq_workspace_id(self) -> str:
        return "ws-sn"


class TestInTheRun(EnrichmentCase):
    """Where the tree runner calls the name exchange, and whom it lets write."""

    def setUp(self) -> None:
        super().setUp()
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.connector = ServiceNowTree(tree())
        self.mgr = bare_manager([self.connector], FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False}))

    def pushed(self) -> List[ResourceNode]:
        return list(as_mock(self.mgr.state.ardoq.push_model_tree).call_args.args[0])

    def test_off_the_tree_is_pushed_as_it_was_read(self) -> None:
        self.assertIsNone(self.mgr.state.entrio_enrichment)
        self.mgr.trees.push_model_trees()
        pushed = self.pushed()
        self.assertEqual(
            [node.id for node in pushed],
            ["servicenow-p1", "servicenow-a1", "servicenow-a2", "servicenow-s1"],
        )
        self.assertNotIn("name_match_status", pushed[1].extra_fields)

    def test_on_the_names_are_in_the_copy_kept_for_bronze(self) -> None:
        self.mgr.state.entrio_enrichment = self.build(vendors=True)
        self.mgr.trees.push_model_trees()
        kept = as_mock(self.mgr.state.store.write_source_raw).call_args.args[1]
        held = {row["id"]: row for row in kept}
        self.assertEqual(held["servicenow-a1"]["extra_fields"]["name_match_status"], "Not reported")
        # The vendors are for Ardoq: Bronze holds the records ServiceNow has.
        self.assertEqual(len(held), 4)
        self.assertEqual(len(self.pushed()), 7)  # a group and two vendors more

    def test_a_run_loads_once_and_refreshes_after_the_trees(self) -> None:
        subject = MagicMock(spec=EntrioEnrichment)
        subject.stamp.return_value = 0
        subject.vendor_nodes.return_value = []
        subject.cleansed_roots.side_effect = list
        order: List[str] = []

        def noted(step: str) -> Callable[..., None]:
            def note(*args: object, **kwargs: object) -> None:
                order.append(step)

            return note

        subject.start_run.side_effect = noted("start")
        subject.refresh.side_effect = noted("refresh")
        as_mock(self.mgr.state.ardoq.push_model_tree).side_effect = noted("push")
        self.mgr.state.entrio_enrichment = subject
        self.mgr.trees.push_model_trees()
        self.assertEqual(order, ["start", "push", "refresh"])
        subject.refresh.assert_called_once_with(self.connector)

    def test_a_servicenow_read_that_is_held_back_lets_no_one_write(self) -> None:
        for mark in ("withheld_this_run", "failed_sources"):
            with self.subTest(mark=mark):
                subject = MagicMock(spec=EntrioEnrichment)
                subject.stamp.return_value = 0
                subject.vendor_nodes.return_value = []
                subject.cleansed_roots.side_effect = list

                def hold_back(*_: object, mark: str = mark) -> None:
                    getattr(self.mgr.state, mark).add("ServiceNow")

                subject.start_run.side_effect = hold_back
                self.mgr.state.entrio_enrichment = subject
                self.mgr.trees.push_model_trees()
                subject.refresh.assert_called_once_with(None)
                getattr(self.mgr.state, mark).discard("ServiceNow")

    def test_the_run_is_started_with_the_start_its_own_id_states(self) -> None:
        subject = MagicMock(spec=EntrioEnrichment)
        subject.stamp.return_value = 0
        subject.vendor_nodes.return_value = []
        subject.cleansed_roots.side_effect = list
        self.mgr.state.entrio_enrichment = subject
        self.mgr.state.run_id = "20261220T101500Z-0a1b2c3d"
        self.mgr.trees.push_model_trees()
        subject.start_run.assert_called_once_with(
            dt.datetime(2026, 12, 20, 10, 15, tzinfo=dt.timezone.utc)
        )

    def estate(self, flags: FakeFlags) -> Any:
        """A manager over three source trees whose roots name an account, a
        tenant with a person's address and a host, and ServiceNow's, with the
        Entrio connector an operator who set ``ENTRIO_ANSWERS=api`` has."""
        settings = dataclasses.replace(
            self.settings(answers="api"), entrio_base_url=BASE_URL, entrio_api_key=API_KEY
        )
        entrio = EntrioConnector.create(flags, session=self.entrio, settings=settings)
        assert entrio is not None
        trees = [
            TreeStub(
                [make_node(f"root-{source}", root), make_node(f"child-{source}", root, depth=1)],
                name=source,
                workspace=f"ws-{source}",
            )
            for source, root in ROOTS.items()
        ]
        mgr = bare_manager([*trees, self.connector, entrio], flags)
        mgr.state.entrio_connector = entrio
        return mgr

    def left(self) -> str:
        """Everything the run sent to Entrio and wrote for it, as one text."""
        requests_made = [
            (method, path, {key: sent.get(key) for key in ("params", "json", "data")})
            for method, path, sent in self.entrio.calls
        ]
        folder = os.path.join(self.base, EXPORT_FOLDER)
        files: List[str] = []
        for name in self.exports():
            with open(os.path.join(folder, name), encoding="utf-8") as handle:
                files.append(handle.read())
        return json.dumps([requests_made, files], default=str)

    def test_no_root_of_a_source_tree_leaves_for_entrio(self) -> None:
        # Every flag at its default but the name exchange, which is what the
        # operator turns on; every request the run makes is caught.
        cases: Dict[str, Dict[str, bool]] = {
            "every flag at its default": {},
            "the name exchange on": {FF_FEATURE_ENTRIO_NAME_NORMALISATION: True},
        }
        for case, on in cases.items():
            with self.subTest(case=case):
                self.entrio.calls.clear()
                flags = FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False, **on})
                mgr = self.estate(flags)
                if on:
                    mgr.state.entrio_enrichment = self.build(
                        vendors=True, answers="api", transport="file"
                    )
                with patch(
                    "requests.adapters.HTTPAdapter.send",
                    side_effect=AssertionError("a request left past the fake"),
                ) as wire:
                    for _ in range(2):
                        mgr.trees.push_model_trees()
                wire.assert_not_called()
                self.assertEqual(bool(self.entrio.calls), bool(on))
                left = self.left()
                for part in ("123456789012", "jane.doe", "contoso", "vcenter01", "corp.internal"):
                    self.assertNotIn(part, left)
                self.assertNotIn("originalNames", left)
                pushed = {
                    call.args[0][0].name
                    for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list
                }
                self.assertLessEqual(set(ROOTS.values()), pushed)

    def test_a_connector_that_is_not_servicenow_s_is_not_the_writer(self) -> None:
        subject = MagicMock(spec=EntrioEnrichment)
        subject.stamp.return_value = 0
        subject.vendor_nodes.return_value = []
        subject.cleansed_roots.side_effect = list
        mgr = bare_manager(
            [TreeStub(tree(), name="ServiceNow", workspace="ws-sn")],
            FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False}),
        )
        mgr.state.entrio_enrichment = subject
        mgr.trees.push_model_trees()
        subject.refresh.assert_called_once_with(None)


class TestRootCleansing(EnrichmentCase):
    """A tree's root is renamed from the names the run holds; none is sent."""

    def learned(self, **options: Any) -> EntrioEnrichment:
        subject = self.build(answers="api", **options)
        subject.start_run()
        subject.refresh()
        subject.start_run()
        return subject

    @staticmethod
    def nodes() -> List[ResourceNode]:
        return [
            make_node("r", "MICRO FOCUS LLC"),
            make_node("c", "Atlassian", depth=1),
            *(make_node(f"root-{source}", root) for source, root in ROOTS.items()),
        ]

    def test_a_root_named_as_a_vendor_takes_the_name_held_and_nothing_is_asked(self) -> None:
        subject = self.learned()
        asked = len(self.entrio.calls)
        nodes = self.nodes()
        cleansed = cleansed_roots(nodes, subject)
        self.assertEqual(
            [node.name for node in cleansed], ["OpenText", "Atlassian", *ROOTS.values()]
        )
        # New nodes: the tree copied for the canonical model keeps its names.
        self.assertEqual(nodes[0].name, "MICRO FOCUS LLC")
        self.assertEqual(len(self.entrio.calls), asked)

    def test_nothing_is_renamed_while_vendor_names_may_not_leave(self) -> None:
        subject = self.learned(names_sent=("product", "application"))
        self.assertEqual(cleansed_roots(self.nodes(), subject)[0].name, "MICRO FOCUS LLC")

    def test_nothing_is_renamed_from_a_stale_answer_or_one_of_several(self) -> None:
        subject = self.learned()
        self.now += dt.timedelta(days=120)
        subject.start_run()
        self.assertEqual(cleansed_roots(self.nodes(), subject)[0].name, "MICRO FOCUS LLC")

    def test_with_the_name_exchange_off_the_tree_is_as_it_was(self) -> None:
        nodes = self.nodes()
        self.assertIs(cleansed_roots(nodes, None), nodes)

    def test_an_event_says_no_name_was_asked_about_when_none_was(self) -> None:
        for answers, asked in (("none", 0), ("api", 5)):
            with self.subTest(answers=answers):
                subject = self.build(answers=answers)
                with patch.object(subject, "_audit") as audit:
                    subject.start_run()
                    subject.refresh()
                refreshed = next(
                    call.kwargs
                    for call in audit.log.call_args_list
                    if call.args == ("entrio.names.refreshed",)
                )
                self.assertEqual(refreshed["answers_read"], answers == "api")
                self.assertEqual(refreshed["names_asked"], asked)


def versioned_tree(**stated: Any) -> List[ResourceNode]:
    """The tree with the product at the version the portfolio holds for it."""
    nodes = tree()
    nodes[0].extra_fields.update({SOURCE_VERSION: "12.6", **stated})
    return nodes


class TestLifecycleDates(EnrichmentCase):
    def learned(self, **options: Any) -> EntrioEnrichment:
        subject = self.build(answers="api", **options)
        subject.start_run()
        subject.refresh()
        subject.start_run()
        return subject

    def test_a_product_takes_the_dates_entrio_holds_for_its_version(self) -> None:
        subject = self.learned()
        self.assertEqual(len(self.stream(VERSIONS_STREAM)), 3)
        nodes = versioned_tree()
        subject.stamp(nodes)
        product = nodes[0].extra_fields
        self.assertEqual(
            {
                key: product[key]
                for key in (
                    "end_of_life_date",
                    "end_of_support_date",
                    "end_of_life_date_source",
                    "entrio_end_of_life_date",
                    "entrio_release_date",
                    "entrio_domain",
                )
            },
            {
                "end_of_life_date": "2025-06-30",
                "end_of_support_date": "2023-06-30",
                "end_of_life_date_source": "Entrio",
                "entrio_end_of_life_date": "2025-06-30",
                "entrio_release_date": "2018-06-01",
                "entrio_domain": "Testing",
            },
        )
        self.assertNotIn("entrio_lifecycle_note", product)
        self.assertNotIn("entrio_end_of_life_date", nodes[1].extra_fields)

    def test_a_date_servicenow_states_stands_and_the_difference_is_said(self) -> None:
        subject = self.learned()
        nodes = versioned_tree(end_of_life_date="2030-01-01")
        subject.stamp(nodes)
        product = nodes[0].extra_fields
        self.assertEqual(product["end_of_life_date"], "2030-01-01")
        self.assertEqual(product["end_of_life_date_source"], "ServiceNow")
        self.assertEqual(product["end_of_support_date_source"], "Entrio")
        self.assertEqual(product["lifecycle_date_comparison"], "Differ")

    def test_a_product_of_another_version_is_given_no_date(self) -> None:
        subject = self.learned()
        nodes = tree()
        subject.stamp(nodes)
        self.assertNotIn("end_of_life_date", nodes[0].extra_fields)
        self.assertNotIn("entrio_end_of_life_date", nodes[0].extra_fields)

    def test_entrios_dates_go_to_servicenow_only_through_the_correction(self) -> None:
        # A product Entrio gives no other name, so only its dates are due.
        self.entrio.clean_names = []
        self.entrio.versions = [{**VERSIONS[2], "product": "LoadRunner"}]
        subject = self.learned(write_back=True)
        nodes = versioned_tree(end_of_life_date="2030-01-01")
        subject.stamp(nodes)
        self.assertEqual(nodes[0].extra_fields["name_correction"], "Pending")
        subject.refresh(Writer())  # type: ignore[arg-type]
        (planned,) = self.stream(CORRECTIONS_STREAM)
        self.assertEqual(
            planned["fields"], ["u_entrio_end_of_life_date", "u_entrio_end_of_support_date"]
        )
        subject.start_run()
        held = versioned_tree(
            end_of_life_date="2030-01-01",
            written_entrio_end_of_life_date="2025-06-30",
            written_entrio_end_of_support_date="2023-06-30",
        )
        subject.stamp(held)
        self.assertEqual(held[0].extra_fields["name_correction"], "Written")

    def test_versions_that_cannot_be_read_leave_the_dates_that_were_kept(self) -> None:
        subject = self.learned()
        before = self.stream(VERSIONS_STREAM)
        self.entrio.versions = "not a list"  # type: ignore[assignment]
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.refresh()
        self.assertEqual(self.stream(VERSIONS_STREAM), before)

    def test_with_nothing_asked_no_version_is_read(self) -> None:
        subject = self.build()
        subject.start_run()
        subject.refresh()
        self.assertEqual(self.entrio.calls, [])
        self.assertEqual(self.stream(VERSIONS_STREAM), [])


class TestHostingAndTaxonomy(EnrichmentCase):
    def run_twice(self) -> Tuple[EntrioEnrichment, List[ResourceNode]]:
        subject = self.build(vendors=True, answers="api")
        subject.start_run()
        subject.refresh()
        subject.start_run()
        nodes = tree()
        subject.stamp(nodes)
        return subject, nodes

    def test_a_record_that_is_a_solution_says_how_it_is_hosted_and_classed(self) -> None:
        _, nodes = self.run_twice()
        (solution,) = self.stream(SOLUTIONS_STREAM)
        self.assertEqual(solution["entrio_id"], "E-100")
        self.assertNotIn("never kept", json.dumps(solution))
        jira = nodes[1].extra_fields
        self.assertEqual(
            {key: value for key, value in jira.items() if key.startswith("product_")},
            {
                "product_hosting_model": "Saas",
                "product_cloud_providers": "AWS",
                "product_categories": "Issue Tracking; Project Management",
                "product_taxonomy": "Collaboration > Work Management > Issue Tracking",
            },
        )
        self.assertEqual(jira["vendor_hosting_models"], "Saas")
        self.assertEqual(jira["vendor_taxonomy"], jira["product_taxonomy"])
        self.assertNotIn("product_hosting_model", nodes[0].extra_fields)

    def test_the_vendor_says_how_its_solutions_are_hosted(self) -> None:
        subject, nodes = self.run_twice()
        _, atlassian, _ = subject.vendor_nodes(nodes)
        self.assertEqual(atlassian.extra_fields["vendor_hosting_models"], "Saas")
        self.assertEqual(atlassian.extra_fields["vendor_cloud_providers"], "AWS")
        self.assertNotIn("product_hosting_model", atlassian.extra_fields)

    def test_a_company_that_cannot_be_read_keeps_its_solutions(self) -> None:
        subject, _ = self.run_twice()
        before = self.stream(SOLUTIONS_STREAM)
        self.entrio.companies = "unreadable"  # type: ignore[assignment]
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.refresh()
        self.assertEqual(self.stream(SOLUTIONS_STREAM), before)

    def test_a_run_that_cannot_read_the_names_keeps_what_is_known_of_the_vendors(self) -> None:
        subject, _ = self.run_twice()
        before = (self.stream(PROFILES_STREAM), self.stream(SOLUTIONS_STREAM))
        self.warehouse.error = RuntimeError("warehouse down")
        with self.assertLogs("ardoq_sync.sync.entrio_enrichment", "WARNING"):
            subject.refresh()
        self.assertEqual((self.stream(PROFILES_STREAM), self.stream(SOLUTIONS_STREAM)), before)


class TestAnswerAge(EnrichmentCase):
    def test_an_answer_not_confirmed_in_ninety_days_is_stale_and_corrects_nothing(self) -> None:
        asked = self.build(answers="api")
        asked.start_run()
        asked.refresh()
        quiet = self.build()
        self.now = NOW + dt.timedelta(days=90)
        self.assertEqual(self.stamped(quiet)["servicenow-p1"]["name_match_status"], "Matched")
        self.now = NOW + dt.timedelta(days=91)
        product = self.stamped(quiet)["servicenow-p1"]
        self.assertEqual(product["name_match_status"], "Stale")
        self.assertEqual(product["normalised_vendor_name"], "OpenText")
        self.assertEqual(product["name_correction"], "None")
        self.assertEqual(product["name_answered_on"], "2026-12-20")

    def test_reading_entrio_again_confirms_the_answer(self) -> None:
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        self.now = NOW + dt.timedelta(days=200)
        subject.start_run()
        subject.refresh()
        product = self.stamped(subject)["servicenow-p1"]
        self.assertEqual(product["name_match_status"], "Matched")
        self.assertEqual(product["name_answered_on"], "2026-12-20")

    def test_an_answer_that_changes_is_kept_in_the_history_and_shown_on_the_record(self) -> None:
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        first = self.stream(HISTORY_STREAM)
        self.assertEqual(
            sorted(row["original_product_name"] for row in first), ["", "", "JIRA", "LoadRunner"]
        )
        self.now = NOW + dt.timedelta(days=1)
        subject.start_run()
        subject.refresh()
        self.assertEqual(self.stream(HISTORY_STREAM), first)
        self.entrio.clean_names = [
            {**row, "entrioProductName": "Jira Cloud"}
            if row["originalProductName"] == "JIRA"
            else row
            for row in CLEAN_NAMES
        ]
        self.now = NOW + dt.timedelta(days=2)
        subject.start_run()
        subject.refresh()
        history = self.stream(HISTORY_STREAM)
        self.assertEqual(len(history), len(first) + 1)
        jira = self.stamped(subject)["servicenow-a1"]
        self.assertEqual(jira["normalised_product_name"], "Jira Cloud")
        self.assertEqual(jira["name_answered_on"], "2026-12-22")
        self.assertEqual(
            jira["previous_normalised_product_name"], "Atlassian Jira Software by Atlassian"
        )

    def test_a_run_that_does_not_read_entrio_writes_no_history(self) -> None:
        subject = self.build(transport="file")
        subject.start_run()
        subject.refresh()
        self.assertEqual(self.stream(HISTORY_STREAM), [])

    def test_more_than_one_answer_is_counted_on_the_record(self) -> None:
        self.entrio.clean_names = [
            {**CLEAN_NAMES[0], "entrioProductName": "Another Name"},
            *CLEAN_NAMES,
        ]
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        fields = self.stamped(subject)
        self.assertEqual(fields["servicenow-p1"]["name_match_candidates"], 2)
        self.assertNotIn("name_match_candidates", fields["servicenow-a1"])


class TestAnAnswerTooLargeToRead(EnrichmentCase):
    def setUp(self) -> None:
        super().setUp()
        self.entrio.whole_answer_too_large = True
        self.entrio.loaded = {JIRA_KEY: ("Atlassian", "JIRA")}

    def bodies(self) -> List[Dict[str, Any]]:
        return [
            sent["json"]
            for _, path, sent in self.entrio.calls
            if path == "web_api/cleanNames" and sent.get("json")
        ]

    def test_the_names_handed_over_are_asked_about_by_their_opaque_ids(self) -> None:
        subject = self.build(transport="file", answers="api")
        subject.start_run()
        subject.refresh()
        (body,) = self.bodies()
        self.assertEqual(list(body), ["originalIDs"])
        self.assertEqual(len(body["originalIDs"]), len(VIEW_ROWS))
        self.assertTrue(all(len(key) == 32 for key in body["originalIDs"]))
        fields = self.stamped(subject)
        self.assertEqual(fields["servicenow-a1"]["name_match_status"], "Matched")
        self.assertEqual(fields["servicenow-a2"]["name_match_status"], "No match")

    def test_no_more_than_the_bound_is_asked_about_and_the_rest_keep_what_they_had(self) -> None:
        subject = self.build(transport="file", answers="api")
        with patch.object(enrichment, "MAX_NAMES_ASKED_PER_RUN", 1):
            subject.start_run()
            subject.refresh()
        (body,) = self.bodies()
        self.assertEqual(len(body["originalIDs"]), 1)
        statuses = sorted(row["match_status"] for row in self.stream(ANSWERS_STREAM))
        self.assertEqual(len([status for status in statuses if status == "Sent"]), 4)

    def test_the_names_longest_unconfirmed_are_asked_about_first(self) -> None:
        subject = self.build(transport="file", answers="api")
        with patch.object(enrichment, "MAX_NAMES_ASKED_PER_RUN", 2):
            subject.start_run()
            subject.refresh()
            first = set(self.bodies()[0]["originalIDs"])
            self.now = NOW + dt.timedelta(days=1)
            subject.start_run()
            subject.refresh()
            second = set(self.bodies()[1]["originalIDs"])
        self.assertEqual(first & second, set())

    def test_a_name_that_was_never_handed_over_is_not_asked_about(self) -> None:
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        self.assertEqual(self.bodies(), [])
        statuses = {row["match_status"] for row in self.stream(ANSWERS_STREAM)}
        self.assertEqual(statuses, {"Not sent"})


class TestPendingRuns(EnrichmentCase):
    def test_each_run_a_correction_stays_pending_is_counted(self) -> None:
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        for expected in (1, 2, 3, 4):
            subject.start_run()
            nodes = tree()
            subject.stamp(nodes)
            subject.refresh()
            self.assertEqual(nodes[0].extra_fields["name_correction_runs"], expected)
            self.assertNotIn("name_correction_runs", nodes[2].extra_fields)
        ages = {row["record"]: row["runs"] for row in self.stream(CORRECTION_AGES_STREAM)}
        self.assertEqual(ages, {"servicenow-a1": 4, "servicenow-p1": 4})

    def test_a_correction_servicenow_took_is_counted_no_more(self) -> None:
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        subject.start_run()
        subject.stamp(tree())
        subject.refresh()
        subject.start_run()
        nodes = tree()
        nodes[0].extra_fields.update(
            {
                "written_normalised_vendor_name": "OpenText",
                "written_normalised_product_name": "OpenText Loadrunner by OpenText",
            }
        )
        subject.stamp(nodes)
        subject.refresh()
        self.assertEqual(nodes[0].extra_fields["name_correction"], "Written")
        self.assertNotIn("name_correction_runs", nodes[0].extra_fields)
        ages = {row["record"]: row["runs"] for row in self.stream(CORRECTION_AGES_STREAM)}
        self.assertEqual(ages, {"servicenow-a1": 2})

    def test_a_run_that_did_not_read_servicenow_forgets_no_count(self) -> None:
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        subject.start_run()
        subject.stamp(tree())
        subject.refresh()
        before = self.stream(CORRECTION_AGES_STREAM)
        subject.start_run()
        subject.refresh()
        self.assertEqual(self.stream(CORRECTION_AGES_STREAM), before)

    def test_a_count_that_is_not_one_is_not_believed(self) -> None:
        self.store.save_catalog_stream(
            [
                {"record": "servicenow-p1", "runs": "many"},
                {"record": "servicenow-a1", "runs": True},
                {"record": "", "runs": 4},
            ],
            CORRECTION_AGES_STREAM,
        )
        subject = self.build(answers="api")
        subject.start_run()
        subject.refresh()
        subject.start_run()
        nodes = tree()
        subject.stamp(nodes)
        self.assertEqual(nodes[0].extra_fields["name_correction_runs"], 1)


class TestDiscoveredSoftware(EnrichmentCase):
    def setUp(self) -> None:
        super().setUp()
        self.warehouse.rows.append(["discovery", "Atlassian", "JIRA", "", "", ""])

    def title(self, sam_publisher: str = "") -> ResourceNode:
        fields = {NAME_KIND: KIND_DISCOVERY, SOURCE_VENDOR: "Atlassian", SOURCE_PRODUCT: "JIRA"}
        if sam_publisher:
            fields[SAM_PUBLISHER] = sam_publisher
        return record("discovered-1", "DiscoveredSoftware", **fields)

    def stamped_title(self, sam_publisher: str = "", vendors: bool = False) -> ResourceNode:
        subject = self.build(answers="api", vendors=vendors, write_back=True)
        subject.start_run()
        subject.refresh()
        subject.start_run()
        node = self.title(sam_publisher)
        subject.stamp([node])
        self.subject = subject
        return node

    def test_a_title_is_given_its_names_and_no_correction(self) -> None:
        fields = self.stamped_title().extra_fields
        self.assertEqual(fields["normalised_vendor_name"], "Atlassian")
        self.assertEqual(fields["normalised_product_name"], "Atlassian Jira Software by Atlassian")
        self.assertEqual(fields["name_match_status"], "Matched")
        self.assertNotIn("name_correction", fields)
        self.assertNotIn("vendor_name_comparison", fields)
        self.subject.refresh(Writer())  # type: ignore[arg-type]
        self.assertEqual(self.stream(CORRECTIONS_STREAM), [])

    def test_the_name_software_asset_management_gave_is_compared_with_entrios(self) -> None:
        differs = self.stamped_title("Atlassian Pty; Atlassian Inc").extra_fields
        self.assertEqual(differs["vendor_name_comparison"], "Differ")
        agrees = self.stamped_title("Other; ATLASSIAN").extra_fields
        self.assertEqual(agrees["vendor_name_comparison"], "Agree")

    def test_a_title_is_counted_for_its_vendor_apart_from_the_products(self) -> None:
        node = self.stamped_title(vendors=True)
        _, vendor = self.subject.vendor_nodes([node])
        self.assertEqual(vendor.extra_fields["vendor_discovered_software_count"], 1)
        self.assertEqual(vendor.extra_fields["vendor_product_count"], 0)
        self.assertIn(vendor.id, node.connections)
