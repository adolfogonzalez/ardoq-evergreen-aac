"""ServiceNow AI Control Tower through the connector (ADR 0030): the flag, the three
layers, whole-or-fail paging, governance field normalisation, asset links and the
tier and status a runtime AI CI takes from its assets."""

import unittest
from typing import Any, Dict, List, Mapping, Optional
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox, FakeFlags, FakeResponse
from test_connector_servicenow import INSTANCE, FakeTableApi, field, row, session, table_rows

from ardoq_sync import csdm
from ardoq_sync.architecture import ai_governance as declared_ai
from ardoq_sync.canonical import ai_governance as canonical_ai
from ardoq_sync.connectors import servicenow_ai as ai
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.connectors.servicenow_records import record_node_id
from ardoq_sync.registries import RegistryManager
from ardoq_sync.setting_parsers import ServiceNowTables
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER

LINK_TABLE = "u_ai_asset_ci"
TABLES = ServiceNowTables(
    ci_classes=("cmdb_ci_server", "cmdb_ci_linux_server"), ai_asset_ci=LINK_TABLE
)
ON = FakeFlags(**{FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER: True})

MODEL = row(
    sys_id="m1",
    sys_class_name="cmdb_ai_system_component_product_model",
    name="Aurora",
    model_number="TRMP70001",
    manufacturer=field("v9", "Northwind AI"),
    version="4",
    cpe="cpe:2.3:a:northwind:aurora:4",
    model_family="Aurora",
    context_window="200000",
    parameter_count="70000000000",
    life_cycle_stage=field("s1", "Operational"),
)
SYSTEM_ASSET = row(
    sys_id="d1",
    sys_class_name="alm_ai_system_digital_asset",
    display_name="Claims Assistant",
    model=field("m1", "Aurora"),
    risk_tier=field("high", "High Risk"),
    approval_status=field("not_approved", "Not Approved"),
    u_dog_tag="APM00012",
    regulatory_frameworks="EU AI Act, NIST AI RMF",
    **{"owned_by.email": "Owner@Example.com", "data_steward.email": "Steward@Example.com"},
)
DATASET_ASSET = row(
    sys_id="d2",
    sys_class_name="alm_ai_dataset_digital_asset",
    name="Claims corpus",
    risk_tier="experimental",
    approval_status="Approved",
    ci=field("c1", "web01"),
)
FUNCTION = row(
    sys_id="f1",
    sys_class_name="cmdb_ci_function_ai",
    name="claims-llm",
    object_id="arn:aws:bedrock:eu-west-1:123456789012:agent/AB12CD34EF",
)
APPLICATION = row(
    sys_id="f2",
    sys_class_name="cmdb_ci_appl_ai_application",
    name="claims-agent",
    risk_tier="Low",
    approval_status="Approved",
)


def ai_rows() -> Dict[str, List[Dict[str, Any]]]:
    rows = table_rows()
    rows.update(
        {
            "cmdb_ai_system_component_product_model": [MODEL],
            "alm_ai_system_digital_asset": [SYSTEM_ASSET],
            "alm_ai_dataset_digital_asset": [DATASET_ASSET],
            "cmdb_ci_function_ai": [FUNCTION],
            "cmdb_ci_appl_ai_application": [APPLICATION],
            LINK_TABLE: [
                row(sys_id="l1", asset=field("d1"), ci=field("f1")),
                row(sys_id="l2", asset=field("d2"), ci=field("f1")),
                row(sys_id="l3", asset=field("d1"), ci=field("f2")),
                row(sys_id="l4", asset=field("d1"), ci=field("gone")),
                # Links whose asset end is no AI digital asset, or whose CI end is no CI.
                row(sys_id="l6", asset=field("c1"), ci=field("f1")),
                row(sys_id="l7", asset=field("d1"), ci=field("d2")),
                row(sys_id="l5", asset=field("d1")),
            ],
        }
    )
    return rows


def connector(http: MagicMock, flags: Optional[FakeFlags] = ON) -> ServiceNowConnector:
    return ServiceNowConnector(http, INSTANCE, TABLES, flags=flags)


def nodes(http: MagicMock, flags: Optional[FakeFlags] = ON) -> Dict[str, Any]:
    snow = connector(http, flags)
    return {node.id: node for node in snow.resource_tree_from(snow.fetch_data())}


class TestFlag(ConfigSandbox):
    def test_off_a_ci_of_an_ai_class_is_the_record_it_was_before(self) -> None:
        # A parent class's table returns it whether or not AI Control Tower is read.
        rows = table_rows()
        rows["cmdb_ci_server"] = [*rows["cmdb_ci_server"], APPLICATION]
        tree = nodes(session(FakeTableApi(rows)), None)
        fields = tree[record_node_id("f2")].extra_fields
        self.assertEqual(tree[record_node_id("f2")].resource_type, csdm.AI_APPLICATION_CLASS)
        for name in ("csdm_class", "csdm_domain", ai.HOSTING_TYPE_FIELD, ai.RISK_TIER_FIELD):
            self.assertNotIn(name, fields)

    def test_off_requests_no_ai_table_and_builds_the_same_tree(self) -> None:
        for flags in (None, FakeFlags()):
            with self.subTest(flags=flags):
                api, plain = FakeTableApi(ai_rows()), FakeTableApi(table_rows())
                off = nodes(session(api), flags)
                before = {
                    node.id: node
                    for node in (lambda snow: snow.resource_tree_from(snow.fetch_data()))(
                        ServiceNowConnector(
                            session(plain), INSTANCE, TABLES._replace(ai_asset_ci=None)
                        )
                    )
                }
                self.assertEqual(api.requests, plain.requests)
                self.assertEqual(off, before)
                self.assertFalse(
                    {r["table"] for r in api.requests} & set(ai_rows()) - set(table_rows())
                )

    def test_on_reads_each_layer_once(self) -> None:
        api = FakeTableApi(ai_rows())
        tree = nodes(session(api))
        for sys_id, resource_type in (
            ("m1", csdm.AI_PRODUCT_MODEL_TYPE),
            ("d1", csdm.AI_DIGITAL_ASSET_TYPE),
            ("d2", csdm.AI_DIGITAL_ASSET_TYPE),
            ("f1", csdm.AI_FUNCTION_CLASS),
            ("f2", csdm.AI_APPLICATION_CLASS),
        ):
            self.assertEqual(tree[record_node_id(sys_id)].resource_type, resource_type)
        self.assertEqual(len(tree), len(set(tree)))
        read = [r["table"] for r in api.requests]
        for table in (*TABLES.ai_product_models, *TABLES.ai_digital_assets, LINK_TABLE):
            self.assertIn(table, read)
        # An AI class is asked for its governance fields; an ordinary class is not.
        by_table = {r["table"]: r["sysparm_fields"] for r in api.requests}
        self.assertIn("risk_tier", by_table["cmdb_ci_function_ai"])
        self.assertNotIn("risk_tier", by_table["cmdb_ci_server"])

    def test_a_layer_set_to_nothing_is_not_read(self) -> None:
        api = FakeTableApi(ai_rows())
        tables = TABLES._replace(ai_product_models=(), ai_digital_assets=(), ai_asset_ci=None)
        snow = ServiceNowConnector(session(api), INSTANCE, tables, flags=ON)
        ids = {record["id"] for record in snow.fetch_data()}
        self.assertFalse(ids & {"m1", "d1", "d2"})
        self.assertTrue({"f1", "f2"} <= ids)

    def test_a_ci_in_an_ai_class_and_an_existing_class_is_read_once(self) -> None:
        rows = ai_rows()
        # The parent table returns the AI application too, under its own class.
        rows["cmdb_ci_server"] = [*rows["cmdb_ci_server"], APPLICATION]
        snow = connector(session(FakeTableApi(rows)))
        found = [r for r in snow.fetch_data() if r["id"] == "f2"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["fields"][ai.HOSTING_TYPE_FIELD], ai.SELF_HOSTED)


class TestRecords(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        self.tree = nodes(session(FakeTableApi(ai_rows())))

    def fields(self, sys_id: str) -> Mapping[str, Any]:
        return self.tree[record_node_id(sys_id)].extra_fields

    def test_a_product_model_carries_its_key_vendor_and_family(self) -> None:
        fields = self.fields("m1")
        self.assertEqual(fields["dog_tag_trmp"], "TRMP70001")
        self.assertEqual(fields["vendor"], "Northwind AI")
        self.assertEqual(fields["version"], "4")
        self.assertEqual(fields[ai.MODEL_FAMILY_FIELD], "Aurora")
        self.assertEqual(fields["ai_context_window"], "200000")
        self.assertEqual(fields["ai_parameter_count"], "70000000000")
        self.assertEqual(fields["cpe"], "cpe:2.3:a:northwind:aurora:4")
        self.assertEqual(fields["model_number"], "TRMP70001")
        self.assertEqual(fields["csdm_class"], csdm.AI_PRODUCT_MODEL)
        self.assertEqual(fields["csdm_domain"], csdm.FOUNDATION)
        self.assertEqual(fields["csdm_lifecycle_stage"], "Operational")

    def test_a_digital_asset_carries_its_governance(self) -> None:
        fields = self.fields("d1")
        self.assertEqual(self.tree[record_node_id("d1")].name, "Claims Assistant")
        self.assertEqual(fields[ai.RISK_TIER_FIELD], "HIGH")
        self.assertEqual(fields[ai.APPROVAL_STATUS_FIELD], "UNAPPROVED")
        self.assertEqual(fields[ai.ASSET_KIND_FIELD], "SYSTEM")
        self.assertEqual(fields["owner_email"], "owner@example.com")
        self.assertEqual(fields["ai_steward_email"], "steward@example.com")
        self.assertEqual(fields["ai_regulatory_frameworks"], "EU AI Act, NIST AI RMF")
        self.assertEqual(fields["dog_tag_apm"], "APM00012")
        self.assertEqual(fields["csdm_class"], csdm.AI_DIGITAL_ASSET)
        self.assertEqual(fields["csdm_domain"], csdm.BUILD_AND_INTEGRATION)

    def test_a_tier_outside_the_four_is_not_stamped(self) -> None:
        fields = self.fields("d2")
        self.assertNotIn(ai.RISK_TIER_FIELD, fields)
        # The run says how many it left out.
        with self.assertLogs(ai.logger, "WARNING") as logs:
            connector(session(FakeTableApi(ai_rows()))).fetch_data()
        self.assertIn("1 risk tiers outside the four", logs.output[0])
        self.assertEqual(fields[ai.APPROVAL_STATUS_FIELD], "APPROVED")
        self.assertEqual(fields[ai.ASSET_KIND_FIELD], "DATASET")

    def test_a_runtime_ci_carries_its_hosting_type_and_bindings(self) -> None:
        fields = self.fields("f1")
        self.assertEqual(fields[ai.HOSTING_TYPE_FIELD], ai.EXTERNAL)
        self.assertEqual(fields["csdm_class"], csdm.AI_FUNCTION)
        self.assertEqual(fields["runtime_provider"], "aws")
        self.assertEqual(self.fields("f2")[ai.HOSTING_TYPE_FIELD], ai.SELF_HOSTED)
        self.assertEqual(self.fields("f2")["csdm_domain"], csdm.SERVICE_DELIVERY)

    def test_links_reach_only_records_that_were_read(self) -> None:
        links = self.fields("d1")["cmdb_relationships"]
        self.assertEqual(
            sorted(links),
            sorted(
                [
                    [record_node_id("m1"), ai.INSTANCE_OF],
                    [record_node_id("f1"), ai.DEPLOYED_AS],
                    [record_node_id("f2"), ai.DEPLOYED_AS],
                ]
            ),
        )
        # The dataset's own ci reference and its link row.
        self.assertEqual(
            sorted(self.fields("d2")["cmdb_relationships"]),
            sorted(
                [[record_node_id("c1"), ai.DEPLOYED_AS], [record_node_id("f1"), ai.DEPLOYED_AS]]
            ),
        )
        self.assertIn(record_node_id("f1"), self.tree[record_node_id("d1")].connections)

    def test_a_ci_takes_the_worst_of_its_assets_and_keeps_its_own(self) -> None:
        # f1 has none of its own: HIGH from d1 (d2 has no tier), UNAPPROVED over APPROVED.
        self.assertEqual(self.fields("f1")[ai.RISK_TIER_FIELD], "HIGH")
        self.assertEqual(self.fields("f1")[ai.APPROVAL_STATUS_FIELD], "UNAPPROVED")
        self.assertEqual(self.fields("f2")[ai.RISK_TIER_FIELD], "LOW")
        self.assertEqual(self.fields("f2")[ai.APPROVAL_STATUS_FIELD], "APPROVED")
        # An ordinary CI an asset is deployed as is linked and takes nothing: it is no AI CI.
        self.assertNotIn(ai.APPROVAL_STATUS_FIELD, self.fields("c1"))
        self.assertNotIn(ai.RISK_TIER_FIELD, self.fields("c1"))

    def test_a_subclass_row_of_an_ai_class_is_of_that_class(self) -> None:
        rows = ai_rows()
        rows["cmdb_ci_function_ai"] = [
            *rows["cmdb_ci_function_ai"],
            row(sys_id="f3", sys_class_name="cmdb_ci_function_mcp", name="tools"),
        ]
        tree = nodes(session(FakeTableApi(rows)))
        node = tree[record_node_id("f3")]
        self.assertEqual(node.resource_type, csdm.AI_FUNCTION_CLASS)
        self.assertEqual(node.extra_fields[ai.HOSTING_TYPE_FIELD], ai.EXTERNAL)
        self.assertEqual(node.extra_fields["csdm_class"], csdm.AI_FUNCTION)
        self.assertEqual(node.extra_fields["csdm_domain"], csdm.SERVICE_DELIVERY)
        self.assertEqual(node.extra_fields["sys_class_name"], "cmdb_ci_function_mcp")

    def test_a_subclass_row_a_parent_ci_class_also_returns_is_still_of_the_ai_class(
        self,
    ) -> None:
        custom = row(
            sys_id="f9",
            sys_class_name="cmdb_ci_appl_ai_agent_custom",
            name="custom-agent",
            risk_tier="High",
            approval_status="Rejected",
        )
        rows = ai_rows()
        rows["cmdb_ci_appl"] = [custom]
        rows["cmdb_ci_appl_ai_application"] = [*rows["cmdb_ci_appl_ai_application"], custom]
        tables = TABLES._replace(ci_classes=("cmdb_ci_server", "cmdb_ci_appl"))
        snow = ServiceNowConnector(session(FakeTableApi(rows)), INSTANCE, tables, flags=ON)
        tree = {node.id: node for node in snow.resource_tree_from(snow.fetch_data())}
        node = tree[record_node_id("f9")]
        self.assertEqual(node.resource_type, csdm.AI_APPLICATION_CLASS)
        self.assertEqual(node.extra_fields[ai.HOSTING_TYPE_FIELD], ai.SELF_HOSTED)
        self.assertEqual(node.extra_fields["csdm_class"], csdm.AI_APPLICATION)
        self.assertEqual(node.extra_fields[ai.RISK_TIER_FIELD], "HIGH")
        self.assertEqual(node.extra_fields[ai.APPROVAL_STATUS_FIELD], "REJECTED")

    def test_a_deployment_link_ends_only_at_a_configuration_item(self) -> None:
        rows = ai_rows()
        rows[LINK_TABLE] = [
            row(sys_id="l1", asset=field("d1"), ci=field("p1")),
            row(sys_id="l2", asset=field("d1"), ci=field("a1")),
            row(sys_id="l3", asset=field("d1"), ci=field("f2")),
        ]
        tree = nodes(session(FakeTableApi(rows)))
        self.assertEqual(
            sorted(tree[record_node_id("d1")].extra_fields["cmdb_relationships"]),
            sorted(
                [[record_node_id("m1"), ai.INSTANCE_OF], [record_node_id("f2"), ai.DEPLOYED_AS]]
            ),
        )

    def test_a_record_a_parent_table_also_returns_is_kept_once_as_the_ai_record(self) -> None:
        rows = ai_rows()
        # The Technology Product table is a parent of the AI product model's.
        rows[TABLES.tech_products] = [*rows.get(TABLES.tech_products, []), MODEL]
        snow = connector(session(FakeTableApi(rows)))
        data = snow.fetch_data()
        found = [r for r in data if r["id"] == "m1"]
        self.assertEqual([r["kind"] for r in found], [ai.AI_PRODUCT_MODELS])
        tree = snow.resource_tree_from(data)
        self.assertEqual(len(tree), len({node.id for node in tree}))

    def test_an_ai_table_does_not_download_another_s_rows(self) -> None:
        api = FakeTableApi(ai_rows())
        connector(session(api)).fetch_data()
        for layer in (TABLES.ai_product_models, TABLES.ai_digital_assets):
            for table in layer:
                query = next(r for r in api.requests if r["table"] == table)["sysparm_query"]
                others = ",".join(other for other in layer if other != table)
                self.assertIn(f"sys_class_nameNOT IN{others}", query)

    def test_the_ai_tables_are_read_before_the_ci_classes(self) -> None:
        # A table the instance does not have fails the source before the CMDB is read.
        api = FakeTableApi(ai_rows())
        connector(session(api)).fetch_data()
        read = [r["table"] for r in api.requests]
        self.assertLess(read.index(TABLES.ai_digital_assets[-1]), read.index("cmdb_ci_server"))

    def test_the_link_table_s_other_column_names_are_read(self) -> None:
        rows = ai_rows()
        rows[LINK_TABLE] = [row(sys_id="l1", alm_asset=field("d1"), cmdb_ci=field("f2"))]
        tree = nodes(session(FakeTableApi(rows)))
        self.assertIn(
            [record_node_id("f2"), ai.DEPLOYED_AS],
            tree[record_node_id("d1")].extra_fields["cmdb_relationships"],
        )

    def test_a_model_with_no_key_keeps_its_model_number(self) -> None:
        rows = ai_rows()
        rows["cmdb_ai_system_component_product_model"] = [
            row(
                sys_id="m2",
                sys_class_name="cmdb_ai_system_component_product_model",
                name="Borealis",
                model_number="BOR-9",
            )
        ]
        fields = nodes(session(FakeTableApi(rows)))[record_node_id("m2")].extra_fields
        self.assertEqual(fields["model_number"], "BOR-9")
        self.assertNotIn("dog_tag_trmp", fields)


class TestWholeRead(ConfigSandbox):
    def failing(self, table: str, response: Any) -> MagicMock:
        api = FakeTableApi(ai_rows())

        def get(url: str, params: Mapping[str, str], **kwargs: Any) -> Any:
            if url.rsplit("/", 1)[1] == table:
                return response(params) if callable(response) else response
            return api.get(url, params, **kwargs)

        http = session(api)
        http.get.side_effect = get
        return http

    def test_a_page_that_is_not_whole_fails_the_source(self) -> None:
        asset = "alm_ai_system_digital_asset"
        cases = {
            "status": FakeResponse(status_code=500, payload={}),
            "no such table": FakeResponse(status_code=404, payload={}),
            "bad request": FakeResponse(status_code=400, payload={}),
            "redirect": FakeResponse(status_code=302, payload={}),
            "not a list": FakeResponse(payload={"result": {"sys_id": "x"}}),
            "not objects": FakeResponse(payload={"result": ["x"]}),
            "no sys_id": FakeResponse(payload={"result": [row(name="x")]}),
            "unsafe sys_id": FakeResponse(payload={"result": [row(sys_id="a b")]}),
            "does not advance": FakeResponse(payload={"result": [row(sys_id="d1")]}),
        }
        for table in (
            asset,
            "cmdb_ai_system_component_product_model",
            "cmdb_ci_function_ai",
            LINK_TABLE,
        ):
            for name, response in cases.items():
                with self.subTest(table=table, case=name):
                    snow = connector(self.failing(table, response))
                    with self.assertRaises(APIError) as caught:
                        snow.fetch_data()
                    self.assertIn(table, str(caught.exception))

    def test_a_redirect_is_never_followed(self) -> None:
        api = FakeTableApi(ai_rows())
        connector(session(api)).fetch_data()
        self.assertTrue(all(r["allow_redirects"] is False for r in api.requests))

    def test_a_table_over_the_page_limit_fails(self) -> None:
        rows = ai_rows()
        rows["alm_ai_model_digital_asset"] = [
            {**DATASET_ASSET, "sys_id": field(f"z{n}")} for n in range(3)
        ]
        snow = connector(session(FakeTableApi(rows)))
        snow.PAGE_SIZE, snow.MAX_PAGES = 1, 2  # type: ignore[misc]
        with self.assertRaises(APIError) as caught:
            snow.fetch_data()
        self.assertIn("more than 2 pages", str(caught.exception))


class TestNormalisation(unittest.TestCase):
    def test_tiers(self) -> None:
        for text, tier in (
            ("High", "HIGH"),
            ("high risk", "HIGH"),
            ("Unacceptable", "UNACCEPTABLE"),
            ("prohibited", "UNACCEPTABLE"),
            ("Limited", "MEDIUM"),
            ("minimal", "LOW"),
            ("medium", "MEDIUM"),
            ("Critical", None),
            ("", None),
            (None, None),
        ):
            with self.subTest(text=text):
                self.assertEqual(ai.risk_tier(text), tier)

    def test_statuses(self) -> None:
        for text, status in (
            ("Approved", "APPROVED"),
            ("Not Yet Requested", "UNAPPROVED"),
            ("not-approved", "UNAPPROVED"),
            ("Requested", "PENDING"),
            ("In review", "IN_REVIEW"),
            ("Rejected", "REJECTED"),
            ("Denied", "REJECTED"),
            ("declined", "REJECTED"),
            ("Revoked", "REJECTED"),
            ("Cancelled", "UNAPPROVED"),
            ("Canceled", "UNAPPROVED"),
            ("Withdrawn", "UNAPPROVED"),
            ("Phase 2 review", "PHASE_2_REVIEW"),
            ("???", None),
            (None, None),
        ):
            with self.subTest(text=text):
                self.assertEqual(ai.approval_status(text), status)
        self.assertLessEqual(len(ai.approval_status("word " * 50) or ""), ai.MAX_STATUS_LENGTH)

    def test_the_least_favourable_status_and_most_severe_tier_win(self) -> None:
        def asset(sys_id: str, tier: str, status: str) -> Dict[str, Any]:
            return {
                "id": sys_id,
                "kind": ai.AI_DIGITAL_ASSETS,
                "fields": {ai.RISK_TIER_FIELD: tier, ai.APPROVAL_STATUS_FIELD: status},
            }

        ci: Dict[str, Any] = {"id": "c", "kind": "ci", "fields": {}}
        plain: Dict[str, Any] = {"id": "p", "kind": "ci", "fields": {}}
        inventory = ai.AiInventory(
            ai_ci_ids={"c"},
            unknown_tiers=2,
            links=[
                ("b", "p", ai.DEPLOYED_AS),
                ("c", "p", ai.DEPLOYED_AS),
                ("a", "b", ai.DEPLOYED_AS),
                ("a", "a", ai.DEPLOYED_AS),
                ("a", "c", ai.DEPLOYED_AS),
                ("b", "c", ai.DEPLOYED_AS),
                ("e", "c", ai.DEPLOYED_AS),
                ("a", "c", ai.DEPLOYED_AS),
                ("a", "c", ai.INSTANCE_OF),
            ],
        )
        records = [
            asset("a", "LOW", "APPROVED"),
            asset("b", "UNACCEPTABLE", "IN_REVIEW"),
            asset("e", "MEDIUM", "PENDING"),
            ci,
            plain,
        ]
        with self.assertLogs(ai.logger, "INFO") as logs:
            kept = ai.link_ai_records(inventory, records)
        # The repeated link is kept once. A product-model link to a CI, a link from a
        # CI, a link to an asset and a link to itself are no links.
        self.assertEqual(
            sorted(kept),
            [
                ("a", "c", ai.DEPLOYED_AS),
                ("b", "c", ai.DEPLOYED_AS),
                ("b", "p", ai.DEPLOYED_AS),
                ("e", "c", ai.DEPLOYED_AS),
            ],
        )
        self.assertEqual(ci["fields"][ai.RISK_TIER_FIELD], "UNACCEPTABLE")
        # A status outside the known ones is less favourable than PENDING.
        self.assertEqual(ci["fields"][ai.APPROVAL_STATUS_FIELD], "IN_REVIEW")
        # Only an AI CI takes its assets' tier and status.
        self.assertEqual(plain["fields"], {})
        self.assertIn("4 links skipped", logs.output[0])
        warning = next(line for line in logs.output if line.startswith("WARNING"))
        self.assertIn("2 risk tiers outside the four", warning)

    def test_a_rejection_by_another_name_outranks_pending(self) -> None:
        ci: Dict[str, Any] = {"id": "c", "kind": "ci", "fields": {}}
        records = [
            {
                "id": "a",
                "kind": ai.AI_DIGITAL_ASSETS,
                "fields": {ai.APPROVAL_STATUS_FIELD: ai.approval_status("Denied")},
            },
            {
                "id": "b",
                "kind": ai.AI_DIGITAL_ASSETS,
                "fields": {ai.APPROVAL_STATUS_FIELD: "PENDING"},
            },
            ci,
        ]
        inventory = ai.AiInventory(
            ai_ci_ids={"c"}, links=[("a", "c", ai.DEPLOYED_AS), ("b", "c", ai.DEPLOYED_AS)]
        )
        ai.link_ai_records(inventory, records)
        self.assertEqual(ci["fields"][ai.APPROVAL_STATUS_FIELD], "REJECTED")

    def test_an_asset_kind_comes_from_its_class_or_table(self) -> None:
        self.assertEqual(
            ai.asset_kind(row(sys_class_name="alm_ai_prompt_digital_asset"), "alm_asset"),
            "PROMPT",
        )
        self.assertEqual(ai.asset_kind(row(sys_id="x"), "alm_ai_model_digital_asset"), "MODEL")
        self.assertIsNone(ai.asset_kind(row(sys_id="x"), "u_assets"))


class TestVocabulary(unittest.TestCase):
    def test_every_module_holds_the_same_tiers_statuses_and_field_names(self) -> None:
        # The connector, the declaration and the canonical model each hold the
        # vocabulary for their own layer; the quarantine rule needs them to agree.
        self.assertEqual(ai.RISK_TIERS, canonical_ai.AI_RISK_TIERS)
        self.assertEqual(ai.RISK_TIERS, tuple(t.upper() for t in declared_ai.RISK_TIERS))
        self.assertEqual(
            {s.upper() for s in declared_ai.APPROVAL_STATUSES},
            {ai.APPROVED, ai.PENDING, ai.REJECTED, ai.UNAPPROVED},
        )
        self.assertEqual(canonical_ai.UNAPPROVED_STATUSES, (ai.REJECTED, ai.UNAPPROVED))
        self.assertEqual(ai.EXTERNAL, canonical_ai.EXTERNAL)
        self.assertEqual(ai.EXTERNAL, declared_ai.EXTERNAL_HOSTING)
        for connector_name, declared_name, canonical_name in (
            (ai.RISK_TIER_FIELD, declared_ai.RISK_TIER_FIELD, canonical_ai.AI_RISK_TIER),
            (
                ai.APPROVAL_STATUS_FIELD,
                declared_ai.APPROVAL_STATUS_FIELD,
                canonical_ai.AI_APPROVAL_STATUS,
            ),
            (ai.MODEL_FAMILY_FIELD, declared_ai.MODEL_FAMILY_FIELD, canonical_ai.AI_MODEL_FAMILY),
            (ai.HOSTING_TYPE_FIELD, declared_ai.HOSTING_TYPE_FIELD, canonical_ai.AI_HOSTING_TYPE),
        ):
            self.assertEqual(connector_name, declared_name)
            self.assertEqual(connector_name, canonical_name)

    def test_the_default_tables_are_the_ones_the_connector_knows(self) -> None:
        defaults = ServiceNowTables()
        self.assertEqual(set(defaults.ai_ci_classes), set(ai.HOSTING_BY_CLASS))
        for table in defaults.ai_digital_assets:
            self.assertIsNotNone(ai.asset_kind(row(sys_id="x"), table), table)

    def test_the_ai_classes_have_domains_and_registry_defaults(self) -> None:
        self.assertEqual(
            {name: csdm.csdm_domain(name) for name in csdm.AI_CSDM_CLASSES},
            {
                csdm.AI_PRODUCT_MODEL: csdm.FOUNDATION,
                csdm.AI_DIGITAL_ASSET: csdm.BUILD_AND_INTEGRATION,
                csdm.AI_FUNCTION: csdm.SERVICE_DELIVERY,
                csdm.AI_APPLICATION: csdm.SERVICE_DELIVERY,
            },
        )
        types = RegistryManager.DEFAULT_TYPE_REGISTRY
        self.assertEqual(types["ServiceNow_AIProductModel_2"], "AI Product Model")
        self.assertEqual(types["ServiceNow_AIDigitalAsset_2"], "AI Digital Asset")
        self.assertEqual(types["ServiceNow_cmdb_ci_function_ai_2"], "AI Function")
        self.assertEqual(types["ServiceNow_cmdb_ci_appl_ai_application_2"], "AI Application")
        attributes = RegistryManager.DEFAULT_ATTRIBUTE_REGISTRY
        for name in (
            ai.RISK_TIER_FIELD,
            ai.APPROVAL_STATUS_FIELD,
            ai.MODEL_FAMILY_FIELD,
            ai.HOSTING_TYPE_FIELD,
            ai.ASSET_KIND_FIELD,
            "ai_system_id",
        ):
            self.assertIn(name, attributes)
        # A registry value is a type or field name, never a workspace identifier.
        self.assertTrue(
            all(not value.isdigit() for value in (*types.values(), *attributes.values()))
        )


if __name__ == "__main__":
    unittest.main()
