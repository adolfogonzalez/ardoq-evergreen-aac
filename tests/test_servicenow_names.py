"""What ServiceNow says of an application's and a product's names, and the write
of a corrected name to an import set staging table (ADR 0059)."""

from typing import Any, Dict, List, Mapping, Tuple
from unittest.mock import MagicMock, patch

import requests
from _testsupport import FakeFlags, FakeResponse
from test_connector_servicenow import (
    APP,
    INSTANCE,
    PRODUCT,
    FakeTableApi,
    ServiceNowCase,
    connector,
    field,
    row,
    session,
    table_rows,
)
from test_connector_servicenow_sam import sam_rows

from ardoq_sync.connectors import servicenow_names as names
from ardoq_sync.entrio.names import (
    APPLICATION_SOURCING,
    DISCOVERY_MODELS,
    DISCOVERY_VERSIONS,
    IN_HOUSE,
    KIND_DISCOVERY,
    NAME_KIND,
    NOT_REPORTED,
    SAM_NORMALISATION,
    SAM_NORMALISED,
    SAM_NOT_NORMALISED,
    SAM_PARTLY,
    SAM_PRODUCT,
    SAM_PUBLISHER,
    SOURCE_PRODUCT,
    SOURCE_VENDOR,
    SOURCE_VERSION,
)
from ardoq_sync.utils.exceptions import APIError, ConfigurationError, IntegrationError
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_SERVICENOW_NAME_WRITE_BACK,
    FF_FEATURE_SERVICENOW_SAM,
)
from ardoq_sync.utils.security import PostRetry, create_session_with_retries

NAMES_ON = FakeFlags(**{FF_FEATURE_ENTRIO_NAME_NORMALISATION: True})
WRITE_BACK_ON = FakeFlags(
    **{FF_FEATURE_ENTRIO_NAME_NORMALISATION: True, FF_FEATURE_SERVICENOW_NAME_WRITE_BACK: True}
)
HOMEGROWN = {
    **APP,
    "application_type": field("homegrown", "Homegrown"),
    "u_normalised_vendor_name": field("OpenText"),
}
BOUGHT = {
    **APP,
    "sys_id": field("a2"),
    "name": field("JIRA"),
    "application_type": field("cots", "COTS"),
    "manufacturer": field("m1", "Atlassian"),
}
UNSTATED = {**APP, "sys_id": field("a3"), "name": field("Ledger")}


def api_with_names() -> FakeTableApi:
    tables = table_rows()
    tables["cmdb_ci_business_app"] = [HOMEGROWN, BOUGHT, UNSTATED]
    tables["sn_tech_product"] = [{**PRODUCT, "u_entrio_id": field("E-100")}]
    return FakeTableApi(tables)


def asked_fields(api: FakeTableApi, table: str) -> List[str]:
    return next(r for r in api.requests if r["table"] == table)["sysparm_fields"].split(",")


class TestReading(ServiceNowCase):
    def records(self, flags: Any, api: FakeTableApi) -> Dict[str, Mapping[str, Any]]:
        snow = connector(session(api), flags=flags)
        return {record["id"]: record["fields"] for record in snow.fetch_data()}

    def test_with_the_flag_off_no_request_and_no_record_differs(self) -> None:
        api = api_with_names()
        fields = self.records(FakeFlags(), api)
        asked = asked_fields(api, "cmdb_ci_business_app")
        self.assertNotIn(names.SOURCING_FIELD, asked)
        self.assertNotIn("manufacturer", asked)
        for record in fields.values():
            self.assertNotIn(NAME_KIND, record)
            self.assertNotIn(APPLICATION_SOURCING, record)

    def test_a_homegrown_application_is_in_house_and_named_by_its_name(self) -> None:
        fields = self.records(NAMES_ON, api_with_names())
        self.assertEqual(
            {key: fields["a1"][key] for key in (NAME_KIND, SOURCE_PRODUCT, APPLICATION_SOURCING)},
            {NAME_KIND: "application", SOURCE_PRODUCT: "Orders", APPLICATION_SOURCING: IN_HOUSE},
        )
        self.assertNotIn(SOURCE_VENDOR, fields["a1"])

    def test_a_bought_application_keeps_the_instance_s_label_and_its_maker(self) -> None:
        fields = self.records(NAMES_ON, api_with_names())
        self.assertEqual(fields["a2"][APPLICATION_SOURCING], "COTS")
        self.assertEqual(fields["a2"][SOURCE_VENDOR], "Atlassian")
        self.assertEqual(fields["a3"][APPLICATION_SOURCING], NOT_REPORTED)

    def test_a_product_is_named_by_its_vendor_name_and_version(self) -> None:
        fields = self.records(NAMES_ON, api_with_names())
        self.assertEqual(
            {key: fields["p1"][key] for key in (NAME_KIND, SOURCE_VENDOR, SOURCE_PRODUCT)},
            {
                NAME_KIND: "product",
                SOURCE_VENDOR: "PostgreSQL Global",
                SOURCE_PRODUCT: "PostgreSQL",
            },
        )
        self.assertEqual(fields["p1"][SOURCE_VERSION], "16")

    def test_the_dedicated_fields_are_read_only_with_the_write_back_on(self) -> None:
        api = api_with_names()
        fields = self.records(NAMES_ON, api)
        self.assertNotIn("u_normalised_vendor_name", asked_fields(api, "cmdb_ci_business_app"))
        self.assertNotIn("written_normalised_vendor_name", fields["a1"])
        api = api_with_names()
        fields = self.records(WRITE_BACK_ON, api)
        self.assertIn("u_normalised_vendor_name", asked_fields(api, "cmdb_ci_business_app"))
        self.assertIn("u_entrio_id", asked_fields(api, "sn_tech_product"))
        self.assertEqual(fields["a1"]["written_normalised_vendor_name"], "OpenText")
        self.assertEqual(fields["p1"]["written_entrio_id"], "E-100")

    def test_only_a_record_read_from_its_table_says_which_table_that_is(self) -> None:
        self.assertNotIn(names.WRITTEN_TABLE, self.records(NAMES_ON, api_with_names())["a1"])
        flags = FakeFlags(
            **{
                FF_FEATURE_ENTRIO_NAME_NORMALISATION: True,
                FF_FEATURE_SERVICENOW_NAME_WRITE_BACK: True,
                FF_FEATURE_SERVICENOW_SAM: True,
            }
        )
        snow = connector(session(FakeTableApi(sam_rows())), flags=flags)
        records = snow.fetch_data()
        marks = {
            (record["kind"], record["fields"].get(names.WRITTEN_TABLE))
            for record in records
            if record["fields"].get(NAME_KIND) in ("application", "product")
        }
        self.assertEqual(
            marks,
            {
                ("business_app", "cmdb_ci_business_app"),
                ("tech_product", "sn_tech_product"),
                # Added from a software model: its sys_id is the model's.
                ("tech_product", None),
            },
        )

    def test_the_names_reach_the_tree(self) -> None:
        snow = connector(session(api_with_names()), flags=NAMES_ON)
        nodes = {node.name: node for node in snow.resource_tree_from(snow.fetch_data())}
        self.assertEqual(nodes["Orders"].extra_fields[APPLICATION_SOURCING], IN_HOUSE)


DISCOVERY_TABLE = "cmdb_sam_sw_discovery_model"
NAMES_AND_SAM = FakeFlags(
    **{FF_FEATURE_ENTRIO_NAME_NORMALISATION: True, FF_FEATURE_SERVICENOW_SAM: True}
)
DISCOVERY_MODELS_READ = [
    row(sys_id="d1", publisher="MICRO FOCUS LLC", display_name="LoadRunner", version="12.6"),
    row(
        sys_id="d2",
        publisher="micro focus llc",
        display_name="LoadRunner",
        version="12.7",
        status="missed",
    ),
    row(
        sys_id="d3",
        publisher="Atlassian",
        display_name="Jira",
        version="9",
        status="normalized",
        norm_publisher=field("c1", "Atlassian Pty"),
        norm_product=field("sp1", "Jira Software"),
    ),
    row(sys_id="d4", publisher="Atlassian", display_name="Jira", version="9", status="new"),
    row(
        sys_id="d5",
        publisher="Oracle",
        display_name="Java SE",
        status="Manually Normalized",
        norm_publisher=field("c2", "Oracle"),
    ),
    row(sys_id="d6", publisher="", display_name="", status="new"),
]


def api_with_discovery(models: Any = None) -> FakeTableApi:
    tables = sam_rows()
    tables[DISCOVERY_TABLE] = DISCOVERY_MODELS_READ if models is None else models
    return FakeTableApi(tables)


class RefusingDiscovery(FakeTableApi):
    """An instance whose account may not read the discovery models."""

    def get(self, url: str, params: Mapping[str, str], **kwargs: Any) -> FakeResponse:
        if url.endswith(f"/{DISCOVERY_TABLE}"):
            return FakeResponse(status_code=403, raise_for_status=requests.HTTPError("403"))
        return super().get(url, params, **kwargs)


class TestDiscoveredSoftware(ServiceNowCase):
    def records(self, flags: Any, api: FakeTableApi) -> Dict[str, Dict[str, Any]]:
        snow = connector(session(api), flags=flags)
        return {record["id"]: record for record in snow.fetch_data()}

    def titles(self, records: Mapping[str, Mapping[str, Any]]) -> List[Mapping[str, Any]]:
        return [r for r in records.values() if r["kind"] == names.DISCOVERED_SOFTWARE]

    def test_it_is_read_only_with_the_names_and_software_asset_management_on(self) -> None:
        for flags in (FakeFlags(), NAMES_ON, FakeFlags(**{FF_FEATURE_SERVICENOW_SAM: True})):
            api = api_with_discovery()
            records = self.records(flags, api)
            self.assertEqual(self.titles(records), [])
            self.assertNotIn(DISCOVERY_TABLE, [request["table"] for request in api.requests])

    def test_the_models_of_one_publisher_and_product_are_one_title(self) -> None:
        api = api_with_discovery()
        titles = self.titles(self.records(NAMES_AND_SAM, api))
        self.assertEqual(
            [(t["name"], t["type"]) for t in titles],
            [
                ("Jira", "DiscoveredSoftware"),
                ("LoadRunner", "DiscoveredSoftware"),
                ("Java SE", "DiscoveredSoftware"),
            ],
        )
        jira, loadrunner, java = (t["fields"] for t in titles)
        self.assertEqual(
            loadrunner,
            {
                NAME_KIND: KIND_DISCOVERY,
                SOURCE_VENDOR: "MICRO FOCUS LLC",
                SOURCE_PRODUCT: "LoadRunner",
                "vendor": "MICRO FOCUS LLC",
                DISCOVERY_MODELS: 2,
                DISCOVERY_VERSIONS: 2,
                SAM_NORMALISATION: SAM_NOT_NORMALISED,
            },
        )
        self.assertEqual(
            (jira[DISCOVERY_MODELS], jira[DISCOVERY_VERSIONS], jira[SAM_NORMALISATION]),
            (2, 1, SAM_PARTLY),
        )
        self.assertEqual(
            (jira[SAM_PUBLISHER], jira[SAM_PRODUCT]), ("Atlassian Pty", "Jira Software")
        )
        self.assertEqual(java[SAM_NORMALISATION], SAM_NORMALISED)
        self.assertTrue(all(t["id"].startswith(names.DISCOVERED_ID_PREFIX) for t in titles))
        asked = asked_fields(api, DISCOVERY_TABLE)
        self.assertEqual(
            sorted(asked),
            [
                "display_name",
                "norm_product",
                "norm_publisher",
                "publisher",
                "status",
                "sys_id",
                "version",
            ],
        )

    def test_a_title_is_a_record_of_the_tree_under_a_group_of_its_own(self) -> None:
        snow = connector(session(api_with_discovery()), flags=NAMES_AND_SAM)
        nodes = snow.resource_tree_from(snow.fetch_data())
        (title,) = [node for node in nodes if node.name == "LoadRunner"]
        self.assertEqual(title.resource_type, "DiscoveredSoftware")
        self.assertEqual(title.parent_id, "servicenow-group-discoveredsoftware")
        self.assertEqual(title.extra_fields[NAME_KIND], KIND_DISCOVERY)

    def test_the_titles_nothing_has_named_are_kept_first_within_the_bounds(self) -> None:
        with patch.object(names, "MAX_DISCOVERED_TITLES", 2):
            with self.assertLogs("ardoq_sync.connectors.servicenow_names", "WARNING") as logs:
                titles = self.titles(self.records(NAMES_AND_SAM, api_with_discovery()))
        self.assertEqual([t["name"] for t in titles], ["Jira", "LoadRunner"])
        self.assertIn("3 discovered software titles; 2 are kept", logs.output[0])
        with patch.object(names, "MAX_DISCOVERY_MODELS", 2):
            with self.assertLogs("ardoq_sync.connectors.servicenow_names", "WARNING"):
                titles = self.titles(self.records(NAMES_AND_SAM, api_with_discovery()))
        self.assertEqual([t["name"] for t in titles], ["LoadRunner"])

    def test_a_table_that_cannot_be_read_gives_no_title_and_fails_nothing(self) -> None:
        tables = sam_rows()
        with self.assertLogs("ardoq_sync.connectors.servicenow_names", "WARNING") as logs:
            records = self.records(NAMES_AND_SAM, RefusingDiscovery(tables))
        self.assertEqual(self.titles(records), [])
        self.assertIn("a1", records)
        self.assertIn("not reported in this run", logs.output[0])

    def test_an_instance_without_a_discovery_model_gives_no_title(self) -> None:
        self.assertEqual(self.titles(self.records(NAMES_AND_SAM, api_with_discovery([]))), [])

    def test_a_product_software_asset_management_added_has_its_names_too(self) -> None:
        records = self.records(NAMES_AND_SAM, api_with_discovery([]))
        fields = records["sm2"]["fields"]
        self.assertEqual(
            {
                key: fields[key]
                for key in (NAME_KIND, SOURCE_VENDOR, SOURCE_PRODUCT, SOURCE_VERSION)
            },
            {
                NAME_KIND: "product",
                SOURCE_VENDOR: "Acme",
                SOURCE_PRODUCT: "Widget Server",
                SOURCE_VERSION: "9",
            },
        )

    def test_a_file_without_the_discovery_columns_is_refused(self) -> None:
        for text in (
            "{}",
            '{"discoveryModels": {"table": "t"}}',
            '{"discoveryModels": {"table": "t", "publisher": "p", "product": "d", '
            '"version": "v", "status": "s", "normalisedPublisher": "np", '
            '"normalisedProduct": "npr", "normalisedStatuses": "normalized"}}',
        ):
            with self.subTest(text=text):
                held = MagicMock()
                held.joinpath.return_value.read_text.return_value = text
                with patch("importlib.resources.files", return_value=held):
                    with self.assertRaises(ConfigurationError):
                        names.load_discovery_columns()


class TestFieldsFile(ServiceNowCase):
    def test_the_shipped_file_names_a_field_for_each_value(self) -> None:
        fields = names.load_name_fields()
        self.assertEqual(
            sorted(fields.dedicated),
            [
                "entrio_end_of_life_date",
                "entrio_end_of_support_date",
                "entrio_id",
                "name_match_status",
                "normalised_product_name",
                "normalised_vendor_name",
            ],
        )
        self.assertTrue(all(column.startswith("u_") for column in fields.dedicated.values()))
        self.assertEqual(
            (fields.table_column, fields.record_column), ("u_target_table", "u_target_sys_id")
        )

    def test_a_file_of_another_shape_is_refused(self) -> None:
        for text in (
            "[]",
            '{"dedicatedFields": {}}',
            '{"dedicatedFields": {"a": "A B"}, "stagingColumns": {}}',
        ):
            with self.subTest(text=text):
                held = MagicMock()
                held.joinpath.return_value.read_text.return_value = text
                with patch("importlib.resources.files", return_value=held):
                    with self.assertRaises(ConfigurationError):
                        names.load_name_fields()


class TestWriting(ServiceNowCase):
    def send(self, answer: object, **values: str) -> MagicMock:
        http, writes = session(), MagicMock(spec=requests.Session)
        http.auth = None
        http.headers = {"Authorization": "Bearer of-the-read-session"}
        if isinstance(answer, Exception):
            writes.post.side_effect = answer
        else:
            writes.post.return_value = answer
        connector(http, write_session=writes).send_name_correction(
            "u_name_corrections", "cmdb_ci_business_app", "a1", values
        )
        http.post.assert_not_called()
        return writes

    def test_a_row_is_posted_to_the_staging_table_and_no_other(self) -> None:
        http = self.send(
            FakeResponse(payload={"result": [{"status": "updated"}]}),
            normalised_vendor_name="OpenText",
            entrio_id="E-7",
        )
        (call,) = http.post.call_args_list
        self.assertEqual(call.args[0], f"{INSTANCE}/api/now/import/u_name_corrections")
        self.assertEqual(
            call.kwargs["json"],
            {
                "u_target_table": "cmdb_ci_business_app",
                "u_target_sys_id": "a1",
                "u_normalised_vendor_name": "OpenText",
                "u_entrio_id": "E-7",
            },
        )
        self.assertIs(call.kwargs["allow_redirects"], False)
        self.assertTrue(call.kwargs["timeout"])
        self.assertEqual(call.kwargs["headers"]["Authorization"], "Bearer of-the-read-session")

    def test_the_row_goes_on_a_session_that_never_sends_a_post_again(self) -> None:
        # The read session retries a POST, for its token; a second copy of this
        # one would be a second row of the import set.
        http = session()
        http.auth = ("reader", "of-the-test")
        built = MagicMock(spec=requests.Session)
        built.post.return_value = FakeResponse(payload={"result": [{"status": "updated"}]})
        snow = connector(http)
        with patch(
            "ardoq_sync.connectors.servicenow.create_session_with_retries", return_value=built
        ) as create:
            snow.send_name_correction("u_names", "cmdb_ci_business_app", "a1", {})
            snow.send_name_correction("u_names", "cmdb_ci_business_app", "a2", {})
        create.assert_called_once_with(post_retry=PostRetry.NEVER)
        self.assertEqual(built.post.call_count, 2)
        self.assertEqual(built.post.call_args.kwargs["auth"], ("reader", "of-the-test"))
        http.post.assert_not_called()
        snow.close()
        built.close.assert_called_once_with()

    def test_a_session_that_never_retries_a_post_allows_none(self) -> None:
        adapter = create_session_with_retries(post_retry=PostRetry.NEVER).get_adapter(INSTANCE)
        self.assertNotIn("POST", adapter.max_retries.allowed_methods)  # type: ignore[attr-defined]

    def test_only_a_row_servicenow_updated_is_taken(self) -> None:
        for status in ("updated", " Updated "):
            with self.subTest(status=status):
                self.send(FakeResponse(payload={"result": [{"status": status}]}))
        other: Tuple[object, ...] = ("ignored", "skipped", "error", "", None, 7)
        for given in other:
            with self.subTest(status=given):
                with self.assertRaises(names.CorrectionRefused) as raised:
                    self.send(FakeResponse(payload={"result": [{"status": given}]}))
                if given in ("ignored", "skipped", "error"):
                    self.assertIn(f"'{given}'", str(raised.exception))

    def test_a_row_the_transform_made_a_new_record_from_is_refused_and_says_so(self) -> None:
        # The transform must only update the record a row names.
        for status in ("inserted", " Inserted "):
            with self.subTest(status=status):
                with self.assertRaises(names.CorrectionRefused) as raised:
                    self.send(FakeResponse(payload={"result": [{"status": status}]}))
                self.assertIn("made a new record", str(raised.exception))
                self.assertNotIn("did not apply", str(raised.exception))
                self.assertLessEqual(len(str(raised.exception)), 200)

    def test_every_row_of_the_answer_is_read(self) -> None:
        def answer(*statuses: object) -> FakeResponse:
            return FakeResponse(payload={"result": [{"status": status} for status in statuses]})

        self.send(answer("updated", "updated"))
        with self.assertRaises(names.CorrectionRefused) as raised:
            self.send(answer("updated", "ignored"))
        self.assertIn("'ignored'", str(raised.exception))
        # A new record is reported before any other row, wherever it stands.
        with self.assertRaises(names.CorrectionRefused) as raised:
            self.send(answer("updated", "error", "inserted"))
        self.assertIn("made a new record", str(raised.exception))
        with self.assertRaises(names.CorrectionRefused):
            self.send(answer("updated", None))
        with self.assertRaises(names.CorrectionRefused):
            self.send(FakeResponse(payload={"result": [{"status": "updated"}, "text"]}))

    def test_a_status_that_is_not_a_plain_word_is_not_repeated(self) -> None:
        for status in ("<script>", "x" * 60, "ignored\r\nline"):
            with self.subTest(status=status):
                self.assertNotIn(status, str(names.refusal(status)))

    def test_a_row_servicenow_does_not_take_is_an_error(self) -> None:
        for answer in (
            FakeResponse(payload={"result": [{"status": "error"}]}),
            FakeResponse(payload={"result": []}),
            FakeResponse(payload=["text"]),
        ):
            with self.subTest(answer=answer.status_code):
                with self.assertRaises(names.CorrectionRefused):
                    self.send(answer, normalised_vendor_name="OpenText")

    def test_an_error_servicenow_gives_one_row_is_a_refusal_of_that_row(self) -> None:
        # A business rule or an access rule that turns one row away answers for
        # that row alone: remembered, it does not stand before every other.
        for status in (400, 403, 404, 409, 422):
            with self.subTest(status=status):
                answer = FakeResponse(
                    status_code=status, raise_for_status=requests.HTTPError(str(status))
                )
                with self.assertRaises(names.CorrectionRefused) as raised:
                    self.send(answer, normalised_vendor_name="OpenText")
                self.assertIn(f"HTTP {status}", str(raised.exception))
                self.assertEqual(raised.exception.http_status, status)

    def test_a_refusal_by_import_status_carries_no_http_status(self) -> None:
        with self.assertRaises(names.CorrectionRefused) as raised:
            self.send(FakeResponse(payload={"result": [{"status": "ignored"}]}))
        self.assertIsNone(raised.exception.http_status)

    def test_a_sign_in_that_is_refused_is_told_from_no_answer(self) -> None:
        answer = FakeResponse(status_code=401, raise_for_status=requests.HTTPError("401"))
        with self.assertRaises(names.SignInRefused) as raised:
            self.send(answer, normalised_vendor_name="OpenText")
        self.assertIsInstance(raised.exception, APIError)
        self.assertNotIsInstance(raised.exception, names.CorrectionRefused)
        for status in (408, 429, 500):
            answer = FakeResponse(status_code=status, raise_for_status=requests.HTTPError("x"))
            with self.assertRaises(APIError) as other:
                self.send(answer, normalised_vendor_name="OpenText")
            self.assertNotIsInstance(other.exception, names.SignInRefused)

    def test_a_request_servicenow_does_not_answer_is_not_a_refusal(self) -> None:
        # A sign-in that ran out, a time-out, throttling and a failing instance
        # say nothing of the row.
        unanswered: List[object] = [
            FakeResponse(status_code=status, raise_for_status=requests.HTTPError(str(status)))
            for status in (401, 408, 429, 500, 503)
        ]
        unanswered.append(requests.ConnectionError("no route"))
        for answer in unanswered:
            with self.subTest(answer=getattr(answer, "status_code", "none")):
                with self.assertRaises(APIError) as raised:
                    self.send(answer, normalised_vendor_name="OpenText")
                self.assertNotIsInstance(raised.exception, names.CorrectionRefused)

    def test_an_answer_that_is_not_json_says_nothing_of_the_row(self) -> None:
        answer = FakeResponse(payload=None)
        with patch.object(answer, "json", side_effect=ValueError("not JSON")):
            with self.assertRaises(APIError) as raised:
                self.send(answer, normalised_vendor_name="OpenText")
        self.assertNotIsInstance(raised.exception, names.CorrectionRefused)

    def test_a_table_or_record_name_that_is_not_one_is_never_sent(self) -> None:
        http = session()
        snow = connector(http)
        for table, sys_id in (("u_names/../sys_user", "a1"), ("u_names", "a1?x=1")):
            with self.subTest(table=table, sys_id=sys_id):
                with self.assertRaises(IntegrationError):
                    snow.send_name_correction(table, "cmdb_ci_business_app", sys_id, {})
        http.post.assert_not_called()

    def test_a_value_the_file_names_no_field_for_is_refused(self) -> None:
        http = session()
        with self.assertRaises(KeyError):
            connector(http).send_name_correction("u_names", "t", "a1", {"sys_created_by": "x"})
        http.post.assert_not_called()
