import unittest
from typing import Any, List
from unittest.mock import MagicMock

import requests
from _testsupport import FakeResponse

from ardoq_sync.architecture.technology import Technology
from ardoq_sync.intel.gti import GTI_API_BASE_URL, GTIClient, RequestBudgetExhausted
from ardoq_sync.intel.models import (
    KIND_ATTACK_PATTERN,
    KIND_THREAT_ACTOR,
    KIND_VULNERABILITY,
    RELATION_TARGETS,
    RELATION_USES,
)
from ardoq_sync.utils.exceptions import APIError, IntegrationError, ValidationError

LOG4J_CPE = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"


def vulnerability(item_id: str = "vulnerability--cve-2021-44228", **attributes: Any):
    base = {
        "name": "CVE-2021-44228",
        "cve_id": "CVE-2021-44228",
        "executive_summary": "Remote code execution in Log4j.",
        "exploitation_state": "Wide",
        "risk_rating": "Critical",
        "cpes": [{"uri": LOG4J_CPE}],
    }
    base.update(attributes)
    return {"type": "collection", "id": item_id, "attributes": base}


def collection(item_id: str, name: str, **attributes: Any):
    return {"type": "collection", "id": item_id, "attributes": {"name": name, **attributes}}


class GTITestCase(unittest.TestCase):
    def setUp(self):
        self.session = MagicMock()
        self.session.headers = {}
        self.client = GTIClient("key-123", session=self.session, max_results=3)

    def respond(self, *payloads: List[Any]):
        self.session.get.side_effect = [FakeResponse(payload={"data": p}) for p in payloads]


class TestGTISearch(GTITestCase):
    def test_sends_api_key_header_and_vulnerability_filter(self):
        self.respond([vulnerability()])
        results = self.client.search_vulnerabilities(Technology(name="Apache Log4j"))

        self.assertEqual(self.session.headers["X-Apikey"], "key-123")
        url = self.session.get.call_args.args[0]
        params = self.session.get.call_args.kwargs["params"]
        self.assertEqual(url, f"{GTI_API_BASE_URL}/collections")
        # Quoted as one phrase, so a name cannot add filter terms.
        self.assertEqual(params["filter"], 'collection_type:vulnerability "Apache Log4j"')
        self.assertEqual(params["limit"], 3)
        self.assertIn("timeout", self.session.get.call_args.kwargs)

        result = results[0]
        self.assertEqual(result.kind, KIND_VULNERABILITY)
        self.assertEqual(result.cve_id, "CVE-2021-44228")
        self.assertEqual(result.cpes, (LOG4J_CPE,))
        self.assertEqual(result.attribute("exploitation_state"), "Wide")
        self.assertEqual(result.key, "GTI:vulnerability--cve-2021-44228")

    def test_refuses_unsafe_technology_names(self):
        with self.assertRaises(ValidationError):
            self.client.search_vulnerabilities(Technology(name='x" OR collection_type:report'))
        self.session.get.assert_not_called()

    def test_lookup_cve_returns_only_an_exact_match(self):
        self.respond([vulnerability(item_id="other", cve_id="CVE-2021-45046"), vulnerability()])
        found = self.client.lookup_cve("CVE-2021-44228")
        assert found is not None
        self.assertEqual(found.provider_id, "vulnerability--cve-2021-44228")

        self.respond([vulnerability(item_id="other", cve_id="CVE-2021-45046")])
        self.assertIsNone(self.client.lookup_cve("CVE-2021-45999"))

        with self.assertRaises(ValidationError):
            self.client.lookup_cve("CVE-2021-44228 OR 1")

    def test_untrusted_text_is_sanitised_and_bad_values_dropped(self):
        self.respond(
            [
                vulnerability(
                    name="Log4\x1bShell\n", cve_id="not-a-cve", cpes=["cpe:junk", 3], risk_rating=""
                )
            ]
        )
        result = self.client.search_vulnerabilities(Technology(name="log4j"))[0]
        self.assertEqual(result.name, "Log4Shell")
        self.assertIsNone(result.cve_id)
        self.assertEqual(result.cpes, ())
        self.assertIsNone(result.attribute("risk_rating"))

    def test_skips_malformed_objects(self):
        self.respond([{"id": 5}, {"id": "x"}, "junk", vulnerability()])
        self.assertEqual(len(self.client.search_vulnerabilities(Technology(name="log4j"))), 1)

    def test_http_and_shape_errors_raise_api_error(self):
        error = requests.HTTPError("403", response=MagicMock(status_code=403))
        self.session.get.side_effect = [FakeResponse(403, {}, raise_for_status=error)]
        with self.assertRaisesRegex(APIError, "status 403"):
            self.client.search_vulnerabilities(Technology(name="log4j"))

        self.session.get.side_effect = [FakeResponse(payload=ValueError("bad json"))]
        with self.assertRaisesRegex(APIError, "malformed"):
            self.client.search_vulnerabilities(Technology(name="log4j"))

        self.session.get.side_effect = [FakeResponse(payload={"error": {"code": "x"}})]
        with self.assertRaisesRegex(APIError, "no data list"):
            self.client.search_vulnerabilities(Technology(name="log4j"))

    def test_empty_api_key_is_rejected(self):
        with self.assertRaises(ValidationError):
            GTIClient("", session=MagicMock())


class TestGTIRelated(GTITestCase):
    def test_links_actors_as_targeting_and_techniques_as_used(self):
        self.respond(
            [collection("threat-actor--1", "APT Example")],
            [],
            [],
            [
                {
                    "type": "attack_technique",
                    "id": "T1190",
                    "attributes": {"name": "Exploit Public-Facing Application"},
                }
            ],
        )
        vuln = GTIClient._vulnerability(vulnerability())
        bundle = self.client.related(vuln)

        kinds = {obj.provider_id: obj.kind for obj in bundle.objects}
        self.assertEqual(
            kinds, {"threat-actor--1": KIND_THREAT_ACTOR, "T1190": KIND_ATTACK_PATTERN}
        )
        self.assertIn(
            ("GTI:threat-actor--1", vuln.key, RELATION_TARGETS),
            {(link.source_key, link.target_key, link.relation) for link in bundle.links},
        )
        self.assertIn(
            (vuln.key, "GTI:T1190", RELATION_USES),
            {(link.source_key, link.target_key, link.relation) for link in bundle.links},
        )
        paths = [call.args[0] for call in self.session.get.call_args_list]
        self.assertTrue(
            paths[0].endswith("/collections/vulnerability--cve-2021-44228/threat_actors")
        )

    def test_related_results_are_cached_per_vulnerability(self):
        self.respond([], [], [], [])
        vuln = GTIClient._vulnerability(vulnerability())
        self.client.related(vuln)
        self.client.related(vuln)
        self.assertEqual(self.session.get.call_count, 4)

    def test_each_query_is_searched_once_per_run(self):
        # Every component declaring a CVE spent a request on it.
        self.respond([vulnerability()])
        for _ in range(3):
            self.assertIsNotNone(self.client.lookup_cve("CVE-2021-44228"))
        self.assertEqual(self.session.get.call_count, 1)

    def test_a_related_read_cut_short_by_the_budget_keeps_what_it_read(self):
        client = GTIClient("key", session=self.session, request_budget=1)
        self.session.get.side_effect = [
            FakeResponse(payload={"data": [collection("threat-actor--1", "Actor One")]})
        ]
        vuln = GTIClient._vulnerability(vulnerability())
        with self.assertRaises(RequestBudgetExhausted) as raised:
            client.related(vuln)
        self.assertEqual(
            [o.provider_id for o in raised.exception.partial.objects], ["threat-actor--1"]
        )
        self.assertEqual(len(raised.exception.partial.links), 1)

    def test_is_exploited_uses_documented_states(self):
        for state, expected in (("Wide", True), ("Reported", True), ("No Known", False)):
            vuln = GTIClient._vulnerability(vulnerability(exploitation_state=state))
            self.assertEqual(GTIClient.is_exploited(vuln), expected)


class TestGTIBudgetAndProfiles(GTITestCase):
    def test_request_budget_stops_further_calls(self):
        client = GTIClient("key", session=self.session, request_budget=1)
        self.session.get.side_effect = [FakeResponse(payload={"data": []})]
        client.search_vulnerabilities(Technology(name="log4j"))
        with self.assertRaises(RequestBudgetExhausted):
            client.search_vulnerabilities(Technology(name="nginx"))
        self.assertEqual(self.session.get.call_count, 1)

    def test_threat_profile_recommendations_map_known_collection_types(self):
        self.respond(
            [
                collection("threat-actor--9", "Actor Nine", collection_type="threat-actor"),
                vulnerability(collection_type="vulnerability"),
                collection("report--1", "Report", collection_type="report"),
            ]
        )
        results = self.client.threat_profile_recommendations("profile-1")
        self.assertEqual([r.kind for r in results], [KIND_THREAT_ACTOR, KIND_VULNERABILITY])
        self.assertTrue(
            self.session.get.call_args.args[0].endswith(
                "/threat_profiles/profile-1/recommendations"
            )
        )

    def test_threat_profile_id_is_validated(self):
        with self.assertRaises(IntegrationError):
            self.client.threat_profile_recommendations("../../users/me")
        self.session.get.assert_not_called()
