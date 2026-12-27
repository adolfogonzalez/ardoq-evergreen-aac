import time
import unittest
from types import SimpleNamespace
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

import requests
from _testsupport import FakeResponse

from ardoq_sync.intel import sentinel
from ardoq_sync.intel.models import (
    KIND_ATTACK_PATTERN,
    KIND_INTRUSION_SET,
    RELATION_TARGETS,
    RELATION_USES,
)
from ardoq_sync.intel.sentinel import TLP_RED_MARKING_IDS, SentinelClient
from ardoq_sync.utils.exceptions import APIError, ValidationError
from ardoq_sync.utils.log_analytics import LOG_ANALYTICS_API, LOG_ANALYTICS_SCOPE

WORKSPACE = "11111111-2222-3333-4444-555555555555"
VULN_ID = "vulnerability--aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
ACTOR_ID = "intrusion-set--bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
TECHNIQUE_ID = "attack-pattern--cccccccc-cccc-cccc-cccc-cccccccccccc"


def table(columns: List[str], rows: List[Any]):
    return {
        "tables": [
            {
                "name": "PrimaryResult",
                "columns": [{"name": c, "type": "string"} for c in columns],
                "rows": rows,
            }
        ]
    }


class FakeCredential:
    def __init__(self) -> None:
        self.scopes: List[Tuple[str, ...]] = []

    def get_token(self, *scopes: str) -> SimpleNamespace:
        self.scopes.append(scopes)
        return SimpleNamespace(token="tok", expires_on=time.time() + 3600)


class SentinelTestCase(unittest.TestCase):
    def setUp(self):
        self.session = MagicMock()
        self.credential = FakeCredential()
        self.client = SentinelClient(WORKSPACE, self.credential, session=self.session)

    def respond(self, *payloads: Dict[str, Any]):
        self.session.post.side_effect = [FakeResponse(payload=p) for p in payloads]

    def kql(self, call_index: int = 0):
        return self.session.post.call_args_list[call_index].kwargs["json"]["query"]


class TestQuery(SentinelTestCase):
    def test_posts_to_workspace_with_scope_token_and_timespan(self):
        self.respond(table(["A"], [["1"]]))
        rows = self.client.query("print A = '1'")

        self.assertEqual(rows, [{"A": "1"}])
        call = self.session.post.call_args
        self.assertEqual(call.args[0], f"{LOG_ANALYTICS_API}/workspaces/{WORKSPACE}/query")
        self.assertEqual(call.kwargs["json"]["timespan"], "P90D")
        self.assertEqual(call.kwargs["headers"]["Authorization"], "Bearer tok")
        self.assertIn("timeout", call.kwargs)
        self.assertEqual(self.credential.scopes, [(LOG_ANALYTICS_SCOPE,)])

    def test_token_is_cached_until_near_expiry(self):
        self.respond(table(["A"], []), table(["A"], []))
        self.client.query("q")
        self.client.query("q")
        self.assertEqual(len(self.credential.scopes), 1)

    def test_errors_and_partial_results_raise(self):
        self.respond({"tables": [], "error": {"code": "PartialError"}})
        with self.assertRaisesRegex(APIError, "partial"):
            self.client.query("q")

        self.respond({"tables": []})
        with self.assertRaisesRegex(APIError, "no result table"):
            self.client.query("q")

        self.respond({"tables": [{"columns": [{"type": "string"}], "rows": []}]})
        with self.assertRaisesRegex(APIError, "malformed columns"):
            self.client.query("q")

        error = requests.HTTPError("403", response=MagicMock(status_code=403))
        self.session.post.side_effect = [FakeResponse(403, {}, raise_for_status=error)]
        with self.assertRaisesRegex(APIError, "status 403"):
            self.client.query("q")

    def test_rows_with_the_wrong_width_are_skipped(self):
        self.respond(table(["A", "B"], [["1", "2"], ["short"]]))
        self.assertEqual(self.client.query("q"), [{"A": "1", "B": "2"}])

    def test_credential_failure_raises_api_error(self):
        credential = MagicMock()
        credential.get_token.side_effect = RuntimeError("no identity")
        client = SentinelClient(WORKSPACE, credential, session=self.session)
        with self.assertRaisesRegex(APIError, "authenticate"):
            client.query("q")

    def test_constructor_validates_workspace_and_lookback(self):
        with self.assertRaises(ValidationError):
            SentinelClient("not-a-guid", self.credential, session=self.session)
        with self.assertRaises(ValidationError):
            SentinelClient(WORKSPACE, self.credential, session=self.session, lookback_days=0)


class TestVulnerabilities(SentinelTestCase):
    def test_queries_only_validated_cves_and_maps_rows(self):
        self.respond(
            table(
                ["StixId", "Name", "Description", "Tlp"],
                [[VULN_ID, "CVE-2021-44228", "Log4Shell", "amber"]],
            )
        )
        results = self.client.vulnerabilities(["CVE-2021-44228"])

        self.assertIn('Name in (dynamic(["CVE-2021-44228"]))', self.kql())
        self.assertIn("IsDeleted == false", self.kql())
        self.assertEqual(results[0].cve_id, "CVE-2021-44228")
        self.assertEqual(results[0].key, f"Sentinel:{VULN_ID}")
        self.assertEqual(results[0].attribute("tlp"), "amber")

    def test_rejects_values_that_are_not_cve_ids(self):
        with self.assertRaises(ValidationError):
            self.client.vulnerabilities(['CVE-2021-44228"]) | take 1 //'])
        self.session.post.assert_not_called()

    def test_tlp_red_is_withheld(self):
        self.respond(
            table(
                ["StixId", "Name", "Description", "Tlp"],
                [[VULN_ID, "CVE-2021-44228", "", "red"]],
            )
        )
        self.assertEqual(self.client.vulnerabilities(["CVE-2021-44228"]), [])

    def test_stix_tlp_red_marking_refs_override_a_missing_tlp_level(self):
        # Sentinel drops empty AdditionalFields keys, so the marking ref is the backstop.
        self.respond(table(["StixId", "Name", "Description", "Tlp"], []))
        self.client.vulnerabilities(["CVE-2021-44228"])
        kql = self.kql()
        for marking_id in TLP_RED_MARKING_IDS:
            self.assertIn(f'MarkingRefs contains_cs "{marking_id}"', kql)
        self.assertIn(
            'RawTlp = replace_regex(tolower(tostring(AdditionalFields.TLPLevel)), "^tlp:", "")',
            kql,
        )
        self.assertIn('"red", RawTlp)', kql)

    def test_rows_with_invalid_ids_are_skipped(self):
        self.respond(
            table(
                ["StixId", "Name", "Description", "Tlp"],
                [["not-stix", "CVE-2021-44228", "", ""], [VULN_ID, "junk", "", ""]],
            )
        )
        self.assertEqual(self.client.vulnerabilities(["CVE-2021-44228"]), [])

    def test_no_cves_means_no_query(self):
        self.assertEqual(self.client.vulnerabilities([]), [])
        self.session.post.assert_not_called()

    def test_an_estate_s_cves_are_asked_for_in_batches_of_a_bounded_size(self):
        # One query named every CVE of the estate twice, however many there were.
        cves = [f"CVE-2026-{n:05d}" for n in range(sentinel.CVE_QUERY_BATCH * 2 + 1)]
        empty = table(["StixId", "Name", "Description", "Tlp"], [])
        found = table(["StixId", "Name", "Description", "Tlp"], [[VULN_ID, cves[-1], "", "amber"]])
        self.respond(empty, empty, found)
        results = self.client.vulnerabilities(reversed(cves + cves[:3]))
        self.assertEqual([result.cve_id for result in results], [cves[-1]])
        self.assertEqual(self.session.post.call_count, 3)
        asked = [self.kql(index).count("CVE-2026-") for index in range(3)]
        self.assertEqual(asked, [sentinel.CVE_QUERY_BATCH * 2] * 2 + [2])
        self.assertIn(f'"{cves[0]}"', self.kql(0))
        self.assertNotIn(f'"{cves[0]}"', self.kql(1))

    def test_the_row_limit_holds_across_the_batches(self):
        client = SentinelClient(WORKSPACE, self.credential, session=self.session, max_rows=3)
        cves = [f"CVE-2026-{n:05d}" for n in range(sentinel.CVE_QUERY_BATCH * 3)]
        columns = ["StixId", "Name", "Description", "Tlp"]
        stix = [f"vulnerability--00000000-0000-4000-8000-00000000000{n}" for n in range(3)]
        self.respond(
            table(columns, [[stix[0], cves[0], "", ""], [stix[1], cves[1], "", ""]]),
            table(columns, [[stix[2], cves[sentinel.CVE_QUERY_BATCH], "", ""]]),
        )
        self.assertEqual(len(client.vulnerabilities(cves)), 3)
        # The second batch may bring one row more, and the third is not asked for.
        self.assertEqual(self.session.post.call_count, 2)
        self.assertTrue(self.kql(0).rstrip().endswith("| take 3"))
        self.assertTrue(self.kql(1).rstrip().endswith("| take 1"))


class TestRelated(SentinelTestCase):
    def _vulnerability(self):
        self.respond(
            table(["StixId", "Name", "Description", "Tlp"], [[VULN_ID, "CVE-2021-44228", "", ""]])
        )
        return self.client.vulnerabilities(["CVE-2021-44228"])

    def test_links_actors_as_targeting_and_techniques_as_used(self):
        vulns = self._vulnerability()
        self.respond(
            table(
                ["Source", "Target", "Tlp"],
                [
                    [ACTOR_ID, VULN_ID, ""],
                    [TECHNIQUE_ID, VULN_ID, ""],
                    ["bad-id", VULN_ID, ""],
                ],
            ),
            table(
                ["StixId", "StixType", "Name", "Description", "Tlp"],
                [
                    [ACTOR_ID, "intrusion-set", "Example Group", "", ""],
                    [TECHNIQUE_ID, "attack-pattern", "Exploit Public-Facing Application", "", ""],
                ],
            ),
        )
        bundle = self.client.related(vulns)

        kinds = {obj.provider_id: obj.kind for obj in bundle.objects}
        self.assertEqual(kinds[TECHNIQUE_ID], KIND_ATTACK_PATTERN)
        self.assertEqual(kinds[ACTOR_ID], KIND_INTRUSION_SET)
        links = {(link.source_key, link.target_key, link.relation) for link in bundle.links}
        self.assertIn((f"Sentinel:{ACTOR_ID}", f"Sentinel:{VULN_ID}", RELATION_TARGETS), links)
        self.assertIn((f"Sentinel:{VULN_ID}", f"Sentinel:{TECHNIQUE_ID}", RELATION_USES), links)
        self.assertNotIn("bad-id", self.kql(2))

    def test_objects_are_filtered_by_type_before_the_latest_version_is_taken(self):
        # Summarize ran over every STIX object in the workspace.
        vulns = self._vulnerability()
        self.respond(
            table(["Source", "Target", "Tlp"], [[ACTOR_ID, VULN_ID, ""]]),
            table(["StixId", "StixType", "Name", "Description", "Tlp"], []),
        )
        self.client.related(vulns)
        for index, stix_type in (
            (0, '"vulnerability"'),
            (1, '"relationship"'),
            (2, '"intrusion-set"'),
        ):
            kql = self.kql(index)
            filtered = kql.index("| where StixType in (")
            self.assertLess(filtered, kql.index("| summarize arg_max("))
            self.assertIn(stix_type, kql[filtered : kql.index("| summarize arg_max(")])

    def test_only_the_objects_a_query_asks_for_are_summarised(self):
        # The latest version of every relationship in the workspace was worked
        # out to keep the few that target a CVE.
        vulns = self._vulnerability()
        self.respond(
            table(["Source", "Target", "Tlp"], [[ACTOR_ID, VULN_ID, ""]]),
            table(["StixId", "StixType", "Name", "Description", "Tlp"], []),
        )
        self.client.related(vulns)
        for index, candidate, kept in (
            (
                0,
                '| where toupper(tostring(Data.name)) in (dynamic(["CVE-2021-44228"]))',
                '| where Name in (dynamic(["CVE-2021-44228"]))',
            ),
            (
                1,
                f'| where tostring(Data.target_ref) in (dynamic(["{VULN_ID}"]))',
                f'| where Target in (dynamic(["{VULN_ID}"]))',
            ),
            (
                2,
                f'| where coalesce(tostring(Data.id), Id) in (dynamic(["{ACTOR_ID}"]))',
                f'| where StixId in (dynamic(["{ACTOR_ID}"]))',
            ),
        ):
            with self.subTest(query=index):
                kql = self.kql(index)
                self.assertTrue(kql.startswith("let Candidates = ThreatIntelObjects\n"))
                # A let statement and the query after it are not parted by a blank line.
                self.assertNotIn("\n\n", kql)
                found, summarised = kql.index(candidate), kql.index("| summarize arg_max(")
                self.assertLess(found, kql.index("| distinct Id;\nThreatIntelObjects\n"))
                self.assertLess(kql.index("| where Id in (Candidates)"), summarised)
                # Every version of a candidate is summarised, so one that deletes
                # it or no longer matches still decides what it is now.
                self.assertLess(summarised, kql.index("| where IsDeleted == false"))
                self.assertLess(kql.index("| where IsDeleted == false"), kql.index(kept))
                self.assertEqual(kql.count("| summarize "), 1)

    def test_no_relationships_means_no_peer_query(self):
        vulns = self._vulnerability()
        self.respond(table(["Source", "Target", "Tlp"], []))
        self.assertEqual(self.client.related(vulns).objects, [])
        # One call for the vulnerability lookup, one for relationships, none for peers.
        self.assertEqual(self.session.post.call_count, 2)
