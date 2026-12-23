import itertools
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, make_node

from ardoq_sync.config import Config
from ardoq_sync.intel.enricher import (
    THREAT_INTEL_ROOT_ID,
    ThreatIntelEnricher,
    ThreatIntelReport,
    build_enricher,
    display_name,
    node_id_for,
    threat_intel_configured,
)
from ardoq_sync.intel.gti import GTIClient, RequestBudgetExhausted
from ardoq_sync.intel.models import (
    KIND_ATTACK_PATTERN,
    KIND_THREAT_ACTOR,
    KIND_VULNERABILITY,
    PROVIDER_GTI,
    PROVIDER_SENTINEL,
    RELATION_TARGETS,
    RELATION_USES,
    IntelBundle,
    IntelLink,
    IntelObject,
)
from ardoq_sync.intel.sentinel import SentinelClient
from ardoq_sync.models import ResourceNode
from ardoq_sync.read_surface import THREAT_CATEGORIES
from ardoq_sync.store.evidence_views import intel_key_fault
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_THREAT_INTEL_GTI, FF_FEATURE_THREAT_INTEL_SENTINEL

NOW = datetime(2026, 10, 5, tzinfo=timezone.utc)
LOG4J_CPE = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"
STRUTS_CPE = "cpe:2.3:a:apache:struts:2.5:*:*:*:*:*:*:*"


def gti_vuln(
    cve: str = "CVE-2021-44228", cpes: Tuple[str, ...] = (LOG4J_CPE,), state: str = "Wide"
):
    return IntelObject.build(
        PROVIDER_GTI,
        f"vulnerability--{cve.lower()}",
        KIND_VULNERABILITY,
        cve,
        description="GTI summary",
        cve_id=cve,
        cpes=cpes,
        attributes={"exploitation_state": state, "risk_rating": "Critical"},
    )


def sentinel_vuln(cve: str = "CVE-2021-44228"):
    return IntelObject.build(
        PROVIDER_SENTINEL,
        "vulnerability--aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        KIND_VULNERABILITY,
        cve,
        cve_id=cve,
        attributes={"tlp": "amber"},
    )


def component(
    node_id: str = "architecture-as-code-portal",
    technologies: Sequence[Dict[str, Any]] = (),
    cves: Sequence[str] = (),
):
    return make_node(
        node_id,
        "Portal",
        technologies=[dict(t) for t in technologies],
        known_vulnerabilities=list(cves),
    )


def fake_gti(
    search: Sequence[Any] = (),
    cve: Optional[IntelObject] = None,
    related: Optional[IntelBundle] = None,
    recommendations: Sequence[IntelObject] = (),
):
    gti = MagicMock(spec=GTIClient)
    gti.search_vulnerabilities.return_value = list(search)
    gti.lookup_cve.return_value = cve
    gti.related.return_value = related or IntelBundle()
    gti.threat_profile_recommendations.return_value = list(recommendations)
    gti.is_exploited.side_effect = GTIClient.is_exploited
    return gti


def fake_sentinel(vulns: Sequence[IntelObject] = (), related: Any = None):
    sentinel = MagicMock(spec=SentinelClient)
    sentinel.vulnerabilities.return_value = list(vulns)
    sentinel.related.return_value = related or IntelBundle()
    return sentinel


class EnricherTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.THREAT_INTEL_REFERENCE_TYPE_AFFECTS = "Affects"
        Config.THREAT_INTEL_REFERENCE_TYPE_TARGETS = "Targets"
        Config.THREAT_INTEL_REFERENCE_TYPE_USES = "Uses"

    def enrich(self, nodes: List[ResourceNode], **providers: MagicMock):
        enricher = ThreatIntelEnricher(clock=lambda: NOW, **providers)
        return enricher.enrich(nodes)


class TestMatching(EnricherTestCase):
    def test_components_without_declarations_trigger_no_lookups(self):
        gti = fake_gti()
        nodes, report = self.enrich([make_node("a", "A")], gti=gti)
        self.assertEqual(nodes, [])
        self.assertTrue(report.is_empty)
        gti.search_vulnerabilities.assert_not_called()

    def test_cpe_match_is_accepted_and_cpe_mismatch_rejected(self):
        gti = fake_gti(search=[gti_vuln(), gti_vuln("CVE-2017-5638", cpes=(STRUTS_CPE,))])
        _, report = self.enrich(
            [component(technologies=[{"name": "Apache Log4j", "cpe": LOG4J_CPE}])], gti=gti
        )
        self.assertEqual(
            {(e.intel_key, e.match) for e in report.exposures},
            {("GTI:vulnerability--cve-2021-44228", "cpe")},
        )

    def test_name_only_technologies_are_labelled_as_weaker_matches(self):
        gti = fake_gti(search=[gti_vuln()])
        _, report = self.enrich([component(technologies=[{"name": "log4j"}])], gti=gti)
        self.assertEqual({e.match for e in report.exposures}, {"name"})

    def test_declared_cves_are_looked_up_exactly(self):
        gti = fake_gti(cve=gti_vuln())
        _, report = self.enrich([component(cves=["CVE-2021-44228"])], gti=gti)
        gti.lookup_cve.assert_called_once_with("CVE-2021-44228")
        self.assertEqual({e.match for e in report.exposures}, {"declared-cve"})

    def test_technologies_are_looked_up_once_across_components(self):
        gti = fake_gti(search=[gti_vuln()])
        technology = [{"name": "Apache Log4j", "cpe": LOG4J_CPE}]
        self.enrich([component("c1", technology), component("c2", technology)], gti=gti)
        self.assertEqual(gti.search_vulnerabilities.call_count, 1)

    def test_lookups_beyond_the_limit_are_skipped_and_reported(self):
        gti = fake_gti(search=[])
        enricher = ThreatIntelEnricher(gti=gti, max_technologies=1, clock=lambda: NOW)
        _, report = enricher.enrich([component(technologies=[{"name": "a"}, {"name": "b"}])])
        self.assertEqual(gti.search_vulnerabilities.call_count, 1)
        # A limit is the same every run: what it leaves out is no provider error,
        # which would keep the tree's exposures from ever being staged.
        self.assertEqual(report.errors, [])
        self.assertEqual(report.capped, ["GTI: 1 technology lookup(s) left out at the limit of 1"])
        self.assertEqual(report.to_evidence()["capped"], report.capped)

    def test_exposures_beyond_the_limit_are_not_held(self):
        gti = fake_gti(search=[gti_vuln(), gti_vuln("CVE-2017-5638")])
        sentinel = fake_sentinel()
        enricher = ThreatIntelEnricher(
            gti=gti, sentinel=sentinel, max_exposures=3, clock=lambda: NOW
        )
        self.assertEqual(ThreatIntelEnricher(gti=gti).max_exposures, 100_000)
        self.assertEqual(enricher.limited_to(["GTI"]).max_exposures, 3)
        nodes = [component(f"c{n}", technologies=[{"name": "log4j"}]) for n in range(5)]
        _, report = enricher.enrich(nodes)
        self.assertEqual(
            sorted((e.component_node_id, e.intel_key) for e in report.exposures),
            [
                ("c0", "GTI:vulnerability--cve-2017-5638"),
                ("c0", "GTI:vulnerability--cve-2021-44228"),
                ("c1", "GTI:vulnerability--cve-2021-44228"),
            ],
        )
        self.assertEqual(report.errors, [])
        self.assertEqual(report.capped, ["7 exposure(s) left out at the limit of 3"])
        _, within = ThreatIntelEnricher(gti=gti, max_exposures=10, clock=lambda: NOW).enrich(nodes)
        self.assertEqual((len(within.exposures), within.capped), (10, []))

    def test_no_one_component_spends_the_limit_of_cve_lookups(self):
        gti = fake_gti()
        enricher = ThreatIntelEnricher(gti=gti, max_cves=4, clock=lambda: NOW)
        many = [f"CVE-2025-{10000 + n}" for n in range(300)]
        enricher.enrich(
            [
                component("c1", cves=many),
                component("c2", cves=["CVE-2024-0001", "CVE-2024-0002"]),
                component("c3", cves=["CVE-2024-0003"]),
            ]
        )
        self.assertEqual(
            sorted({call.args[0] for call in gti.lookup_cve.call_args_list}),
            ["CVE-2024-0001", "CVE-2024-0003", "CVE-2025-10000", "CVE-2025-10001"],
        )

    def test_cve_lookups_beyond_the_limit_are_skipped_in_a_stable_order(self):
        # ADR 0032: a configuration item may name hundreds of CVE IDs.
        gti, sentinel = fake_gti(), fake_sentinel()
        enricher = ThreatIntelEnricher(gti=gti, sentinel=sentinel, max_cves=3, clock=lambda: NOW)
        nodes = [
            component("c1", cves=["CVE-2024-0002", "CVE-2024-0001"]),
            component("c2", cves=["CVE-2024-0001", "CVE-2024-0003", "CVE-2024-0004"]),
            component("c3", cves=["CVE-2024-0005", "CVE-2024-0002"]),
        ]
        _, report = enricher.enrich(nodes)
        looked_up = [call.args[0] for call in gti.lookup_cve.call_args_list]
        self.assertEqual(
            looked_up,
            ["CVE-2024-0002", "CVE-2024-0001", "CVE-2024-0001", "CVE-2024-0005", "CVE-2024-0002"],
        )
        self.assertEqual(len(set(looked_up)), 3)
        (asked,) = sentinel.vulnerabilities.call_args.args
        # Each component's first, which it lists as its worst, before any second.
        self.assertEqual(sorted(asked), ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0005"])
        self.assertEqual(report.errors, [])
        self.assertEqual(report.capped, ["2 CVE lookup(s) left out at the limit of 3"])
        # The same tree gives the same lookups.
        gti.lookup_cve.reset_mock()
        enricher.enrich(nodes)
        self.assertEqual([call.args[0] for call in gti.lookup_cve.call_args_list], looked_up)

    def test_within_the_limits_nothing_is_reported_as_skipped(self):
        gti = fake_gti()
        enricher = ThreatIntelEnricher(gti=gti, clock=lambda: NOW)
        self.assertEqual((enricher.max_technologies, enricher.max_cves), (50, 200))
        cves = [f"CVE-2025-{10000 + n}" for n in range(200)]
        _, report = enricher.enrich([component(cves=cves)])
        self.assertEqual(gti.lookup_cve.call_count, 200)
        self.assertEqual((report.errors, report.capped), ([], []))
        limited = ThreatIntelEnricher(gti=gti, max_cves=7, max_technologies=9).limited_to(["GTI"])
        self.assertEqual((limited.max_technologies, limited.max_cves), (9, 7))

    def test_related_intel_is_fetched_only_for_exploited_vulnerabilities(self):
        gti = fake_gti(search=[gti_vuln(state="No Known")])
        self.enrich([component(technologies=[{"name": "log4j"}])], gti=gti)
        gti.related.assert_not_called()


class TestNodes(EnricherTestCase):
    def test_builds_root_vulnerability_actor_and_technique_with_typed_references(self):
        vuln = gti_vuln()
        actor = IntelObject.build(PROVIDER_GTI, "threat-actor--1", KIND_THREAT_ACTOR, "APT Ex")
        technique = IntelObject.build(PROVIDER_GTI, "T1190", KIND_ATTACK_PATTERN, "Exploit App")
        gti = fake_gti(
            search=[vuln],
            related=IntelBundle(
                objects=[actor, technique],
                links=[
                    IntelLink(actor.key, vuln.key, RELATION_TARGETS),
                    IntelLink(vuln.key, technique.key, RELATION_USES),
                ],
            ),
        )
        nodes, _ = self.enrich(
            [component(technologies=[{"name": "Log4j", "cpe": LOG4J_CPE}])], gti=gti
        )
        by_name = {node.name: node for node in nodes}

        self.assertEqual(nodes[0].id, THREAT_INTEL_ROOT_ID)
        vuln_node = by_name["CVE-2021-44228"]
        actor_node = by_name["APT Ex (Threat Actor)"]
        technique_node = by_name["Exploit App (Attack Technique)"]
        self.assertEqual(vuln_node.resource_type, "Vulnerability")
        self.assertEqual(vuln_node.parent_id, THREAT_INTEL_ROOT_ID)
        self.assertIn(("architecture-as-code-portal", "Affects"), vuln_node.relationships)
        self.assertIn((technique_node.id, "Uses"), vuln_node.relationships)
        self.assertEqual(actor_node.relationships, [(vuln_node.id, "Targets")])
        self.assertEqual(vuln_node.extra_fields["Exploitation State"], "Wide")

    def test_same_cve_from_both_providers_becomes_one_node(self):
        gti = fake_gti(search=[gti_vuln()])
        sentinel = fake_sentinel(vulns=[sentinel_vuln()])
        nodes, report = self.enrich(
            [component(technologies=[{"name": "Log4j", "cpe": LOG4J_CPE}])],
            gti=gti,
            sentinel=sentinel,
        )
        vulnerability_nodes = [n for n in nodes if n.resource_type == "Vulnerability"]
        self.assertEqual(len(vulnerability_nodes), 1)
        fields = vulnerability_nodes[0].extra_fields
        self.assertEqual(fields["Intel Sources"], "GTI, Sentinel")
        self.assertEqual(fields["TLP"], "amber")
        self.assertIn("GTI ID", fields)
        self.assertIn("Sentinel ID", fields)
        # Sentinel was asked about the CVE that GTI matched to the component.
        self.assertEqual(set(sentinel.vulnerabilities.call_args.args[0]), {"CVE-2021-44228"})
        self.assertEqual(len({e.component_node_id for e in report.exposures}), 1)

    def test_node_ids_are_short_stable_and_names_are_collision_safe(self):
        self.assertEqual(node_id_for("cve:CVE-1"), node_id_for("cve:CVE-1"))
        self.assertLessEqual(len(node_id_for("x" * 500)), 40)
        actor = IntelObject.build(PROVIDER_GTI, "a", KIND_THREAT_ACTOR, "Orion")
        self.assertEqual(display_name(actor), "Orion (Threat Actor)")

    def test_threat_profile_recommendations_are_included(self):
        actor = IntelObject.build(PROVIDER_GTI, "threat-actor--9", KIND_THREAT_ACTOR, "Nine")
        gti = fake_gti(recommendations=[actor])
        enricher = ThreatIntelEnricher(gti=gti, threat_profile_id="p1", clock=lambda: NOW)
        nodes, _ = enricher.enrich([component(technologies=[{"name": "log4j"}])])
        self.assertIn("Nine (Threat Actor)", {n.name for n in nodes})


class TestFailures(EnricherTestCase):
    def test_one_provider_failing_does_not_stop_the_other(self):
        gti = fake_gti()
        gti.lookup_cve.side_effect = APIError("GTI request failed with status 503.")
        sentinel = fake_sentinel(vulns=[sentinel_vuln()])
        nodes, report = self.enrich(
            [component(cves=["CVE-2021-44228"])], gti=gti, sentinel=sentinel
        )
        self.assertEqual(len(report.errors), 1)
        self.assertTrue(report.errors[0].startswith("GTI: lookup failed"))
        self.assertIn("CVE-2021-44228", {n.name for n in nodes})

    def test_budget_exhaustion_is_reported_as_partial(self):
        gti = fake_gti()
        gti.search_vulnerabilities.side_effect = RequestBudgetExhausted("exhausted")
        _, report = self.enrich([component(technologies=[{"name": "log4j"}])], gti=gti)
        self.assertIn("request budget exhausted", report.errors[0])
        self.assertFalse(report.is_empty)

    def test_an_exhausted_budget_keeps_every_object_it_read_with_its_exposures(self):
        # The objects were added after the loop, so exhaustion on
        # a later component left exposures naming objects the report did not hold.
        gti = fake_gti()
        gti.lookup_cve.side_effect = [gti_vuln(), RequestBudgetExhausted("exhausted")]
        nodes = [
            component("portal", cves=["CVE-2021-44228"]),
            component("billing", cves=["CVE-2021-45046"]),
        ]
        _, report = self.enrich(nodes, gti=gti)
        self.assertIn("request budget exhausted", report.errors[0])
        self.assertEqual({e.intel_key for e in report.exposures}, set(report.objects))
        self.assertEqual(len(report.exposures), 1)

    def test_related_intel_read_before_the_budget_ran_out_is_kept(self):
        actor = IntelObject.build(PROVIDER_GTI, "threat-actor--1", KIND_THREAT_ACTOR, "Actor")
        gti = fake_gti(cve=gti_vuln())
        gti.related.side_effect = RequestBudgetExhausted(
            "exhausted", partial=IntelBundle(objects=[actor])
        )
        _, report = self.enrich([component(cves=["CVE-2021-44228"])], gti=gti)
        self.assertIn(actor.key, report.objects)
        self.assertIn("request budget exhausted", report.errors[0])

    def test_a_clean_check_is_still_evidence(self):
        _, report = self.enrich([component(technologies=[{"name": "log4j"}])], gti=fake_gti())
        self.assertFalse(report.is_empty)
        self.assertEqual(report.to_evidence()["componentsConsidered"], 1)
        self.assertEqual(report.to_evidence()["objects"], [])

    def test_an_object_read_twice_is_written_once_under_a_text_key(self):
        # The threat exposures view builds a map of an envelope's objects, and a
        # map refuses a key it has seen. The report keys its objects, so no
        # envelope the engine has written holds one twice.
        report = ThreatIntelReport(generated_at=NOW, providers=[PROVIDER_GTI])
        actor = IntelObject.build(PROVIDER_GTI, "threat-actor--1", KIND_THREAT_ACTOR, "Actor")
        renamed = IntelObject.build(PROVIDER_GTI, "threat-actor--1", KIND_THREAT_ACTOR, "Other")
        report.add(IntelBundle(objects=[actor, renamed]))
        report.add(IntelBundle(objects=[actor]))
        objects = report.to_evidence()["objects"]
        self.assertEqual([item["key"] for item in objects], [actor.key])
        self.assertIsInstance(objects[0]["key"], str)
        for category in THREAT_CATEGORIES:
            content = report.to_evidence()
            self.assertIsNone(intel_key_fault({"category": category, "content": content}))
            # The check does see a repeat when one is put there by hand.
            content["objects"] = content["objects"] * 2
            self.assertEqual(
                intel_key_fault({"category": category, "content": content}), "DuplicateIntelKey"
            )

    def test_evidence_is_deterministic(self):
        gti = fake_gti(search=[gti_vuln()])
        nodes = [component(technologies=[{"name": "log4j"}])]
        _, first = self.enrich(nodes, gti=gti)
        _, second = self.enrich(nodes, gti=gti)
        self.assertEqual(first.to_evidence(), second.to_evidence())
        self.assertEqual(first.to_evidence()["generatedAt"], NOW.isoformat())


class TestBuildEnricher(ConfigSandbox):
    def test_disabled_flags_build_nothing(self):
        self.assertIsNone(build_enricher(FakeFlags()))

    def test_enabled_but_unconfigured_providers_are_skipped_with_a_warning(self):
        Config.GTI_API_KEY = None
        Config.SENTINEL_LOG_ANALYTICS_WORKSPACE_ID = None
        flags = FakeFlags(
            **{
                FF_FEATURE_THREAT_INTEL_GTI: True,
                FF_FEATURE_THREAT_INTEL_SENTINEL: True,
            }
        )
        with self.assertLogs("ardoq_sync.intel.enricher", "WARNING") as logs:
            self.assertIsNone(build_enricher(flags))
        self.assertEqual(len(logs.records), 2)

    def test_threat_intel_is_configured_exactly_when_an_enricher_is_built(self) -> None:
        for gti_on, key, sentinel_on, workspace in itertools.product((False, True), repeat=4):
            with self.subTest(gti=(gti_on, key), sentinel=(sentinel_on, workspace)):
                Config.GTI_API_KEY = "key" if key else None
                Config.SENTINEL_LOG_ANALYTICS_WORKSPACE_ID = (
                    "11111111-2222-3333-4444-555555555555" if workspace else None
                )
                flags = FakeFlags(
                    **{
                        FF_FEATURE_THREAT_INTEL_GTI: gti_on,
                        FF_FEATURE_THREAT_INTEL_SENTINEL: sentinel_on,
                    }
                )
                # An enabled provider without its setting is skipped with a warning.
                with (
                    patch("azure.identity.DefaultAzureCredential"),
                    patch("ardoq_sync.intel.enricher.logger"),
                ):
                    built = build_enricher(flags) is not None
                self.assertEqual(threat_intel_configured(flags), built)

    def test_configured_providers_are_built(self):
        Config.GTI_API_KEY = "key"
        Config.GTI_REQUEST_BUDGET = 10
        Config.SENTINEL_LOG_ANALYTICS_WORKSPACE_ID = "11111111-2222-3333-4444-555555555555"
        Config.SENTINEL_LOOKBACK_DAYS = 30
        flags = FakeFlags(
            **{
                FF_FEATURE_THREAT_INTEL_GTI: True,
                FF_FEATURE_THREAT_INTEL_SENTINEL: True,
            }
        )
        with (
            patch("azure.identity.DefaultAzureCredential") as credential,
            patch("ardoq_sync.intel.enricher.GTIClient", wraps=GTIClient) as gti,
        ):
            enricher = build_enricher(flags)
        credential.assert_called_once_with()
        gti.assert_called_once_with("key", request_budget=10)
        assert enricher is not None
        self.assertEqual(enricher.providers, [PROVIDER_GTI, PROVIDER_SENTINEL])
        assert enricher.gti is not None and enricher.sentinel is not None
        self.assertEqual(enricher.sentinel.lookback_days, 30)
        self.assertEqual((enricher.max_technologies, enricher.max_cves), (50, 200))

    def test_the_lookup_limits_come_from_the_settings(self):
        Config.GTI_API_KEY = "key"
        Config.THREAT_INTEL_MAX_TECHNOLOGIES = 120
        Config.THREAT_INTEL_MAX_CVES = 900
        enricher = build_enricher(FakeFlags(**{FF_FEATURE_THREAT_INTEL_GTI: True}))
        assert enricher is not None
        self.addCleanup(enricher.close)
        self.assertEqual((enricher.max_technologies, enricher.max_cves), (120, 900))

    def test_limits_one_tree_could_not_look_up_within_the_budget_are_warned_of(self):
        Config.GTI_API_KEY = "key"
        Config.GTI_REQUEST_BUDGET = 1000
        Config.THREAT_INTEL_MAX_TECHNOLOGIES = 120
        Config.THREAT_INTEL_MAX_CVES = 900
        flags = FakeFlags(**{FF_FEATURE_THREAT_INTEL_GTI: True})
        with self.assertLogs("ardoq_sync.intel.enricher", "WARNING") as logs:
            first = build_enricher(flags)
        assert first is not None
        self.addCleanup(first.close)
        self.assertIn("1020 technologies and CVE IDs", logs.output[0])
        Config.GTI_REQUEST_BUDGET = 1020
        with self.assertNoLogs("ardoq_sync.intel.enricher", "WARNING"):
            second = build_enricher(flags)
        assert second is not None
        self.addCleanup(second.close)


class TestLimitedTo(EnricherTestCase):
    def test_keeps_only_the_requested_providers(self):
        enricher = ThreatIntelEnricher(
            gti=fake_gti(), sentinel=MagicMock(spec=SentinelClient), threat_profile_id="profile-1"
        )
        limited = enricher.limited_to(["Sentinel"])
        self.assertEqual(limited.providers, ["Sentinel"])
        self.assertIsNone(limited.gti)
        self.assertEqual(limited.threat_profile_id, "profile-1")

    def test_refuses_a_provider_that_is_not_enabled(self):
        with self.assertRaises(ConfigurationError):
            ThreatIntelEnricher(gti=fake_gti()).limited_to(["GTI", "Sentinel"])
