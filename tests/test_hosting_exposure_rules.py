"""The rules of hosting and exposure, and the file they are read from (ADR 0076)."""

import json
import unittest
from importlib import resources
from typing import Any, Dict, Tuple

from ardoq_sync import identity_attributes
from ardoq_sync.connectors.network_exposure_sources import (
    AWS_API_GATEWAYS,
    OCI_UNREAD_ENTRY_POINTS,
)
from ardoq_sync.hosting_exposure import rules
from ardoq_sync.hosting_exposure.rules import HostingRulesError, load_rules, parse_rules


def shipped() -> Dict[str, Any]:
    text = resources.files("ardoq_sync.hosting_exposure").joinpath(rules.RULES_FILE)
    held: Dict[str, Any] = json.loads(text.read_text(encoding="utf-8"))
    return held


def changed(**values: Any) -> str:
    return json.dumps({**shipped(), **values})


def reason(**values: Any) -> Dict[str, Any]:
    return {
        "reason": "Some reason",
        "evidence": rules.STATED,
        "role": rules.ROLE_RESOURCE,
        "resourceTypes": [],
        "requires": [],
        **values,
    }


class TestTheShippedRules(unittest.TestCase):
    def test_the_relations_say_what_each_rests_on(self) -> None:
        held = load_rules()
        self.assertEqual(
            {relation.relationship_type: relation.basis for relation in held.relations},
            {
                "SUPPORTED_BY": rules.BASIS_OBSERVED,
                "RUNS_ON": rules.BASIS_DECLARED,
                "REALIZED_BY": rules.BASIS_DECLARED,
            },
        )
        self.assertEqual(held.relation_types, ("SUPPORTED_BY", "RUNS_ON", "REALIZED_BY"))

    def test_each_cloud_names_its_account(self) -> None:
        held = load_rules()
        self.assertEqual(
            {scope.source: scope.kind for scope in held.account_scopes},
            {"Azure": "Subscription", "AWS": "Account", "GCP": "Project", "OCI": "Compartment"},
        )
        for scope in held.account_scopes:
            self.assertIn(scope.source, held.running_sources)

    def test_the_reasons_are_read_in_order_and_every_role_ends_in_one(self) -> None:
        held = load_rules()
        found: Tuple[Tuple[str, str, str, Tuple[str, ...]], ...] = tuple(
            (rule.role, rule.reason, rule.evidence_word, rule.requires) for rule in held.reasons
        )
        self.assertEqual(
            found,
            (
                (rules.ROLE_PUBLIC_ADDRESS, "Public address", rules.STATED, ()),
                (rules.ROLE_ENTRY_POINT, "API gateway", rules.STATED, ()),
                (
                    rules.ROLE_ENTRY_POINT,
                    "Rule open to any source",
                    rules.INFERRED,
                    (rules.REQUIRES_PORTS,),
                ),
                (rules.ROLE_ENTRY_POINT, "Public entry point", rules.STATED, ()),
                (
                    rules.ROLE_RESOURCE,
                    "Rule open to any source",
                    rules.INFERRED,
                    (rules.REQUIRES_PORTS,),
                ),
                (
                    rules.ROLE_RESOURCE,
                    "Behind a public entry point",
                    rules.INFERRED,
                    (rules.REQUIRES_ENTRY_POINTS,),
                ),
                (rules.ROLE_RESOURCE, "Public network access", rules.STATED, ()),
            ),
        )
        # The gateway rule is the only one that asks for a type: the types the
        # exposure assessment calls a gateway, as a cleansed table holds them.
        self.assertEqual([bool(rule.resource_types) for rule in held.reasons].count(True), 1)
        aws = tuple(kind.replace("::", "-").lower() for kind in AWS_API_GATEWAYS)
        self.assertIn("apigateway", OCI_UNREAD_ENTRY_POINTS)
        self.assertEqual(
            held.reasons[1].resource_types,
            ("microsoft.apimanagement/service", *aws, "apigateway"),
        )

    def test_an_internal_host_name_ends_as_the_file_says(self) -> None:
        self.assertEqual(
            load_rules().ingress.internal_suffixes,
            (
                ".local",
                ".internal",
                ".svc",
                ".cluster",
                ".localhost",
                ".lan",
                ".corp",
                ".home",
                ".intranet",
                ".private",
            ),
        )

    def test_every_reason_is_one_word_of_the_closed_vocabulary(self) -> None:
        held = load_rules()
        self.assertEqual(
            held.reason_words,
            (
                "Public address",
                "API gateway",
                "Rule open to any source",
                "Public entry point",
                "Behind a public entry point",
                "Public network access",
                "Ingress with a public host name",
                "Load balancer service",
            ),
        )
        self.assertEqual(rules.EVIDENCE_WORDS, (rules.STATED, rules.INFERRED))
        self.assertEqual(held.ingress.evidence_word, rules.INFERRED)

    def test_the_privilege_levels_hold_the_one_counted_as_high(self) -> None:
        held = load_rules()
        self.assertEqual(held.privilege_levels[0], held.high_privilege)
        self.assertEqual(held.identity_sources, ("EntraID", "AwsIam", "GCPIdentity", "OCIIdentity"))

    def test_a_definition_and_a_policy_are_kinds_that_are_no_identity(self) -> None:
        held = load_rules()
        self.assertEqual(
            held.not_identity_kinds,
            (identity_attributes.KIND_ENTRA_APPLICATION, identity_attributes.KIND_OCI_POLICY),
        )
        self.assertLessEqual(set(held.not_identity_kinds), set(identity_attributes.IDENTITY_KINDS))
        self.assertEqual(parse_rules(changed(notIdentityKinds=[])).not_identity_kinds, ())

    def test_the_rules_are_read_once(self) -> None:
        self.assertIs(load_rules(), load_rules())


class TestWhatIsRefused(unittest.TestCase):
    def refused(self, text: str, saying: str) -> None:
        with self.assertRaisesRegex(HostingRulesError, saying):
            parse_rules(text)

    def test_text_that_is_no_rules_file(self) -> None:
        self.refused("{", "not valid JSON")
        self.refused("[]", "must hold exactly")
        self.refused(json.dumps({**shipped(), "more": 1}), "must hold exactly")
        missing = shipped()
        del missing["ingress"]
        self.refused(json.dumps(missing), "must hold exactly")
        self.refused(" " * (rules.MAX_RULES_BYTES + 1), "larger than")

    def test_a_word_a_statement_could_not_quote(self) -> None:
        for bad in ("it's", "a;b", "", "x" * 81, 7, None, "back\\slash", "caf\u00e9"):
            with self.subTest(word=bad):
                self.refused(changed(runningSources=[bad]), "runningSources")
                self.refused(changed(loadBalancerService={"reason": bad}), "loadBalancerService")
                self.refused(changed(exposureReasons=[reason(reason=bad)]), "reason")

    def test_a_list_that_is_none_too_long_or_repeats(self) -> None:
        self.refused(changed(runningSources="Azure"), "runningSources must be a list")
        self.refused(
            changed(runningSources=[f"S{n}" for n in range(rules.MAX_LISTED + 1)]),
            "runningSources must be a list",
        )
        self.refused(changed(runningSources=["Azure", "Azure"]), "names a value twice")
        # With no running source there is no statement to build.
        self.refused(changed(runningSources=[]), "runningSources must name a source")
        self.refused(changed(notIdentityKinds="OCI policy"), "notIdentityKinds must be a list")
        self.refused(changed(notIdentityKinds=["it's"]), "notIdentityKinds")
        self.refused(changed(notIdentityKinds=["OCI policy"] * 2), "names a value twice")
        missing = shipped()
        del missing["notIdentityKinds"]
        self.refused(json.dumps(missing), "must hold exactly")
        self.refused(changed(identitySources=["EntraID", "EntraID"]), "names a value twice")
        self.refused(changed(privilegeLevels=["High privilege"] * 2), "names a value twice")

    def test_a_relation_out_of_form(self) -> None:
        self.refused(changed(hostingRelations=[]), "must name a relationship type")
        self.refused(changed(hostingRelations=[{"type": "RUNS_ON"}]), "must hold exactly")
        self.refused(
            changed(hostingRelations=[{"type": "RUNS_ON", "basis": "guessed"}]), "must be one of"
        )
        twice = [{"type": "RUNS_ON", "basis": rules.BASIS_DECLARED}] * 2
        self.refused(changed(hostingRelations=twice), "names a value twice")

    def test_an_account_scope_out_of_form(self) -> None:
        self.refused(changed(accountScopes=[{"source": "Azure"}]), "must hold exactly")
        twice = [{"source": "Azure", "kind": "Subscription"}] * 2
        self.refused(changed(accountScopes=twice), "names a value twice")

    def test_a_reason_out_of_form(self) -> None:
        ends = [reason(role=role) for role in rules.ROLES]
        cases: Tuple[Tuple[Dict[str, Any], str], ...] = (
            ({"evidence": "Guessed"}, "must be one of"),
            ({"role": "Rule set"}, "must be one of"),
            ({"requires": ["luck"]}, "must be one of"),
            ({"requires": [rules.REQUIRES_PORTS] * 2}, "names a value twice"),
            ({"resourceTypes": ["Has Upper"]}, "not of its form"),
            ({"resourceTypes": ["a'b"]}, "not of its form"),
            ({"resourceTypes": ["a", "a"]}, "names a value twice"),
            ({"resourceTypes": "a"}, "must be a list"),
        )
        for values, saying in cases:
            with self.subTest(values=values):
                self.refused(changed(exposureReasons=[reason(**values), *ends]), saying)
        self.refused(changed(exposureReasons=[{"reason": "x"}, *ends]), "must hold exactly")
        many = [reason() for _ in range(rules.MAX_REASONS + 1)]
        self.refused(changed(exposureReasons=many), "must be a list")

    def test_a_role_that_could_be_left_without_a_reason(self) -> None:
        for role in rules.ROLES:
            others = [reason(role=other) for other in rules.ROLES if other != role]
            narrowed = (
                reason(role=role, requires=[rules.REQUIRES_PORTS]),
                reason(role=role, resourceTypes=["some/type"]),
            )
            with self.subTest(role=role):
                self.refused(changed(exposureReasons=others), f"must end the role {role}")
                for only in narrowed:
                    self.refused(
                        changed(exposureReasons=[only, *others]), f"must end the role {role}"
                    )

    def test_an_ingress_rule_out_of_form(self) -> None:
        held = shipped()["ingress"]
        self.refused(changed(ingress={**held, "evidence": "Seen"}), "must be one of")
        for bad in ("local", ".Local", ".a b", ".x|y", ".", 3):
            with self.subTest(suffix=bad):
                self.refused(
                    changed(ingress={**held, "internalHostSuffixes": [bad]}), "not of its form"
                )
        self.refused(changed(ingress={"reason": "x"}), "must hold exactly")

    def test_a_high_privilege_that_is_no_level(self) -> None:
        self.refused(changed(highPrivilege="Supreme"), "highPrivilege must be one of")


if __name__ == "__main__":
    unittest.main()
