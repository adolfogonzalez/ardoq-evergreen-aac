"""Whether the internet reaches a resource, and through what (ADR 0049).

The judgement is read, never assumed: a resource nobody read anything of is
Unknown, one whose rules were only partly read is Unknown, and only a resource
that says it has no public endpoint, or whose attachments are all known and none
is public, is Not exposed. The extractors are pure and keep no address; the
payloads here are shaped as the four clouds answered on 2026-12-18.
"""

import re
import time
import unittest
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture.network_exposure_catalogue import (
    EXPOSED,
    EXPOSURE_PUBLIC_ADDRESS,
    EXPOSURE_VALUES,
    INTERNET_COMPONENT_TYPE,
    INTERNET_RESOURCE_TYPE,
    NETWORK_EXPOSURE_ATTRIBUTES,
    NETWORK_EXPOSURE_BROADCASTS,
    NETWORK_EXPOSURE_FIELDS,
    NETWORK_EXPOSURE_REPORTS,
    NETWORK_EXPOSURE_SOURCES,
    NETWORK_EXPOSURE_TYPES,
    NETWORK_EXPOSURE_VIEWPOINTS,
    NOT_EXPOSED,
    ROLE_ATTACHMENT,
    ROLE_ENTRY_POINT,
    ROLE_INTERNET,
    ROLE_PUBLIC_ADDRESS,
    ROLE_RESOURCE,
    ROLE_RULE_SET,
    UNKNOWN,
)
from ardoq_sync.connectors import network_exposure as nx
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY, DEFAULT_TYPE_REGISTRY
from ardoq_sync.models import ResourceNode

OPEN_443 = [{"ports": "tcp/443", "source": "0.0.0.0/0"}]
ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b(?!/0)")

# (name, leaves, the keys other resources know it by, the application it names).
Record = Tuple[str, Optional[Mapping[str, Any]], Sequence[str], str]


def resource(
    name: str,
    leaves: Optional[Mapping[str, Any]] = None,
    keys: Sequence[str] = (),
    application: str = "",
) -> Record:
    return (name, leaves, keys or (name,), application)


def judged(*records: Record, on: bool = True) -> Dict[str, ResourceNode]:
    """The tree of ``records`` after judgement, each node by its name."""
    nodes = [ResourceNode(id="root", name="root", depth=0, source="Azure")]
    assessment = nx.Assessment(on)
    for name, leaves, keys, application in records:
        extra: Dict[str, Any] = {"dog_tag_apm": application} if application else {}
        nodes.append(
            ResourceNode(
                id=f"root#{name}",
                name=name,
                depth=2,
                source="Azure",
                parent_id="root",
                extra_fields=extra,
            )
        )
        assessment.note(f"root#{name}", leaves, *keys)
    assessment.finish(nodes, "root", "Azure")
    return {node.name: node for node in nodes}


def state(node: ResourceNode) -> Any:
    return node.extra_fields.get("internet_exposure")


def targets(tree: Mapping[str, ResourceNode], name: str) -> List[str]:
    by_id = {node.id: node.name for node in tree.values()}
    return [by_id[target] for target in tree[name].connections]


class JudgementTest(unittest.TestCase):
    def test_a_resource_nothing_was_read_of_is_unknown(self) -> None:
        tree = judged(resource("db"), resource("vm", {}))
        for name in ("db", "vm"):
            self.assertEqual(state(tree[name]), UNKNOWN)
            self.assertEqual(tree[name].extra_fields["exposure_role"], ROLE_RESOURCE)
            self.assertNotIn("exposure_path", tree[name].extra_fields)
        self.assertNotIn("Internet", tree)

    def test_a_resource_that_states_a_public_endpoint_is_exposed(self) -> None:
        tree = judged(resource("store", {"public": True, "label": "public network access"}))
        self.assertEqual(state(tree["store"]), EXPOSED)
        self.assertEqual(
            tree["store"].extra_fields["exposure_path"],
            "Internet -> store (public network access)",
        )
        internet = tree["Internet"]
        self.assertEqual(internet.id, "root#internet")
        self.assertEqual((internet.parent_id, internet.depth), ("root", 1))
        self.assertEqual(internet.resource_type, INTERNET_RESOURCE_TYPE)
        self.assertEqual(internet.extra_fields, {"exposure_role": ROLE_INTERNET})
        self.assertEqual(targets(tree, "Internet"), ["store"])

    def test_a_resource_that_states_no_public_endpoint_is_not_exposed(self) -> None:
        tree = judged(
            resource("vault", {"public": False}),
            resource("vm", {"closed": True}),
        )
        self.assertEqual(state(tree["vault"]), NOT_EXPOSED)
        self.assertEqual(state(tree["vm"]), NOT_EXPOSED)
        self.assertNotIn("Internet", tree)

    def test_a_public_address_is_exposed_only_through_an_open_rule(self) -> None:
        addressed = {"addressed": True, "closed": True, "label": "public IP address"}
        cases: List[Tuple[Mapping[str, Any], Sequence[Record], str]] = [
            (
                {**addressed, "ruled_by": ["sg"]},
                [resource("sg", {"role": ROLE_RULE_SET, "rules": OPEN_443})],
                EXPOSED,
            ),
            # The rule set was read and opens nothing to the whole internet.
            (
                {**addressed, "ruled_by": ["sg"]},
                [resource("sg", {"role": ROLE_RULE_SET, "rules": []})],
                NOT_EXPOSED,
            ),
            # No rule set is known: nothing says it is open or closed.
            (addressed, [], UNKNOWN),
            # A rule set it names was not read.
            ({**addressed, "ruled_by": ["sg-unread"]}, [], UNKNOWN),
            (
                {**addressed, "ruled_by": ["sg", "sg-unread"]},
                [resource("sg", {"role": ROLE_RULE_SET, "rules": []})],
                UNKNOWN,
            ),
            # Rules that may govern it could not be read, and none read is open.
            (
                {**addressed, "ruled_by": ["sg"], "rules_complete": False},
                [resource("sg", {"role": ROLE_RULE_SET, "rules": []})],
                UNKNOWN,
            ),
            # One open rule is enough, whatever else was not read.
            (
                {**addressed, "ruled_by": ["sg"], "rules_complete": False},
                [resource("sg", {"role": ROLE_RULE_SET, "rules": OPEN_443})],
                EXPOSED,
            ),
            # A rule set that says not all it opens was read.
            (
                {**addressed, "ruled_by": ["sg"]},
                [resource("sg", {"role": ROLE_RULE_SET, "rules": [], "rules_complete": False})],
                UNKNOWN,
            ),
        ]
        for leaves, others, expected in cases:
            with self.subTest(leaves=leaves, others=[other[0] for other in others]):
                tree = judged(resource("vm", leaves), *others)
                self.assertEqual(state(tree["vm"]), expected)
                if expected == EXPOSED:
                    fields = tree["vm"].extra_fields
                    self.assertEqual(fields["exposure_open_ports"], "tcp/443")
                    self.assertEqual(fields["exposure_source_range"], "0.0.0.0/0")
                    self.assertEqual(fields["exposure_path"], "Internet -> vm (public IP address)")
                    self.assertEqual(targets(tree, "Internet"), ["vm"])
                else:
                    self.assertNotIn("Internet", tree)
                    self.assertNotIn("exposure_path", tree["vm"].extra_fields)

    def test_a_public_address_keeps_its_address_for_the_curated_views_alone(self) -> None:
        tree = judged(
            resource(
                "ip", {"role": ROLE_PUBLIC_ADDRESS, "fronts": ["vm"], "address": "2001:db8::7"}
            ),
            resource("plain", {"role": ROLE_PUBLIC_ADDRESS, "fronts": []}),
            # Another role that names an address keeps none.
            resource("vm", {"closed": False, "address": "203.0.113.9"}),
        )
        self.assertEqual(tree["ip"].extra_fields[EXPOSURE_PUBLIC_ADDRESS], "2001:db8::7")
        for name in ("plain", "vm"):
            self.assertNotIn(EXPOSURE_PUBLIC_ADDRESS, tree[name].extra_fields)
        self.assertNotIn(EXPOSURE_PUBLIC_ADDRESS, NETWORK_EXPOSURE_ATTRIBUTES)
        self.assertNotIn(EXPOSURE_PUBLIC_ADDRESS, DEFAULT_ATTRIBUTE_REGISTRY)
        off = judged(
            resource("ip", {"role": ROLE_PUBLIC_ADDRESS, "fronts": [], "address": "203.0.113.9"}),
            on=False,
        )
        self.assertNotIn(EXPOSURE_PUBLIC_ADDRESS, off["ip"].extra_fields)

    def test_only_one_whole_address_is_ever_an_address(self) -> None:
        self.assertEqual(nx.public_address("203.0.113.7"), "203.0.113.7")
        self.assertEqual(nx.public_address(" 2001:DB8:0::7 "), "2001:db8::7")
        for unusable in (
            None,
            7,
            "",
            "host.example.com",
            "203.0.113.0/24",
            "203.0.113.7, 203.0.113.8",
        ):
            self.assertEqual(nx.public_address(unusable), "", unusable)
        self.assertEqual(nx.public_address("2" * (nx.MAX_ADDRESS + 1)), "")

    def test_an_address_with_a_zone_is_none(self) -> None:
        # What follows the mark of a zone is any text, and no public address has one.
        for zoned in ("fe80::1%eth0", "fe80::1%25eth0", "fe80::1%", "fe80::1%a name; of any kind"):
            self.assertEqual(nx.public_address(zoned), "", zoned)
            facts = nx.facts_of({"role": ROLE_PUBLIC_ADDRESS, "address": zoned})
            assert facts is not None
            self.assertEqual(facts.address, "", zoned)

    def test_the_longest_address_is_kept_and_one_character_more_is_not(self) -> None:
        longest = "0000:0000:0000:0000:0000:ffff:255.255.255.255"
        self.assertEqual(len(longest), nx.MAX_ADDRESS)
        self.assertEqual(nx.public_address(longest), "::ffff:255.255.255.255")
        # The same address with a space before it is an address, and over the bound.
        self.assertEqual(nx.public_address(" ::ffff:255.255.255.255"), "::ffff:255.255.255.255")
        self.assertEqual(nx.public_address(" " + longest), "")

    def test_what_a_record_holds_for_an_address_is_kept_only_as_an_address(self) -> None:
        for held in ("host.example.com", "203.0.113.7 and more", 7, ["203.0.113.7"], None):
            facts = nx.facts_of({"role": ROLE_PUBLIC_ADDRESS, "address": held})
            assert facts is not None
            self.assertEqual(facts.address, "", held)
        kept = nx.facts_of({"role": ROLE_PUBLIC_ADDRESS, "address": " 203.0.113.7 "})
        assert kept is not None
        self.assertEqual(kept.address, "203.0.113.7")

    def test_a_public_address_leads_through_an_attachment_to_its_resource(self) -> None:
        tree = judged(
            resource("ip", {"role": ROLE_PUBLIC_ADDRESS, "fronts": ["nic"]}),
            resource(
                "nic",
                {"role": ROLE_ATTACHMENT, "fronts": ["vm"], "groups": ["subnet"]},
            ),
            resource("nsg", {"role": ROLE_RULE_SET, "governs": ["subnet"], "rules": OPEN_443}),
            resource("vm", {"closed": True}),
            resource("spare", {"role": ROLE_PUBLIC_ADDRESS, "fronts": []}),
        )
        fields = tree["vm"].extra_fields
        self.assertEqual(state(tree["vm"]), EXPOSED)
        self.assertEqual(fields["exposure_path"], "Internet -> ip -> vm")
        self.assertEqual(fields["exposure_entry_points"], ["ip"])
        self.assertEqual(fields["exposure_open_ports"], "tcp/443")
        self.assertEqual(targets(tree, "Internet"), ["ip"])
        self.assertEqual(targets(tree, "ip"), ["vm"])
        self.assertEqual(state(tree["ip"]), EXPOSED)
        # An address attached to nothing leads nowhere.
        self.assertEqual(state(tree["spare"]), NOT_EXPOSED)
        self.assertEqual(tree["spare"].connections, [])
        self.assertEqual(tree["nic"].extra_fields, {"exposure_role": ROLE_ATTACHMENT})
        self.assertEqual(
            tree["nsg"].extra_fields,
            {
                "exposure_role": ROLE_RULE_SET,
                "exposure_open_ports": "tcp/443",
                "exposure_source_range": "0.0.0.0/0",
            },
        )

    def test_an_entry_point_passes_the_internet_on_to_what_it_fronts(self) -> None:
        tree = judged(
            resource("ip", {"role": ROLE_PUBLIC_ADDRESS, "fronts": ["lb"]}),
            resource(
                "lb", {"role": ROLE_ENTRY_POINT, "closed": True, "fronts": ["set", "set-closed"]}
            ),
            resource("set", {"closed": True, "ruled_by": ["nsg"]}),
            resource("set-closed", {"closed": True, "ruled_by": ["nsg-closed"]}),
            resource("nsg", {"role": ROLE_RULE_SET, "rules": OPEN_443}),
            resource("nsg-closed", {"role": ROLE_RULE_SET, "rules": []}),
            resource("inner", {"role": ROLE_ENTRY_POINT, "closed": True, "fronts": ["set"]}),
        )
        # With a public address and no rule set of its own, it takes what comes.
        self.assertEqual(state(tree["lb"]), EXPOSED)
        self.assertEqual(tree["lb"].extra_fields["exposure_path"], "Internet -> ip -> lb")
        self.assertEqual(state(tree["set"]), EXPOSED)
        self.assertEqual(tree["set"].extra_fields["exposure_path"], "Internet -> lb -> set")
        self.assertEqual(tree["set"].extra_fields["exposure_entry_points"], ["lb"])
        # Behind the same entry point, a rule set that opens nothing keeps it out.
        self.assertEqual(state(tree["set-closed"]), NOT_EXPOSED)
        # An entry point without a public address leads nobody in.
        self.assertEqual(state(tree["inner"]), NOT_EXPOSED)
        self.assertEqual(tree["inner"].connections, [])
        self.assertEqual(targets(tree, "Internet"), ["ip"])
        self.assertEqual(targets(tree, "ip"), ["lb"])
        self.assertEqual(targets(tree, "lb"), ["set", "set-closed"])

    def test_an_entry_point_that_states_it_is_public_or_private(self) -> None:
        tree = judged(
            resource("api", {"role": ROLE_ENTRY_POINT, "public": True, "label": "API gateway"}),
            resource("internal", {"role": ROLE_ENTRY_POINT, "public": False}),
            resource("unsaid", {"role": ROLE_ENTRY_POINT}),
            resource(
                "balancer",
                {"role": ROLE_ENTRY_POINT, "addressed": True, "ruled_by": ["sg"], "fronts": ["x"]},
            ),
            resource("sg", {"role": ROLE_RULE_SET, "rules": []}),
        )
        self.assertEqual(state(tree["api"]), EXPOSED)
        self.assertEqual(tree["api"].extra_fields["exposure_path"], "Internet -> api (API gateway)")
        self.assertEqual(state(tree["internal"]), NOT_EXPOSED)
        self.assertEqual(state(tree["unsaid"]), UNKNOWN)
        # Its own rule set opens nothing, so the address alone lets nobody in.
        self.assertEqual(state(tree["balancer"]), NOT_EXPOSED)
        self.assertEqual(targets(tree, "Internet"), ["api"])

    def test_a_way_in_that_leads_back_to_itself_adds_no_reference(self) -> None:
        tree = judged(
            resource("lb", {"role": ROLE_ENTRY_POINT, "public": True, "fronts": ["nic"]}),
            resource("nic", {"role": ROLE_ATTACHMENT, "fronts": ["lb"]}),
        )
        self.assertEqual(state(tree["lb"]), EXPOSED)
        self.assertEqual(tree["lb"].connections, [])

    def test_a_key_two_resources_answer_to_names_neither(self) -> None:
        tree = judged(
            resource("ip", {"role": ROLE_PUBLIC_ADDRESS, "fronts": ["shared"]}),
            resource("one", {"closed": True}, keys=("shared",)),
            resource("two", {"closed": True}, keys=("shared",)),
        )
        # The address is in use, by one of them: neither can be said to be closed.
        self.assertEqual(state(tree["one"]), UNKNOWN)
        self.assertEqual(state(tree["two"]), UNKNOWN)
        self.assertEqual(state(tree["ip"]), EXPOSED)
        self.assertEqual(targets(tree, "Internet"), ["ip"])
        self.assertEqual(tree["ip"].connections, [])

    def test_a_network_names_the_rule_sets_of_what_sits_in_it(self) -> None:
        tree = judged(
            resource("vm", {"addressed": True, "groups": ["subnet"]}),
            resource("subnet", {"role": ROLE_ATTACHMENT, "ruled_by": ["list"]}),
            resource("list", {"role": ROLE_RULE_SET, "rules": OPEN_443}),
        )
        self.assertEqual(state(tree["vm"]), EXPOSED)

    def test_open_ports_and_the_widest_source(self) -> None:
        def rules(*specs: Tuple[str, str]) -> List[Dict[str, str]]:
            return [{"ports": ports, "source": source} for ports, source in specs]

        cases: List[Tuple[List[Dict[str, str]], str, str]] = [
            (rules(("tcp/443", "::/0")), "tcp/443", "::/0"),
            (rules(("tcp/80", "::/0"), ("tcp/443", "0.0.0.0/0")), "tcp/443, tcp/80", "0.0.0.0/0"),
            (rules(("tcp/22", "0.0.0.0/0"), ("all", "0.0.0.0/0")), "all", "0.0.0.0/0"),
            (
                rules(*((f"tcp/{1000 + port}", "0.0.0.0/0") for port in range(25))),
                ", ".join(f"tcp/{1000 + port}" for port in range(20)) + " and 5 more",
                "0.0.0.0/0",
            ),
        ]
        for listed, ports, source in cases:
            with self.subTest(ports=ports):
                tree = judged(
                    resource("vm", {"addressed": True, "ruled_by": ["sg"]}),
                    resource("sg", {"role": ROLE_RULE_SET, "rules": listed}),
                )
                self.assertEqual(tree["vm"].extra_fields["exposure_open_ports"], ports)
                self.assertEqual(tree["vm"].extra_fields["exposure_source_range"], source)

    def test_a_rule_that_is_not_the_whole_internet_is_a_rule_nobody_understood(self) -> None:
        # A rule set keeps only rules open to the whole internet. Anything else
        # found among them, a public range included, closes nothing.
        narrow: List[Any] = [
            {"ports": "tcp/22", "source": "10.0.0.0/8"},
            {"ports": "tcp/22", "source": "203.0.113.0/24"},
            {"ports": "", "source": "0.0.0.0/0"},
            {"ports": 22, "source": "0.0.0.0/0"},
            "tcp/22",
        ]
        for odd in narrow:
            with self.subTest(rule=odd):
                tree = judged(
                    resource("vm", {"addressed": True, "ruled_by": ["sg"]}),
                    resource("sg", {"role": ROLE_RULE_SET, "rules": [odd]}),
                )
                self.assertEqual(state(tree["vm"]), UNKNOWN)
                self.assertNotIn("exposure_open_ports", tree["sg"].extra_fields)
        empty: List[Optional[List[Any]]] = [[], None]
        for rules in empty:
            tree = judged(
                resource("vm", {"addressed": True, "ruled_by": ["sg"]}),
                resource("sg", {"role": ROLE_RULE_SET, "rules": rules}),
            )
            self.assertEqual(state(tree["vm"]), NOT_EXPOSED)
        text = judged(
            resource("vm", {"addressed": True, "ruled_by": ["sg"]}),
            resource("sg", {"role": ROLE_RULE_SET, "rules": "tcp/22"}),
        )
        self.assertEqual(state(text["vm"]), UNKNOWN)

    def test_an_application_takes_the_worst_state_of_its_resources(self) -> None:
        tree = judged(
            resource("web", {"public": True}, application="APM1"),
            resource("db", {"public": False}, application="APM1"),
            resource("queue", None, application="APM2"),
            resource("cache", {"public": False}, application="APM2"),
            resource("vault", {"public": False}, application="APM3"),
            resource("loose", {"public": True}),
        )
        rolled = {
            name: node.extra_fields.get("application_internet_exposure")
            for name, node in tree.items()
        }
        self.assertEqual(
            rolled,
            {
                "root": None,
                "web": EXPOSED,
                "db": EXPOSED,
                "queue": UNKNOWN,
                "cache": UNKNOWN,
                "vault": NOT_EXPOSED,
                "loose": None,
                "Internet": None,
            },
        )

    def test_off_nothing_is_kept_or_said(self) -> None:
        tree = judged(resource("store", {"public": True}), on=False)
        self.assertEqual(tree["store"].extra_fields, {})
        self.assertEqual(list(tree), ["root", "store"])
        self.assertEqual(nx.Assessment(False).finish([], "root", "Azure"), 0)

    def test_two_judgements_of_one_tree_are_equal(self) -> None:
        records = (
            resource("ip", {"role": ROLE_PUBLIC_ADDRESS, "fronts": ["lb"]}),
            resource("lb", {"role": ROLE_ENTRY_POINT, "closed": True, "fronts": ["vm"]}),
            resource("vm", {"closed": True, "ruled_by": ["sg"]}, application="APM1"),
            resource("sg", {"role": ROLE_RULE_SET, "rules": OPEN_443}),
        )
        first, second = judged(*records), judged(*records)
        self.assertEqual(
            [(n.id, n.extra_fields, n.connections) for n in first.values()],
            [(n.id, n.extra_fields, n.connections) for n in second.values()],
        )
        self.assertEqual(nx.exposed_count(first.values()), 3)

    def test_every_state_and_text_is_bounded(self) -> None:
        tree = judged(
            resource("x" * 400, {"public": True, "label": "y" * 400}),
            resource("ip", {"role": ROLE_PUBLIC_ADDRESS, "fronts": ["vm"]}),
            *(
                resource(f"lb{n:02d}", {"role": ROLE_ENTRY_POINT, "public": True, "fronts": ["vm"]})
                for n in range(15)
            ),
            resource("vm", {"closed": True, "ruled_by": ["sg"]}),
            resource("sg", {"role": ROLE_RULE_SET, "rules": OPEN_443}),
        )
        # Cut between words: the name that crosses the bound is left out whole.
        self.assertEqual(tree["x" * 400].extra_fields["exposure_path"], "Internet ->")
        self.assertEqual(len(tree["vm"].extra_fields["exposure_entry_points"]), 10)
        for node in tree.values():
            if "internet_exposure" in node.extra_fields:
                self.assertIn(state(node), EXPOSURE_VALUES)

    def test_leaves_of_an_unexpected_shape_say_nothing(self) -> None:
        self.assertIsNone(nx.facts_of(None))
        self.assertIsNone(nx.facts_of(["public"]))
        junk: Dict[str, Any] = {
            "role": 7,
            "keys": "one",
            "public": "yes",
            "addressed": 1,
            "closed": "true",
            "label": ["x"],
            "fronts": {"a": 1},
            "groups": [None, 3, " Net "],
            "rules": {"ports": "all"},
            "rules_complete": None,
        }
        # Rules of a shape nobody understood are rules not read whole.
        facts = nx.facts_of(junk, [" Own ", None])
        assert facts is not None
        self.assertEqual(
            facts,
            nx.Facts(
                role=ROLE_RESOURCE, read=True, keys=("own",), groups=("net",), rules_complete=False
            ),
        )
        self.assertEqual(nx.key_of(5), "")
        long_list = [f"k{n}" for n in range(500)]
        bounded = nx.facts_of({"fronts": long_list, "rules": OPEN_443 * 500})
        assert bounded is not None
        self.assertEqual(len(bounded.fronts), nx.MAX_KEYS)
        self.assertEqual(len(bounded.rules), nx.MAX_RULES)

    def test_a_list_cut_short_can_open_a_resource_and_never_close_one(self) -> None:
        many = [f"k{n}" for n in range(nx.MAX_KEYS + 1)]
        cases: List[Tuple[str, nx.Facts]] = [
            ("fronts", nx.Facts(read=True, fronts=tuple(many[:-1]), targets_unread=True)),
            ("needs", nx.Facts(read=True, needs=tuple(many[:-1]), closed=False)),
            ("groups", nx.Facts(read=True, groups=tuple(many[:-1]), rules_complete=False)),
            ("ruled_by", nx.Facts(read=True, ruled_by=tuple(many[:-1]), rules_complete=False)),
        ]
        for name, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(nx.facts_of({name: many, "closed": name == "needs"}), expected)

    def test_the_rules_of_one_interface_do_not_close_another(self) -> None:
        # The interface that holds the address is governed by nothing that was
        # read; the closed rules belong to the other one.
        closed_rules = resource("sg", {"role": ROLE_RULE_SET, "rules": []})
        machine = resource("vm", {"closed": True, "needs": ["a", "b"]})
        private = resource(
            "b", {"role": ROLE_ATTACHMENT, "closed": True, "fronts": ["vm"], "ruled_by": ["sg"]}
        )

        def public(**more: Any) -> Record:
            leaves = {"role": ROLE_ATTACHMENT, "closed": True, "fronts": ["vm"], "addressed": True}
            return resource("a", {**leaves, **more})

        cases: List[Tuple[str, Sequence[Record], str]] = [
            ("the public interface has no rule set", [public(), private], UNKNOWN),
            ("its rule set was not read", [public(ruled_by=["gone"]), private], UNKNOWN),
            ("both are governed and closed", [public(ruled_by=["sg"]), private], NOT_EXPOSED),
            # The other interface did not come back: it may hold rules, or an address.
            ("an interface it names is missing", [public(ruled_by=["sg"])], UNKNOWN),
        ]
        for name, interfaces, expected in cases:
            with self.subTest(case=name):
                tree = judged(machine, closed_rules, *interfaces)
                self.assertEqual(state(tree["vm"]), expected)
        opened = resource("open", {"role": ROLE_RULE_SET, "rules": OPEN_443})
        tree = judged(machine, closed_rules, opened, public(ruled_by=["open"]), private)
        self.assertEqual(state(tree["vm"]), EXPOSED)

    def test_a_resource_counts_the_attachments_it_cannot_name(self) -> None:
        rules = resource("sg", {"role": ROLE_RULE_SET, "rules": []})

        def attachment(name: str, **more: Any) -> Record:
            leaves = {"role": ROLE_ATTACHMENT, "fronts": ["vm"], "ruled_by": ["sg"]}
            return resource(name, {**leaves, **more})

        machine = resource("vm", {"closed": True, "expects": 2})
        cases: List[Tuple[str, Sequence[Record], str]] = [
            ("both tied, none public", [attachment("a"), attachment("b")], NOT_EXPOSED),
            ("one of two tied", [attachment("a")], UNKNOWN),
            (
                "both tied, one public",
                [attachment("a", addressed=True), attachment("b")],
                NOT_EXPOSED,
            ),
            ("one of two tied, and it is public", [attachment("a", addressed=True)], UNKNOWN),
        ]
        for name, attachments, expected in cases:
            with self.subTest(case=name):
                self.assertEqual(state(judged(machine, rules, *attachments)["vm"]), expected)
        for odd in (True, "2", None, 2.0):
            facts = nx.facts_of({"closed": True, "expects": odd})
            assert facts is not None
            self.assertEqual(facts.expects, 0)

    def test_a_public_interface_tied_to_nothing_closes_no_resource(self) -> None:
        machine = resource("vm", {"closed": True})
        loose: List[Tuple[str, Mapping[str, Any], str]] = [
            ("tied to nothing", {"addressed": True, "targets_unread": True}, UNKNOWN),
            (
                "tied to a resource not in the tree",
                {"addressed": True, "fronts": ["gone"]},
                UNKNOWN,
            ),
            # Without an address it lets nobody in, whatever it is tied to.
            ("private and tied to nothing", {"targets_unread": True}, NOT_EXPOSED),
            # An interface attached to nothing at all fronts nothing.
            ("public and attached to nothing", {"addressed": True}, NOT_EXPOSED),
        ]
        for name, leaves, expected in loose:
            with self.subTest(case=name):
                tree = judged(machine, resource("nic", {"role": ROLE_ATTACHMENT, **leaves}))
                self.assertEqual(state(tree["vm"]), expected)

    def test_a_large_tree_is_judged_in_time_linear_in_its_size(self) -> None:
        # Measured near one second for 40,000 resources; the bound is for a
        # quadratic step, which takes minutes, not for a slow machine.
        count = 20_000
        records: List[Record] = [
            resource(f"nsg{n}", {"role": ROLE_RULE_SET, "governs": ["subnet"], "rules": OPEN_443})
            for n in range(200)
        ]
        for n in range(count):
            records.append(resource(f"vm{n}", {"closed": True, "needs": [f"nic{n}"]}))
            records.append(
                resource(
                    f"nic{n}",
                    {
                        "role": ROLE_ATTACHMENT,
                        "closed": True,
                        "fronts": [f"vm{n}"],
                        "addressed": n % 2 == 0,
                        "ruled_by": [f"nsg{n % 200}"],
                        "groups": ["subnet"],
                    },
                )
            )
        for n in range(count // 200):
            fronts = [f"nic{m}" for m in range(n * 200, n * 200 + 200)]
            records.append(
                resource(f"lb{n}", {"role": ROLE_ENTRY_POINT, "addressed": True, "fronts": fronts})
            )
        started = time.perf_counter()
        tree = judged(*records)
        self.assertLess(time.perf_counter() - started, 30.0)
        self.assertEqual(state(tree["vm0"]), EXPOSED)
        self.assertEqual(len(tree["Internet"].connections), count // 2 + count // 200)


class CatalogueTest(unittest.TestCase):
    def test_every_field_and_the_internet_type_are_in_the_default_registries(self) -> None:
        self.assertEqual(set(NETWORK_EXPOSURE_FIELDS), set(NETWORK_EXPOSURE_ATTRIBUTES))
        for attribute, name in NETWORK_EXPOSURE_FIELDS.items():
            self.assertEqual(DEFAULT_ATTRIBUTE_REGISTRY[attribute], name)
        self.assertEqual(
            NETWORK_EXPOSURE_TYPES,
            {f"{source}_InternetBoundary_1": "Internet" for source in NETWORK_EXPOSURE_SOURCES},
        )
        for key in NETWORK_EXPOSURE_TYPES:
            self.assertEqual(DEFAULT_TYPE_REGISTRY[key], INTERNET_COMPONENT_TYPE)

    def test_one_report_and_one_broadcast_for_each_cloud(self) -> None:
        self.assertEqual(
            [(name, role) for name, role, _, _ in NETWORK_EXPOSURE_REPORTS],
            [
                ("Internet Exposure - Azure", "azure"),
                ("Internet Exposure - AWS", "aws"),
                ("Internet Exposure - Google Cloud", "gcp"),
                ("Internet Exposure - OCI", "oci"),
            ],
        )
        names = set(NETWORK_EXPOSURE_FIELDS.values()) | {"Dog_Tag_APM"}
        for _, _, columns, products in NETWORK_EXPOSURE_REPORTS:
            self.assertEqual(set(columns) - names, set())
            # Wanted only with the flag on, as a ServiceNow product is (ADR 0032).
            self.assertEqual(products, ("exposure",))
        self.assertEqual(
            [
                (broadcast[2], broadcast[3], broadcast[5])
                for broadcast in NETWORK_EXPOSURE_BROADCASTS
            ],
            [(role, "Internet_Exposure", EXPOSED) for role in ("azure", "aws", "gcp", "oci")],
        )
        (viewpoint,) = NETWORK_EXPOSURE_VIEWPOINTS
        self.assertEqual(viewpoint[2][0], INTERNET_COMPONENT_TYPE)
        self.assertIn("connects", viewpoint[3])


if __name__ == "__main__":
    unittest.main()
