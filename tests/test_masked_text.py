"""Free text as a masked environment holds it (ADR 0061): a value with a shape
is found before any name of the tree and replaced whole, and a name is found
however it is cased and however its letters are written.

Every name, address and identifier here is a made-up one.
"""

import dataclasses
import json
import unicodedata
import unittest
from typing import Any, List, Mapping

from _catalog_doubles import doubled
from _testsupport import make_node
from test_manager import StubConnector, bare_manager
from test_masked_client import DEV, KEY, MASKING_ON, PROD, QA, WS, Deployment
from test_masked_runs import FlatRuns

from ardoq_sync.config import Config
from ardoq_sync.masking.names import MAX_NAME_WORDS, NamesInText, folded, word_spans
from ardoq_sync.masking.pseudonyms import Pseudonymizer
from ardoq_sync.models import ResourceNode, with_digest

MASKER = Pseudonymizer(bytes.fromhex(KEY))
SERVER = "edgefake01"
TENANT = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
ACCOUNT = "123456789012"


def account() -> ResourceNode:
    return make_node("acct", "Payments Fake", source="AWS", resource_type="Account")


def instance(node_id: str, name: str, **more: Any) -> ResourceNode:
    return make_node(
        node_id, name, depth=1, source="AWS", parent_id="acct", resource_type="Instance", **more
    )


def finding(node_id: str, name: str, description: str = "", **more: Any) -> ResourceNode:
    return make_node(
        node_id,
        name,
        depth=1,
        source="AWS",
        parent_id="acct",
        resource_type="SecurityFinding",
        description=description,
        **more,
    )


def first_line(component: Mapping[str, Any]) -> str:
    return str(component.get("description") or "").split("\n")[0]


class TestAValueWithAShapeInText(unittest.TestCase):
    """What has a shape is found in the text as it is, and a name of the tree
    is replaced inside it only where it holds the whole of it."""

    def masked(self, text: str, names: Mapping[str, str]) -> str:
        return NamesInText(names).replaced(text, MASKER.shaped(text))

    def test_a_host_under_a_suffix_a_component_is_named_keeps_its_shape(self) -> None:
        for suffix in ("prod", "corp", "lab", "internal"):
            with self.subTest(suffix=suffix):
                text = f"Runs on web01.{suffix} and db-1.corp.example.{suffix}, in {suffix}."
                shown = self.masked(text, {suffix: "masked-000000000001"})
                self.assertEqual(
                    shown, MASKER.text(text).replace(f"in {suffix}.", "in masked-000000000001.")
                )
                self.assertNotIn("db-1", shown)
                self.assertNotIn("example", shown)

    def test_an_address_is_not_taken_apart_by_a_component_named_as_a_number(self) -> None:
        text = "Rack 10, row 172. Listens on 10.20.30.40 and 172.16.5.4/24"
        shown = self.masked(text, {"10": "masked-00000000000a", "172": "masked-00000000000b"})
        self.assertEqual(
            shown,
            f"Rack masked-00000000000a, row masked-00000000000b. Listens on "
            f"{MASKER.address('10.20.30.40')} and {MASKER.address('172.16.5.4/24')}",
        )

    def test_every_shape_is_replaced_as_the_scrub_alone_replaces_it(self) -> None:
        names = {
            word: f"masked-{index:012x}"
            for index, word in enumerate(
                ("a", "example", "aws", "fake", "0f1e2d3c", "iam", "rg"), 1
            )
        }
        texts = (
            "mail fake.owner@a.example.com now",
            f"tenant {TENANT} and account {ACCOUNT}",
            f"arn:aws:iam::{ACCOUNT}:role/fake",
            f"/subscriptions/{TENANT}/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/fake",
            "projects/fake-proj-123456/zones/a/instances/fake",
            "2001:db8:85a3::8a2e:370:7334",
        )
        for text in texts:
            with self.subTest(text=text):
                self.assertEqual(self.masked(text, names), MASKER.text(text))

    def test_a_name_that_holds_the_whole_of_a_value_is_replaced_as_the_name(self) -> None:
        names = {
            "web01.prod": "masked-00000000000c",
            "gateway 10.20.30.40 east": "masked-00000000000d",
        }
        self.assertEqual(self.masked("on web01.prod.", names), "on masked-00000000000c.")
        self.assertEqual(
            self.masked("via gateway 10.20.30.40 east today", names),
            "via masked-00000000000d today",
        )
        # A name that holds a part of a value and something else is none there.
        self.assertEqual(
            self.masked("see east 10.20.30.40", {"east 10": "masked-00000000000e"}),
            f"see east {MASKER.address('10.20.30.40')}",
        )

    def test_a_name_that_begins_inside_a_value_is_none_there(self) -> None:
        # The name that ends the value is not found, and the one after it is.
        names = {"40 east": "masked-00000000000e", "east": "masked-00000000000f"}
        self.assertEqual(
            self.masked("see 10.20.30.40 east", names),
            f"see {MASKER.address('10.20.30.40')} masked-00000000000f",
        )

    def test_a_name_that_begins_where_a_value_ends_is_found(self) -> None:
        name = "\u670d\u52a1"
        self.assertEqual(
            self.masked(f"10.20.30.40{name}", {name: "masked-00000000000e"}),
            f"{MASKER.address('10.20.30.40')}masked-00000000000e",
        )

    def test_the_bracket_of_a_name_is_left_to_the_value_that_holds_it(self) -> None:
        names = NamesInText({"(east)": "M1"})
        self.assertEqual(names.replaced("ab12(east) x", [(0, 5, "S")]), "SM1 x")
        self.assertEqual(names.replaced("(east)zz x", [(5, 8, "S")]), "M1S x")
        self.assertEqual(names.replaced("ab12 (east) x", [(0, 4, "S")]), "S M1 x")

    def test_the_shapes_of_a_text_are_what_the_scrub_replaces(self) -> None:
        text = f"a@b.example.com, {TENANT}, web01.corp and 10.1.2.3 but not web01"
        rebuilt: List[str] = []
        kept = 0
        for start, end, shown in MASKER.shaped(text):
            rebuilt.extend((text[kept:start], shown))
            kept = end
        self.assertEqual("".join((*rebuilt, text[kept:])), MASKER.text(text))
        self.assertEqual(len(MASKER.shaped(text)), 4)
        self.assertEqual(MASKER.shaped("no value here"), [])


class TestNamesFoundHoweverTheyAreWritten(unittest.TestCase):
    def test_a_name_is_found_whatever_its_capitals_and_accents(self) -> None:
        composed = unicodedata.normalize("NFC", "caf\u00e9fake")
        decomposed = unicodedata.normalize("NFD", composed)
        self.assertNotEqual(composed, decomposed)
        names = NamesInText({SERVER: "M1", composed: "M2", "Fake Srv": "M3"})
        self.assertEqual(names.replaced("EDGEFAKE01, Edgefake01 and edgefake01"), "M1, M1 and M1")
        self.assertEqual(names.replaced(f"{decomposed} and {composed.upper()}"), "M2 and M2")
        self.assertEqual(names.replaced("fake srv, FAKE SRV"), "M3, M3")
        # Still only as whole words.
        self.assertEqual(names.replaced("EDGEFAKE01S xedgefake01"), "EDGEFAKE01S xedgefake01")

    def test_the_name_written_as_the_text_has_it_is_taken_first(self) -> None:
        names = NamesInText({"Web01": "M1", "web01": "M2"})
        self.assertEqual(names.replaced("Web01 web01 WEB01"), "M1 M2 M1")

    def test_names_added_after_the_first_never_replace_one_of_them(self) -> None:
        names = NamesInText({"web01": "M1"}).and_names({"web01": "M9", "db02": "M2"})
        self.assertEqual(names.replaced("web01 and db02"), "M1 and M2")

    def test_a_vendor_word_no_component_is_named_stays_however_it_is_cased(self) -> None:
        names = NamesInText({"web": "M1"})
        self.assertEqual(names.replaced("AWS aws Aws WEB"), "AWS aws Aws M1")

    def test_a_mark_belongs_to_the_letter_before_it(self) -> None:
        decomposed = "cafe\u0301"
        self.assertEqual(word_spans(f"at {decomposed}fake now"), [(0, 2), (3, 12), (13, 16)])
        self.assertEqual(
            NamesInText({"cafe": "M1"}).replaced(f"at {decomposed} now"), f"at {decomposed} now"
        )
        self.assertEqual(folded(decomposed), "caf\u00e9")

    def test_a_word_in_another_script_ends_a_latin_one(self) -> None:
        names = NamesInText({SERVER: "M1"})
        texts = (
            "\u670d\u52a1\u5668edgefake01\u5df2\u4e0b\u7ebf",
            "\u30b5\u30fc\u30d0\u30fcedgefake01\u306f\u505c\u6b62",
            "\uc11c\ubc84edgefake01\uc5d0\uc11c",
            "\u0e40\u0e0b\u0e34\u0e23\u0e4c\u0e1f\u0e40\u0e27\u0e2d\u0e23\u0e4cedgefake01\u0e25\u0e48\u0e21",
            "\u0441\u0435\u0440\u0432\u0435\u0440edgefake01\u0443\u043f\u0430\u043b",
        )
        for text in texts:
            with self.subTest(text=ascii(text)):
                self.assertEqual(names.replaced(text), text.replace(SERVER, "M1"))
        # A Latin letter with an accent goes on with the word, and so do digits.
        self.assertEqual(
            names.replaced("edgefake01\u00e9 edgefake012"), "edgefake01\u00e9 edgefake012"
        )
        # A name in another script is found between Latin words and digits.
        other = NamesInText({"\u652f\u4ed8": "M2", "\u0441\u0435\u0440\u0432\u0435\u044001": "M3"})
        self.assertEqual(other.replaced("db\u652f\u4ed8db"), "dbM2db")
        self.assertEqual(
            other.replaced(
                "\u0441\u0435\u0440\u0432\u0435\u044001 \u0441\u0435\u0440\u0432\u0435\u0440012"
            ),
            "M3 \u0441\u0435\u0440\u0432\u0435\u0440012",
        )

    def test_a_letter_in_its_form_of_another_width_or_use_is_the_letter(self) -> None:
        names = NamesInText({SERVER: "M1", "kfake01": "M2", "\u00e5fake": "M3"})
        wide = "\uff25\uff44\uff47\uff45\uff46\uff41\uff4b\uff45\uff10\uff11"
        self.assertEqual(folded(wide), SERVER)
        self.assertEqual(names.replaced(f"on {wide} now"), "on M1 now")
        # The Kelvin sign is a K and the Angstrom sign an A with a ring.
        self.assertEqual(names.replaced("on \u212aFAKE01 now"), "on M2 now")
        self.assertEqual(names.replaced("on \u212bFAKE now"), "on M3 now")
        self.assertEqual(word_spans(f"a{wide}b"), [(0, 12)])

    def test_the_dotted_and_the_dotless_i_are_an_i(self) -> None:
        names = NamesInText({"istanbulfake": "M1", "DIYARBAKIRFAKE": "M2"})
        self.assertEqual(folded("\u0130stanbul"), "istanbul")
        self.assertEqual(folded("d\u0131yarbak\u0131r"), "diyarbakir")
        self.assertEqual(
            names.replaced("\u0130STANBULFAKE, \u0130stanbulfake and ISTANBULFAKE"),
            "M1, M1 and M1",
        )
        self.assertEqual(names.replaced("at diyarbak\u0131rfake"), "at M2")

    def test_a_sharp_s_is_two_of_them(self) -> None:
        # The case fold of a letter, which is more than its small form.
        names = NamesInText({"stra\u00dfefake": "M1"})
        self.assertEqual(names.replaced("STRASSEFAKE strassefake"), "M1 M1")

    def test_a_name_that_begins_with_a_digit_is_found_after_another_script(self) -> None:
        names = NamesInText({"2fake": "M1"})
        text = "\u670d\u52a1\u56682fake\u5df2\u4e0b\u7ebf"
        self.assertEqual(names.replaced(text), text.replace("2fake", "M1"))
        self.assertEqual(word_spans("\u56682fake"), [(0, 1), (1, 6)])
        # In Latin letters a digit goes on with the word.
        self.assertEqual(names.replaced("web2fake"), "web2fake")
        # A number is a word of its own between letters of another script.
        number = NamesInText({"4711": "M2"})
        self.assertEqual(
            number.replaced("\u65e5\u672c4711\u65e5\u672c"), "\u65e5\u672cM2\u65e5\u672c"
        )
        self.assertEqual(number.replaced("web4711 4711web x4711x"), "web4711 4711web x4711x")
        self.assertEqual(word_spans("12\u0301\u65e5"), [(0, 3), (3, 4)])

    def test_a_name_with_an_invisible_character_inside_it_is_not_found(self) -> None:
        # A known limit: a soft hyphen or a zero-width joiner inside a word
        # ends it, as any character that is no letter does.
        names = NamesInText({"webfake": "M1"})
        for text in ("web\u00adfake", "web\u200dfake", "web\u200bfake"):
            with self.subTest(text=ascii(text)):
                self.assertEqual(names.replaced(text), text)

    def test_a_mark_before_any_letter_begins_no_word(self) -> None:
        self.assertEqual(word_spans("\u0301webfake x"), [(1, 8), (9, 10)])
        self.assertEqual(NamesInText({"webfake": "M1"}).replaced("\u0301webfake"), "\u0301M1")

    def test_a_text_that_is_a_name_is_replaced_whole_however_long(self) -> None:
        long = " ".join(f"w{number}fake" for number in range(MAX_NAME_WORDS + 6))
        names = NamesInText({long: "M1", "--": "M2"})
        self.assertEqual(names.replaced(long), "M1")
        # A known limit: among other words, a name of more words than a text
        # is read for is not found.
        self.assertEqual(names.replaced(f"see {long}"), f"see {long}")
        fits = " ".join(f"w{number}fake" for number in range(MAX_NAME_WORDS))
        self.assertEqual(NamesInText({fits: "M1"}).replaced(f"see {fits} now"), "see M1 now")

    def test_what_a_text_is_compared_as_is_one_form(self) -> None:
        # A letter that stands for a capital one is that letter, small.
        self.assertEqual(folded("\u210bFAKE"), "hfake")
        # What a case fold takes apart is put together again.
        self.assertEqual(folded("J\u030cfake"), "\u01f0fake")
        self.assertEqual(folded("\u01f0FAKE"), "\u01f0fake")
        self.assertEqual(folded("EdgeFake01"), "edgefake01")

    def test_words_are_found_as_before_in_ascii(self) -> None:
        self.assertEqual(word_spans("a_b c-1 (d)"), [(0, 1), (2, 3), (4, 5), (6, 7), (9, 10)])
        self.assertEqual(word_spans(""), [])


class TestIdentifiersThatEndAlike(Deployment):
    """A UUID and an AWS account show their last four characters in text and
    in a field, and two that end alike stay two components: a name keeps the
    keyed pseudonym that tells it apart."""

    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = {
            **Config.ATTRIBUTE_REGISTRY,
            "entra_home_tenant": "Entra_Home_Tenant",
            "business_description": "Business_Description",
        }
        self.deploy(PROD, DEV)

    def pushed_twice(self, nodes: List[ResourceNode]) -> None:
        self.multi(MASKING_ON).push_model_tree(nodes, WS)
        ids = self.ids(DEV)
        self.multi(MASKING_ON).push_model_tree(nodes, WS)
        # The second run finds every component the first made, and makes none.
        self.assertEqual(self.ids(DEV), ids)
        self.assertEqual(len(ids), len(nodes))

    def parent_of(self, name: str) -> str:
        held = self.held(DEV)
        by_id = {component["_id"]: component["name"] for component in held.values()}
        return str(by_id[held[name]["parent"]])

    def test_two_accounts_that_end_alike_stay_two(self) -> None:
        first, second = "111122223333", "444455553333"
        # Two peers the tree holds no component of, that end alike too.
        peers = ("777788883333", "999900003333")
        nodes: List[ResourceNode] = []
        for index, number in enumerate((first, second)):
            nodes.append(make_node(f"a{index}", number, source="AWS", resource_type="Account"))
            raised = finding(f"f{index}", f"Peering to {peers[index]}", f"In account {number}")
            nodes.append(dataclasses.replace(raised, parent_id=f"a{index}"))
        peer = instance("i0", "vm-fake-01", description=f"Peers with {second}")
        nodes.append(dataclasses.replace(peer, parent_id="a0"))
        self.pushed_twice(nodes)
        held = self.held(DEV)
        accounts = [MASKER.name(first), MASKER.name(second)]
        findings = [f"Peering to {MASKER.identifier(peer)}" for peer in peers]
        self.assertEqual(sorted(held), sorted([*accounts, *findings, MASKER.name("vm-fake-01")]))
        for account_name, finding_name in zip(accounts, findings, strict=True):
            self.assertEqual(self.parent_of(finding_name), account_name)
            self.assertEqual(first_line(held[finding_name]), "In account ********3333")
        self.assertEqual(self.parent_of(MASKER.name("vm-fake-01")), accounts[0])
        self.assertEqual(first_line(held[MASKER.name("vm-fake-01")]), "Peers with ********3333")
        for real in ("11112222", "44445555", "77778888", "99990000"):
            self.assertNotIn(real, self.sent(DEV))
        self.assertIn(first, self.held(PROD))

    def test_a_name_its_own_text_repeats_keeps_its_keyed_identifier(self) -> None:
        # The name and the text are the same words; the name tells the
        # component apart and the text is read, so each has its own form.
        peer, other = "777788883333", "999900003333"
        account = make_node("a0", "111122223333", source="AWS", resource_type="Account")
        raised = finding("f0", f"Peering to {peer}", f"Peering to {peer}")
        # A name told apart by its region, whose text names what it was.
        apart = finding("f1", f"Peering to {other} (eu-west-1)", f"Peering to {other} is down")
        nodes = [dataclasses.replace(node, parent_id="a0") for node in (raised, apart)]
        self.pushed_twice([account, *nodes])
        held = self.held(DEV)
        name = f"Peering to {MASKER.identifier(peer)}"
        self.assertIn(name, held)
        self.assertEqual(first_line(held[name]), "Peering to ********3333")
        name = f"Peering to {MASKER.identifier(other)} (eu-west-1)"
        self.assertIn(name, held)
        self.assertEqual(first_line(held[name]), "Peering to ********3333 is down")

    def test_two_subscriptions_that_end_alike_stay_two(self) -> None:
        first = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
        second = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8be1f0"
        tenant = "11111111-2222-3333-4444-555555559999"
        nodes: List[ResourceNode] = []
        for index, subscription in enumerate((first, second)):
            nodes.append(
                make_node(f"s{index}", subscription, source="Azure", resource_type="Subscription")
            )
            nodes.append(
                make_node(
                    f"r{index}",
                    f"zone {subscription}",
                    depth=1,
                    source="Azure",
                    parent_id=f"s{index}",
                    resource_type="Region",
                    # The region names itself, and so its subscription.
                    description=f"Region of zone {subscription}",
                    extra_fields={
                        "entra_home_tenant": tenant,
                        "business_description": f"Billed to {subscription}",
                    },
                )
            )
        self.pushed_twice(nodes)
        held = self.held(DEV)
        subscriptions = [MASKER.name(first), MASKER.name(second)]
        regions = [f"zone {name}" for name in subscriptions]
        self.assertEqual(sorted(held), sorted([*subscriptions, *regions]))
        shown = "********-****-****-****-********e1f0"
        for subscription_name, region_name in zip(subscriptions, regions, strict=True):
            region = held[region_name]
            self.assertEqual(self.parent_of(region_name), subscription_name)
            self.assertEqual(first_line(region), f"Region of zone {shown}")
            fields = region["customFields"]
            self.assertEqual(fields["Business_Description"], f"Billed to {shown}")
            self.assertEqual(fields["Entra_Home_Tenant"], "********-****-****-****-********9999")
        for real in ("0f1e2d3c", "9a8b7c6d", "a5b4c3d2", "11111111"):
            self.assertNotIn(real, self.sent(DEV))


class TestTextSentToAMaskedEnvironment(Deployment):
    """Every place a text is built for a masked environment finds what has a
    shape first: a description, a name that is kept, a text field and the
    description of a component the model no longer names."""

    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = {
            **Config.ATTRIBUTE_REGISTRY,
            "asset_tag": "Asset_Tag",
            "aws_iam_unique_id": "AWS_IAM_Unique_ID",
            "entra_home_tenant": "Entra_Home_Tenant",
            "business_description": "Business_Description",
        }
        self.deploy(DEV)

    def test_a_cluster_named_as_a_suffix_leaves_the_hosts_under_it_whole(self) -> None:
        for name in ("prod", "corp", "lab", "internal"):
            with self.subTest(name=name):
                for server in self.servers.values():
                    server.components.clear()
                    server.batch_requests.clear()
                text = f"Runs on web01.{name} and db-1.corp.example.{name}"
                nodes = [
                    make_node("k", name, source="Kubernetes", resource_type="KubernetesCluster"),
                    make_node(
                        "ns",
                        f"{name}/payments on web01.{name}",
                        depth=1,
                        source="Kubernetes",
                        parent_id="k",
                        resource_type="KubernetesNamespace",
                        description=text,
                        extra_fields={"business_description": text},
                    ),
                ]
                self.multi(MASKING_ON).push_model_tree(nodes, WS)
                cluster = MASKER.name(name)
                host = MASKER.name(f"web01.{name}")
                held = self.held(DEV)[f"{cluster}/payments on {host}"]
                self.assertEqual(first_line(held), MASKER.text(text))
                self.assertEqual(held["customFields"]["Business_Description"], MASKER.text(text))
                sent = self.sent(DEV)
                for real in ("web01", "db-1", "example"):
                    self.assertNotIn(real, sent)

    def test_a_field_value_or_a_name_that_is_a_number_leaves_addresses_whole(self) -> None:
        text = "Type A server, rack 10. Listens on 10.20.30.40 and 172.16.5.4"
        nodes = [
            account(),
            instance("h0", "172"),
            instance("h1", "vm-fake-01", description=text, extra_fields={"asset_tag": "10"}),
        ]
        self.multi(MASKING_ON).push_model_tree(nodes, WS)
        shown = first_line(self.held(DEV)[MASKER.name("vm-fake-01")])
        self.assertEqual(
            shown,
            f"Type A server, rack {MASKER.identifier('10')}. Listens on "
            f"{MASKER.address('10.20.30.40')} and {MASKER.address('172.16.5.4')}",
        )
        for real in ("20.30.40", "16.5.4"):
            self.assertNotIn(real, self.sent(DEV))

    def test_a_name_kept_as_it_is_loses_what_has_a_shape(self) -> None:
        region = f"zone {ACCOUNT} {TENANT} TAGFAKE77"
        nodes = [
            make_node("acct", "Payments Fake", source="Azure", resource_type="Subscription"),
            make_node(
                "r1", region, depth=1, source="Azure", parent_id="acct", resource_type="Region"
            ),
            make_node(
                "h1",
                "vm-fake-01",
                depth=2,
                source="Azure",
                parent_id="r1",
                resource_type="VirtualMachine",
                extra_fields={"asset_tag": "TAGFAKE77"},
            ),
        ]
        self.multi(MASKING_ON).push_model_tree(nodes, WS)
        shown = (
            f"zone {MASKER.identifier(ACCOUNT)} {MASKER.identifier(TENANT)} "
            f"{MASKER.identifier('TAGFAKE77')}"
        )
        self.assertIn(shown, self.held(DEV))
        for real in (ACCOUNT, TENANT, "TAGFAKE77"):
            self.assertNotIn(real, self.sent(DEV))
        # A name of that kind with nothing to find in it is sent as it is.
        plain = [
            nodes[0],
            make_node(
                "r2",
                "westeurope",
                depth=1,
                source="Azure",
                parent_id="acct",
                resource_type="Region",
            ),
        ]
        self.multi(MASKING_ON).push_model_tree(plain, WS)
        self.assertIn("westeurope", self.held(DEV))

    def test_a_mail_address_a_field_holds_is_shown_in_text_as_an_address(self) -> None:
        mail = "fake.owner@example.com"
        nodes = [
            account(),
            instance("h1", "vm-fake-01", extra_fields={"technology_owner": mail, "asset_tag": ""}),
            finding("f1", "Review access", f"Ask {mail} first"),
        ]
        self.multi(MASKING_ON).push_model_tree(nodes, WS)
        self.assertEqual(
            first_line(self.held(DEV)["Review access"]), f"Ask {MASKER.email(mail)} first"
        )

    def test_what_the_model_no_longer_names_is_masked_whole_with_its_shapes(self) -> None:
        text = "Edge of web01.prod at 10.20.30.40, beside prod"
        present = [
            account(),
            instance("p", "prod"),
            instance("n", "10"),
            instance("gone", "vm-gone-fake", description=text),
            *(instance(f"v{number}", f"vm-filler-{number:02d}") for number in range(12)),
        ]
        marks = self.run_once(None, present, {})
        marks = self.run_once(None, [node for node in present if node.id != "gone"], marks)
        self.assertEqual(sorted(marks), ["vm-gone-fake"])
        start = len(self.servers[DEV].batch_requests)
        self.run_once(MASKING_ON, [node for node in present if node.id != "gone"], marks, days=1)
        held = self.held(DEV)[MASKER.name("vm-gone-fake")]
        self.assertEqual(
            first_line(held),
            f"Edge of {MASKER.name('web01.prod')} at {MASKER.address('10.20.30.40')}, "
            f"beside {MASKER.name('prod')}",
        )
        sent = json.dumps(self.servers[DEV].batch_requests[start:])
        for real in ("web01", "20.30.40", "vm-gone-fake"):
            self.assertNotIn(real, sent)

    def test_what_the_model_no_longer_names_keeps_a_word_for_no_value_it_is_named(self) -> None:
        # Named, whole, a source's word for having no value, it is masked as a
        # name; the word in its description and its text fields is no name.
        text = "Owner unknown; Unknown since then."
        present = [
            account(),
            instance(
                "gone", "Unknown", description=text, extra_fields={"business_description": text}
            ),
            *(instance(f"v{number}", f"vm-filler-{number:02d}") for number in range(12)),
        ]
        marks = self.run_once(None, present, {})
        marks = self.run_once(None, [node for node in present if node.id != "gone"], marks)
        self.assertEqual(sorted(marks), ["Unknown"])
        self.run_once(MASKING_ON, [node for node in present if node.id != "gone"], marks, days=1)
        self.assertNotIn("Unknown", self.held(DEV))
        held = self.held(DEV)[MASKER.name("Unknown")]
        self.assertEqual(first_line(held), text)
        self.assertEqual(held["customFields"]["Business_Description"], text)


class TestNamesToldApart(Deployment):
    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)

    def described(self, nodes: List[ResourceNode]) -> str:
        self.multi(MASKING_ON).push_model_tree(nodes, WS)
        return first_line(self.held(DEV)["Review access"])

    def test_a_vendor_word_two_components_are_named_is_found_in_text(self) -> None:
        nodes = [
            account(),
            instance("i-1", with_digest("sap", "i-1")),
            instance("i-2", with_digest("sap", "i-2")),
            finding("f1", "Review access", "Patch sap now"),
        ]
        self.assertEqual(self.described(nodes), f"Patch {MASKER.name('sap')} now")

    def test_a_short_part_that_is_no_components_name_stays(self) -> None:
        nodes = [
            account(),
            instance("i-1", "jo (east) (north)"),
            finding("f1", "Review access", "Ask jo about jo (east) today"),
        ]
        self.assertEqual(self.described(nodes), f"Ask jo about {MASKER.name('jo (east)')} today")


class TestAFlatItemInGraceWhereItWasNeverHeld(FlatRuns):
    """An item the source no longer reads goes, with the whole catalogue, to
    the environments that hold it, and to none that never did."""

    def test_an_environment_added_later_is_not_given_it(self) -> None:
        kept, stale = self.ITEMS
        self.deploy(DEV)
        self.run_sync(MASKING_ON, self.ITEMS, changed=self.ITEMS)
        self.assertEqual(sorted(self.held(DEV)), self.pseudonyms_of(kept, stale))
        marker = {"2": self.NOW.isoformat()}
        self.deploy(QA, DEV)
        self.run_sync(MASKING_ON, [kept], stale=marker, stored=self.ITEMS)
        self.assertEqual(sorted(self.held(QA)), self.pseudonyms_of(kept))
        self.assertEqual(sorted(self.held(DEV)), self.pseudonyms_of(kept, stale))
        self.assertNotIn(self.masker.name("vm-flat-02"), self.sent(QA))

    def test_a_component_that_is_no_flat_item_does_not_count_as_held(self) -> None:
        kept = self.ITEMS[0]
        self.deploy(DEV)
        self.run_sync(MASKING_ON, self.ITEMS, changed=self.ITEMS)
        self.deploy(QA, DEV)
        # Made by hand in QA, under the name the item would be given there.
        shown = self.masker.name("vm-flat-02")
        self.servers[QA].components["x-1"] = {
            "_id": "x-1",
            "name": shown,
            "rootWorkspace": WS,
            "description": "made by hand",
        }
        self.run_sync(MASKING_ON, [kept], stale={"2": self.NOW.isoformat()}, stored=self.ITEMS)
        self.assertNotIn(shown, self.sent(QA))
        self.assertEqual(self.servers[QA].components["x-1"]["description"], "made by hand")

    def test_what_is_stored_and_neither_read_nor_kept_is_not_sent(self) -> None:
        kept, stale = self.ITEMS
        old = {"id": "3", "name": "vm-flat-03"}
        newer = {**stale, "os": "new"}
        connector = StubConnector(name="VMware", workspace=WS)
        mgr = bare_manager([connector])
        doubled(mgr.state.store).baseline = [
            dict(kept),
            {**stale, "os": "old"},
            old,
        ]
        mgr.state.extracted_records["VMware"] = [dict(kept), newer]
        marker = {"2": self.NOW.isoformat()}
        resent = mgr.flat.whole(connector, marker, in_grace=[])  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(self.names(*resent), self.names(kept, stale))
        # What this run read of an item is what is sent of it.
        self.assertIn(newer, resent)


if __name__ == "__main__":
    unittest.main()
