"""Masked environments over several runs, with the sync state each run keeps
carried to the next (ADR 0061): a component that leaves the model and comes
back, two kept names that read alike, a name whose tree changes or that leaves
it, names in any alphabet, the marks a masked environment shows, a link, and a
flat catalogue across the revert. Every name, address and key is a seeded
fake."""

import copy
import json
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from unittest.mock import patch

from _testsupport import FakeFlags, as_mock, make_node
from test_manager import StubConnector, bare_manager
from test_masked_client import (
    DEPARTED_STATE_KEY,
    DEV,
    MASKING_ON,
    PROD,
    QA,
    SERVER,
    UNMASK_DEV,
    WS,
    Deployment,
    colliding_names,
    fleet,
    integration,
)

from ardoq_sync.config import Config
from ardoq_sync.masking.names import NamesInText, base_names, is_public_word
from ardoq_sync.masking.policy import (
    FLAT_SENT_STATE,
    MASKED_SOURCES_STATE,
    MASKING_STATE_KEY,
    STATE_MASKED,
    STATE_REVERTING,
    STATE_UNMASKED,
    flat_sent_record,
    key_fingerprint,
    recorded_flat_sent,
)
from ardoq_sync.masking.pseudonyms import KIND_TEXT, NAME_PREFIX
from ardoq_sync.models import (
    CALM_UNIQUE_ID_FIELD,
    ELEMENT_NODE_ID_PREFIX,
    ResourceNode,
    qualify_duplicate_names,
    with_digest,
)
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.catalog_ops import upsert_operations
from ardoq_sync.sync.lifecycle import GC_STALE_DAYS_LIMIT
from ardoq_sync.sync.link_sets import CrossWorkspaceLink
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.utils.exceptions import APIError

ACE = "IBM_ACE"
LEDGERS = 30
_HEX_RUN = re.compile(r"[0-9a-f]{8,}")


def ledgers(parent: str) -> List[ResourceNode]:
    """Enough applications that one going missing is far from the share that
    trips the deletion breaker."""
    return [
        make_node(
            f"{parent}-l{number}",
            f"Ledger {number}",
            depth=1,
            source=ACE,
            parent_id=parent,
            resource_type="ACEApplication",
        )
        for number in range(LEDGERS)
    ]


def held_names(deployment: Deployment, priority: int, workspace: str = WS) -> List[str]:
    return sorted(
        str(c["name"])
        for c in deployment.servers[priority].components_in(workspace)
        if not str(c["name"]).startswith("Ledger ")
    )


def ids_of(deployment: Deployment, priority: int) -> Dict[str, str]:
    """Name -> ``_id`` of each component a masked environment holds."""
    return {c["name"]: c["_id"] for c in deployment.servers[priority].components_in(WS)}


class TestANodeThatLeavesAndComesBack(Deployment):
    """A node the model drops is marked an orphan under the name it is held
    under; where every environment the deployment pushes to is masked, that
    is a pseudonym. Once it came back the mark stayed, and the run past the
    grace period deleted the live component and made it again."""

    def leave_and_return(self, *priorities: int) -> None:
        self.deploy(*priorities)
        masked = [p for p in priorities if p in (QA, DEV)]
        masker = self.pseudonyms[DEV]
        gone = masker.name("vm-prod-08")
        state: Dict[str, Any] = {}
        marks = self.run_once(MASKING_ON, fleet(8), {}, state)
        before = {p: self.held(p)[gone]["_id"] for p in masked}
        marks = self.run_once(MASKING_ON, fleet(7), marks, state, days=1)
        self.assertEqual(len(marks), 1)
        marks = self.run_once(MASKING_ON, fleet(8), marks, state, days=2)
        self.assertEqual(marks, {})
        for day in (GC_STALE_DAYS_LIMIT + 1, GC_STALE_DAYS_LIMIT + 2, GC_STALE_DAYS_LIMIT + 3):
            marks = self.run_once(MASKING_ON, fleet(8), marks, state, days=day)
            self.assertEqual(marks, {})
        for priority in priorities:
            with self.subTest(priority=priority):
                self.assertEqual(self.deletes(priority), [])
                self.assertEqual(len(self.held(priority)), 9)
        for priority in masked:
            with self.subTest(priority=priority):
                self.assertEqual(self.held(priority)[gone]["_id"], before[priority])

    def test_dev_alone(self) -> None:
        self.leave_and_return(DEV)

    def test_qa_and_dev(self) -> None:
        self.leave_and_return(QA, DEV)

    def test_with_production(self) -> None:
        self.leave_and_return(PROD, DEV)

    def test_with_production_qa_and_dev(self) -> None:
        self.leave_and_return(PROD, QA, DEV)

    def test_a_node_that_does_not_come_back_is_still_deleted(self) -> None:
        self.deploy(QA, DEV)
        gone = self.pseudonyms[DEV].name("vm-prod-08")
        marks = self.run_once(MASKING_ON, fleet(8), {})
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=1)
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=GC_STALE_DAYS_LIMIT + 1)
        self.assertEqual(marks, {})
        for priority in (QA, DEV):
            with self.subTest(priority=priority):
                self.assertNotIn(gone, self.held(priority))
                self.assertNotIn("vm-prod-08", json.dumps(self.deletes(priority)))


def tagged_jobs(both: bool) -> List[ResourceNode]:
    """A server and two applications kept as text whose names differ only in
    the case of an asset tag, which is masked: masked, they read alike."""
    nodes = [make_node("s1", "ACEFAKE01", source=ACE, resource_type="ACEIntegrationServer")]
    jobs = [("a1", "job ABC-123", "ABC-123"), ("a2", "job abc-123", "abc-123")]
    nodes.extend(
        make_node(
            node_id,
            name,
            depth=1,
            source=ACE,
            parent_id="s1",
            resource_type="ACEApplication",
            extra_fields={"asset_tag": tag},
        )
        for node_id, name, tag in (jobs if both else jobs[:1])
    )
    return [*nodes, *ledgers("s1")]


class TestTwoKeptNamesThatReadAlike(Deployment):
    """Two names kept as text that come out alike are pushed under a longer
    form each; one that leaves and comes back, across an unmask and a mask
    again, keeps its component."""

    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = {**Config.ATTRIBUTE_REGISTRY, "asset_tag": "Asset_Tag"}
        self.deploy(DEV)
        self.state: Dict[str, Any] = {}
        self.marks: Dict[str, str] = {}

    def run_jobs(self, flags: Optional[Mapping[str, bool]], both: bool, days: int = 0) -> str:
        """One run; returns what it sent DEV."""
        before = len(self.servers[DEV].batch_requests)
        self.marks = self.run_once(
            flags, tagged_jobs(both), self.marks, self.state, days=days, source=ACE
        )
        return json.dumps(self.servers[DEV].batch_requests[before:])

    def test_each_is_its_own_component(self) -> None:
        sent = self.run_jobs(MASKING_ON, both=True)
        held = held_names(self, DEV)
        self.assertEqual(len(held), 3)
        self.assertEqual(len({name.split(" ~")[0] for name in held if name.startswith("job")}), 1)
        self.assertNotIn("ABC-123", sent)
        self.assertNotIn("abc-123", sent)

    def test_each_keeps_its_component_through_every_change(self) -> None:
        self.run_jobs(MASKING_ON, both=False)
        first = ids_of(self, DEV)
        self.run_jobs(MASKING_ON, both=True)
        both = set(ids_of(self, DEV).values())
        self.assertLessEqual(set(first.values()), both)
        self.assertEqual(len(both), len(first) + 1)
        for flags, two in ((MASKING_ON, True), (MASKING_ON, False), (UNMASK_DEV, True)):
            self.run_jobs(flags, both=two)
            self.assertEqual(set(ids_of(self, DEV).values()), both)
        self.assertEqual(self.marks, {})
        for day in (0, 1, GC_STALE_DAYS_LIMIT + 1, GC_STALE_DAYS_LIMIT + 2):
            sent = self.run_jobs(MASKING_ON, both=True, days=day)
            self.assertEqual((self.marks, set(ids_of(self, DEV).values())), ({}, both))
            self.assertNotIn("abc-123", sent.casefold())
        self.assertEqual(self.deletes(DEV), [])


def orders_on(*servers: str) -> List[ResourceNode]:
    """A server and an application kept as text named after it and after a
    second server, which the tree may or may not hold."""
    nodes = [
        make_node(f"s-{name}", name, source=ACE, resource_type="ACEIntegrationServer")
        for name in servers
    ]
    nodes.append(
        make_node(
            "a1",
            "orders for edge01 on ACEQA02",
            depth=1,
            source=ACE,
            parent_id="s-ACEQA02",
            resource_type="ACEApplication",
        )
    )
    return [*nodes, *ledgers("s-ACEQA02")]


class TestANameFoundByItsMark(Deployment):
    """A name kept as text whose tree gains a server it names is held under
    neither the form the run works out now nor its real name: only its mark
    says whose it is."""

    def test_it_is_renamed_in_place_and_is_no_orphan(self) -> None:
        self.deploy(DEV)
        masker = self.pseudonyms[DEV]
        marks = self.run_once(MASKING_ON, orders_on("ACEQA02"), {}, source=ACE)
        before = f"orders for edge01 on {masker.name('ACEQA02')}"
        self.assertIn(before, self.held(DEV))
        app = self.held(DEV)[before]["_id"]
        read = self.multi(MASKING_ON).held_as_modelled(WS, orders_on("ACEQA02", "edge01"))
        self.assertIn("orders for edge01 on ACEQA02", [c["name"] for c in read])
        marks = self.run_once(MASKING_ON, orders_on("ACEQA02", "edge01"), marks, source=ACE)
        after = f"orders for {masker.name('edge01')} on {masker.name('ACEQA02')}"
        self.assertEqual(marks, {})
        self.assertEqual(self.held(DEV)[after]["_id"], app)
        self.assertNotIn(before, self.held(DEV))
        self.assertEqual(self.deletes(DEV), [])


class TestNamesThatLeftTheTree(Deployment):
    """A component the sync owns in a masked environment is never renamed to,
    or left holding, the real name of a masked component that left the
    tree."""

    SERVER = "ACEFAKE77"

    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)
        self.masker = self.pseudonyms[DEV]

    def other_server(self, with_server: bool) -> List[ResourceNode]:
        nodes = [
            make_node("s9", "ACEOTHER09", source=ACE, resource_type="ACEIntegrationServer"),
            *ledgers("s9"),
        ]
        if with_server:
            nodes.append(
                make_node("s1", self.SERVER, source=ACE, resource_type="ACEIntegrationServer")
            )
            nodes.append(
                make_node(
                    "a1",
                    f"{self.SERVER}/orders",
                    depth=1,
                    source=ACE,
                    parent_id="s1",
                    resource_type="ACEApplication",
                )
            )
        return nodes

    def test_what_left_before_masking_is_masked_whole_and_deleted_after_its_grace(self) -> None:
        marks = self.run_once(None, self.other_server(True), {}, source=ACE)
        marks = self.run_once(None, self.other_server(False), marks, source=ACE)
        self.assertEqual(sorted(marks), [self.SERVER, f"{self.SERVER}/orders"])
        start = len(self.servers[DEV].batch_requests)
        for day in (1, 2, GC_STALE_DAYS_LIMIT - 1):
            marks = self.run_once(MASKING_ON, self.other_server(False), marks, days=day, source=ACE)
            held = held_names(self, DEV)
            self.assertEqual(len(held), 3)
            self.assertNotIn(self.SERVER, json.dumps(held))
            self.assertIn(self.masker.name(f"{self.SERVER}/orders"), held)
        marks = self.run_once(
            MASKING_ON, self.other_server(False), marks, days=GC_STALE_DAYS_LIMIT + 1, source=ACE
        )
        self.assertEqual(held_names(self, DEV), [self.masker.name("ACEOTHER09")])
        self.assertNotIn(self.SERVER, json.dumps(self.servers[DEV].batch_requests[start:]))

    def edge(self, present: bool) -> List[ResourceNode]:
        nodes = [make_node("s1", "ACEFAKE01", source=ACE, resource_type="ACEIntegrationServer")]
        if present:
            nodes.append(
                make_node("s2", "edgefake01", source=ACE, resource_type="ACEIntegrationServer")
            )
        nodes.append(
            make_node(
                "a1",
                "orders for edgefake01",
                depth=1,
                source=ACE,
                parent_id="s1",
                resource_type="ACEApplication",
            )
        )
        return [*nodes, *ledgers("s1")]

    def test_a_kept_name_keeps_the_pseudonym_of_a_server_that_left(self) -> None:
        shown = f"orders for {self.masker.name('edgefake01')}"
        marks = self.run_once(MASKING_ON, self.edge(True), {}, source=ACE)
        app = self.held(DEV)[shown]["_id"]
        start = len(self.servers[DEV].batch_requests)
        for day in (1, 2, GC_STALE_DAYS_LIMIT + 1, GC_STALE_DAYS_LIMIT + 2):
            marks = self.run_once(MASKING_ON, self.edge(False), marks, days=day, source=ACE)
            self.assertEqual(self.held(DEV)[shown]["_id"], app)
        self.assertEqual(marks, {})
        self.assertNotIn("edgefake01", json.dumps(self.servers[DEV].batch_requests[start:]))
        # Unmasked, it is given its real name back, in place.
        self.run_once(UNMASK_DEV, self.edge(False), marks, days=GC_STALE_DAYS_LIMIT + 3, source=ACE)
        self.assertEqual(self.held(DEV)["orders for edgefake01"]["_id"], app)


def cluster(name: str) -> List[ResourceNode]:
    nodes = [make_node("k", name, source="Kubernetes", resource_type="KubernetesCluster")]
    for namespace in ("default", "payments"):
        nodes.append(
            make_node(
                f"ns-{namespace}",
                f"{name}/{namespace}",
                depth=1,
                source="Kubernetes",
                parent_id="k",
                resource_type="KubernetesNamespace",
            )
        )
        nodes.append(
            make_node(
                f"d-{namespace}",
                f"{name}/{namespace}/api (Deployment)",
                depth=2,
                source="Kubernetes",
                parent_id=f"ns-{namespace}",
                resource_type="KubernetesDeployment",
                description=f"Deployment api in namespace {namespace} of cluster {name}",
            )
        )
    return nodes


class TestNamesInAnyAlphabet(Deployment):
    """A word is a run of letters and digits of any alphabet: a cluster named
    in Japanese, Cyrillic or with accents is found inside the names and text
    of its tree as one named in Latin letters is."""

    NAMES = (
        "\u6771\u4eac",
        "\u041c\u043e\u0441\u043a\u0432\u0430-prod",
        "\u00e9t\u00e9",
        "Z\u00fcrich-prod",
        "\u0431\u0430\u0437\u0430_01",
    )

    def test_no_name_reaches_dev(self) -> None:
        self.deploy(DEV)
        for name in self.NAMES:
            with self.subTest(name=name):
                self.servers[DEV].components.clear()
                self.servers[DEV].batch_requests.clear()
                self.multi(MASKING_ON).push_model_tree(cluster(name), WS)
                sent = json.dumps(self.servers[DEV].batch_requests, ensure_ascii=False)
                self.assertNotRegex(sent, rf"(?<![^\W_]){re.escape(name)}(?![^\W_])")
                shown = self.pseudonyms[DEV].name(name)
                self.assertIn(f"{shown}/default", self.held(DEV))

    def test_namesakes_told_apart_by_parents_in_any_alphabet(self) -> None:
        self.deploy(DEV)
        servers = ["\u00c5RHUS01", "ARHUS01"]
        nodes = [
            make_node(f"s{i}", name, source=ACE, resource_type="ACEIntegrationServer")
            for i, name in enumerate(servers)
        ]
        nodes += [
            make_node(
                f"a{i}",
                "Billing",
                depth=1,
                source=ACE,
                parent_id=f"s{i}",
                resource_type="ACEApplication",
            )
            for i in range(len(servers))
        ]
        qualify_duplicate_names(nodes)
        self.multi(MASKING_ON).push_model_tree(nodes, WS)
        sent = json.dumps(self.servers[DEV].batch_requests, ensure_ascii=False)
        for name in servers:
            self.assertNotRegex(sent, rf"(?<![^\W_]){re.escape(name)}(?![^\W_])")


class TestTheMarksGiveNoPseudonymAway(Deployment):
    """The mark a kept name carries, the qualifier two alike names are told
    apart by, the longer pseudonym and the mark of a flat item are each a
    keyed digest of a kind of its own: none starts as the pseudonym of the
    same name does, so none tells a reader which masked component a kept name
    is the namesake of."""

    CORPUS = (
        "Payroll Fake",
        "vm-prod-01",
        "job ABC-123",
        "ACEQA02/orders",
        "\u6771\u4eac",
        *(f"host-{n:03d}" for n in range(200)),
    )

    def hex_of(self, shown: str) -> str:
        found = _HEX_RUN.findall(shown)
        self.assertTrue(found, shown)
        return found[-1]

    def test_no_form_of_a_name_shares_a_prefix_with_another(self) -> None:
        self.deploy(DEV)
        client = self.masked_client(self.multi(MASKING_ON), DEV)
        for name in self.CORPUS:
            forms = {
                "name": self.pseudonyms[DEV].name(name),
                "mark": client._mark(name),  # pyright: ignore[reportPrivateUsage]
                "flat": client._flat_mark(name),  # pyright: ignore[reportPrivateUsage]
                "longer": client._longer(name),  # pyright: ignore[reportPrivateUsage]
                "qualifier": client._qualified_name(  # pyright: ignore[reportPrivateUsage]
                    KIND_TEXT, name
                ),
            }
            digits = {kind: self.hex_of(shown) for kind, shown in forms.items()}
            for kind, value in digits.items():
                for other, other_value in digits.items():
                    if kind < other:
                        with self.subTest(name=name, kind=kind, other=other):
                            self.assertNotEqual(value[:6], other_value[:6])

    def test_a_kept_name_and_a_masked_namesake_share_no_digits_in_dev(self) -> None:
        self.deploy(DEV)
        self.servers[DEV].workspaces["idp"] = {"_id": "idp", "name": "i", "componentModel": "m"}
        name = "Payroll Fake"
        multi = self.multi(MASKING_ON)
        multi.push_model_tree(
            [
                make_node("s1", "ACEFAKE01", source=ACE, resource_type="ACEIntegrationServer"),
                make_node(
                    "a1",
                    name,
                    depth=1,
                    source=ACE,
                    parent_id="s1",
                    resource_type="ACEApplication",
                ),
            ],
            WS,
        )
        multi.push_model_tree(
            [make_node("sp1", name, source="EntraID", resource_type="EntraServicePrincipal")],
            "idp",
        )
        multi.push_batch(upsert_operations([{"name": name}], WS, source="VMware"), workspace_id=WS)
        pseudonym = self.pseudonyms[DEV].name(name)[len(NAME_PREFIX) :]
        self.assertIn(self.pseudonyms[DEV].name(name), held_names(self, DEV, "idp"))
        shown: List[str] = []
        for component in self.servers[DEV].components.values():
            shown.extend(_HEX_RUN.findall(str(component.get("description") or "")))
            shown.extend(_HEX_RUN.findall(str(component.get("name") or "")))
        marks = [digits for digits in shown if len(digits) > len(pseudonym)]
        self.assertGreaterEqual(len(marks), 2)
        for digits in marks:
            self.assertFalse(digits.startswith(pseudonym[:6]), digits)

    def test_the_qualifier_of_alike_kept_names_is_no_prefix_of_their_pseudonyms(self) -> None:
        Config.ATTRIBUTE_REGISTRY = {**Config.ATTRIBUTE_REGISTRY, "asset_tag": "Asset_Tag"}
        self.deploy(DEV)
        self.multi(MASKING_ON).push_model_tree(tagged_jobs(True), WS)
        qualifiers = [name.rsplit(" ~", 1)[1] for name in held_names(self, DEV) if " ~" in name]
        self.assertEqual(len(qualifiers), 2)
        for real in ("job ABC-123", "job abc-123"):
            digits = self.pseudonyms[DEV].name(real)[len(NAME_PREFIX) :]
            for qualifier in qualifiers:
                self.assertFalse(digits.startswith(qualifier[:6]))


class TestALinkNamesTheComponentAsPushed(Deployment):
    """A link names its two nodes by the names this run pushed them under."""

    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)
        self.masker = self.pseudonyms[DEV]
        self.server = self.servers[DEV]
        self.server.workspaces["repos"] = {"_id": "repos", "name": "r", "componentModel": "m"}
        self.repository = make_node("repo-1", "payments-api", source="VMware", resource_type="Repo")

    def linked(self) -> List[Tuple[str, str]]:
        ends = {c["_id"]: c["name"] for c in self.server.components.values()}
        return [
            (ends[r["source"]], ends[r["target"]])
            for r in self.server.references.values()
            if r.get("type") == 2
        ]

    def test_a_host_qualified_by_its_source_is_linked_as_it_is_held(self) -> None:
        # Another source's component holds the pseudonym the host would take:
        # the host is pushed under that of its name qualified by its source,
        # and the link joins it, not the other source's component.
        self.server.components["c-other"] = {
            "_id": "c-other",
            "name": self.masker.name("vm-prod-01"),
            "rootWorkspace": WS,
            "parent": None,
            "typeId": "ct-general",
            "description": "Source: VMware | Type: VirtualMachine",
        }
        nodes = fleet()
        multi = self.multi(MASKING_ON)
        ModelAligner(multi).align_workspace(WS, nodes, source="AWS", marks={}, now=self.NOW)
        multi.push_model_tree([self.repository], "repos")
        result = multi.reconcile_cross_workspace_links(
            [CrossWorkspaceLink(nodes[1], self.repository)], WS, "repos", 2, None
        )
        self.assertEqual(result.created, 1)
        self.assertEqual(
            self.linked(),
            [(self.masker.name("vm-prod-01 (AWS)"), self.masker.name("payments-api"))],
        )

    def test_a_name_kept_as_text_is_linked_as_the_run_pushed_it(self) -> None:
        # A component left over under an earlier form carries the same mark,
        # so the mark alone does not say which one is the node's: the name
        # this run pushed it under does.
        nodes = integration()
        multi = self.multi(MASKING_ON)
        multi.push_model_tree(nodes, WS)
        pushed = f"Billing ({self.masker.name(SERVER)})"
        twin = {**self.held(DEV)[pushed], "_id": "c-twin", "name": "Billing (earlier form)"}
        self.server.components["c-twin"] = twin
        multi.push_model_tree([self.repository], "repos")
        result = multi.reconcile_cross_workspace_links(
            [CrossWorkspaceLink(nodes[1], self.repository)], WS, "repos", 2, None
        )
        self.assertEqual(result.created, 1)
        self.assertEqual(self.linked(), [(pushed, self.masker.name("payments-api"))])
        self.assertNotIn(SERVER, json.dumps(self.server.batch_requests))


class FlatRuns(Deployment):
    """Runs of the sync whose one flat source, VMware, reads ``ITEMS``."""

    ITEMS = ({"id": "1", "name": "vm-flat-01"}, {"id": "2", "name": "vm-flat-02"})

    def setUp(self) -> None:
        super().setUp()
        self.state: Dict[str, Any] = {}
        self.masker = self.pseudonyms[DEV]

    def run_sync(
        self,
        flags: Optional[Mapping[str, bool]],
        items: Sequence[Mapping[str, Any]],
        changed: Sequence[Mapping[str, Any]] = (),
        deleted: Sequence[Mapping[str, Any]] = (),
        due: bool = False,
        stale: Optional[Mapping[str, str]] = None,
        stored: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """One run of the sync; ``due`` makes what is buffered due to be pushed.
        ``stale`` are the stale markers the diff leaves, ``stored`` the
        catalogue the source kept from the run before."""
        read = [dict(item) for item in items]
        mgr = bare_manager(
            [StubConnector(name="VMware", data=read, workspace=WS)], FakeFlags(**(flags or {}))
        )
        mgr.ardoq = self.multi(flags)
        as_mock(mgr.lifecycle.process_catalog_diff).return_value = (
            [dict(item) for item in changed],
            [dict(item) for item in deleted],
            dict(stale or {}),
        )
        as_mock(mgr.store.stream_catalog).return_value = [dict(item) for item in stored]
        state = copy.deepcopy(self.state)
        if due:
            state.pop("last_ardoq_push_timestamp", None)
        as_mock(mgr.store.load_state).return_value = state
        names_kept: Dict[str, Any] = getattr(self, "names_kept", {})
        as_mock(mgr.store.load_masking_names).return_value = copy.deepcopy(names_kept)
        self.names_saved: List[Any] = []
        as_mock(mgr.store.save_masking_names).side_effect = self.names_saved.append
        try:
            mgr.run()
        finally:
            # A run that fails saves its state before it raises.
            saved = as_mock(mgr.store.save_state).call_args
            if saved is not None:
                self.state = saved.args[0]
            self.names_read = as_mock(mgr.store.load_masking_names).call_count

    def names(self, *items: Mapping[str, Any]) -> List[str]:
        return sorted(str(item["name"]) for item in items)

    def pseudonyms_of(self, *items: Mapping[str, Any]) -> List[str]:
        return sorted(self.masker.name(str(item["name"])) for item in items)


class TestAFlatCatalogueRenamedBack(FlatRuns):
    def test_what_waits_for_an_environment_renamed_back_is_sent_through_its_masking(
        self,
    ) -> None:
        kept, gone = self.ITEMS
        self.run_sync(None, self.ITEMS, changed=self.ITEMS)
        ids = self.ids(DEV)
        self.run_sync(MASKING_ON, self.ITEMS)
        self.assertEqual(sorted(self.held(DEV)), self.pseudonyms_of(kept, gone))
        # Switched off while an item is deleted, with the push not yet due:
        # the delete is sent now, through the masking, and finds the pseudonym.
        self.run_sync(None, [kept], deleted=[gone])
        self.run_sync(None, [kept], due=True)
        self.assertEqual(sorted(self.held(DEV)), self.names(kept))
        self.assertEqual(sorted(self.held(PROD)), self.names(kept))
        self.assertLessEqual(set(self.ids(DEV)), set(ids))
        self.assertEqual(self.state[MASKING_STATE_KEY], {})

    def test_a_flat_source_left_out_keeps_the_environment_renaming_back(self) -> None:
        for server in self.servers.values():
            server.workspaces["ws2"] = {"_id": "ws2", "name": "v", "componentModel": "m"}
        state: Dict[str, Any] = {}
        operations = upsert_operations([dict(item) for item in self.ITEMS], WS, source="VMware")

        def run(flags: Optional[Mapping[str, bool]], flat: bool) -> None:
            multi = self.multi(flags)
            state[MASKING_STATE_KEY] = multi.masking_states(state.get(MASKING_STATE_KEY))
            multi.push_model_tree(fleet(), "ws2")
            if flat and multi.flat_resend_due("VMware"):
                multi.resend_flat_catalogue("VMware", operations, WS)
            state[MASKING_STATE_KEY] = multi.settled_masking_states(True)

        self.multi().push_batch(operations, workspace_id=WS)
        ids = self.ids(DEV)
        run(MASKING_ON, flat=True)
        self.assertEqual(sorted(self.held(DEV)), self.pseudonyms_of(*self.ITEMS))
        self.assertEqual(state[MASKING_STATE_KEY][MASKED_SOURCES_STATE], ["AWS", "VMware"])
        run(None, flat=False)
        self.assertEqual(state[MASKING_STATE_KEY]["1"], STATE_REVERTING)
        self.assertEqual(state[MASKING_STATE_KEY][MASKED_SOURCES_STATE], ["VMware"])
        run(None, flat=True)
        self.assertEqual(state[MASKING_STATE_KEY], {})
        self.assertEqual((sorted(self.held(DEV)), self.ids(DEV)), (self.names(*self.ITEMS), ids))


class TestTheFlatSentRecord(FlatRuns):
    """What is kept of the flat catalogues each environment was sent whole."""

    def test_it_is_kept_by_environment_with_the_state_it_was_sent_in(self) -> None:
        self.run_sync(MASKING_ON, self.ITEMS, changed=self.ITEMS)
        self.assertEqual(
            self.state[MASKING_STATE_KEY][FLAT_SENT_STATE],
            {
                str(DEV): {"state": STATE_MASKED, "sources": ["VMware"]},
                str(QA): {"state": STATE_MASKED, "sources": ["VMware"]},
            },
        )
        self.run_sync(UNMASK_DEV, self.ITEMS)
        self.assertEqual(
            self.state[MASKING_STATE_KEY][FLAT_SENT_STATE][str(DEV)],
            {"state": STATE_UNMASKED, "sources": ["VMware"]},
        )

    def test_a_record_of_another_state_or_of_another_shape_is_none(self) -> None:
        states = {DEV: STATE_MASKED, QA: STATE_UNMASKED}
        record = flat_sent_record(states, {DEV: {"VMware"}, QA: set(), PROD: {"VMware"}})
        self.assertEqual(record, {str(DEV): {"state": STATE_MASKED, "sources": ["VMware"]}})
        self.assertEqual(recorded_flat_sent({FLAT_SENT_STATE: record}, states), {DEV: {"VMware"}})
        self.assertEqual(recorded_flat_sent({FLAT_SENT_STATE: record}, {DEV: STATE_UNMASKED}), {})
        shapes: Tuple[Any, ...] = (
            None,
            [],
            {FLAT_SENT_STATE: []},
            {FLAT_SENT_STATE: {"one": {"state": STATE_MASKED, "sources": ["VMware"]}}},
            {FLAT_SENT_STATE: {"\u0661": {"state": STATE_MASKED, "sources": ["VMware"]}}},
            {FLAT_SENT_STATE: {str(DEV): ["VMware"]}},
            {FLAT_SENT_STATE: {str(DEV): {"state": STATE_MASKED, "sources": "VMware"}}},
            {FLAT_SENT_STATE: {str(DEV): {"state": STATE_MASKED, "sources": [1, ""]}}},
        )
        for broken in shapes:
            with self.subTest(broken=broken):
                self.assertEqual(recorded_flat_sent(broken, states), {})


def vendor_tree() -> List[ResourceNode]:
    nodes = [
        make_node("acct", "Payments Fake", source="AWS", resource_type="Account"),
        make_node(
            "r1", "AWS (eu-west-1)", depth=1, source="AWS", parent_id="acct", resource_type="Region"
        ),
        make_node("w1", "web", depth=2, source="AWS", parent_id="r1", resource_type="Instance"),
        make_node(
            "r2", "AWS (us-east-1)", depth=1, source="AWS", parent_id="acct", resource_type="Region"
        ),
        make_node(
            "w2",
            "web",
            depth=2,
            source="AWS",
            parent_id="r2",
            resource_type="Instance",
            description="Instance web, AWS Config enabled",
        ),
        make_node(
            "f1",
            "AWS Config should be enabled",
            depth=1,
            source="AWS",
            parent_id="acct",
            resource_type="SecurityFinding",
        ),
        make_node(
            "f2",
            "Ensure web servers use TLS",
            depth=1,
            source="AWS",
            parent_id="acct",
            resource_type="SecurityFinding",
        ),
    ]
    qualify_duplicate_names(nodes)
    return nodes


class TestVendorWords(Deployment):
    """The name of a vendor, a cloud or a product says nothing of the estate:
    it is not replaced inside kept names and text where a name of the tree
    was told apart by it. A name of the tree is, however it was told apart."""

    def test_a_vendor_word_stays_and_a_host_name_does_not(self) -> None:
        self.deploy(DEV)
        self.multi(MASKING_ON).push_model_tree(vendor_tree(), WS)
        held = self.held(DEV)
        self.assertIn("AWS Config should be enabled", held)
        self.assertNotRegex(json.dumps(held), r"(?<![A-Za-z0-9])web(?![A-Za-z0-9])")
        self.assertIn(f"Ensure {self.pseudonyms[DEV].name('web')} servers use TLS", held)

    def test_a_name_told_apart_twice_is_found_by_what_it_was(self) -> None:
        told_apart = "web (AWS (eu-west-1))"
        self.assertEqual(base_names(told_apart), ["web"])
        self.assertEqual(base_names(with_digest(told_apart, "i-1")), [told_apart, "web"])
        self.assertEqual(base_names("a (b) (c)"), ["a (b)", "a"])
        for name in ("shop(1)", "(x)", " (x)", "x (y", "vm [abc]", "plain"):
            with self.subTest(name=name):
                self.assertEqual(base_names(name), [])

    def test_a_name_the_tree_masks_is_replaced_whatever_word_it_is(self) -> None:
        # Which names a text loses is decided by what the tree masks: a vendor's
        # word that is one of them is replaced as any name is.
        names = NamesInText({"AWS": "masked-000000000001", "web": "masked-000000000002"})
        self.assertEqual(names.replaced("AWS"), "masked-000000000001")
        self.assertEqual(names.replaced("(AWS)"), "(masked-000000000001)")
        self.assertEqual(
            names.replaced("AWS Config on web"), "masked-000000000001 Config on masked-000000000002"
        )
        self.assertEqual(NamesInText({"web": "masked-000000000002"}).replaced("AWS"), "AWS")
        self.assertTrue(is_public_word(" amazon web services "))
        self.assertFalse(is_public_word("web"))

    def test_an_account_a_host_or_a_cluster_named_by_a_vendor_word_is_replaced(self) -> None:
        self.deploy(DEV)
        masker = self.pseudonyms[DEV]
        nodes = [
            make_node("acct", "Snowflake", source="AWS", resource_type="Account"),
            make_node(
                "h1",
                "sap",
                depth=1,
                source="AWS",
                parent_id="acct",
                resource_type="Instance",
                description="Runs in account Snowflake next to sap",
            ),
            make_node(
                "f1",
                "Patch sap in Snowflake",
                depth=1,
                source="AWS",
                parent_id="acct",
                resource_type="SecurityFinding",
            ),
        ]
        k8s = [
            make_node("k", "eks", source="Kubernetes", resource_type="KubernetesCluster"),
            make_node(
                "ns",
                "eks/payments",
                depth=1,
                source="Kubernetes",
                parent_id="k",
                resource_type="KubernetesNamespace",
            ),
        ]
        multi = self.multi(MASKING_ON)
        multi.push_model_tree(nodes, WS)
        multi.push_model_tree(k8s, WS)
        held = self.held(DEV)
        snowflake, sap, eks = (masker.name(name) for name in ("Snowflake", "sap", "eks"))
        self.assertIn(f"Patch {sap} in {snowflake}", held)
        self.assertIn(f"{eks}/payments", held)
        self.assertTrue(
            held[sap]["description"].startswith(f"Runs in account {snowflake} next to {sap}")
        )
        sent = self.sent(DEV)
        for name in ("Snowflake", "sap", "eks"):
            self.assertNotRegex(sent, rf"(?<![A-Za-z0-9]){name}(?![A-Za-z0-9])")

    def test_a_short_value_of_a_masked_field_is_replaced_in_text(self) -> None:
        self.deploy(DEV)
        nodes = [
            make_node("acct", "Payments Fake", source="AWS", resource_type="Account"),
            make_node(
                "h1",
                "vm-owned",
                depth=1,
                source="AWS",
                parent_id="acct",
                resource_type="Instance",
                extra_fields={"technology_owner": "Al"},
            ),
            make_node(
                "f1",
                "Ask Al before a restart",
                depth=1,
                source="AWS",
                parent_id="acct",
                resource_type="SecurityFinding",
            ),
        ]
        self.multi(MASKING_ON).push_model_tree(nodes, WS)
        self.assertIn(f"Ask {self.pseudonyms[DEV].name('Al')} before a restart", self.held(DEV))

    def test_a_short_name_told_apart_is_found_in_text_too(self) -> None:
        # Two hosts named ``jo`` told apart by their regions, and one named
        # ``ab``: each is the name of a host, however short, so it is replaced
        # wherever its tree's text holds it.
        self.deploy(DEV)
        nodes = [
            make_node("acct", "Payments Fake", source="AWS", resource_type="Account"),
            *(
                make_node(
                    f"r{n}", region, depth=1, source="AWS", parent_id="acct", resource_type="Region"
                )
                for n, region in enumerate(("eu-west-1", "us-east-1"))
            ),
            *(
                make_node(
                    f"h{n}",
                    "jo",
                    depth=2,
                    source="AWS",
                    parent_id=f"r{n}",
                    resource_type="Instance",
                )
                for n in range(2)
            ),
            make_node(
                "h9", "ab", depth=1, source="AWS", parent_id="acct", resource_type="Instance"
            ),
            make_node(
                "f1",
                "Rotate jo and ab credentials",
                depth=1,
                source="AWS",
                parent_id="acct",
                resource_type="SecurityFinding",
            ),
        ]
        qualify_duplicate_names(nodes)
        self.multi(MASKING_ON).push_model_tree(nodes, WS)
        held = self.held(DEV)
        masker = self.pseudonyms[DEV]
        self.assertIn(f"Rotate {masker.name('jo')} and {masker.name('ab')} credentials", held)
        self.assertNotIn("jo (eu-west-1)", held)
        self.assertNotRegex(self.sent(DEV), r"(?<![A-Za-z0-9])(?:jo|ab)(?![A-Za-z0-9])")


class TestTheResendGoesOnlyWhereTheStateChanged(FlatRuns):
    """Production is never sent a flat catalogue because a masked environment
    changed state."""

    def test_production_is_sent_only_what_changed(self) -> None:
        self.run_sync(None, self.ITEMS, changed=self.ITEMS)
        prod: Set[int] = set()
        for flags in (MASKING_ON, UNMASK_DEV, MASKING_ON, None, MASKING_ON):
            before = len(self.servers[PROD].batch_requests)
            self.run_sync(flags, self.ITEMS)
            prod.add(len(self.servers[PROD].batch_requests) - before)
        self.assertEqual(prod, {0})
        self.assertEqual(sorted(self.held(PROD)), self.names(*self.ITEMS))
        self.assertEqual(sorted(self.held(DEV)), self.pseudonyms_of(*self.ITEMS))


class TestValuesThatLeftTheTree(Deployment):
    """A value of every approved kind that a component showed masked, in its
    kept name, its description or a free-text field, stays masked there once
    the node that held it left the tree, through the run it leaves in and the
    one past its grace period, under the same ID. A name the tree masked is
    known by its digest on record; an address, a mail address and an
    identifier are found again by their shape. A cost figure is the value of
    its field alone."""

    def setUp(self) -> None:
        super().setUp()
        Config.ATTRIBUTE_REGISTRY = {
            **Config.ATTRIBUTE_REGISTRY,
            "asset_tag": "Asset_Tag",
            "aws_iam_unique_id": "AWS_IAM_Unique_ID",
            "entra_home_tenant": "Entra_Home_Tenant",
            "gcp_service_account": "GCP_Service_Account",
            "business_description": "Business_Description",
        }
        self.deploy(DEV)

    @staticmethod
    def holders() -> Dict[str, Tuple[ResourceNode, str]]:
        """Kind -> the node that leaves the tree, and the value of that kind it
        holds, which the tree's other nodes show."""

        def host(name: str, resource_type: str = "Instance", **fields: str) -> ResourceNode:
            return make_node(
                "holder",
                name,
                depth=1,
                source="AWS",
                parent_id="acct",
                resource_type=resource_type,
                extra_fields=dict(fields),
            )

        return {
            "host name": (host("edgefake01"), "edgefake01"),
            "account name": (
                make_node("holder", "Billing Fake", source="AWS", resource_type="Account"),
                "Billing Fake",
            ),
            "identity name": (host("svc-payments-fake", "IAMRole"), "svc-payments-fake"),
            "person's name": (host("vm-owned", technology_owner="Ada Fake"), "Ada Fake"),
            "identifier": (host("vm-tagged", asset_tag="TAGFAKE77"), "TAGFAKE77"),
            "cloud account ID": (host("vm-acct", aws_iam_unique_id="123456789012"), "123456789012"),
            "tenant ID": (
                host("vm-tenant", entra_home_tenant="0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"),
                "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
            ),
            "mail address": (
                host("vm-mailed", gcp_service_account="fake.owner@example.com"),
                "fake.owner@example.com",
            ),
            "IP address": (host("vm-addressed", ip_address="10.9.8.7"), "10.9.8.7"),
        }

    @staticmethod
    def tree(holder: Optional[ResourceNode], value: str, place: str) -> List[ResourceNode]:
        """The tree, whose one node that names ``value`` shows it in ``place``
        alone: a kept name, a description or a free-text field."""
        nodes = [make_node("acct", "Payments Fake", source="AWS", resource_type="Account")]
        nodes.extend(
            make_node(
                f"v{number}",
                f"vm-filler-{number:02d}",
                depth=1,
                source="AWS",
                parent_id="acct",
                resource_type="Instance",
            )
            for number in range(LEDGERS)
        )
        if holder is not None:
            nodes.append(holder)
        if place == "kept name":
            nodes.append(
                make_node(
                    "finding",
                    f"Review {value} weekly",
                    depth=1,
                    source="AWS",
                    parent_id="acct",
                    resource_type="SecurityFinding",
                )
            )
            return nodes
        nodes.append(
            make_node(
                "talker",
                "vm-talker",
                depth=1,
                source="AWS",
                parent_id="acct",
                resource_type="Instance",
                description=f"Talks to {value} nightly" if place == "description" else "",
                extra_fields=(
                    {"business_description": f"Owned with {value}"} if place == "text field" else {}
                ),
            )
        )
        return nodes

    def reset(self) -> None:
        for server in self.servers.values():
            server.components.clear()
            server.references.clear()
            server.batch_requests.clear()
        self.departed = None

    @staticmethod
    def text_field(component: Mapping[str, Any]) -> object:
        custom: Mapping[str, object] = component.get("customFields") or {}
        return custom.get("Business_Description")

    def shown(self) -> Dict[str, Tuple[str, str, object]]:
        """What DEV shows of the finding and of the host that talks to the value."""
        return {
            str(c["_id"]): (
                str(c["name"]),
                str(c.get("description") or ""),
                self.text_field(c),
            )
            for c in self.servers[DEV].components_in(WS)
            if str(c["name"]).startswith("Review ")
            or c["name"] == self.pseudonyms[DEV].name("vm-talker")
        }

    def test_each_stays_masked_in_a_kept_name_a_description_and_a_text_field(self) -> None:
        for kind, (holder, value) in self.holders().items():
            for place in ("kept name", "description", "text field"):
                with self.subTest(kind=kind, place=place):
                    self.reset()
                    marks = self.run_once(MASKING_ON, self.tree(holder, value, place), {})
                    before = self.shown()
                    self.assertEqual(len(before), 1)
                    self.assertNotIn(value.casefold(), json.dumps(before).casefold())
                    for day in (1, 2, GC_STALE_DAYS_LIMIT + 2):
                        nodes = self.tree(None, value, place)
                        marks = self.run_once(MASKING_ON, nodes, marks, days=day)
                        self.assertEqual(self.shown(), before)
                    self.assertEqual(marks, {})
                    sent = json.dumps(self.servers[DEV].batch_requests).casefold()
                    self.assertNotIn(value.casefold(), sent)


class TestANameThatLeftInEveryMaskedEnvironment(Deployment):
    """The record of the names of a masked tree is kept with the sync state
    and shared by the masked environments of the deployment: one masked
    again, after it was unmasked and nothing held the pseudonym any more, and
    one added after the name left or in the run it left in, are sent the
    pseudonym of a name that left."""

    def setUp(self) -> None:
        super().setUp()
        self.masker = self.pseudonyms[DEV]
        self.shown = f"orders for {self.masker.name('edgefake01')}"
        self.state: Dict[str, Any] = {}

    def edge(self, present: bool) -> List[ResourceNode]:
        return TestNamesThatLeftTheTree.edge(self, present)  # type: ignore[arg-type]

    def run_edge(self, flags: Optional[Mapping[str, bool]], present: bool, day: int) -> None:
        self.marks = self.run_once(
            flags, self.edge(present), getattr(self, "marks", {}), self.state, days=day, source=ACE
        )

    def masked_again(self, unmasking: Optional[Mapping[str, bool]]) -> None:
        self.deploy(DEV)
        self.run_edge(MASKING_ON, True, 0)
        app = self.held(DEV)[self.shown]["_id"]
        self.run_edge(MASKING_ON, False, 1)
        self.run_edge(unmasking, False, 2)
        self.assertEqual(self.held(DEV)["orders for edgefake01"]["_id"], app)
        # Past its grace period the server's component is gone: nothing in DEV
        # holds the pseudonym.
        self.run_edge(unmasking, False, GC_STALE_DAYS_LIMIT + 2)
        self.assertNotIn(self.masker.name("edgefake01"), self.held(DEV))
        start = len(self.servers[DEV].batch_requests)
        self.run_edge(MASKING_ON, False, GC_STALE_DAYS_LIMIT + 3)
        self.assertEqual(self.held(DEV)[self.shown]["_id"], app)
        self.assertNotIn("edgefake01", json.dumps(self.servers[DEV].batch_requests[start:]))
        self.assertIn(DEPARTED_STATE_KEY, self.state)

    def test_dev_masked_again_after_its_switch_unmasked_it(self) -> None:
        self.masked_again(UNMASK_DEV)

    def test_dev_masked_again_after_the_feature_was_switched_off(self) -> None:
        self.masked_again(None)

    def test_an_environment_added_after_the_name_left(self) -> None:
        self.deploy(DEV)
        self.run_edge(MASKING_ON, True, 0)
        self.run_edge(MASKING_ON, False, 1)
        self.deploy(QA, DEV)
        self.run_edge(MASKING_ON, False, 2)
        self.assertIn(self.shown, self.held(QA))
        self.assertNotIn("edgefake01", self.sent(QA))

    def test_an_environment_added_in_the_run_the_name_left_in(self) -> None:
        self.deploy(DEV)
        self.run_edge(MASKING_ON, True, 0)
        self.deploy(QA, DEV)
        self.run_edge(MASKING_ON, False, 1)
        for priority in (QA, DEV):
            with self.subTest(priority=priority):
                self.assertIn(self.shown, self.held(priority))
                self.assertNotIn("edgefake01", self.sent(priority))


class TestANameThatLeftUnderEveryForm(Deployment):
    """A name that left stays masked under every form a pseudonym of the tree
    takes, where two components carry a kept name's mark and through a CALM
    rename, and a kept name an environment was left holding is masked."""

    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)
        self.masker = self.pseudonyms[DEV]

    def edge(self, present: bool) -> List[ResourceNode]:
        return TestNamesThatLeftTheTree.edge(self, present)  # type: ignore[arg-type]

    def longer(self, name: str) -> str:
        return f"{NAME_PREFIX}{self.masker.digest('longer', name)[:24]}"

    def test_a_name_pushed_under_its_longer_form_keeps_it_once_it_left(self) -> None:
        def tree(both: bool) -> List[ResourceNode]:
            servers = ("ACEFAKE01", "host-b", *(("host-a",) if both else ()))
            nodes = [
                make_node(f"s-{name}", name, source=ACE, resource_type="ACEIntegrationServer")
                for name in servers
            ]
            nodes.append(
                make_node(
                    "a1",
                    "orders for host-a",
                    depth=1,
                    source=ACE,
                    parent_id="s-ACEFAKE01",
                    resource_type="ACEApplication",
                )
            )
            return [*nodes, *ledgers("s-ACEFAKE01")]

        shown = f"orders for {self.longer('host-a')}"
        with colliding_names("host-a", "host-b"):
            marks = self.run_once(MASKING_ON, tree(True), {}, source=ACE)
            app = self.held(DEV)[shown]["_id"]
            for day in (1, GC_STALE_DAYS_LIMIT + 2):
                marks = self.run_once(MASKING_ON, tree(False), marks, days=day, source=ACE)
                self.assertEqual(self.held(DEV)[shown]["_id"], app)
        self.assertNotIn("host-a", self.sent(DEV))

    def test_two_components_that_carry_the_mark_both_stay_masked(self) -> None:
        marks = self.run_once(MASKING_ON, self.edge(True), {}, source=ACE)
        shown = f"orders for {self.masker.name('edgefake01')}"
        app = self.held(DEV)[shown]
        # A copy made by hand, mark and all, that a read serves first.
        server = self.servers[DEV]
        server.components = {
            "c-copy": {**app, "_id": "c-copy", "name": "orders (copy)"},
            **server.components,
        }
        start = len(server.batch_requests)
        self.run_once(MASKING_ON, self.edge(False), marks, days=1, source=ACE)
        self.assertEqual(self.held(DEV)[shown]["_id"], app["_id"])
        self.assertNotIn("edgefake01", json.dumps(server.batch_requests[start:]))

    def test_a_calm_rename_keeps_what_left_masked(self) -> None:
        Config.ATTRIBUTE_REGISTRY = {
            **Config.ATTRIBUTE_REGISTRY,
            CALM_UNIQUE_ID_FIELD: "CALM_Unique_ID",
        }
        self.servers[DEV].contexts[WS] = {
            "customFields": [{"apiKey": "CALM_Unique_ID", "calculated": False, "readOnly": False}],
            "componentTypes": [
                {"typeId": "ct-general", "name": "General", "customFields": ["CALM_Unique_ID"]}
            ],
        }

        def element(unique_id: str, name: str, resource_type: str = "Service") -> ResourceNode:
            return make_node(
                f"{ELEMENT_NODE_ID_PREFIX}{unique_id}",
                name,
                source="ArchitectureAsCode",
                resource_type=resource_type,
                extra_fields={CALM_UNIQUE_ID_FIELD: unique_id},
            )

        def tree(with_owner: bool) -> List[ResourceNode]:
            nodes = [element(f"l{number}", f"Ledger {number}") for number in range(LEDGERS)]
            if with_owner:
                nodes.append(element("ada", "Ada Fake", "Person"))
            nodes.append(element("pay", "Payments for Ada Fake"))
            return nodes

        shown = f"Payments for {self.masker.name('Ada Fake')}"
        marks = self.run_once(MASKING_ON, tree(True), {}, source="ArchitectureAsCode")
        service = self.held(DEV)[shown]["_id"]
        self.run_once(MASKING_ON, tree(False), marks, days=1, source="ArchitectureAsCode")
        self.assertEqual(self.held(DEV)[shown]["_id"], service)
        self.assertNotIn("Ada Fake", self.sent(DEV))

    def test_a_kept_name_left_unmasked_is_masked_under_its_longer_form_where_taken(
        self,
    ) -> None:
        def tree(with_app: bool) -> List[ResourceNode]:
            nodes = [make_node("s1", "ACEFAKE01", source=ACE, resource_type="ACEIntegrationServer")]
            if with_app:
                nodes.append(
                    make_node(
                        "a1",
                        "billing",
                        depth=1,
                        source=ACE,
                        parent_id="s1",
                        resource_type="ACEApplication",
                    )
                )
            return [*nodes, *ledgers("s1")]

        marks = self.run_once(UNMASK_DEV, tree(True), {}, source=ACE)
        app = self.held(DEV)["billing"]["_id"]
        # A flat item of another source holds the pseudonym the name would take.
        self.multi(MASKING_ON).push_batch(
            upsert_operations([{"name": "billing"}], WS, source="VMware"), workspace_id=WS
        )
        self.assertIn(self.masker.name("billing"), self.held(DEV))
        self.run_once(MASKING_ON, tree(False), marks, days=1, source=ACE)
        held = self.held(DEV)
        self.assertNotIn("billing", held)
        self.assertEqual(held[self.longer("billing")]["_id"], app)

    def test_an_orphan_gone_from_the_primary_is_deleted_from_the_rest_after_its_grace(
        self,
    ) -> None:
        # Every environment is masked, so the orphan is marked under its
        # pseudonym. Removed from the authoritative one by hand, it is still
        # marked, and deleted from DEV once due.
        self.deploy(QA, DEV)
        gone = self.masker.name("vm-prod-08")
        marks = self.run_once(MASKING_ON, fleet(8), {})
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=1)
        self.assertEqual(list(marks), [gone])
        primary = self.servers[QA]
        del primary.components[
            next(key for key, held in primary.components.items() if held["name"] == gone)
        ]
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=2)
        self.assertEqual(list(marks), [gone])
        self.assertIn(gone, self.held(DEV))
        marks = self.run_once(MASKING_ON, fleet(7), marks, days=GC_STALE_DAYS_LIMIT + 1)
        self.assertEqual(marks, {})
        self.assertNotIn(gone, self.held(DEV))


class _NativeDeltaStub(StubConnector):
    """A flat source whose read holds only what changed."""

    @property
    def supports_native_delta(self) -> bool:
        return True


class TestAFlatItemInItsGracePeriod(FlatRuns):
    """A flat item the source no longer reads is kept for its grace period. It
    is sent with the whole catalogue when masking starts, and is deleted, by
    its pseudonym, when its grace ends."""

    def test_it_is_masked_when_masking_starts_and_deleted_when_its_grace_ends(self) -> None:
        kept, stale = self.ITEMS
        self.run_sync(None, self.ITEMS, changed=self.ITEMS)
        ids = {priority: self.ids(priority) for priority in (QA, DEV)}
        start = {priority: len(self.servers[priority].batch_requests) for priority in (QA, DEV)}
        marker = {"2": self.NOW.isoformat()}
        for _ in range(2):
            self.run_sync(MASKING_ON, [kept], stale=marker, stored=self.ITEMS)
            for priority in (QA, DEV):
                with self.subTest(priority=priority):
                    self.assertEqual(sorted(self.held(priority)), self.pseudonyms_of(kept, stale))
                    self.assertEqual(self.ids(priority), ids[priority])
        self.run_sync(MASKING_ON, [kept], deleted=[stale], stored=self.ITEMS, due=True)
        for priority in (QA, DEV):
            with self.subTest(priority=priority):
                self.assertEqual(sorted(self.held(priority)), self.pseudonyms_of(kept))
                sent = json.dumps(self.servers[priority].batch_requests[start[priority] :])
                self.assertNotIn("vm-flat", sent)
        self.assertEqual(sorted(self.held(PROD)), self.names(kept))

    def test_an_item_the_run_deletes_is_not_sent_again(self) -> None:
        kept, gone = self.ITEMS
        marker = {"2": self.NOW.isoformat()}
        for connector in (
            StubConnector(name="VMware", workspace=WS),
            _NativeDeltaStub(name="VMware", workspace=WS),
        ):
            native = connector.supports_native_delta
            with self.subTest(native=native):
                mgr = bare_manager([connector])
                as_mock(mgr.store.stream_catalog).return_value = [dict(i) for i in self.ITEMS]
                if not native:
                    mgr.state.extracted_records["VMware"] = [dict(kept)]
                resent = mgr._whole_flat_catalog(connector, marker, in_grace=[dict(gone)])
                self.assertEqual(self.names(*resent), self.names(kept))
                held = mgr._whole_flat_catalog(connector, marker, in_grace=[])
                self.assertEqual(self.names(*held), self.names(*self.ITEMS))


class TestAResendThatFails(FlatRuns):
    """A whole catalogue the authoritative environment did not take fails its
    source for the run, and is sent again by the next."""

    def test_it_fails_the_source_and_is_sent_again_next_run(self) -> None:
        self.deploy(DEV)
        self.run_sync(None, self.ITEMS, changed=self.ITEMS)
        with patch.object(ArdoqMultiClient, "resend_flat_catalogue", side_effect=APIError("down")):
            with self.assertRaisesRegex(APIError, "Not pushed to Ardoq: VMware"):
                self.run_sync(MASKING_ON, self.ITEMS)
        self.assertEqual(sorted(self.held(DEV)), self.names(*self.ITEMS))
        self.run_sync(MASKING_ON, self.ITEMS)
        self.assertEqual(sorted(self.held(DEV)), self.pseudonyms_of(*self.ITEMS))


class TestTheRecordInItsStore(FlatRuns):
    """A run of the sync reads the record of the names that left a masked tree
    from its store, hands the clients the store to write it to, and keeps
    what they hold at its end; never in the sync state, and not at all for a
    deployment that has no masking key."""

    def test_a_run_reads_the_record_and_has_the_clients_keep_it(self) -> None:
        kept = {WS: {ACE: {"key": "k", "names": {"a" * 24: "masked-000000000001 1"}}}}
        self.names_kept = kept
        with (
            patch.object(ArdoqMultiClient, "read_departed_names") as read,
            patch.object(ArdoqMultiClient, "keep_departed_names") as keep,
        ):
            self.run_sync(MASKING_ON, self.ITEMS)
        self.assertEqual(read.call_args.args[:2], (kept, None))
        read.call_args.args[2]({"written": "ahead"})
        self.assertEqual(self.names_saved, [{"written": "ahead"}])
        keep.assert_called_once_with(True)
        self.assertNotIn(DEPARTED_STATE_KEY, self.state)

    def test_a_deployment_without_a_masking_key_reads_and_keeps_none(self) -> None:
        Config.ARDOQ_MASKING_KEY = None
        self.names_kept = {WS: {ACE: {"names": {"a" * 24: "masked-000000000001 1"}}}}
        self.run_sync(None, self.ITEMS, changed=self.ITEMS)
        self.assertEqual((self.names_read, self.names_saved), (0, []))
        self.assertNotIn(DEPARTED_STATE_KEY, self.state)

    def test_with_the_feature_off_nothing_is_read_and_nothing_is_kept(self) -> None:
        fingerprint = key_fingerprint(self.pseudonyms[DEV])
        names = {"a" * 24: "masked-000000000001 1 2026-12-01"}
        self.names_kept = {WS: {"Retired": {"key": fingerprint, "names": names}}}
        # The key is set: the feature was on, and may be again.
        self.run_sync(None, self.ITEMS, changed=self.ITEMS)
        self.assertEqual((self.names_read, self.names_saved), (0, []))
        self.assertNotIn(DEPARTED_STATE_KEY, self.state)
