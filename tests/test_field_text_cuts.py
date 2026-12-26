"""A field's text longer than its limit is cut between two words (ADR 0067).

Masking in DEV and QA replaces a mail address, a host name, an IP address or
an account ID only whole, so a text cut inside one leaves a part of it
readable there. Every reader below writes a text of people's words to a
field. For each: a text within the limit is written as it was, a longer one
ends at the last space within the limit, one word longer than the limit is
left out whole, a no-break space is a place to cut, and what the masked
environments are sent holds no part of a value the cut fell in. Names and
identifiers are cut as before; they are not part of this decision.
"""

import unittest
from dataclasses import dataclass
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, cast

from _testsupport import make_node
from test_field_model import context
from test_masked_client import DEV, MASKING_ON, PROD, QA, WS, Deployment

from ardoq_sync.config import Config
from ardoq_sync.connectors import (
    aws_iam_identity,
    azure_migrate_vmware,
    collibra,
    entra_identity,
    gcp_identity,
    gcp_identity_facts,
    identity_values,
    kubernetes_nodes,
    kubernetes_openshift,
    oci_identity_facts,
    oci_policy,
    openshift_cluster_manager,
    servicenow_ai,
    servicenow_business,
    servicenow_ham,
    servicenow_records,
)
from ardoq_sync.declared_sources import reader as declared_reader
from ardoq_sync.intel import models as intel_models
from ardoq_sync.masking.names import NamesInText
from ardoq_sync.masking.pseudonyms import Pseudonymizer
from ardoq_sync.messaging import rules as messaging_rules
from ardoq_sync.models import ResourceNode
from ardoq_sync.openshift_attributes import NONE
from ardoq_sync.registries import RegistryManager
from ardoq_sync.security_findings import model as findings
from ardoq_sync.sync import cmdb_first
from ardoq_sync.sync.mapper import MAPPER_FIELDS
from ardoq_sync.sync.masked_forms import NameForms
from ardoq_sync.utils.bounded_lists import joined_within
from ardoq_sync.utils.dog_tag import DOG_TAG_RAW_FIELD, MAX_RAW_LENGTH, parse_dog_tag
from ardoq_sync.utils.text import clipped_words, entries_within, without_userinfo

MASK = Pseudonymizer(bytes.fromhex("11" * 32))
NO_BREAK_SPACE = "\u00a0"
# Values masking replaces whole, and the part of each a cut inside it leaves.
SECRETS: Dict[str, Tuple[str, str]] = {
    "a mail address": ("ada.byron@apexfinancial.example", "ada.byron@apexfin"),
    "a host name": ("pay-db-01.corp.apexfinancial.example", "pay-db-01.corp.apexfin"),
    "an IP address": ("10.20.30.44", "10.20.3"),
    "an account ID": ("123456789012", "1234567"),
}


def expected(whole: str, limit: int) -> str:
    """What is kept of ``whole``, worked out another way than the code does:
    the words that end within ``limit``, and nothing of a word that does not."""
    if len(whole) <= limit:
        return whole
    spaces = [at for at in range(1, limit + 1) if whole[at].isspace()]
    return whole[: spaces[-1]].rstrip() if spaces else ""


@dataclass(frozen=True)
class Site:
    """One place a text is written to a field: ``read`` is what it writes of
    the words a test gives it, between ``prefix`` and ``suffix`` where it
    says more than those words."""

    limit: int
    read: Callable[[str], str]
    prefix: str = ""
    suffix: str = ""
    # A reader that removes mail addresses itself is not given one.
    addresses: bool = True
    # False for a reader to which a no-break space is no place to cut: it
    # removes one, or reads it as part of a word.
    no_break_space: bool = True

    def whole(self, text: str) -> str:
        """What the site would write with no limit."""
        return f"{self.prefix}{text}{self.suffix}"

    @property
    def room(self) -> int:
        """How many characters of words fit with nothing cut."""
        return self.limit - len(self.prefix) - len(self.suffix)


def _finding_standard(text: str) -> str:
    record: Dict[str, Any] = {
        "Id": "f-1",
        "Severity": {"Label": "HIGH"},
        "Workflow": {"Status": "NEW"},
        "RecordState": "ACTIVE",
        "ProductName": text,
        "GeneratorId": text,
    }
    finding = findings.finding_of(record, findings.load_mappings().providers["aws"])
    assert finding is not None
    assert finding.control == finding.standard
    return finding.standard


def _aws_reason(text: str) -> str:
    held = aws_iam_identity.Assessment()
    held.high(aws_iam_identity.Policy("inline", "p", {}), text)
    return held.reasons[0]


def _aws_key(text: str) -> str:
    moment = datetime(2026, 12, 1, tzinfo=timezone.utc)
    row = {"access_key_1_last_used_service": text, "access_key_1_last_used_region": "N/A"}
    return aws_iam_identity._key_text("1", moment, moment, True, row)


def _gcp_record(text: str) -> str:
    result = SimpleNamespace(display_name=text, description=text)
    record = gcp_identity.resource_record(result, False, "p")
    assert record["description"] == record["displayName"]
    return str(record["displayName"])


def _texts(value: object) -> Tuple[str, ...]:
    held = cast(List[object], value) if isinstance(value, list) else []
    return tuple(str(item) for item in held)


def _node_image(text: str) -> str:
    node = {"status": {"nodeInfo": {"osImage": text}}}
    return "".join(
        kubernetes_nodes.node_facts([node]).get(kubernetes_nodes.NODE_OS_IMAGES_FIELD, ())
    )


def _project_name(text: str) -> str:
    annotations = {kubernetes_openshift.DISPLAY_NAME_ANNOTATION: text}
    found = kubernetes_openshift.project_fields({"annotations": annotations})
    return str(found.get("project_display_name", ""))


def _business_application(text: str) -> str:
    fields = servicenow_records.business_app_fields({"short_description": text})
    return str(fields.get("short_description") or "")


def _ai_model(text: str) -> str:
    fields = servicenow_ai.product_model_fields({"model_family": text})
    return str(fields.get(servicenow_ai.MODEL_FAMILY_FIELD) or "")


SITES: Dict[str, Site] = {
    "an Entra permission": Site(
        256,
        lambda text: entra_identity.Permission(text, "r", "User.Read", "application").text,
        suffix=": User.Read (application)",
    ),
    "an Entra directory role": Site(
        256,
        lambda text: entra_identity.DirectoryRole("id", "Reader", through=text).text,
        prefix="Reader, through group ",
    ),
    "an Entra Azure role": Site(
        256,
        lambda text: entra_identity.AzureRole("id", "Owner", "sub", through=text).text,
        prefix="Owner on sub, through group ",
    ),
    "an OCI statement": Site(256, oci_policy.shown, addresses=False),
    "a ServiceNow text column": Site(
        512, lambda text: servicenow_records.prose_of({"f": text}, "f") or ""
    ),
    "a ServiceNow display value": Site(
        512,
        lambda text: servicenow_records.prose_of({"f": {"display_value": text}}, "f") or "",
    ),
    "a business application's description": Site(512, _business_application),
    "a capability's description": Site(
        512,
        lambda text: (
            servicenow_business._text({"short_description": text}, "short_description") or ""
        ),
    ),
    "an AI product model's family": Site(200, _ai_model),
    "an AI asset's frameworks": Site(
        500,
        lambda text: str(
            servicenow_ai.digital_asset_fields(
                {"u_regulatory_frameworks": text, "regulatory_frameworks": text},
                "t",
                servicenow_ai.AiInventory(),
            ).get("ai_regulatory_frameworks")
            or ""
        ),
    ),
    "a Google Cloud text": Site(256, gcp_identity_facts.words),
    "a Google Cloud text without addresses": Site(
        256, gcp_identity_facts.redacted, addresses=False
    ),
    "a Google Cloud display name and description": Site(256, _gcp_record),
    "a Google Cloud role binding": Site(
        256,
        lambda text: (
            gcp_identity_facts.Binding(
                "roles/viewer", "group:g", f"//x/projects/p/things/{text}", "x/Thing", True
            ).text
        ),
        prefix="roles/viewer on ",
        suffix=" (conditional)",
        addresses=False,
    ),
    "an AWS policy": Site(
        256,
        lambda text: aws_iam_identity.Policy("inline", text, None).text,
        prefix="inline ",
    ),
    "an AWS reason": Site(256, _aws_reason, "inline p: "),
    "an AWS access key": Site(
        256,
        _aws_key,
        "access key 1, created 2026-12-01, last used 2026-12-01 (",
        ")",
    ),
    "an identity text": Site(256, identity_values.cut_words),
    "a messaging field": Site(256, lambda text: str(messaging_rules._scalar(text))),
    "a messaging field as it is typed": Site(
        256, lambda text: str(messaging_rules._typed("messaging_text", text) or "")
    ),
    "a security finding's standard and control": Site(256, _finding_standard),
    "a declared source's field": Site(1000, lambda text: str(declared_reader._field(text) or "")),
    "a declared source's list entry": Site(
        1000, lambda text: "".join(_texts(declared_reader._field([text])))
    ),
    "a Collibra sensitivity": Site(100, lambda text: collibra.sensitivity_text(text) or ""),
    "a Kubernetes text of several words": Site(
        256, kubernetes_nodes.safe_words, no_break_space=False
    ),
    "a node's image": Site(256, _node_image, no_break_space=False),
    "a project's display name": Site(256, _project_name, no_break_space=False),
    "a machine's system, as Azure Migrate names it": Site(
        200,
        lambda text: azure_migrate_vmware._guest_os({"guestOsDetails": {"osName": text}}),
        no_break_space=False,
    ),
}


def words(length: int, space: str = " ") -> str:
    """Exactly ``length`` characters of five-letter words, the last one whole."""
    text = space.join(["words"] * (length // 6 + 1))
    return text[:length] if text[length - 1 : length] != space else text[: length - 1] + "s"


class EverySiteTest(unittest.TestCase):
    def test_the_sites_are_described_as_they_write(self) -> None:
        for name, site in SITES.items():
            with self.subTest(site=name):
                self.assertEqual(site.read("two words"), site.whole("two words"))
                self.assertGreater(site.room, 40)

    def test_a_text_within_the_limit_is_written_as_it_was(self) -> None:
        for name, site in SITES.items():
            with self.subTest(site=name):
                for length in (1, site.room - 1, site.room):
                    text = words(length)
                    self.assertEqual(len(text), length)
                    self.assertEqual(site.read(text), site.whole(text))
                # Before, a text was cut where the limit fell: within it, that is
                # the same text, to the character.
                text = words(site.room)
                self.assertEqual(site.read(text), site.whole(text)[: site.limit])
                self.assertEqual(len(site.read(text)), site.limit)

    def test_a_longer_text_ends_at_the_last_space_within_the_limit(self) -> None:
        for name, site in SITES.items():
            with self.subTest(site=name):
                for over in (1, 2, 3, 4, 5, 6, 7, 300):
                    text = words(site.room + over)
                    kept = site.read(text)
                    whole = site.whole(text)
                    self.assertEqual(kept, expected(whole, site.limit), over)
                    self.assertLessEqual(len(kept), site.limit)
                    self.assertTrue(whole.startswith(kept))
                    self.assertTrue(whole[len(kept)].isspace(), "cut inside a word")
                    self.assertEqual(kept, kept.rstrip())

    def test_a_word_that_ends_on_the_limit_is_kept(self) -> None:
        for name, site in SITES.items():
            with self.subTest(site=name):
                text = words(site.limit - len(site.prefix)) + " more"
                kept = site.read(text)
                self.assertEqual(kept, expected(site.whole(text), site.limit))
                if not site.suffix:
                    self.assertEqual(kept, site.prefix + words(site.limit - len(site.prefix)))
                    self.assertEqual(len(kept), site.limit)

    def test_one_word_longer_than_the_limit_is_left_out_whole(self) -> None:
        for name, site in SITES.items():
            with self.subTest(site=name):
                kept = site.read("x" * (site.limit + 40))
                self.assertNotIn("xx", kept)
                self.assertEqual(kept, expected(site.whole("x" * (site.limit + 40)), site.limit))

    def test_a_no_break_space_is_a_place_to_cut(self) -> None:
        for name, site in SITES.items():
            if not site.no_break_space:
                continue
            with self.subTest(site=name):
                text = words(site.limit + 40, NO_BREAK_SPACE)
                # The OCI reader writes any run of space as one ASCII space.
                kept = site.read(text).replace(" ", NO_BREAK_SPACE)
                whole = site.whole(text).replace(" ", NO_BREAK_SPACE)
                self.assertTrue(kept.endswith("words"), kept[-12:])
                self.assertEqual(kept, expected(whole, site.limit))
                self.assertGreater(len(kept), site.limit - 6)

    def test_a_masked_environment_is_sent_no_part_of_a_value_the_cut_fell_in(self) -> None:
        for name, site in SITES.items():
            with self.subTest(site=name):
                for what, (secret, part) in SECRETS.items():
                    if "@" in secret and not site.addresses:
                        continue
                    # The value begins a few characters before the limit.
                    before = site.limit - len(site.prefix) - len(part) - 1
                    text = f"{words(before)} {secret} and more"
                    with self.subTest(value=what):
                        whole = site.whole(text)
                        self.assertEqual(whole[: site.limit][-len(part) :], part)
                        # Cut where the limit falls, masking leaves the part readable.
                        self.assertIn(part, MASK.text(whole[: site.limit]))
                        kept = site.read(text)
                        self.assertNotIn(part, kept)
                        self.assertNotIn(part, MASK.text(kept))
                        self.assertEqual(kept, whole[: site.limit - len(part)].rstrip())

    def test_a_value_within_the_limit_is_masked_whole_as_before(self) -> None:
        for name, site in SITES.items():
            with self.subTest(site=name):
                for what, (secret, _) in SECRETS.items():
                    if "@" in secret and not site.addresses:
                        continue
                    with self.subTest(value=what):
                        masked = MASK.text(site.read(f"seen {secret} today"))
                        self.assertNotIn(secret, masked)


class ANameOfSeveralWordsTest(unittest.TestCase):
    """A stated limit of ADR 0067. Masking finds a mail address, a host name,
    an IP address or an identifier by its shape, which is one word, so a cut
    between words keeps it whole or leaves it out. A name of a tree is found
    as its whole run of words: one the limit falls in keeps its first words,
    which masking then does not know. When that is corrected, this test is
    the one to change."""

    NAME = "Ada Byron"

    def masked(self, text: str) -> str:
        names = NamesInText({self.NAME: MASK.name(self.NAME)})
        return NameForms(MASK).text(text, names)

    def test_a_name_within_the_limit_is_replaced_whole(self) -> None:
        kept = identity_values.cut_words(f"owned by {self.NAME} today")
        self.assertNotIn("Ada", self.masked(kept))
        self.assertNotIn("Byron", self.masked(kept))

    def test_a_name_the_limit_falls_in_keeps_its_first_word_unmasked(self) -> None:
        limit = identity_values.MAX_TEXT_LENGTH
        text = f"{words(limit - 4)} {self.NAME} and more"
        kept = identity_values.cut_words(text)
        self.assertTrue(kept.endswith(" Ada"))
        self.assertEqual(len(kept), limit)
        self.assertTrue(self.masked(kept).endswith(" Ada"))
        self.assertNotIn("Byron", self.masked(kept))


class WhereNothingIsKeptTest(unittest.TestCase):
    """What each reader does with a text of one word longer than its limit:
    its own rule for a field with no value."""

    LONG = "x" * 2000

    def test_a_servicenow_column_is_absent(self) -> None:
        self.assertIsNone(servicenow_records.prose_of({"f": self.LONG}, "f"))
        self.assertIsNone(servicenow_records.prose_of({"f": "  "}, "f"))
        self.assertIsNone(servicenow_records.prose_of({}, "f"))
        self.assertIsNone(servicenow_records.prose_of({"f": True}, "f"))
        self.assertEqual(servicenow_records.prose_of({"f": 7}, "f"), "7")
        self.assertNotIn(
            "short_description",
            servicenow_records.business_app_fields({"short_description": self.LONG}),
        )
        self.assertIsNone(servicenow_business._text({"c": self.LONG}, "c"))

    def test_a_servicenow_column_falls_back_to_the_next_one_named(self) -> None:
        family = servicenow_ai.MODEL_FAMILY_FIELD
        row = {"model_family": self.LONG, "u_model_family": "Apex Large"}
        names = servicenow_ai._FAMILY_FIELDS
        self.assertEqual(names[:1], ("model_family",))
        self.assertIn("u_model_family", names)
        self.assertEqual(servicenow_ai.product_model_fields(row)[family], "Apex Large")
        self.assertNotIn(family, servicenow_ai.product_model_fields({"model_family": self.LONG}))
        self.assertEqual(
            servicenow_records.first_prose({"a": " ", "b": "one two three"}, ("a", "b"), 8),
            "one two",
        )
        self.assertIsNone(servicenow_records.first_prose({"a": self.LONG}, ("a", "b"), 8))

    def test_a_display_value_is_read_before_the_stored_one(self) -> None:
        field = {"display_value": "shown words", "value": "stored"}
        self.assertEqual(servicenow_records.prose_of({"f": field}, "f"), "shown words")
        blank = {"display_value": " ", "value": "stored words"}
        self.assertEqual(servicenow_records.prose_of({"f": blank}, "f"), "stored words")
        self.assertEqual(servicenow_records.prose_of({"f": field}, "f", 8), "shown")
        spaced = {"display_value": "  shown words  ", "value": "stored"}
        self.assertEqual(servicenow_records.prose_of({"f": spaced}, "f"), "shown words")
        self.assertEqual(servicenow_records.display_of({"f": spaced}, "f"), "shown words")

    def test_an_identity_s_list_leaves_the_entry_out_and_keeps_its_level(self) -> None:
        permission = entra_identity.Permission(
            self.LONG, "r", "User.ReadWrite.All", entra_identity.APPLICATION
        )
        self.assertEqual(permission.text, "")
        role = entra_identity.DirectoryRole("id", self.LONG, through="Admins")
        self.assertEqual(role.text, "")
        fields = entra_identity.privilege_fields([permission], [role], [])
        self.assertEqual(fields["identity_permission_count"], 1)
        self.assertEqual(fields["identity_permissions"], [])
        self.assertEqual(fields["entra_directory_roles"], [])
        # What the identity may do is judged from the role and the permission,
        # never from their texts.
        self.assertEqual(fields["identity_privilege"], entra_identity.HIGH_PRIVILEGE)
        self.assertEqual(fields["identity_high_privilege"], [identity_values.REASON_NOT_SHOWN])
        self.assertEqual(identity_values.REASON_NOT_SHOWN, "Too long to display")
        # A privileged role whose name cannot be written is no label alone.
        administrator = entra_identity.DirectoryRole(
            "62e90394-69f5-4237-9190-012177145e10", self.LONG
        )
        self.assertTrue(administrator.privileged)
        owner = entra_identity.AzureRole(
            "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", self.LONG, "/subscriptions/0000"
        )
        self.assertTrue(owner.broad)
        for fields in (
            entra_identity.privilege_fields([], [administrator], []),
            entra_identity.privilege_fields([], [], [owner]),
        ):
            self.assertEqual(fields["identity_privilege"], entra_identity.HIGH_PRIVILEGE)
            self.assertEqual(fields["identity_high_privilege"], [identity_values.REASON_NOT_SHOWN])

    def test_a_google_cloud_text_is_empty_and_the_account_keeps_its_fixed_description(
        self,
    ) -> None:
        self.assertEqual(gcp_identity_facts.words(self.LONG), "")
        self.assertEqual(gcp_identity_facts.words(None), "")
        self.assertEqual(gcp_identity_facts.words(7), "")
        self.assertEqual(gcp_identity_facts.redacted(self.LONG), "")
        self.assertEqual(gcp_identity_facts.words("  two words  "), "two words")
        self.assertEqual(gcp_identity_facts.words("a\x00b\u200bc"), "abc")
        self.assertEqual(gcp_identity_facts.words("one two three", 8), "one two")

    def test_a_messaging_field_is_absent(self) -> None:
        self.assertEqual(messaging_rules._scalar(self.LONG), "")
        self.assertIsNone(messaging_rules._typed("messaging_text", self.LONG))
        document = {"text": self.LONG, "path": "/a/" + "b" * 300 + "/queue"}
        self.assertEqual(messaging_rules.evaluate({"path": "text"}, document), "")
        # Before, the last part of a path cut in the middle was taken for its name.
        self.assertEqual(messaging_rules.evaluate({"path": "path", "last": True}, document), "")

    def test_a_finding_s_standard_and_control_are_left_out(self) -> None:
        self.assertEqual(_finding_standard(self.LONG), "")

    def test_a_difference_keeps_its_three_dots(self) -> None:
        self.assertEqual(cmdb_first._clip(self.LONG), "...")


ADMIN_ROLE = "arn:aws:iam::111122223333:role/Admin"


def _aws_document(action: str, resource: str) -> Dict[str, Any]:
    statement = {"Effect": "Allow", "Action": action, "Resource": resource}
    return {"Version": "2012-10-17", "Statement": [statement]}


def _aws_reasons(name: str, action: str, resource: str) -> Tuple[str, ...]:
    """Why an identity that holds one policy of ``name`` is high privilege,
    where the role it may take on is one."""
    high = {ADMIN_ROLE: aws_iam_identity.assess([_aws_policy("p", "*", "*")])}
    fields = aws_iam_identity.privilege_fields([_aws_policy(name, action, resource)], roles=high)
    return tuple(fields["identity_high_privilege"])


def _aws_policy(name: str, action: str, resource: str) -> aws_iam_identity.Policy:
    return aws_iam_identity.Policy("inline", name, _aws_document(action, resource))


class AwsReasonsTest(unittest.TestCase):
    """Each reason an AWS identity is high privilege, with a policy name long
    enough that the reason passes the limit."""

    CASES = {
        "a statement over every resource": ("iam:*", "*"),
        "a statement that names a resource of IAM": ("iam:CreateAccessKey", ADMIN_ROLE),
        "a role it may take on": ("sts:AssumeRole", ADMIN_ROLE),
    }

    def test_a_reason_longer_than_the_limit_ends_on_a_word(self) -> None:
        limit = identity_values.MAX_TEXT_LENGTH
        for name, (action, resource) in self.CASES.items():
            (short,) = _aws_reasons("p", action, resource)
            said = short.removeprefix("inline p")
            self.assertTrue(said.startswith(": "), short)
            for length in range(limit - len(said) - 12, limit - len(said) + 12):
                with self.subTest(reason=name, length=length):
                    policy = words(length)
                    (reason,) = _aws_reasons(policy, action, resource)
                    self.assertEqual(reason, expected(f"inline {policy}{said}", limit))

    def test_a_role_it_may_take_on_is_cut_once_where_it_becomes_a_reason(self) -> None:
        # What is said of the role ends on the limit, at the space before
        # "on": cut once, the whole word before it is kept.
        policy = "p" * 233
        said = f"inline {policy}: sts:AssumeRole"
        self.assertEqual(len(said), identity_values.MAX_TEXT_LENGTH)
        self.assertEqual(_aws_reasons(policy, "sts:AssumeRole", ADMIN_ROLE), (said,))

    def test_a_policy_named_by_one_long_word_still_gives_its_reason(self) -> None:
        # The name is left out whole. The policy's kind and what it allows
        # stand, so a high-privilege identity is never without a reason.
        self.assertEqual(
            _aws_reasons("x" * 300, "iam:*", "*"),
            ("inline: every action of iam on every resource",),
        )
        self.assertEqual(
            _aws_reasons("x" * 300, "sts:AssumeRole", ADMIN_ROLE),
            ("inline: sts:AssumeRole on role/Admin, a high-privilege role",),
        )
        # A list of reasons never holds an empty one.
        self.assertEqual(identity_values.bounded(["", "b", "a"]), ["a", "b"])

    def test_a_high_privilege_identity_is_never_without_a_reason(self) -> None:
        # An Entra reason begins with a name, so one long word can be all of it.
        unnamed = entra_identity.Permission(
            "x" * 300, "sp", "Directory.ReadWrite.All", entra_identity.APPLICATION
        )
        named = entra_identity.Permission(
            "Microsoft Graph", "sp", "Directory.ReadWrite.All", entra_identity.APPLICATION
        )
        self.assertEqual(unnamed.text, "")
        fields = entra_identity.privilege_fields([unnamed], [], [])
        self.assertEqual(fields["identity_privilege"], "High privilege")
        self.assertEqual(fields["identity_high_privilege"], [identity_values.REASON_NOT_SHOWN])
        # Beside a reason that can be written, the one that cannot is left out.
        fields = entra_identity.privilege_fields([unnamed, named], [], [])
        self.assertEqual(fields["identity_high_privilege"], [named.text])
        self.assertEqual(identity_values.reasons_shown(["b", "", "a"]), ["a", "b"])
        self.assertNotIn("identity_high_privilege", entra_identity.privilege_fields([], [], []))


class MessagingTextTest(unittest.TestCase):
    def test_a_text_is_stripped_and_a_control_character_stays(self) -> None:
        limit = messaging_rules.MAX_TEXT_CHARS
        self.assertEqual(messaging_rules._scalar("  a b  "), "a b")
        self.assertEqual(messaging_rules._scalar(" " + "x" * limit + " "), "x" * limit)
        self.assertEqual(messaging_rules._scalar("a\x00\x01b"), "a\x00\x01b")
        self.assertEqual(messaging_rules._scalar("   "), "")

    def test_a_list_is_cut_between_two_entries(self) -> None:
        hosts = [f"host-{number:02d}.corp.apexfinancial.example" for number in range(40)]
        text = str(messaging_rules._scalar(hosts))
        # Six whole and the count of the rest: a seventh has no room beside it.
        self.assertEqual(text, ", ".join(hosts[:6]) + " ... and 34 more")
        self.assertLessEqual(len(text), messaging_rules.MAX_TEXT_CHARS)
        self.assertEqual(len(", ".join(hosts[:7])), 250)
        self.assertEqual(messaging_rules._scalar(hosts[:7]), ", ".join(hosts[:7]))
        self.assertEqual(messaging_rules._scalar(["b", 2, " a ", None, 1.5]), "2, a, b")
        self.assertEqual(messaging_rules._scalar(["b", "x" * 300]), "b ... and 1 more")
        self.assertEqual(messaging_rules._scalar(["x" * 300, "y" * 300]), "... and 2 more")
        # No more entries than the most a list keeps, and the rest counted.
        most = messaging_rules.MAX_LIST_ITEMS
        many = [f"{number:03d}" for number in range(most + 5)]
        short = str(messaging_rules._scalar(many[:most]))
        self.assertEqual(short, ", ".join(many[:most]))
        self.assertLessEqual(len(short), messaging_rules.MAX_TEXT_CHARS)
        self.assertEqual(
            messaging_rules._scalar(many), ", ".join(many[: most - 2]) + " ... and 7 more"
        )
        # Where every entry has room, the most a list keeps still bounds it.
        letters = ["a"] * (most + 5)
        self.assertEqual(
            messaging_rules._scalar(letters), ", ".join(letters[:most]) + " ... and 5 more"
        )

    def test_a_field_joined_from_several_values_is_cut_once_between_two_of_them(self) -> None:
        limit = messaging_rules.MAX_TEXT_CHARS
        document = {name: f"{name} " + "v" * 58 for name in "abcde"}
        joined = messaging_rules.evaluate({"join": list("abcde")}, document)
        every = [document[name] for name in "abcde"]
        self.assertEqual(len(", ".join(every[:4])), 246)
        # Three and the count: a fourth has no room beside it.
        self.assertEqual(joined, ", ".join(every[:3]) + " ... and 2 more")
        # What the field holds is what was joined: it is not cut a second time.
        self.assertEqual(messaging_rules._typed("messaging_text", joined), joined)
        self.assertEqual(
            messaging_rules.evaluate({"join": ["a", "missing", "b"]}, document),
            ", ".join(every[:2]),
        )
        flags = {f"flag-{number:02d}-" + "f" * 30: f"on{number}" for number in range(9)}
        said = messaging_rules.evaluate({"flags": flags}, {f"on{n}": True for n in range(9)})
        names = list(flags)
        self.assertEqual(said, ", ".join(names[:6]) + " ... and 3 more")
        self.assertLessEqual(len(str(said)), limit)
        self.assertEqual(
            messaging_rules.evaluate({"flags": flags}, {"on0": True, "on2": True, "on3": 1}),
            f"{names[0]}, {names[2]}",
        )

    def test_a_listing_in_a_field_keeps_its_count_and_whole_rows(self) -> None:
        rows = [
            {"name": f"subscription-{number:02d}", "to": "ada.byron@apexfinancial.example"}
            for number in range(12)
        ]
        spec = {"path": "rows", "parts": ["name", "to"]}
        listed = str(messaging_rules.evaluate(spec, {"rows": rows}))
        entry = "subscription-00 (ada.byron@apexfinancial.example)"
        self.assertEqual(
            listed, ", ".join(entry.replace("00", f"{n:02d}") for n in range(4)) + " ... and 8 more"
        )
        self.assertLessEqual(len(listed), messaging_rules.MAX_TEXT_CHARS)
        self.assertEqual(messaging_rules._typed("messaging_text", listed), listed)

    def test_a_plain_text_is_typed_between_two_words(self) -> None:
        self.assertEqual(
            messaging_rules._typed("messaging_text", "kept, as it is,"), "kept, as it is,"
        )
        self.assertEqual(messaging_rules._typed("messaging_text", 7), "7")
        long = words(300)
        self.assertEqual(messaging_rules._typed("messaging_text", long), expected(long, 256))
        self.assertIsNone(messaging_rules._typed("messaging_text", "x" * 300))

    def test_an_entry_of_a_list_that_is_only_space_is_no_entry(self) -> None:
        self.assertEqual(messaging_rules._scalar(["", "b", "  ", "a"]), "a, b")
        self.assertEqual(messaging_rules._scalar(["", " "]), "")

    def test_a_summary_is_cut_between_two_rows(self) -> None:
        rule = messaging_rules.SummaryRule(
            "", (messaging_rules.PartRule("name"), messaging_rules.PartRule("to", "to"))
        )
        rows = [{"name": f"rule-{number:02d}", "to": "queue " + "q" * 30} for number in range(40)]
        text = messaging_rules.summary_text(rule, rows)
        entry = "rule-00 (to: queue " + "q" * 30 + ")"
        self.assertTrue(text.startswith(entry + ", rule-01 ("))
        limit = messaging_rules.MAX_TEXT_CHARS * 2
        self.assertLessEqual(len(text), limit)
        kept = text.count("rule-")
        self.assertTrue(text.endswith(f") ... and {40 - kept} more"))
        # No other row has room beside the count.
        self.assertEqual(kept, (limit - len(" ... and 28 more") + 2) // (len(entry) + 2))
        self.assertEqual(messaging_rules.summary_text(rule, rows[:2]).count("rule-"), 2)

    def test_a_summary_whose_rows_show_nothing_is_empty_however_many_rows(self) -> None:
        rule = messaging_rules.SummaryRule("", (messaging_rules.PartRule("name"),))
        for rows_held in (1, 50, 51, 400):
            with self.subTest(rows=rows_held):
                empty: List[Dict[str, Any]] = [{} for _ in range(rows_held)]
                self.assertEqual(messaging_rules.summary_text(rule, empty), "")

    def test_a_summary_counts_every_row_it_left_out(self) -> None:
        rule = messaging_rules.SummaryRule("", (messaging_rules.PartRule("name"),))
        read = messaging_rules.MAX_LIST_ITEMS
        for rows_held in (read, read + 1, 700):
            with self.subTest(rows=rows_held):
                rows = [{"name": f"r{number:03d}"} for number in range(rows_held)]
                text = messaging_rules.summary_text(rule, rows)
                self.assertLessEqual(len(text), messaging_rules.MAX_TEXT_CHARS * 2)
                kept = text.count("r0")
                if rows_held == read:
                    self.assertEqual(text, ", ".join(row["name"] for row in rows))
                else:
                    self.assertTrue(text.endswith(f" ... and {rows_held - kept} more"), text[-30:])
                    self.assertLessEqual(kept, read)

    def test_rows_past_those_read_are_counted_and_not_read(self) -> None:
        rule = messaging_rules.SummaryRule("", (messaging_rules.PartRule("name"),))
        read = messaging_rules.MAX_LIST_ITEMS
        rows = [{"name": "a"} for _ in range(read)] + [{"name": "never-read"}] * 300
        text = messaging_rules.summary_text(rule, rows)
        self.assertNotIn("never-read", text)
        self.assertEqual(text, ", ".join(["a"] * read) + " ... and 300 more")

    def test_joined_within_counts_what_its_caller_left_out(self) -> None:
        self.assertEqual(joined_within(["a", "b"], 30, beyond=3), "a, b ... and 3 more")
        self.assertEqual(joined_within(["a", "b"], 30, beyond=0), "a, b")
        self.assertEqual(joined_within(["a", "b"], 30, beyond=-4), "a, b")
        self.assertEqual(joined_within(["a", "b"], 30, most=1, beyond=3), "a ... and 4 more")
        self.assertEqual(joined_within(["a", "b"], 30, most=1, beyond=-4), "a ... and 1 more")
        self.assertEqual(joined_within(["aaaa", "bb"], 19, beyond=98), "... and 100 more")
        # The count is of all that is left, so its digits take the room.
        self.assertEqual(joined_within(["aaaa", "bb"], 21, beyond=98), "aaaa ... and 99 more")
        self.assertEqual(joined_within(["aaaa", "bb"], 21, beyond=97), "aaaa ... and 98 more")
        self.assertEqual(joined_within(["aaaa", "b"], 22, beyond=7), "aaaa, b ... and 7 more")
        self.assertEqual(joined_within(["aaaa", "b"], 21, beyond=7), "aaaa ... and 8 more")


class DifferenceTextTest(unittest.TestCase):
    def test_a_value_is_whole_or_its_words_and_three_dots(self) -> None:
        limit = cmdb_first.MAX_VALUE_LENGTH
        self.assertEqual(limit, 80)
        for length in (1, 79, 80):
            self.assertEqual(cmdb_first._clip(words(length)), words(length))
        for length in (81, 82, 83, 84, 85, 86, 200):
            kept = cmdb_first._clip(words(length))
            self.assertEqual(kept, expected(words(length), limit - 3) + "...")
            self.assertLessEqual(len(kept), limit)
            self.assertTrue(kept.endswith("words..."), kept)
        self.assertEqual(cmdb_first._clip("word " * 15 + "ab " + "x" * 9), "word " * 15 + "ab...")

    def test_a_host_the_cut_fell_in_is_not_shown_in_part(self) -> None:
        secret, part = SECRETS["a host name"]
        value = f"{words(80 - 3 - len(part) - 1)} {secret} standby"
        self.assertEqual(value[:77][-len(part) :], part)
        self.assertIn(part, MASK.text(value[:77] + "..."))
        kept = cmdb_first._clip(value)
        self.assertEqual(kept, words(80 - 3 - len(part) - 1) + "...")
        self.assertEqual(MASK.text(kept), kept)


class HelpersTest(unittest.TestCase):
    def test_clipped_words(self) -> None:
        self.assertEqual(clipped_words("", 10), "")
        self.assertEqual(clipped_words("abcdefghij", 10), "abcdefghij")
        self.assertEqual(clipped_words("abcdefghijk", 10), "...")
        self.assertEqual(clipped_words("abc defg hij", 10), "abc...")
        self.assertEqual(clipped_words("abc def ghij", 10), "abc def...")
        self.assertEqual(clipped_words("abcdefg hijk", 10), "abcdefg...")
        self.assertEqual(clipped_words("abcdefgh ijk", 10), "...")
        self.assertEqual(
            clipped_words(f"ab{NO_BREAK_SPACE}cd efghijk", 10), f"ab{NO_BREAK_SPACE}cd..."
        )

    def test_joined_within_at_the_character(self) -> None:
        # Four readers of this decision join their lists with it (ADR 0061).
        self.assertEqual(joined_within(["abcd", "efgh"], 10), "abcd, efgh")
        self.assertEqual(joined_within(["abcd", "efghi"], 10), "... and 2 more")
        # The first entry has no separator before it, and an entry is kept
        # when it and the count fill the limit to the character.
        self.assertEqual(joined_within(["ab", "x" * 30], 17), "ab ... and 1 more")
        self.assertEqual(joined_within(["abc", "x" * 30], 17), "... and 2 more")
        self.assertEqual(
            joined_within(["a", "b", "x" * 30], 20, separator=";"), "a;b ... and 1 more"
        )

    def test_entries_within(self) -> None:
        self.assertEqual(entries_within([], 10), [])
        self.assertEqual(entries_within(["abc"], 10), ["abc"])
        self.assertEqual(entries_within(["abcd", "efgh"], 10), ["abcd", "efgh"])
        self.assertEqual(entries_within(["abcd", "efghi"], 10), ["abcd"])
        self.assertEqual(entries_within(["abcd", "efghi", "j"], 10), ["abcd"])
        self.assertEqual(entries_within(["abcdefghijk", "l"], 10), [])
        self.assertEqual(entries_within(["abcdefghij", "l"], 10), ["abcdefghij"])
        self.assertEqual(entries_within(["ab", "cd", "ef"], 10, "; "), ["ab", "cd", "ef"])
        self.assertEqual(entries_within(["ab", "cd", "efg"], 10, "; "), ["ab", "cd"])
        self.assertEqual(entries_within(("a b", "c d"), 10), ["a b", "c d"])


class ListsTest(unittest.TestCase):
    """A list written as one text is cut between two entries and says how
    many it left out."""

    def test_the_tags_as_they_were_read_end_with_the_count_of_the_rest(self) -> None:
        tags = [f"TEAM-{number:02d}-of-payments" for number in range(20)]
        raw = parse_dog_tag(tags).fields()[DOG_TAG_RAW_FIELD]
        self.assertEqual(raw, ", ".join(tags[:11]) + " ... and 9 more")
        self.assertLessEqual(len(raw), MAX_RAW_LENGTH)
        self.assertEqual(len(", ".join(tags[:12]) + " ... and 8 more"), 265)
        self.assertEqual(parse_dog_tag(tags[:5]).fields()[DOG_TAG_RAW_FIELD], ", ".join(tags[:5]))

    def test_the_upgrades_of_a_cluster_are_each_whole(self) -> None:
        ocm = openshift_cluster_manager
        versions = [f"4.18.{number:02d}-" + "n" * 172 for number in range(14)]
        # Eleven fill the field to the character.
        self.assertEqual(len(", ".join(versions[:11])), kubernetes_nodes.MAX_FIELD_TEXT)
        said = ocm._upgrades({"available_upgrades": versions})
        self.assertEqual(said, ", ".join(versions[:11]) + f" ({ocm.TRUNCATED}: 11 of 14)")
        self.assertEqual(
            ocm._upgrades({"available_upgrades": versions[:11]}), ", ".join(versions[:11])
        )
        # More than are kept, with room for each: said as it was before.
        short = [f"4.18.{number}" for number in range(ocm.MAX_UPGRADES + 5)]
        self.assertEqual(
            ocm._upgrades({"available_upgrades": short}),
            ", ".join(short[: ocm.MAX_UPGRADES])
            + f" ({ocm.TRUNCATED}: {ocm.MAX_UPGRADES} of {ocm.MAX_UPGRADES + 5})",
        )
        self.assertEqual(ocm._upgrades({"available_upgrades": []}), NONE)

    def test_the_pools_of_a_cluster_are_each_whole(self) -> None:
        ocm = openshift_cluster_manager
        pools = [
            {
                "name": f"pool-{number:02d}-" + "p" * 240,
                "replicas": 2,
                "min": None,
                "max": None,
                "size": "",
            }
            for number in range(10)
        ]
        texts = [f"{pool['name']}: 2" for pool in pools]
        self.assertGreater(len(", ".join(texts[:8])), kubernetes_nodes.MAX_FIELD_TEXT)
        with self.assertLogs(
            "ardoq_sync.connectors.openshift_cluster_manager", "WARNING"
        ) as logged:
            found = ocm.pool_fields(pools)
        self.assertIn("10 pools; 7 are kept", logged.output[0])
        self.assertEqual(
            found,
            {"rosa_worker_pools": ", ".join(texts[:7]) + f" ({ocm.TRUNCATED}: 7 of 10 pools)"},
        )
        whole = ocm.pool_fields(pools[:7])
        self.assertEqual(
            whole, {"rosa_worker_pools": ", ".join(texts[:7]), "rosa_worker_count": 14}
        )


class OtherReadersTest(unittest.TestCase):
    def test_a_matching_rule_is_cut_between_two_clauses(self) -> None:
        # A rule has a comma between its clauses and often no space at all.
        clauses = [
            f"instance.compartment.id='ocid1.compartment.oc1..{number}" + "a" * 60 + "'"
            for number in range(5)
        ]
        rule = "ANY{" + ",".join(clauses) + "}"
        kept = oci_policy.shown_rule(rule)
        self.assertEqual(kept, "ANY{" + ",".join(clauses[:2]) + " ... and 3 more")
        self.assertLessEqual(len(kept), oci_policy.MAX_STATEMENT_LENGTH)
        short = "ANY{" + ",".join(clauses[:2]) + "}"
        self.assertEqual(oci_policy.shown_rule(short), short)
        self.assertEqual(len(short), 226)
        # As a statement is: on one line, with no address and no user's name.
        self.assertEqual(
            oci_policy.shown_rule("ALL {request.user.name = 'ada',\n tag.owner = 'a@b.example'}"),
            "ALL {request.user.name = <name>, tag.owner = '<address>'}",
        )
        fields = oci_identity_facts.rule_fields(rule, None)
        self.assertEqual(fields["oci_identity_matching_rule"], kept)

    def test_a_url_s_user_and_password_are_removed_whole(self) -> None:
        text = "from https://ada.byron:s3cret@pay-db-01.corp.example/x and ftp://ada@files.example"
        said = "from https://pay-db-01.corp.example/x and ftp://files.example"
        self.assertEqual(oci_policy.shown(text), said)
        self.assertEqual(gcp_identity_facts.redacted(text), said)
        self.assertEqual(
            without_userinfo("a@b.example at https://host/x@y"), "a@b.example at https://host/x@y"
        )
        self.assertEqual(
            without_userinfo("https://" + "u" * 300 + ":" + "p" * 211 + "@host"), "https://host"
        )
        self.assertEqual(
            without_userinfo("mongodb://u:p@h1.example,u2:p2@h2.example/db"),
            "mongodb://h1.example,h2.example/db",
        )
        self.assertEqual(without_userinfo("https://u:p,q@host/x"), "https://host/x")
        long = "mongodb://u:p@h1.example," + "u" * 300 + ":" + "p" * 211 + "@h2.example"
        self.assertEqual(without_userinfo(long), "mongodb://h1.example,h2.example")

    def test_an_address_in_a_query_or_a_fragment_is_no_user(self) -> None:
        cases = {
            "see https://host.example?mail=ada.byron@corp.example": (
                "see https://host.example?mail=<address>",
                "see https:<address>",
            ),
            "https://host.example#user=ada@corp.example now": (
                "https://host.example#user=<address> now",
                "https:<address> now",
            ),
            "https://h.example?a=1&user=svc@proj.iam.gserviceaccount.com": (
                "https://h.example?a=1&user=<address>",
                "https:<address>",
            ),
        }
        for text, (statement, grant) in cases.items():
            with self.subTest(text=text):
                self.assertEqual(without_userinfo(text), text)
                self.assertEqual(oci_policy.shown(text), statement)
                self.assertEqual(gcp_identity_facts.redacted(text), grant)
        # White space ends a URL: an address after it is not its user.
        spaced = "https://host.example mail ada@corp.example"
        self.assertEqual(without_userinfo(spaced), spaced)
        self.assertEqual(
            without_userinfo("x://host\tada@corp.example"), "x://host\tada@corp.example"
        )

    def test_the_users_that_are_not_found_are_a_stated_limit(self) -> None:
        # ADR 0067, Limits. When one is corrected, this test is the one to change.
        for text in (
            "https://ada:pa/ss@host.example/x",
            "https://ada:pa?ss@host.example/x",
            "https://" + "u" * 513 + "@host",
            "mongodb://h1.example," + "u" * 513 + "@h2.example",
        ):
            with self.subTest(text=text[:40]):
                self.assertEqual(without_userinfo(text), text)
        self.assertEqual(gcp_identity_facts.redacted(None), "")

    def test_the_hosts_before_the_first_user_of_a_list_are_not_shown(self) -> None:
        # ADR 0067, Limits: all before the first "@" is the user, for a
        # password may hold a comma. No secret is written.
        self.assertEqual(
            without_userinfo("mongodb://h1.example,u2:p2@h2.example/db"), "mongodb://h2.example/db"
        )
        self.assertEqual(
            without_userinfo("kafka://broker1.example:9092,admin:s3cret@broker2.example:9092"),
            "kafka://broker2.example:9092",
        )
        # After it, a host with no user is kept and each later user removed.
        self.assertEqual(
            without_userinfo("x://u:p@h1.example,h2.example,u3:p3@h3.example"),
            "x://h1.example,h2.example,h3.example",
        )

    def test_a_user_past_the_part_of_a_url_that_is_read_is_left(self) -> None:
        # ADR 0067, Limits: 2,048 characters after the scheme are read.
        text = "x://" + "a" * 2046 + ",u:p@h.example"
        self.assertEqual(without_userinfo(text), text)

    def test_a_cluster_s_update_history_keeps_whole_updates(self) -> None:
        rows = [
            {
                "version": f"4.18.{number}-" + "v" * 240,
                "state": "s" * 250,
                "startedTime": "2026-12-01T00:00:00Z",
            }
            for number in range(5)
        ]
        entries = [f"{row['version']} {row['state']} 2026-12-01" for row in rows]
        listed = [{"metadata": {"name": "version"}, "status": {"history": rows}}]
        said = kubernetes_openshift.version_fields(listed)["update_history"]
        self.assertEqual(said, "; ".join(entries[:3]) + " (truncated: 3 of 5)")
        self.assertGreater(len("; ".join(entries[:4])), kubernetes_nodes.MAX_FIELD_TEXT)
        listed = [{"metadata": {"name": "version"}, "status": {"history": rows[:3]}}]
        self.assertEqual(
            kubernetes_openshift.version_fields(listed)["update_history"], "; ".join(entries[:3])
        )
        listed = [{"metadata": {"name": "version"}, "status": {}}]
        self.assertEqual(kubernetes_openshift.version_fields(listed)["update_history"], NONE)

    def test_an_update_history_counts_what_stands_between_two_updates(self) -> None:
        def said(last_state: int) -> str:
            rows = [
                {
                    "version": f"4.18.{number}-" + "v" * 240,
                    "state": "s" * (last_state if number == 3 else 250),
                    "startedTime": "2026-12-01T00:00:00Z",
                }
                for number in range(4)
            ]
            listed = [{"metadata": {"name": "version"}, "status": {"history": rows}}]
            return kubernetes_openshift.version_fields(listed)["update_history"]

        # Four updates and the three "; " between them fill the field exactly.
        whole = said(208)
        self.assertEqual(len(whole), kubernetes_nodes.MAX_FIELD_TEXT)
        self.assertEqual(whole.count("; "), 3)
        self.assertNotIn("truncated", whole)
        self.assertTrue(said(209).endswith(" (truncated: 3 of 4)"))

    def test_a_threat_s_description_ends_on_a_word(self) -> None:
        limit = intel_models.MAX_DESCRIPTION_LENGTH
        for length in (limit - 1, limit, limit + 1, limit + 2, limit + 7, limit + 400):
            with self.subTest(length=length):
                text = words(length)
                found = intel_models.IntelObject.build("p", "id-1", "threat", "n", description=text)
                self.assertEqual(found.description, expected(text, limit))
        long = intel_models.IntelObject.build("p", "id-1", "threat", "n", description="x" * 2100)
        self.assertEqual(long.description, "")
        none = intel_models.IntelObject.build("p", "id-1", "threat", "n", description=None)
        self.assertEqual(none.description, "")
        # A name and an attribute are cut where the limit falls, as before.
        self.assertEqual(intel_models.log_safe_text("x" * 300, 200), "x" * 200)

    def test_a_declared_source_s_text_is_stripped_and_left_out_when_one_long_word(self) -> None:
        limit = declared_reader.MAX_TEXT_LENGTH
        self.assertEqual(declared_reader._field("  two words  "), "two words")
        self.assertEqual(declared_reader._field(" " + "x" * limit + " "), "x" * limit)
        self.assertIsNone(declared_reader._field("x" * (limit + 1)))
        self.assertIsNone(declared_reader._field("   "))
        self.assertEqual(declared_reader._field(["b", "x" * (limit + 1), " a ", 3]), ["a", "b"])
        self.assertIsNone(declared_reader._field(["x" * (limit + 1)]))
        self.assertEqual(declared_reader._field(7), 7)

    def test_a_sensitivity_of_one_long_word_is_none(self) -> None:
        self.assertIsNone(collibra.sensitivity_text("x" * 101))
        self.assertEqual(collibra.sensitivity_text("x" * 100), "x" * 100)
        self.assertEqual(collibra.sensitivity_text("<p>Highly  sensitive</p>"), "Highly sensitive")

    def test_a_kubernetes_text_is_printable_and_runs_no_formula(self) -> None:
        self.assertEqual(kubernetes_nodes.safe_words(" =two\x00 words "), "'=two words")
        self.assertEqual(kubernetes_nodes.safe_words(7), "")
        # The quote before a formula counts towards the limit.
        text = "=" + words(254)
        self.assertEqual(kubernetes_nodes.safe_words(text + " more"), "'" + text)
        self.assertEqual(len("'" + text), kubernetes_nodes.MAX_TEXT)
        self.assertEqual(
            kubernetes_nodes.safe_words(text + "s more"), expected("'" + text + "s more", 256)
        )
        self.assertEqual(kubernetes_nodes.safe_text("=" + "x" * 300), "'=" + "x" * 254)
        # A no-break space is not printable: it is removed, and the words it
        # stood between are one word.
        self.assertEqual(kubernetes_nodes.safe_words(f"a{NO_BREAK_SPACE}b"), "ab")

    def test_azure_migrate_reads_a_no_break_space_as_part_of_a_word(self) -> None:
        read = azure_migrate_vmware._guest_os
        long = words(240, NO_BREAK_SPACE)
        self.assertEqual(read({"guestOsDetails": {"osName": long}}), "")
        self.assertEqual(read({"guestOsDetails": {"osName": f"Linux {long}"}}), "Linux")

    def test_a_system_s_name_and_version_are_cut_as_one_text(self) -> None:
        read = azure_migrate_vmware._guest_os
        name, version = words(150), words(100)
        details = {"osName": name, "osVersion": version}
        self.assertEqual(
            read({"guestOsDetails": details}),
            expected(f"{name} {version}", azure_migrate_vmware.MAX_TEXT),
        )
        details = {"osName": "Windows Server 2019", "osVersion": "x" * 300}
        self.assertEqual(read({"operatingSystemDetails": details}), "Windows Server 2019")
        details = {"osName": "x" * 300, "osVersion": "10.0"}
        self.assertEqual(read({"guestOsDetails": details}), "10.0")
        self.assertEqual(read({}), "")
        # A version alone, longer than is kept, ends on a word too.
        long = words(240)
        self.assertEqual(read({"guestOsDetails": {"osVersion": long}}), expected(long, 200))


class NamesAndIdentifiersTest(unittest.TestCase):
    """What this decision leaves alone is cut where its limit falls, as before."""

    def test_a_servicenow_value_and_display_value_are_cut_at_the_limit(self) -> None:
        limit = servicenow_records.MAX_FIELD_LENGTH
        long = "word " * 200
        self.assertEqual(servicenow_records.value_of({"f": f"  {long}"}, "f"), long[:limit])
        self.assertEqual(servicenow_records.value_of({"f": {"value": long}}, "f"), long[:limit])
        self.assertEqual(
            servicenow_records.display_of({"f": {"display_value": long, "value": "v"}}, "f"),
            long[:limit],
        )
        self.assertEqual(
            servicenow_records.display_of({"f": {"display_value": " ", "value": long}}, "f"),
            long[:limit],
        )
        for nothing in ({}, {"f": None}, {"f": True}, {"f": "  "}, {"f": {"value": None}}):
            self.assertIsNone(servicenow_records.value_of(nothing, "f"))
            self.assertIsNone(servicenow_records.display_of(nothing, "f"))
        self.assertEqual(servicenow_records.value_of({"f": 0}, "f"), "0")
        self.assertEqual(
            servicenow_records.first_display({"a": " ", "b": long}, "ab"), long[:limit]
        )

    def test_a_servicenow_identifier_is_cut_at_the_limit(self) -> None:
        row = {"c": "ab " * 100}
        self.assertEqual(
            servicenow_business._identifier(row, "c"),
            ("ab " * 100)[: servicenow_business.MAX_ID_LENGTH],
        )
        self.assertIsNone(servicenow_business._identifier({}, "c"))
        model = servicenow_ai.product_model_fields({"model_number": "m " * 150, "version": "9"})
        self.assertEqual(model["model_number"], ("m " * 150).strip()[:200])
        self.assertEqual(model["version"], "9")

    def test_every_ai_field_but_a_family_and_the_frameworks_is_cut_at_its_limit(self) -> None:
        long = "abcdef " * 300
        columns = ("model_number", "vendor", "version", "cpe", "model_family")
        model = servicenow_ai.product_model_fields(dict.fromkeys(columns, long))
        for name, limit in (("model_number", 200), ("version", 200), ("cpe", 500)):
            with self.subTest(field=name):
                self.assertEqual(model[name], long[:limit])
                self.assertFalse(long.startswith(model[name] + " "), "ends on a word")
        # A vendor's name is cut between words, as a record's name is (ADR 0068).
        self.assertEqual(model["vendor"], ("abcdef " * 28).strip())
        self.assertEqual(model[servicenow_ai.MODEL_FAMILY_FIELD], ("abcdef " * 28).strip())
        asset = servicenow_ai.digital_asset_fields(
            dict.fromkeys(("asset_tag", "model_family", "regulatory_frameworks"), long),
            "t",
            servicenow_ai.AiInventory(),
        )
        self.assertEqual(asset["asset_tag"], long[:200])
        self.assertEqual(asset[servicenow_ai.MODEL_FAMILY_FIELD], ("abcdef " * 28).strip())
        self.assertEqual(asset["ai_regulatory_frameworks"], ("abcdef " * 71).strip())

    def test_an_ai_vendor_is_cut_between_words_and_a_hardware_vendor_at_the_limit(self) -> None:
        # An AI product model's vendor is cut between words, as a record's name is (ADR 0068).
        odd = "Apexx " * 60
        model = servicenow_ai.product_model_fields({"vendor": odd, "model_family": odd})
        self.assertEqual(model["vendor"], ("Apexx " * 33).strip())
        self.assertLessEqual(len(model["vendor"]), servicenow_ai.MAX_FAMILY_LENGTH)
        self.assertTrue(model[servicenow_ai.MODEL_FAMILY_FIELD].endswith("Apexx"))
        # A hardware model's vendor names its node, so it stays cut at the limit.
        hardware = servicenow_ham.model_fields({"manufacturer": odd}, {})
        self.assertEqual(hardware["vendor"], odd[: servicenow_ham.MAX_TEXT_LENGTH])
        self.assertEqual(
            servicenow_ham.model_fields({"manufacturer": "x" * 300}, {})["vendor"], "x" * 200
        )

    def test_an_entra_scope_and_a_google_cloud_domain_are_one_word(self) -> None:
        self.assertEqual(identity_values.text_of("x" * 300), "x" * 256)
        self.assertEqual(gcp_identity_facts.text("x" * 300), "x" * 256)
        self.assertEqual(
            gcp_identity_facts._holder("domain:" + "d" * 300, frozenset()),
            "domain " + "d" * 256,
        )
        self.assertEqual(
            gcp_identity_facts._holder("domain:apexfinancial.example", frozenset()),
            "domain apexfinancial.example",
        )


if __name__ == "__main__":
    unittest.main()


class ATextNoLongerWrittenIsEmptiedTest(Deployment):
    """A text that was written cut inside a word, and of which a reader now
    writes nothing, is emptied in every environment by the next run: a field
    of the sync's own that a node no longer supplies is sent as null (ADR
    0031). The registry is the built-in one, so a field is the sync's own only
    on the sources that carry it. The cases that keep the old text are the
    limits ADR 0067 states."""

    OLD = ("x" * 180 + "ada.byron@apexfinancial.example")[:200]
    CLEARED = (
        ("ServiceNow", "business_description"),
        ("ServiceNow", "ai_model_family"),
        ("ServiceNow", "finding_standard"),
        ("AWS", "messaging_schema"),
        ("Azure", "messaging_schema"),
        ("GCP", "messaging_schema"),
        ("OCI", "messaging_schema"),
        ("Collibra", "data_sensitivity"),
        ("AWS", "data_sensitivity"),
        ("VMware", "data_sensitivity"),
        ("VMware", "vmware_guest_os_version"),
        ("OCIIdentity", "oci_identity_matching_rule"),
        ("EntraID", "entra_directory_roles"),
        ("AWS", "cmdb_differences"),
    )
    # A declared source that is no carrier of the field: the built-in mapping
    # does not make the field the sync's own there.
    KEPT = (
        ("Flexera", "business_description"),
        ("Flexera", "vendor"),
        ("Flexera", "data_sensitivity"),
    )

    def setUp(self) -> None:
        super().setUp()
        self.use({})

    def use(self, published: Dict[str, str]) -> None:
        registry, defaults = RegistryManager.merged_attributes(published)
        Config.ATTRIBUTE_REGISTRY = registry
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = defaults
        self.targets = sorted({*registry.values(), *MAPPER_FIELDS})

    def tree(self, source: str, key: str, text: Optional[str]) -> List[ResourceNode]:
        root = make_node(f"{source}-root", f"{source} root", source=source, resource_type="Account")
        kids = [
            make_node(
                f"{source}-{number}",
                f"thing-{source}-{number}",
                depth=1,
                source=source,
                parent_id=root.id,
                resource_type="Instance",
                extra_fields={key: text} if text is not None and number == 1 else {},
            )
            for number in (1, 2)
        ]
        return [root, *kids]

    def texts(self, priority: int, key: str) -> List[str]:
        """Every value of the field the environment holds that is not empty."""
        target = Config.ATTRIBUTE_REGISTRY[key]
        found: List[str] = []
        for component in self.servers[priority].components_in(WS):
            fields = cast(Dict[str, object], component.get("customFields") or {})
            if fields.get(target) is not None:
                found.append(str(fields[target]))
        return found

    def two_runs(
        self, environments: Sequence[int], source: str, key: str, read: bool = True
    ) -> Dict[int, Tuple[List[str], List[str]]]:
        """What each environment holds of the field after a run that wrote the
        old text and after one in which the reader writes nothing."""
        self.deploy(*environments)
        for priority in environments:
            server = self.servers[priority]
            server.components.clear()
            server.references.clear()
            if read:
                server.contexts[WS] = context(self.targets)
        state: Dict[str, Any] = {}
        flags = MASKING_ON if DEV in environments else None
        old = self.tree(source, key, self.OLD)
        marks = self.run_once(flags, old, {}, state, source=source)
        first = {priority: self.texts(priority, key) for priority in environments}
        self.run_once(flags, self.tree(source, key, None), marks, state, days=1, source=source)
        return {priority: (first[priority], self.texts(priority, key)) for priority in environments}

    def test_the_next_run_empties_it_where_the_source_carries_the_field(self) -> None:
        for environments in ((PROD, QA, DEV), (DEV,)):
            for source, key in self.CLEARED:
                with self.subTest(environments=environments, source=source, field=key):
                    for before, after in self.two_runs(environments, source, key).values():
                        self.assertEqual(len(before), 1)
                        self.assertEqual(after, [])

    def test_the_old_cut_was_readable_in_a_masked_environment_until_then(self) -> None:
        held = self.two_runs((PROD, QA, DEV), "ServiceNow", "business_description")
        for priority in (PROD, QA, DEV):
            (text,) = held[priority][0]
            self.assertIn("ada.byron@apexfin", text)

    def test_a_field_a_source_does_not_carry_is_kept_until_its_mapping_is_published(self) -> None:
        # ADR 0067, Limits. When that is corrected, this test is the one to change.
        for environments in ((PROD, QA, DEV), (DEV,)):
            for source, key in self.KEPT:
                with self.subTest(environments=environments, source=source, field=key):
                    for before, after in self.two_runs(environments, source, key).values():
                        self.assertEqual(len(before), 1)
                        self.assertEqual(after, before)
        self.use({"business_description": "Business_Description"})
        held = self.two_runs((PROD, DEV), "Flexera", "business_description")
        for before, after in held.values():
            self.assertEqual(len(before), 1)
            self.assertEqual(after, [])

    def test_a_workspace_whose_fields_were_not_read_keeps_it(self) -> None:
        # Published, for a field mapped only by default is not written at all
        # to a workspace whose fields are not known.
        self.use({"business_description": "Business_Description"})
        with self.assertLogs("ardoq_sync.sync.client.ArdoqClient", "WARNING"):
            held = self.two_runs((PROD,), "ServiceNow", "business_description", read=False)
        self.assertEqual(held[PROD], ([self.OLD], [self.OLD]))
