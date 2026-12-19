"""Cloud security findings: the mapping file, the stamping, the four reads and the
connector hooks (ADR 0048).

The records the fakes return are in the shape each service documents: the AWS
finding and the Oracle problem as the installed SDK models them, the Google
finding as the Security Command Center v2 reference gives it, the Azure row as
the mapping file's own Resource Graph query projects it. The refusals are the
ones the live services gave on 2026-12-18.
"""

import copy
import importlib
import importlib.util
import json
import logging
import tempfile
import unittest
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, FakeResponse, make_node

from ardoq_sync.config import Config
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode, qualify_duplicate_names
from ardoq_sync.security_findings import catalog, readers
from ardoq_sync.security_findings.attach import findings_on, with_findings
from ardoq_sync.security_findings.model import (
    MAPPINGS_FILE,
    Finding,
    MappingError,
    Mappings,
    arn_names,
    clean_text,
    finding_keys,
    finding_of,
    load_mappings,
    mapped_part,
    parse_mappings,
    stamp_findings,
    stamp_not_reported,
    stamp_score,
    values_at,
)
from ardoq_sync.security_findings.readers import FindingsUnavailable
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.feature_flags import FF_FEATURE_CLOUD_SECURITY_FINDINGS
from ardoq_sync.utils.json_types import is_json_array

TODAY = date(2026, 12, 18)
LOG = logging.getLogger("tests.security_findings")
ON = {FF_FEATURE_CLOUD_SECURITY_FINDINGS: True}
BUCKET_ARN = "arn:aws:s3:::ardoq-sync-tf-test-98aec9"
AZURE_VM = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1"
GCP_BUCKET = "//storage.googleapis.com/assets-bucket"
OCI_BUCKET = "ocid1.bucket.oc1.iad.aaaa"


def document() -> Dict[str, Any]:
    loaded: Dict[str, Any] = json.loads(MAPPINGS_FILE.read_text(encoding="utf-8"))
    return loaded


def mappings() -> Mappings:
    return load_mappings()


def aws_finding(**changes: Any) -> Dict[str, Any]:
    finding: Dict[str, Any] = {
        "Id": "arn:aws:securityhub:us-east-2:111122223333:finding/f-1",
        "Title": "S3 general purpose buckets should block public access",
        "Severity": {"Label": "CRITICAL"},
        "Workflow": {"Status": "NEW"},
        "RecordState": "ACTIVE",
        "Compliance": {
            "Status": "FAILED",
            "SecurityControlId": "S3.8",
            "AssociatedStandards": [
                {"StandardsId": "standards/aws-foundational-security-best-practices/v/1.0.0"}
            ],
        },
        "ProductName": "Security Hub",
        "GeneratorId": "security-control/S3.8",
        "FirstObservedAt": "2026-12-01T10:00:00.000Z",
        "LastObservedAt": "2026-12-17T10:00:00.000Z",
        "CreatedAt": "2026-11-30T10:00:00.000Z",
        "UpdatedAt": "2026-12-17T11:00:00.000Z",
        "Resources": [{"Id": BUCKET_ARN, "Type": "AwsS3Bucket"}],
        "Description": "never read",
    }
    finding.update(changes)
    return finding


def azure_row(**changes: Any) -> Dict[str, Any]:
    row: Dict[str, Any] = {
        "id": f"{AZURE_VM}/providers/Microsoft.Security/assessments/a-1",
        "name": "a-1",
        "title": "Machines should have vulnerability findings resolved",
        "severity": "High",
        "status": "Unhealthy",
        "resourceId": AZURE_VM,
        "firstSeen": "2026-12-10T08:00:00Z",
        "lastSeen": "2026-12-16T08:00:00Z",
    }
    row.update(changes)
    return row


def gcp_finding(**changes: Any) -> Dict[str, Any]:
    finding: Dict[str, Any] = {
        "name": "projects/p-1/sources/s/locations/global/findings/f-1",
        "resourceName": GCP_BUCKET,
        "state": "ACTIVE",
        "category": "PUBLIC_BUCKET_ACL",
        "severity": "HIGH",
        "mute": "UNDEFINED",
        "createTime": "2026-12-05T00:00:00.123Z",
        "eventTime": "2026-12-17T00:00:00.456Z",
        "compliances": [{"standard": "cis", "version": "2.0", "ids": ["5.1"]}],
    }
    finding.update(changes)
    return finding


def oci_problem(**changes: Any) -> Dict[str, Any]:
    problem: Dict[str, Any] = {
        "id": "ocid1.cloudguardproblem.oc1.iad.p1",
        "compartment_id": "ocid1.compartment.oc1..c1",
        "detector_id": "IAAS_CONFIGURATION_DETECTOR",
        "detector_rule_id": "BUCKET_IS_PUBLIC",
        "labels": ["CIS_OCI_V1.1_OBJECTSTORAGE"],
        "lifecycle_detail": "OPEN",
        "lifecycle_state": "ACTIVE",
        "resource_id": OCI_BUCKET,
        "resource_name": "assets",
        "resource_type": "Bucket",
        "risk_level": "CRITICAL",
        "time_first_detected": "2026-12-08T00:00:00+00:00",
        "time_last_detected": "2026-12-17T00:00:00+00:00",
    }
    problem.update(changes)
    return problem


def aws_tree() -> List[ResourceNode]:
    return [
        make_node("acct", "AWS", 0, "AWS"),
        make_node("acct/us-east-2", "us-east-2", 1, "AWS", parent_id="acct"),
        make_node(
            "bucket",
            "bucket",
            2,
            "AWS",
            parent_id="acct/us-east-2",
            resource_type="AWS-S3-Bucket",
            extra_fields={
                "identifier": "ardoq-sync-tf-test-98aec9",
                "dog_tag_apm": "APM0001",
                "dog_tag_trmp": "TRMP9",
            },
        ),
        make_node(
            "queue",
            "queue",
            2,
            "AWS",
            parent_id="acct/us-east-2",
            extra_fields={
                "identifier": "https://sqs.us-east-2.amazonaws.com/111122223333/q",
                "properties": {"Arn": "arn:aws:sqs:us-east-2:111122223333:q"},
            },
        ),
    ]


def titled(title: str, **changes: Any) -> Dict[str, Any]:
    """A finding of a product that names no control: its title is its name."""
    return aws_finding(Title=title, Compliance={}, GeneratorId="", **changes)


def one_finding(mapping: Any) -> List[object]:
    return [aws_finding()]


def no_records(mapping: Any) -> List[object]:
    return []


class _Request:
    """What the Resource Graph SDK's request and options models hold."""

    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


def _as_plain(value: Any) -> Any:
    """What the OCI SDK's ``to_dict`` makes of a model: plain lists and mappings."""
    if is_json_array(value):
        return [_as_plain(item) for item in value]
    if isinstance(value, SimpleNamespace):
        return {name: _as_plain(item) for name, item in vars(value).items()}
    return value


class WithoutCloudSdks(unittest.TestCase):
    """The readers with a stand-in for each cloud SDK they load, so a test reads the
    same with the SDKs installed or not, and reaches no credential of the machine."""

    def setUp(self) -> None:
        super().setUp()
        stand_ins = {
            "QueryRequest": _Request,
            "QueryRequestOptions": _Request,
            "google_transport": SimpleNamespace(Request=object),
            "oci_util": SimpleNamespace(to_dict=_as_plain),
        }
        for name, stand_in in stand_ins.items():
            patcher = patch.object(readers, name, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)


def fields_of(nodes: List[ResourceNode], node_id: str) -> Dict[str, Any]:
    return next(node for node in nodes if node.id == node_id).extra_fields


class TestMappingFile(unittest.TestCase):
    def test_the_packaged_file_names_the_four_clouds(self):
        loaded = mappings()
        self.assertEqual(sorted(loaded.providers), ["aws", "azure", "gcp", "oci"])
        self.assertEqual(loaded.node_severities, ("Critical", "High"))
        self.assertEqual(loaded.max_nodes_per_resource, 25)
        self.assertEqual(loaded.providers["azure"].resource_before, catalog_marker())
        for mapping in loaded.providers.values():
            self.assertTrue(set(mapping.severities.values()) <= set(catalog.SEVERITIES))

    def test_the_azure_queries_read_assessments_and_the_secure_score_only(self):
        azure = mappings().providers["azure"]
        self.assertIn("microsoft.security/assessments", azure.query)
        self.assertIn("'Unhealthy'", azure.query)
        self.assertNotIn("description", azure.query.lower())
        self.assertIn("microsoft.security/securescores", azure.score_query)
        self.assertIn("summarize total = count()", azure.evidence_query)
        self.assertNotIn("Unhealthy", azure.evidence_query)

    def test_the_google_field_mask_names_no_free_text(self):
        gcp = mappings().providers["gcp"]
        self.assertEqual(gcp.filter, 'state="ACTIVE"')
        self.assertNotIn("description", gcp.fields)
        self.assertNotIn("sourceProperties", gcp.fields)

    def test_a_malformed_file_is_refused(self):
        def changed(**changes: Any) -> Dict[str, Any]:
            raw = document()
            raw.update(changes)
            return raw

        def provider(**changes: Any) -> Dict[str, Any]:
            raw = document()
            raw["providers"]["aws"].update(changes)
            return raw

        cases: List[object] = [
            [],
            changed(providers=[]),
            changed(providers={"aws": {}}),
            changed(node_severities="High"),
            changed(node_severities=["Severe"]),
            changed(max_nodes_per_resource=True),
            changed(max_nodes_per_resource=-1),
            changed(max_nodes_per_resource=201),
            changed(max_nodes_per_resource="5"),
            provider(service=""),
            provider(service=5),
            provider(severities={}),
            provider(severities={"HIGH": "Severe"}),
            provider(id="Id"),
            provider(id=[["a"]] * 9),
            provider(id=[[]]),
            provider(id=["Id"]),
            provider(id=[[True]]),
            provider(id=[[1.5]]),
            provider(open=[""]),
            provider(open="NEW"),
            provider(filter=5),
        ]
        raw = document()
        raw["providers"]["oci"] = "cloud guard"
        cases.append(raw)
        for case in cases:
            with self.subTest(case=str(case)[:60]), self.assertRaises(MappingError):
                parse_mappings(case)

    def test_a_file_that_cannot_be_read_is_a_mapping_error(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = Path(folder) / "absent.json"
            with self.assertRaises(MappingError):
                load_mappings(missing)
            broken = Path(folder) / "broken.json"
            broken.write_text("{", encoding="utf-8")
            with self.assertRaises(MappingError):
                load_mappings(broken)


def catalog_marker() -> str:
    return "/providers/microsoft.security/assessments/"


class TestPaths(unittest.TestCase):
    def test_a_path_walks_names_indexes_and_every_item(self):
        record = {"a": [{"b": "x"}, {"b": "y"}, "text"], "c": {"d": 1}}
        self.assertEqual(values_at(record, ("a", "*", "b")), ["x", "y"])
        self.assertEqual(values_at(record, ("a", 1, "b")), ["y"])
        self.assertEqual(values_at(record, ("a", 9)), [])
        self.assertEqual(values_at(record, ("a", -1)), [])
        self.assertEqual(values_at(record, ("c", "d")), [1])
        self.assertEqual(values_at(record, ("c", 0)), [])
        self.assertEqual(values_at(record, ("missing",)), [])
        self.assertEqual(values_at("text", ("a",)), [])


class TestFindingOf(unittest.TestCase):
    def setUp(self):
        self.providers = mappings().providers

    def test_an_aws_finding(self):
        self.assertEqual(
            finding_of(aws_finding(), self.providers["aws"]),
            Finding(
                id="arn:aws:securityhub:us-east-2:111122223333:finding/f-1",
                resources=(BUCKET_ARN,),
                # The control, not the title: a title is the reporting product's
                # own text and may name addresses and people.
                title="S3.8",
                severity="Critical",
                standard="standards/aws-foundational-security-best-practices/v/1.0.0",
                control="S3.8",
                first_seen="2026-12-01",
                last_seen="2026-12-17",
            ),
        )

    def test_an_aws_finding_of_another_product_falls_back(self):
        finding = finding_of(
            aws_finding(Compliance={}, FirstObservedAt="", LastObservedAt=None),
            self.providers["aws"],
        )
        assert finding is not None
        self.assertEqual(finding.standard, "Security Hub")
        self.assertEqual(finding.control, "security-control/S3.8")
        self.assertEqual(finding.title, "security-control/S3.8")
        self.assertEqual(titled("Public bucket").get("Title"), "Public bucket")
        named = finding_of(titled("Public bucket"), self.providers["aws"])
        assert named is not None
        self.assertEqual(named.title, "Public bucket")
        self.assertEqual((finding.first_seen, finding.last_seen), ("2026-11-30", "2026-12-17"))

    def test_closed_archived_and_unknown_aws_findings_are_not_open(self):
        closed: List[Dict[str, Any]] = [
            {"Workflow": {"Status": "RESOLVED"}},
            {"Workflow": {"Status": "SUPPRESSED"}},
            {"RecordState": "ARCHIVED"},
            {"Id": ""},
            {"Id": 7},
        ]
        for changes in closed:
            with self.subTest(changes=changes):
                self.assertIsNone(finding_of(aws_finding(**changes), self.providers["aws"]))
        self.assertIsNone(finding_of("not a finding", self.providers["aws"]))

    def test_an_azure_assessment(self):
        finding = finding_of(azure_row(), self.providers["azure"])
        assert finding is not None
        self.assertEqual(finding.resources, (AZURE_VM,))
        self.assertEqual(finding.severity, "High")
        self.assertEqual(finding.standard, "Microsoft Defender for Cloud recommendations")
        self.assertEqual(finding.control, "a-1")
        self.assertEqual((finding.first_seen, finding.last_seen), ("2026-12-10", "2026-12-16"))

    def test_an_azure_assessment_without_resource_details_names_its_own_scope(self):
        finding = finding_of(azure_row(resourceId=None), self.providers["azure"])
        assert finding is not None
        self.assertEqual(finding.resources, (AZURE_VM,))
        subscription = finding_of(
            azure_row(id="no-marker-here", resourceId=""), self.providers["azure"]
        )
        assert subscription is not None
        self.assertEqual(subscription.resources, ())

    def test_a_healthy_azure_assessment_is_not_open(self):
        self.assertIsNone(finding_of(azure_row(status="Healthy"), self.providers["azure"]))
        self.assertIsNone(finding_of(azure_row(status="NotApplicable"), self.providers["azure"]))

    def test_a_google_finding(self):
        finding = finding_of(gcp_finding(), self.providers["gcp"])
        assert finding is not None
        self.assertEqual(finding.title, "PUBLIC_BUCKET_ACL")
        self.assertEqual(finding.severity, "High")
        self.assertEqual((finding.standard, finding.control), ("cis", "5.1"))
        self.assertEqual((finding.first_seen, finding.last_seen), ("2026-12-05", "2026-12-17"))
        bare = finding_of(gcp_finding(compliances=[]), self.providers["gcp"])
        assert bare is not None
        self.assertEqual((bare.standard, bare.control), ("", "PUBLIC_BUCKET_ACL"))

    def test_muted_and_inactive_google_findings_are_not_open(self):
        self.assertIsNone(finding_of(gcp_finding(mute="MUTED"), self.providers["gcp"]))
        self.assertIsNone(finding_of(gcp_finding(state="INACTIVE"), self.providers["gcp"]))

    def test_a_severity_the_mapping_does_not_name_is_open_and_unknown(self):
        cases = (
            (gcp_finding(severity="SEVERITY_UNSPECIFIED"), "gcp", "SEVERITY_UNSPECIFIED"),
            (aws_finding(Severity={"Label": "SEVERE"}), "aws", "SEVERE"),
            (aws_finding(Severity={}), "aws", "(none)"),
            (oci_problem(risk_level=None), "oci", "(none)"),
        )
        for record, provider, word in cases:
            with self.subTest(word=word, provider=provider):
                finding = finding_of(record, self.providers[provider])
                assert finding is not None
                self.assertEqual((finding.severity, finding.unmapped), ("Unknown", word))

    def test_a_severity_word_is_read_whatever_its_case(self):
        for record, provider in (
            (aws_finding(Severity={"Label": "critical"}), "aws"),
            (azure_row(severity="CRITICAL"), "azure"),
            (azure_row(severity="Critical"), "azure"),
        ):
            finding = finding_of(record, self.providers[provider])
            assert finding is not None
            self.assertEqual((finding.severity, finding.unmapped), ("Critical", ""))

    def test_a_time_no_calendar_holds_in_utc_is_no_day_and_fails_nothing(self):
        # The first and last days of the calendar overflow when their offset is
        # taken to UTC; the finding is kept without the day.
        for stamp in ("0001-01-01T00:00:00+05:00", "9999-12-31T23:59:59-01:00"):
            with self.subTest(stamp=stamp):
                finding = finding_of(
                    aws_finding(FirstObservedAt=stamp, LastObservedAt=stamp),
                    self.providers["aws"],
                )
                assert finding is not None
                self.assertEqual((finding.first_seen, finding.last_seen), ("", ""))
                tree = aws_tree()
                added = stamp_findings(
                    tree, "aws", [aws_finding(FirstObservedAt=stamp)], mappings(), TODAY, LOG
                )
                self.assertEqual(fields_of(tree, "bucket")["security_findings_open"], 1)
                self.assertNotIn("security_oldest_open_finding_days", fields_of(tree, "bucket"))
                self.assertNotIn("finding_age_days", added[0].extra_fields)
        early = finding_of(
            aws_finding(FirstObservedAt="0001-01-01T00:00:00Z"), self.providers["aws"]
        )
        assert early is not None
        self.assertEqual(early.first_seen, "0001-01-01")

    def test_a_day_is_the_utc_day_of_the_timestamp(self):
        late = finding_of(
            aws_finding(
                FirstObservedAt="2026-12-17T23:30:00-08:00",
                LastObservedAt="2026-12-18T00:30:00+02:00",
            ),
            self.providers["aws"],
        )
        assert late is not None
        self.assertEqual((late.first_seen, late.last_seen), ("2026-12-18", "2026-12-17"))
        plain = finding_of(
            aws_finding(FirstObservedAt="2026-12-17", LastObservedAt="2026-12-17T10:00:00"),
            self.providers["aws"],
        )
        assert plain is not None
        self.assertEqual((plain.first_seen, plain.last_seen), ("2026-12-17", "2026-12-17"))

    def test_outside_text_is_cleaned_before_it_names_a_component(self):
        finding = finding_of(
            titled("Invoked\r\nSource: ServiceNow | Type: X\x1b[2J\t now\x00"),
            self.providers["aws"],
        )
        assert finding is not None
        self.assertEqual(finding.title, "Invoked Source: ServiceNow | Type: X now")
        self.assertEqual(clean_text("  a \x1b[31m b\u0085c  "), "a b c")

    def test_an_oracle_problem(self):
        finding = finding_of(oci_problem(), self.providers["oci"])
        assert finding is not None
        self.assertEqual(finding.title, "BUCKET_IS_PUBLIC")
        self.assertEqual(finding.severity, "Critical")
        self.assertEqual(finding.standard, "CIS_OCI_V1.1_OBJECTSTORAGE")
        self.assertEqual(finding.resources, (OCI_BUCKET,))
        self.assertEqual(finding.first_seen, "2026-12-08")
        minor = finding_of(oci_problem(risk_level="MINOR"), self.providers["oci"])
        assert minor is not None
        self.assertEqual(minor.severity, "Informational")

    def test_resolved_dismissed_and_inactive_oracle_problems_are_not_open(self):
        for changes in (
            {"lifecycle_detail": "RESOLVED"},
            {"lifecycle_detail": "DISMISSED"},
            {"lifecycle_state": "INACTIVE"},
        ):
            with self.subTest(changes=changes):
                self.assertIsNone(finding_of(oci_problem(**changes), self.providers["oci"]))

    def test_a_title_is_bounded_and_a_bad_date_is_dropped(self):
        finding = finding_of(
            titled(
                "t" * 500,
                FirstObservedAt="2026-13-45T00:00:00Z",
                CreatedAt="2026-12-01T00:00:00Z",
                LastObservedAt="   ",
                UpdatedAt=20261217,
            ),
            self.providers["aws"],
        )
        assert finding is not None
        self.assertEqual(len(finding.title), 200)
        self.assertEqual((finding.first_seen, finding.last_seen), ("", ""))
        untitled = finding_of(titled(""), self.providers["aws"])
        assert untitled is not None
        self.assertEqual(untitled.title, untitled.id)

    def test_a_finding_names_each_resource_once_and_at_most_fifty(self):
        resources = [{"Id": f"arn:aws:s3:::b{n}"} for n in range(60)]
        finding = finding_of(
            aws_finding(Resources=[*resources, *resources, {"Id": ""}, {"Id": 5}]),
            self.providers["aws"],
        )
        assert finding is not None
        self.assertEqual(len(finding.resources), 50)
        self.assertEqual(finding.resources[0], "arn:aws:s3:::b0")


class TestKeys(unittest.TestCase):
    def test_each_cloud_s_resource_is_known_by_the_keys_the_inventory_uses(self):
        # An ARN is its own only key: its last part is a name many resources share.
        self.assertEqual(finding_keys("aws", BUCKET_ARN.upper()), (BUCKET_ARN,))
        self.assertEqual(finding_keys("aws", "AWS::::Account:1"), ("aws::::account:1",))
        self.assertEqual(finding_keys("azure", AZURE_VM), (AZURE_VM.lower(),))
        self.assertIn(GCP_BUCKET, finding_keys("gcp", GCP_BUCKET))
        self.assertEqual(finding_keys("oci", OCI_BUCKET.upper()), (OCI_BUCKET,))


class TestStamping(unittest.TestCase):
    def _stamp(self, records: List[object], nodes: Optional[List[ResourceNode]] = None):
        tree = nodes if nodes is not None else aws_tree()
        return tree, stamp_findings(tree, "aws", records, mappings(), TODAY, LOG)

    def test_a_resource_says_what_is_open_on_it(self):
        records: List[object] = [
            aws_finding(),
            aws_finding(
                Id="f-2", Severity={"Label": "MEDIUM"}, FirstObservedAt="2026-11-18T00:00:00Z"
            ),
            aws_finding(Id="f-3", Severity={"Label": "LOW"}, FirstObservedAt="", CreatedAt=""),
            aws_finding(Id="f-4", Severity={"Label": "INFORMATIONAL"}),
            aws_finding(Id="f-5", Workflow={"Status": "RESOLVED"}),
        ]
        tree, added = self._stamp(records)
        bucket = fields_of(tree, "bucket")
        self.assertEqual(bucket["security_findings_status"], "Reported")
        self.assertEqual(bucket["security_findings_service"], "AWS Security Hub")
        self.assertEqual(bucket["security_findings_open"], 4)
        self.assertEqual(
            [
                bucket[name]
                for name in (
                    "security_findings_critical",
                    "security_findings_high",
                    "security_findings_medium",
                    "security_findings_low",
                )
            ],
            [1, 0, 1, 1],
        )
        self.assertEqual(bucket["security_highest_severity"], "Critical")
        self.assertEqual(bucket["security_oldest_open_finding_days"], 30)
        self.assertEqual([node.name for node in added], ["S3.8 on bucket"])
        self.assertEqual(bucket["security_findings_unknown"], 0)

    def test_a_resource_with_nothing_open_says_none_and_no_age(self):
        tree, added = self._stamp([aws_finding()])
        queue = fields_of(tree, "queue")
        self.assertEqual(queue["security_findings_status"], "Reported")
        self.assertEqual(queue["security_findings_open"], 0)
        self.assertEqual(queue["security_highest_severity"], "None")
        self.assertNotIn("security_oldest_open_finding_days", queue)
        self.assertEqual(len(added), 1)

    def test_a_tree_level_carries_no_finding_fields(self):
        tree, _ = self._stamp([aws_finding()])
        self.assertNotIn("security_findings_status", fields_of(tree, "acct/us-east-2"))
        self.assertNotIn("security_findings_status", fields_of(tree, "acct"))

    def test_a_finding_s_node_hangs_under_its_resource_with_its_application(self):
        tree, added = self._stamp([aws_finding()])
        node = added[0]
        self.assertEqual(node.parent_id, "bucket")
        self.assertEqual(node.depth, catalog.FINDING_DEPTH)
        self.assertEqual(node.source, "AWS")
        self.assertEqual(node.resource_type, "SecurityFinding")
        self.assertTrue(node.id.startswith("bucket#finding-"))
        self.assertEqual(len(node.id), len("bucket#finding-") + 12)
        self.assertEqual(
            node.extra_fields,
            {
                "finding_severity": "Critical",
                "finding_status": "Open",
                "security_findings_service": "AWS Security Hub",
                "finding_standard": "standards/aws-foundational-security-best-practices/v/1.0.0",
                "finding_control": "S3.8",
                "finding_first_seen": "2026-12-01",
                "finding_last_seen": "2026-12-17",
                "finding_age_days": 17,
                "dog_tag_apm": "APM0001",
                "dog_tag_trmp": "TRMP9",
            },
        )
        self.assertNotIn("Description", json.dumps([n.extra_fields for n in tree]))

    def test_a_finding_without_dates_or_standard_carries_only_what_it_has(self):
        tree = aws_tree()
        added = stamp_findings(
            tree,
            "aws",
            [
                aws_finding(
                    Resources=[{"Id": "arn:aws:sqs:us-east-2:111122223333:q"}],
                    Compliance={},
                    ProductName="",
                    GeneratorId="",
                    FirstObservedAt="",
                    CreatedAt="",
                    LastObservedAt="",
                    UpdatedAt="",
                )
            ],
            mappings(),
            TODAY,
            LOG,
        )
        self.assertEqual(
            added[0].extra_fields,
            {
                "finding_severity": "Critical",
                "finding_status": "Open",
                "security_findings_service": "AWS Security Hub",
            },
        )
        self.assertEqual(added[0].parent_id, "queue")

    def test_a_finding_dated_in_the_future_is_zero_days_old(self):
        _, added = self._stamp([aws_finding(FirstObservedAt="2027-01-05T00:00:00Z")])
        self.assertEqual(added[0].extra_fields["finding_age_days"], 0)

    def test_a_finding_reported_twice_is_counted_once(self):
        tree, added = self._stamp([aws_finding(), aws_finding()])
        self.assertEqual(fields_of(tree, "bucket")["security_findings_open"], 1)
        self.assertEqual(len(added), 1)

    def test_a_finding_on_two_resources_is_on_both(self):
        both = aws_finding(
            Resources=[{"Id": BUCKET_ARN}, {"Id": "arn:aws:sqs:us-east-2:111122223333:q"}]
        )
        tree, added = self._stamp([both])
        self.assertEqual(fields_of(tree, "queue")["security_findings_critical"], 1)
        self.assertEqual(sorted(node.parent_id or "" for node in added), ["bucket", "queue"])
        self.assertEqual(fields_of(tree, "acct")["security_findings_unmatched"], 0)

    def test_findings_on_no_resource_of_the_inventory_are_counted_on_the_root(self):
        tree, added = self._stamp(
            [
                aws_finding(),
                aws_finding(Id="f-2", Resources=[{"Id": "AWS::::Account:111122223333"}]),
                aws_finding(Id="f-3", Resources=[]),
            ]
        )
        self.assertEqual(fields_of(tree, "acct")["security_findings_unmatched"], 2)
        self.assertEqual(len(added), 1)

    def test_a_tree_without_a_root_still_stamps_its_resources(self):
        tree = [node for node in aws_tree() if node.parent_id is not None]
        self._stamp([aws_finding()], tree)
        self.assertEqual(fields_of(tree, "bucket")["security_findings_open"], 1)

    def test_the_nodes_of_a_resource_are_capped_worst_first(self):
        raw = document()
        raw["max_nodes_per_resource"] = 2
        capped = parse_mappings(raw)
        records: List[object] = [
            titled("high b", Id="f-b", Severity={"Label": "HIGH"}),
            titled("high a", Id="f-a", Severity={"Label": "HIGH"}),
            titled("critical", Id="f-c", Severity={"Label": "CRITICAL"}),
        ]
        tree = aws_tree()
        added = stamp_findings(tree, "aws", records, capped, TODAY, LOG)
        self.assertEqual([node.name for node in added], ["critical on bucket", "high a on bucket"])
        self.assertEqual(fields_of(tree, "bucket")["security_findings_open"], 3)

    def test_the_same_records_in_another_order_give_the_same_nodes(self):
        records: List[object] = [
            aws_finding(Id=f"f-{n}", Severity={"Label": "HIGH"}) for n in range(5)
        ]
        first_tree, first = self._stamp(list(records))
        second_tree, second = self._stamp(list(reversed(records)))
        self.assertEqual([node.id for node in first], [node.id for node in second])
        self.assertEqual(fields_of(first_tree, "bucket"), fields_of(second_tree, "bucket"))

    def test_each_cloud_matches_its_own_identity(self):
        cases = (
            ("azure", {"azure_id": AZURE_VM.upper()}, azure_row()),
            ("gcp", {"full_name": GCP_BUCKET}, gcp_finding()),
            ("oci", {"oci_id": OCI_BUCKET}, oci_problem()),
        )
        for provider, identity, record in cases:
            with self.subTest(provider=provider):
                tree = [
                    make_node("root", "root", 0, provider),
                    make_node("res", "res", 2, provider, parent_id="root", extra_fields=identity),
                ]
                added = stamp_findings(tree, provider, [record], mappings(), TODAY, LOG)
                self.assertEqual(fields_of(tree, "res")["security_findings_open"], 1)
                self.assertEqual(fields_of(tree, "root")["security_findings_unmatched"], 0)
                self.assertEqual([node.parent_id for node in added], ["res"])

    def test_not_reported_is_said_on_resources_only(self):
        tree = aws_tree()
        stamp_not_reported(tree, "aws", "AWS Security Hub")
        self.assertEqual(
            fields_of(tree, "bucket")["security_findings_status"], catalog.NOT_REPORTED
        )
        self.assertNotIn("security_findings_open", fields_of(tree, "bucket"))
        self.assertNotIn("security_findings_status", fields_of(tree, "acct"))

    def test_the_secure_score_is_a_percentage_on_the_root(self):
        tree = aws_tree()
        stamp_score(
            tree, ["text", {"percentage": True}, {"percentage": 1.5}, {"percentage": 0.4567}]
        )
        self.assertEqual(fields_of(tree, "acct")["security_secure_score_percent"], 45.7)
        untouched = aws_tree()
        stamp_score(untouched, [])
        stamp_score(untouched[1:], [{"percentage": 1}])
        self.assertNotIn("security_secure_score_percent", fields_of(untouched, "acct"))


class TestAwsMatching(unittest.TestCase):
    """A finding names an ARN. A node the inventory holds with its ARN is matched by
    the whole ARN; one held by name only, by a name the ARN can be shown to mean."""

    ACCOUNT = "111111111111"

    def _tree(self) -> List[ResourceNode]:
        def resource(node_id: str, kind: str, **fields: Any) -> ResourceNode:
            return make_node(
                node_id,
                "orders",
                2,
                "AWS",
                parent_id="root",
                resource_type=kind,
                extra_fields={"identifier": "orders", "region": "us-east-1", **fields},
            )

        account = self.ACCOUNT
        return [
            make_node("root", "AWS", 0, "AWS"),
            resource(
                "table",
                "AWS-DynamoDB-Table",
                properties={"Arn": f"arn:aws:dynamodb:us-east-1:{account}:table/orders"},
            ),
            resource(
                "function",
                "AWS-Lambda-Function",
                properties={"Arn": f"arn:aws:lambda:us-east-1:{account}:function:orders"},
            ),
            resource("bucket", "AWS-S3-Bucket"),
            resource("queue", "AWS::SQS::Queue"),
            resource("stream", "AWS-Kinesis-Stream", region="eu-west-1"),
            resource("odd", "Unknown"),
        ]

    def _matched(self, arn: str) -> List[str]:
        tree = self._tree()
        stamp_findings(tree, "aws", [aws_finding(Resources=[{"Id": arn}])], mappings(), TODAY, LOG)
        self.unmatched = fields_of(tree, "root")["security_findings_unmatched"]
        return [node.id for node in tree if node.extra_fields.get("security_findings_open")]

    def test_a_finding_that_names_no_arn_lands_on_no_resource_of_that_name(self):
        # A bare name is every same-named resource's identifier, and the last
        # part of the ARN of those that hold one.
        self.assertEqual(self._matched("orders"), [])
        self.assertEqual(self.unmatched, 1)
        self.assertEqual(self._matched("table/orders"), [])
        self.assertEqual(self.unmatched, 1)

    def test_an_arn_of_another_account_misses_a_node_that_holds_its_own_arn(self):
        self.assertEqual(self._matched("arn:aws:lambda:us-east-1:999999999999:function:orders"), [])
        self.assertEqual(self.unmatched, 1)

    def test_a_same_named_resource_of_another_account_matches_nothing(self):
        self.assertEqual(self._matched("arn:aws:dynamodb:ap-south-1:999999999999:table/orders"), [])
        self.assertEqual(self.unmatched, 1)

    def test_a_resource_of_a_type_the_inventory_lacks_matches_nothing(self):
        self.assertEqual(self._matched(f"arn:aws:iam::{self.ACCOUNT}:role/orders"), [])
        self.assertEqual(self.unmatched, 1)

    def test_a_whole_arn_matches_its_own_node_only(self):
        account = self.ACCOUNT
        self.assertEqual(
            self._matched(f"arn:aws:dynamodb:us-east-1:{account}:table/orders".upper()),
            ["table"],
        )
        self.assertEqual(
            self._matched(f"arn:aws:lambda:us-east-1:{account}:function:orders"), ["function"]
        )
        self.assertEqual(self.unmatched, 0)

    def test_a_bucket_held_by_name_is_matched_by_its_arn(self):
        self.assertEqual(self._matched("arn:aws:s3:::orders"), ["bucket"])

    def test_a_node_held_by_name_needs_the_arn_s_service_kind_account_and_region(self):
        account = self.ACCOUNT
        self.assertEqual(self._matched(f"arn:aws:sqs:us-east-1:{account}:orders"), ["queue"])
        for arn in (
            # Another region, another account, another kind, another service.
            f"arn:aws:sqs:eu-west-1:{account}:orders",
            "arn:aws:sqs:us-east-1:999999999999:orders",
            f"arn:aws:kinesis:us-east-1:{account}:stream/orders",
            f"arn:aws:kinesis:eu-west-1:{account}:consumer/orders",
            f"arn:aws:sns:us-east-1:{account}:orders",
        ):
            with self.subTest(arn=arn):
                self.assertEqual(self._matched(arn), [])
                self.assertEqual(self.unmatched, 1)
        self.assertEqual(
            self._matched(f"arn:aws:kinesis:eu-west-1:{account}:stream/orders"), ["stream"]
        )

    def test_an_account_is_known_only_from_the_inventory_s_own_arns(self):
        tree = [node for node in self._tree() if node.id in ("root", "queue")]
        arn = f"arn:aws:sqs:us-east-1:{self.ACCOUNT}:orders"
        stamp_findings(tree, "aws", [aws_finding(Resources=[{"Id": arn}])], mappings(), TODAY, LOG)
        self.assertEqual(fields_of(tree, "queue")["security_findings_open"], 0)
        self.assertEqual(fields_of(tree, "root")["security_findings_unmatched"], 1)

    def test_a_text_that_is_no_arn_names_no_node_by_its_tail(self):
        self.assertFalse(arn_names("orders", self._tree()[3], {self.ACCOUNT}))
        self.assertFalse(arn_names("arn:aws:s3", self._tree()[3], {self.ACCOUNT}))


class TestUnknownSeverity(unittest.TestCase):
    def test_it_is_counted_logged_and_never_reads_as_none(self):
        tree = [
            make_node("root", "project", 0, "GCP"),
            make_node(
                "bucket",
                "assets",
                2,
                "GCP",
                parent_id="root",
                extra_fields={"full_name": GCP_BUCKET},
            ),
        ]
        records: List[object] = [
            gcp_finding(severity="SEVERITY_UNSPECIFIED"),
            gcp_finding(name="f-2", severity="\x1b[31mODD\n"),
        ]
        with self.assertLogs(LOG, "WARNING") as logs:
            added = stamp_findings(tree, "gcp", records, mappings(), TODAY, LOG)
        bucket = fields_of(tree, "bucket")
        self.assertEqual(bucket["security_findings_open"], 2)
        self.assertEqual(bucket["security_findings_unknown"], 2)
        self.assertEqual(bucket["security_highest_severity"], "Unknown")
        self.assertEqual(bucket["security_oldest_open_finding_days"], 13)
        self.assertEqual(added, [])
        (line,) = logs.output
        self.assertIn("2 open findings", line)
        self.assertIn("SEVERITY_UNSPECIFIED", line)
        self.assertNotIn("\x1b", line)

    def test_a_known_severity_outranks_it(self):
        tree = aws_tree()
        stamp_findings(
            tree,
            "aws",
            [aws_finding(Severity={"Label": "LOW"}), aws_finding(Id="f-2", Severity={})],
            mappings(),
            TODAY,
            LOG,
        )
        bucket = fields_of(tree, "bucket")
        self.assertEqual(bucket["security_highest_severity"], "Low")
        self.assertEqual(
            (bucket["security_findings_low"], bucket["security_findings_unknown"]), (1, 1)
        )


class TestFindingNames(unittest.TestCase):
    def test_a_control_failing_on_two_resources_gives_two_names_that_stay(self):
        def names(count: int) -> List[str]:
            tree = [make_node("root", "AWS", 0, "AWS")]
            records: List[object] = []
            for n in range(count):
                tree.append(
                    make_node(
                        f"b{n}",
                        f"bucket-{n}",
                        2,
                        "AWS",
                        parent_id="root",
                        resource_type="AWS-S3-Bucket",
                        extra_fields={"identifier": f"bucket-{n}"},
                    )
                )
                records.append(
                    aws_finding(Id=f"f-{n}", Resources=[{"Id": f"arn:aws:s3:::bucket-{n}"}])
                )
            added = stamp_findings(tree, "aws", records, mappings(), TODAY, LOG)
            qualify_duplicate_names([*tree, *added])
            return sorted(node.name for node in added)

        self.assertEqual(names(1), ["S3.8 on bucket-0"])
        self.assertEqual(names(2), ["S3.8 on bucket-0", "S3.8 on bucket-1"])

    def test_a_resource_s_own_name_is_cleaned_and_bounded_in_it(self):
        tree = aws_tree()
        next(node for node in tree if node.id == "bucket").name = "b\r\n" + "x" * 300
        (node,) = stamp_findings(tree, "aws", [aws_finding()], mappings(), TODAY, LOG)
        self.assertEqual(node.name, "S3.8 on b " + "x" * 98)


class _Graph:
    """A Resource Graph client that answers each query with its pages in turn."""

    def __init__(self, pages: List[Any], error: Optional[Exception] = None) -> None:
        self.pages = pages
        self.error = error
        self.requests: List[Any] = []

    def resources(self, request: Any) -> Any:
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        data = self.pages[min(len(self.requests), len(self.pages)) - 1]
        more = len(self.requests) < len(self.pages)
        return SimpleNamespace(data=data, skip_token="next" if more else None)


class _Forever(_Graph):
    def resources(self, request: Any) -> Any:
        self.requests.append(request)
        return SimpleNamespace(data=[], skip_token="again")


class _Answers(_Graph):
    """A Resource Graph client that answers each query in turn with one page."""

    def resources(self, request: Any) -> Any:
        self.requests.append(request)
        return SimpleNamespace(data=self.pages[len(self.requests) - 1], skip_token=None)


class TestAzureRead(WithoutCloudSdks):
    def setUp(self):
        super().setUp()
        self.mapping = mappings().providers["azure"]

    def test_every_page_of_the_mapping_s_query_is_read(self):
        graph = _Graph([[azure_row()], [azure_row(name="a-2")]])
        records = readers.azure_records(graph, "sub-1", self.mapping)
        self.assertEqual(len(records), 2)
        first, second = graph.requests
        self.assertEqual(first.query, self.mapping.query)
        self.assertEqual(first.subscriptions, ["sub-1"])
        self.assertEqual(first.options.result_format, "objectArray")
        self.assertIsNone(first.options.skip_token)
        self.assertEqual(second.options.skip_token, "next")

    def test_no_subscription_asks_for_every_one_the_identity_reads(self):
        graph = _Graph([[azure_row()]])
        self.assertEqual(len(readers.azure_records(graph, None, self.mapping)), 1)
        self.assertIsNone(graph.requests[0].subscriptions)

    def test_a_subscription_is_heard_only_with_an_assessment_to_show_for_it(self):
        # Live, a subscription Defender for Cloud had not assessed yet answered an
        # empty list; so does one whose assessments the identity may not see.
        for evidence in (
            None,
            [],
            [{"subscriptionId": "S1", "total": 0}],
            [{"subscriptionId": "S1", "total": True}],
            [{"subscriptionId": "S1", "count": 4}],
            [{"subscriptionId": "s1/x", "total": 4}],
            [{"subscriptionId": 7, "total": 4}],
            [{"total": 4}],
            ["4"],
        ):
            with self.subTest(evidence=evidence), self.assertRaises(FindingsUnavailable):
                readers.azure_heard(_Answers([evidence]), "sub-1", self.mapping)
        graph = _Answers(
            [
                [
                    {"subscriptionId": "S1", "total": 7},
                    {"subscriptionId": "s2", "total": 0},
                    {"subscriptionId": "s3", "total": 1},
                ]
            ]
        )
        self.assertEqual(
            readers.azure_heard(graph, None, self.mapping),
            frozenset({"/subscriptions/s1/", "/subscriptions/s3/"}),
        )
        self.assertEqual(graph.requests[0].query, self.mapping.evidence_query)
        self.assertIn("by subscriptionId", self.mapping.evidence_query)
        self.assertIsNone(graph.requests[0].subscriptions)

    def test_the_unhealthy_list_is_one_query_and_claims_nothing_of_an_empty_answer(self):
        graph = _Answers([[]])
        self.assertEqual(readers.azure_records(graph, "sub-1", self.mapping), [])
        self.assertEqual([request.query for request in graph.requests], [self.mapping.query])

    def test_a_mapping_without_an_evidence_query_hears_no_subscription(self):
        raw = document()
        del raw["providers"]["azure"]["evidence_query"]
        with self.assertRaises(FindingsUnavailable):
            readers.azure_heard(_Answers([[]]), "s", parse_mappings(raw).providers["azure"])

    def test_the_secure_score_is_its_own_query(self):
        graph = _Graph([[{"percentage": 0.5}]])
        self.assertEqual(readers.azure_score(graph, "sub-1", self.mapping), [{"percentage": 0.5}])
        self.assertEqual(graph.requests[0].query, self.mapping.score_query)

    def test_what_cannot_be_read_is_unavailable(self):
        with self.assertRaises(FindingsUnavailable):
            readers.azure_records(None, "sub-1", self.mapping)
        with self.assertRaises(FindingsUnavailable):
            readers.azure_records(
                _Graph([], RuntimeError("AuthorizationFailed")), "s", self.mapping
            )
        with self.assertRaises(FindingsUnavailable):
            readers.azure_records(_Graph([{"columns": [], "rows": []}]), "s", self.mapping)
        with self.assertRaises(FindingsUnavailable):
            readers.azure_records(_Forever([]), "s", self.mapping)
        with (
            patch.object(readers, "QueryRequest", None),
            self.assertRaises(FindingsUnavailable),
        ):
            readers.azure_records(_Graph([[]]), "s", self.mapping)


class _Hub:
    """A Security Hub client: one page per call, then no token."""

    def __init__(self, pages: List[Any]) -> None:
        self.pages = pages
        self.calls: List[Dict[str, Any]] = []
        self.closed = False

    def get_findings(self, **request: Any) -> Any:
        self.calls.append(request)
        page = self.pages[len(self.calls) - 1]
        if isinstance(page, Exception):
            raise page
        return page

    def close(self) -> None:
        self.closed = True


class TestAwsRead(unittest.TestCase):
    def setUp(self):
        self.mapping = mappings().providers["aws"]

    def test_each_region_s_open_findings_are_read_page_by_page(self):
        ohio = _Hub([{"Findings": [aws_finding()], "NextToken": "t1"}, {"Findings": []}])
        oregon = _Hub([{"Findings": [aws_finding(Id="f-2")]}])
        records = readers.aws_records({"us-east-2": ohio, "us-west-2": oregon}, self.mapping)
        self.assertEqual(len(records), 2)
        self.assertEqual(ohio.calls[0], {"Filters": readers.AWS_FILTERS, "MaxResults": 100})
        self.assertEqual(ohio.calls[1]["NextToken"], "t1")
        self.assertEqual(
            readers.AWS_FILTERS["RecordState"], [{"Value": "ACTIVE", "Comparison": "EQUALS"}]
        )

    def test_a_finding_is_cut_down_to_what_the_mapping_names_as_it_is_read(self):
        raw = aws_finding(
            Description="x" * 5000,
            Remediation={"Recommendation": {"Text": "do this"}},
            Resources=[
                {"Id": BUCKET_ARN, "Type": "AwsS3Bucket", "Details": {"AwsS3Bucket": {"a": 1}}},
                {"Id": "arn:aws:s3:::other", "Tags": {"owner": "someone"}},
            ],
        )
        (kept,) = readers.aws_records({"r": _Hub([{"Findings": [raw]}])}, self.mapping)
        self.assertEqual(
            kept,
            {
                "Id": raw["Id"],
                "Resources": [{"Id": BUCKET_ARN}, {"Id": "arn:aws:s3:::other"}],
                "Title": raw["Title"],
                "Severity": {"Label": "CRITICAL"},
                "Workflow": {"Status": "NEW"},
                "RecordState": "ACTIVE",
                "Compliance": {
                    "SecurityControlId": "S3.8",
                    "AssociatedStandards": [
                        {"StandardsId": raw["Compliance"]["AssociatedStandards"][0]["StandardsId"]}
                    ],
                },
                "ProductName": "Security Hub",
                "GeneratorId": "security-control/S3.8",
                "FirstObservedAt": raw["FirstObservedAt"],
                "LastObservedAt": raw["LastObservedAt"],
                "CreatedAt": raw["CreatedAt"],
                "UpdatedAt": raw["UpdatedAt"],
            },
        )
        # What is kept reads as the whole finding did.
        self.assertEqual(finding_of(kept, self.mapping), finding_of(raw, self.mapping))
        self.assertEqual(mapped_part("not a finding", self.mapping), {})
        self.assertEqual(
            mapped_part(
                {"Id": 7, "Resources": "none", "Compliance": {"AssociatedStandards": []}},
                self.mapping,
            ),
            {"Id": None, "Resources": None, "Compliance": {"AssociatedStandards": None}},
        )

    def test_a_region_with_more_findings_than_twenty_thousand_is_still_read(self):
        class Paged:
            def __init__(self, total: int) -> None:
                self.total, self.calls = total, 0

            def get_findings(self, **request: Any) -> Dict[str, Any]:
                self.calls += 1
                start = int(request.get("NextToken") or 0)
                end = min(start + int(request["MaxResults"]), self.total)
                answer: Dict[str, Any] = {
                    "Findings": [
                        {"Id": str(n), "Description": "x" * 100} for n in range(start, end)
                    ]
                }
                if end < self.total:
                    answer["NextToken"] = str(end)
                return answer

        hub = Paged(20_001)
        records = readers.aws_records({"us-east-1": hub}, self.mapping)
        self.assertEqual((len(records), hub.calls), (20_001, 201))
        self.assertEqual(records[0], {"Id": "0"})
        self.assertEqual(readers.AWS_MAX_PAGES * readers.AWS_PAGE_SIZE, 200_000)

    def test_a_refusal_or_a_strange_answer_is_unavailable(self):
        # The live account answered AccessDeniedException: an explicit deny in a
        # service control policy.
        denied = RuntimeError("AccessDeniedException: explicit deny in a service control policy")
        more: Dict[str, Any] = {"Findings": [], "NextToken": "t"}
        endless: List[Any] = [more] * (readers.AWS_MAX_PAGES + 1)
        for clients in (
            None,
            {},
            {"r": _Hub([denied])},
            {"r": _Hub(["text"])},
            {"r": _Hub([{"Findings": "none"}])},
            {"r": _Hub(endless)},
        ):
            with self.subTest(clients=str(clients)[:40]), self.assertRaises(FindingsUnavailable):
                readers.aws_records(clients, self.mapping)


class _Credentials:
    def __init__(self, issued: object = "bearer", error: Optional[Exception] = None) -> None:
        self.token = issued
        self.error = error
        self.scopes: List[str] = []

    def with_scopes(self, scopes: List[str]) -> "_Credentials":
        self.scopes = scopes
        return self

    def refresh(self, request: Any) -> None:
        if self.error is not None:
            raise self.error


class _Http:
    def __init__(self, answers: List[Any]) -> None:
        self.answers = answers
        self.calls: List[Dict[str, Any]] = []
        self.closed = False

    def get(self, url: str, **kwargs: Any) -> Any:
        self.calls.append({"url": url, **kwargs})
        answer = self.answers[min(len(self.calls), len(self.answers)) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer

    def close(self) -> None:
        self.closed = True


def page(findings: List[Dict[str, Any]], token: str = "") -> FakeResponse:
    body: Dict[str, Any] = {"listFindingsResults": [{"finding": f} for f in findings]}
    if token:
        body["nextPageToken"] = token
    return FakeResponse(200, body)


class TestGcpRead(WithoutCloudSdks):
    def setUp(self):
        super().setUp()
        self.mapping = mappings().providers["gcp"]

    def _read(self, http: _Http, credentials: Any = None) -> List[object]:
        return readers.gcp_records(
            credentials if credentials is not None else _Credentials(), "p-1", self.mapping, http
        )

    def test_the_project_s_active_findings_are_read_with_a_field_mask(self):
        http = _Http(
            [
                page([gcp_finding()], "t2"),
                FakeResponse(200, {"listFindingsResults": [{"finding": gcp_finding()}, "x", {}]}),
            ]
        )
        credentials = _Credentials()
        self.assertEqual(len(self._read(http, credentials)), 2)
        first, second = http.calls
        self.assertEqual(
            first["url"],
            "https://securitycenter.googleapis.com/v2/projects/p-1/sources/-/findings",
        )
        self.assertEqual(
            first["params"],
            {"pageSize": "1000", "filter": 'state="ACTIVE"', "fieldMask": self.mapping.fields},
        )
        self.assertEqual(second["params"]["pageToken"], "t2")
        self.assertIs(first["allow_redirects"], False)
        self.assertEqual(first["timeout"], readers.HTTP_TIMEOUT)
        self.assertEqual(first["headers"]["Authorization"], "Bearer bearer")
        self.assertEqual(credentials.scopes, [readers.GCP_SCOPE])
        self.assertFalse(http.closed)

    def test_a_mapping_without_filter_or_mask_sends_neither(self):
        raw = document()
        raw["providers"]["gcp"].update(filter="", fields="")
        http = _Http([FakeResponse(200, {}), page([{"name": "f"}])])
        records = readers.gcp_records(
            _Credentials(), "p-1", parse_mappings(raw).providers["gcp"], http
        )
        self.assertEqual(records, [])
        self.assertEqual(http.calls[0]["params"], {"pageSize": "1000"})

    def test_an_empty_answer_is_believed_only_with_a_finding_of_any_state(self):
        # The documentation does not say what a service that produces nothing
        # answers, and `{}` is what a clean project answers: so the project must
        # hold one finding, of any state, for an empty list to mean "none open".
        for evidence in (FakeResponse(200, {}), page([]), FakeResponse(200, {"x": 1})):
            with self.subTest(evidence=evidence.json()), self.assertRaises(FindingsUnavailable):
                self._read(_Http([FakeResponse(200, {}), evidence]))
        for refused in (FakeResponse(403, {}), FakeResponse(200, {"listFindingsResults": 4})):
            with self.assertRaises(FindingsUnavailable):
                self._read(_Http([page([]), refused]))
        http = _Http([page([]), page([{"name": "projects/p-1/sources/s/findings/old"}])])
        self.assertEqual(self._read(http), [])
        first, second = http.calls
        # One name, of any state: no filter, and nothing of the finding is kept.
        self.assertEqual(second["params"], {"pageSize": "1", "fieldMask": "name"})
        self.assertEqual(second["url"], first["url"])
        self.assertFalse(second["allow_redirects"])

    def test_an_answer_with_findings_asks_for_no_evidence(self):
        http = _Http([page([gcp_finding()])])
        self.assertEqual(len(self._read(http)), 1)
        self.assertEqual(len(http.calls), 1)

    def test_a_session_of_its_own_is_closed(self):
        http = _Http([page([]), page([{"name": "f"}])])
        with patch.object(readers, "create_session_with_retries", return_value=http):
            self.assertEqual(readers.gcp_records(_Credentials(), "p-1", self.mapping), [])
        self.assertTrue(http.closed)
        failing = _Http([FakeResponse(404, {})])
        with (
            patch.object(readers, "create_session_with_retries", return_value=failing),
            self.assertRaises(FindingsUnavailable),
        ):
            readers.gcp_records(_Credentials(), "p-1", self.mapping)
        self.assertTrue(failing.closed)

    def test_a_refusal_or_a_strange_answer_is_unavailable(self):
        # Live, a project whose Security Command Center is not activated answered
        # 404, and the organisation refused the identity with 403.
        answers: List[List[Any]] = [
            [FakeResponse(404, {"error": {"status": "NOT_FOUND"}})],
            [FakeResponse(403, {"error": {"status": "PERMISSION_DENIED"}})],
            [FakeResponse(302, None)],
            [FakeResponse(200, ValueError("no JSON"))],
            [FakeResponse(200, None)],
            [FakeResponse(200, [])],
            [FakeResponse(200, {"listFindingsResults": "none"})],
            [ConnectionError("no route")],
            [page([], "same"), page([], "same")],
            [page([], "a"), page([], "b")] * readers.MAX_PAGES,
        ]
        for case in answers:
            with self.subTest(case=str(case)[:50]), self.assertRaises(FindingsUnavailable):
                self._read(_Http(case))

    def test_no_project_or_no_token_is_unavailable(self):
        http = _Http([page([])])
        with self.assertRaises(FindingsUnavailable):
            readers.gcp_records(_Credentials(), None, self.mapping, http)
        for credentials in (
            None,
            _Credentials(issued=""),
            _Credentials(issued=None),
            _Credentials(error=RuntimeError("invalid_grant")),
        ):
            with self.subTest(credentials=credentials), self.assertRaises(FindingsUnavailable):
                readers.gcp_records(credentials, "p-1", self.mapping, http)
        with (
            patch.object(readers, "google_transport", None),
            self.assertRaises(FindingsUnavailable),
        ):
            self._read(http)
        self.assertEqual(http.calls, [])

    def test_a_project_name_that_is_no_path_segment_is_unavailable(self):
        http = _Http([page([])])
        for project in ("p-1?x=1", "p/../q", "p-1/sources/s", ""):
            with self.subTest(project=project), self.assertRaises(FindingsUnavailable):
                readers.gcp_records(_Credentials(), project, self.mapping, http)
        self.assertEqual(http.calls, [])
        with (
            patch.object(readers, "validate_url", side_effect=ConfigurationError("refused")),
            self.assertRaises(FindingsUnavailable),
        ):
            readers.gcp_records(_Credentials(), "p-1", self.mapping, http)


class _Guard:
    """A Cloud Guard client; each answer is the SDK's own collection model."""

    def __init__(self, answers: List[Any]) -> None:
        self.answers = answers
        self.calls: List[Dict[str, Any]] = []

    def list_problems(self, compartment_id: str, **kwargs: Any) -> Any:
        self.calls.append({"compartment_id": compartment_id, **kwargs})
        answer = self.answers[min(len(self.calls), len(self.answers)) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer


def problems(items: Any, next_page: Optional[str] = None) -> Any:
    return SimpleNamespace(data=SimpleNamespace(items=items), next_page=next_page)


class TestOciRead(WithoutCloudSdks):
    def test_the_tenancy_s_active_problems_are_read_page_by_page(self):
        # The SDK answers models, not mappings: the reader makes them plain.
        summary = SimpleNamespace(**oci_problem())
        guard = _Guard([problems([summary], "p2"), problems([])])
        records = readers.oci_records(guard, "ocid1.tenancy.oc1..t")
        self.assertEqual(len(records), 1)
        finding = finding_of(records[0], mappings().providers["oci"])
        assert finding is not None
        self.assertEqual(finding.resources, (OCI_BUCKET,))
        self.assertEqual(
            guard.calls[0],
            {
                "compartment_id": "ocid1.tenancy.oc1..t",
                "compartment_id_in_subtree": True,
                # No partial result: a compartment the identity may not read
                # fails the read instead of being left out.
                "access_level": "RESTRICTED",
                "lifecycle_state": "ACTIVE",
                "limit": 1000,
            },
        )
        self.assertEqual(guard.calls[1]["page"], "p2")

    @unittest.skipUnless(importlib.util.find_spec("oci"), "the OCI SDK is not installed")
    def test_the_sdk_s_own_problem_model_is_read(self):
        models: Any = importlib.import_module("oci.cloud_guard.models")
        summary = models.ProblemSummary(
            id="ocid1.cloudguardproblem.oc1.iad.p1",
            resource_id=OCI_BUCKET,
            risk_level="CRITICAL",
            lifecycle_state="ACTIVE",
            lifecycle_detail="OPEN",
            detector_rule_id="BUCKET_IS_PUBLIC",
            labels=["CIS_OCI_V1.1_OBJECTSTORAGE"],
        )
        with patch.object(readers, "oci_util", importlib.import_module("oci.util")):
            records = readers.oci_records(_Guard([problems([summary])]), "ocid1.tenancy.oc1..t")
        finding = finding_of(records[0], mappings().providers["oci"])
        assert finding is not None
        self.assertEqual(finding.resources, (OCI_BUCKET,))
        self.assertEqual(finding.severity, "Critical")

    def test_a_refusal_or_a_strange_answer_is_unavailable(self):
        # Live, a tenancy whose Cloud Guard is disabled answered 404
        # NotAuthorizedOrNotFound.
        with self.assertRaises(FindingsUnavailable):
            readers.oci_records(None, "t")
        with self.assertRaises(FindingsUnavailable):
            readers.oci_records(_Guard([problems([])]), None)
        for answers in (
            [RuntimeError("404 NotAuthorizedOrNotFound")],
            [problems("text")],
            [problems([], "again")],
        ):
            with self.subTest(answers=str(answers)[:40]), self.assertRaises(FindingsUnavailable):
                readers.oci_records(_Guard(answers), "t")
        with patch.object(readers, "oci_util", None), self.assertRaises(FindingsUnavailable):
            readers.oci_records(_Guard([problems([])]), "t")


class TestCloseClient(unittest.TestCase):
    def test_each_kind_of_client_is_closed(self):
        ohio, oregon = _Hub([]), _Hub([])
        readers.close_client({"a": ohio, "b": oregon})
        self.assertTrue(ohio.closed and oregon.closed)
        session = MagicMock()
        readers.close_client(SimpleNamespace(base_client=SimpleNamespace(session=session)))
        session.close.assert_called_once_with()
        readers.close_client(_Credentials())
        readers.close_client(SimpleNamespace(base_client=SimpleNamespace()))


class TestWithFindings(unittest.TestCase):
    def _run(self, flags: Any, read: Any, **kwargs: Any) -> List[ResourceNode]:
        self.tree = aws_tree()
        return with_findings("aws", self.tree, flags, LOG, read, today=TODAY, **kwargs)

    def test_the_flag_is_off_by_default(self):
        self.assertFalse(findings_on(None))
        self.assertFalse(findings_on(FakeFlags()))
        self.assertTrue(findings_on(FakeFlags(**ON)))

    def test_off_reads_nothing_and_changes_nothing(self):
        read = MagicMock()
        before = copy.deepcopy(aws_tree())
        for flags in (None, FakeFlags()):
            nodes = self._run(flags, read)
            self.assertIs(nodes, self.tree)
            self.assertEqual([n.extra_fields for n in nodes], [n.extra_fields for n in before])
        self.assertEqual(with_findings("aws", [], FakeFlags(**ON), LOG, read), [])
        read.assert_not_called()

    def test_on_stamps_the_resources_and_adds_the_findings_after_them(self):
        nodes = self._run(FakeFlags(**ON), one_finding)
        self.assertEqual(len(nodes), 5)
        self.assertEqual(nodes[:4], self.tree)
        self.assertEqual(nodes[4].parent_id, "bucket")
        self.assertEqual(nodes[4].extra_fields["finding_age_days"], 17)

    def test_today_is_the_run_s_own_day_when_none_is_given(self):
        tree = aws_tree()
        nodes = with_findings("aws", tree, FakeFlags(**ON), LOG, one_finding)
        self.assertGreaterEqual(nodes[4].extra_fields["finding_age_days"], 17)

    def test_an_unavailable_service_says_not_reported_and_goes_on(self):
        def refuse(mapping: Any) -> List[object]:
            raise FindingsUnavailable("AccessDenied\nforged line")

        with self.assertLogs(LOG, "WARNING") as logs:
            nodes = self._run(FakeFlags(**ON), refuse)
        self.assertEqual(len(nodes), 4)
        self.assertEqual(fields_of(nodes, "bucket")["security_findings_status"], "Not reported")
        self.assertEqual(len(logs.output), 1)
        self.assertNotIn("\n", logs.output[0])

    def test_an_unusable_mapping_file_leaves_the_tree_alone(self):
        read = MagicMock()
        with (
            patch(
                "ardoq_sync.security_findings.attach.load_mappings",
                side_effect=MappingError("broken"),
            ),
            self.assertLogs(LOG, "ERROR"),
        ):
            nodes = self._run(FakeFlags(**ON), read)
        self.assertNotIn("security_findings_status", fields_of(nodes, "bucket"))
        read.assert_not_called()

    def test_a_score_is_read_only_for_a_cloud_whose_mapping_asks_for_one(self):
        score = MagicMock(return_value=[{"percentage": 0.5}])
        self._run(FakeFlags(**ON), no_records, read_score=score)
        score.assert_not_called()
        raw = document()
        raw["providers"]["aws"]["score_query"] = "q"
        nodes = self._run(
            FakeFlags(**ON), no_records, read_score=score, mappings=parse_mappings(raw)
        )
        self.assertEqual(fields_of(nodes, "acct")["security_secure_score_percent"], 50.0)
        refused = MagicMock(side_effect=FindingsUnavailable("no score"))
        with self.assertLogs(LOG, "WARNING"):
            nodes = self._run(
                FakeFlags(**ON),
                no_records,
                read_score=refused,
                mappings=parse_mappings(raw),
            )
        self.assertNotIn("security_secure_score_percent", fields_of(nodes, "acct"))
        self.assertEqual(fields_of(nodes, "bucket")["security_findings_status"], "Reported")


class TestConnectorHooks(WithoutCloudSdks, ConfigSandbox):
    """Each cloud connector reads its findings only with the flag on, and matches
    them to the nodes its own tree builds."""

    def test_azure_stamps_its_resources_and_its_secure_score(self):
        graph = MagicMock()

        def answer(request: Any) -> Any:
            data: List[Dict[str, Any]] = [azure_row()]
            if "securescores" in request.query:
                data = [{"percentage": 0.62}]
            elif "summarize" in request.query:
                data = [{"subscriptionId": "S1", "total": 3}]
            return SimpleNamespace(data=data, skip_token=None)

        graph.resources.side_effect = answer
        connector = AzureConnector(graph, "s1", flags=FakeFlags(**ON))
        nodes = connector.resource_tree_from(
            [{"id": AZURE_VM, "name": "vm1", "type": "Microsoft.Compute", "location": "westus"}]
        )
        machine = next(n for n in nodes if n.extra_fields.get("azure_id"))
        self.assertEqual(machine.extra_fields["security_findings_high"], 1)
        self.assertEqual(nodes[0].extra_fields["security_secure_score_percent"], 62.0)
        self.assertEqual(nodes[-1].resource_type, "SecurityFinding")
        self.assertEqual(nodes[-1].parent_id, machine.id)
        self.assertEqual(nodes[-1].depth, 3)

    def test_azure_with_no_subscription_named_hears_each_subscription_for_itself(self):
        # One answer covers every subscription the identity reads: a subscription
        # with no assessment was not heard, whatever the others hold.
        graph = MagicMock()
        other = AZURE_VM.replace("/subscriptions/s1/", "/subscriptions/s2/")

        def answer(request: Any) -> Any:
            data: List[Dict[str, Any]] = []
            if "summarize" in request.query:
                data = [{"subscriptionId": "s1", "total": 3}]
            return SimpleNamespace(data=data, skip_token=None)

        graph.resources.side_effect = answer
        connector = AzureConnector(graph, None, flags=FakeFlags(**ON))
        nodes = connector.resource_tree_from(
            [
                {"id": AZURE_VM, "name": "vm1", "type": "Microsoft.Compute", "location": "westus"},
                {"id": other, "name": "vm2", "type": "Microsoft.Compute", "location": "westus"},
            ]
        )
        said = {
            n.name: (
                n.extra_fields["security_findings_status"],
                n.extra_fields.get("security_highest_severity"),
            )
            for n in nodes
            if n.extra_fields.get("azure_id")
        }
        self.assertEqual(said, {"vm1": ("Reported", "None"), "vm2": ("Not reported", None)})
        unheard = next(n for n in nodes if n.name == "vm2")
        self.assertNotIn("security_findings_open", unheard.extra_fields)
        # A secure score is one subscription's; with none named there is none to say.
        queries = [call.args[0].query for call in graph.resources.call_args_list]
        self.assertFalse(any("securescores" in query for query in queries))
        self.assertNotIn("security_secure_score_percent", nodes[0].extra_fields)
        self.assertTrue(
            all(call.args[0].subscriptions is None for call in graph.resources.call_args_list)
        )

    def test_azure_with_no_subscription_heard_says_not_reported_everywhere(self):
        graph = MagicMock()
        graph.resources.return_value = SimpleNamespace(data=[], skip_token=None)
        connector = AzureConnector(graph, "s1", flags=FakeFlags(**ON))
        with self.assertLogs(level="WARNING"):
            nodes = connector.resource_tree_from(
                [{"id": AZURE_VM, "name": "vm1", "type": "Microsoft.Compute"}]
            )
        machine = next(n for n in nodes if n.extra_fields.get("azure_id"))
        self.assertEqual(machine.extra_fields["security_findings_status"], "Not reported")

    def test_azure_with_the_flag_off_makes_no_findings_query(self):
        graph = MagicMock()
        nodes = AzureConnector(graph, "s1").resource_tree_from(
            [{"id": AZURE_VM, "name": "vm1", "type": "Microsoft.Compute"}]
        )
        graph.resources.assert_not_called()
        self.assertFalse(any("security_findings_status" in n.extra_fields for n in nodes))

    def test_aws_matches_a_finding_s_arn_to_the_bucket_s_name(self):
        connector = AWSConnector(MagicMock(), "us-east-2", flags=FakeFlags(**ON))
        hub = _Hub([{"Findings": [aws_finding()]}])
        connector.security_findings_client = {"us-east-2": hub}
        nodes = connector.resource_tree_from(
            [
                {
                    "TypeName": "AWS::S3::Bucket",
                    "Identifier": "ardoq-sync-tf-test-98aec9",
                    "Properties": {"BucketName": "ardoq-sync-tf-test-98aec9"},
                }
            ]
        )
        bucket = next(n for n in nodes if n.extra_fields.get("identifier"))
        self.assertEqual(bucket.extra_fields["security_findings_critical"], 1)
        self.assertEqual(nodes[-1].parent_id, bucket.id)
        connector.close()
        self.assertTrue(hub.closed)

    def test_aws_without_a_findings_client_says_not_reported(self):
        connector = AWSConnector(MagicMock(), "us-east-2", flags=FakeFlags(**ON))
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
            nodes = connector.resource_tree_from(
                [{"TypeName": "AWS::S3::Bucket", "Identifier": "b", "Properties": {}}]
            )
        bucket = next(n for n in nodes if n.extra_fields.get("identifier"))
        self.assertEqual(bucket.extra_fields["security_findings_status"], "Not reported")

    def test_gcp_reads_with_the_service_account_it_was_built_from(self):
        connector = GCPConnector(MagicMock(), "p-1", flags=FakeFlags(**ON))
        connector.security_findings_client = _Credentials()
        http = _Http([page([gcp_finding()])])
        with patch.object(readers, "create_session_with_retries", return_value=http):
            nodes = connector.resource_tree_from(
                [{"name": GCP_BUCKET, "assetType": "storage.googleapis.com/Bucket"}]
            )
        bucket = next(n for n in nodes if n.extra_fields.get("full_name"))
        self.assertEqual(bucket.extra_fields["security_findings_high"], 1)
        self.assertEqual(nodes[-1].parent_id, bucket.id)
        self.assertTrue(http.closed)
        connector.close()

    def test_oci_reads_the_tenancy_s_problems(self):
        connector = OCIConnector(MagicMock(), "ocid1.tenancy.oc1..t", flags=FakeFlags(**ON))
        connector.security_findings_client = _Guard([problems([oci_problem()])])
        nodes = connector.resource_tree_from(
            [{"identifier": OCI_BUCKET, "display_name": "assets", "resource_type": "Bucket"}]
        )
        bucket = next(n for n in nodes if n.extra_fields.get("oci_id"))
        self.assertEqual(bucket.extra_fields["security_highest_severity"], "Critical")
        self.assertEqual(nodes[-1].parent_id, bucket.id)

    def test_aws_create_builds_a_hub_client_per_region_only_with_the_flag_on(self):
        Config.AWS_ARDOQ_WORKSPACE_ID = "ws-aws"
        Config.AWS_ADDITIONAL_REGIONS = ("us-west-2", "us-east-2")
        values = {
            "AWS_ACCESS_KEY_ID": "id",
            "AWS_SECRET_ACCESS_KEY": "value",
            "AWS_REGION": "us-east-2",
        }

        def setting(name: str, default: Optional[str] = None) -> Optional[str]:
            return values.get(name, default)

        for flag, expected in ((True, ["us-east-2", "us-west-2"]), (False, None)):
            sdk = MagicMock()
            flags = FakeFlags(
                **{"connector.aws.enabled": True, FF_FEATURE_CLOUD_SECURITY_FINDINGS: flag}
            )
            with (
                self.subTest(flag=flag),
                patch("ardoq_sync.connectors.aws.boto3", sdk),
                patch.object(EngineSettings, "get", side_effect=setting),
            ):
                created = AWSConnector.create(flags)
                assert created is not None
                clients = created.security_findings_client
                self.assertEqual(None if clients is None else list(clients), expected)
                services = [call.args[0] for call in sdk.Session.return_value.client.call_args_list]
                self.assertEqual("securityhub" in services, flag)

    def test_gcp_create_keeps_the_credential_only_with_the_flag_on(self):
        Config.GCP_ARDOQ_WORKSPACE_ID = "ws-gcp"
        for flag in (True, False):
            account = MagicMock()
            flags = FakeFlags(
                **{"connector.gcp.enabled": True, FF_FEATURE_CLOUD_SECURITY_FINDINGS: flag}
            )
            with (
                self.subTest(flag=flag),
                patch.multiple(
                    "ardoq_sync.connectors.gcp", asset_v1=MagicMock(), gcp_service_account=account
                ),
                patch.object(EngineSettings, "get", return_value='{"project_id": "p-1"}'),
            ):
                created = GCPConnector.create(flags)
                assert created is not None
                credentials = account.Credentials.from_service_account_info.return_value
                self.assertIs(created.security_findings_client, credentials if flag else None)

    def test_oci_create_builds_a_cloud_guard_client_only_with_the_flag_on(self):
        Config.OCI_ARDOQ_WORKSPACE_ID = "ws-oci"
        values = {
            "OCI_CONFIG_TENANCY": "ocid1.tenancy.oc1..t",
            "OCI_CONFIG_USER": "ocid1.user.oc1..u",
            "OCI_CONFIG_FINGERPRINT": "aa:bb",
            "OCI_CONFIG_REGION": "us-ashburn-1",
            "OCI_CONFIG_KEY_CONTENT": "key-content",
        }

        def setting(name: str, default: Optional[str] = None) -> Optional[str]:
            return values.get(name, default)

        guard = MagicMock()
        with_guard = SimpleNamespace(
            resource_search=MagicMock(), cloud_guard=SimpleNamespace(CloudGuardClient=guard)
        )
        without_guard = SimpleNamespace(resource_search=MagicMock())
        for sdk, flag, built in (
            (with_guard, True, True),
            (with_guard, False, False),
            (without_guard, True, False),
        ):
            flags = FakeFlags(
                **{"connector.oci.enabled": True, FF_FEATURE_CLOUD_SECURITY_FINDINGS: flag}
            )
            guard.reset_mock()
            with (
                self.subTest(flag=flag, built=built),
                patch.multiple("ardoq_sync.connectors.oci", oci=sdk, OciSigner=MagicMock()),
                patch.object(EngineSettings, "get", side_effect=setting),
            ):
                created = OCIConnector.create(flags)
                assert created is not None
                self.assertEqual(created.security_findings_client is not None, built)
                self.assertEqual(guard.call_count, 1 if built else 0)
                if built:
                    self.assertEqual(
                        guard.call_args.kwargs["config"]["tenancy"], "ocid1.tenancy.oc1..t"
                    )

    def test_a_findings_client_that_fails_to_close_still_closes_the_session(self):
        connector = AWSConnector(MagicMock(), "us-east-2")
        connector.session = MagicMock()
        broken = SimpleNamespace(close=MagicMock(side_effect=RuntimeError("closed twice")))
        connector.security_findings_client = {"us-east-2": broken}
        with self.assertRaises(RuntimeError):
            connector.close()
        connector.session.close.assert_called_once_with()


class TestCatalogue(unittest.TestCase):
    def test_every_field_has_an_ardoq_name_and_every_typed_field_is_one_of_them(self):
        self.assertEqual(set(catalog.ATTRIBUTES), set(catalog.ATTRIBUTE_REGISTRY))
        self.assertTrue(set(catalog.FIELD_TYPES) <= set(catalog.ATTRIBUTE_REGISTRY.values()))
        self.assertEqual(
            sorted(catalog.TYPE_REGISTRY),
            [f"{source}_SecurityFinding_3" for source in sorted(catalog.SOURCES)],
        )

    def test_each_cloud_has_a_report_a_broadcast_and_a_widget(self):
        self.assertEqual(len(catalog.REPORTS), 4)
        self.assertEqual(len(catalog.BROADCASTS), 4)
        self.assertEqual(len(catalog.WIDGETS), 4)
        self.assertIn(catalog.FINDING_COMPONENT_TYPE, catalog.VIEWPOINT_COMPONENT_TYPES)


if __name__ == "__main__":
    unittest.main()
