"""The capabilities each cloud's connector reads for the review (ADR 0090): from
the document Google Cloud's search already returns, from Oracle's list of
databases and the document of each Oracle bucket, and from AWS only where the
document of the resource was read. What was not looked at says nothing."""

import json
import logging
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags
from test_oci_details import HOME, Listing, database, item, sdk

from ardoq_sync.architecture.product_capabilities import (
    CAPABILITIES_FIELD,
    EMPTY_LIBRARY,
    LOOKED_FOR_FIELD,
    Capability,
    CapabilityLibrary,
    ProductReference,
    load_library,
    stated_capabilities,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors import azure, oci_buckets
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.connectors.oci_buckets import OciBuckets
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.messaging.aws_types import DETAIL_GONE_KEY, DETAIL_UNREAD_KEY
from ardoq_sync.models import ResourceNode
from ardoq_sync.security_findings.catalog import RESOURCE_ATTRIBUTES
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_OCI

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "product-reference-architectures"
LOG = logging.getLogger("test.OciBuckets")
GOOGLE_BUCKET = "storage.googleapis.com/Bucket"
GOOGLE_DATABASE = "sqladmin.googleapis.com/Instance"
TENANCY = "ocid1.tenancy.oc1..aaaa1234"


def held_library() -> CapabilityLibrary:
    return load_library(str(EXAMPLES))


def looked_for(source: str, kind: str) -> List[str]:
    """Every capability the example library describes of the product, in its order."""
    stated = held_library().stated(source, kind, {"name": "any"})
    return stated[LOOKED_FOR_FIELD]


def by_name(nodes: Sequence[ResourceNode]) -> Dict[str, Dict[str, Any]]:
    return {node.name: node.extra_fields for node in nodes}


class TestGoogleCloud(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.PRODUCT_REFERENCE_PATH = str(EXAMPLES)

    def tree(self, **assets: Sequence[Any]) -> Dict[str, Dict[str, Any]]:
        """The source over assets given as a type and the document of each."""
        client = MagicMock()
        client.search_all_resources.return_value = iter(
            SimpleNamespace(
                name=f"//x/{name}",
                asset_type=kind,
                display_name=name,
                location="eu",
                labels={},
                versioned_resources=(
                    [] if document is None else [SimpleNamespace(version="v1", resource=document)]
                ),
            )
            for name, (kind, document) in assets.items()
        )
        found = by_name(GCPConnector(client, "my-project").fetch_resource_tree())
        client.search_all_resources.assert_called_once()
        return found

    def test_a_bucket_and_a_database_say_what_they_do_with_no_other_request(self) -> None:
        backups = {"enabled": True, "binaryLogEnabled": True}
        found = self.tree(
            files=(
                GOOGLE_BUCKET,
                {
                    "versioning": {"enabled": True},
                    "iamConfiguration": {"publicAccessPrevention": "inherited"},
                },
            ),
            orders=(
                GOOGLE_DATABASE,
                {"settings": {"availabilityType": "ZONAL", "backupConfiguration": backups}},
            ),
        )
        self.assertEqual(found["files"][CAPABILITIES_FIELD], ["versioning"])
        self.assertEqual(found["files"][LOOKED_FOR_FIELD], looked_for("GCP", GOOGLE_BUCKET))
        # MySQL shows it can be restored to a moment by its binary log.
        self.assertEqual(
            found["orders"][CAPABILITIES_FIELD], ["automated-backup", "point-in-time-recovery"]
        )

    def test_an_asset_with_no_document_or_no_reference_says_nothing(self) -> None:
        found = self.tree(
            bare=(GOOGLE_BUCKET, None),
            topic=("pubsub.googleapis.com/Topic", {"name": "topic"}),
        )
        for name in ("bare", "topic"):
            self.assertNotIn(CAPABILITIES_FIELD, found[name], name)
            self.assertNotIn(LOOKED_FOR_FIELD, found[name], name)

    def test_without_a_library_nothing_is_said(self) -> None:
        Config.PRODUCT_REFERENCE_PATH = None
        found = self.tree(files=(GOOGLE_BUCKET, {"versioning": {"enabled": True}}))
        self.assertNotIn(CAPABILITIES_FIELD, found["files"])


class GoneError(Exception):
    """What AWS answers of a resource that is no longer there."""

    response = {"Error": {"Code": "ResourceNotFoundException"}}


class TestAws(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.PRODUCT_REFERENCE_PATH = str(EXAMPLES)

    def test_a_bucket_whose_document_was_not_read_says_nothing(self) -> None:
        """A listing alone names a bucket, and says nothing of its versioning."""
        connector = AWSConnector(client=None, region="eu-west-1")
        listed: Dict[str, Any] = {
            "TypeName": "AWS::S3::Bucket",
            "Identifier": "listed",
            "Properties": {"BucketName": "listed"},
            DETAIL_UNREAD_KEY: True,
        }
        read = {
            "TypeName": "AWS::S3::Bucket",
            "Identifier": "read",
            "Properties": {"BucketName": "read"},
        }
        found = by_name(connector.resource_tree_from([listed, read]))
        self.assertNotIn(CAPABILITIES_FIELD, found["listed"])
        self.assertNotIn(LOOKED_FOR_FIELD, found["listed"])
        self.assertEqual(found["read"][CAPABILITIES_FIELD], [])
        self.assertEqual(found["read"][LOOKED_FOR_FIELD], looked_for("AWS", "AWS-S3-Bucket"))
        self.assertEqual(connector.unloaded_inputs(), (CAPABILITIES_FIELD,))
        # A bucket that is gone since the listing is no reading to wait for.
        connector.resource_tree_from([{**listed, DETAIL_GONE_KEY: True}, read])
        self.assertEqual(connector.unloaded_inputs(), ())

    def answered(self, kind: str, answer: Callable[[str], Any]) -> AWSConnector:
        """The source over one resource of ``kind``, whose own read ``answer`` gives."""

        def paginate(TypeName: str, **_: Any) -> List[Dict[str, Any]]:
            held = [{"Identifier": "one", "Properties": '{"Name": "one"}'}]
            return [
                {"TypeName": TypeName, "ResourceDescriptions": held if TypeName == kind else []}
            ]

        client = MagicMock()
        client.get_paginator.return_value.paginate.side_effect = paginate

        def get_resource(TypeName: str, Identifier: str) -> Any:
            return answer(Identifier)

        client.get_resource.side_effect = get_resource
        connector = AWSConnector(client, "eu-west-1")
        self.found = by_name(connector.fetch_resource_tree())
        return connector

    def test_a_read_that_answers_nothing_is_an_input_that_was_not_loaded(self) -> None:
        def gone(_: str) -> Any:
            raise GoneError

        def described(text: str) -> Callable[[str], Any]:
            return lambda _: {"ResourceDescription": {"Properties": text}}

        def empty(_: str) -> Any:
            return {}

        for kind, answer, wanted in (
            ("AWS::S3::Bucket", empty, True),
            ("AWS::S3::Bucket", described("{}"), True),
            ("AWS::S3::Bucket", gone, False),
            ("AWS::S3::Bucket", described('{"BucketName": "one"}'), False),
            # The library describes no queue, so no capability of one is missed.
            ("AWS::SQS::Queue", empty, False),
        ):
            with self.subTest(kind=kind, wanted=wanted):
                connector = self.answered(kind, answer)
                self.assertEqual(
                    connector.unloaded_inputs(), (CAPABILITIES_FIELD,) if wanted else ()
                )
                self.assertEqual(connector.resource_tree_from([]), [])
                self.assertEqual(connector.unloaded_inputs(), ())

    def test_a_database_is_read_by_its_identifier_and_says_what_it_does(self) -> None:
        held = {"MultiAZ": True, "BackupRetentionPeriod": 0, "PubliclyAccessible": False}
        kind = "AWS::RDS::DBInstance"
        self.answered(kind, lambda _: {"ResourceDescription": {"Properties": json.dumps(held)}})
        (said,) = (extra for extra in self.found.values() if CAPABILITIES_FIELD in extra)
        self.assertEqual(said[CAPABILITIES_FIELD], ["high-availability", "private-access"])
        self.assertEqual(said[LOOKED_FOR_FIELD], looked_for("AWS", "AWS-RDS-DBInstance"))
        # The settings of a member of a cluster are its cluster's.
        member = {**held, "DBClusterIdentifier": "orders"}
        self.answered(kind, lambda _: {"ResourceDescription": {"Properties": json.dumps(member)}})
        self.assertTrue(self.found)
        for extra in self.found.values():
            self.assertNotIn(LOOKED_FOR_FIELD, extra)

    def test_without_a_library_a_database_is_not_read_again(self) -> None:
        Config.PRODUCT_REFERENCE_PATH = None
        connector = self.answered("AWS::RDS::DBInstance", lambda _: {})
        connector.client.get_resource.assert_not_called()
        self.assertEqual(connector.unloaded_inputs(), ())


class TestAzure(unittest.TestCase):
    def test_a_database_says_what_it_does(self) -> None:
        pruned = azure._pruned(
            {
                "id": "/subscriptions/s/resourceGroups/rg/providers/microsoft.sql/servers/a/b",
                "name": "b",
                "type": "microsoft.sql/servers/databases",
                "kind": "v12.0,user",
                "properties": {"zoneRedundant": True, "readScale": "Disabled"},
            },
            library=held_library(),
        )
        self.assertEqual(pruned[CAPABILITIES_FIELD], ["high-availability"])
        self.assertEqual(
            pruned[LOOKED_FOR_FIELD], looked_for("Azure", "microsoft.sql/servers/databases")
        )


def oracle_bucket(name: str, **more: Any) -> SimpleNamespace:
    """A bucket as ``get_bucket`` gives it."""
    held: Dict[str, Any] = {
        "id": f"ocid1.bucket.oc1.iad.{name}",
        "name": name,
        "versioning": "Disabled",
        "public_access_type": "NoPublicAccess",
        "kms_key_id": None,
        "auto_tiering": "Disabled",
        "object_events_enabled": False,
        "replication_enabled": False,
        "object_lifecycle_policy_etag": None,
        "etag": "never kept",
    }
    return sdk(**{**held, **more})


class Refusal(Exception):
    """An answer of the service, as the SDK raises it."""

    def __init__(self, status: Optional[int], text: str = "BucketNotFound of bucket b") -> None:
        super().__init__(text)
        self.status = status


class Storage:
    """Object Storage of a tenancy, by the name of each bucket."""

    def __init__(
        self,
        *buckets: SimpleNamespace,
        refused: Sequence[str] = (),
        failing: Mapping[str, Exception] = {},  # noqa: B006
    ) -> None:
        self.buckets = {bucket.name: bucket for bucket in buckets}
        self.failing = {**{name: Refusal(404) for name in refused}, **failing}
        self.asked: List[str] = []
        self.namespace: Any = lambda: SimpleNamespace(data="tenancy-space")

    def get_namespace(self) -> Any:
        return self.namespace()

    def get_bucket(self, namespace: str, name: str, fields: Sequence[str]) -> Any:
        assert namespace == "tenancy-space" and list(fields) == ["autoTiering"]
        self.asked.append(name)
        if name in self.failing:
            raise self.failing[name]
        return SimpleNamespace(data=self.buckets[name])


def record(name: str, kind: str = "Bucket", **more: Any) -> Dict[str, Any]:
    ocid = f"ocid1.bucket.oc1.iad.{name}"
    return {"identifier": ocid, "display_name": name, "resource_type": kind, **more}


class TestOracleBuckets(unittest.TestCase):
    def reader(self, storage: Storage, **more: Any) -> OciBuckets:
        return OciBuckets(storage, held_library(), LOG, **more)

    def test_a_bucket_says_what_its_own_document_shows(self) -> None:
        storage = Storage(
            oracle_bucket("a", versioning="Enabled", auto_tiering="InfrequentAccess"),
            oracle_bucket("b", public_access_type="ObjectRead", kms_key_id="ocid1.key.oc1..k"),
        )
        with self.assertNoLogs(LOG, "WARNING"):
            found = self.reader(storage).read(
                [record("a"), record("b"), record("vm", kind="Instance")]
            )
        self.assertEqual(
            {ocid[-1]: said[CAPABILITIES_FIELD] for ocid, said in found.items()},
            {
                "a": ["versioning", "public-access-block", "auto-tiering"],
                "b": ["customer-managed-key"],
            },
        )
        for said in found.values():
            self.assertEqual(said[LOOKED_FOR_FIELD], looked_for("OCI", "Bucket"))
        self.assertEqual(storage.asked, ["a", "b"])

    def test_a_group_without_the_grant_is_asked_a_few_times_and_told_once(self) -> None:
        names = [f"b{number}" for number in range(40)]
        storage = Storage(refused=names)
        with self.assertLogs(LOG, "WARNING") as logged:
            self.assertEqual(self.reader(storage).read([record(name) for name in names]), {})
        self.assertEqual(len(storage.asked), oci_buckets.MAX_REFUSED_AT_FIRST)
        (line,) = logged.output
        self.assertIn("40 OCI buckets were not read (every one asked for was refused)", line)
        self.assertIn("read buckets in tenancy", line)
        # Neither the name of a bucket nor the text of the answer is logged.
        self.assertNotIn("BucketNotFound", line)

    def test_one_bucket_that_is_refused_costs_no_other(self) -> None:
        storage = Storage(oracle_bucket("a"), oracle_bucket("c"), refused=["b"])
        with self.assertLogs(LOG, "WARNING") as logged:
            found = self.reader(storage).read([record("a"), record("b"), record("c")])
        self.assertEqual(sorted(ocid[-1] for ocid in found), ["a", "c"])
        self.assertIn("1 OCI buckets were not read", logged.output[0])

    def test_a_bucket_of_the_same_name_that_is_another_says_nothing(self) -> None:
        storage = Storage(oracle_bucket("a", id="ocid1.bucket.oc1.phx.other"))
        with self.assertLogs(LOG, "WARNING") as logged:
            self.assertEqual(self.reader(storage).read([record("a")]), {})
        self.assertIn("not the one the search found", logged.output[0])

    def test_a_tenancy_with_no_namespace_to_read_fails_nothing(self) -> None:
        storage = Storage(oracle_bucket("a"))
        storage.namespace = MagicMock(side_effect=ConnectionError("no route"))
        with self.assertLogs(LOG, "WARNING") as logged:
            self.assertEqual(self.reader(storage).read([record("a")]), {})
        self.assertIn("1 OCI buckets were not read (ConnectionError)", logged.output[0])
        self.assertEqual(storage.asked, [])

    def test_the_reads_stop_at_the_number_and_at_the_time(self) -> None:
        names = ["a", "b", "c", "d"]
        records = [record(name) for name in names]
        storage = Storage(*(oracle_bucket(name) for name in names))
        with (
            patch.object(oci_buckets, "MAX_BUCKETS", 3),
            self.assertLogs(LOG, "WARNING") as logged,
        ):
            self.assertEqual(len(self.reader(storage).read(records)), 3)
        self.assertIn("1 OCI buckets were not read (more than are read in a run)", logged.output[0])
        # The clock is read once before the first bucket and once before each.
        times = iter([0.0, 1.0, 2.0, oci_buckets.MAX_SECONDS])
        slow = Storage(*(oracle_bucket(name) for name in names))
        reader = self.reader(slow, clock=lambda: next(times))
        with self.assertLogs(LOG, "WARNING") as logged:
            found = reader.read(records)
        self.assertEqual((len(found), slow.asked), (2, ["a", "b"]))
        self.assertIn("2 OCI buckets were not read (the time for them ran out)", logged.output[0])
        # Another run may have the time; none reads more than the number.
        self.assertTrue(reader.unread_for_now)

    def unread(self, storage: Storage, *names: str) -> Tuple[bool, str]:
        """Whether another run may read what this one did not, and the warning."""
        reader = self.reader(storage)
        self.assertFalse(reader.unread_for_now)
        with self.assertLogs(LOG, "WARNING") as logged:
            reader.read([record(name) for name in names])
        (line,) = logged.output
        return reader.unread_for_now, line

    def test_only_a_failure_that_may_pass_is_left_for_another_run(self) -> None:
        for error, passes, refused in (
            (Refusal(401), False, True),
            (Refusal(403), False, True),
            (Refusal(404), False, True),
            (Refusal(400), False, False),
            (Refusal(408), True, False),
            (Refusal(409), True, False),
            (Refusal(429), True, False),
            (Refusal(500), True, False),
            (Refusal(503), True, False),
            (Refusal(None), True, False),
            (TimeoutError("read timed out"), True, False),
        ):
            with self.subTest(error=type(error).__name__, status=getattr(error, "status", "")):
                storage = Storage(oracle_bucket("a"), failing={"b": error})
                said, line = self.unread(storage, "a", "b")
                self.assertEqual((said, "read buckets in tenancy" in line), (passes, refused))
                # And so for the name of the tenancy's storage, which each read needs.
                storage.namespace = MagicMock(side_effect=error)
                said, line = self.unread(storage, "a")
                self.assertEqual((said, "read buckets in tenancy" in line), (passes, refused))

    def test_a_service_that_fails_at_first_is_not_taken_for_a_refusal(self) -> None:
        names = [f"b{number}" for number in range(oci_buckets.MAX_REFUSED_AT_FIRST + 2)]
        storage = Storage(oracle_bucket("z"), failing={name: Refusal(429) for name in names})
        said, line = self.unread(storage, *names, "z")
        self.assertEqual((said, len(storage.asked)), (True, len(names) + 1))
        self.assertIn(f"{len(names)} OCI buckets were not read (Refusal)", line)

    def test_a_refusal_does_not_hide_a_failure_before_it(self) -> None:
        storage = Storage(failing={"a": Refusal(503), "b": Refusal(404)})
        said, line = self.unread(storage, "a", "b")
        self.assertTrue(said)
        self.assertIn("read buckets in tenancy", line)

    def test_what_an_earlier_read_left_is_forgotten(self) -> None:
        storage = Storage(oracle_bucket("a"), failing={"a": Refusal(503)})
        reader = self.reader(storage)
        with self.assertLogs(LOG, "WARNING"):
            reader.read([record("a")])
        self.assertTrue(reader.unread_for_now)
        storage.failing.clear()
        reader.read([record("a")])
        self.assertFalse(reader.unread_for_now)

    def test_a_bound_leaves_the_same_buckets_out_whatever_the_order_of_the_search(self) -> None:
        names = ["a", "b", "c"]
        for order in (names, names[::-1]):
            storage = Storage(*(oracle_bucket(name) for name in names))
            with patch.object(oci_buckets, "MAX_BUCKETS", 2):
                said, _ = self.unread(storage, *order)
            self.assertEqual((storage.asked, said), (["a", "b"], False))

    def test_a_property_of_the_library_is_read_whatever_it_is(self) -> None:
        def look(name: str, equals: object) -> Capability:
            return Capability(name.lower(), name, "", tuple(name.split(".")), equals, when="equals")

        described = ProductReference(
            "product-oci-object-storage-bucket",
            (),
            (
                look("storageTier", "Archive"),
                look("metadata.owner", "team"),
                look("timeCreated", "2026-12-29T10:00:00+00:00"),
                look("shape.kind.name", "wide"),
                look("shape.newerThanTheSdk", True),
                look("newerThanTheSdk", True),
            ),
        )
        library = CapabilityLibrary({described.product_id: described})
        held = oracle_bucket(
            "a",
            storage_tier="Archive",
            metadata={"owner": "team"},
            time_created=datetime(2026, 12, 29, 10, tzinfo=timezone.utc),
            shape=sdk(kind=sdk(name="wide")),
        )
        found = OciBuckets(Storage(held), library, LOG).read([record("a")])
        (said,) = found.values()
        known = ["storagetier", "metadata.owner", "timecreated", "shape.kind.name"]
        self.assertEqual((said[CAPABILITIES_FIELD], said[LOOKED_FOR_FIELD]), (known, known))

    def test_where_no_bucket_is_described_or_held_nothing_is_asked(self) -> None:
        storage = Storage(oracle_bucket("a"))
        asked = MagicMock()
        storage.namespace = asked
        described = held_library().products
        others = CapabilityLibrary(
            {name: item for name, item in described.items() if "oci" not in name}
        )
        self.assertTrue(others.products)
        with self.assertNoLogs(LOG, "WARNING"):
            for library in (EMPTY_LIBRARY, others):
                self.assertFalse(OciBuckets.wanted(library))
                self.assertEqual(OciBuckets(storage, library, LOG).read([record("a")]), {})
            for held in (
                record("vm", kind="Instance"),
                record("a", identifier=None),
                record("a", display_name=None),
            ):
                self.assertEqual(self.reader(storage).read([held]), {})
        asked.assert_not_called()

    def test_the_search_may_write_the_type_in_any_case(self) -> None:
        found = self.reader(Storage(oracle_bucket("a"))).read([record("a", kind="bucket")])
        self.assertEqual(len(found), 1)

    def test_a_refusal_after_a_bucket_was_read_stops_nothing(self) -> None:
        refused = [f"r{number}" for number in range(oci_buckets.MAX_REFUSED_AT_FIRST + 3)]
        storage = Storage(oracle_bucket("a"), oracle_bucket("z"), refused=refused)
        with self.assertLogs(LOG, "WARNING"):
            found = self.reader(storage).read([record(name) for name in ("a", *refused, "z")])
        self.assertEqual(sorted(ocid[-1] for ocid in found), ["a", "z"])

    def test_a_bucket_whose_document_holds_nothing_is_not_read(self) -> None:
        bare = sdk(id="ocid1.bucket.oc1.iad.a", name="a")
        with self.assertLogs(LOG, "WARNING") as logged:
            self.assertEqual(self.reader(Storage(bare)).read([record("a")]), {})
        self.assertIn("1 OCI buckets were not read (its document holds none", logged.output[0])

    def test_the_name_of_an_error_ends_no_line_of_the_log(self) -> None:
        storage = Storage(oracle_bucket("a"))
        storage.namespace = MagicMock(side_effect=type("Bad\nforged", (Exception,), {}))
        with self.assertLogs(LOG, "WARNING") as logged:
            self.reader(storage).read([record("a")])
        self.assertNotIn("\n", logged.output[0])

    def test_the_bounds_are_the_ones_the_guides_name(self) -> None:
        self.assertEqual(
            (oci_buckets.MAX_BUCKETS, oci_buckets.MAX_SECONDS, oci_buckets.MAX_REFUSED_AT_FIRST),
            (2000, 300.0, 5),
        )

    def test_a_record_states_both_lists_or_nothing(self) -> None:
        both = {CAPABILITIES_FIELD: ["versioning"], LOOKED_FOR_FIELD: ["versioning"]}
        self.assertEqual(stated_capabilities(both), both)
        for name in both:
            for other in ("versioning", None):
                self.assertEqual(stated_capabilities({**both, name: other}), {})


class TestOracleCloud(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.PRODUCT_REFERENCE_PATH = str(EXAMPLES)

    def tree(
        self,
        storage: Optional[Storage],
        databases: Sequence[Any] = (),
        failure: Optional[Exception] = None,
    ) -> Dict[str, Dict[str, Any]]:
        client = MagicMock()
        client.search_resources.return_value = SimpleNamespace(
            data=SimpleNamespace(
                items=[
                    item("ocid1.bucket.oc1.iad.a", "Bucket", "a"),
                    *(item(held.id, "AutonomousDatabase", held.id) for held in databases),
                ]
            ),
            has_next_page=False,
        )
        connector = OCIConnector(client, TENANCY, flags=FakeFlags(), region="us-ashburn-1")
        self.connector = connector
        connector.bucket_client = storage
        listed = Listing(**{HOME.rsplit(".", 1)[-1]: [list(databases)]})
        connector.database_client = SimpleNamespace(
            list_autonomous_databases=MagicMock(side_effect=failure) if failure else listed
        )
        with patch("ardoq_sync.connectors.oci.StructuredSearchDetails", MagicMock()):
            return by_name(connector.fetch_resource_tree())

    def test_a_bucket_and_a_database_say_what_they_do(self) -> None:
        shared = database(
            id="shared",
            is_auto_scaling_enabled=True,
            is_mtls_connection_required=True,
            data_safe_status="REGISTERED",
        )
        own = database(id="own", is_dedicated=True, is_auto_scaling_enabled=False)
        found = self.tree(Storage(oracle_bucket("a", versioning="Enabled")), [shared, own])
        self.assertEqual(found["a"][CAPABILITIES_FIELD], ["versioning", "public-access-block"])
        self.assertEqual(
            found["shared"][CAPABILITIES_FIELD], ["auto-scaling", "mutual-tls", "data-safe"]
        )
        self.assertEqual(found["shared"][LOOKED_FOR_FIELD], looked_for("OCI", "AutonomousDatabase"))
        # A dedicated database leaves its settings to its container database.
        self.assertNotIn(LOOKED_FOR_FIELD, found["own"])
        self.assertEqual(self.connector.unloaded_inputs(), ())

    def test_what_another_run_may_read_is_an_input_that_was_not_loaded(self) -> None:
        """The scorecards wait for a run that reads it (ADR 0050)."""
        busy, denied = Refusal(503), Refusal(404)
        for bucket, databases, wanted in (
            (busy, None, True),
            (denied, None, False),
            (None, busy, True),
            (None, denied, False),
            (busy, busy, True),
            (None, None, False),
        ):
            with self.subTest(bucket=bucket, databases=databases):
                storage = Storage(oracle_bucket("a"), failing={"a": bucket} if bucket else {})
                found = self.tree(storage, [database(id="shared")], databases)
                self.assertEqual(
                    self.connector.unloaded_inputs(), (CAPABILITIES_FIELD,) if wanted else ()
                )
                self.assertEqual(LOOKED_FOR_FIELD in found["a"], bucket is None)
                self.assertEqual(LOOKED_FOR_FIELD in found["shared"], databases is None)

    def test_databases_the_library_does_not_describe_hold_nothing_back(self) -> None:
        Config.PRODUCT_REFERENCE_PATH = None
        self.tree(None, [database(id="shared")], Refusal(503))
        self.assertEqual(self.connector.unloaded_inputs(), ())

    def test_the_findings_that_were_not_read_are_named_beside_the_capabilities(self) -> None:
        self.tree(Storage(oracle_bucket("a"), failing={"a": Refusal(503)}))
        self.connector.findings_read_failed = True
        self.assertEqual(
            self.connector.unloaded_inputs(), (*RESOURCE_ATTRIBUTES, CAPABILITIES_FIELD)
        )

    def test_a_fetch_that_reads_everything_ends_the_wait(self) -> None:
        self.tree(Storage(oracle_bucket("a"), failing={"a": Refusal(503)}))
        connector = self.connector
        connector.bucket_client = None
        with patch("ardoq_sync.connectors.oci.StructuredSearchDetails", MagicMock()):
            connector.fetch_resource_tree()
        self.assertEqual(connector.unloaded_inputs(), ())
        # So does one that has no tenancy to read.
        self.tree(Storage(oracle_bucket("a"), failing={"a": Refusal(503)}))
        self.connector.client = None
        self.assertEqual(self.connector.fetch_data(), [])
        self.assertEqual(self.connector.unloaded_inputs(), ())

    def test_a_property_of_a_database_the_sdk_does_not_know_was_not_looked_for(self) -> None:
        held = database(id="shared", is_auto_scaling_enabled=True)
        said = self.tree(None, [held])["shared"]
        self.assertEqual(said[CAPABILITIES_FIELD], ["auto-scaling"])
        self.assertEqual(
            said[LOOKED_FOR_FIELD],
            ["auto-scaling", "local-standby", "cross-region-standby", "private-endpoint"],
        )

    def test_without_the_client_a_bucket_says_nothing(self) -> None:
        self.assertNotIn(CAPABILITIES_FIELD, self.tree(None)["a"])

    def created(self) -> Any:
        """The source as ``create`` makes it, over an SDK that says which clients
        were made."""
        Config.OCI_ARDOQ_WORKSPACE_ID = "ws-oci"
        settings: Mapping[str, str] = {
            "OCI_CONFIG_TENANCY": TENANCY,
            "OCI_CONFIG_USER": "ocid1.user.oc1..bbbb5678",
            "OCI_CONFIG_FINGERPRINT": "aa:bb:cc:dd",
            "OCI_CONFIG_REGION": "us-ashburn-1",
            "OCI_CONFIG_KEY_CONTENT": "key-content",
        }

        def setting(name: str, default: Optional[str] = None) -> Optional[str]:
            return settings.get(name, default)

        with (
            patch.multiple("ardoq_sync.connectors.oci", oci=MagicMock(), OciSigner=MagicMock()),
            patch.object(EngineSettings, "get", side_effect=setting),
        ):
            return OCIConnector.create(FakeFlags(**{FF_CONNECTOR_OCI: True}))

    def test_the_client_of_the_buckets_is_made_with_a_library_alone_and_closed(self) -> None:
        connector = self.created()
        client = connector.bucket_client
        self.assertIsNotNone(client)
        connector.close()
        client.base_client.session.close.assert_called_once_with()
        Config.PRODUCT_REFERENCE_PATH = None
        self.assertIsNone(self.created().bucket_client)


if __name__ == "__main__":
    unittest.main()
