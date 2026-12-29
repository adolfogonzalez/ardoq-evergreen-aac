"""The enterprise entity ID as a reader outside the unmasked group is served it
(ADR 0070).

The ID is minted from the source's name and its record's ID with no key, so
whoever knows a record can work out its entity's ID, and an ID read in a masked
deployment is the production one. Every column that holds one is therefore an
identifier in the masked views (ADR 0061). An ID of this shape is never shown
by its last four characters: it is replaced, whole, by the keyed pseudonym, so
that the same entity reads the same in every view and two entities never read
alike.

``ENTITY_ID_COLUMNS`` is written by hand: it says which columns must be masked,
and is never worked out from the classification it checks.

The views are published masked on the stateful warehouse, which runs each
statement in DuckDB, and read as a member of the unmasked group and as anyone
else: over rows of their own that hold minted IDs, a retired one among them,
and over the rows the canonical pipeline wrote. The API's readers and the MCP
tools are then taken through a round trip with the IDs they were served.

The pipeline is given an estate that raises the findings whose summaries name
an entity or a resource, or hold a cost, and the read model holds envelopes
masked before the ID was an identifier. Every cell of every published view and
every answer of the API's readers and of the MCP tools is then read as each
reader: no minted ID is anywhere in what a reader outside the group is served,
and a member of the group reads each summary as it was before the ID was
masked. The API's routes and the MCP endpoint are asked the same over HTTP.
"""

import asyncio
import hashlib
import json
import re
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import (
    Any,
    Callable,
    ClassVar,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    cast,
)
from unittest.mock import patch

import httpx
import test_canonical_ai_governance as ai_fixtures
import yaml
from _api_support import AUDIENCE, ISSUER, SIGNING_KEY, auth
from _masked_warehouse import MaskedWarehouse
from test_canonical_servicenow import snow
from test_masked_envelope_shapes import drift, readiness, site_rotation
from test_masked_view_rows import (
    CATALOG,
    MASKING,
    READ_SCHEMA,
    SCHEMAS,
    published,
    readable,
    seed,
)

from ardoq_sync.api import SCOPE_INTEL, SCOPE_READ
from ardoq_sync.api.app import Backends, create_app
from ardoq_sync.api.core.querying import Filter, Op, Query, Repository, SortKey
from ardoq_sync.api.service import unity_catalog_data
from ardoq_sync.api.service.review_pack import APPLICATION_KEY_PATTERN
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.api.settings import ApiSettings
from ardoq_sync.architecture.ardoq_judgement import EVIDENCE_CATEGORY as READINESS_CATEGORY
from ardoq_sync.canonical.identity_clustering import mint_enterprise_id
from ardoq_sync.canonical.layout import ACTIVE
from ardoq_sync.canonical.site_rotation import EVIDENCE_CATEGORY as ROTATION_CATEGORY
from ardoq_sync.masking import documents
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.documents import masked_document
from ardoq_sync.masking.pseudonyms import KIND_ID, KIND_PLAIN, Pseudonymizer
from ardoq_sync.mcp.gold_queries import GoldViews
from ardoq_sync.mcp.http_transport import MCP_PATH
from ardoq_sync.mcp.protocol import Caller, ToolError
from ardoq_sync.mcp.tools import (
    DriftSearch,
    EntityLookup,
    EntitySearch,
    ExceptionSearch,
    IdentityReview,
    RotationCompliance,
    RotationSearch,
    ToolData,
    build_tools,
)
from ardoq_sync.read_surface import DRIFT_CATEGORY, TABLE_EVIDENCE, VIEW_EVIDENCE
from ardoq_sync.store.evidence import build_envelope, verify_envelope, with_content
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import (
    COLUMNS_READ,
    Relation,
    Semantics,
    UnityCatalogSemantics,
)
from ardoq_sync.sync import read_model
from ardoq_sync.sync.read_model import ReadModelPublisher
from ardoq_sync.utils.exceptions import StatementRefusedError
from ardoq_sync.utils.json_types import is_json_array

ROOT = Path(__file__).resolve().parents[1]
ENTITIES = "vw_canonical_entity_current"
RELATIONSHIPS = "vw_fact_entity_relationships_current"
FINOPS = "vw_fact_entity_finops_current"
EXPOSURES = "vw_fact_entity_exposures_current"
PLACEMENTS = "vw_fact_app_active_placement_current"
ROTATIONS = "vw_fact_app_site_rotations_current"
COMPLIANCE = "vw_app_site_rotation_compliance"
EXCEPTIONS = "vw_data_quality_exceptions"
EVIDENCE_ROTATIONS = "v_evidence_site_rotations"
_FLOW_ENDS = (
    "from_enterprise_entity_id",
    "to_enterprise_entity_id",
    "from_application_enterprise_entity_id",
    "to_application_enterprise_entity_id",
)
_BUILD_ROW = ("application_enterprise_entity_id", "element_enterprise_entity_id")
# Every column of a published view that holds an enterprise entity ID. Written
# by hand: add a view's column here when the view gains one.
ENTITY_ID_COLUMNS: Mapping[str, Tuple[str, ...]] = {
    ENTITIES: ("enterprise_entity_id", "current_enterprise_entity_id"),
    RELATIONSHIPS: (
        "source_enterprise_entity_id",
        "target_enterprise_entity_id",
        "original_source_enterprise_entity_id",
        "original_target_enterprise_entity_id",
    ),
    FINOPS: ("enterprise_entity_id", "original_enterprise_entity_id"),
    EXPOSURES: ("enterprise_entity_id", "original_enterprise_entity_id"),
    PLACEMENTS: ("app_enterprise_entity_id", "workload_enterprise_entity_id"),
    ROTATIONS: ("app_enterprise_entity_id",),
    COMPLIANCE: ("enterprise_entity_id",),
    EXCEPTIONS: ("enterprise_entity_id",),
    "vw_data_quality_entity_scorecard": ("enterprise_entity_id",),
    "vw_ai_governance_current": ("enterprise_entity_id",),
    "vw_it_asset_lifecycle_current": ("enterprise_entity_id",),
    "vw_vr_exposure_current": ("enterprise_entity_id",),
    EVIDENCE_ROTATIONS: ("app_enterprise_entity_id",),
    # The views of data flows (ADR 0074): the two ends of a row and the
    # applications they were lifted to, or an application and its counterpart.
    "vw_data_flows_current": _FLOW_ENDS,
    "vw_application_data_flows_current": (
        "application_enterprise_entity_id",
        "counterpart_enterprise_entity_id",
    ),
    "vw_application_flow_coverage_current": ("application_enterprise_entity_id",),
    "vw_permitted_access_current": _FLOW_ENDS,
    # The views of how an application is built (ADR 0075): the application of
    # a row, the element a statement is of, and what the element is tied to.
    "vw_application_components_current": (
        "application_enterprise_entity_id",
        "element_enterprise_entity_id",
        "parent_enterprise_entity_id",
    ),
    "vw_application_technologies_current": _BUILD_ROW,
    "vw_application_installed_software_current": _BUILD_ROW,
    "vw_application_interfaces_current": _BUILD_ROW,
    "vw_application_repositories_current": (*_BUILD_ROW, "repository_enterprise_entity_id"),
    "vw_application_build_coverage_current": ("application_enterprise_entity_id",),
    # The views of where an application runs and what is exposed (ADR 0076):
    # the application of a row, what it is hosted on, the resource reported
    # and the identity that reaches it, or the two ends of a link.
    "vw_hosting_current": (
        "application_enterprise_entity_id",
        "hosted_enterprise_entity_id",
        "resource_enterprise_entity_id",
    ),
    "vw_hosting_links_current": ("from_enterprise_entity_id", "to_enterprise_entity_id"),
    "vw_internet_exposure_current": (
        "application_enterprise_entity_id",
        "resource_enterprise_entity_id",
    ),
    "vw_identity_privilege_current": (
        "application_enterprise_entity_id",
        "identity_enterprise_entity_id",
        "resource_enterprise_entity_id",
    ),
    "vw_application_hosting_exposure_current": ("application_enterprise_entity_id",),
    "vw_impact_current": (
        "failed_enterprise_entity_id",
        "affected_enterprise_entity_id",
        "via_enterprise_entity_id",
    ),
    "vw_application_impact_current": ("application_enterprise_entity_id",),
    "vw_application_recovery_objectives_current": (
        "application_enterprise_entity_id",
        "element_enterprise_entity_id",
    ),
    "vw_unattributed_resources_current": ("resource_enterprise_entity_id",),
    "vw_application_review_coverage_current": ("application_enterprise_entity_id",),
    # The policy and drift findings (ADR 0079): the application a finding is
    # tied to, what it is on, and the running resource it names.
    "vw_architecture_findings_current": (
        "application_enterprise_entity_id",
        "subject_enterprise_entity_id",
    ),
    "vw_architecture_finding_resources_current": (
        "application_enterprise_entity_id",
        "resource_enterprise_entity_id",
    ),
    # The records of each entity, read by the sync alone (ADR 0086).
    "vw_entity_records_current": ("enterprise_entity_id",),
    # The architecture decisions (ADR 0084): the application a decision is tied
    # to, what it governs that ties it, and the decision itself.
    "vw_application_decisions_current": (
        "application_enterprise_entity_id",
        "governed_enterprise_entity_id",
        "decision_enterprise_entity_id",
    ),
    # The scorecards, the rules failed and the capabilities (ADR 0090).
    "vw_application_scorecards_current": ("application_enterprise_entity_id",),
    "vw_application_scorecard_findings_current": ("application_enterprise_entity_id",),
    "vw_application_product_capabilities_current": ("application_enterprise_entity_id",),
}
# Names the classification holds for an entity ID that no published view has
# as a column today: a table's column, and the name the MCP tools answer by.
NAMED_ONLY = ("original_workload_enterprise_entity_id", "surviving_enterprise_id")
# The modules of the API and of the MCP server that name the ID: each reads it
# from a view, and none sends it anywhere. A module added here must not start
# an operation, trigger a job or write by it.
READERS_OF_THE_ID = {
    "api/service/data.py",
    "api/service/quality.py",
    # The rows the in-memory source answers a review pack from; the builder
    # itself names no ID and reads the columns the rules name.
    "api/service/review_pack_seed.py",
    "api/service/site_rotations.py",
    "api/service/unity_catalog_data.py",
    "mcp/gold_queries.py",
    "mcp/tools.py",
}

REVIEW_COVERAGE = "vw_application_review_coverage_current"
SEEDED = "entity_ids"
# The collections and the tools that answer findings and rotations, by the
# path and the name a caller asks them by.
ESTATES = ("pipeline", "seeded")
HTTP_COLLECTIONS = ("data-quality-exceptions", "site-rotations", "site-rotation-compliance")
EVIDENCE_LIST = "/api/v1/evidence?limit=100"
# A stored text that is no envelope: it has no content and no digest.
NO_ENVELOPE = {"schema": "ardoq-sync.evidence/v0"}
# The year of the envelopes a test adds: every other envelope is older.
LATER_ENVELOPES = "2027"
HTTP_TOOLS = (
    "list_data_quality_exceptions",
    "list_app_site_rotations",
    "get_app_site_rotation_compliance",
)
MINTED = re.compile(r"ENT-[0-9a-f]{16}")
SHOWN = re.compile(r"masked-[0-9a-f]{12}")
KNOWN = load_classification()
CALLER = Caller("test", frozenset({SCOPE_READ, SCOPE_INTEL}))
# Four entities, and an ID retired when its entity was merged into the first.
POOL: Tuple[str, ...] = tuple(mint_enterprise_id(f"servicenow:CI{n:07d}") for n in range(5))
OWN, RETIRED, SURVIVOR = POOL[:4], POOL[4], POOL[0]
ORIGINAL = "original_"
# The findings whose summaries name what they are about, or hold a figure: the
# dataset an externally hosted AI system reads, by its name and its entity ID,
# the resource a CI names that no connector discovered, by its ID, and the
# amount of a spend nothing was allocated.
RESTRICTED_TO_EXTERNAL = "RESTRICTED_DATA_TO_EXTERNAL_AI"
PHANTOM_CI = "PHANTOM_CMDB_CI"
UNALLOCATED = "UNALLOCATED_FINOPS_COST"
DATASET = "Claims Data"
PHANTOM_RESOURCE = "i-0a1b2c3d4e5f60718"
COST_RECORD = "cost-unowned"
AMOUNT = "8642.75"
UNALLOCATED_COSTS: Mapping[str, Sequence[object]] = {
    "ServiceNow": [
        {
            "record_id": COST_RECORD,
            "fiscal_period": "2026-11",
            "currency_code": "USD",
            "actual_cost": AMOUNT,
        }
    ]
}
# Each summary as a member of the group reads it, which is as every reader read
# it before the entity ID was masked; ``{dataset}`` is the dataset's entity ID.
SUMMARIES = {
    RESTRICTED_TO_EXTERNAL: (
        "The externally hosted AI system reads RESTRICTED data of Claims Data ({dataset})"
    ),
    PHANTOM_CI: (
        "The CI names aws resource i-0a1b2c3d4e5f60718, which its connector did not discover."
    ),
    UNALLOCATED: "Unallocated spend of 8642.7500 USD in 2026-11",
}
# And as anyone else is served it: the same sentence without the name, the ID
# and the amount, which are in columns that are masked as what they are.
MASKED_SUMMARIES = {
    RESTRICTED_TO_EXTERNAL: (
        "The externally hosted AI system reads RESTRICTED data of the entity in "
        "subject_id and subject_name."
    ),
    PHANTOM_CI: (
        "The CI names the aws resource in subject_id, which its connector did not discover."
    ),
    UNALLOCATED: (
        "Unallocated spend in USD in 2026-11; the cost record in source_record_id holds the amount."
    ),
}
# The views the pipeline and the envelopes below fill with entity IDs: the
# scan of every cell reads real IDs in each as a member of the group.
FILLED = (
    ENTITIES,
    RELATIONSHIPS,
    EXPOSURES,
    EXCEPTIONS,
    "vw_data_quality_entity_scorecard",
    "vw_ai_governance_current",
    EVIDENCE_ROTATIONS,
    VIEW_EVIDENCE,
)
# One more envelope than a publication is let mask here, each masked before the
# ID was an identifier: the newest are masked again by the first publication,
# the oldest by the second, and until then a masked reader is served nothing
# of it. A publication masks two thousand; the bound is lowered to read it.
ONE_PUBLICATION = 25
STALE_ENVELOPES = ONE_PUBLICATION + 1
FIRST_ENVELOPE = datetime(2026, 11, 1, tzinfo=timezone.utc)
# The rules an earlier publisher recorded beside a masked form: not this one's.
EARLIER_RULES = "0" * 32


def estate_with_findings() -> Dict[str, List[object]]:
    """Records, beside the pipeline's own, that raise both findings."""
    more: Dict[str, List[object]] = {
        source: list(records) for source, records in ai_fixtures.estate().items()
    }
    more.setdefault("ServiceNow", []).append(
        snow(
            "ghost",
            "cmdb_ci_server",
            runtime_provider="aws",
            runtime_resource_id=PHANTOM_RESOURCE,
        )
    )
    return more


def not_available(evidence_id: str, waits: bool = True) -> Dict[str, Any]:
    """The problem a reader is answered for an envelope it is served no form
    of, by its record, its content and its verification: the request apart."""
    why = (
        "has no masked form yet; a later publication of the read model makes it."
        if waits
        else "could not be masked; a masked read model serves none of its content."
    )
    return {
        "type": "urn:problem:ardoq-sync:evidence-not-available",
        "title": "evidence not available",
        "status": 404,
        "detail": f"Evidence '{evidence_id}' {why}",
        "code": "evidence-not-available",
    }


def said(response: httpx.Response) -> Any:
    """A response's body, without what differs between two requests alike."""
    body: Any = response.json()
    if response.status_code != 200:
        body = {k: v for k, v in body.items() if k not in ("request_id", "instance")}
    return body


def later_id(number: int) -> str:
    """The ID of an envelope a test adds after the first publication."""
    return f"{LATER_ENVELOPES}0101T0000000000{number:02d}Z_0123456789ab"


def envelope_id(number: int) -> str:
    """An ID of the form the store gives an envelope, which the API takes."""
    return f"20261101T0000000000{number:02d}Z_0123456789ab"


class NoNewEvidence:
    """The publisher's store with no envelope written since the last
    publication: what it masks is what the read model already holds."""

    def __init__(self, volume: object) -> None:
        self._volume = volume

    def __getattr__(self, name: str) -> Any:
        return getattr(self._volume, name)

    def list_evidence(self, since: Optional[datetime] = None) -> List[str]:
        return []


def held(view: str, row: int) -> Dict[str, str]:
    """The entity IDs row ``row`` of the seeded ``view`` holds, by column."""
    if view == ENTITIES:
        own = POOL[row]
        return {
            "enterprise_entity_id": own,
            "current_enterprise_entity_id": SURVIVOR if own == RETIRED else own,
            "current_record_status": ACTIVE,
        }
    ids: Dict[str, str] = {}
    columns = ENTITY_ID_COLUMNS[view]
    for position, column in enumerate(c for c in columns if not c.startswith(ORIGINAL)):
        ids[column] = OWN[(row + position) % len(OWN)]
    for column in columns:
        if column.startswith(ORIGINAL):
            now = ids[column[len(ORIGINAL) :]]
            # What the first entity holds was first recorded under the retired ID.
            ids[column] = RETIRED if now == SURVIVOR else now
    return ids


def rows_of(view: str) -> int:
    return len(POOL) if view == ENTITIES else len(OWN)


def quoted(schema: str, view: str) -> str:
    return f"`{CATALOG}`.`{schema}`.`{view}`"


def schema_of(view: str) -> str:
    return READ_SCHEMA if view == EVIDENCE_ROTATIONS else SCHEMAS.gold


def first_page(*filters: Filter) -> Query:
    return Query(filters=tuple(filters), sort=(SortKey("id"),), limit=100)


class MaskedEntityIds(unittest.TestCase):
    warehouse: ClassVar[MaskedWarehouse]
    pseudonyms: ClassVar[Pseudonymizer]
    publisher: ClassVar[ReadModelPublisher]
    rotation: ClassVar[Dict[str, Any]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.warehouse = published(estate_with_findings(), UNALLOCATED_COSTS)
        cls.pseudonyms = cls.warehouse.pseudonyms
        client = cast(SqlWarehouseClient, cls.warehouse)
        for view in ENTITY_ID_COLUMNS:
            published_view = quoted(schema_of(view), view)
            columns = cls.warehouse.described(published_view)
            rows_table = quoted(SEEDED, f"{view}_rows")
            rows: List[List[Any]] = []
            for row in range(rows_of(view)):
                ids = held(view, row)
                rows.append(
                    [ids.get(column, seed(column, kind, row)[0]) for column, kind in columns]
                )
            cls.warehouse.seed(rows_table, published_view, rows)
            cls.warehouse.read_as(True)
            UnityCatalogSemantics(client, MASKING).refresh_view(
                Relation(CATALOG, SEEDED, view),
                f"SELECT * FROM {rows_table}",  # noqa: S608
                Semantics("Seeded.", tuple((column, "Seeded.") for column, _ in columns)),
            )

        cls.as_after_the_upgrade()

    @classmethod
    def as_after_the_upgrade(cls) -> None:
        """The evidence as the first publication after the upgrade leaves it:
        every envelope masked before the ID was an identifier has its new form
        but the oldest, which waits. A test that changes the evidence puts it
        back with this, so that none depends on the tests before it."""
        client = cast(SqlWarehouseClient, cls.warehouse)
        cls.warehouse.read_as(True)
        client.execute(
            "DELETE FROM IDENTIFIER(:table) "  # noqa: S608
            "WHERE category = :category OR evidence_id >= :later",
            {
                "table": quoted(READ_SCHEMA, TABLE_EVIDENCE),
                "category": ROTATION_CATEGORY,
                "later": LATER_ENVELOPES,
            },
        )
        cls.publisher = ReadModelPublisher(
            client,
            cast(Any, NoNewEvidence(cls.warehouse.volume)),
            f"{CATALOG}.{READ_SCHEMA}",
            masking=MASKING,
            pseudonymizer=cls.pseudonyms,
        )
        # Whatever a test left under other rules is of this publisher's again.
        cls.publish(cls.publisher, most=read_model.MASKED_EVIDENCE_BACKFILL)
        cls.leave_envelopes_masked_before_the_id_was()
        cls.publish(cls.publisher)

    def data_of(self, member: bool, seeded: bool = True) -> UnityCatalogData:
        """The API's data source as ``member`` or another reads: over the seeded
        views, or over those the pipeline filled. One for each reader, as one
        API process has one identity: a source keeps what it read for a while,
        and one shared by two readers would answer one with what the other read."""
        return self.sources[member, seeded][0]

    def tools_of(self, member: bool, seeded: bool = True) -> ToolData:
        """The tools' data, for one reader as ``data_of`` is."""
        return self.sources[member, seeded][1]

    @classmethod
    def publish(
        cls,
        publisher: ReadModelPublisher,
        most: int = ONE_PUBLICATION,
        characters: int = read_model.MASKED_EVIDENCE_BACKFILL_CHARACTERS,
    ) -> None:
        """One publication that may mask ``most`` envelopes again, and
        ``characters`` of them."""
        cls.warehouse.read_as(True)
        with (
            patch.object(read_model, "MASKED_EVIDENCE_BACKFILL", most),
            patch.object(read_model, "MASKED_EVIDENCE_BACKFILL_CHARACTERS", characters),
        ):
            publisher.publish_evidence()

    @classmethod
    def leave_envelopes_masked_before_the_id_was(cls) -> None:
        """The read model as a deployment that masked before the entity ID was
        an identifier left it: each envelope's masked form holds the real ID,
        beside no record of its rules or beside an earlier publisher's."""
        cls.rotation = site_rotation()
        earlier = replace(
            KNOWN,
            view_columns={
                column: KIND_PLAIN if "enterprise" in column else kind
                for column, kind in KNOWN.view_columns.items()
            },
        )
        for number in range(STALE_ENVELOPES):
            created = FIRST_ENVELOPE + timedelta(minutes=number)
            envelope = build_envelope(ROTATION_CATEGORY, "canonical", cls.rotation, created)
            stale = with_content(
                envelope, masked_document(envelope["content"], cls.pseudonyms, earlier)
            )
            assert MINTED.search(json.dumps(stale)), "the earlier masked form holds no real ID"
            cls.warehouse.add_row(
                quoted(READ_SCHEMA, TABLE_EVIDENCE),
                {
                    "evidence_id": envelope_id(number),
                    "category": ROTATION_CATEGORY,
                    "source": "canonical",
                    "created_at": created,
                    "sha256": envelope["sha256"],
                    "signed": False,
                    "content": json.dumps(envelope),
                    "masked_sha256": stale["sha256"],
                    "masked_content": json.dumps(stale),
                    "masked_rules": EARLIER_RULES if number % 2 else None,
                    "published_at": created,
                },
            )

    def setUp(self) -> None:
        self.warehouse.read_as(True)
        # The envelopes the HTTP helper asks for by ID.
        self.envelopes = [envelope_id(number) for number in range(STALE_ENVELOPES)]
        self.fresh_sources()

    def fresh_sources(self) -> None:
        client = cast(SqlWarehouseClient, self.warehouse)

        def execute(sql: str, parameters: Dict[str, str]) -> List[List[Any]]:
            return client.execute(sql, parameters)

        # Built for each test: nothing a test read is kept for the next.
        self.sources: Dict[Tuple[bool, bool], Tuple[UnityCatalogData, ToolData]] = {}
        for member in (True, False):
            for seeded in (True, False):
                gold = f"{CATALOG}.{SEEDED if seeded else SCHEMAS.gold}"
                data = UnityCatalogData(client, f"{CATALOG}.{READ_SCHEMA}", gold)
                tools = ToolData(data=data, gold=GoldViews.over_warehouse(execute, gold))
                self.sources[member, seeded] = (data, tools)

    def tearDown(self) -> None:
        self.warehouse.read_as(True)

    def shown(self, real: str) -> str:
        return self.pseudonyms.shown_identifier(real)

    def column(self, relation: str, column: str, member: bool) -> List[Any]:
        names = [name for name, _ in self.warehouse.described(relation)]
        self.warehouse.read_as(member)
        return [row[names.index(column)] for row in self.warehouse.table_rows(relation)]

    def counted(self, statement: str, relations: Dict[str, str], member: bool) -> List[List[Any]]:
        self.warehouse.read_as(member)
        return cast(SqlWarehouseClient, self.warehouse).execute(statement, relations)

    def fetched(self, rows: Repository, member: bool, *filters: Filter) -> List[Dict[str, Any]]:
        self.warehouse.read_as(member)
        return asyncio.run(rows.fetch(first_page(*filters)))

    def called(self, tool: Any, arguments: Any, member: bool) -> Dict[str, Any]:
        self.warehouse.read_as(member)
        return cast(Dict[str, Any], asyncio.run(tool(arguments, CALLER)))

    def records(self, relation: str, member: bool) -> List[Dict[str, Any]]:
        """Every row of a relation, by column, as ``member`` or another reads it."""
        names = [name for name, _ in self.warehouse.described(relation)]
        self.warehouse.read_as(member)
        return [dict(zip(names, row, strict=True)) for row in self.warehouse.table_rows(relation)]

    def api_answers(self, member: bool) -> Dict[str, Any]:
        """What every reader of the API's data source answers ``member`` or
        another over the pipeline's views and the read model."""
        data = self.data_of(member, seeded=False)
        self.warehouse.read_as(member)
        answers: Dict[str, Any] = {
            "data-quality-exceptions": self.fetched(data.data_quality_exceptions(), member),
            "site-rotations": self.fetched(data.site_rotations(), member),
            "site-rotation-compliance": self.fetched(data.site_rotation_compliance(), member),
            "evidence": self.fetched(data.evidence(), member),
            "sources": asyncio.run(data.source_records()),
            "environments": asyncio.run(data.environments()),
            "runs": asyncio.run(data.recent_run_results(50)),
            "readiness": asyncio.run(data.ardoq_readiness()),
            "latest": asyncio.run(data.latest_evidence(ROTATION_CATEGORY)),
        }
        for number in range(STALE_ENVELOPES):
            name = envelope_id(number)
            answers[name] = asyncio.run(data.evidence_record(name))
        return answers

    def application_keys(self) -> List[str]:
        """The keys the review pack may be asked by, as a member reads them."""
        coverage = self.records(quoted(SCHEMAS.gold, REVIEW_COVERAGE), member=True)
        keys = {str(row["application_key"]) for row in coverage if row["application_key"]}
        return sorted(key for key in keys if re.fullmatch(APPLICATION_KEY_PATTERN, key))

    def mcp_answers(self, member: bool) -> Dict[str, Any]:
        """What every tool of the MCP server answers ``member`` or another:
        each with the arguments it defaults to, the lookup once for each
        entity the search answered that reader."""
        answers: Dict[str, Any] = {}
        tools = self.tools_of(member, seeded=False)
        for tool in build_tools(tools):
            if tool.name == "search_catalog_items":
                # It takes a source; none is published here, and it is asked.
                answers[tool.name] = self.called(
                    tool.handler, tool.arguments(source_id="aws"), member
                )
            elif tool.name == "get_canonical_entity":
                found = self.called(
                    tools.search_canonical_entities, EntitySearch(limit=200), member
                )
                self.assertGreater(len(found["items"]), 5)
                for item in found["items"]:
                    answers[f"{tool.name}:{item['id']}"] = self.called(
                        tool.handler, tool.arguments(entity_id=item["id"]), member
                    )
            elif tool.name == "get_application_review_pack":
                # It takes an application key, which no reader is masked: the
                # pack of every application the coverage view names.
                keys = self.application_keys()
                self.assertGreater(len(keys), 0)
                for key in keys:
                    answers[f"{tool.name}:{key}"] = self.called(
                        tool.handler, tool.arguments(application_key=key), member
                    )
            else:
                answers[tool.name] = self.called(tool.handler, tool.arguments(), member)
        return answers

    # --- What is classified ---------------------------------------------------

    def test_every_column_that_holds_an_entity_id_is_an_identifier(self) -> None:
        for view, columns in ENTITY_ID_COLUMNS.items():
            for column in columns:
                with self.subTest(view=view, column=column):
                    self.assertEqual(KNOWN.column_kind(column), KIND_ID)
        for column in NAMED_ONLY:
            with self.subTest(column=column):
                self.assertEqual(KNOWN.column_kind(column), KIND_ID)

    def test_the_list_above_names_every_entity_id_column_a_publisher_writes(self) -> None:
        found: Set[Tuple[str, str]] = set()
        for view in self.warehouse.views:
            catalog, schema, name = view.strip("`").split("`.`")
            if (catalog, schema) == (CATALOG, SEEDED):
                continue
            for column, _ in self.warehouse.described(view):
                if "enterprise" in column and column.endswith("_id"):
                    found.add((name, column))
        listed = {
            (view, column) for view, columns in ENTITY_ID_COLUMNS.items() for column in columns
        }
        self.assertEqual(found, listed)

    def test_every_view_that_holds_an_entity_id_answers_by_who_reads_it(self) -> None:
        for view in ENTITY_ID_COLUMNS:
            for schema in (schema_of(view), SEEDED):
                with self.subTest(view=view, schema=schema):
                    body = self.warehouse.views[quoted(schema, view)]
                    self.assertIn("is_account_group_member(", body)

    # --- The shape of what is shown -------------------------------------------

    def test_an_id_is_minted_from_a_source_and_its_record_with_no_key(self) -> None:
        # Which is why it is masked: whoever knows the record knows the ID.
        key = "servicenow:CI0000001"
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        self.assertEqual(mint_enterprise_id(key), f"ENT-{digest[:16]}")
        again = hashlib.sha256(f"{key}#2".encode("utf-8")).hexdigest()
        self.assertEqual(mint_enterprise_id(key, 2), f"ENT-{again[:16]}")
        for minted in POOL:
            self.assertIsNotNone(MINTED.fullmatch(minted))

    def test_a_minted_id_is_never_shown_by_its_last_characters(self) -> None:
        # The lengths the SQL function shows in part: a UUID with and without
        # its hyphens, a tenancy written in three groups of four, an account.
        self.assertNotIn(len(POOL[0]), (36, 32, 14, 12))
        for minted in POOL:
            with self.subTest(minted=minted):
                self.assertFalse(self.pseudonyms.shown_in_part(minted))
                shown = self.shown(minted)
                self.assertIsNotNone(SHOWN.fullmatch(shown))
                self.assertNotIn(minted[-4:], shown.replace("masked-", "")[-4:])
                self.assertEqual(self.pseudonyms.value(KIND_ID, minted), shown)

    def test_two_entities_never_read_alike_and_one_reads_the_same_under_one_key(self) -> None:
        minted = [mint_enterprise_id(f"aws:arn:aws:ec2:eu-west-1:i-{n:08x}") for n in range(20000)]
        self.assertEqual(len(set(minted)), len(minted))
        shown = {self.shown(one) for one in minted}
        self.assertEqual(len(shown), len(minted))
        other = Pseudonymizer(bytes(range(1, 33)))
        self.assertEqual(
            Pseudonymizer(bytes(range(32))).shown_identifier(POOL[0]), self.shown(POOL[0])
        )
        # Another deployment's key gives another pseudonym: nothing joins across.
        self.assertNotEqual(other.shown_identifier(POOL[0]), self.shown(POOL[0]))

    # --- What each view serves ------------------------------------------------

    def test_every_column_serves_the_pseudonym_outside_the_group_and_the_id_inside(self) -> None:
        for view, columns in ENTITY_ID_COLUMNS.items():
            relation = quoted(SEEDED, view)
            self.warehouse.read_as(False)
            outside = readable(self.warehouse.table_rows(relation))
            for minted in POOL:
                with self.subTest(view=view, minted=minted):
                    self.assertNotIn(minted, outside)
            for column in columns:
                real = self.column(relation, column, member=True)
                served = self.column(relation, column, member=False)
                with self.subTest(view=view, column=column):
                    self.assertEqual(real, [held(view, row)[column] for row in range(len(real))])
                    self.assertEqual(sorted(served), sorted(self.shown(one) for one in real))
                    self.assertEqual(len(real), rows_of(view))

    def test_no_minted_id_of_the_pipeline_is_served_outside_the_group(self) -> None:
        # Every cell of every published view, whatever its column is called or
        # classified as: a column that holds an ID under another name, or a
        # text an ID was written into, is found by its value.
        held: Dict[str, Set[str]] = {}
        for relation in sorted(self.warehouse.views):
            catalog, schema, view = relation.strip("`").split("`.`")
            if (catalog, schema) == (CATALOG, SEEDED):
                continue
            self.warehouse.read_as(True)
            real = set(MINTED.findall(repr(self.warehouse.table_rows(relation))))
            self.warehouse.read_as(False)
            served = repr(self.warehouse.table_rows(relation))
            held[view] = real
            with self.subTest(view=view):
                self.assertEqual(MINTED.findall(served), [])
                for minted in real:
                    self.assertIn(self.shown(minted), served)
        for view in FILLED:
            with self.subTest(filled=view):
                self.assertTrue(held[view])
        # The rows the publisher wrote for a reader outside the group, read
        # where they are kept and not through the view that chooses them.
        self.assertGreater(len(self.warehouse.masked_tables), 10)
        for table in self.warehouse.masked_tables:
            with self.subTest(table=table):
                self.assertEqual(MINTED.findall(repr(self.warehouse.table_rows(table))), [])

    def test_no_answer_of_the_api_or_of_a_tool_holds_a_minted_id_outside_the_group(self) -> None:
        for answers in (self.api_answers, self.mcp_answers):
            inside, outside = answers(True), answers(False)
            self.assertEqual(sorted(outside), sorted(set(outside)))
            with_ids = [name for name, answer in inside.items() if MINTED.search(repr(answer))]
            # The scan reads answers that hold IDs: findings, envelopes, entities.
            self.assertGreater(len(with_ids), 5)
            for name, answer in outside.items():
                with self.subTest(answer=name):
                    self.assertEqual(MINTED.findall(repr(answer)), [])

    def findings(self, member: bool) -> Dict[str, Dict[str, Any]]:
        """The three findings the pipeline raised, by code, as ``member`` or
        another reads them."""
        found = self.records(quoted(SCHEMAS.gold, EXCEPTIONS), member)
        by_code: Dict[str, Dict[str, Any]] = {}
        for code in SUMMARIES:
            raised = [row for row in found if row["anomaly_code"] == code]
            # Raised by the pipeline over the records it was given, once each.
            self.assertEqual(len(raised), 1, code)
            by_code[code] = raised[0]
        return by_code

    def dataset(self) -> str:
        entities = self.records(quoted(SCHEMAS.gold, ENTITIES), member=True)
        found = [e["enterprise_entity_id"] for e in entities if e["canonical_name"] == DATASET]
        self.assertEqual(len(found), 1)
        return str(found[0])

    def test_a_member_reads_each_summary_as_it_was_before_the_id_was_masked(self) -> None:
        dataset, inside = self.dataset(), self.findings(member=True)
        for code, summary in SUMMARIES.items():
            with self.subTest(code=code):
                self.assertEqual(inside[code]["issue_summary"], summary.format(dataset=dataset))
        # What a summary names is also in the columns of its own.
        subjects = {code: (row["subject_id"], row["subject_name"]) for code, row in inside.items()}
        self.assertEqual(
            subjects,
            {
                RESTRICTED_TO_EXTERNAL: (dataset, DATASET),
                PHANTOM_CI: (PHANTOM_RESOURCE, None),
                UNALLOCATED: (None, None),
            },
        )
        self.assertEqual(inside[UNALLOCATED]["source_record_id"], COST_RECORD)
        # The ID of each finding is the digest it always was: of its code,
        # source, record, entity, field and dog-tag, and of what tells two
        # findings of one system apart. No new column is part of it.
        system, ghost = (
            inside[code]["enterprise_entity_id"] for code in (RESTRICTED_TO_EXTERNAL, PHANTOM_CI)
        )
        parts = {
            RESTRICTED_TO_EXTERNAL: (
                "ArchitectureAsCode",
                "",
                system,
                "data_sensitivity",
                "",
                dataset,
            ),
            PHANTOM_CI: ("ServiceNow", "servicenow-ghost", ghost, "runtime_resource_id", ""),
            UNALLOCATED: ("ServiceNow", COST_RECORD, "", "allocation_method", ""),
        }
        outside = self.findings(member=False)
        for code, rest in parts.items():
            digest = hashlib.sha256("|".join((code, *rest)).encode()).hexdigest()
            with self.subTest(id_of=code):
                self.assertEqual(inside[code]["exception_id"], digest)
                self.assertEqual(outside[code]["exception_id"], digest)

    def test_a_masked_reader_is_served_each_summary_without_what_it_names(self) -> None:
        dataset, outside = self.dataset(), self.findings(member=False)
        for code, summary in MASKED_SUMMARIES.items():
            with self.subTest(code=code):
                self.assertEqual(outside[code]["issue_summary"], summary)
        # The dataset by the pseudonyms its entity has in every other view, so
        # the finding still joins the entity it is about.
        shown = self.shown(dataset)
        self.assertRegex(shown, SHOWN)
        self.assertEqual(outside[RESTRICTED_TO_EXTERNAL]["subject_id"], shown)
        entities = self.records(quoted(SCHEMAS.gold, ENTITIES), member=False)
        named = [e["canonical_name"] for e in entities if e["enterprise_entity_id"] == shown]
        self.assertEqual(named, [outside[RESTRICTED_TO_EXTERNAL]["subject_name"]])
        self.assertEqual(named, [self.pseudonyms.name(DATASET)])
        # The resource by a pseudonym: one resource reads the same each time.
        resource = outside[PHANTOM_CI]["subject_id"]
        self.assertEqual(resource, self.shown(PHANTOM_RESOURCE))
        self.assertRegex(resource, SHOWN)
        # The amount is in no sentence: the cost record the finding names holds
        # it, scaled as every cost a masked reader is served.
        costs = quoted(SCHEMAS.gold, FINOPS)
        record = outside[UNALLOCATED]["source_record_id"]
        self.assertNotEqual(record, COST_RECORD)
        real = [r for r in self.records(costs, True) if r["cost_record_id"] == COST_RECORD]
        served = [r for r in self.records(costs, False) if r["cost_record_id"] == record]
        self.assertEqual([str(r["actual_cost"]) for r in real], ["8642.7500"])
        self.assertEqual(len(served), 1)
        scaled = float(served[0]["actual_cost"])
        self.assertAlmostEqual(scaled, self.pseudonyms.cost(8642.75), places=2)
        self.assertNotAlmostEqual(scaled, 8642.75, delta=1.0)
        # Nothing a reader outside the group is served anywhere holds the
        # name, either ID or the amount.
        hidden = (DATASET, dataset, PHANTOM_RESOURCE, COST_RECORD, "8642.75")
        answers = {
            "findings": outside,
            "api": self.api_answers(False),
            "mcp": self.mcp_answers(False),
            "http": self.http_answers(False),
        }
        for name, answer in answers.items():
            served_text = repr(answer)
            for value in hidden:
                with self.subTest(answer=name, hidden=value):
                    self.assertNotIn(value, served_text)
        for relation in self.warehouse.views:
            self.warehouse.read_as(False)
            served_text = repr(self.warehouse.table_rows(relation))
            for value in hidden:
                with self.subTest(view=relation, hidden=value):
                    self.assertNotIn(value, served_text)
        # A member of the group reads every one of them.
        inside = repr((self.http_answers(True), self.records(costs, True)))
        for value in hidden:
            with self.subTest(member_reads=value):
                self.assertIn(value, inside)

    # --- The API's routes and the MCP endpoint, over HTTP ----------------------

    def http_answers(self, member: bool) -> Dict[str, Any]:
        """What the API answers ``member`` or another over HTTP: the three
        collections and the tools over the pipeline's views and over the
        seeded ones, the list of evidence, and each envelope's record,
        content and verification."""
        self.warehouse.read_as(member)
        return asyncio.run(self.asked(member))

    async def asked(self, member: bool) -> Dict[str, Any]:
        settings = ApiSettings(
            jwt_issuer=ISSUER,
            jwt_audience=AUDIENCE,
            jwks_url="https://login.example.test/keys",
            cursor_secret=b"c" * 32,
            expose_mcp=True,
        )
        headers = auth(SCOPE_READ, SCOPE_INTEL)
        answers: Dict[str, Any] = {}
        estates = (
            ("pipeline", self.data_of(member, seeded=False), self.tools_of(member, seeded=False)),
            ("seeded", self.data_of(member), self.tools_of(member)),
        )
        for estate, data, tools in estates:
            app = create_app(
                settings,
                key_resolver=lambda token: SIGNING_KEY.public_key(),
                data=data,
                backends=Backends(gold=tools.gold),
            )
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as api:
                paths = [f"/api/v1/{collection}?limit=100" for collection in HTTP_COLLECTIONS]
                checked: List[str] = []
                if estate == "pipeline":
                    paths.append(EVIDENCE_LIST)
                    for name in self.envelopes:
                        record = f"/api/v1/evidence/{name}"
                        paths.extend((record, f"{record}/content"))
                        checked.append(f"{record}/verifications")
                for path in paths:
                    response = await api.get(path, headers=headers)
                    answers[f"{estate} GET {path}"] = (response.status_code, said(response))
                for number, path in enumerate(checked):
                    key = {"Idempotency-Key": f"verification-{number}"}
                    response = await api.post(path, headers={**headers, **key})
                    answers[f"{estate} POST {path}"] = (response.status_code, said(response))
                for number, tool in enumerate(HTTP_TOOLS):
                    message: Dict[str, Any] = {
                        "jsonrpc": "2.0",
                        "id": number,
                        "method": "tools/call",
                        "params": {"name": tool, "arguments": {}},
                    }
                    response = await api.post(MCP_PATH, headers=headers, json=message)
                    self.assertEqual(response.status_code, 200, (tool, response.text))
                    result = response.json()["result"]
                    self.assertFalse(result["isError"], (tool, result))
                    answers[f"{estate} tool {tool}"] = (
                        200,
                        json.loads(result["content"][0]["text"]),
                    )
        return answers

    def test_the_routes_and_the_endpoint_answer_each_reader_as_the_views_do(self) -> None:
        inside, outside = self.http_answers(True), self.http_answers(False)
        self.assertEqual(sorted(inside), sorted(outside))
        self.assertEqual(MINTED.findall(repr(outside)), [])
        # The oldest envelope waits for its masked form (as_after_the_upgrade).
        # It is not a masked reader's yet: its record, its content and its
        # verification say so with one problem, and the list leaves it out.
        oldest = f"/api/v1/evidence/{envelope_id(0)}"
        waiting = {
            f"pipeline GET {oldest}",
            f"pipeline GET {oldest}/content",
            f"pipeline POST {oldest}/verifications",
        }
        self.assertLess(waiting, set(inside))
        for name in inside:
            with self.subTest(answered=name):
                self.assertEqual(inside[name][0], 200, inside[name])
                self.assertIsNotNone(inside[name][1])
                if name in waiting:
                    self.assertEqual(outside[name], (404, not_available(envelope_id(0))))
                    continue
                self.assertEqual(outside[name][0], 200, outside[name])
                self.assertIsNotNone(outside[name][1])
        rotations = {envelope_id(number) for number in range(STALE_ENVELOPES)}
        for reads, answers in ((True, inside), (False, outside)):
            listed = answers[f"pipeline GET {EVIDENCE_LIST}"][1]["data"]
            with self.subTest(list_read_by_member=reads):
                self.assertEqual(
                    rotations - {record["id"] for record in listed},
                    set() if reads else {envelope_id(0)},
                )
                # Every record listed has the digest the contract requires.
                for record in listed:
                    self.assertRegex(record["sha256"], r"^[0-9a-f]{64}$")
            # No verification reads as a digest that failed: an envelope that
            # waits is not one that was tampered with.
            verified = [
                answer["data"]["digest_valid"]
                for name, (status, answer) in answers.items()
                if name.endswith("/verifications") and status == 200
            ]
            self.assertEqual(verified, [True] * (STALE_ENVELOPES if reads else STALE_ENVELOPES - 1))
        with_ids = [name for name, answer in inside.items() if MINTED.search(repr(answer))]
        # Every collection and tool over the seeded views, the findings of the
        # pipeline by both ways, and every envelope's content.
        self.assertGreaterEqual(len(with_ids), 2 * len(HTTP_COLLECTIONS) + STALE_ENVELOPES)
        for name in with_ids:
            if name in waiting:
                continue
            served = repr(outside[name])
            for minted in set(MINTED.findall(repr(inside[name]))):
                with self.subTest(answer=name, minted=minted):
                    self.assertIn(self.shown(minted), served)
        dataset = self.dataset()
        for way in (
            "pipeline GET /api/v1/data-quality-exceptions?limit=100",
            "pipeline tool list_data_quality_exceptions",
        ):
            for reads, summaries, answers in (
                (True, SUMMARIES, inside),
                (False, MASKED_SUMMARIES, outside),
            ):
                answer = answers[way][1]
                rows = answer["data"] if "data" in answer else answer["items"]
                by_code = {row["anomaly_code"]: row for row in rows}
                for code, summary in summaries.items():
                    with self.subTest(way=way, member=reads, code=code):
                        self.assertEqual(
                            by_code[code]["issue_summary"], summary.format(dataset=dataset)
                        )
                subject = by_code[RESTRICTED_TO_EXTERNAL]
                self.assertEqual(
                    (subject["subject_id"], subject["subject_name"]),
                    (dataset, DATASET)
                    if reads
                    else (self.shown(dataset), self.pseudonyms.name(DATASET)),
                )
                self.assertEqual(
                    by_code[PHANTOM_CI]["subject_id"],
                    PHANTOM_RESOURCE if reads else self.shown(PHANTOM_RESOURCE),
                )
                # The sentence prepared for a masked reader is no field of its own.
                self.assertNotIn("masked_issue_summary", subject)
        # An envelope's record and its content agree for each reader: the
        # digest served is of the content served.
        newest = f"pipeline GET /api/v1/evidence/{envelope_id(STALE_ENVELOPES - 1)}"
        real_ids = [row["app_enterprise_entity_id"] for row in self.rotation["rotations"]]
        digests: List[str] = []
        for reads, answers in ((True, inside), (False, outside)):
            record, content = answers[newest][1], answers[f"{newest}/content"][1]
            record = record.get("data", record)
            with self.subTest(envelope_read_by_member=reads):
                verify_envelope(content, expected_category=ROTATION_CATEGORY)
                self.assertEqual(content["sha256"], record["sha256"])
                self.assertEqual(
                    [r["app_enterprise_entity_id"] for r in content["content"]["rotations"]],
                    real_ids if reads else [self.shown(real) for real in real_ids],
                )
            digests.append(str(record["sha256"]))
        self.assertNotEqual(digests[0], digests[1])

    # --- An envelope masked before the ID was an identifier ---------------------

    def test_an_envelope_with_no_masked_form_is_not_served_outside_the_group(self) -> None:
        self.addCleanup(self.as_after_the_upgrade)
        table = quoted(READ_SCHEMA, TABLE_EVIDENCE)
        report = drift()

        def add(number: int, text: Optional[str] = None, category: str = DRIFT_CATEGORY) -> str:
            created = datetime(int(LATER_ENVELOPES), 1, 1 + number, tzinfo=timezone.utc)
            content = report if category == DRIFT_CATEGORY else readiness()
            envelope = build_envelope(category, "sync", content, created)
            self.warehouse.add_row(
                table,
                {
                    "evidence_id": later_id(number),
                    "category": category,
                    "source": "sync",
                    "created_at": created,
                    "sha256": envelope["sha256"],
                    "signed": False,
                    "content": text or json.dumps(envelope),
                    "published_at": created,
                },
            )
            return later_id(number)

        def latest(member: bool) -> Tuple[Any, Any]:
            """When the newest drift report a reader is served was made, by the
            data source and by the tool that reads it."""
            self.warehouse.read_as(member)
            read = asyncio.run(self.data_of(member, seeded=False).latest_evidence(DRIFT_CATEGORY))
            tool = self.tools_of(member, seeded=False).list_drift_findings
            cited = cast(Dict[str, Any], self.called(tool, DriftSearch(), member)["evidence"] or {})
            return (read or {}).get("createdAt"), cited.get("created_at")

        def ready(member: bool) -> Any:
            """The readiness result a reader is served, by the envelope it is of."""
            self.fresh_sources()
            self.warehouse.read_as(member)
            found = asyncio.run(self.data_of(member, seeded=False).ardoq_readiness())
            return (found or {}).get("evidence_id")

        def answered(answers: Dict[str, Any], name: str) -> Tuple[Any, Any, Any]:
            record = f"/api/v1/evidence/{name}"
            return (
                answers[f"pipeline GET {record}"],
                answers[f"pipeline GET {record}/content"],
                answers[f"pipeline POST {record}/verifications"],
            )

        def listed(answers: Dict[str, Any]) -> Set[str]:
            records = answers[f"pipeline GET {EVIDENCE_LIST}"][1]["data"]
            return {record["id"] for record in records} & set(self.envelopes)

        def read_by(member: bool) -> Dict[str, Any]:
            self.fresh_sources()
            return self.http_answers(member)

        def served(answers: Dict[str, Any], name: str) -> None:
            record, content, verified = answered(answers, name)
            self.assertEqual((record[0], content[0], verified[0]), (200, 200, 200))
            verify_envelope(content[1], expected_category=DRIFT_CATEGORY)
            self.assertEqual(content[1]["sha256"], record[1]["data"]["sha256"])
            self.assertIs(verified[1]["data"]["digest_valid"], True)

        # Three arrive with the rules they were masked under gone: one whose
        # text is JSON and no envelope, and two reports. A publication that
        # may make one masked form makes the newest report's.
        unreadable, older, newer = add(0, json.dumps(NO_ENVELOPE)), add(1), add(2)
        made = {
            name: f"{LATER_ENVELOPES}-01-0{day}T00:00:00+00:00"
            for day, name in ((2, older), (3, newer))
        }
        self.envelopes = [unreadable, older, newer]
        self.publish(self.publisher, most=1)
        inside, outside = read_by(True), read_by(False)
        self.assertEqual(MINTED.findall(repr(outside)), [])
        # A member reads all three as they are stored: the one that is no
        # envelope fails its verification, which is what is wrong with it.
        self.assertEqual(listed(inside), {unreadable, older, newer})
        for name in (older, newer):
            served(inside, name)
            self.assertEqual(answered(inside, name)[1][1]["content"], report)
        record, content, verified = answered(inside, unreadable)
        self.assertEqual((record[0], content, verified[0]), (200, (200, NO_ENVELOPE), 200))
        self.assertIs(verified[1]["data"]["digest_valid"], False)
        self.assertEqual(latest(True), (made[newer], made[newer]))
        # A masked reader is served the one that has its masked form. Each of
        # the others is not that reader's yet: its record, its content and its
        # verification say so, alike, and the list leaves it out.
        self.assertEqual(listed(outside), {newer})
        served(outside, newer)
        self.assertNotEqual(answered(outside, newer)[0], answered(inside, newer)[0])
        for name in (older, unreadable):
            self.assertEqual(answered(outside, name), ((404, not_available(name)),) * 3)
        self.assertEqual(latest(False), (made[newer], made[newer]))
        # The next publication makes the form of every envelope it can read,
        # and marks the one it cannot: that one stays unavailable, and says why.
        self.publish(self.publisher, most=read_model.MASKED_EVIDENCE_BACKFILL)
        outside = read_by(False)
        self.assertEqual(listed(outside), {older, newer})
        served(outside, older)
        served(outside, newer)
        unmaskable = (404, not_available(unreadable, waits=False))
        self.assertEqual(answered(outside, unreadable), (unmaskable,) * 3)
        self.assertEqual(MINTED.findall(repr(outside)), [])
        # The newest of a category is the newest a reader is served. A member
        # is served the text that is no envelope, and so no report; a masked
        # reader is not served it at all, and reads the report before it.
        newest = add(3, json.dumps(NO_ENVELOPE))
        self.envelopes = [newest]
        self.publish(self.publisher, most=read_model.MASKED_EVIDENCE_BACKFILL)
        outside = read_by(False)
        self.assertEqual(listed(outside), set())
        self.assertEqual(
            answered(outside, newest), ((404, not_available(newest, waits=False)),) * 3
        )
        self.assertEqual(latest(False), (made[newer], made[newer]))
        self.assertEqual(latest(True), (None, None))
        # The readiness result is read by a statement of its own, and alike:
        # a masked reader is served the result before the one it cannot have.
        self.assertEqual((ready(True), ready(False)), (None, None))
        result = add(4, category=READINESS_CATEGORY)
        broken = add(5, json.dumps(NO_ENVELOPE), READINESS_CATEGORY)
        self.envelopes = [result, broken]
        self.publish(self.publisher, most=read_model.MASKED_EVIDENCE_BACKFILL)
        self.assertEqual((ready(True), ready(False)), (broken, result))

    def test_an_envelope_masked_under_earlier_rules_is_masked_again_by_itself(self) -> None:
        self.addCleanup(self.as_after_the_upgrade)
        view = quoted(READ_SCHEMA, VIEW_EVIDENCE)
        real_ids = [row["app_enterprise_entity_id"] for row in self.rotation["rotations"]]
        self.assertTrue(real_ids)
        # One publication since the upgrade (setUpClass), then another here.
        for waiting in (1, 0):
            outside = sorted(self.records(view, member=False), key=lambda r: r["evidence_id"])
            self.assertEqual(len(outside), STALE_ENVELOPES)
            self.assertEqual(MINTED.findall(repr(outside)), [])
            unserved = [row for row in outside if row["content"] is None]
            # The oldest waits its turn, and is served no form at all meanwhile.
            self.assertEqual([row["evidence_id"] for row in unserved], [envelope_id(0)][:waiting])
            for row in unserved:
                self.assertIsNone(row["sha256"])
            for row in outside[waiting:]:
                with self.subTest(envelope=row["evidence_id"], waiting=waiting):
                    envelope = json.loads(row["content"])
                    verify_envelope(envelope, expected_category=ROTATION_CATEGORY)
                    self.assertEqual(envelope["sha256"], row["sha256"])
                    self.assertEqual(
                        [r["app_enterprise_entity_id"] for r in envelope["content"]["rotations"]],
                        [self.shown(real) for real in real_ids],
                    )
            typed = self.column(
                quoted(READ_SCHEMA, EVIDENCE_ROTATIONS), "app_enterprise_entity_id", member=False
            )
            self.assertEqual(
                sorted(typed), sorted(self.shown(real) for real in real_ids * STALE_ENVELOPES)
            )
            # A member of the group reads each envelope as its writer wrote it.
            for row in self.records(view, member=True):
                envelope = json.loads(row["content"])
                verify_envelope(envelope, expected_category=ROTATION_CATEGORY)
                self.assertEqual(envelope["sha256"], row["sha256"])
                self.assertEqual(envelope["content"], self.rotation)
            self.publish(self.publisher)
        table = quoted(READ_SCHEMA, TABLE_EVIDENCE)
        first = {row["masked_rules"] for row in self.records(table, member=True)}
        self.assertEqual(len(first), 1)
        self.assertNotIn(EARLIER_RULES, first)
        self.assertNotIn(None, first)
        # The rules change again, as with a key newly classified. The view is
        # rebuilt before anything is published, and from then on serves none of
        # the forms made under the rules it had: no envelope is served as it was.
        with patch.object(documents, "MASKED_FORM_VERSION", "another"):
            later = ReadModelPublisher(
                cast(SqlWarehouseClient, self.warehouse),
                cast(Any, NoNewEvidence(self.warehouse.volume)),
                f"{CATALOG}.{READ_SCHEMA}",
                masking=MASKING,
                pseudonymizer=self.pseudonyms,
            )
            later._ensure_objects()  # pyright: ignore[reportPrivateUsage]
            for row in self.records(view, member=False):
                self.assertIsNone(row["content"])
                self.assertIsNone(row["sha256"])
            held = sorted(
                (row["created_at"], len(row["content"])) for row in self.records(table, member=True)
            )
            three = sum(size for _, size in held[-4:-1])
            # The newest whatever its size, then the newest that fit what a
            # publication may hold, then as many as it may make, then the rest:
            # a publication as it is bounded in production makes them all.
            bounded: Tuple[Tuple[int, Dict[str, int]], ...] = (
                (1, {"characters": 1}),
                (4, {"characters": three}),
                (14, {"most": 10}),
                (STALE_ENVELOPES, {"most": read_model.MASKED_EVIDENCE_BACKFILL}),
            )
            for made, bounds in bounded:
                self.publish(later, **bounds)
                outside = self.records(view, member=False)
                served = sorted(row["evidence_id"] for row in outside if row["content"] is not None)
                self.assertEqual(
                    served, [envelope_id(n) for n in range(STALE_ENVELOPES - made, STALE_ENVELOPES)]
                )
                self.assertEqual(MINTED.findall(repr(outside)), [])
        second = {row["masked_rules"] for row in self.records(table, member=True)}
        self.assertEqual(len(second), 1)
        self.assertNotEqual(second, first)

    # --- Joins, filters and groups inside a masked deployment -------------------

    def test_a_join_on_the_id_answers_the_same_rows_inside_and_outside(self) -> None:
        join = (
            "SELECT count(*), count(DISTINCT b.`{right}`) FROM IDENTIFIER(:a) a "  # noqa: S608
            "JOIN IDENTIFIER(:b) b ON a.`{left}` = b.`{right}`"
        )
        pairs = [
            (ENTITIES, left, view, right)
            for left in ENTITY_ID_COLUMNS[ENTITIES]
            for view, columns in ENTITY_ID_COLUMNS.items()
            for right in columns
        ]
        pairs += [
            (RELATIONSHIPS, "source_enterprise_entity_id", EXPOSURES, "enterprise_entity_id"),
            (
                FINOPS,
                "original_enterprise_entity_id",
                RELATIONSHIPS,
                "original_source_enterprise_entity_id",
            ),
            (PLACEMENTS, "workload_enterprise_entity_id", EXCEPTIONS, "enterprise_entity_id"),
            (ROTATIONS, "app_enterprise_entity_id", COMPLIANCE, "enterprise_entity_id"),
        ]
        matched = 0
        for one, left, other, right in pairs:
            relations = {"a": f"{CATALOG}.{SEEDED}.{one}", "b": f"{CATALOG}.{SEEDED}.{other}"}
            statement = join.format(left=left, right=right)
            real = self.counted(statement, relations, member=True)
            served = self.counted(statement, relations, member=False)
            with self.subTest(left=f"{one}.{left}", right=f"{other}.{right}"):
                self.assertEqual(served, real)
                self.assertGreater(int(real[0][0]), 0)
            matched += int(real[0][0])
        self.assertGreater(matched, 100)

    def test_the_pipeline_s_relationships_join_its_entities_outside_the_group(self) -> None:
        statement = (
            "SELECT count(*) FROM IDENTIFIER(:a) a JOIN IDENTIFIER(:b) b "
            "ON a.`enterprise_entity_id` = b.`source_enterprise_entity_id` "
            "JOIN IDENTIFIER(:a) c ON c.`enterprise_entity_id` = b.`target_enterprise_entity_id`"
        )
        relations = {
            "a": f"{CATALOG}.{SCHEMAS.gold}.{ENTITIES}",
            "b": f"{CATALOG}.{SCHEMAS.gold}.{RELATIONSHIPS}",
        }
        real = self.counted(statement, relations, member=True)
        self.assertEqual(self.counted(statement, relations, member=False), real)
        self.assertGreater(int(real[0][0]), 0)

    def test_a_group_and_a_filter_on_the_id_keep_their_rows(self) -> None:
        relations = {"a": f"{CATALOG}.{SEEDED}.{RELATIONSHIPS}"}
        grouped = (
            "SELECT count(*) FROM (SELECT `source_enterprise_entity_id`, count(*) "
            "FROM IDENTIFIER(:a) GROUP BY `source_enterprise_entity_id`)"
        )
        self.assertEqual(
            self.counted(grouped, relations, member=False),
            self.counted(grouped, relations, member=True),
        )
        # One row per entity: the row whose ID is the ID it is now.
        own = (
            "SELECT count(*) FROM IDENTIFIER(:a) "
            "WHERE `enterprise_entity_id` = `current_enterprise_entity_id`"
        )
        entities = {"a": f"{CATALOG}.{SEEDED}.{ENTITIES}"}
        for member in (True, False):
            with self.subTest(member=member):
                self.assertEqual(self.counted(own, entities, member), [[str(len(OWN))]])

    # --- The MCP tools, round trip ----------------------------------------------

    def test_a_search_answers_ids_a_lookup_takes(self) -> None:
        found = self.called(
            self.tools_of(False).search_canonical_entities, EntitySearch(), member=False
        )
        ids = [item["id"] for item in found["items"]]
        self.assertEqual(sorted(ids), sorted(self.shown(one) for one in OWN))
        for real in OWN:
            inside = self.called(
                self.tools_of(True).get_canonical_entity, EntityLookup(entity_id=real), member=True
            )
            outside = self.called(
                self.tools_of(False).get_canonical_entity,
                EntityLookup(entity_id=self.shown(real)),
                member=False,
            )
            with self.subTest(entity=real):
                self.assertEqual(outside["entity"]["id"], self.shown(real))
                self.assertEqual(outside["entity"]["surviving_enterprise_id"], self.shown(real))
                self.assert_same_facts(outside, inside)
                self.assertEqual(MINTED.findall(repr(outside)), [])

    def assert_same_facts(self, outside: Dict[str, Any], inside: Dict[str, Any]) -> None:
        read = 0
        for part, names in (
            ("downstream", ("source_enterprise_entity_id", "target_enterprise_entity_id")),
            ("upstream", ("source_enterprise_entity_id", "target_enterprise_entity_id")),
            ("allocated_costs", ("enterprise_entity_id",)),
            ("exposures", ("enterprise_entity_id",)),
        ):
            real, served = inside[part]["items"], outside[part]["items"]
            self.assertEqual(len(served), len(real), part)
            for name in names:
                self.assertEqual(
                    sorted(item[name] for item in served),
                    sorted(self.shown(item[name]) for item in real),
                    part,
                )
            read += len(real)
        # Each seeded entity is a source, a target, and holds a cost and an exposure.
        self.assertGreaterEqual(read, 4)

    def test_a_retired_id_is_read_as_the_entity_that_survived_it(self) -> None:
        inside = self.called(
            self.tools_of(True).get_canonical_entity, EntityLookup(entity_id=RETIRED), member=True
        )
        outside = self.called(
            self.tools_of(False).get_canonical_entity,
            EntityLookup(entity_id=self.shown(RETIRED)),
            member=False,
        )
        self.assertEqual(inside["entity"]["surviving_enterprise_id"], SURVIVOR)
        self.assertEqual(outside["entity"]["id"], self.shown(RETIRED))
        self.assertEqual(outside["entity"]["surviving_enterprise_id"], self.shown(SURVIVOR))
        self.assert_same_facts(outside, inside)

    def test_a_production_id_finds_nothing_outside_the_group(self) -> None:
        self.warehouse.read_as(False)
        with self.assertRaises(ToolError):
            asyncio.run(
                self.tools_of(False).get_canonical_entity(EntityLookup(entity_id=SURVIVOR), CALLER)
            )
        # And a pseudonym finds nothing inside it: each reader uses the ID it is served.
        self.warehouse.read_as(True)
        with self.assertRaises(ToolError):
            asyncio.run(
                self.tools_of(True).get_canonical_entity(
                    EntityLookup(entity_id=self.shown(SURVIVOR)), CALLER
                )
            )

    def test_every_other_tool_that_answers_an_entity_answers_its_pseudonym(self) -> None:
        tools: Sequence[Tuple[str, Any, str]] = (
            ("list_data_quality_exceptions", ExceptionSearch(), "enterprise_entity_id"),
            ("list_app_site_rotations", RotationSearch(), "enterprise_entity_id"),
            ("get_app_site_rotation_compliance", RotationCompliance(), "enterprise_entity_id"),
        )
        for tool, arguments, name in tools:
            inside = self.called(getattr(self.tools_of(True), tool), arguments, member=True)[
                "items"
            ]
            outside = self.called(getattr(self.tools_of(False), tool), arguments, member=False)[
                "items"
            ]
            with self.subTest(tool=tool):
                self.assertEqual(len(inside), len(OWN))
                self.assertEqual(
                    sorted(item[name] for item in outside),
                    sorted(self.shown(item[name]) for item in inside),
                )
                self.assertEqual(MINTED.findall(repr(outside)), [])
        # The review queue reads the same view by its anomaly codes; the seeded
        # rows hold none of them, and the read is made as each reader.
        for member in (True, False):
            queue = self.called(
                self.tools_of(member).list_identity_review_queue, IdentityReview(), member
            )
            self.assertEqual(queue["items"], [])

    def test_a_refused_read_of_a_view_s_columns_fails_no_answer(self) -> None:
        # The API asks the information schema which columns the findings view
        # has (ADR 0070). An identity it is closed to is refused the statement;
        # the route and the two tools over the view then answer what they
        # answer when it is open, and the statement is sent once for each
        # data source, not with each request.
        exceptions = "GET /api/v1/data-quality-exceptions?limit=100"
        listed = "tool list_data_quality_exceptions"

        def findings(answered: Dict[str, Any]) -> List[Any]:
            """The findings the route and the tool answered, for each estate."""
            found: List[Any] = []
            for estate in ESTATES:
                status, page = answered[f"{estate} {exceptions}"]
                self.assertEqual(status, 200)
                found.extend((page["data"], answered[f"{estate} {listed}"][1]["items"]))
            return found

        def answers() -> List[Any]:
            self.fresh_sources()
            first, second = findings(self.http_answers(True)), findings(self.http_answers(True))
            self.assertEqual(first, second)
            for seeded in (True, False):
                queue = self.tools_of(True, seeded).list_identity_review_queue
                first.append(self.called(queue, IdentityReview(), True)["items"])
            return first

        open_to_it = answers()
        for found in open_to_it[:4]:
            self.assertTrue(found)
        self.assertIn("subject_id", repr(open_to_it[0]))
        run = self.warehouse.execute
        refused: List[Mapping[str, str]] = []
        told = "SQL statement ended FAILED (INSUFFICIENT_PERMISSIONS).\n" + "x" * 400

        def closed(statement: str, parameters: Any = None) -> Any:
            if statement == COLUMNS_READ:
                refused.append(dict(parameters))
                raise StatementRefusedError(told)
            return run(statement, parameters)

        logger = f"{unity_catalog_data.__name__}.UnityCatalogData"
        with (
            patch.object(self.warehouse, "execute", closed),
            self.assertLogs(logger, level="WARNING") as said,
        ):
            self.assertEqual(answers(), open_to_it)
        # Four requests of the route, four calls of one tool and one of the
        # other for each estate, and one statement for each.
        self.assertEqual(
            sorted(asked["schema"] for asked in refused), sorted((SEEDED, SCHEMAS.gold))
        )
        self.assertEqual(len(said.records), 2)
        for line in said.records:
            self.assertNotIn(told, line.getMessage())
            self.assertNotIn("\n", line.getMessage())

    # --- The API's readers, round trip ------------------------------------------

    def test_the_api_serves_the_pseudonym_and_filters_by_it(self) -> None:
        readers: Sequence[Tuple[str, Callable[[UnityCatalogData], Repository]]] = (
            ("data-quality-exceptions", UnityCatalogData.data_quality_exceptions),
            ("site-rotations", UnityCatalogData.site_rotations),
            ("site-rotation-compliance", UnityCatalogData.site_rotation_compliance),
        )
        for name, read in readers:
            member_rows, rows = read(self.data_of(True)), read(self.data_of(False))
            inside = self.fetched(member_rows, True)
            outside = self.fetched(rows, False)
            with self.subTest(endpoint=name):
                self.assertEqual(len(inside), len(OWN))
                self.assertEqual(
                    sorted(record["enterprise_entity_id"] for record in outside),
                    sorted(self.shown(record["enterprise_entity_id"]) for record in inside),
                )
                self.assertEqual(MINTED.findall(repr(outside)), [])
            for real in OWN:
                by_real = Filter("enterprise_entity_id", Op.EQ, real)
                by_shown = Filter("enterprise_entity_id", Op.EQ, self.shown(real))
                with self.subTest(endpoint=name, entity=real):
                    found = self.fetched(rows, False, by_shown)
                    self.assertEqual(len(found), len(self.fetched(member_rows, True, by_real)))
                    self.assertEqual(len(found), 1)
                    self.assertEqual(self.fetched(rows, False, by_real), [])

    # --- Nothing is addressed by the ID -----------------------------------------

    def test_no_request_of_the_contract_addresses_an_entity_by_its_id(self) -> None:
        contract = yaml.safe_load((ROOT / "docs" / "api" / "openapi.yaml").read_text("utf-8"))

        def resolved(value: Any, seen: Tuple[str, ...] = ()) -> Any:
            if isinstance(value, dict):
                document = cast(Dict[str, Any], value)
                reference = document.get("$ref")
                if isinstance(reference, str):
                    if reference in seen:
                        return {}
                    target: Any = contract
                    for part in reference.lstrip("#/").split("/"):
                        target = target[part]
                    return resolved(target, (*seen, reference))
                return {key: resolved(item, seen) for key, item in document.items()}
            if is_json_array(value):
                return [resolved(item, seen) for item in value]
            return value

        def names(value: Any) -> Set[str]:
            found: Set[str] = set()
            if isinstance(value, dict):
                for key, item in cast(Dict[str, Any], value).items():
                    if key not in ("description", "example", "examples"):
                        found |= {str(key)} | names(item)
            elif is_json_array(value):
                for item in value:
                    found |= names(item)
            elif isinstance(value, str):
                found.add(value)
            return found

        writes = 0
        filtered: Set[str] = set()
        paths = cast(Dict[str, Dict[str, Any]], contract["paths"])
        for path, item in paths.items():
            self.assertNotIn("entity", path.lower())
            for method, held_under in item.items():
                if not isinstance(held_under, dict) or method == "parameters":
                    continue
                operation = cast(Dict[str, Any], held_under)
                parameters = resolved(
                    [*item.get("parameters", []), *operation.get("parameters", [])]
                )
                for parameter in parameters:
                    if "entity" in str(parameter["name"]).lower():
                        # A filter of a read, in the query: it matches the served ID.
                        self.assertEqual((method, parameter["in"]), ("get", "query"), path)
                        filtered.add(path)
                if method == "get":
                    continue
                writes += 1
                body = names(resolved(operation.get("requestBody", {})))
                with self.subTest(path=path, method=method):
                    self.assertEqual({name for name in body if "entity" in name.lower()}, set())
        self.assertGreater(writes, 5)
        self.assertEqual(
            filtered,
            {
                "/api/v1/data-quality-exceptions",
                "/api/v1/site-rotations",
                "/api/v1/site-rotation-compliance",
            },
        )

    def test_only_the_readers_name_the_id_on_the_api_s_side(self) -> None:
        package = ROOT / "src" / "ardoq_sync"
        naming = {
            module.relative_to(package).as_posix()
            for folder in ("api", "mcp")
            for module in (package / folder).rglob("*.py")
            if re.search(r"enterprise_(entity_)?id", module.read_text("utf-8"))
        }
        self.assertEqual(naming, READERS_OF_THE_ID)


if __name__ == "__main__":
    unittest.main()
