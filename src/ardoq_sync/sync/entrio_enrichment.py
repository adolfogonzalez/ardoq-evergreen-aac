"""Cleaner names and vendor data for the ServiceNow records, from Entrio and an
operator's overrides (ADR 0059).

One object a run uses three times. At the start it loads what the last run
learned and the override file. While the ServiceNow tree is built it stamps
each application, product and discovered software title with its names, and
each product with the dates Entrio holds for its version, before the tree is
copied to Bronze, so Databricks holds what Ardoq shows; with the vendor profile
on it then adds a vendor beside the records it supplies, for Ardoq alone. At
the end it reads the portfolio Gold holds, writes it to a file when asked,
reads Entrio's answers when asked, and keeps them for the next run. A tree's
root is renamed only from the names already held: none is sent to be cleansed.
Nothing
here fails a run: what cannot be read is logged and the records say
``Not reported``.

The portfolio view is named here: the sync never imports the canonical model.
"""

import dataclasses
import datetime as dt
import logging
import threading
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.connectors.servicenow import DEPTH_GROUP, DEPTH_RECORD, GROUP_TYPE, ROOT_ID
from ardoq_sync.connectors.servicenow_names import (
    WRITTEN_PREFIX,
    WRITTEN_TABLE,
    load_name_fields,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.entrio import history, lifecycle
from ardoq_sync.entrio import vendor_profile as profiles
from ardoq_sync.entrio.answers import (
    AGREE,
    CANDIDATES,
    DIFFER,
    ENTRIO_ID,
    MATCHED,
    NORMALISED_PRODUCT,
    NORMALISED_VENDOR,
    TIME_FORMAT,
    VENDOR_COMPARISON,
    Answer,
    AnswerBook,
    answer_from_row,
    keys_without_id,
    resolve,
    stalest_first,
    with_entrio_ids,
)
from ardoq_sync.entrio.client import (
    MAX_ALERT_WINDOW_DAYS,
    MAX_FILTER_VALUES,
    MAX_RESPONSE_BYTES,
    AnswerTooLarge,
    EntrioApiClient,
)
from ardoq_sync.entrio.names import (
    KIND_APPLICATION,
    KIND_DISCOVERY,
    KIND_PRODUCT,
    KIND_VENDOR,
    NAME_KIND,
    RECORD_KINDS,
    SAM_PUBLISHER,
    SOURCE_PRODUCT,
    SOURCE_VENDOR,
    SOURCE_VERSION,
    clean,
    fold,
    name_key,
)
from ardoq_sync.entrio.overrides import Override, load_overrides
from ardoq_sync.entrio.portfolio import (
    EXPORT_FOLDER,
    MAX_PORTFOLIO_ROWS,
    PortfolioRow,
    PortfolioTooLarge,
    build_export,
    rows_from_view,
    sent_rows,
)
from ardoq_sync.entrio.settings import (
    ANSWERS_API,
    MODE_APPLY,
    TRANSPORT_FILE,
    EntrioEnrichmentSettings,
)
from ardoq_sync.entrio_attributes import (
    NAME_CORRECTION,
    NAME_CORRECTION_REASON,
    NAME_CORRECTION_RUNS,
    VENDOR_APPLICATIONS,
    VENDOR_DISCOVERED,
    VENDOR_PRODUCTS,
    VENDOR_TYPE,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation
from ardoq_sync.sync.name_corrections import (
    CORRECTED,
    CORRECTION_NONE,
    CORRECTION_PENDING,
    WAITING,
    Correction,
    NameCorrectionWriter,
    Verdict,
    carry_out,
    due,
    remembered_rows,
    settled,
    unsendable,
    values_digest,
    verdicts,
)
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.feature_flags import FeatureFlags
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_CLEANSING,
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_ENTRIO_VENDOR_PROFILE,
    FF_FEATURE_SERVICENOW_NAME_WRITE_BACK,
)
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import PostRetry, create_session_with_retries, sanitize_for_log

VIEW_PORTFOLIO = "vw_entrio_portfolio"
PORTFOLIO_COLUMNS = (
    "name_kind",
    "vendor_name",
    "product_name",
    "version",
    "sourcing",
    "record_kinds",
)
PORTFOLIO_READ = (
    f"SELECT {', '.join(PORTFOLIO_COLUMNS)} "  # noqa: S608
    f"FROM IDENTIFIER(:view) ORDER BY {', '.join(PORTFOLIO_COLUMNS)} "
    f"LIMIT {MAX_PORTFOLIO_ROWS + 1}"
)
ANSWERS_STREAM = "entrio_name_answers"
HISTORY_STREAM = "entrio_name_answer_history"
PROFILES_STREAM = "entrio_vendor_profiles"
SOLUTIONS_STREAM = "entrio_solution_profiles"
VERSIONS_STREAM = "entrio_version_lifecycles"
CORRECTIONS_STREAM = "servicenow_name_corrections"
CORRECTION_AGES_STREAM = "servicenow_name_correction_ages"
# What ServiceNow was sent for each record and what it answered: the memory
# that keeps a correction from being sent twice. Apart from the plan, which a
# run rewrites whole.
SENT_STREAM = "servicenow_name_corrections_sent"


# The depth of the node a source tree hangs from.
ROOT_DEPTH = 0
VENDOR_GROUP_ID = "servicenow-group-vendor"
VENDOR_NODE_PREFIX = "servicenow-vendor-"

# Most Entrio IDs asked for, names asked about again when Entrio's whole answer
# is too large to read, and alert days read back in a run.
MAX_IDS_PER_RUN = 2_000
MAX_NAMES_ASKED_PER_RUN = 2_000
ALERT_DAYS = 30
# The most runs a correction is counted as pending for.
MAX_PENDING_RUNS = 9_999
# When a vendor's profile was last read from Entrio. Kept with it, never stamped.
READ_AT = "read_at"
_COUNTED = {
    KIND_APPLICATION: VENDOR_APPLICATIONS,
    KIND_PRODUCT: VENDOR_PRODUCTS,
    KIND_DISCOVERY: VENDOR_DISCOVERED,
}


class _Kept(NamedTuple):
    """What the last run kept, as a run reads it."""

    answers: Mapping[str, Answer] = {}
    profiles: Mapping[str, Dict[str, str]] = {}
    solutions: Mapping[str, List[Dict[str, str]]] = {}
    lifecycles: lifecycle.Lifecycles = {}
    pending_runs: Mapping[str, int] = {}
    sent: Mapping[Tuple[str, str], Verdict] = {}


class _Judged(NamedTuple):
    """What stamping the ServiceNow tree found, for the end of the run."""

    corrections: Sequence[Correction]
    # The runs each record's correction has been pending for.
    pending_runs: Mapping[str, int]
    # Every record read from a table whose dedicated fields were read.
    records: Set[Tuple[str, str]]


class EntrioEnrichment:
    """The run's names, vendors, dates and corrections."""

    def __init__(
        self,
        settings: EngineSettings,
        store: Any,
        warehouse: Callable[[], SqlWarehouseClient],
        client: Callable[[], EntrioApiClient],
        vendors: bool = False,
        write_back: bool = False,
        clock: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc),
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.EntrioEnrichment")
        self._audit = AuditLogger("EntrioEnrichment")
        self._options: EntrioEnrichmentSettings = settings.entrio_enrichment
        catalog = settings.unity_catalog_catalog
        self._view = (
            Relation(catalog, settings.canonical_schemas.gold, VIEW_PORTFOLIO) if catalog else None
        )
        self._store = store
        self._warehouse = warehouse
        self._client = client
        self._vendors = vendors
        self._write_back = write_back
        self._clock = clock
        # The run's own time: the start its run ID states, so that two runs over
        # the same store and records stamp the same whenever they are made.
        self._run_at: Optional[dt.datetime] = None
        # The dedicated field each corrected value goes to; none without the
        # write-back, when no correction is planned.
        self._columns: Mapping[str, str] = load_name_fields().dedicated if write_back else {}
        self._lock = threading.Lock()
        # Read at start-up, so a file that is wrong stops the run before it reads.
        self._overrides: Mapping[str, Override] = (
            load_overrides(self._options.overrides_path) if self._options.overrides_path else {}
        )
        self._kept = _Kept()
        # None until the ServiceNow tree is stamped.
        self._judged: Optional[_Judged] = None

    # --- the start of a run ------------------------------------------------

    def _rows(self, stream: str) -> List[Dict[str, Any]]:
        return [row for row in self._store.stream_catalog(stream) if is_json_object(row)]

    def _now(self) -> dt.datetime:
        return self._run_at or self._clock()

    def start_run(self, started: Optional[dt.datetime] = None) -> None:
        """Loads what the last run kept. A store that cannot be read leaves the
        run with the overrides alone. ``started`` is the run's own start, which
        an answer's age is judged by; without one the clock is read."""
        self._run_at = started or self._clock()
        try:
            answers: Dict[str, Answer] = {}
            for row in self._rows(ANSWERS_STREAM):
                held = answer_from_row(row)
                if held is not None:
                    answers[held.key] = held
            vendor_profiles: Dict[str, Dict[str, str]] = {}
            for row in self._rows(PROFILES_STREAM):
                entrio_id = clean(row.get("entrio_id"))
                if entrio_id:
                    vendor_profiles[entrio_id] = {
                        str(key): clean(value) for key, value in row.items() if clean(value)
                    }
            solutions: Dict[str, List[Dict[str, str]]] = {}
            for row in self._rows(SOLUTIONS_STREAM):
                entrio_id = clean(row.get("entrio_id"))
                if entrio_id and len(solutions.get(entrio_id, ())) < profiles.MAX_SOLUTIONS:
                    solutions.setdefault(entrio_id, []).append(
                        {str(key): clean(value) for key, value in row.items() if clean(value)}
                    )
            pending: Dict[str, int] = {}
            for row in self._rows(CORRECTION_AGES_STREAM):
                record, runs = clean(row.get("record")), row.get("runs")
                if record and isinstance(runs, int) and not isinstance(runs, bool) and runs > 0:
                    pending[record] = min(runs, MAX_PENDING_RUNS)
            kept = _Kept(
                answers,
                vendor_profiles,
                solutions,
                lifecycle.index(self._rows(VERSIONS_STREAM)),
                pending,
                verdicts(self._rows(SENT_STREAM)),
            )
        except Exception as error:
            self._log.warning(
                "The names kept from the last run could not be read; records are "
                "stamped from the override file alone: %s",
                sanitize_for_log(error),
            )
            kept = _Kept()
        with self._lock:
            self._kept, self._judged = kept, None

    # --- stamping ----------------------------------------------------------

    def stamp(self, nodes: Sequence[ResourceNode]) -> int:
        """Gives each application, product and discovered title its normalised
        names and how the match stands, each product the dates Entrio holds for
        its version, and says whether a correction is due; returns how many
        records were given them. Called before the tree is copied to Bronze."""
        with self._lock:
            kept = self._kept
        today = self._now().date()
        book = AnswerBook(kept.answers, self._overrides, today)
        solutions = profiles.solution_index(row for rows in kept.solutions.values() for row in rows)
        corrections: List[Correction] = []
        pending_now: Dict[str, int] = {}
        records: Set[Tuple[str, str]] = set()
        stamped = 0
        for node in nodes:
            fields = node.extra_fields
            kind = fields.get(NAME_KIND)
            if kind not in RECORD_KINDS:
                continue
            vendor = clean(fields.get(SOURCE_VENDOR))
            product = clean(fields.get(SOURCE_PRODUCT))
            version = clean(fields.get(SOURCE_VERSION))
            named = book.fields(str(kind), vendor, product)
            known_as = self._known_as(named, product)
            life: Dict[str, str] = {}
            if kind == KIND_PRODUCT:
                life = lifecycle.lifecycle_fields(kept.lifecycles, known_as, version, fields)
            written = {key: clean(fields.pop(f"{WRITTEN_PREFIX}{key}", "")) for key in CORRECTED}
            table = clean(fields.pop(WRITTEN_TABLE, ""))
            fields.update(named)
            fields.update(life)
            if CANDIDATES in named:
                fields[CANDIDATES] = int(named[CANDIDATES])
            if kind == KIND_DISCOVERY:
                self._compare_with_sam(fields)
            else:
                dates_stale = bool(life) and lifecycle.is_stale_row(
                    kept.lifecycles, known_as, version, today
                )
                state, values = due(named, vendor, product, life, written, dates_stale)
                sys_id = clean(fields.get("sys_id"))
                if table and sys_id:
                    records.add((table, sys_id))
                if self._write_back and not table:
                    # Not read from a table whose dedicated fields were read:
                    # what they hold is not known and nothing can be sent.
                    state = CORRECTION_NONE
                refused = unsendable(values) if state == CORRECTION_PENDING else ""
                if refused:
                    state = CORRECTION_NONE
                    fields[NAME_CORRECTION_REASON] = refused
                    self._log.warning(
                        "A correction is not planned for the record %s: %s",
                        sanitize_for_log(node.id),
                        sanitize_for_log(refused),
                    )
                found = self._planned(str(kind), table, sys_id, values, kept)
                if state == CORRECTION_PENDING and found is not None:
                    corrections.append(found)
                    if found.settled:
                        state = found.settled
                        fields[NAME_CORRECTION_REASON] = found.reason
                fields[NAME_CORRECTION] = state
                if state in WAITING:
                    runs = min(kept.pending_runs.get(node.id, 0) + 1, MAX_PENDING_RUNS)
                    pending_now[node.id] = runs
                    fields[NAME_CORRECTION_RUNS] = runs
            if self._vendors:
                entrio_id = named.get(ENTRIO_ID, "")
                profile = kept.profiles.get(entrio_id, {})
                fields.update(
                    {name: profile[name] for name in profiles.SUPPLIED_FIELDS if name in profile}
                )
                fields.update(profiles.solution_fields(solutions, entrio_id, known_as))
            stamped += 1
        with self._lock:
            self._judged = _Judged(corrections, pending_now, records)
        return stamped

    def cleansed_roots(self, nodes: Sequence[ResourceNode]) -> List[ResourceNode]:
        """``nodes`` with each root that is named as a vendor given the vendor's
        normalised name. The name is looked up in what the run already holds, an
        override or an answer of Entrio's that is fresh and the only one; no
        name of a tree is sent anywhere, so an account, a tenant or a host that
        names a root never leaves. Nothing is renamed while vendor names are not
        among those the operator lets leave."""
        if KIND_VENDOR not in self._options.names_sent:
            return list(nodes)
        with self._lock:
            kept = self._kept
        book = AnswerBook(kept.answers, self._overrides, self._now().date())
        # New nodes, so a caller's tree (copied for the canonical model) keeps its names.
        return [
            dataclasses.replace(node, name=book.vendor_name(node.name) or node.name)
            if node.depth == ROOT_DEPTH
            else node
            for node in nodes
        ]

    def _planned(
        self, kind: str, table: str, sys_id: str, values: Mapping[str, str], kept: _Kept
    ) -> Optional[Correction]:
        """The correction to plan for a record, or None: only with the write-back
        on, for a record read from a table whose dedicated fields were read, and
        for values the instance has a dedicated field for. Values that were sent
        before, while corrections are applied, say what became of them."""
        sendable = {key: value for key, value in values.items() if key in self._columns}
        if not (self._write_back and table and sys_id and sendable):
            return None
        digest = values_digest(sendable)
        state, reason = "", ""
        if self._options.write_back_mode == MODE_APPLY:
            state, reason = settled(kept.sent.get((table, sys_id)), digest)
        return Correction(kind, table, sys_id, sendable, digest, state, reason)

    @staticmethod
    def _known_as(named: Mapping[str, str], product: str) -> Tuple[str, ...]:
        """The names Entrio may hold a product's versions and solution under: its
        normalised name, that name with its vendor as Entrio writes one, and the
        name ServiceNow holds."""
        normalised = named.get(NORMALISED_PRODUCT, "")
        vendor = named.get(NORMALISED_VENDOR, "")
        with_vendor = f"{normalised} by {vendor}" if normalised and vendor else ""
        return tuple(dict.fromkeys(name for name in (normalised, with_vendor, product) if name))

    @staticmethod
    def _compare_with_sam(fields: Dict[str, Any]) -> None:
        """Says whether the vendor name a discovered title was given is the one
        Software Asset Management's own normalisation gave it."""
        given = fold(fields.get(NORMALISED_VENDOR))
        sam = {fold(name) for name in str(fields.get(SAM_PUBLISHER) or "").split(";")} - {""}
        if given and sam and VENDOR_COMPARISON not in fields:
            fields[VENDOR_COMPARISON] = AGREE if given in sam else DIFFER

    def vendor_nodes(self, nodes: Sequence[ResourceNode]) -> List[ResourceNode]:
        """A vendor for each distinct vendor name of the stamped records, each
        record linked to its own, and the group they sit in. For Ardoq alone:
        called after the Bronze copy. Empty while the vendor profile is off."""
        if not self._vendors:
            return []
        with self._lock:
            vendor_profiles = self._kept.profiles
        vendors: Dict[str, ResourceNode] = {}
        ids = self._most_common(nodes, ENTRIO_ID)
        names = self._most_common(nodes, "")
        source = ""
        for node in nodes:
            fields = node.extra_fields
            kind = fields.get(NAME_KIND)
            name = clean(fields.get(NORMALISED_VENDOR)) or clean(fields.get(SOURCE_VENDOR))
            if kind not in RECORD_KINDS or not name:
                continue
            source = node.source
            vendor_id = f"{VENDOR_NODE_PREFIX}{name_key(KIND_VENDOR, name, '')}"
            vendor = vendors.get(vendor_id)
            if vendor is None:
                entrio_id = ids.get(vendor_id, "")
                profile = vendor_profiles.get(entrio_id, {})
                vendor = ResourceNode(
                    id=vendor_id,
                    name=names[vendor_id],
                    depth=DEPTH_RECORD,
                    source=node.source,
                    parent_id=VENDOR_GROUP_ID,
                    description="A vendor of the applications and products ServiceNow holds",
                    resource_type=VENDOR_TYPE,
                    extra_fields={
                        **({ENTRIO_ID: entrio_id} if entrio_id else {}),
                        **{
                            name: profile[name]
                            for name in (*profiles.PROFILE_FIELDS, *profiles.EVENT_FIELDS)
                            if name in profile
                        },
                        VENDOR_APPLICATIONS: 0,
                        VENDOR_PRODUCTS: 0,
                        VENDOR_DISCOVERED: 0,
                    },
                )
                vendors[vendor_id] = vendor
            vendor.extra_fields[_COUNTED[str(kind)]] += 1
            if vendor_id not in node.connections:
                node.connections.append(vendor_id)
        if not vendors:
            return []
        group = ResourceNode(
            id=VENDOR_GROUP_ID,
            name=VENDOR_TYPE,
            depth=DEPTH_GROUP,
            source=source,
            parent_id=ROOT_ID,
            description="The vendors of the applications and products ServiceNow holds",
            resource_type=GROUP_TYPE,
        )
        return [group, *(vendors[key] for key in sorted(vendors))]

    @staticmethod
    def _most_common(nodes: Sequence[ResourceNode], field: str) -> Dict[str, str]:
        """For each vendor node, the value of ``field`` most of the vendor's
        records carry, and of two as common the first in the order of their
        text, so the order the records arrive in decides nothing. Without a
        ``field`` the value is the vendor's name as the record writes it."""
        counted: Dict[str, Dict[str, int]] = {}
        for node in nodes:
            fields = node.extra_fields
            name = clean(fields.get(NORMALISED_VENDOR)) or clean(fields.get(SOURCE_VENDOR))
            value = clean(fields.get(field)) if field else name
            if fields.get(NAME_KIND) in RECORD_KINDS and name and value:
                held = counted.setdefault(
                    f"{VENDOR_NODE_PREFIX}{name_key(KIND_VENDOR, name, '')}", {}
                )
                held[value] = held.get(value, 0) + 1
        return {
            vendor_id: min(held, key=lambda value: (-held[value], value))
            for vendor_id, held in counted.items()
        }

    # --- the end of a run --------------------------------------------------

    def refresh(self, writer: Optional[NameCorrectionWriter] = None) -> None:
        """Exports the portfolio, reads Entrio and plans or sends the corrections,
        each as its setting asks. Every failure is logged and none is raised: a
        step that does not finish leaves what the last run kept of it."""
        asked = self._options.answers == ANSWERS_API
        held: List[EntrioApiClient] = []

        def client() -> EntrioApiClient:
            # One conversation for the run's steps, begun by the first that needs it.
            if not held:
                held.append(self._client())
            return held[0]

        answers: Dict[str, Answer] = {}
        steps: Tuple[Callable[[], None], ...] = (
            lambda: answers.update(self._refresh_names(client if asked else None)),
            # Only after the names: a run that could not read them knows no vendor.
            lambda: (
                self._read_vendors(client(), answers)
                if asked and answers and self._vendors
                else None
            ),
            lambda: self._read_versions(client()) if asked else None,
            lambda: self._correct(writer),
            self._keep_pending_runs,
        )
        for step in steps:
            try:
                step()
            except Exception as error:
                self._log.warning(
                    "A step of the name normalisation did not finish; the records keep "
                    "what they were given: %s",
                    sanitize_for_log(error),
                )

    def _portfolio(self) -> List[PortfolioRow]:
        if self._view is None:
            raise ConfigurationError("No Unity Catalog catalog is configured.")
        rows = self._warehouse().execute(PORTFOLIO_READ, {"view": self._view.quoted})
        if len(rows) > MAX_PORTFOLIO_ROWS:
            # Cut at the bound, the file would hold a part of the portfolio.
            raise PortfolioTooLarge(f"The portfolio holds more than {MAX_PORTFOLIO_ROWS} rows.")
        return rows_from_view(dict(zip(PORTFOLIO_COLUMNS, row, strict=True)) for row in rows)

    def _refresh_names(self, client: Optional[Callable[[], EntrioApiClient]]) -> Dict[str, Answer]:
        portfolio = self._portfolio()
        with self._lock:
            previous = dict(self._kept.answers)
        if not portfolio and previous:
            # A view that answers nothing where names were known was not built
            # or lost its batch: saved, it would delete every answer.
            self._log.warning(
                "The portfolio view holds no name; the %d answers kept stand and "
                "nothing is exported or asked.",
                len(previous),
            )
            return previous
        sent = sent_rows(portfolio, self._options.names_sent)
        exported: Set[str] = set()
        if self._options.transport == TRANSPORT_FILE and sent:
            exported = self._export(sent)
        clean_rows: Optional[List[Dict[str, Any]]] = None
        asked: Optional[Set[str]] = None
        if client is not None:
            try:
                clean_rows = client().clean_names()
            except AnswerTooLarge:
                handed = [
                    row.key
                    for row in portfolio
                    if row.key in exported or (row.key in previous and previous[row.key].exported)
                ]
                clean_rows, asked = self._ask_about(client(), previous, handed)
            if not clean_rows and any(held.status == MATCHED for held in previous.values()):
                # An empty answer where names were matched is taken as not read:
                # believed, it would unmatch every name at once.
                self._log.warning(
                    "Entrio answered with no cleaned name where names were matched "
                    "before; the answers kept stand."
                )
                clean_rows, asked = None, None
        now = self._now().strftime(TIME_FORMAT)
        answers = resolve(previous, portfolio, exported, clean_rows, now, asked)
        if client is not None:
            self._read_ids(client(), answers)
        self._store.save_catalog_stream(
            (answers[key].to_row() for key in sorted(answers)), ANSWERS_STREAM
        )
        changed = history.changes(previous, answers, now)
        if clean_rows is not None:
            self._store.save_catalog_stream(
                history.kept(self._rows(HISTORY_STREAM), changed, now), HISTORY_STREAM
            )
        matched = sum(1 for held in answers.values() if held.status == MATCHED)
        self._audit.log(
            "entrio.names.refreshed",
            names=len(answers),
            matched=matched,
            changed=len(changed),
            exported=len(exported),
            answers_read=clean_rows is not None,
            names_asked=self._names_asked(clean_rows, asked, answers),
        )
        return answers

    @staticmethod
    def _names_asked(
        clean_rows: Optional[Sequence[object]],
        asked: Optional[Set[str]],
        answers: Mapping[str, Answer],
    ) -> int:
        """How many names Entrio was asked about: none when its answers were not
        read, those of the filters when it was asked by filter, otherwise all."""
        if clean_rows is None:
            return 0
        return len(asked) if asked is not None else len(answers)

    def _ask_about(
        self, client: EntrioApiClient, previous: Mapping[str, Answer], handed: Sequence[str]
    ) -> Tuple[List[Dict[str, Any]], Set[str]]:
        """Entrio's whole answer is too large to read: asks about the names that
        were handed to it, those longest unconfirmed first, up to the run's
        bound, by the IDs they were handed over under."""
        keys = stalest_first(previous, handed, MAX_NAMES_ASKED_PER_RUN)
        self._log.info(
            "Entrio's whole answer is too large to read; %d of %d names are asked about.",
            len(keys),
            len(handed),
        )
        rows: List[Dict[str, Any]] = []
        for start in range(0, len(keys), MAX_FILTER_VALUES):
            rows.extend(client.clean_names(original_ids=keys[start : start + MAX_FILTER_VALUES]))
        return rows, set(keys)

    def _export(self, rows: Sequence[PortfolioRow]) -> Set[str]:
        """Writes the file and its manifest, whole or not at all, and returns the
        keys in it. A portfolio that has not changed writes nothing new."""
        export = build_export(rows)
        written = self._store.save_export(EXPORT_FOLDER, export.csv_name, export.csv_text)
        if written is not None:
            self._store.save_export(EXPORT_FOLDER, export.manifest_name, export.manifest_text)
            self._audit.log(
                "entrio.portfolio.exported",
                file=export.csv_name,
                rows=export.row_count,
                sha256=export.sha256,
            )
            self._log.info(
                "Wrote the Entrio portfolio, %d names, to %s; upload it to Entrio.",
                export.row_count,
                export.csv_name,
            )
        return {row.key for row in rows}

    def _read_ids(self, client: EntrioApiClient, answers: Dict[str, Answer]) -> None:
        wanted = keys_without_id(answers, MAX_IDS_PER_RUN)
        for start in range(0, len(wanted), MAX_FILTER_VALUES):
            with_entrio_ids(answers, client.map_ids(wanted[start : start + MAX_FILTER_VALUES]))

    def _read_vendors(self, client: EntrioApiClient, answers: Mapping[str, Answer]) -> None:
        """Each matched vendor's profile, solutions and newest event. At most the
        run's bound of vendors is read, those never read first and then those
        read longest ago, so every vendor is read in turn; one that is not read
        in this run, or cannot be, keeps what was known of it."""
        with self._lock:
            known = dict(self._kept.profiles)
            known_solutions = self._kept.solutions
        ids = sorted(
            {held.entrio_id for held in answers.values() if held.entrio_id},
            key=lambda entrio_id: (known.get(entrio_id, {}).get(READ_AT, ""), entrio_id),
        )
        now = self._now().strftime(TIME_FORMAT)
        read: Dict[str, Dict[str, str]] = {}
        solutions: Dict[str, List[Dict[str, str]]] = {}
        fresh: Set[str] = set()

        def keep(entrio_id: str) -> None:
            if entrio_id in known:
                read[entrio_id] = known[entrio_id]
                solutions[entrio_id] = list(known_solutions.get(entrio_id, ()))

        for entrio_id in ids[profiles.MAX_COMPANY_READS :]:
            keep(entrio_id)
        for entrio_id in ids[: profiles.MAX_COMPANY_READS]:
            try:
                company = client.company(entrio_id)
            except Exception as error:
                self._log.warning(
                    "A vendor's profile could not be read and is kept as it was: %s",
                    sanitize_for_log(error),
                )
                keep(entrio_id)
                continue
            if company is not None:
                read[entrio_id] = {**profiles.profile_of(entrio_id, company), READ_AT: now}
                solutions[entrio_id] = profiles.solutions_of(entrio_id, company)
                fresh.add(entrio_id)
        try:
            events = profiles.latest_events(self._alerts(client))
        except Exception as error:
            self._log.warning(
                "Entrio's alerts could not be read; each vendor keeps the event it had: %s",
                sanitize_for_log(error),
            )
            events = {
                entrio_id: {name: held[name] for name in profiles.EVENT_FIELDS if name in held}
                for entrio_id, held in known.items()
            }
        else:
            # The alerts were read: a vendor's event is the newest of them or none.
            for entrio_id in set(read) - fresh:
                read[entrio_id] = {
                    name: value
                    for name, value in read[entrio_id].items()
                    if name not in profiles.EVENT_FIELDS
                }
        for entrio_id, event in events.items():
            if entrio_id in read:
                read[entrio_id] = {**read[entrio_id], **event}
        self._store.save_catalog_stream((read[key] for key in sorted(read)), PROFILES_STREAM)
        self._store.save_catalog_stream(
            (row for key in sorted(solutions) for row in solutions[key]), SOLUTIONS_STREAM
        )

    def _read_versions(self, client: EntrioApiClient) -> None:
        """The dates Entrio holds for the versions the organisation loaded. An
        answer that cannot be read, or is over the bound, leaves the dates the
        last run kept."""
        rows = lifecycle.version_rows(
            client.versions(), client.version_notes, self._now().strftime(TIME_FORMAT)
        )
        self._store.save_catalog_stream(rows, VERSIONS_STREAM)
        self._audit.log("entrio.versions.refreshed", versions=len(rows))

    def _alerts(self, client: EntrioApiClient) -> List[Dict[str, Any]]:
        today = self._now().date()
        alerts: List[Dict[str, Any]] = []
        stop = today
        while (today - stop).days < ALERT_DAYS:
            # A window is five days with both its ends.
            start = stop - dt.timedelta(days=MAX_ALERT_WINDOW_DAYS - 1)
            alerts.extend(client.alerts(start, stop))
            stop = start - dt.timedelta(days=1)
        return alerts

    def _keep_pending_runs(self) -> None:
        """Keeps, for the next run, how many runs each correction has been
        pending. Nothing is kept of a run that did not stamp the ServiceNow
        tree: its records were not judged."""
        with self._lock:
            judged = self._judged
        if judged is None:
            return
        pending = judged.pending_runs
        self._store.save_catalog_stream(
            ({"record": record, "runs": pending[record]} for record in sorted(pending)),
            CORRECTION_AGES_STREAM,
        )

    def _correct(self, writer: Optional[NameCorrectionWriter]) -> None:
        """Plans the corrections and, when asked to apply them, sends each that
        was not sent before to the staging table. Without the write-back nothing
        is planned or sent, and a run that did not stamp the ServiceNow tree
        leaves the last plan, and what is remembered, as they were.

        What is remembered is kept apart from the plan and saved after each
        request, before the next is made: a run that ends early, or cannot save
        its plan, repeats at most the one request it was making. A record keeps
        what is remembered of it while it is read, whatever it says this run; one
        that a whole read of ServiceNow no longer holds, in a table whose
        dedicated fields were read, is forgotten. A run in
        dry run forgets everything, so the next that applies sends again."""
        with self._lock:
            judged, remembered = self._judged, dict(self._kept.sent)
        if not self._write_back or judged is None:
            return
        table = self._options.write_back_staging_table
        applying = self._options.write_back_mode == MODE_APPLY
        sender = writer if applying and table else None
        if not applying:
            sent: Dict[Tuple[str, str], Verdict] = {}
        elif writer is not None:
            # A writer is handed over only when ServiceNow was read whole. A
            # table none of whose records was judged had its dedicated fields
            # unread, which says nothing of the records it holds.
            tables = {table_read for table_read, _ in judged.records}
            sent = {
                key: held
                for key, held in remembered.items()
                if key in judged.records or key[0] not in tables
            }
        else:
            sent = remembered
        if sent != remembered:
            self._store.save_catalog_stream(remembered_rows(sent), SENT_STREAM)

        def remember(correction: Correction, verdict: Verdict) -> None:
            sent[(correction.table, correction.sys_id)] = verdict
            self._store.save_catalog_stream(remembered_rows(sent), SENT_STREAM)

        refused_with: List[int] = []
        plan, counts = carry_out(
            judged.corrections,
            self._columns,
            sender,
            table or "",
            self._log,
            remember,
            refused_with.append,
        )
        for status in refused_with:
            self._audit.log(
                "servicenow.write_back.account_refused",
                status=status,
                requests=counts["requests"],
            )
        self._store.save_catalog_stream(plan, CORRECTIONS_STREAM)
        if sender is not None:
            self._audit.log("servicenow.write_back.applied", **counts)
        else:
            self._audit.log("servicenow.write_back.planned", **counts)


def stamp_names(nodes: Sequence[ResourceNode], enrichment: Optional[EntrioEnrichment]) -> int:
    """Stamps ``nodes`` when the feature is on; nothing changes while it is off."""
    return enrichment.stamp(nodes) if enrichment is not None else 0


def cleansed_roots(
    nodes: List[ResourceNode], enrichment: Optional[EntrioEnrichment]
) -> List[ResourceNode]:
    """``nodes`` with their roots cleansed when the feature is on; as they are
    while it is off."""
    return enrichment.cleansed_roots(nodes) if enrichment is not None else nodes


def cleansed_trees(
    flags: FeatureFlags, nodes: List[ResourceNode], enrichment: Optional[EntrioEnrichment]
) -> List[ResourceNode]:
    """``nodes`` with their roots cleansed, unless cleansing is switched off."""
    if not flags.is_enabled(FF_FEATURE_CLEANSING, default=True):
        return nodes
    return cleansed_roots(nodes, enrichment)


def vendor_nodes(
    nodes: Sequence[ResourceNode], enrichment: Optional[EntrioEnrichment]
) -> List[ResourceNode]:
    return enrichment.vendor_nodes(nodes) if enrichment is not None else []


def build_entrio_enrichment(
    flags: FeatureFlags,
    store: Any,
    warehouse: Callable[[], SqlWarehouseClient],
    settings: EngineSettings,
) -> Optional[EntrioEnrichment]:
    """The run's enrichment when the name normalisation is on, otherwise None."""
    if not flags.is_enabled(FF_FEATURE_ENTRIO_NAME_NORMALISATION, default=False):
        return None

    def client() -> EntrioApiClient:
        session = create_session_with_retries(
            post_retry=PostRetry.IDEMPOTENT, max_response_bytes=MAX_RESPONSE_BYTES
        )
        return EntrioApiClient(session, settings.entrio_base_url, settings.entrio_api_key)

    return EntrioEnrichment(
        settings,
        store,
        warehouse,
        client,
        vendors=flags.is_enabled(FF_FEATURE_ENTRIO_VENDOR_PROFILE, default=False),
        write_back=flags.is_enabled(FF_FEATURE_SERVICENOW_NAME_WRITE_BACK, default=False),
    )
