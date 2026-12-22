"""The corrections handed back to ServiceNow: which records are due one, what
was sent, and what became of it (ADR 0059).

A correction is the values a record's dedicated fields should hold: its
normalised names, and Entrio's dates where ServiceNow states none or another.
It is planned only for a record read from a table whose dedicated fields were
read, so the engine knows the record's table and what its fields hold.

What was sent is remembered by a digest of its values, for each record, and
kept as soon as ServiceNow has answered. Values ServiceNow was already sent are
not sent again: a record whose fields do not hold them says ``Not held``, and
one ServiceNow did not take says ``Refused``, each with the reason, until its
values change. So a row the instance's transform map never applies costs one
request, not one a run, and a field an operator empties is not filled again.
A request ServiceNow does not answer is remembered as nothing; a few of them
in a row end the run's sending, and one alone stops no other record. A
refusal of the account that sends, as against one record's, is remembered as
nothing too and ends the run's sending: the next run tries again by itself. The
memory is kept only while corrections are applied: a run in dry run forgets
it, which is how an operator has corrections sent again.

A value is checked here before it may be sent, whatever cleaned it on the way:
one a spreadsheet or a browser could run, or that hides what it shows, is not
sent and the record says why.
"""

import hashlib
import json
import logging
import unicodedata
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Protocol,
    Tuple,
)

from ardoq_sync.connectors.servicenow_names import (
    SIGN_IN_REFUSED,
    CorrectionRefused,
    SignInRefused,
)
from ardoq_sync.entrio import lifecycle
from ardoq_sync.entrio.answers import (
    CANDIDATES,
    ENTRIO_ID,
    MATCH_SOURCE,
    MATCH_STATUS,
    MATCHED,
    NORMALISED_PRODUCT,
    NORMALISED_VENDOR,
    SOURCE_OVERRIDE,
    STALE,
)
from ardoq_sync.entrio.names import clean, fold
from ardoq_sync.utils.bounded_lists import words_within
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.security import sanitize_for_log, validate_id

# What a record says of its correction.
CORRECTION_NONE = "None"
CORRECTION_PENDING = "Pending"
CORRECTION_WRITTEN = "Written"
CORRECTION_REFUSED = "Refused"
CORRECTION_NOT_HELD = "Not held"
NAME_CORRECTIONS: Tuple[str, ...] = (
    CORRECTION_NONE,
    CORRECTION_PENDING,
    CORRECTION_WRITTEN,
    CORRECTION_REFUSED,
    CORRECTION_NOT_HELD,
)
# The states of a correction ServiceNow does not hold yet.
WAITING: Tuple[str, ...] = (CORRECTION_PENDING, CORRECTION_REFUSED, CORRECTION_NOT_HELD)

# What a row of the plan says. ``Written`` here is a row ServiceNow took in
# this run; the record says ``Written`` once its own fields hold the values.
PLAN_PLANNED = "Planned"
PLAN_WRITTEN = "Written"
PLAN_REFUSED = "Refused"
PLAN_NOT_HELD = "Not held"
_REMEMBERED: Tuple[str, ...] = (PLAN_WRITTEN, PLAN_REFUSED, PLAN_NOT_HELD)

# The most requests that write, in one run.
MAX_WRITES_PER_RUN = 200
# Requests in a row that ServiceNow does not answer before a run stops sending.
MAX_CONSECUTIVE_FAILURES = 3
# Refusals by one HTTP status in a row, with no request between them that came
# to anything else, that are taken as a refusal of the account; and the statuses
# that are the account's when the run's first request gets them.
MAX_SAME_REFUSALS = 3
ACCOUNT_STATUSES = frozenset({SIGN_IN_REFUSED, 403})
ACCOUNT_REASON = (
    "ServiceNow refused the account's request (HTTP {status}); nothing is remembered "
    "of this record and the next run sends it again."
)
MAX_REASON_LENGTH = 200
NOT_HELD_REASON = (
    "ServiceNow was sent these values and the record's own fields do not hold them: "
    "check the transform map, or the fields were emptied since. One run in dry_run "
    "has them sent again."
)
UNREACHED_REASON = "ServiceNow did not answer the request for this record in this run."
# How a value that could be run as a formula begins.
_FORMULA_STARTS = ("=", "+", "-", "@")
# Unicode's control and format characters: the second hide or reorder text.
_HIDDEN = ("Cc", "Cf")

# The values a correction carries to the record's dedicated fields, and those
# of them that say whether the fields hold it yet.
CORRECTED: Tuple[str, ...] = (
    NORMALISED_VENDOR,
    NORMALISED_PRODUCT,
    MATCH_STATUS,
    ENTRIO_ID,
    lifecycle.ENTRIO_END_OF_SUPPORT,
    lifecycle.ENTRIO_END_OF_LIFE,
)
_HELD_NAMES: Tuple[str, ...] = (NORMALISED_VENDOR, NORMALISED_PRODUCT)
_HELD_DATES: Tuple[str, ...] = (lifecycle.ENTRIO_END_OF_SUPPORT, lifecycle.ENTRIO_END_OF_LIFE)


class Correction(NamedTuple):
    """A record whose dedicated fields do not hold its corrected values yet."""

    kind: str
    table: str
    sys_id: str
    values: Mapping[str, str]
    digest: str
    # What became of the same values in an earlier run, when they were sent.
    settled: str = ""
    reason: str = ""


class Verdict(NamedTuple):
    """What became of the values last sent for a record."""

    digest: str
    state: str
    reason: str


class NameCorrectionWriter(Protocol):
    """What sends a correction: the ServiceNow connector. It raises
    ``CorrectionRefused`` when ServiceNow answered and did not take the row, and
    any other error when ServiceNow could not be asked."""

    def send_name_correction(
        self, staging_table: str, target_table: str, sys_id: str, values: Mapping[str, str]
    ) -> None: ...


def values_digest(values: Mapping[str, str]) -> str:
    """A digest of ``values``, the same for the same values in any order."""
    text = json.dumps(sorted(values.items()), ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verdicts(rows: Iterable[Mapping[str, Any]]) -> Dict[Tuple[str, str], Verdict]:
    """What the last plan remembers, by table and record."""
    found: Dict[Tuple[str, str], Verdict] = {}
    for row in rows:
        table, sys_id = clean(row.get("source_table")), clean(row.get("record_sys_id"))
        digest, state = clean(row.get("values_sha256")), clean(row.get("state"))
        if table and sys_id and digest and state in _REMEMBERED:
            found[(table, sys_id)] = Verdict(digest, state, clean(row.get("reason")))
    return found


def settled(verdict: Optional[Verdict], digest: str) -> Tuple[str, str]:
    """What a record whose values have ``digest`` says when they were sent
    before: ``Refused`` or ``Not held`` and why, or two empty texts when these
    values were never sent."""
    if verdict is None or verdict.digest != digest:
        return "", ""
    if verdict.state == PLAN_REFUSED:
        return CORRECTION_REFUSED, verdict.reason
    return CORRECTION_NOT_HELD, NOT_HELD_REASON


def _holds(written: Mapping[str, str], values: Mapping[str, str]) -> bool:
    """Whether the record's own fields hold ``values``: a name whatever its case
    and spacing, a date as the same day."""
    names = all(fold(written.get(key)) == fold(values[key]) for key in _HELD_NAMES if key in values)
    dates = all(
        lifecycle.iso_day(written.get(key)) == values[key] for key in _HELD_DATES if key in values
    )
    return names and dates


def due(
    named: Mapping[str, str],
    vendor: str,
    product: str,
    life: Mapping[str, str],
    written: Mapping[str, str],
    dates_stale: bool = False,
) -> Tuple[str, Dict[str, str]]:
    """Whether the record's names or dates differ from what is known of them,
    whether its dedicated fields already hold the difference, and the values a
    correction carries.

    A name is corrected only on a match; Entrio's dates where ServiceNow states
    none or another. Nothing is corrected from an answer that is stale, from
    dates that are, or while Entrio holds more than one answer for the name and
    no override says which to use.
    """
    values: Dict[str, str] = {}
    ambiguous = CANDIDATES in named and named.get(MATCH_SOURCE) != SOURCE_OVERRIDE
    if named.get(MATCH_STATUS) == STALE or ambiguous:
        return CORRECTION_NONE, values
    if named.get(MATCH_STATUS) == MATCHED:
        new_vendor = named.get(NORMALISED_VENDOR, "")
        new_product = named.get(NORMALISED_PRODUCT, "")
        if (new_vendor and new_vendor != vendor) or (new_product and new_product != product):
            values.update({key: named[key] for key in CORRECTED if named.get(key)})
    dates_differ = life.get(lifecycle.DATE_COMPARISON) == lifecycle.DIFFER or (
        lifecycle.SOURCE_ENTRIO
        in (life.get(lifecycle.END_OF_LIFE_SOURCE), life.get(lifecycle.END_OF_SUPPORT_SOURCE))
    )
    if dates_differ and not dates_stale:
        values.update({key: life[key] for key in CORRECTED if life.get(key)})
    if not values:
        return CORRECTION_NONE, values
    return (CORRECTION_WRITTEN if _holds(written, values) else CORRECTION_PENDING), values


def unsendable(values: Mapping[str, str]) -> str:
    """Why ``values`` may not be sent to ServiceNow, or an empty text when they
    may. A value that starts as a formula, holds a mark-up bracket or a control
    or format character, and an Entrio ID that is not an identifier, are
    refused here, whatever cleaned the value before. The reason names the
    field, never the value."""
    for key in sorted(values):
        value = values[key]
        if value.startswith(_FORMULA_STARTS):
            why = "starts with a character a spreadsheet reads as a formula"
        elif "<" in value or ">" in value:
            why = "holds an angle bracket"
        elif any(unicodedata.category(character) in _HIDDEN for character in value):
            why = "holds a control or format character"
        elif key == ENTRIO_ID and not _is_identifier(value):
            why = "is not an identifier"
        else:
            continue
        return f"The value of {key} is not sent to ServiceNow: it {why}."
    return ""


def _is_identifier(value: str) -> bool:
    try:
        validate_id(value, "Entrio ID")
    except IntegrationError:
        return False
    return True


def remembered_rows(sent: Mapping[Tuple[str, str], Verdict]) -> List[Dict[str, Any]]:
    """What is remembered, as the rows ``verdicts`` reads."""
    return [
        {
            "source_table": table,
            "record_sys_id": sys_id,
            "values_sha256": sent[(table, sys_id)].digest,
            "state": sent[(table, sys_id)].state,
            "reason": sent[(table, sys_id)].reason,
        }
        for table, sys_id in sorted(sent)
    ]


def _reason(error: Exception) -> str:
    """Why a correction was refused, cut between two words: it is masked as text
    (ADR 0061). One character past the bound shows whether a word goes on."""
    return words_within(sanitize_for_log(error, MAX_REASON_LENGTH + 1), MAX_REASON_LENGTH)


class _Sending:
    """One run's sending: what each request came to, and when it ends.

    ServiceNow answers a request it turns away with an HTTP error whether it
    turns away the row or the account that sent it. A 401 or 403 on the run's
    first request, or the same status on ``MAX_SAME_REFUSALS`` requests in a row,
    is taken as the account's: the sending ends, those records stay planned and
    nothing is remembered, so the next run tries again by itself. Until a
    refusal by HTTP status is known to be the record's own, by a request after
    it that came to something else or by the run's end, it is held and not
    remembered."""

    def __init__(
        self,
        sender: Optional[NameCorrectionWriter],
        staging_table: str,
        log: logging.Logger,
        remember: Callable[[Correction, Verdict], None],
        refused_account: Callable[[int], None],
    ) -> None:
        self._sender = sender
        self._staging_table = staging_table
        self._log = log
        self._remember = remember
        self._refused_account = refused_account
        self.attempts = 0
        self._failures = 0
        self._ended = False
        # Refusals by one HTTP status in a row: (row of the plan, record, verdict).
        self._held: List[Tuple[Dict[str, Any], Correction, Verdict]] = []
        self._held_status = 0

    def open(self) -> bool:
        return (
            self._sender is not None
            and not self._ended
            and self._failures < MAX_CONSECUTIVE_FAILURES
            and self.attempts < MAX_WRITES_PER_RUN
        )

    def settle(self) -> None:
        """The refusals held are their records' own: remembers them."""
        for _, correction, verdict in self._held:
            self._remember(correction, verdict)
        self._held = []

    def send(self, correction: Correction, row: Dict[str, Any]) -> None:
        """Sends one correction and writes what became of it into ``row``."""
        if self._sender is None:
            return
        self.attempts += 1
        try:
            self._sender.send_name_correction(
                self._staging_table, correction.table, correction.sys_id, correction.values
            )
        except CorrectionRefused as error:
            self._failures = 0
            if error.http_status is None:
                self.settle()
                self._refused(correction, row, error)
                self._remember(correction, Verdict(correction.digest, PLAN_REFUSED, row["reason"]))
            else:
                self._refused_by_status(correction, row, error, error.http_status)
        except SignInRefused as error:
            if self.attempts == 1:
                self._account(row, SIGN_IN_REFUSED)
            else:
                self._unanswered(row, error)
        except Exception as error:
            self._unanswered(row, error)
        else:
            self._failures = 0
            self.settle()
            row.update(state=PLAN_WRITTEN, values_sha256=correction.digest)
            self._remember(correction, Verdict(correction.digest, PLAN_WRITTEN, ""))

    def _refused(self, correction: Correction, row: Dict[str, Any], error: Exception) -> None:
        row.update(state=PLAN_REFUSED, reason=_reason(error), values_sha256=correction.digest)
        self._log.warning("ServiceNow did not take a corrected name: %s", sanitize_for_log(error))

    def _refused_by_status(
        self, correction: Correction, row: Dict[str, Any], error: Exception, status: int
    ) -> None:
        if self._held and self._held_status != status:
            self.settle()
        first = self.attempts == 1 and status in ACCOUNT_STATUSES
        if first or len(self._held) + 1 >= MAX_SAME_REFUSALS:
            self._account(row, status)
            return
        self._refused(correction, row, error)
        self._held.append(
            (row, correction, Verdict(correction.digest, PLAN_REFUSED, row["reason"]))
        )
        self._held_status = status

    def _account(self, row: Dict[str, Any], status: int) -> None:
        """ServiceNow refuses the account: the run's sending ends, and the
        records of the streak are planned again with nothing remembered."""
        reason = ACCOUNT_REASON.format(status=status)
        for held_row, _, _ in self._held:
            held_row.update(state=PLAN_PLANNED, reason=reason, values_sha256="")
        self._held = []
        row.update(state=PLAN_PLANNED, reason=reason, values_sha256="")
        self._ended = True
        self._log.warning(
            "ServiceNow refuses the account that sends the corrected names (HTTP %d): "
            "nothing more is sent in this run and nothing is remembered as refused; "
            "the next run tries again. Check the account's role on the staging table.",
            status,
        )
        self._refused_account(status)

    def _unanswered(self, row: Dict[str, Any], error: Exception) -> None:
        # No answer: nothing is known of the row, so nothing is remembered.
        self.settle()
        self._failures += 1
        row.update(reason=UNREACHED_REASON)
        self._log.warning(
            "ServiceNow did not answer a request to take a corrected name; "
            "its record waits for the next run: %s",
            sanitize_for_log(error),
        )


def carry_out(
    corrections: Iterable[Correction],
    columns: Mapping[str, str],
    sender: Optional[NameCorrectionWriter],
    staging_table: str,
    log: logging.Logger,
    remember: Callable[[Correction, Verdict], None] = lambda correction, verdict: None,
    refused_account: Callable[[int], None] = lambda status: None,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """The plan's rows and their counts. With a ``sender`` each correction not
    sent before is sent once, one for a record, in the order of kind, table and
    record, until the run's bound of requests. What ServiceNow answers is handed
    to ``remember`` before the next request is made, so that a run that ends
    early repeats at most the request it was making; a refusal by HTTP status
    is handed over once it is known to be the record's own. A request
    ServiceNow does not answer leaves its record planned;
    ``MAX_CONSECUTIVE_FAILURES`` of them in a row end the sending. A refusal of
    the account ends it too, and ``refused_account`` is told the status.
    ``columns`` names the dedicated field each value goes to."""
    plan: List[Dict[str, Any]] = []
    sending = _Sending(sender, staging_table, log, remember, refused_account)
    records: Dict[Tuple[str, str], Correction] = {}
    for correction in sorted(corrections, key=lambda item: (item.kind, item.table, item.sys_id)):
        records.setdefault((correction.table, correction.sys_id), correction)
    for correction in records.values():
        row: Dict[str, Any] = {
            "source_table": correction.table,
            "record_sys_id": correction.sys_id,
            "fields": sorted(columns[key] for key in correction.values),
            "state": PLAN_PLANNED,
            "reason": "",
            "values_sha256": "",
        }
        if correction.settled:
            row.update(
                state=correction.settled, reason=correction.reason, values_sha256=correction.digest
            )
        elif sending.open():
            sending.send(correction, row)
        plan.append(row)
    sending.settle()
    counts = {
        "planned": len(plan),
        "written": sum(1 for row in plan if row["state"] == PLAN_WRITTEN),
        "refused": sum(1 for row in plan if row["state"] == PLAN_REFUSED),
        "not_held": sum(1 for row in plan if row["state"] == PLAN_NOT_HELD),
        "requests": sending.attempts,
    }
    return plan, counts
