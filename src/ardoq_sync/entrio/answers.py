"""What is known of each name of the portfolio: Entrio's answer, an operator's
override, or that none has been given yet (ADR 0059).

The answers are kept between runs as one row for each name key. A run that
reads Entrio judges the names it asked about; a run that does not keeps what
the last one learned, so Ardoq and Databricks never lose a name because Entrio
could not be reached. Each answer says when it was first given and when it was
last confirmed: one that has not been confirmed for ``ANSWER_MAX_AGE_DAYS`` is
stale, is shown as such, and is the first to be asked about again.
"""

import datetime as dt
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    Iterable,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    TypeVar,
)

from ardoq_sync.entrio.names import KIND_VENDOR, NOT_REPORTED, clean, fold, name_key
from ardoq_sync.entrio.overrides import Override
from ardoq_sync.entrio.portfolio import PortfolioRow, as_handed

MATCHED = "Matched"
NO_MATCH = "No match"
SENT = "Sent"
NOT_SENT = "Not sent"
# Shown, never stored: an answer Entrio has not confirmed within the bound.
STALE = "Stale"
STORED_STATUSES: Tuple[str, ...] = (MATCHED, NO_MATCH, SENT, NOT_SENT)
MATCH_STATUSES: Tuple[str, ...] = (*STORED_STATUSES, STALE, NOT_REPORTED)
# The statuses that are an answer of Entrio's, which age.
ANSWERED: Tuple[str, ...] = (MATCHED, NO_MATCH)

# How long an answer stands without Entrio confirming it.
ANSWER_MAX_AGE_DAYS = 90
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# The most different answers to one name that are counted.
MAX_CANDIDATES = 99

SOURCE_ENTRIO = "Entrio"
SOURCE_OVERRIDE = "Override"
ANSWER_SOURCES: Tuple[str, ...] = (SOURCE_ENTRIO, SOURCE_OVERRIDE)

AGREE = "Agree"
DIFFER = "Differ"
COMPARISONS: Tuple[str, ...] = (AGREE, DIFFER)

# The fields a record is given from its answer.
NORMALISED_VENDOR = "normalised_vendor_name"
NORMALISED_PRODUCT = "normalised_product_name"
MATCH_STATUS = "name_match_status"
MATCH_REASON = "name_match_reason"
MATCH_SOURCE = "name_match_source"
ENTRIO_ID = "entrio_id"
# When the answer the record shows was first given, and the names it replaced.
ANSWERED_ON = "name_answered_on"
PREVIOUS_VENDOR = "previous_normalised_vendor_name"
PREVIOUS_PRODUCT = "previous_normalised_product_name"
# How many different answers Entrio holds for the name, when more than one.
CANDIDATES = "name_match_candidates"
# Whether two sources of the vendor's name agree: an override and Entrio, or
# Software Asset Management's normalisation and Entrio.
VENDOR_COMPARISON = "vendor_name_comparison"
HISTORY_FIELDS: Tuple[str, ...] = (ANSWERED_ON, PREVIOUS_VENDOR, PREVIOUS_PRODUCT)


class Answer(NamedTuple):
    """One name of the portfolio and what is known of it."""

    key: str
    kind: str
    vendor: str
    product: str
    entrio_vendor: str = ""
    entrio_product: str = ""
    reason: str = ""
    entrio_id: str = ""
    status: str = NOT_SENT
    exported: bool = False
    # When the present answer was first given, and when Entrio last confirmed it.
    answered_at: str = ""
    checked_at: str = ""
    # Entrio's names before the present answer, when it replaced another.
    previous_vendor: str = ""
    previous_product: str = ""
    candidates: int = 0

    def to_row(self) -> Dict[str, Any]:
        return {
            "name_key": self.key,
            "name_kind": self.kind,
            "original_vendor_name": self.vendor,
            "original_product_name": self.product,
            "entrio_company_name": self.entrio_vendor,
            "entrio_product_name": self.entrio_product,
            "match_reason": self.reason,
            "entrio_id": self.entrio_id,
            "match_status": self.status,
            "exported": self.exported,
            "answered_at": self.answered_at,
            "checked_at": self.checked_at,
            "previous_company_name": self.previous_vendor,
            "previous_product_name": self.previous_product,
            "candidates": self.candidates,
        }

    @property
    def said(self) -> Tuple[str, str, str]:
        """What the answer says, as two answers are compared."""
        return (
            self.status if self.status in ANSWERED else "",
            self.entrio_vendor,
            self.entrio_product,
        )


def timestamp(value: object) -> str:
    """``value`` when it is a time as the answers hold one, else an empty text."""
    text = clean(value)
    try:
        dt.datetime.strptime(text, TIME_FORMAT)
    except ValueError:
        return ""
    return text


def is_stale(checked_at: str, today: dt.date) -> bool:
    """Whether an answer last confirmed at ``checked_at`` is past the bound. One
    that does not say when it was confirmed is."""
    if not timestamp(checked_at):
        return True
    checked = dt.datetime.strptime(checked_at, TIME_FORMAT).date()
    return (today - checked).days > ANSWER_MAX_AGE_DAYS


def answer_from_row(row: Mapping[str, Any]) -> Optional[Answer]:
    """A stored row as an answer, or None when it is not one: the key is made
    again from the names, so a row that was changed by hand cannot answer for
    another name."""
    kind = clean(row.get("name_kind"))
    vendor = clean(row.get("original_vendor_name"))
    product = clean(row.get("original_product_name"))
    status = clean(row.get("match_status"))
    if not kind or not (vendor or product) or status not in STORED_STATUSES:
        return None
    candidates: object = row.get("candidates")
    answered_at = timestamp(row.get("answered_at"))
    return Answer(
        key=name_key(kind, vendor, product),
        kind=kind,
        vendor=vendor,
        product=product,
        entrio_vendor=clean(row.get("entrio_company_name")),
        entrio_product=clean(row.get("entrio_product_name")),
        reason=clean(row.get("match_reason")),
        entrio_id=clean(row.get("entrio_id")),
        status=status,
        exported=row.get("exported") is True,
        answered_at=answered_at,
        checked_at=timestamp(row.get("checked_at")) or answered_at,
        previous_vendor=clean(row.get("previous_company_name")),
        previous_product=clean(row.get("previous_product_name")),
        candidates=(
            min(candidates, MAX_CANDIDATES)
            if isinstance(candidates, int) and not isinstance(candidates, bool) and candidates > 0
            else 0
        ),
    )


class _Cleaned(NamedTuple):
    vendor: str
    product: str
    reason: str
    candidates: int = 1


def _reason(row: Mapping[str, Any]) -> str:
    parts = (clean(row.get("companyLevelReason")), clean(row.get("productLevelReason")))
    return "; ".join(part for part in parts if part)


def _as_handed(value: object) -> str:
    return as_handed(clean(value))


def _index(
    clean_rows: Iterable[Mapping[str, Any]],
) -> Tuple[Dict[Tuple[str, str], _Cleaned], Dict[str, _Cleaned]]:
    """Entrio's rows by the folded names it was given, and by vendor name alone.
    Entrio returns no ID of ours, so a row is met by its two original names, as
    Entrio gives them and as they were handed over (without the apostrophe the
    file puts before a formula character); of two rows for the same names the first, in the order
    of their text, is kept, and how many different answers there were is
    counted."""
    pairs: Dict[Tuple[str, str], _Cleaned] = {}
    vendors: Dict[str, _Cleaned] = {}
    pair_answers: Dict[Tuple[str, str], Set[Tuple[str, str]]] = {}
    vendor_answers: Dict[str, Set[str]] = {}
    ordered = sorted(
        clean_rows,
        key=lambda row: tuple(
            clean(row.get(name))
            for name in (
                "originalName",
                "originalProductName",
                "entrioCompanyName",
                "entrioProductName",
            )
        ),
    )
    # Under the names as Entrio gives them first, so a name that itself begins
    # with an apostrophe is met; then as they were handed over.
    readings: Tuple[Callable[[object], str], ...] = (clean, _as_handed)
    for read in readings:
        for row in ordered:
            company = clean(row.get("entrioCompanyName"))
            product = clean(row.get("entrioProductName"))
            if not (company or product):
                continue
            vendor_key = fold(read(row.get("originalName")))
            pair = (vendor_key, fold(read(row.get("originalProductName"))))
            pairs.setdefault(pair, _Cleaned(company, product, _reason(row)))
            pair_answers.setdefault(pair, set()).add((fold(company), fold(product)))
            if vendor_key and company:
                vendors.setdefault(
                    vendor_key, _Cleaned(company, "", clean(row.get("companyLevelReason")))
                )
                vendor_answers.setdefault(vendor_key, set()).add(fold(company))
    counted_pairs = {
        pair: held._replace(candidates=min(len(pair_answers[pair]), MAX_CANDIDATES))
        for pair, held in pairs.items()
    }
    counted_vendors = {
        key: held._replace(candidates=min(len(vendor_answers[key]), MAX_CANDIDATES))
        for key, held in vendors.items()
    }
    return counted_pairs, counted_vendors


def _judged(
    row: PortfolioRow,
    before: Optional[Answer],
    found: Optional[_Cleaned],
    was_exported: bool,
    now: str,
) -> Answer:
    """The answer to a name Entrio was asked about in this run. Entrio's ID is
    kept only while the answer names the company it named before: another
    company's ID is asked for again."""
    if found is None and not was_exported:
        return Answer(row.key, row.kind, row.vendor, row.product, status=NOT_SENT)
    judged = Answer(
        row.key,
        row.kind,
        row.vendor,
        row.product,
        found.vendor if found is not None else "",
        found.product if found is not None else "",
        found.reason if found is not None else "",
        "",
        MATCHED if found is not None else NO_MATCH,
        was_exported,
        now,
        now,
        candidates=found.candidates if found is not None and found.candidates > 1 else 0,
    )
    if before is None or before.status not in ANSWERED:
        return judged
    if before.said == judged.said:
        # The same answer again: it keeps the day it was first given.
        return judged._replace(
            entrio_id=before.entrio_id if judged.status == MATCHED else "",
            answered_at=before.answered_at or now,
            previous_vendor=before.previous_vendor,
            previous_product=before.previous_product,
        )
    return judged._replace(
        previous_vendor=before.entrio_vendor, previous_product=before.entrio_product
    )


def with_carried(
    previous: Mapping[str, Answer], portfolio: Sequence[PortfolioRow]
) -> Dict[str, Answer]:
    """``previous`` and, for each name of ``portfolio`` that a release before
    ADR 0068 kept under another key, cut inside a word, and that has no answer
    under its own: the answer kept under that key, as the name's own. Its
    status, its days, Entrio's ID and whether it was handed over are as they
    were, so a name loses nothing by being cut between words and is not taken
    for a new one. A row several names are cut to carries none: the answer
    kept under one name's former key is not the other's."""
    known = dict(previous)
    for row in portfolio:
        held = previous.get(row.former_key) if row.former_key and not row.shared else None
        if held is not None and row.key not in previous:
            known[row.key] = held._replace(key=row.key, vendor=row.vendor, product=row.product)
    return known


def former_keys(portfolio: Sequence[PortfolioRow]) -> Dict[str, str]:
    """By the key of each name of ``portfolio`` that had another before
    ADR 0068: that key, which Entrio holds the name under until it is handed
    the portfolio again."""
    return {row.key: row.former_key for row in portfolio if row.former_key}


def _found(
    row: PortfolioRow,
    pairs: Mapping[Tuple[str, str], _Cleaned],
    vendors: Mapping[str, _Cleaned],
) -> Optional[_Cleaned]:
    """Entrio's row for a name: under the names as they are sent now, else
    under the names as a release before ADR 0068 sent them, which is how
    Entrio holds them until it is handed the portfolio again."""
    for vendor, product in ((row.vendor, row.product), row.before):
        if not (vendor or product):
            continue
        found = (
            vendors.get(fold(vendor))
            if row.kind == KIND_VENDOR
            else pairs.get((fold(vendor), fold(product)))
        )
        if found is not None:
            return found
    return None


def _unanswered(row: PortfolioRow, was_exported: bool) -> Answer:
    """A name nothing is known of but whether it was handed over."""
    return Answer(
        row.key,
        row.kind,
        row.vendor,
        row.product,
        status=SENT if was_exported else NOT_SENT,
        exported=was_exported,
    )


def resolve(
    previous: Mapping[str, Answer],
    portfolio: Sequence[PortfolioRow],
    exported: Set[str],
    clean_rows: Optional[Sequence[Mapping[str, Any]]],
    now: str,
    asked: Optional[Set[str]] = None,
) -> Dict[str, Answer]:
    """The answers after a run: one for each name of ``portfolio``.

    ``exported`` holds the keys written to a portfolio file in this run.
    ``clean_rows`` is what Entrio answered, or None when it was not read.
    ``asked`` holds the keys the rows answer for when Entrio was asked about
    some names only, and is None when the rows are its whole answer. What was
    known of a name that was not asked about is kept. No answer is kept for a
    row several names are cut to, only whether its text was handed over, so
    the name left when the others go starts from Entrio's own row for it.
    """
    pairs, vendors = _index(clean_rows) if clean_rows is not None else ({}, {})
    known = with_carried(previous, portfolio)
    answers: Dict[str, Answer] = {}
    for row in portfolio:
        key = row.key
        before = known.get(key)
        was_exported = key in exported or (before is not None and before.exported)
        if row.shared:
            former = previous.get(row.former_key)
            answers[key] = _unanswered(
                row, was_exported or (former is not None and former.exported)
            )
        elif clean_rows is not None and (asked is None or key in asked):
            answers[key] = _judged(row, before, _found(row, pairs, vendors), was_exported, now)
        elif before is not None and before.status in ANSWERED:
            answers[key] = before._replace(exported=was_exported)
        else:
            answers[key] = _unanswered(row, was_exported)
    return answers


def stalest_first(answers: Mapping[str, Answer], keys: Iterable[str], limit: int) -> List[str]:
    """``keys`` in the order they are asked about again: the names never
    confirmed, then the longest unconfirmed, at most ``limit`` of them."""

    def order(key: str) -> Tuple[str, str]:
        held = answers.get(key)
        return (held.checked_at if held is not None else "", key)

    return sorted(set(keys), key=order)[:limit]


def with_entrio_ids(
    answers: Dict[str, Answer],
    mapped: Iterable[Mapping[str, Any]],
    held_as: Optional[Mapping[str, str]] = None,
) -> None:
    """Gives each matched answer the Entrio ID that Entrio maps its key to.
    ``held_as`` names, by a key Entrio holds a name under from before
    ADR 0068, the key the name has now: such a name takes the ID mapped to its
    former key while Entrio maps none to its own."""
    now = held_as or {}
    for row in mapped:
        org_id, entrio_id = clean(row.get("orgId")), clean(row.get("entrioId"))
        for key in (org_id, now.get(org_id, "")):
            held = answers.get(key)
            mine = key == org_id or (held is not None and not held.entrio_id)
            if held is not None and entrio_id and held.status == MATCHED and mine:
                answers[key] = held._replace(entrio_id=entrio_id)


def keys_without_id(answers: Mapping[str, Answer], limit: int) -> List[str]:
    """The matched names that have no Entrio ID yet, at most ``limit`` of them."""
    return sorted(
        key for key, held in answers.items() if held.status == MATCHED and not held.entrio_id
    )[:limit]


Names = Tuple[str, str]
_Held = TypeVar("_Held")


def _kept(held: Mapping[str, _Held], kind: str, names: Names, before: Names) -> Optional[_Held]:
    """What ``held`` keeps for a pair of names: under their own key, else,
    where ``before`` gives the names as a release before ADR 0068 cut them,
    under the key of those."""
    found = held.get(name_key(kind, *names))
    if found is None and any(before):
        found = held.get(name_key(kind, *before))
    return found


class AnswerBook:
    """What a record is stamped with, looked up by its names, as of ``today``."""

    def __init__(
        self,
        answers: Mapping[str, Answer],
        overrides: Mapping[str, Override],
        today: Optional[dt.date] = None,
        taken: Collection[str] = (),
    ) -> None:
        self._answers = answers
        self._overrides = overrides
        self._today = today
        # The keys that are a record's own in this run. An override under one
        # of them was written for that record's name: no longer name takes it
        # by the key a release before ADR 0068 gave it (ADR 0068).
        self._taken = taken

    def __len__(self) -> int:
        return len(self._answers)

    def _status(self, held: Answer) -> str:
        if held.status in ANSWERED and self._today is not None:
            return STALE if is_stale(held.checked_at, self._today) else held.status
        return held.status

    def _override(self, kind: str, names: Names, before: Names) -> Optional[Override]:
        """The override for a pair of names: under their own key, else under
        the key of the names as a release before ADR 0068 cut them, unless
        that key is another record's own in this run."""
        found = self._overrides.get(name_key(kind, *names))
        if found is None and any(before) and not self.withholds(kind, names, before):
            found = self._overrides.get(name_key(kind, *before))
        return found

    def withholds(self, kind: str, names: Names, before: Names) -> bool:
        """Whether an override is written under the key ``before`` gives the
        names and is not read for them: that key is another record's own in
        this run, and no override is written under the names' own key."""
        former = name_key(kind, *before)
        return (
            former in self._taken
            and former in self._overrides
            and name_key(kind, *names) not in self._overrides
        )

    def _answer(self, kind: str, names: Names, before: Names) -> Optional[Answer]:
        return _kept(self._answers, kind, names, before)

    def vendor_name(self, vendor: str, before: str = "") -> str:
        """The normalised name of ``vendor``, or an empty text when none is known.
        ``before`` is the same name as a release before ADR 0068 cut it, where
        that differs: what is kept under it stands for the name."""
        if not vendor:
            return ""
        override = self._override(KIND_VENDOR, (vendor, ""), (before, ""))
        if override is not None:
            return override.normalised_vendor
        return self.entrio_vendor_name(vendor, before)

    def _lendable(self, held: Answer) -> bool:
        """Whether a record may borrow from the answer ``held``: only one that is
        matched, confirmed within the bound and the only answer for its name. A
        record given a borrowed name says nothing of the answer it came from, so
        an answer it could not be judged by lends nothing."""
        return self._status(held) == MATCHED and held.candidates <= 1

    def entrio_vendor_name(self, vendor: str, before: str = "") -> str:
        """The name Entrio alone gives ``vendor``, whatever an override says; an
        empty text while Entrio's answer for the vendor is stale or one of several."""
        held = self._answer(KIND_VENDOR, (vendor, ""), (before, "")) if vendor else None
        return held.entrio_vendor if held is not None and self._lendable(held) else ""

    def entrio_id_of(self, vendor: str, named: str, before: str = "") -> str:
        """Entrio's ID of ``vendor``, when Entrio's name for it is ``named``: the
        ID of one company is never given to a record that names another, and
        none is given from an answer that is stale or one of several."""
        held = self._answer(KIND_VENDOR, (vendor, ""), (before, "")) if vendor else None
        if held is None or not self._lendable(held) or not named:
            return ""
        return held.entrio_id if fold(held.entrio_vendor) == fold(named) else ""

    def fields(
        self, kind: str, vendor: str, product: str, before: Names = ("", "")
    ) -> Dict[str, str]:
        """The name fields of the record with these names. An override wins over
        Entrio; a name nothing is known of is ``Not reported``; an answer Entrio
        has not confirmed within the bound keeps its names and is ``Stale``.
        ``before`` holds the two names as a release before ADR 0068 cut them,
        where that differs (``names_before``): an override or an answer kept
        under them is the record's while none is kept under its names as they
        are cut now."""
        override = self._override(kind, (vendor, product), before)
        held = self._answer(kind, (vendor, product), before)
        was = before[0]
        matched = held is not None and held.status == MATCHED
        if override is not None:
            fields = {
                NORMALISED_VENDOR: override.normalised_vendor or self.vendor_name(vendor, was),
                NORMALISED_PRODUCT: override.normalised_product,
                MATCH_STATUS: MATCHED,
                MATCH_REASON: override.reason,
                MATCH_SOURCE: SOURCE_OVERRIDE,
            }
            entrio = (held.entrio_vendor if held is not None and matched else "") or (
                self.entrio_vendor_name(vendor, was)
            )
            if entrio and fields[NORMALISED_VENDOR]:
                agree = fold(entrio) == fold(fields[NORMALISED_VENDOR])
                fields[VENDOR_COMPARISON] = AGREE if agree else DIFFER
                if agree and held is not None and self._lendable(held) and held.entrio_vendor:
                    # Entrio's ID of the company the override names too, never
                    # of another the override replaced.
                    fields[ENTRIO_ID] = held.entrio_id
        elif held is not None and matched:
            fields = {
                NORMALISED_VENDOR: held.entrio_vendor or self.vendor_name(vendor, was),
                NORMALISED_PRODUCT: held.entrio_product,
                MATCH_STATUS: self._status(held),
                MATCH_REASON: held.reason,
                MATCH_SOURCE: SOURCE_ENTRIO,
                ENTRIO_ID: held.entrio_id,
            }
        else:
            fields = {
                NORMALISED_VENDOR: self.vendor_name(vendor, was),
                MATCH_STATUS: self._status(held) if held is not None else NOT_REPORTED,
            }
        if held is not None and held.status in ANSWERED and override is None:
            fields[ANSWERED_ON] = held.answered_at[:10]
            fields[PREVIOUS_VENDOR] = held.previous_vendor
            fields[PREVIOUS_PRODUCT] = held.previous_product
            if held.candidates > 1:
                fields[CANDIDATES] = str(held.candidates)
        if not fields.get(ENTRIO_ID):
            fields[ENTRIO_ID] = self.entrio_id_of(vendor, fields.get(NORMALISED_VENDOR, ""), was)
        return {name: value for name, value in fields.items() if value}
