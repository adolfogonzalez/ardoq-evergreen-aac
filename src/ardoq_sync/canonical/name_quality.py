"""The data quality findings on the names of the ServiceNow records (ADR 0059).

Four findings over the records the name normalisation stamps, one on each of
four DAMA dimensions: a name Entrio has no answer for (unless the application
was built in house, which no catalogue of products for sale holds), a name it
has more than one answer for, a vendor two sources name differently, and a
correction ServiceNow has not taken for more than ``CORRECTION_OVERDUE_RUNS``
runs. While the name normalisation is off no record is stamped and there is no
finding.

Names only: the fields are those of ``ardoq_sync.entrio_attributes``, so what
reads the catalogue of findings imports nothing of the name exchange.
"""

from typing import Tuple

from ardoq_sync.entrio_attributes import (
    DIFFER,
    IN_HOUSE,
    NAME_CORRECTION,
    NAME_CORRECTION_RUNS,
    NAME_MATCH_CANDIDATES,
    NAME_MATCH_STATUS,
    NO_MATCH,
    VENDOR_NAME_COMPARISON,
    WAITING_CORRECTIONS,
)

UNRESOLVED_NAME = "UNRESOLVED_NAME"
AMBIGUOUS_NAME = "AMBIGUOUS_NAME"
VENDOR_NAME_MISMATCH = "VENDOR_NAME_MISMATCH"
OVERDUE_NAME_CORRECTION = "OVERDUE_NAME_CORRECTION"
NAME_ANOMALY_CODES: Tuple[str, ...] = (
    UNRESOLVED_NAME,
    AMBIGUOUS_NAME,
    VENDOR_NAME_MISMATCH,
    OVERDUE_NAME_CORRECTION,
)

# The runs a correction may wait, pending, refused or not held, before it is a finding.
CORRECTION_OVERDUE_RUNS = 3

# Each over the name records as ``n``.
# An application built in house is in no catalogue: its "No match" is no finding.
UNRESOLVED_SQL = (
    f"n.{NAME_MATCH_STATUS} = '{NO_MATCH}' AND coalesce(n.application_sourcing, '') <> '{IN_HOUSE}'"
)
AMBIGUOUS_SQL = f"n.{NAME_MATCH_CANDIDATES} > 1"
MISMATCH_SQL = f"n.{VENDOR_NAME_COMPARISON} = '{DIFFER}'"
OVERDUE_SQL = (
    f"n.{NAME_CORRECTION} IN ({', '.join(repr(state) for state in WAITING_CORRECTIONS)}) "
    f"AND n.{NAME_CORRECTION_RUNS} > {CORRECTION_OVERDUE_RUNS}"
)
