"""Where a completeness score stops being complete, and where it becomes a gap.

The sync scores each node it pushes and the canonical model scores each record
it serves. Both read the bands here, so a record is Complete, Incomplete or a
Critical Gap in the Ardoq field and in the Gold view by the same numbers.
"""

COMPLETE_SCORE = 100
# At or above this a record is Incomplete; below it, a Critical Gap.
PARTIAL_FLOOR = 50
