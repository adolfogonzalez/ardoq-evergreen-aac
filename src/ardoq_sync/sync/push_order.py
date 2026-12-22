"""The order the trees are pushed in (ADR 0066).

Each source's descriptor names the stage its tree is pushed in
(``ardoq_sync.source_descriptors.PUSH_STAGES``, where the reason for each
stage's place is written). The sources of one stage keep the order the run was
given them, so the order is the same from run to run.
"""

from typing import List, Sequence

from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.source_descriptors import (
    PUSH_STAGES,
    STAGE_DESIGNS,
    STAGE_ESTATE,
    stage_of,
)


def push_rank(source: str, designs_on: bool) -> int:
    """Where ``source``'s stage stands among the stages. A source of the
    designs' stage is pushed with the estate while the design workspace is off:
    its tree is then a drawing like any other, which reads nothing of what runs."""
    stage = stage_of(source)
    if stage == STAGE_DESIGNS and not designs_on:
        stage = STAGE_ESTATE
    return PUSH_STAGES.index(stage)


def push_order(connectors: Sequence[SourceConnector], designs_on: bool) -> List[SourceConnector]:
    """``connectors`` in the order their trees are pushed."""
    return sorted(connectors, key=lambda c: push_rank(c.source_name, designs_on))
