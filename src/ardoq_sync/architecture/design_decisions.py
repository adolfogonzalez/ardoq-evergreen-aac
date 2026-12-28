"""The decision files of a design as the records staged for the canonical model
(ADR 0084). They go beside the architecture source's tree and are never part of
it, so nothing of them is sent to Ardoq. What a file says is not read: a number,
a title, a status and the elements it names."""

from typing import Any, Dict, Iterable, List, Optional, Protocol, Tuple

from ardoq_sync.architecture_decisions import (
    DESIGN_DECISION_ID_PREFIX,
    DESIGN_DECISION_TYPE,
    DESIGN_SOURCE,
    FILE_FIELD,
    GOVERNS,
    NOT_REPORTED,
    NUMBER_FIELD,
    RECORD_ID_PREFIX,
    STATE_FIELD,
)
from ardoq_sync.utils.text import words_within

MAX_NAME = 250


class DesignDecision(Protocol):
    """A decision file of a design as the repository loader gives it."""

    @property
    def path(self) -> str: ...
    @property
    def doc_id(self) -> Optional[str]: ...
    @property
    def title(self) -> Optional[str]: ...
    @property
    def status(self) -> Optional[str]: ...
    @property
    def element_ids(self) -> Tuple[str, ...]: ...


def design_records(decisions: Iterable[DesignDecision]) -> List[Any]:
    """The decisions of a design as records staged after the architecture
    source's own: nodes of no parent and no level, each related to the elements it
    names and to nothing else. The loader refuses a design whose decision
    has no number or no title, and one with two of one number."""
    records: List[Any] = []
    for decision in sorted(decisions, key=lambda item: item.doc_id or item.path):
        fields: Dict[str, Any] = {
            NUMBER_FIELD: decision.doc_id,
            STATE_FIELD: decision.status or NOT_REPORTED,
            FILE_FIELD: decision.path,
        }
        title = words_within(decision.title or "", MAX_NAME)
        records.append(
            {
                "id": f"{DESIGN_DECISION_ID_PREFIX}{decision.doc_id or decision.path}",
                "name": title or f"Decision {decision.doc_id}",
                "depth": 0,
                "source": DESIGN_SOURCE,
                "parent_id": None,
                "resource_type": DESIGN_DECISION_TYPE,
                "c4_level": None,
                "relationships": [
                    [f"{RECORD_ID_PREFIX}{element}", GOVERNS]
                    for element in sorted(set(decision.element_ids))
                ],
                "extra_fields": {
                    name: value for name, value in fields.items() if value is not None
                },
            }
        )
    return records
