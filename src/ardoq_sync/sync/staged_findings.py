"""What a run stages of the policy engine's and the drift comparison's results
(ADR 0079).

Both are signed evidence first: the run signs the policy engine's results as it
pushes the architecture tree, and the drift command signs a comparison when an
operator or a schedule runs it. This module reads an envelope back from the
store, verifies it, and gives its findings as records for the architecture
source's batch of the canonical model (``ardoq_sync.architecture_findings``).
What is staged is therefore what was signed, and each record names the envelope
it came from.

Nothing of the evidence is changed or signed again. An engine whose evidence is
missing, does not verify, is too old or is dated in the future is staged as one
record that says so, so that a batch never reads as one in which nothing was
found. So is a drift comparison that does not state which bindings it compared:
nothing would tell a binding that agrees from one it never saw. The two engines
are staged apart: what one of them cannot give takes nothing from the other.
"""

import json
import logging
import os
from datetime import datetime, timedelta
from typing import Any, Callable, List, Optional, Protocol

from ardoq_sync.architecture_findings import (
    DRIFT_CLOCK_MINUTES,
    DRIFT_EVIDENCE_CATEGORY,
    DRIFT_EVIDENCE_DAYS,
    ENGINE_DRIFT,
    ENGINE_POLICY,
    POLICY_EVIDENCE_CATEGORY,
    REASON_FAILED,
    REASON_FUTURE_DRIFT,
    REASON_NO_BINDINGS,
    REASON_NO_DRIFT,
    REASON_NO_POLICY_REPORT,
    REASON_NOT_SIGNED,
    REASON_NOT_VERIFIED,
    REASON_OLD_DRIFT,
    Bindings,
    SignedEvidence,
    drift_generated_at,
    drift_records,
    policy_records,
    states_bindings,
    unevaluated,
)
from ardoq_sync.read_surface import run_started_at
from ardoq_sync.store.evidence import verify_envelope
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import parse_iso_utc, utc_now

_CLOCKS_APART = timedelta(minutes=DRIFT_CLOCK_MINUTES)


class EvidenceShelf(Protocol):
    """What the stager asks of the run's store."""

    def read_evidence(self, path: str) -> str: ...

    def latest_evidence(self, category: str) -> Optional[str]: ...


class FindingsStager:
    """Reads the signed evidence of the two engines back and gives its findings
    as records. It logs and audits through what its owner hands it."""

    def __init__(
        self,
        store: EvidenceShelf,
        signing_key: Optional[str],
        log: logging.Logger,
        audit: AuditLogger,
        now: Callable[[], datetime] = utc_now,
    ) -> None:
        self._store = store
        # An empty key signs nothing, so nothing is verified against it.
        self._key = signing_key or None
        self._log = log
        self._audit = audit
        self._now = now

    def records(
        self,
        policy_evaluated: bool,
        policy_path: object,
        run_id: Optional[str],
        bound: Bindings,
    ) -> List[Any]:
        """The records of the batch: those of the policy evidence the run has
        just written at ``policy_path``, and those of the newest drift
        comparison the store holds, held against ``bound``, the bindings the
        run read of the design."""
        return [
            *self._staged(
                ENGINE_POLICY, run_id, lambda: self._policy(policy_evaluated, policy_path, run_id)
            ),
            *self._staged(ENGINE_DRIFT, run_id, lambda: self._drift(run_id, bound)),
        ]

    def _staged(
        self, engine: str, run_id: Optional[str], read: Callable[[], List[Any]]
    ) -> List[Any]:
        """What ``read`` gives of ``engine``, or, whatever fails in it, the
        record that says the engine's results could not be staged: a store that
        fails for one engine leaves the findings of the other in the batch."""
        try:
            return read()
        except Exception as error:
            self._log.error(
                "Could not stage the findings of the %s evaluation: %s",
                engine,
                sanitize_for_log(error),
                exc_info=True,
            )
            self._audit.log(
                "canonical.findings.failure",
                run_id=run_id,
                engine=engine,
                reason=type(error).__name__,
            )
            return [unevaluated(engine, REASON_FAILED)]

    def _policy(self, evaluated: bool, path: object, run_id: Optional[str]) -> List[Any]:
        if not evaluated:
            return [unevaluated(ENGINE_POLICY, REASON_NO_POLICY_REPORT)]
        if not isinstance(path, str) or not path:
            return [unevaluated(ENGINE_POLICY, REASON_NOT_SIGNED)]
        evidence = self._read(path, POLICY_EVIDENCE_CATEGORY, run_id)
        if evidence is None:
            return [unevaluated(ENGINE_POLICY, REASON_NOT_VERIFIED)]
        return policy_records(evidence)

    def _drift(self, run_id: Optional[str], bound: Bindings) -> List[Any]:
        path: object = self._store.latest_evidence(DRIFT_EVIDENCE_CATEGORY)
        if not isinstance(path, str) or not path:
            return [unevaluated(ENGINE_DRIFT, REASON_NO_DRIFT)]
        evidence = self._read(path, DRIFT_EVIDENCE_CATEGORY, run_id)
        if evidence is None:
            return [unevaluated(ENGINE_DRIFT, REASON_NOT_VERIFIED)]
        generated = parse_iso_utc(drift_generated_at(evidence))
        if _too_old(generated, run_id):
            return [unevaluated(ENGINE_DRIFT, REASON_OLD_DRIFT)]
        if generated is not None and generated - self._now() > _CLOCKS_APART:
            return [unevaluated(ENGINE_DRIFT, REASON_FUTURE_DRIFT)]
        if not states_bindings(evidence):
            return [unevaluated(ENGINE_DRIFT, REASON_NO_BINDINGS)]
        return drift_records(evidence, bound)

    def _read(self, path: str, category: str, run_id: Optional[str]) -> Optional[SignedEvidence]:
        """The envelope at ``path`` when its digest, its signature where the
        run holds a key, and its category all verify; None otherwise, which is
        audited: evidence that does not verify may have been changed."""
        try:
            envelope: object = json.loads(self._store.read_evidence(path))
            content = verify_envelope(envelope, self._key, category)
        except (IntegrationError, ValueError, TypeError) as error:
            self._log.warning(
                "The %s evidence could not be read back; its findings are not staged: %s",
                sanitize_for_log(category, 32),
                sanitize_for_log(error),
            )
            self._audit.log(
                "canonical.findings.unverified",
                run_id=run_id,
                category=category,
                reason=type(error).__name__,
            )
            return None
        held = envelope if is_json_object(envelope) else {}
        return SignedEvidence(
            evidence_id=os.path.splitext(os.path.basename(path))[0],
            sha256=str(held.get("sha256")),
            signed=self._key is not None,
            created_at=str(held.get("createdAt")),
            content=content,
        )


def _too_old(generated: Optional[datetime], run_id: Optional[str]) -> bool:
    """Whether a comparison made at ``generated`` is too old for the run to
    stage. One whose time cannot be read is: nothing says it is of today."""
    started = run_started_at(run_id) if run_id else None
    if generated is None:
        return True
    if started is None:
        return False
    return started - generated > timedelta(days=DRIFT_EVIDENCE_DAYS)
