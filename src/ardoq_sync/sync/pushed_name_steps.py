"""What one push of one tree does with the record of what the last push named
its nodes (``pushed_names``, ADR 0069), step by step, for the model aligner.

The aligner asks for the names of the last push, hands the tree to the rename
with them, and says what came of the rename and of the push. Each step keeps
the record in the state's map, writes it ahead where the next run must read
it, and says in the aligner's log and audit trail what was not renamed or not
kept: by count, never by a name."""

import functools
import logging
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Protocol, Sequence

from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.calm_identity import Rename
from ardoq_sync.sync.cut_name_rename import RenameJournal, with_former_names
from ardoq_sync.sync.pushed_names import (
    DROPPED_FOR_PLACES,
    PushedNames,
    WriteAhead,
    push_under_earlier_names,
)
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log


class Settles(Protocol):
    """What settling the record needs of the Ardoq client."""

    def settle_renames(self, workspace_id: str, journal: RenameJournal) -> None: ...


class PushedNameSteps:
    """The record of one tree through one push. ``records`` is the state's
    map, by ``<workspace>|<source>``; a tree with no source, or a state with
    no map handed in, still renames a name an earlier release cut, and keeps
    nothing. ``places`` are those the record is kept for
    (``ArdoqTarget.record_places``). ``log`` and ``audit`` are the aligner's."""

    def __init__(
        self,
        log: logging.Logger,
        audit: AuditLogger,
        records: Optional[Dict[str, Any]],
        save_ahead: Optional[WriteAhead],
        workspace_id: str,
        source: Optional[str],
        nodes: Sequence[ResourceNode],
        names_as_read: Optional[Mapping[str, str]],
        former_names: Optional[Mapping[str, str]],
        places: Sequence[str] = (),
    ) -> None:
        self._log = log
        self._audit = audit
        self._records = records
        self._workspace_id = workspace_id
        self._key = f"{workspace_id}|{source}" if source else None
        key = self._key
        self.names = PushedNames(
            (records or {}).get(key) if key else None,
            nodes,
            names_as_read,
            former_names,
            functools.partial(save_ahead, key) if save_ahead is not None and key else None,
            source,
            places,
        )

    def settle(self, ardoq: Settles) -> bool:
        """Before anything is made of the tree. A record the state held that
        was written for other environments than this run's, or is not in the
        form this release writes, was not read: that is said, and the run
        renames nothing in place. Where a run that was stopped left renames
        written down, the record is made what the environment the run reads
        holds now (``PushedNames.settle``), so that every step after reads
        the names as they are. Whether the tree may be pushed: not where an
        environment written down for does not answer, or the settled record
        cannot be written."""
        names = self.names
        if names.dropped is not None:
            self._log.warning(
                "Workspace '%s': the record of the names the last push gave is not read "
                "(%s). This run renames no component because a namesake came or went, and "
                "writes the record anew.",
                sanitize_for_log(self._workspace_id, 64),
                "it was written for other Ardoq environments than this run reads and "
                "has as its primary"
                if names.dropped == DROPPED_FOR_PLACES
                else "it is not in the form this release writes",
            )
            self._audit.log(
                "aligner.pushed_names.dropped",
                workspace_id=self._workspace_id,
                cause=names.dropped,
                count=1,
            )
        if not self._key or not names.pending:
            return True
        try:
            ardoq.settle_renames(self._workspace_id, names)
        except APIError as e:
            self._log.error(
                "Workspace '%s': what an earlier run renamed could not be read; the tree "
                "is not pushed this run: %s",
                sanitize_for_log(self._workspace_id, 64),
                sanitize_for_log(e),
            )
            self._audit.log("aligner.calm_rename.failed", workspace_id=self._workspace_id)
            return False
        written = names.settle()
        names.keep_in(self._records, self._key)
        if not written:
            self._log.error(
                "Workspace '%s': the names an earlier run left could not be written in the "
                "sync state; the tree is not pushed this run.",
                sanitize_for_log(self._workspace_id, 64),
            )
            self._audit.log("aligner.calm_rename.failed", workspace_id=self._workspace_id)
        return written

    def with_former_names(
        self, nodes: Sequence[ResourceNode], before: Mapping[str, str]
    ) -> List[ResourceNode]:
        """``nodes`` as the rename takes them: each with the name it was
        pushed under, and what the record says of it."""
        names = self.names
        names.handed(nodes)
        return with_former_names(nodes, before, names.last_pushed, names.arrived(nodes))

    def rename_failed(self) -> None:
        """The rename did not answer. What was begun is kept: the next run
        knows each component by it."""
        if self._key:
            self.names.keep_in(self._records, self._key)

    def renamed(self, renames: Sequence[Rename], renaming: Sequence[ResourceNode]) -> None:
        """The rename answered. Renamed whatever becomes of the push: the
        record says so at once, and where a run that starts after this one
        stopped reads it."""
        if not self._key:
            return
        names = self.names
        names.renamed(renames, renaming)
        # Ahead of the push wherever a rename was written down as begun: the
        # run that follows one stopped here reads the names as they now are.
        if not names.keep_in(self._records, self._key, ahead=names.pending):
            self._log.warning(
                "Workspace '%s': what was renamed could not be written in the sync state "
                "ahead of the push; the renames begun are written there, and the next "
                "run reads those.",
                sanitize_for_log(self._workspace_id, 64),
            )

    def keep_earlier_names(
        self, nodes: List[ResourceNode], renaming: Sequence[ResourceNode]
    ) -> FrozenSet[str]:
        """Pushes each node whose component kept the name the last push gave it
        under that name once more, so that it stays on its own component
        (``pushed_names.push_under_earlier_names``); the names kept, which
        this push holds like any other it gives. Says how many, never a name."""
        back = self.names.held_back(renaming)
        if not back:
            return frozenset()
        apart = push_under_earlier_names(nodes, back)
        self._log.warning(
            "Workspace '%s': %d node(s) are pushed under the name the last push gave them, "
            "as their component could not be renamed; %d other(s) that would be pushed "
            "under one of those names are told apart by a digest. The next run tries the "
            "renames again.",
            sanitize_for_log(self._workspace_id, 64),
            len(back),
            apart,
        )
        self._audit.log(
            "aligner.duplicate_names.kept_earlier",
            workspace_id=self._workspace_id,
            count=len(back),
            told_apart=apart,
        )
        return frozenset(back.values())

    def pushed(self, nodes: Sequence[ResourceNode], whole: bool) -> None:
        """The push succeeded: the record is what ``nodes`` were pushed under.
        Warns when it was not kept whole, for its weight."""
        if not self._key:
            return
        names = self.names
        names.pushed(nodes, whole)
        names.keep_in(self._records, self._key)
        if not names.not_kept and not names.let_go:
            return
        self._log.warning(
            "Workspace '%s': the record of the names this push gave is too large to keep "
            "%s. A namesake that comes or goes makes a new component for a node the "
            "record does not hold.",
            sanitize_for_log(self._workspace_id, 64),
            "at all" if names.not_kept else "for the nodes this read lacked",
        )
        self._audit.log(
            "aligner.pushed_names.not_kept",
            workspace_id=self._workspace_id,
            whole=names.not_kept,
            count=names.let_go,
        )
