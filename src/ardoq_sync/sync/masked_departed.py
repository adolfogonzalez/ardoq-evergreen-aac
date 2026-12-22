"""The names that left a masked tree, as the client of one Ardoq environment
reads and keeps them (ADR 0061).

``masking.departed.DepartedNames`` is the record a deployment's masked
environments share. This is what one environment's client does with it for a
tree it is about to compare or push: it has the names the tree masks written
down, and the record written to its store, before anything of the tree is
sent; it is given back the names on record the tree no longer holds; and it
reads the tree's text for them, run of words by run of words.

A masked environment is refused its tree where the record cannot hold or
keep the names. An environment unmasked by its switch is sent real values
whatever the record says, so there the names are written down where they can
be and the tree is pushed either way: a name that came and left while every
environment was unmasked is then known the day one is masked again.

Nothing here logs a name or a value, masked or not: only counts and reasons.
"""

import logging
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, cast

from ardoq_sync.masking.departed import (
    DepartedNames,
    Entry,
    MaskingRecordError,
    NamedIn,
    name_key,
    names_in,
)
from ardoq_sync.masking.pseudonyms import Pseudonymizer
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log


def strings_of(value: object) -> List[str]:
    """The texts ``value`` holds, at any depth: a field of text may be sent
    as a list or as a mapping of them."""
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple)):
        items = cast("Sequence[object]", value)
        return [text for item in items for text in strings_of(item)]
    if is_json_object(value):
        return [text for item in value.values() for text in strings_of(item)]
    return []


class LeftNames:
    """The record of the names of the masked trees, for the trees one
    environment is pushed. It logs and audits through its owner's."""

    def __init__(
        self,
        departed: DepartedNames,
        pseudonyms: Pseudonymizer,
        label: str,
        log: logging.Logger,
        audit: AuditLogger,
    ) -> None:
        self._departed = departed
        self._pseudonyms = pseudonyms
        self._label = label
        self._log = log
        self._audit = audit
        # Workspace -> the names that left found in the text of the tree last
        # read for it, and what that was: a tree is read several times in a
        # run, for the comparison and for the push. Only what was found.
        self._found: Dict[str, Tuple[int, Dict[str, str], Set[str]]] = {}

    def note(
        self,
        workspace_id: str,
        source: str,
        name: str,
        masked: str,
        texts: Optional[Callable[[], Sequence[str]]] = None,
    ) -> None:
        """Puts on record ``name``, which ``source`` no longer has and the
        environment was found to hold unmasked, with what it is shown as.
        ``texts`` is as for ``write_down``."""
        key = name_key(self._pseudonyms, name)
        if key is not None:
            self._departed.note(
                workspace_id, source, key[0], (masked, key[1]), self._named_in(texts)
            )

    def _named_in(self, texts: Optional[Callable[[], Sequence[str]]]) -> Optional[NamedIn]:
        """Which of the names the record asks about the text of the tree
        names. The text is read only where the record must make room."""
        if texts is None:
            return None
        read = texts
        return lambda candidates: names_in(read(), candidates, self._pseudonyms)[1]

    def _current(
        self, sources: Iterable[str], by_source: Mapping[str, Mapping[str, str]]
    ) -> Dict[str, Dict[str, Entry]]:
        """Source -> digest -> what replaces the name and its number of
        words, for the names a tree masks (``by_source``: source -> name ->
        what it is shown as). Every source of the tree is there."""
        current: Dict[str, Dict[str, Entry]] = {source: {} for source in sources}
        for source, names in by_source.items():
            held = current.setdefault(source, {})
            for name in sorted(names):
                key = name_key(self._pseudonyms, name)
                if key is not None and names[name] != name:
                    held.setdefault(key[0], (names[name], key[1]))
        return current

    def write_down(
        self,
        workspace_id: str,
        sources: Iterable[str],
        by_source: Mapping[str, Mapping[str, str]],
        first: Callable[[], None],
        texts: Optional[Callable[[], Sequence[str]]] = None,
    ) -> Dict[str, Entry]:
        """Writes down the names the tree of ``sources`` masks, after what
        ``first`` puts on record, and returns the names on record that the
        tree does not hold. The record is in its store before this returns,
        so before anything of the tree is sent. Where it cannot hold the
        names, or cannot be written, nothing is sent: the error is logged,
        audited and raised. ``texts`` gives every text of the tree that may
        name a name that left; where the record is full, no name it names is
        dropped to make room."""
        try:
            first()
            departed = self._departed.update(
                workspace_id, self._current(sources, by_source), self._named_in(texts)
            )
            self._departed.save()
        except MaskingRecordError as e:
            self._log.error(
                "Workspace '%s' in %s: the tree is not pushed masked: %s",
                sanitize_for_log(workspace_id, 64),
                self._label,
                sanitize_for_log(e),
            )
            self._audit.log(
                "ardoq.masking.withheld",
                environment=self._label,
                workspace_id=workspace_id,
                reason=e.reason,
            )
            raise
        return departed

    def keep(
        self,
        workspace_id: str,
        sources: Iterable[str],
        by_source: Mapping[str, Mapping[str, str]],
        texts: Optional[Callable[[], Sequence[str]]] = None,
    ) -> None:
        """Writes down the names of a tree pushed to an environment that is
        unmasked by its switch. The tree is sent real values whatever comes
        of it, so a record that cannot hold or keep the names is logged and
        the push goes on; one that could not be read is left as it is.
        ``texts`` is as for ``write_down``."""
        try:
            self._departed.update(
                workspace_id, self._current(sources, by_source), self._named_in(texts)
            )
            self._departed.save()
        except MaskingRecordError as e:
            self._log.error(
                "Workspace '%s' in %s: the names of the tree were not written down while "
                "the environment is unmasked (Runbook 34): %s",
                sanitize_for_log(workspace_id, 64),
                self._label,
                sanitize_for_log(e),
            )

    def in_text(
        self,
        workspace_id: str,
        sources: Set[str],
        texts: Sequence[str],
        departed: Mapping[str, Entry],
    ) -> Dict[str, str]:
        """The runs of words of ``texts``, the names and descriptions of a
        tree of ``sources``, that are names of ``departed``, each with its
        pseudonym; the record is told which of them are still named. A tree
        read again with the same text and the same names on record is not
        looked through twice: what was found the first time is what it
        holds."""
        if not departed:
            self._found.pop(workspace_id, None)
            return {}
        read = hash((tuple(texts), frozenset(departed.items())))
        before = self._found.get(workspace_id)
        if before is not None and before[0] == read:
            found, named = before[1], before[2]
        else:
            found, named = names_in(texts, departed, self._pseudonyms)
            self._found[workspace_id] = (read, found, named)
        self._departed.named(sources, departed, named)
        return found

    def forget(self, workspace_id: str) -> None:
        """Drops what was found in the text of the tree last read for
        ``workspace_id``: it was pushed."""
        self._found.pop(workspace_id, None)

    def runs_in(self, texts: Sequence[str], departed: Mapping[str, Entry]) -> Dict[str, str]:
        """The runs of words of ``texts`` that are names of ``departed``,
        each with its pseudonym, for text that is no tree's: the record is
        told nothing."""
        return names_in(texts, departed, self._pseudonyms)[0]

    def in_fields(
        self, sources: Set[str], texts: Sequence[str], departed: Mapping[str, Entry]
    ) -> Dict[str, str]:
        """The same for ``texts`` read from the fields of a tree's
        operations as they are about to be sent."""
        if not texts or not departed:
            return {}
        found, named = names_in(texts, departed, self._pseudonyms)
        self._departed.named(sources, departed, named)
        return found
