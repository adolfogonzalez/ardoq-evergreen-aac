"""What the tree stage does about a read that was whole in some places only.

Two things a tree source may say of its read, and what the run then does
that could delete something, kept apart from the stage that pushes the trees:

- A kind it could not list under some of its trees alone
  (``unread_resource_types_by_root``). Which components of that kind may be
  taken for gone is settled here from the sync's own records: the source's
  last Bronze copy, read before this run's replaces it, and what earlier runs
  found gone (``unread_kinds.listed_whole``). Nothing here asks Ardoq where a
  component stands.

  Those records are trusted only while they are what the last push left. For
  a source that says per root what it read (``takes_part``), the run's state
  keeps, by workspace and source, the digest of its Bronze copy, whether the
  last push left that copy, and the records the copy keeps of components
  found gone that the sync vouches for (``TREE_COPY_STATE_KEY``,
  ``CopyState``). The state is written to say so before each such tree is
  pushed, so a job stopped after the push never leaves a copy trusted that
  the push did not leave. A tree pushed without its copy (a source a breaker
  holds back, a copy that could not be kept) leaves the copy untrusted and
  no longer vouches for a record found gone whose name the tree holds:
  Ardoq is then ahead of the records, and a component may stand elsewhere
  than they say. A copy that cannot be read, that is not trusted, or whose
  digest is another (a store restored or rolled back) names no component,
  what earlier runs found is dropped, and every component of such a kind is
  spared, in Ardoq and in Bronze alike, until a run has written the copy and
  pushed again. A record a copy holds only as kept from an earlier read is
  never taken as saying where a component stands; one it keeps as found
  gone, and vouched for, is, until Ardoq has deleted the component. Any
  other source keeps no such record and costs no write of the state.
- The reference types it owns inside its own tree and stated whole
  (``owned_reference_types``). After the push, the references of those types
  that the sync wrote and two whole reads in a row did not state are removed
  (``tree_references``), within one bound for the run. Not when the aligner or
  the deletion of orphans is switched off, or when the orphan marks could not
  be read: a run that may delete no component deletes no reference either.

A third makes the whole read a gap: that it read something it named no type
for (``untyped_resources``). What the tree lacks may then be of any type, so
every type the source holds, in its tree, its last Bronze copy or Ardoq, is
unread for the run: Ardoq and Bronze keep what the tree lacks, marked as not
read, nothing of the source is marked, deleted or removed, and a name the tree
holds again loses its orphan mark. The source's unread state says so once,
with since when (``unread_kinds.note_held``). The next read that names a type
for everything clears it.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import (
    Any,
    Collection,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    cast,
)

from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.sync.manager_handoff import SyncRunState
from ardoq_sync.sync.tree_references import MAX_TREE_REFERENCE_DELETIONS
from ardoq_sync.sync.unread_kinds import (
    HELD,
    SINCE,
    FoundGone,
    copy_digest,
    folded_kinds,
    folds_case,
    forget_gone,
    found_gone_names,
    held_back_kinds,
    kind_among,
    kinds_by_root,
    kinds_of,
    listed_whole,
    named_roots,
    note_held,
    remember_gone,
    stated_roots,
    stated_unread,
)
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_ALIGNER_ORPHAN_DELETION, FF_FEATURE_MODEL_ALIGNER
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import sanitize_for_log

ListedWhole = Dict[str, Dict[str, str]]
# State key: {"<workspace>|<source>": CopyState.saved()}.
TREE_COPY_STATE_KEY = "tree_copies"
COPY, TRUSTED, GONE, DELETED = "copy", "trusted", "gone", "deleted"


@dataclass(frozen=True)
class CopyState:
    """What the run's state says of one source's Bronze copy: its digest
    (``unread_kinds.copy_digest``); whether the last push of the tree left
    it, as only then does it say where components stand; by kind, the names
    of the records it keeps as found gone that the sync vouches for; and, by
    kind, the names of those Ardoq has deleted since."""

    copy: str
    trusted: bool
    gone: Mapping[str, FrozenSet[str]]
    deleted: Mapping[str, FrozenSet[str]] = field(default_factory=dict[str, FrozenSet[str]])

    @staticmethod
    def read(value: object) -> Optional["CopyState"]:
        """The state's record, or None for anything else: nothing is known."""
        if not is_json_object(value):
            return None
        digest: object = value.get(COPY)
        trusted: object = value.get(TRUSTED)
        if not isinstance(digest, str) or not isinstance(trusted, bool):
            return None
        return CopyState.of(
            digest, trusted, _by_kind(value.get(GONE)), _by_kind(value.get(DELETED))
        )

    @staticmethod
    def of(
        digest: str,
        trusted: bool,
        gone: Mapping[str, Collection[str]],
        deleted: Optional[Mapping[str, Collection[str]]] = None,
    ) -> "CopyState":
        return CopyState(digest, trusted, _frozen(gone), _frozen(deleted or {}))

    def saved(self) -> Dict[str, Any]:
        return {
            COPY: self.copy,
            TRUSTED: self.trusted,
            GONE: {kind: sorted(self.gone[kind]) for kind in sorted(self.gone)},
            DELETED: {kind: sorted(self.deleted[kind]) for kind in sorted(self.deleted)},
        }


def _by_kind(value: object) -> Dict[str, Collection[str]]:
    """By kind, the names a saved map holds; nothing of any other value."""
    held: Dict[str, Collection[str]] = {}
    for kind, names in value.items() if is_json_object(value) else ():
        if is_json_array(names):
            held[str(kind)] = [name for name in names if isinstance(name, str)]
    return held


def _frozen(names: Mapping[str, Collection[str]]) -> Dict[str, FrozenSet[str]]:
    return {str(kind): frozenset(held) for kind, held in names.items() if held}


def _owned(value: object) -> Tuple[ReferenceType, ...]:
    """The reference types a report names as owned, or none when it names them
    in no tuple."""
    return cast(Tuple[ReferenceType, ...], value) if isinstance(value, tuple) else ()


class TreeGaps:
    """One run's record of where each source's read was whole, and the
    clean-up of the references its trees no longer state. It logs through the
    run's logger."""

    def __init__(self, state: SyncRunState) -> None:
        self._state = state
        # By source, and by kind it could not list under some roots alone,
        # the components that may be taken for gone, each with its root.
        self._listed: Dict[str, ListedWhole] = {}
        # By source, the references left because the sync did not write them.
        self._by_hand: Dict[str, int] = {}
        # By source, what the state is to say of the Bronze copy this run
        # wrote once its tree is pushed, and whether the source said nothing
        # per root this run, so that its record then goes.
        self._written: Dict[str, Tuple[CopyState, bool]] = {}
        # By source and kind, the components the aligner deleted in this run's push.
        self._deleted: Dict[str, Dict[str, Sequence[str]]] = {}
        # By source that read something of no type, every type it holds this run.
        self._every: Dict[str, FrozenSet[str]] = {}
        # By source that held records back, the types they may be of.
        self._untold: Dict[str, FrozenSet[str]] = {}

    def start_run(self) -> None:
        self._listed, self._by_hand, self._written, self._deleted = {}, {}, {}, {}
        self._every, self._untold = {}, {}
        self._state.tree_references_removed = {}

    @staticmethod
    def _key(connector: SourceConnector) -> str:
        return f"{connector.get_ardoq_workspace_id()}|{connector.source_name}"

    @staticmethod
    def _names_roots(connector: SourceConnector) -> bool:
        return bool(named_roots(connector.read_report().unread_resource_types_by_root))

    def takes_part(self, connector: SourceConnector) -> bool:
        """Whether the run keeps a record of ``connector``'s Bronze copy: when
        the source says this run what it read under each of its roots, as a
        cloud that reads several regions does, or the state holds one from an
        earlier run. Any other source is left as it was before: no record,
        and no write of the state but the run's own."""
        return self._key(connector) in self._state.tree_copies or self._names_roots(connector)

    def stated(self, connector: SourceConnector) -> Tuple[FrozenSet[str], Dict[str, Set[str]]]:
        """Every kind ``connector`` could not list this run, and for a kind it
        could not list under some of its trees alone, the ids of their roots.
        Every kind a source holds (``hold_every_type``), or that what it held
        back may be of (``hold_untold_types``), is unread everywhere."""
        report = connector.read_report()
        return stated_unread(
            kinds_of(report.unread_resource_types)
            | self._every.get(connector.source_name, frozenset())
            | self.untold(connector.source_name),
            report.unread_resource_types_by_root,
        )

    def hold_every_type(
        self, connector: SourceConnector, nodes: Sequence[ResourceNode], now: datetime
    ) -> None:
        """Notes every type ``connector`` holds this run, those of ``nodes``, its
        tree as read, and of its last Bronze copy, when it read something it
        named no type for: all are unread for the run (``stated``), the aligner
        spares those Ardoq alone holds (``holds_every_type``), and the source's
        unread state says so, from ``now`` or the run that began it. For any
        other read, nothing: the next read that names every type clears it."""
        source = connector.source_name
        untyped: object = connector.read_report().untyped_resources
        if type(untyped) is not int or untyped <= 0:
            self._every.pop(source, None)
            self._forget_hold(connector)
            return
        kinds, _ = self._kinds_held(source, nodes)
        self._every[source] = frozenset(kinds)
        fold = folds_case(connector)
        own = folded_kinds(self._named(connector), fold)
        entry: object = self._state.unread_kinds.setdefault(self._key(connector), {})
        if is_json_object(entry):
            alone = {kind for kind in kinds if kind_among(own, kind, fold) is None}
            note_held(entry, untyped, alone, now, fold)

    def hold_untold_types(self, connector: SourceConnector, nodes: Sequence[ResourceNode]) -> None:
        """Notes every type the records ``connector`` held back may be of: those of
        ``nodes``, its tree as read, and of its last Bronze copy, but for the
        types its report rules out, and those the last run found in Ardoq alone and
        kept (``held_back_kinds``). They are unread for the run (``stated``). With
        a last copy that cannot be read, a type Ardoq alone holds could not be
        named, so the source's every type is held (``holds_every_type``)."""
        source = connector.source_name
        untold = connector.read_report().untold_types
        if untold is None or source in self._every:
            return
        kinds, copy_read = self._kinds_held(source, nodes)
        kinds |= held_back_kinds(self._state.unread_kinds.get(self._key(connector)))
        if copy_read:
            self._untold[source] = frozenset(kinds - untold.but_for)
        else:
            self._every[source] = frozenset(kinds)

    def untold(self, source: str) -> FrozenSet[str]:
        """The types that what ``source`` held back this run may be of."""
        return self._untold.get(source, frozenset())

    def _kinds_held(self, source: str, nodes: Sequence[ResourceNode]) -> Tuple[Set[str], bool]:
        """The types of ``nodes`` and of ``source``'s last Bronze copy, and whether
        that copy could be read; why it could not is said."""
        kinds = {node.resource_type for node in nodes if node.resource_type}
        try:
            previous: object = self._state.store.read_source_raw(f"{source}_tree")
        except Exception as e:
            # Keeping the copy reads it again, and holds it back when it cannot.
            self._state.log.error(
                "[%s] The last Bronze copy could not be read for the types it holds: %s",
                sanitize_for_log(source, 64),
                sanitize_for_log(e),
            )
            return kinds, False
        for record in previous if is_json_array(previous) else ():
            kind: object = record.get("resource_type") if is_json_object(record) else None
            if isinstance(kind, str) and kind:
                kinds.add(kind)
        return kinds, True

    @staticmethod
    def _named(connector: SourceConnector) -> FrozenSet[str]:
        """The kinds ``connector`` itself says it could not list, anywhere."""
        report = connector.read_report()
        by_root = kinds_by_root(report.unread_resource_types_by_root)
        named = kinds_of(report.unread_resource_types)
        return named.union(*by_root.values())

    def _forget_hold(self, connector: SourceConnector) -> None:
        """Drops what the source's unread state says of a hold: this read
        named a type for everything."""
        key = self._key(connector)
        entry: object = self._state.unread_kinds.get(key)
        if is_json_object(entry) and HELD in entry:
            del entry[HELD]
            if not entry:
                del self._state.unread_kinds[key]

    def holds_every_type(self, source: str) -> bool:
        """Whether ``source`` read something it named no type for this run."""
        return source in self._every

    def held_since(self, connector: SourceConnector) -> Optional[str]:
        """For a source that read something it named no type for this run, the
        day since which its reads have (``note_held``), or "" when the state
        does not say; None for any other read."""
        if not self.holds_every_type(connector.source_name):
            return None
        entry: object = self._state.unread_kinds.get(self._key(connector))
        held: object = entry.get(HELD) if is_json_object(entry) else None
        since: object = held.get(SINCE) if is_json_object(held) else None
        return since[:10] if isinstance(since, str) else ""

    def place(
        self, connector: SourceConnector, nodes: Sequence[ResourceNode], entry: Dict[str, Any]
    ) -> Optional[ListedWhole]:
        """Settles, before this run's Bronze copy replaces the last, which
        components of the kinds ``connector`` could not list under some roots
        alone may be taken for gone: by kind, their names. ``nodes`` is the
        tree as it was read and ``entry`` the source's unread state. None when
        no kind is so named. With a last copy that is not the one the last
        push left, no name is given and what earlier runs found is dropped."""
        source = connector.source_name
        _, scopes = self.stated(connector)
        if not scopes:
            return None
        roots = frozenset(node.id for node in nodes if node.parent_id is None)
        previous = self._trusted_copy(connector)
        if previous is None:
            forget_gone(entry)
        self._listed[source] = listed_whole(previous, scopes, roots, entry)
        return self._listed[source]

    def _trusted_copy(self, connector: SourceConnector) -> Optional[object]:
        """The source's last Bronze copy when it is the one the last push
        left, by its digest; None otherwise, and why is said."""
        source = connector.source_name
        held = CopyState.read(self._state.tree_copies.get(self._key(connector)))
        why = "no push is known to have left it"
        if held is not None and held.trusted:
            try:
                previous: object = self._state.store.read_source_raw(f"{source}_tree")
            except Exception as e:
                previous, why = None, f"it could not be read: {sanitize_for_log(e)}"
            else:
                read = copy_digest(previous)
                if read == held.copy:
                    return previous
                why = (
                    "it holds something that is not a record, or an id twice"
                    if read is None
                    else "it is not the copy the last push left"
                )
        self._state.log.warning(
            "[%s] The last Bronze copy is not used to tell what is gone, so every "
            "component of a kind that was not listed everywhere is kept this run: %s.",
            sanitize_for_log(source, 64),
            why,
        )
        return None

    def gone(self, source: str) -> Optional[ListedWhole]:
        """What ``place`` settled for ``source`` this run, or nothing."""
        return self._listed.get(source)

    def found_gone(
        self, connector: SourceConnector, previous: object, records: object, day: str
    ) -> Optional[FoundGone]:
        """What this run does with the records ``previous``, the source's last
        Bronze copy, keeps of components found gone (``lost_records``); None
        for a source that does not take part, which keeps none. Those the
        state vouches for in that very copy stay so; one ``records``, this
        run's copy, holds again under its root goes, as one Ardoq has deleted
        does. A run that may delete nothing keeps no record found gone anew:
        nothing would ever take it away. What the aligner, when it ran, found
        gone (``remember_gone``) names the component for a run that may delete
        again; anything else is spared until its kind is listed under every
        root."""
        if not self.takes_part(connector):
            return None
        stated = stated_roots(records)
        anew = self._may_delete()
        held = CopyState.read(self._state.tree_copies.get(self._key(connector)))
        if held is None or copy_digest(previous) != held.copy:
            return FoundGone(day, stated, anew=anew)
        return FoundGone(day, stated, held.gone, held.deleted, anew)

    def copy_written(self, connector: SourceConnector, records: object) -> None:
        """Notes the Bronze copy this run wrote for a source that takes part,
        and has the saved state say at once that it is the copy, not yet
        trusted: a job stopped after the push then leaves the copy's records
        found gone vouched for, and no copy trusted. It is trusted once the
        tree is pushed (``settle``)."""
        if not self.takes_part(connector):
            return
        source, key = connector.source_name, self._key(connector)
        digest = copy_digest(records)
        if digest is None:
            # Where its records stand cannot be told: nothing is kept of it.
            self._written.pop(source, None)
            self._state.tree_copies.pop(key, None)
            self._save_ahead(source, key, None)
            return
        written = CopyState.of(digest, False, found_gone_names(records))
        self._written[source] = (written, not self._names_roots(connector))
        self._state.tree_copies[key] = written.saved()
        self._save_ahead(source, key, written)

    def before_push_without_copy(
        self, connector: SourceConnector, nodes: Sequence[ResourceNode]
    ) -> bool:
        """Has the saved state say, before ``connector``'s tree is pushed
        without its Bronze copy, that the copy is not what Ardoq holds and no
        longer vouches for a record found gone whose name the tree holds.
        False when that could not be written: the tree is then not pushed, as
        a job stopped after it would leave the state saying more than is so,
        and why is said."""
        key = self._key(connector)
        held = CopyState.read(self._state.tree_copies.get(key))
        if held is None or not self.takes_part(connector):
            return True
        names = frozenset(node.name for node in nodes)
        after = CopyState.of(
            held.copy,
            False,
            {kind: held.gone[kind] - names for kind in held.gone},
            held.deleted,
        )
        if after == held:
            return True
        if self._save_ahead(connector.source_name, key, after):
            self._state.tree_copies[key] = after.saved()
            return True
        if not self._state.publishes:
            # Nothing is pushed where nothing is published (ADR 0072).
            self._state.log.error(
                "[%s] Not kept this run: the sync state could not be written to say "
                "that its Bronze copy is not of this read.",
                sanitize_for_log(connector.source_name, 64),
            )
            return False
        self._state.log.error(
            "[%s] Not pushed this run: its tree would reach Ardoq without its Bronze "
            "copy, and the sync state could not be written to say that copy is no "
            "longer what Ardoq holds.",
            sanitize_for_log(connector.source_name, 64),
        )
        return False

    def _save_ahead(self, source: str, key: str, held: Optional[CopyState]) -> bool:
        """Writes ``held`` for ``key`` into the saved state as it stands, and
        nothing else of this run's; whether that could be done. A record the
        run knew that the saved state holds no more is not written back
        (``copies_taken_away``)."""
        store = self._state.store
        try:
            saved: object = store.load_state()
            if not is_json_object(saved):
                raise IntegrationError("The sync state is not a mapping.")
            found: object = saved.get(TREE_COPY_STATE_KEY)
            copies: Dict[str, Any] = dict(found) if is_json_object(found) else {}
            if key in self._state.tree_copies_known and key not in copies:
                # A restore of the workspace took the record away while the
                # run was going. The state then vouches for no copy, which
                # spares everything, and is left saying so.
                return True
            if held is None:
                copies.pop(key, None)
            else:
                copies[key] = held.saved()
            store.save_state({**saved, TREE_COPY_STATE_KEY: copies})
            if held is not None:
                self._state.tree_copies_known.add(key)
        except Exception as e:
            self._state.log.error(
                "[%s] The sync state could not be written before its tree is %s: %s",
                sanitize_for_log(source, 64),
                "pushed" if self._state.publishes else "kept",
                sanitize_for_log(e),
            )
            return False
        return True

    def settle(self, workspace_id: str, source: str, pushed: bool) -> None:
        """Says, once the push of ``source``'s tree was tried, whether the
        sync's records are what Ardoq now holds: they are when this run wrote
        the Bronze copy and pushed the tree. Otherwise the state says what it
        was made to say before the push, and the next per-root judgement
        spares everything. A source that said nothing per root this run keeps
        no record once its copy is pushed."""
        key = f"{workspace_id}|{source}"
        written = self._written.pop(source, None)
        deleted = self._deleted.pop(source, {})
        if pushed and written is not None:
            copy, said_nothing = written
            if said_nothing:
                self._state.tree_copies.pop(key, None)
                return
            gone = {kind: copy.gone[kind] & frozenset(deleted.get(kind, ())) for kind in copy.gone}
            self._state.tree_copies[key] = CopyState.of(copy.copy, True, copy.gone, gone).saved()
            return
        entry: object = self._state.unread_kinds.get(key)
        if is_json_object(entry):
            forget_gone(entry)

    def listed_whole(self, connector: SourceConnector) -> Optional[Mapping[str, Collection[str]]]:
        """For the aligner: by each kind ``connector`` could not list under some
        roots alone, the names that may be taken for gone. None when it names
        no such kind; and no name at all for a source ``place`` was not asked
        about, as one a breaker holds back: every component is then spared."""
        _, scopes = self.stated(connector)
        if not scopes:
            return None
        listed = self._listed.get(connector.source_name, {})
        return {kind: listed.get(kind, {}) for kind in scopes}

    def remember_gone(
        self,
        workspace_id: str,
        source: str,
        found: object,
        deleted: Optional[Mapping[str, Sequence[str]]] = None,
    ) -> None:
        """Keeps in the source's unread state what the aligner ``found`` gone
        under a root that listed its kind whole, and notes what it
        ``deleted``, by kind, whose records Bronze keeps no longer."""
        self._deleted[source] = dict(deleted or {})
        entry: object = self._state.unread_kinds.get(f"{workspace_id}|{source}")
        listed = self._listed.get(source)
        if not is_json_object(entry):
            return
        if listed is None:
            # Nothing was settled for this push: what earlier runs found may
            # stand elsewhere once it is in Ardoq.
            forget_gone(entry)
            return
        names: Dict[str, Collection[str]] = {}
        for kind, held in found.items() if is_json_object(found) else ():
            if isinstance(held, list):
                names[str(kind)] = [str(name) for name in cast(Sequence[object], held)]
        remember_gone(entry, listed, names)

    def forget_retired(self, live: Collection[str]) -> int:
        """Drops the record of the Bronze copy of every workspace and source
        not in ``live``, those this run is set to read; how many went. A
        source switched off or gone keeps none, and one that comes back
        trusts no copy until it has written one and pushed."""
        retired = [key for key in self._state.tree_copies if key not in live]
        for key in retired:
            del self._state.tree_copies[key]
        return len(retired)

    def _may_delete(self) -> bool:
        flags = self._state.flags
        return (
            # Nothing is deleted where nothing is published (ADR 0072).
            self._state.publishes
            and self._state.orphan_marks is not None
            and flags.is_enabled(FF_FEATURE_MODEL_ALIGNER, default=True)
            and flags.is_enabled(FF_FEATURE_ALIGNER_ORPHAN_DELETION, default=True)
        )

    def remove_unstated_references(
        self,
        connector: SourceConnector,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        day: str,
    ) -> None:
        """Removes the references of the types ``connector`` owns that the sync
        wrote and that its tree, just pushed and read whole, does not state
        between two of its own components, for the second whole read in a row:
        a peering that ended leaves no reference behind. ``day`` is said by
        one found unstated for the first time. Bounded across the run's
        sources; what is left goes in a later run, as does everything when
        the workspace cannot be read. A failure is said and fails nothing."""
        owned = _owned(connector.read_report().owned_reference_types)
        if not owned or not self._may_delete():
            return
        if self.holds_every_type(connector.source_name):
            # What the read lacks may have stated any of them.
            return
        source = connector.source_name
        removed = self._state.tree_references_removed
        left = max(MAX_TREE_REFERENCE_DELETIONS - sum(removed.values()), 0)
        try:
            result = self._state.ardoq.reconcile_tree_references(
                workspace_id, nodes, source, owned, left, day
            )
        except Exception as e:
            self._state.log.error(
                "[%s] The references its tree no longer states could not be removed; "
                "tried again next run: %s",
                sanitize_for_log(source, 64),
                sanitize_for_log(e),
            )
            return
        removed[source] = removed.get(source, 0) + result.deleted
        if result.by_hand:
            self._by_hand[source] = self._by_hand.get(source, 0) + result.by_hand

    def report_removed_references(self) -> None:
        """The run's summary: for each source, the references removed because
        the tree that owns them no longer states them, and those left because
        the sync did not write them, each with a line and an audit event of
        its own, and neither when there is none."""
        removed = self._state.tree_references_removed
        for source in sorted(removed):
            if removed[source] <= 0:
                continue
            self._state.log.info(
                "[%s] Removed %d reference(s) its tree no longer states between its own "
                "components.",
                sanitize_for_log(source, 64),
                removed[source],
            )
            self._state.audit.log(
                "sync.tree_references.removed", source=source, count=removed[source]
            )
        for source in sorted(self._by_hand):
            self._state.log.info(
                "[%s] Left %d reference(s) of the types its tree owns that the tree does "
                "not state and the sync did not write.",
                sanitize_for_log(source, 64),
                self._by_hand[source],
            )
            self._state.audit.log(
                "sync.tree_references.by_hand", source=source, count=self._by_hand[source]
            )


def copies_taken_away(
    copies: Mapping[str, Any], known: Collection[str], on_disk: Mapping[str, Any]
) -> List[str]:
    """The keys of ``copies``, a run's records about to be saved, that the
    run read or wrote ahead (``known``) and that ``on_disk``, the saved state
    now, holds no more. A restore of the workspace took each away while the
    run was going, so that the next run spares everything until a push has
    left its copy; the run's save would put the record back, and with it a
    copy that is not what the restored workspace holds."""
    found: object = on_disk.get(TREE_COPY_STATE_KEY)
    saved: Mapping[str, Any] = found if is_json_object(found) else {}
    return sorted(key for key in copies if key in known and key not in saved)
