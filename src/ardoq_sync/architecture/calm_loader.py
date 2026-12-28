"""Reads a FINOS CALM document or bundle, offline, into a schema version 2 manifest.

A document is a JSON or strict YAML file holding ``$schema``; a bundle is a
directory holding ``architectures/``, with ``decorators/``, ``controls/`` and the
optional ``08-requirements/``, ``09-decisions/``, ``10-standards/`` and
``policies/`` of a modular repository. A bundle is read with the repository's
budgets (5 MiB a file, 50 MiB and 5,000 files a bundle, 10 levels), symlinks
refused and dot entries skipped, and any failure fails the whole source.

Nothing is fetched (ADR 0029). A URI resolves to an identifier pinned in the code,
a control URI of the pinned CCC catalogue, an entry of the bundle's pinned-URL
file in ``controls/``, or a file inside the source's root reached through no
symlink. Relative URIs resolve against the bundle root, or a document's directory.
"""

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple, Union

from ardoq_sync.architecture.c4 import (
    DECLARATION_SUFFIXES,
    SECTION_COMPONENTS,
    SECTION_CONTAINERS,
    SECTION_CONTEXT,
    SECTION_DEPLOYMENT,
    SECTION_INFRASTRUCTURE,
    SECTION_INTERFACES,
    SECTION_SECURITY,
    ArchitectureRepository,
    C4Error,
    contained_file_path,
    is_yaml_path,
    parse_document,
    refuse_symlink_path,
)
from ardoq_sync.architecture.c4 import closed_object as closed
from ardoq_sync.architecture.calm_controls import declared_control_id, pinned_control_from_uri
from ardoq_sync.architecture.calm_decorators import (
    DecoratorEffects,
    apply_decorators,
    parse_decorators,
)
from ardoq_sync.architecture.calm_model import (
    HTTPS_URI,
    MAX_NAME_LENGTH,
    MAX_URI_LENGTH,
    CalmDecorator,
    CalmDocument,
    CalmModel,
    assemble,
    parse_architecture,
    text,
)
from ardoq_sync.architecture.calm_projection import (
    FLOWS_TO,
    USES,
    connections_without_flow,
    project,
)
from ardoq_sync.architecture.repository import (
    RepositoryReader,
    load_governance_sections,
    resolve_sections,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object

ARCHITECTURES = "architectures"
DECORATORS = "decorators"
CONTROLS = "controls"
PINNED_URL_FILES = tuple(f"pinned-urls{suffix}" for suffix in DECLARATION_SUFFIXES)
MAX_PINNED_URLS = 1000
# The modular repository's element sections; a bundle holding one is ambiguous.
C4_SECTIONS = (
    SECTION_CONTEXT,
    SECTION_CONTAINERS,
    SECTION_COMPONENTS,
    SECTION_DEPLOYMENT,
    SECTION_INFRASTRUCTURE,
    SECTION_SECURITY,
    SECTION_INTERFACES,
)
_REQUIREMENT_DOCUMENT_KEYS = frozenset(
    {
        "$schema",
        "$id",
        "title",
        "type",
        "properties",
        "required",
        "additionalProperties",
        "control-id",
        "name",
        "description",
    }
)
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def is_calm_document(document: Any) -> bool:
    """A decoded file is a CALM document when it holds ``$schema``; a schema version
    1 or 2 manifest never does, so this cannot change how one reads."""
    return is_json_object(document) and "$schema" in document


def is_calm_bundle(path: str) -> bool:
    if os.path.islink(path.rstrip("/\\") or path):
        return False
    return os.path.isdir(path) and os.path.lexists(os.path.join(path, ARCHITECTURES))


@dataclass
class CalmSource:
    """A CALM source as the connector validates it: its manifest, its model, its
    root and, for a bundle, the repository sections it holds."""

    manifest: Dict[str, Any]
    model: CalmModel
    root: str
    repository: Optional[ArchitectureRepository] = None


@dataclass
class _References:
    """Resolves a source's URIs offline and remembers the files they named."""

    reader: RepositoryReader
    pinned: Dict[str, str] = field(default_factory=dict[str, str])
    documents: Dict[str, Any] = field(default_factory=dict[str, Any])
    architectures: Set[str] = field(default_factory=set[str])
    # Real path -> (size, modification time) of each file named, taken before it is read,
    # so a change made while the source is read is seen the next time it is checked.
    referenced: Dict[str, Tuple[int, int]] = field(default_factory=dict[str, Tuple[int, int]])
    # Relative paths already found contained: many requirements may name one file.
    checked: Set[str] = field(default_factory=set[str])

    @property
    def root(self) -> str:
        return self.reader.root

    def contained(self, relative: str, where: str) -> str:
        """``relative`` when it names a file inside the root through no symlink."""
        if relative in self.checked:
            return relative
        real = contained_file_path(self.root, relative, where, kind="CALM")
        status = os.stat(real)
        self.referenced[real] = (status.st_size, status.st_mtime_ns)
        self.checked.add(relative)
        return relative

    def local(self, url: str, where: str) -> str:
        """The file a URL stands for: its pinned-URL entry, or the relative path itself."""
        if url in self.pinned:
            return self.contained(self.pinned[url], where)
        if _SCHEME.match(url):
            raise C4Error(
                f"{where} {url[:200]!r} is not pinned: list it in {CONTROLS}/pinned-urls.json "
                "or name a file inside the source. Nothing is fetched."
            )
        return self.contained(url, where)

    def load(self, relative: str) -> Any:
        if relative not in self.documents:
            path = os.path.join(self.root, relative)
            self.documents[relative] = parse_document(
                self.reader.read_text(path), relative, is_yaml_path(relative)
            )
        return self.documents[relative]

    def document_file(self, url: str, where: str) -> str:
        return self.local(url, where)

    def requirement_control_id(self, url: str, where: str) -> Optional[str]:
        pinned = pinned_control_from_uri(url, where)
        if pinned is not None:
            return pinned
        relative = self.local(url, where)
        record = closed(self.load(relative), _REQUIREMENT_DOCUMENT_KEYS, relative)
        name_val = record.get("name") if "name" in record else record.get("title")
        text(name_val, f"{relative}.name", MAX_NAME_LENGTH)
        text(record.get("description"), f"{relative}.description")
        if "control-id" not in record:
            return None
        where_id = f"{relative}.control-id"
        return declared_control_id(
            text(record.get("control-id"), where_id, MAX_NAME_LENGTH), where_id
        )

    def configuration(self, url: str, where: str) -> Mapping[str, Any]:
        relative = self.local(url, where)
        document = self.load(relative)
        if not is_json_object(document):
            raise C4Error(f"{relative} must be a configuration object.")
        return document

    def architecture_target(self, url: str, where: str) -> str:
        relative = self.local(url, where)
        if relative not in self.architectures:
            raise C4Error(f"{where} {url[:200]!r} names no architecture document of the source.")
        return relative

    def pin(self, path: str) -> None:
        """Reads the pinned-URL file: ``pinnedUrls``, a list of ``{url, path}``."""
        relative = self.reader.relative(path)
        record = closed(self.load(relative), frozenset({"pinnedUrls"}), relative)
        entries = record.get("pinnedUrls")
        if not is_json_array(entries) or len(entries) > MAX_PINNED_URLS:
            raise C4Error(f"{relative}.pinnedUrls must be a list of at most {MAX_PINNED_URLS}.")
        for index, raw in enumerate(entries):
            where = f"{relative}.pinnedUrls[{index}]"
            entry = closed(raw, frozenset({"url", "path"}), where)
            url = entry.get("url")
            if not isinstance(url, str) or not HTTPS_URI.fullmatch(url):
                raise C4Error(
                    f"{where}.url must be an https URL of at most {MAX_URI_LENGTH} characters."
                )
            if url in self.pinned:
                raise C4Error(f"{where}.url {url[:200]!r} is pinned twice.")
            relative_path = entry.get("path")
            if not isinstance(relative_path, str):
                raise C4Error(f"{where}.path must be a path relative to the bundle root.")
            self.pinned[url] = self.contained(relative_path, f"{where}.path")


def _folder(root: str, name: str) -> Optional[str]:
    path = os.path.join(root, name)
    if os.path.islink(path):
        raise C4Error(f"{name} is a symlink; symlinks are refused.")
    return path if os.path.isdir(path) else None


def _declarations(
    reader: RepositoryReader, folder: Optional[str], name: str, allow_rego: bool = False
) -> List[str]:
    """The JSON and YAML files of a bundle folder; Markdown (and .rego in controls/)
    is skipped."""
    if folder is None:
        return []
    found: List[str] = []
    for path in reader.walk(folder):
        if path.endswith(".md") or (allow_rego and path.endswith(".rego")):
            continue
        if not path.endswith(DECLARATION_SUFFIXES):
            allowed = (
                ".json, .yaml, .yml, .rego and .md" if allow_rego else ".json, .yaml, .yml and .md"
            )
            raise C4Error(f"{reader.relative(path)}: {name}/ accepts only {allowed} files.")
        found.append(path)
    return found


def _source(
    references: _References,
    documents: List[CalmDocument],
    decorators: List[CalmDecorator],
    default_uses: Union[int, str] = USES,
    default_flows_to: Union[int, str] = FLOWS_TO,
) -> CalmSource:
    model = assemble(documents, decorators, references.referenced)
    effects = apply_decorators(decorators, documents) if decorators else DecoratorEffects()
    model.connections_without_flow = connections_without_flow(model, effects, default_uses)
    return CalmSource(
        project(model, effects, default_uses=default_uses, default_flows_to=default_flows_to),
        model,
        references.root,
    )


def load_calm_document(
    path: str,
    document: Any,
    default_uses: Union[int, str] = USES,
    default_flows_to: Union[int, str] = FLOWS_TO,
) -> CalmSource:
    """A single CALM document already decoded from ``path``."""
    refuse_symlink_path(path, path)
    reader = RepositoryReader(os.path.dirname(os.path.abspath(path)))
    references = _References(reader)
    parsed = parse_architecture(document, os.path.basename(path), references)
    return _source(references, [parsed], [], default_uses, default_flows_to)


def load_calm_bundle(
    root: str,
    default_uses: Union[int, str] = USES,
    default_flows_to: Union[int, str] = FLOWS_TO,
) -> CalmSource:
    """A CALM bundle directory, with its repository sections."""
    refuse_symlink_path(root, root)
    if not os.path.isdir(root):
        raise C4Error(f"{root!r} is not a directory.")
    reader = RepositoryReader(root)
    sections = resolve_sections(reader.root)
    mixed = sorted(section for section in C4_SECTIONS if section in sections)
    if mixed:
        raise C4Error(
            f"{root!r} holds both {ARCHITECTURES}/ and the C4 sections {mixed}; a source is "
            "a CALM bundle or a modular repository, not both."
        )
    architectures = _folder(reader.root, ARCHITECTURES)
    if architectures is None:
        raise C4Error(f"{root!r} has no {ARCHITECTURES}/ directory.")
    references = _References(reader)
    controls = _declarations(reader, _folder(reader.root, CONTROLS), CONTROLS, allow_rego=True)
    pinned = [path for path in controls if os.path.basename(path) in PINNED_URL_FILES]
    if len(pinned) > 1:
        raise C4Error(f"Use one pinned-URL file in {CONTROLS}/, not {len(pinned)}.")
    for path in pinned:
        references.pin(path)
    for path in controls:
        # Every control document is decoded now, so a malformed one fails the source
        # whether or not anything names it.
        references.load(reader.relative(path))
    paths = _declarations(reader, architectures, ARCHITECTURES)
    references.architectures = {reader.relative(path) for path in paths}
    documents: List[CalmDocument] = []
    for path in paths:
        relative = reader.relative(path)
        decoded = parse_document(reader.read_text(path), relative, is_yaml_path(path))
        documents.append(parse_architecture(decoded, relative, references))
    versions = {document.path: document.version for document in documents}
    decorators: List[CalmDecorator] = []
    for path in _declarations(reader, _folder(reader.root, DECORATORS), DECORATORS):
        relative = reader.relative(path)
        decoded = parse_document(reader.read_text(path), relative, is_yaml_path(path))
        decorators.extend(
            parse_decorators(decoded, relative, references.architecture_target, versions)
        )
    source = _source(references, documents, decorators, default_uses, default_flows_to)
    repository = ArchitectureRepository(
        root=reader.root,
        manifest=source.manifest,
        element_files={node.unique_id: node.document for node in source.model.nodes.values()},
    )
    load_governance_sections(reader, sections, repository, set(source.model.nodes))
    source.repository = repository
    return source


class _InMemoryReferences:
    """Offline CALM reference resolver for in-memory API payloads: allows pinned CCC
    control and AIGF mitigation URIs only and refuses all local or external file resolution."""

    @staticmethod
    def document_file(url: str, where: str) -> str:
        raise C4Error(
            f"{where} {url[:200]!r} cannot reference local files in an in-memory API check."
        )

    @staticmethod
    def requirement_control_id(url: str, where: str) -> Optional[str]:
        pinned = pinned_control_from_uri(url, where)
        if pinned is not None:
            return pinned
        raise C4Error(
            f"{where} {url[:200]!r} is not a pinned CCC control or AIGF mitigation URI; "
            "local files are refused in an in-memory API check."
        )

    @staticmethod
    def configuration(url: str, where: str) -> Mapping[str, Any]:
        raise C4Error(
            f"{where} {url[:200]!r} cannot reference config files in an in-memory API check."
        )


def project_calm_in_memory(
    document: Any,
    where: str = "<api>",
    default_uses: Union[int, str] = USES,
    default_flows_to: Union[int, str] = FLOWS_TO,
) -> Tuple[Dict[str, Any], CalmModel]:
    """Validates and projects an in-memory CALM 1.2/1.3 document without filesystem access."""
    parsed = parse_architecture(document, where, _InMemoryReferences())
    model = assemble([parsed], ())
    model.connections_without_flow = connections_without_flow(
        model, DecoratorEffects(), default_uses
    )
    manifest = project(
        model,
        DecoratorEffects(),
        default_uses=default_uses,
        default_flows_to=default_flows_to,
    )
    return manifest, model


def load_calm(
    path: str,
    document: Any = None,
    default_uses: Union[int, str] = USES,
    default_flows_to: Union[int, str] = FLOWS_TO,
) -> CalmSource:
    """The bundle at ``path``, or the document decoded from it when ``document`` is given."""
    if document is not None:
        return load_calm_document(path, document, default_uses, default_flows_to)
    return load_calm_bundle(path, default_uses, default_flows_to)


def source_kind(model: Optional[CalmModel], bundle: bool) -> Optional[str]:
    """How the validation command names a CALM source; None for any other."""
    if model is None:
        return None
    return f"CALM {model.version} {'bundle' if bundle else 'document'}"
