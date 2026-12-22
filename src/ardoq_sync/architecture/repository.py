"""Loads the modular architecture repository into one schema version 2 manifest.

Each numbered section (``01-context/`` to ``10-standards/``, ``policies/``) is
read with shared file-count, byte and depth budgets; symlinks are refused and
dotfiles skipped. Element declarations are folded into one manifest that
connectors/architecture_as_code.py validates as it would a single file;
requirements, decisions, the technology catalogue and policy definitions are
traced to elements but not published to Ardoq. Markdown front matter stays a
flat subset of YAML (``key: value`` and ``[a, b]`` lists): it carries a few
labels, not declarations.
"""

import os
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

from ardoq_sync.architecture.c4 import (
    ALLOWED_COMPONENT_KEYS,
    CATALOG_KEYS,
    CATALOG_STATUSES,
    DECLARATION_SUFFIXES,
    ELEMENT_ID_PATTERN,
    LABEL_PATTERN,
    RELATIONSHIP_KEYS,
    SECTION_COMPONENTS,
    SECTION_CONTAINERS,
    SECTION_CONTEXT,
    SECTION_DECISIONS,
    SECTION_DEPLOYMENT,
    SECTION_INFRASTRUCTURE,
    SECTION_INTERFACES,
    SECTION_POLICIES,
    SECTION_REQUIREMENTS,
    SECTION_SECURITY,
    SECTION_STANDARDS,
    ArchitectureDocument,
    ArchitectureRepository,
    C4Error,
    CatalogEntry,
    PolicyDefinition,
    is_yaml_path,
    parse_document,
    refuse_symlink_path,
    unsupported_keys,
)
from ardoq_sync.architecture.technology import (
    is_cpe,
    is_safe_technology_name,
)
from ardoq_sync.models import C4Level
from ardoq_sync.utils.dog_tag import normalize_dog_tag
from ardoq_sync.utils.json_types import is_json_array, is_json_object

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_REPOSITORY_BYTES = 50 * 1024 * 1024
MAX_REPOSITORY_FILES = 5000
MAX_DIRECTORY_DEPTH = 10
MAX_FRONTMATTER_KEYS = 50
MAX_TABLE_ROWS = 10000

_FRONTMATTER_KEY_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_TABLE_SEPARATOR_PATTERN = re.compile(r"^:?-+:?$")
_DECISION_FILE_PATTERN = re.compile(r"^([0-9]{4})-[A-Za-z0-9._-]+\.md$")
# A team, a person or an e-mail address.
_CATALOG_OWNER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@+/-]{0,99}$")

# Canonical name -> accepted directory names. The C4 graphic spells the
# deployment folder in the singular; the plural is common in practice.
_SECTION_DIRECTORIES: Dict[str, Tuple[str, ...]] = {
    SECTION_CONTEXT: (SECTION_CONTEXT,),
    SECTION_CONTAINERS: (SECTION_CONTAINERS,),
    SECTION_COMPONENTS: (SECTION_COMPONENTS,),
    SECTION_DEPLOYMENT: (SECTION_DEPLOYMENT, "04-deployments"),
    SECTION_INFRASTRUCTURE: (SECTION_INFRASTRUCTURE,),
    SECTION_SECURITY: (SECTION_SECURITY,),
    SECTION_INTERFACES: (SECTION_INTERFACES,),
    SECTION_REQUIREMENTS: (SECTION_REQUIREMENTS,),
    SECTION_DECISIONS: (SECTION_DECISIONS,),
    SECTION_STANDARDS: (SECTION_STANDARDS,),
    SECTION_POLICIES: (SECTION_POLICIES,),
}
# First level is the default when an element omits c4Level.
_ELEMENT_SECTION_LEVELS: Dict[str, Tuple[str, ...]] = {
    SECTION_CONTEXT: (C4Level.CONTEXT.value,),
    SECTION_CONTAINERS: (C4Level.CONTAINER.value,),
    SECTION_COMPONENTS: (C4Level.COMPONENT.value, C4Level.CODE.value),
    SECTION_DEPLOYMENT: (C4Level.DEPLOYMENT_NODE.value,),
    SECTION_INFRASTRUCTURE: (C4Level.INFRASTRUCTURE_NODE.value,),
}

INTERFACE_FILE_NAMES = tuple(f"interfaces{suffix}" for suffix in DECLARATION_SUFFIXES)
INTERFACE_FILE_SUFFIXES = tuple(f".interfaces{suffix}" for suffix in DECLARATION_SUFFIXES)

FrontmatterValue = Union[str, List[str]]


def split_frontmatter(text: str, context: str) -> Tuple[Dict[str, FrontmatterValue], str]:
    """Returns (front matter, body). Text without a leading '---' line has no front matter."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        raise C4Error(f"{context}: front matter has no closing '---' line.")
    data: Dict[str, FrontmatterValue] = {}
    for number, line in enumerate(lines[1:end], start=2):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if line[0] in " \t" or stripped.startswith("-"):
            raise C4Error(
                f"{context} line {number}: front matter supports only flat 'key: value' "
                "entries and [a, b] lists."
            )
        key, separator, value = line.partition(":")
        key = key.strip()
        if not separator or not _FRONTMATTER_KEY_PATTERN.fullmatch(key):
            raise C4Error(f"{context} line {number}: expected 'key: value'.")
        if key in data:
            raise C4Error(f"{context} line {number}: duplicate front matter key {key!r}.")
        if len(data) >= MAX_FRONTMATTER_KEYS:
            raise C4Error(f"{context}: front matter has more than {MAX_FRONTMATTER_KEYS} keys.")
        data[key] = _frontmatter_value(value.strip(), f"{context} line {number}")
    return data, "\n".join(lines[end + 1 :])


def _frontmatter_value(value: str, context: str) -> FrontmatterValue:
    if value.startswith("[") and value.endswith("]"):
        return [_unquote(item.strip()) for item in value[1:-1].split(",") if item.strip()]
    if value.startswith(("[", "{", "|", ">", "&", "*", "!")):
        raise C4Error(f"{context}: nested or multi-line YAML values are not supported.")
    return _unquote(value)


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def parse_markdown_table(text: str, context: str) -> List[Dict[str, str]]:
    """Parses the first pipe table in ``text``; header names are lower-cased."""
    header: Optional[List[str]] = None
    separator_seen = False
    rows: List[Dict[str, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped.startswith("|"):
            if header is not None:
                break
            continue
        cells = _split_table_row(stripped)
        if header is None:
            header = [cell.lower() for cell in cells]
            if not all(header) or len(set(header)) != len(header):
                raise C4Error(
                    f"{context} line {number}: table headers must be unique and non-empty."
                )
            continue
        if not separator_seen:
            if len(cells) != len(header) or not all(
                _TABLE_SEPARATOR_PATTERN.fullmatch(cell) for cell in cells
            ):
                raise C4Error(f"{context} line {number}: expected a table separator row.")
            separator_seen = True
            continue
        if len(cells) != len(header):
            raise C4Error(
                f"{context} line {number}: row has {len(cells)} cells; header has {len(header)}."
            )
        rows.append(dict(zip(header, cells, strict=True)))
        if len(rows) > MAX_TABLE_ROWS:
            raise C4Error(f"{context}: table has more than {MAX_TABLE_ROWS} rows.")
    if header is not None and not separator_seen:
        raise C4Error(f"{context}: table has no separator row.")
    return rows


def _split_table_row(line: str) -> List[str]:
    inner = line[1:-1] if line.endswith("|") and len(line) > 1 else line[1:]
    return [cell.replace("\\|", "|").strip() for cell in re.split(r"(?<!\\)\|", inner)]


def first_heading(body: str) -> Optional[str]:
    for line in body.splitlines():
        if line.startswith("# "):
            return line[2:].strip() or None
    return None


class RepositoryReader:
    """Walks one repository, or one CALM bundle, with shared file-count and byte
    budgets."""

    def __init__(self, root: str) -> None:
        refuse_symlink_path(root, root)
        self.root = os.path.realpath(root)
        self.files_seen = 0
        self.bytes_read = 0
        # Declaration path without its extension -> the file read under it.
        self._declarations: Dict[str, str] = {}

    def relative(self, path: str) -> str:
        return os.path.relpath(path, self.root).replace(os.sep, "/")

    def walk(self, directory: str) -> List[str]:
        """Files under ``directory`` in sorted order; symlinks are refused, dotfiles skipped."""
        found: List[str] = []
        stack: List[Tuple[str, int]] = [(directory, 0)]
        while stack:
            current, depth = stack.pop()
            if depth > MAX_DIRECTORY_DEPTH:
                raise C4Error(
                    f"{self.relative(current)} is nested deeper than {MAX_DIRECTORY_DEPTH} levels."
                )
            subdirectories: List[str] = []
            with os.scandir(current) as entries:
                for entry in sorted(entries, key=lambda e: e.name):
                    if entry.name.startswith("."):
                        continue
                    if entry.is_symlink():
                        raise C4Error(
                            f"{self.relative(entry.path)} is a symlink; symlinks are refused."
                        )
                    if entry.is_dir(follow_symlinks=False):
                        subdirectories.append(entry.path)
                    elif entry.is_file(follow_symlinks=False):
                        self.files_seen += 1
                        if self.files_seen > MAX_REPOSITORY_FILES:
                            raise C4Error(
                                "Architecture repository has more than "
                                f"{MAX_REPOSITORY_FILES} files; the next is "
                                f"{self.relative(entry.path)}."
                            )
                        found.append(entry.path)
            stack.extend((path, depth + 1) for path in reversed(subdirectories))
        return sorted(found)

    def read_text(self, path: str) -> str:
        with open(path, "rb") as handle:
            content = handle.read(MAX_FILE_BYTES + 1)
        if len(content) > MAX_FILE_BYTES:
            raise C4Error(f"{self.relative(path)} exceeds the {MAX_FILE_BYTES}-byte size limit.")
        self.bytes_read += len(content)
        if self.bytes_read > MAX_REPOSITORY_BYTES:
            raise C4Error(
                f"Architecture repository exceeds the {MAX_REPOSITORY_BYTES}-byte size limit "
                f"at {self.relative(path)}."
            )
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError as error:
            raise C4Error(f"{self.relative(path)} is not UTF-8: {error}") from error

    def read_declarations(self, path: str, allowed_keys: Iterable[str]) -> Dict[str, Any]:
        """A JSON or YAML declaration file: an object with schemaVersion 2 and known
        list keys. A YAML file may leave schemaVersion out, which means 2."""
        where = self.relative(path)
        stem = os.path.splitext(path)[0]
        if stem in self._declarations:
            raise C4Error(
                f"{where} and {self._declarations[stem]} declare the same file in two "
                "formats; keep one."
            )
        self._declarations[stem] = where
        yaml_format = is_yaml_path(path)
        document = parse_document(self.read_text(path), where, yaml_format)
        if yaml_format and is_json_object(document):
            document.setdefault("schemaVersion", 2)
        if (
            not is_json_object(document)
            or document.get("schemaVersion") != 2
            or type(document.get("schemaVersion")) is not int
        ):
            raise C4Error(f"{where} must be an object with schemaVersion: 2.")
        allowed = set(allowed_keys)
        unknown = set(document) - allowed - {"schemaVersion"}
        if unknown:
            raise C4Error(
                f"{where} has unsupported keys: {sorted(unknown)}; expected {sorted(allowed)}."
            )
        for key in allowed:
            if key in document and not is_json_array(document[key]):
                raise C4Error(f"{where}.{key} must be a list.")
        return document


def load_repository(root: str) -> ArchitectureRepository:
    """Reads a modular architecture repository into one schema version 2 manifest."""
    if not os.path.isdir(root):
        raise C4Error(f"{root!r} is not a directory.")
    reader = RepositoryReader(root)
    sections = resolve_sections(reader.root)
    if not any(name in sections for name in _ELEMENT_SECTION_LEVELS):
        raise C4Error(
            f"{root!r} has none of the C4 element sections {sorted(_ELEMENT_SECTION_LEVELS)}."
        )

    repository = ArchitectureRepository(root=reader.root, manifest={"schemaVersion": 2})
    elements: List[Dict[str, Any]] = []
    risks: List[Any] = []
    deployments: List[Any] = []
    interfaces: List[Any] = []
    policy_exceptions: List[Any] = []

    for section, levels in _ELEMENT_SECTION_LEVELS.items():
        if section not in sections:
            continue
        keys = ("elements", "deployments") if section == SECTION_DEPLOYMENT else ("elements",)
        for path in reader.walk(sections[section]):
            if _is_prose(path):
                continue
            if not path.endswith(DECLARATION_SUFFIXES):
                raise C4Error(
                    f"{reader.relative(path)}: {section} accepts only .json, .yaml, .yml "
                    "and .md files."
                )
            document = reader.read_declarations(path, keys)
            where = reader.relative(path)
            for index, element in enumerate(document.get("elements", [])):
                _add_element(repository, elements, element, levels, where, index)
            deployments.extend(document.get("deployments", []))

    element_ids = set(repository.element_files)

    if SECTION_SECURITY in sections:
        for path in reader.walk(sections[SECTION_SECURITY]):
            if path.endswith(DECLARATION_SUFFIXES):
                document = reader.read_declarations(path, ("risks", "policyExceptions"))
                risks.extend(document.get("risks", []))
                policy_exceptions.extend(document.get("policyExceptions", []))

    if SECTION_INTERFACES in sections:
        for path in reader.walk(sections[SECTION_INTERFACES]):
            name = os.path.basename(path)
            if name in INTERFACE_FILE_NAMES or name.endswith(INTERFACE_FILE_SUFFIXES):
                interfaces.extend(
                    reader.read_declarations(path, ("interfaces",)).get("interfaces", [])
                )

    load_governance_sections(reader, sections, repository, element_ids)

    repository.manifest["components"] = elements
    if risks:
        repository.manifest["risks"] = risks
    if deployments:
        repository.manifest["deployments"] = deployments
    if interfaces:
        repository.manifest["interfaces"] = interfaces
    if policy_exceptions:
        repository.manifest["policyExceptions"] = policy_exceptions
    return repository


def load_governance_sections(
    reader: RepositoryReader,
    sections: Dict[str, str],
    repository: ArchitectureRepository,
    element_ids: Set[str],
) -> None:
    """Reads ``08-requirements/``, ``09-decisions/``, ``10-standards/`` and
    ``policies/`` into ``repository``; a modular repository and a CALM bundle hold
    them alike. Requirements and decisions may trace only to ``element_ids``."""
    if SECTION_REQUIREMENTS in sections:
        repository.requirements = _load_requirements(
            reader, sections[SECTION_REQUIREMENTS], element_ids
        )
    if SECTION_DECISIONS in sections:
        repository.decisions = _load_decisions(reader, sections[SECTION_DECISIONS], element_ids)
    if SECTION_STANDARDS in sections:
        repository.technology_catalog = _load_catalog(reader, sections[SECTION_STANDARDS])
    if SECTION_POLICIES in sections:
        repository.policies = _load_policies(reader, sections[SECTION_POLICIES])


def resolve_sections(root: str) -> Dict[str, str]:
    """Canonical section name -> its directory, for the sections ``root`` holds."""
    sections: Dict[str, str] = {}
    for canonical, names in _SECTION_DIRECTORIES.items():
        present = [name for name in names if os.path.isdir(os.path.join(root, name))]
        if len(present) > 1:
            raise C4Error(f"Use one of {present}, not both.")
        if present:
            path = os.path.join(root, present[0])
            if os.path.islink(path):
                raise C4Error(f"{present[0]} is a symlink; symlinks are refused.")
            sections[canonical] = path
    return sections


def _is_prose(path: str) -> bool:
    return path.endswith(".md")


def _add_element(
    repository: ArchitectureRepository,
    elements: List[Dict[str, Any]],
    element: Any,
    levels: Tuple[str, ...],
    path: str,
    index: int,
) -> None:
    where = f"{path} elements[{index}]"
    # Checked here as well as in the manifest validator so errors name the file.
    if not is_json_object(element):
        raise C4Error(f"{where} must be an object.")
    for key in ("id", "name", "type"):
        if not isinstance(element.get(key), str) or not element[key].strip():
            raise C4Error(f"{where}.{key} must be a non-empty string.")
    element_id = element["id"]
    if not ELEMENT_ID_PATTERN.fullmatch(element_id):
        raise C4Error(f"{where}.id {element_id!r} is not a valid identifier.")
    if element_id in repository.element_files:
        raise C4Error(
            f"Duplicate element id {element_id!r} in {where} and "
            f"{repository.element_files[element_id]}."
        )
    unsupported_keys(element, ALLOWED_COMPONENT_KEYS, where)
    relationships: Any = element.get("relationships", [])
    if is_json_array(relationships):
        for number, relationship in enumerate(relationships):
            if is_json_object(relationship):
                unsupported_keys(
                    relationship, RELATIONSHIP_KEYS, f"{where}.relationships[{number}]"
                )
    level = element.setdefault("c4Level", levels[0])
    if level not in levels:
        raise C4Error(f"{where}.c4Level must be one of {list(levels)} in this section.")
    repository.element_files[element_id] = path
    elements.append(element)


def _element_refs(
    value: Optional[FrontmatterValue], element_ids: Set[str], where: str
) -> Tuple[str, ...]:
    if value is None:
        return ()
    refs = [value] if isinstance(value, str) else value
    unknown = sorted(set(refs) - element_ids)
    if unknown:
        raise C4Error(f"{where} references unknown elements {unknown}.")
    return tuple(refs)


def _optional_label(value: Optional[FrontmatterValue], key: str, where: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not LABEL_PATTERN.fullmatch(value):
        raise C4Error(f"{where}: {key} must be a short label of letters and digits.")
    return value


def _optional_title(value: Optional[FrontmatterValue], body: str, where: str) -> Optional[str]:
    if value is not None and not isinstance(value, str):
        raise C4Error(f"{where}: title must be a string.")
    title = value or first_heading(body)
    return title[:200] if title else None


def _load_requirements(
    reader: RepositoryReader, directory: str, element_ids: Set[str]
) -> List[ArchitectureDocument]:
    documents: List[ArchitectureDocument] = []
    seen_ids: Dict[str, str] = {}
    for path in reader.walk(directory):
        if not path.endswith(".md") or _is_readme(path):
            continue
        where = reader.relative(path)
        frontmatter, body = split_frontmatter(reader.read_text(path), where)
        doc_id = frontmatter.get("id")
        if doc_id is not None:
            if not isinstance(doc_id, str) or not ELEMENT_ID_PATTERN.fullmatch(doc_id):
                raise C4Error(f"{where}: id must be a valid identifier.")
            if doc_id in seen_ids:
                raise C4Error(
                    f"Duplicate requirement id {doc_id!r} in {where} and {seen_ids[doc_id]}."
                )
            seen_ids[doc_id] = where
        documents.append(
            ArchitectureDocument(
                kind="requirement",
                path=where,
                doc_id=doc_id,
                title=_optional_title(frontmatter.get("title"), body, where),
                status=_optional_label(frontmatter.get("status"), "status", where),
                element_ids=_element_refs(frontmatter.get("elements"), element_ids, where),
            )
        )
    return documents


def _load_decisions(
    reader: RepositoryReader, directory: str, element_ids: Set[str]
) -> List[ArchitectureDocument]:
    documents: List[ArchitectureDocument] = []
    seen_ids: Dict[str, str] = {}
    for path in reader.walk(directory):
        if not path.endswith(".md") or _is_readme(path):
            continue
        where = reader.relative(path)
        match = _DECISION_FILE_PATTERN.fullmatch(os.path.basename(path))
        if not match:
            raise C4Error(f"{where}: decision records must be named NNNN-title.md (MADR).")
        doc_id = match.group(1)
        if doc_id in seen_ids:
            raise C4Error(f"Duplicate decision number {doc_id} in {where} and {seen_ids[doc_id]}.")
        seen_ids[doc_id] = where
        frontmatter, body = split_frontmatter(reader.read_text(path), where)
        title = _optional_title(frontmatter.get("title"), body, where)
        if not title:
            raise C4Error(f"{where}: a decision record needs a '# Title' heading.")
        documents.append(
            ArchitectureDocument(
                kind="decision",
                path=where,
                doc_id=doc_id,
                title=title,
                status=_optional_label(frontmatter.get("status"), "status", where),
                element_ids=_element_refs(frontmatter.get("elements"), element_ids, where),
            )
        )
    return documents


def _load_catalog(reader: RepositoryReader, directory: str) -> List[CatalogEntry]:
    entries: List[CatalogEntry] = []
    seen: Dict[str, str] = {}
    # Technology Product key -> the entry that holds it; two standards may not share one,
    # or the canonical model would make them one entity.
    products: Dict[str, str] = {}
    for path in reader.walk(directory):
        if _is_readme(path):
            continue
        where = reader.relative(path)
        if path.endswith(DECLARATION_SUFFIXES):
            rows: List[Any] = reader.read_declarations(path, ("technologies",)).get(
                "technologies", []
            )
            strict = True
        elif path.endswith(".md"):
            _, body = split_frontmatter(reader.read_text(path), where)
            rows = list(parse_markdown_table(body, where))
            # Human-maintained tables often carry extra columns such as owner.
            strict = False
        else:
            raise C4Error(
                f"{where}: {SECTION_STANDARDS} accepts only .json, .yaml, .yml and .md files."
            )
        for index, row in enumerate(rows):
            entry = _catalog_entry(row, f"{where} technologies[{index}]", where, strict)
            key = entry.name.lower()
            if key in seen:
                raise C4Error(
                    f"Technology {entry.name!r} is catalogued in {where} and {seen[key]}."
                )
            seen[key] = where
            if entry.trmp is not None:
                if entry.trmp in products:
                    raise C4Error(
                        f"Technology Product key {entry.trmp} is given to "
                        f"{products[entry.trmp]!r} and {entry.name!r}; each standard has "
                        "its own."
                    )
                products[entry.trmp] = entry.name
            entries.append(entry)
    return entries


def _catalog_entry(row: Any, where: str, path: str, strict: bool) -> CatalogEntry:
    if not is_json_object(row):
        raise C4Error(f"{where} must be an object.")
    unknown = set(row) - CATALOG_KEYS
    if strict and unknown:
        raise C4Error(f"{where} has unsupported keys: {sorted(unknown)}.")
    name, status = row.get("name"), row.get("status")
    if not isinstance(name, str) or not is_safe_technology_name(name):
        raise C4Error(f"{where}.name is not a valid technology name.")
    if not isinstance(status, str) or status.lower() not in CATALOG_STATUSES:
        raise C4Error(f"{where}.status must be one of {list(CATALOG_STATUSES)}.")
    # Markdown tables have every column; an empty cell means not set.
    cpe = row.get("cpe") or None
    if cpe is not None and not is_cpe(cpe):
        raise C4Error(f"{where}.cpe must be a CPE 2.3 name (cpe:2.3:...).")
    replacement = row.get("replacement") or None
    if replacement is not None and not is_safe_technology_name(replacement):
        raise C4Error(f"{where}.replacement is not a valid technology name.")
    owner = row.get("owner") or None
    if owner is not None and not (
        isinstance(owner, str) and _CATALOG_OWNER_PATTERN.fullmatch(owner)
    ):
        raise C4Error(f"{where}.owner must be a team, person or e-mail of 1-100 characters.")
    return CatalogEntry(
        name=name,
        status=status.lower(),
        path=path,
        cpe=cpe,
        replacement=replacement,
        owner=owner,
        trmp=_catalog_trmp(row.get("trmp") or None, where),
    )


def _catalog_trmp(value: object, where: str) -> Optional[str]:
    """A catalogued standard's Technology Product key, upper-cased; None when unset."""
    if value is None:
        return None
    key = normalize_dog_tag(value)
    if not key.startswith("TRMP"):
        raise C4Error(f"{where}.trmp must be a Technology Product key: TRMP and 5 or more digits.")
    return key


def _load_policies(reader: RepositoryReader, directory: str) -> List[PolicyDefinition]:
    policies: List[PolicyDefinition] = []
    seen: Dict[str, str] = {}
    for path in reader.walk(directory):
        if not path.endswith(DECLARATION_SUFFIXES):
            continue  # Prose and other policy languages are kept, not read.
        where = reader.relative(path)
        for index, raw in enumerate(
            reader.read_declarations(path, ("policies",)).get("policies", [])
        ):
            item = f"{where} policies[{index}]"
            if not is_json_object(raw):
                raise C4Error(f"{item} must be an object.")
            policy_id, description = raw.get("id"), raw.get("description")
            if not isinstance(policy_id, str) or not ELEMENT_ID_PATTERN.fullmatch(policy_id):
                raise C4Error(f"{item}.id must be a valid identifier.")
            if not isinstance(description, str) or not description.strip():
                raise C4Error(f"{item}.description must be a non-empty string.")
            if policy_id in seen:
                raise C4Error(
                    f"Duplicate policy id {policy_id!r} in {where} and {seen[policy_id]}."
                )
            seen[policy_id] = where
            rule = {k: v for k, v in raw.items() if k not in ("id", "description")}
            policies.append(PolicyDefinition(policy_id, description, where, rule))
    return policies


def _is_readme(path: str) -> bool:
    return os.path.basename(path).lower() == "readme.md"
