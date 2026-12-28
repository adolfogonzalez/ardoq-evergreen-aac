"""The rules of how an application is built, read from ``rules.json`` (ADR 0075).

One data file says where the technologies of an application are looked for:
which C4 levels are its parts, how far below it they are looked for, which
relationships lead to what runs it, which names are one technology, which
libraries are a technology and no client of one, and which
resource types of a cloud report the engine, runtime or platform they run. The
Gold views, their comments and the one field a cloud source keeps for them are
built from it, so a change of the file changes all of them together.

Every value of the file ends in the text of a statement or of a check, so each
is held to a closed vocabulary or to a strict pattern when the file is read.
The module reads no configuration and no network.
"""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.utils.json_types import is_json_array, is_json_object

RULES_FILE = "rules.json"

DECLARED = "declared"
REPOSITORY = "repository"
CONTAINER_IMAGE = "container image"
INSTALLED_SOFTWARE = "installed software"
CLOUD_SERVICE = "cloud service"
# The closed vocabulary of where a technology was found, in the views' order.
WHERE_FOUND: Tuple[str, ...] = (
    DECLARED,
    REPOSITORY,
    CONTAINER_IMAGE,
    INSTALLED_SOFTWARE,
    CLOUD_SERVICE,
)

# What a row rests on: an architecture file says so, or a source found it.
BASIS_DECLARED = "declared"
BASIS_DISCOVERED = "discovered"

KIND_TECHNOLOGY = "technology"
KIND_LANGUAGE = "language"
KIND_LIBRARY = "library"
KIND_DATABASE_ENGINE = "database engine"
KIND_RUNTIME = "runtime"
KIND_PLATFORM = "platform"
# What a technology is. The first three, a container image and installed
# software are the views' own; a cloud service is one of the last three.
CLOUD_KINDS: Tuple[str, ...] = (KIND_DATABASE_ENGINE, KIND_RUNTIME, KIND_PLATFORM)
TECHNOLOGY_KINDS: Tuple[str, ...] = (
    KIND_TECHNOLOGY,
    KIND_LANGUAGE,
    KIND_LIBRARY,
    CONTAINER_IMAGE,
    INSTALLED_SOFTWARE,
    *CLOUD_KINDS,
)

NOT_REPORTED = "Not reported"

# The field a cloud source keeps the version of a service under, where the
# source keeps no other property of the resource.
SERVICE_VERSION_FIELD = "service_version"
MAX_VERSION_LENGTH = 50

MAX_RULES_BYTES = 256 * 1024
MAX_ALIASES = 500
MAX_LIBRARIES = 500
MAX_CLOUD_SERVICES = 200
MAX_FIELDS = 5
MAX_CONTAINMENT_DEPTH = 5
_KEYS = frozenset(
    {
        "$comment",
        "whereFound",
        "componentLevels",
        "containmentDepth",
        "applicationLinks",
        "aliases",
        "libraries",
        "cloudServices",
    }
)
_SERVICE_KEYS = frozenset({"source", "resourceType", "kind", "versionFields"})
_SERVICE_NAME_KEYS = frozenset({"technology", "technologyField"})
_SERVICE_OPTIONAL_KEYS = frozenset({"keep"})
# What may stand in the text of a statement between quotes: no quote, no
# backslash and nothing a pattern reads as more than itself.
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,79}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+#/-]{0,79}")
_KEY = re.compile(r"[a-z0-9][a-z0-9 ._+#/-]{0,79}")
_LIBRARY = re.compile(r"[a-z][a-z0-9.+-]{0,29}/[a-z0-9@][a-z0-9@._:/-]{0,119}")
_RESOURCE_TYPE = re.compile(r"[a-z0-9][a-z0-9._/-]{0,119}")
_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}(\.[A-Za-z][A-Za-z0-9_]{0,63}){0,3}")
_PROPERTY = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")


class BuildRulesError(ValueError):
    """The rules file does not say what it must."""


@dataclass(frozen=True)
class CloudService:
    """One resource type of a source that reports what it runs: the name of the
    technology or the field that holds it, the fields that hold its version,
    and the properties the source keeps the version from."""

    source: str
    resource_type: str
    kind: str
    technology: Optional[str]
    technology_field: Optional[str]
    version_fields: Tuple[str, ...]
    keep: Tuple[str, ...]


@dataclass(frozen=True)
class BuildRules:
    """The rules file, checked."""

    component_levels: Tuple[str, ...]
    containment_depth: int
    application_links: Tuple[str, ...]
    aliases: Tuple[Tuple[str, str], ...]
    libraries: Tuple[Tuple[str, str], ...]
    cloud_services: Tuple[CloudService, ...]

    @property
    def cloud_sources(self) -> Tuple[str, ...]:
        """The sources a rule reads a cloud service from, each once, in order."""
        return tuple(dict.fromkeys(service.source for service in self.cloud_services))


def _matched(raw: object, pattern: "re.Pattern[str]", where: str, what: str) -> str:
    if not isinstance(raw, str) or not pattern.fullmatch(raw):
        raise BuildRulesError(f"{where} must be {what}.")
    return raw


def _word(raw: object, where: str) -> str:
    return _matched(
        raw, _WORD, where, "letters, digits, spaces, hyphens and underscores, at most 80"
    )


def _words(raw: object, where: str) -> Tuple[str, ...]:
    """A list of distinct words of the file, each one a statement may quote."""
    if not is_json_array(raw) or not raw:
        raise BuildRulesError(f"{where} must be a list that is not empty.")
    found = [_word(item, where) for item in raw]
    if len(set(found)) != len(found):
        raise BuildRulesError(f"{where} names a value twice.")
    return tuple(found)


def _fields(raw: object, where: str, pattern: "re.Pattern[str]" = _FIELD) -> Tuple[str, ...]:
    if not is_json_array(raw) or len(raw) > MAX_FIELDS:
        raise BuildRulesError(f"{where} must be a list of at most {MAX_FIELDS} names.")
    return tuple(_matched(item, pattern, where, "the name of a field") for item in raw)


def _aliases(raw: object) -> Tuple[Tuple[str, str], ...]:
    if not is_json_object(raw) or len(raw) > MAX_ALIASES:
        raise BuildRulesError(f"aliases must be an object of at most {MAX_ALIASES} names.")
    what = "a lower-case name of letters, digits, spaces and . _ + # / -, at most 80"
    found: List[Tuple[str, str]] = []
    for written, name in raw.items():
        found.append(
            (
                _matched(written, _KEY, f"aliases[{written!r}]", what),
                _matched(name, _KEY, f"aliases[{written!r}]", what),
            )
        )
    targets = {name for _, name in found}
    chained = sorted(written for written, _ in found if written in targets)
    if chained:
        # An alias of an alias would be read once and compared under the wrong name.
        raise BuildRulesError(f"aliases names {', '.join(chained)} as a name and as an alias.")
    return tuple(sorted(found))


def _libraries(raw: object, aliases: Sequence[Tuple[str, str]]) -> Tuple[Tuple[str, str], ...]:
    """The libraries that are a technology themselves, each with the name the
    technology is compared under."""
    if not is_json_object(raw) or not raw or len(raw) > MAX_LIBRARIES:
        raise BuildRulesError(f"libraries must be an object of 1 to {MAX_LIBRARIES} names.")
    renamed = {written for written, _ in aliases}
    found: List[Tuple[str, str]] = []
    for library, technology in raw.items():
        where = f"libraries[{library!r}]"
        _matched(library, _LIBRARY, where, "an ecosystem, a slash and a name, in lower case")
        _matched(technology, _KEY, where, "the lower-case name of a technology, at most 80")
        if technology in renamed:
            raise BuildRulesError(f"{where} is an alias; name what it is compared under.")
        found.append((library, technology))
    return tuple(sorted(found))


def _cloud_service(raw: object, where: str) -> CloudService:
    if not is_json_object(raw):
        raise BuildRulesError(f"{where} must be an object.")
    keys = frozenset(raw)
    named = keys & _SERVICE_NAME_KEYS
    if len(named) != 1 or keys - named - _SERVICE_OPTIONAL_KEYS != _SERVICE_KEYS:
        raise BuildRulesError(
            f"{where} must hold {', '.join(sorted(_SERVICE_KEYS))}, one of "
            f"{' and '.join(sorted(_SERVICE_NAME_KEYS))}, and may hold keep."
        )
    kind = _word(raw["kind"], f"{where}.kind")
    if kind not in CLOUD_KINDS:
        raise BuildRulesError(f"{where}.kind must be one of {', '.join(CLOUD_KINDS)}.")
    version_fields = _fields(raw["versionFields"], f"{where}.versionFields")
    keep = _fields(raw.get("keep", []), f"{where}.keep", _PROPERTY)
    if keep and SERVICE_VERSION_FIELD not in version_fields:
        raise BuildRulesError(
            f"{where}: what keep names is kept as {SERVICE_VERSION_FIELD}, which "
            "versionFields must then name."
        )
    return CloudService(
        source=_word(raw["source"], f"{where}.source"),
        resource_type=_matched(
            raw["resourceType"],
            _RESOURCE_TYPE,
            f"{where}.resourceType",
            "a resource type in lower case",
        ),
        kind=kind,
        technology=(
            _matched(raw["technology"], _NAME, f"{where}.technology", "the name of a technology")
            if "technology" in raw
            else None
        ),
        technology_field=(
            _matched(raw["technologyField"], _FIELD, f"{where}.technologyField", "a field")
            if "technologyField" in raw
            else None
        ),
        version_fields=version_fields,
        keep=keep,
    )


def parse_rules(text: str) -> BuildRules:
    """The rules ``text`` states, or BuildRulesError saying what is wrong with it."""
    if len(text.encode("utf-8")) > MAX_RULES_BYTES:
        raise BuildRulesError(f"The build rules are larger than {MAX_RULES_BYTES} bytes.")
    try:
        raw: object = json.loads(text)
    except ValueError as error:
        raise BuildRulesError("The build rules are not valid JSON.") from error
    if not is_json_object(raw) or frozenset(raw) != _KEYS:
        raise BuildRulesError(f"The build rules must hold exactly {', '.join(sorted(_KEYS))}.")
    held: Dict[str, Any] = dict(raw)
    if _words(held["whereFound"], "whereFound") != WHERE_FOUND:
        raise BuildRulesError(f"whereFound must be {', '.join(WHERE_FOUND)}, in that order.")
    depth = held["containmentDepth"]
    # A bool is an int to Python and no depth to anyone.
    if (
        isinstance(depth, bool)
        or not isinstance(depth, int)
        or not 1 <= depth <= (MAX_CONTAINMENT_DEPTH)
    ):
        raise BuildRulesError(f"containmentDepth must be 1 to {MAX_CONTAINMENT_DEPTH}.")
    listed = held["cloudServices"]
    if not is_json_array(listed) or len(listed) > MAX_CLOUD_SERVICES:
        raise BuildRulesError(f"cloudServices must be a list of at most {MAX_CLOUD_SERVICES}.")
    services = tuple(
        _cloud_service(item, f"cloudServices[{number}]") for number, item in enumerate(listed)
    )
    types = [(service.source, service.resource_type) for service in services]
    if len(set(types)) != len(types):
        raise BuildRulesError("cloudServices names a resource type of a source twice.")
    aliases = _aliases(held["aliases"])
    return BuildRules(
        component_levels=_words(held["componentLevels"], "componentLevels"),
        containment_depth=depth,
        application_links=_words(held["applicationLinks"], "applicationLinks"),
        aliases=aliases,
        libraries=_libraries(held["libraries"], aliases),
        cloud_services=services,
    )


@lru_cache(maxsize=1)
def load_rules() -> BuildRules:
    """The rules that ship with the package."""
    text = resources.files(__package__ or "ardoq_sync.application_build").joinpath(RULES_FILE)
    return parse_rules(text.read_text(encoding="utf-8"))


def kept_version(
    source: str,
    resource_type: object,
    properties: Mapping[str, Any],
    rules: Optional[BuildRules] = None,
) -> Optional[str]:
    """The version a resource of ``source`` reports of what it runs: the first
    of the properties its rule keeps that holds a short line of text. None for
    a resource type no rule names, and for one that reports nothing usable.
    The type is compared without regard to case, as the model holds it."""
    if not isinstance(resource_type, str):
        return None
    wanted = resource_type.casefold()
    for service in (rules or load_rules()).cloud_services:
        if service.source != source or service.resource_type != wanted:
            continue
        return _first_version(properties, service.keep)
    return None


def _first_version(properties: Mapping[str, Any], names: Sequence[str]) -> Optional[str]:
    for name in names:
        value: object = properties.get(name)
        if not isinstance(value, str):
            continue
        text = value.strip()
        if text and len(text) <= MAX_VERSION_LENGTH and text.isprintable():
            return text
    return None
