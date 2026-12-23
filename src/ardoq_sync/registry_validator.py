import logging
from typing import Any, Dict, List, NoReturn, cast

from ardoq_sync.canonical.layout import (
    CANONICAL_ATTRIBUTES,
    MATCH_RULES,
    SINGLETON_RULE,
    SURVIVORSHIP_SOURCES,
)
from ardoq_sync.utils.exceptions import ValidationError
from ardoq_sync.utils.security import sanitize_for_log

logger = logging.getLogger(__name__)

# Values in the type, attribute, and threat registries are Ardoq identifiers.
_STRING_VALUED_REGISTRIES = frozenset({"TYPE_REGISTRY", "ATTRIBUTE_REGISTRY", "THREAT_REGISTRY"})
SURVIVORSHIP_REGISTRY = "CANONICAL_SURVIVORSHIP_REGISTRY"
MATCH_REGISTRY = "CANONICAL_MATCH_REGISTRY"
MAX_PRECEDENCE_SOURCES = 32
MAX_MATCH_PRIORITY = 100
_MATCH_RULE_FIELDS = frozenset({"priority", "enabled"})


class RegistryValidationError(ValidationError):
    """A JSON registry loaded from APIM does not match its expected schema."""


def _reject(message: str) -> NoReturn:
    logger.error("%s", message)
    raise RegistryValidationError(message)


class RegistryValidator:
    """Validates the shape of the JSON registries sourced from APIM named values."""

    _log = logging.getLogger(f"{__name__}.RegistryValidator")

    @staticmethod
    def validate(registry_name: str, data: Any) -> None:
        if not isinstance(data, dict):
            _reject(
                f"Registry {registry_name} must be a JSON dictionary. "
                f"Received: {type(data).__name__}."
            )

        requires_string_values = registry_name in _STRING_VALUED_REGISTRIES

        # Keys are checked too: a caller may pass a dict that never went through JSON.
        for key, value in cast(Dict[object, object], data).items():
            if not isinstance(key, str):
                _reject(f"Registry {registry_name} key '{sanitize_for_log(key)}' must be a string.")

            if requires_string_values and not isinstance(value, str):
                _reject(
                    f"Registry {registry_name} value for key '{sanitize_for_log(key)}' "
                    "must be a string. "
                    f"Received: {type(value).__name__}."
                )

        entries = cast(Dict[str, object], data)
        if registry_name == SURVIVORSHIP_REGISTRY:
            RegistryValidator._validate_survivorship(entries)
        elif registry_name == MATCH_REGISTRY:
            RegistryValidator._validate_match_rules(entries)

        RegistryValidator._log.debug("Registry %s schema validation passed.", registry_name)

    @staticmethod
    def _validate_survivorship(entries: Dict[str, object]) -> None:
        """Each canonical attribute maps to its sources, most trusted first."""
        for attribute, value in entries.items():
            where = f"Registry {SURVIVORSHIP_REGISTRY} attribute '{sanitize_for_log(attribute)}'"
            if attribute not in CANONICAL_ATTRIBUTES:
                _reject(f"{where} is not a canonical attribute.")
            if not isinstance(value, list):
                _reject(f"{where} must be a list of source names.")
            sources = cast(List[object], value)
            if not 1 <= len(sources) <= MAX_PRECEDENCE_SOURCES:
                _reject(f"{where} must name 1 to {MAX_PRECEDENCE_SOURCES} sources.")
            if not all(isinstance(s, str) and s in SURVIVORSHIP_SOURCES for s in sources):
                _reject(f"{where} names a source the canonical model does not know.")
            if len(set(cast(List[str], sources))) != len(sources):
                _reject(f"{where} names a source more than once.")

    @staticmethod
    def _validate_match_rules(entries: Dict[str, object]) -> None:
        """Each match rule has a priority (1 is applied first) and an enabled flag.
        A partial registry is checked as far as it goes; the merged one in full."""
        enabled: Dict[str, int] = {}
        for rule, value in entries.items():
            where = f"Registry {MATCH_REGISTRY} rule '{sanitize_for_log(rule)}'"
            if rule not in MATCH_RULES:
                _reject(f"{where} is not a match rule.")
            if not isinstance(value, dict):
                _reject(f"{where} must be an object with priority and enabled.")
            settings = cast(Dict[object, object], value)
            if not set(settings) <= _MATCH_RULE_FIELDS:
                _reject(f"{where} may hold only priority and enabled.")
            priority = settings.get("priority")
            if "priority" in settings and (
                type(priority) is not int or not 1 <= priority <= MAX_MATCH_PRIORITY
            ):
                _reject(f"{where} priority must be an integer from 1 to {MAX_MATCH_PRIORITY}.")
            if "enabled" in settings and type(settings["enabled"]) is not bool:
                _reject(f"{where} enabled must be true or false.")
            if rule == SINGLETON_RULE and settings.get("enabled") is False:
                _reject(f"{where} cannot be disabled: every record must belong to an entity.")
            if settings.get("enabled") is True and type(priority) is int:
                enabled[rule] = priority

        if len(set(enabled.values())) != len(enabled):
            _reject(f"Registry {MATCH_REGISTRY} gives two enabled rules the same priority.")
        last = enabled.get(SINGLETON_RULE)
        if last is not None and any(p >= last for r, p in enabled.items() if r != SINGLETON_RULE):
            _reject(f"Registry {MATCH_REGISTRY} must apply {SINGLETON_RULE} after every rule.")
