"""Finds every enabled source connector: each concrete SourceConnector subclass
in ``ardoq_sync.connectors`` whose ``create`` returns one."""

import importlib
import inspect
import logging
import pkgutil
from typing import Any, List, Optional, Set

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.declared_sources.definition import packaged_definitions
from ardoq_sync.declared_sources.reader import declared_connector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.utils.exceptions import APIError, AuthenticationError, ConfigurationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

_audit = AuditLogger("connector_discovery")


def close_quietly(connector: SourceConnector, log: logging.Logger) -> None:
    """Closes ``connector``; a failure to close is logged, never raised over the error
    that made the caller close it."""
    try:
        connector.close()
    except Exception as e:
        log.warning("Could not close %s: %s", connector.source_name, sanitize_for_log(e))


def discover_connectors(
    flags: Any,
    log: logging.Logger,
    failed: Optional[Set[str]] = None,
    settings: Optional[EngineSettings] = None,
) -> List[SourceConnector]:
    """The connectors the flags enable. A connector module that cannot be imported,
    or a factory that fails otherwise, is logged, audited, recorded in ``failed`` when
    given, and skipped; a secret a factory could not read, or a setting it refused as
    unsafe, raises."""
    import ardoq_sync.connectors as connectors_pkg

    log.info("Dynamically discovering connectors...")
    connectors: List[SourceConnector] = []

    for _, module_name, _ in pkgutil.iter_modules(connectors_pkg.__path__):
        if module_name == "base":
            continue
        try:
            module = importlib.import_module(f"ardoq_sync.connectors.{module_name}")
        except Exception as e:
            log.error(
                "Failed to import connector module '%s': %s",
                module_name,
                sanitize_for_log(e),
            )
            _audit.log(
                "connector.discovery.failure",
                module=module_name,
                reason=type(e).__name__,
            )
            if failed is not None:
                failed.add(module_name)
            continue

        for name, obj in inspect.getmembers(module, inspect.isclass):
            if (
                not issubclass(obj, SourceConnector)
                or obj is SourceConnector
                or obj.__module__ != module.__name__
                or inspect.isabstract(obj)
            ):
                continue
            try:
                connector = obj.create(flags, settings=settings)
            except (APIError, AuthenticationError, ConfigurationError):
                # A secret the factory could not read, or a setting it refused
                # as unsafe: the run stops instead of going on without the source,
                # and the connectors opened so far are closed, not left open.
                for opened in connectors:
                    close_quietly(opened, log)
                raise
            except Exception as e:
                log.error(
                    "Failed to initialise connector '%s': %s",
                    name,
                    sanitize_for_log(e),
                )
                _audit.log(
                    "connector.discovery.failure",
                    connector=name,
                    reason=type(e).__name__,
                )
                if failed is not None:
                    failed.add(name)
                continue

            if connector is None:
                continue
            connectors.append(connector)
            log.info("Loaded connector: %s", name)

    connectors.extend(_declared(flags, log, failed, settings, connectors))
    log.info("Discovered and initialized %d connectors.", len(connectors))
    return connectors


def _declared(
    flags: Any,
    log: logging.Logger,
    failed: Optional[Set[str]],
    settings: Optional[EngineSettings],
    opened: List[SourceConnector],
) -> List[SourceConnector]:
    """The connector of each source declared in a mapping file (ADR 0041), under the
    rules of a connector module: a setting refused as unsafe stops the run, any
    other failure is logged, audited, recorded and skipped."""
    found: List[SourceConnector] = []
    active = settings or Config.current()
    for definition in packaged_definitions():
        try:
            connector = declared_connector(definition, flags, active)
        except (APIError, AuthenticationError, ConfigurationError):
            for held in (*opened, *found):
                close_quietly(held, log)
            raise
        except Exception as e:
            log.error(
                "Failed to initialise declared source '%s': %s",
                definition.source,
                sanitize_for_log(e),
            )
            _audit.log(
                "connector.discovery.failure",
                connector=definition.source,
                reason=type(e).__name__,
            )
            if failed is not None:
                failed.add(definition.source)
            continue
        if connector is not None:
            found.append(connector)
            log.info("Loaded declared source: %s", definition.source)
    return found
