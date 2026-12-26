import atexit
import contextlib
import json
import logging
import sys
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Generator, Mapping, Optional, TextIO, Tuple

from ardoq_sync.utils.security import sanitize_for_log

AUDIT_LOG_NAME: str = "ardoq_sync.audit"
# LogRecord attribute holding the structured audit dict for forwarders.
AUDIT_RECORD_ATTR: str = "audit"


class ConsecutiveDeduplicatingHandler(logging.Handler):
    """
    Logging handler that collapses consecutive identical messages.

    The first occurrence is written immediately; subsequent identical occurrences
    increment a counter that is flushed as a single summary line once a different
    message arrives (or at interpreter exit).
    """

    def __init__(self, stream: TextIO = sys.stdout) -> None:
        super().__init__()
        self.stream = stream
        self._last_key: Optional[Tuple[str, int, str]] = None
        self._occurrences = 0
        self._state_lock = threading.Lock()
        self.setFormatter(SafeFormatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s"))
        atexit.register(self.flush_duplicates)

    def _write_duplicate_summary_locked(self) -> None:
        """Emits the repeat summary. Caller must hold ``_state_lock``."""
        if self._occurrences > 1:
            repeat_count = self._occurrences - 1
            plural = "s" if repeat_count > 1 else ""
            try:
                self.stream.write(
                    f"  +-- [Previous event occurred {repeat_count} additional time{plural}]\n"
                )
                self.stream.flush()
            except (OSError, ValueError) as e:
                print(f"Deduplicator flush failed: {sanitize_for_log(e)}", file=sys.stderr)
        self._last_key = None
        self._occurrences = 0

    def flush_duplicates(self) -> None:
        """Flushes any accumulated duplicate counter to the stream."""
        with self._state_lock:
            self._write_duplicate_summary_locked()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            # Key on the interpolated message so records differing only in their
            # args are not collapsed into one another.
            key = (record.name, record.levelno, record.getMessage())
            with self._state_lock:
                if self._last_key == key:
                    self._occurrences += 1
                    return
                self._write_duplicate_summary_locked()
                self._last_key = key
                self._occurrences = 1
                formatted_msg = self.format(record)
                self.stream.write(f"{formatted_msg}\n")
                self.stream.flush()
        except Exception:
            self.handleError(record)

    def close(self) -> None:
        try:
            self.flush_duplicates()
            atexit.unregister(self.flush_duplicates)
        finally:
            super().close()


class SafeFormatter(logging.Formatter):
    """Formats tracebacks with every line indented and stripped of control
    characters, so an exception message cannot forge a log line of its own."""

    def formatException(self, ei: Any) -> str:  # noqa: N802 (logging's name)
        text = super().formatException(ei)
        return "\n".join(f"    {sanitize_for_log(line, 2000)}" for line in text.splitlines())


def setup_root_logger(level: int = logging.INFO) -> None:
    """Installs the deduplicating handler as the sole root handler."""
    logger = logging.getLogger()
    logger.setLevel(level)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    logger.addHandler(ConsecutiveDeduplicatingHandler())


class AuditLogger:
    """Lightweight structured audit logger for security-relevant events."""

    _log = logging.getLogger(AUDIT_LOG_NAME)
    # What every audit record of the process carries for as long as it is
    # bound (``bound``), whichever logger writes it. Empty unless bound, and
    # a record is then what it always was.
    _bound: Mapping[str, str] = {}

    def __init__(self, source: str) -> None:
        self._source = sanitize_for_log(source, 64)

    @classmethod
    @contextlib.contextmanager
    def bound(cls, **context: Any) -> Generator[None, None, None]:
        """Has every audit record written inside the block, by any audit
        logger and on any thread, carry ``context``: what is true of the whole
        of a run and must not depend on each event remembering to say it. A
        record's own value for a key wins. What was bound before is put back
        when the block ends, however it ends."""
        before = AuditLogger._bound
        AuditLogger._bound = {
            **before,
            **{
                sanitize_for_log(str(k), 32): sanitize_for_log(str(v), 200)
                for k, v in context.items()
            },
        }
        try:
            yield
        finally:
            AuditLogger._bound = before

    def log(self, event: str, **context: Any) -> None:
        record: Dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": sanitize_for_log(event, 64),
            "source": self._source,
        }
        record.update(AuditLogger._bound)
        for k, v in context.items():
            record[sanitize_for_log(str(k), 32)] = sanitize_for_log(str(v), 200)
        self._log.info(json.dumps(record, ensure_ascii=True), extra={AUDIT_RECORD_ATTR: record})
