"""Log handler that forwards records to a Cribl Stream HTTP/S (Bulk API) Source.

POSTs gzipped NDJSON to ``<source>/cribl/_bulk`` with ``Authorization: <token>``.
emit() only enqueues; a background thread sends. Full queues and undeliverable
batches are dropped and counted. Retries only on connection errors, 429 and 503.

The forwarder's own records, and its HTTP stack's, are refused by a handler
filter. Filters run before ``Handler.handle()`` takes the handler lock, so the
sending thread never waits on that lock; ``logging.shutdown()`` holds it while
``close()`` joins the thread.
"""

import gzip
import json
import logging
import queue
import socket
import threading
import time
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

import requests

from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.logging import AUDIT_LOG_NAME, AUDIT_RECORD_ATTR
from ardoq_sync.utils.security import (
    create_session_with_retries,
    sanitize_for_log,
    validate_url,
)

CRIBL_BULK_PATH = "/cribl/_bulk"
SERVICE_NAME = "ardoq-sync"
SOURCETYPE_LOG = "ardoq-sync:log"
SOURCETYPE_AUDIT = "ardoq-sync:audit"

DEFAULT_BATCH_SIZE = 200
DEFAULT_FLUSH_INTERVAL_SECONDS = 5.0
DEFAULT_MAX_QUEUE = 10_000
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_ATTEMPTS = 3
SHUTDOWN_FLUSH_SECONDS = 10.0
MAX_MESSAGE_LENGTH = 4000
RETRYABLE_STATUS = frozenset({429, 503})
MAX_BACKOFF_SECONDS = 4.0
# Cribl answers a bulk request with a few bytes; nothing larger is read.
MAX_RESPONSE_BYTES = 64 * 1024

# Never forwarded, to avoid a feedback loop through the HTTP stack.
_EXCLUDED_LOGGER_PREFIXES = (__name__, "urllib3", "requests")


def _forwardable(record: logging.LogRecord) -> bool:
    return not record.name.startswith(_EXCLUDED_LOGGER_PREFIXES)


logger = logging.getLogger(__name__)

# Wakes a worker blocked on the queue at close().
_WAKE: Dict[str, Any] = {}


def bulk_endpoint(ingest_url: str) -> str:
    """Validates a Cribl HTTP Source base URL and returns its Bulk API endpoint."""
    validated = validate_url(ingest_url, "CRIBL_INGEST_URL", allow_query=False)
    return validated.rstrip("/") + CRIBL_BULK_PATH


class CriblLogHandler(logging.Handler):
    """Non-blocking logging handler that ships records to Cribl in batches."""

    def __init__(
        self,
        ingest_url: str,
        auth_token: str,
        session: Optional[requests.Session] = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
        flush_interval: float = DEFAULT_FLUSH_INTERVAL_SECONDS,
        max_queue: int = DEFAULT_MAX_QUEUE,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        start: bool = True,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__()
        if not auth_token:
            raise ConfigurationError("CRIBL_AUTH_TOKEN is empty.")
        self._log = logging.getLogger(f"{__name__}.CriblLogHandler")
        self.endpoint = bulk_endpoint(ingest_url)
        self._owns_session = session is None
        # Its own session speaks verified HTTPS only, follows no redirect, takes no
        # credentials from ~/.netrc and reads at most MAX_RESPONSE_BYTES of an
        # answer. The handler retries by its own count, so the transport does not.
        self._session = session or create_session_with_retries(
            retries=0, max_response_bytes=MAX_RESPONSE_BYTES
        )
        self._session.verify = True
        self._headers = {
            "Authorization": auth_token,
            "Content-Type": "application/x-ndjson",
            "Content-Encoding": "gzip",
        }
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self.timeout = timeout
        self.max_attempts = max_attempts
        self._sleep = sleep
        self._host = sanitize_for_log(socket.gethostname(), 255)
        self._queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        self._counter_lock = threading.Lock()
        # requests.Session is not thread-safe, and flush() and close() send from
        # their caller's thread while the worker may be sending.
        self._session_lock = threading.Lock()
        self.addFilter(_forwardable)
        self.dropped = 0
        self.sent = 0
        self._last_flush_end: float = 0.0
        self._last_flush_deadline: Optional[float] = None
        self._worker: Optional[threading.Thread] = None
        if start:
            self._worker = threading.Thread(
                target=self._run, name="cribl-log-forwarder", daemon=True
            )
            self._worker.start()

    def to_event(self, record: logging.LogRecord) -> Dict[str, Any]:
        audit = getattr(record, AUDIT_RECORD_ATTR, None)
        event: Dict[str, Any] = {
            "_time": record.created,
            "host": self._host,
            "source": SERVICE_NAME,
            "sourcetype": SOURCETYPE_AUDIT if isinstance(audit, dict) else SOURCETYPE_LOG,
            "logger": record.name,
            "level": record.levelname,
            "thread": record.threadName,
            "_raw": sanitize_for_log(record.getMessage(), MAX_MESSAGE_LENGTH),
        }
        if isinstance(audit, dict) and record.name == AUDIT_LOG_NAME:
            event["audit"] = audit
        if record.exc_info and record.exc_info[0] is not None:
            event["exception_type"] = record.exc_info[0].__name__
            event["exception_message"] = sanitize_for_log(record.exc_info[1], 500)
        return event

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._queue.put_nowait(self.to_event(record))
        except queue.Full:
            with self._counter_lock:
                self.dropped += 1
        except Exception:
            self.handleError(record)

    def _drain(self, deadline: float) -> List[Dict[str, Any]]:
        """Collects up to one batch, waiting until ``deadline`` at most.

        Once the deadline has passed it still takes whatever is already queued,
        so flush() and close() empty the queue without waiting.
        """
        batch: List[Dict[str, Any]] = []
        while len(batch) < self.batch_size:
            remaining = deadline - time.monotonic()
            try:
                item = (
                    self._queue.get(timeout=remaining)
                    if remaining > 0
                    else self._queue.get_nowait()
                )
            except queue.Empty:
                break
            if item is _WAKE:
                break
            batch.append(item)
        return batch

    def _run(self) -> None:
        while not self._stop.is_set():
            batch = self._drain(time.monotonic() + self.flush_interval)
            if batch:
                self._send(batch)

    def _send(self, batch: List[Dict[str, Any]], deadline: Optional[float] = None) -> bool:
        """Sends ``batch``, retrying throttling and network errors; with ``deadline``
        (a monotonic time) no attempt or backoff runs past it."""
        body = gzip.compress(
            "\n".join(json.dumps(e, ensure_ascii=True, default=str) for e in batch).encode()
        )
        for attempt in range(1, self.max_attempts + 1):
            if attempt > 1 and deadline is None and self._stop.is_set():
                break
            if deadline is not None:
                wait = deadline - time.monotonic()
                if wait <= 0 or not self._session_lock.acquire(timeout=wait):
                    break
            else:
                self._session_lock.acquire()
            try:
                timeout = self.timeout
                if deadline is not None:
                    timeout = min(timeout, deadline - time.monotonic())
                    if timeout <= 0:
                        break
                # No redirects: the token goes only to the validated endpoint.
                response = self._session.post(
                    self.endpoint,
                    data=body,
                    headers=self._headers,
                    timeout=timeout,
                    allow_redirects=False,
                )
            except requests.RequestException as error:
                # Not delivered, so a retry cannot duplicate.
                self._log.warning(
                    "Cribl send failed (attempt %d/%d): %s",
                    attempt,
                    self.max_attempts,
                    sanitize_for_log(error),
                )
            else:
                if response.status_code < 300:
                    with self._counter_lock:
                        self.sent += len(batch)
                    return True
                if response.status_code not in RETRYABLE_STATUS:
                    self._log.error(
                        "Cribl rejected a batch of %d event(s) with status %s; dropping it.",
                        len(batch),
                        response.status_code,
                    )
                    break
                self._log.warning(
                    "Cribl is throttling (status %s, attempt %d/%d).",
                    response.status_code,
                    attempt,
                    self.max_attempts,
                )
            finally:
                self._session_lock.release()
            if attempt < self.max_attempts:
                if deadline is None and self._stop.is_set():
                    break
                backoff = min(2 ** (attempt - 1), MAX_BACKOFF_SECONDS)
                if deadline is not None and time.monotonic() + backoff >= deadline:
                    break
                self._sleep(backoff)
        with self._counter_lock:
            self.dropped += len(batch)
        return False

    def flush(self) -> None:
        """Sends queued events within one shutdown deadline; no-op once closed."""
        if self._stop.is_set():
            return
        deadline = time.monotonic() + SHUTDOWN_FLUSH_SECONDS
        try:
            while time.monotonic() < deadline:
                batch = self._drain(time.monotonic())
                if not batch:
                    return
                self._send(batch, deadline)
        finally:
            self._last_flush_end = time.monotonic()
            self._last_flush_deadline = deadline

    def close(self) -> None:
        """Stops the worker, flushes what remains within one deadline for the whole
        shutdown (well inside a pod's grace period), and reports drops."""
        now = time.monotonic()
        if self._last_flush_deadline is not None and now - self._last_flush_end < 1.0:
            deadline = min(now + SHUTDOWN_FLUSH_SECONDS, self._last_flush_deadline)
        else:
            deadline = now + SHUTDOWN_FLUSH_SECONDS
        self._stop.set()
        if self._worker is not None:
            try:
                self._queue.put_nowait(_WAKE)
            except queue.Full:
                pass  # Worker is not blocked on an empty queue.
            self._worker.join(timeout=max(0.0, deadline - time.monotonic()))
        while time.monotonic() < deadline:
            batch = self._drain(time.monotonic())
            if not batch:
                break
            self._send(batch, deadline)
        left = self._queue.qsize()
        if left:
            with self._counter_lock:
                self.dropped += left
        if self._owns_session:
            with self._session_lock:
                self._session.close()
        if self.dropped:
            self._log.warning(
                "Cribl log forwarding dropped %d event(s) in this process.", self.dropped
            )
        super().close()


def attach_cribl_handler(
    ingest_url: Optional[str],
    auth_token: Optional[str],
    level: int = logging.INFO,
    root: Optional[logging.Logger] = None,
) -> Optional[CriblLogHandler]:
    """
    Adds a CriblLogHandler to the root logger once, if both settings are present.

    Returns the active handler, or None when forwarding is not configured.
    Repeated calls (for example once per scheduled run) reuse the existing handler.
    """
    target = root or logging.getLogger()
    existing = next((h for h in target.handlers if isinstance(h, CriblLogHandler)), None)
    if existing is not None:
        return existing
    if not ingest_url or not auth_token:
        return None
    handler = CriblLogHandler(ingest_url, auth_token)
    handler.setLevel(level)
    target.addHandler(handler)
    logger.info("Forwarding logs to Cribl at %s.", urlparse(handler.endpoint).hostname)
    return handler
