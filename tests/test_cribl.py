import gzip
import json
import logging
import threading
import time
import unittest
from typing import Any, List
from unittest.mock import MagicMock, patch

import requests
from requests.adapters import HTTPAdapter

from ardoq_sync.utils.cribl import (
    CRIBL_BULK_PATH,
    MAX_RESPONSE_BYTES,
    SOURCETYPE_AUDIT,
    SOURCETYPE_LOG,
    CriblLogHandler,
    attach_cribl_handler,
    bulk_endpoint,
)
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import BoundedSession

URL = "https://cribl.example.com:10080"


def response(status: int):
    return MagicMock(status_code=status)


def sent_events(session: MagicMock, call_index: int = 0):
    body = session.post.call_args_list[call_index].kwargs["data"]
    return [json.loads(line) for line in gzip.decompress(body).decode().splitlines()]


class HandlerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.session = MagicMock()
        self.session.post.return_value = response(200)
        self.sleeps: List[float] = []
        self.handler = CriblLogHandler(
            URL,
            "tok-123",
            session=self.session,
            start=False,
            max_queue=3,
            sleep=self.sleeps.append,
        )
        self.logger = logging.getLogger("ardoq_sync.test.cribl")
        self.logger.propagate = False
        self.logger.setLevel(logging.DEBUG)
        self.logger.addHandler(self.handler)
        self.addCleanup(self.logger.removeHandler, self.handler)


class TestEndpoint(unittest.TestCase):
    def test_appends_the_bulk_path(self):
        self.assertEqual(bulk_endpoint(URL + "/"), URL + CRIBL_BULK_PATH)

    def test_rejects_plain_http_queries_internal_hosts_and_credentials(self):
        for bad in (
            "http://cribl.example.com:10080",
            URL + "?token=x",
            "https://127.0.0.1:10080",
            "https://user:pw@cribl.example.com",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigurationError):
                    bulk_endpoint(bad)

    def test_empty_token_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            CriblLogHandler(URL, "", session=MagicMock(), start=False)


class TestEvents(HandlerTestCase):
    def test_its_own_session_is_bounded_speaks_https_only_and_follows_no_redirect(self) -> None:
        # A bare requests.Session read a response of any size into memory, spoke
        # plain http and gave the request the ~/.netrc entry of its host.
        handler = CriblLogHandler(URL, "tok", start=False)
        try:
            session = handler._session
            self.assertIsInstance(session, BoundedSession)
            assert isinstance(session, BoundedSession)
            self.assertEqual(session.max_response_bytes, MAX_RESPONSE_BYTES)
            self.assertEqual(list(session.adapters), ["https://"])
            self.assertEqual(session.max_redirects, 0)
            self.assertTrue(session.verify)
            # The handler retries by its own count; the transport does not add to it.
            adapter = session.adapters["https://"]
            assert isinstance(adapter, HTTPAdapter)
            self.assertEqual(adapter.max_retries.total, 0)
        finally:
            handler.close()

    def test_sends_gzipped_ndjson_with_raw_token_and_no_redirects(self):
        self.logger.warning("Fetched %d hosts.", 3)
        self.handler.flush()

        call = self.session.post.call_args
        self.assertEqual(call.args[0], URL + CRIBL_BULK_PATH)
        self.assertEqual(call.kwargs["headers"]["Authorization"], "tok-123")
        self.assertEqual(call.kwargs["headers"]["Content-Encoding"], "gzip")
        self.assertFalse(call.kwargs["allow_redirects"])
        event = sent_events(self.session)[0]
        self.assertEqual(event["_raw"], "Fetched 3 hosts.")
        self.assertEqual(event["level"], "WARNING")
        self.assertEqual(event["sourcetype"], SOURCETYPE_LOG)
        self.assertEqual(event["logger"], "ardoq_sync.test.cribl")

    def test_audit_records_ship_structured_fields(self):
        audit_logger = logging.getLogger("ardoq_sync.audit")
        self.addCleanup(audit_logger.setLevel, audit_logger.level)
        audit_logger.setLevel(logging.INFO)
        audit_logger.addHandler(self.handler)
        self.addCleanup(audit_logger.removeHandler, self.handler)

        AuditLogger("MigrationManager").log("migration.purge.start", workspace_id="ws-1")
        self.handler.flush()

        event = sent_events(self.session)[0]
        self.assertEqual(event["sourcetype"], SOURCETYPE_AUDIT)
        self.assertEqual(event["audit"]["event"], "migration.purge.start")
        self.assertEqual(event["audit"]["workspace_id"], "ws-1")

    def test_messages_are_sanitised_and_exceptions_carry_no_traceback(self):
        try:
            raise ValueError("bad\nvalue")
        except ValueError:
            self.logger.exception("Failed:\x1b[31m %s", "x")
        self.handler.flush()

        event = sent_events(self.session)[0]
        self.assertEqual(event["_raw"], "Failed:[31m x")
        self.assertEqual(event["exception_type"], "ValueError")
        self.assertEqual(event["exception_message"], "badvalue")
        self.assertNotIn("Traceback", json.dumps(event))

    def test_own_and_http_stack_records_are_not_forwarded(self):
        for name in ("ardoq_sync.utils.cribl.CriblLogHandler", "urllib3.connectionpool"):
            record = logging.LogRecord(name, logging.WARNING, __file__, 1, "x", None, None)
            self.handler.handle(record)
        self.handler.flush()
        self.session.post.assert_not_called()


class TestShutdownDeadline(unittest.TestCase):
    def test_close_never_waits_past_its_deadline_and_closes_its_session(self) -> None:
        # A slow Cribl held shutdown for about a minute, past a
        # pod's grace period, and the session was never closed.
        session = MagicMock()

        def slow(*_: Any, timeout: float, **__: Any) -> MagicMock:
            time.sleep(min(timeout, 0.05))
            raise requests.ConnectionError("slow")

        session.post.side_effect = slow
        with patch("ardoq_sync.utils.cribl.SHUTDOWN_FLUSH_SECONDS", 0.3):
            handler = CriblLogHandler(
                "https://cribl.example.com/cribl", "token", start=False, batch_size=1
            )
            handler._session = session
            handler._owns_session = True
            for n in range(20):
                handler.emit(logging.makeLogRecord({"msg": f"event {n}", "levelno": 20}))
            started = time.monotonic()
            with self.assertLogs("ardoq_sync.utils.cribl", "WARNING"):
                handler.close()
        self.assertLess(time.monotonic() - started, 1.5)
        session.close.assert_called_once_with()
        self.assertGreater(handler.dropped, 0)

    def test_flush_then_close_shares_one_shutdown_deadline_and_caps_timeout_after_lock(
        self,
    ) -> None:
        session = MagicMock()
        observed_timeouts: List[float] = []

        def slow(*_: Any, timeout: float, **__: Any) -> MagicMock:
            observed_timeouts.append(timeout)
            time.sleep(min(timeout, 0.08))
            raise requests.ConnectionError("slow")

        session.post.side_effect = slow
        with patch("ardoq_sync.utils.cribl.SHUTDOWN_FLUSH_SECONDS", 0.25):
            handler = CriblLogHandler(
                "https://cribl.example.com/cribl",
                "token",
                start=False,
                batch_size=1,
                sleep=lambda _: None,
            )
            handler._session = session
            for n in range(10):
                handler.emit(logging.makeLogRecord({"msg": f"event {n}", "levelno": 20}))
            started = time.monotonic()
            with self.assertLogs("ardoq_sync.utils.cribl", "WARNING"):
                handler.flush()
                handler.close()
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.55)
        self.assertTrue(all(0 < t <= 0.25 for t in observed_timeouts))


class TestDelivery(HandlerTestCase):
    def test_full_queue_drops_and_counts_without_blocking(self):
        for i in range(5):
            self.logger.info("event %d", i)
        self.assertEqual(self.handler.dropped, 2)
        self.handler.flush()
        self.assertEqual(self.handler.sent, 3)

    def test_throttling_is_retried_with_capped_backoff(self):
        self.session.post.side_effect = [response(503), response(429), response(200)]
        self.logger.info("event")
        self.handler.flush()
        self.assertEqual(self.session.post.call_count, 3)
        self.assertEqual(self.sleeps, [1, 2])
        self.assertEqual(self.handler.sent, 1)

    def test_connection_errors_are_retried_then_dropped(self):
        self.session.post.side_effect = requests.ConnectionError("down")
        self.logger.info("event")
        self.handler.flush()
        self.assertEqual(self.session.post.call_count, 3)
        self.assertEqual(self.handler.dropped, 1)

    def test_other_rejections_are_not_retried(self):
        self.session.post.return_value = response(401)
        self.logger.info("event")
        self.handler.flush()
        self.assertEqual(self.session.post.call_count, 1)
        self.assertEqual(self.handler.dropped, 1)

    def test_close_flushes_remaining_events(self):
        self.logger.info("last words")
        self.handler.close()
        self.assertEqual(sent_events(self.session)[0]["_raw"], "last words")


class TestShutdown(unittest.TestCase):
    """logging.shutdown() holds the handler lock across flush() and close()."""

    def _started_handler(self, session: MagicMock, **options: Any):
        handler = CriblLogHandler(
            URL, "tok", session=session, flush_interval=0.01, sleep=lambda _: None, **options
        )
        # The forwarder's own warnings reach the handler, as they do on the root logger.
        own = logging.getLogger("ardoq_sync.utils.cribl")
        application = logging.getLogger("ardoq_sync.test.cribl.shutdown")
        for target in (own, application):
            target.addHandler(handler)
            self.addCleanup(target.removeHandler, handler)
        for target, value in ((own, own.propagate), (application, application.propagate)):
            self.addCleanup(setattr, target, "propagate", value)
            target.propagate = False
        application.setLevel(logging.INFO)
        return handler, application

    def test_a_worker_that_logs_does_not_wait_for_the_lock_shutdown_holds(self):
        lock_held = threading.Event()

        def fail_once_shutdown_holds_the_lock(*args: Any, **kwargs: Any) -> Any:
            lock_held.wait(timeout=5)
            raise requests.ConnectionError("down")

        session = MagicMock()
        session.post.side_effect = fail_once_shutdown_holds_the_lock
        handler, application = self._started_handler(session)
        application.warning("event")

        with patch("ardoq_sync.utils.cribl.SHUTDOWN_FLUSH_SECONDS", 2.0):
            handler.acquire()
            try:
                lock_held.set()
                handler.close()
                assert handler._worker is not None
                stopped = not handler._worker.is_alive()
            finally:
                handler.release()
        self.assertTrue(stopped, "the worker was still waiting for the handler lock")
        self.assertEqual(handler.dropped, 1)

    def test_flush_and_the_worker_never_use_the_session_together(self):
        guard = threading.Lock()
        active = peak = 0

        def slow_post(*args: Any, **kwargs: Any) -> Any:
            nonlocal active, peak
            with guard:
                active += 1
                peak = max(peak, active)
            time.sleep(0.01)
            with guard:
                active -= 1
            return response(200)

        session = MagicMock()
        session.post.side_effect = slow_post
        handler, application = self._started_handler(session, batch_size=1)
        for number in range(20):
            application.info("event %d", number)
        handler.flush()
        handler.close()
        self.assertEqual(peak, 1)
        self.assertEqual(handler.sent, 20)


class TestAttach(unittest.TestCase):
    def setUp(self):
        self.root = logging.getLogger("ardoq_sync.test.attach_root")
        self.addCleanup(self._detach)

    def _detach(self):
        for handler in list(self.root.handlers):
            self.root.removeHandler(handler)
            if isinstance(handler, CriblLogHandler):
                handler._session = MagicMock(post=MagicMock(return_value=response(200)))
                handler.close()

    def test_not_configured_attaches_nothing(self):
        self.assertIsNone(attach_cribl_handler(None, "tok", root=self.root))
        self.assertIsNone(attach_cribl_handler(URL, "", root=self.root))
        self.assertEqual(self.root.handlers, [])

    def test_attaches_once_and_reuses_the_handler(self):
        first = attach_cribl_handler(URL, "tok", logging.WARNING, root=self.root)
        second = attach_cribl_handler(URL, "tok", root=self.root)
        self.assertIs(first, second)
        self.assertEqual(len(self.root.handlers), 1)
        assert first is not None
        self.assertEqual(first.level, logging.WARNING)
