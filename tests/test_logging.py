import io
import json
import logging
import unittest
from typing import List, Optional, Tuple

from ardoq_sync.utils.logging import (
    AUDIT_LOG_NAME,
    AuditLogger,
    ConsecutiveDeduplicatingHandler,
    setup_root_logger,
)


def _record(
    msg: str, name: str = "test", level: int = logging.INFO, args: Optional[Tuple[str, ...]] = None
):
    return logging.LogRecord(name, level, "path.py", 1, msg, args, None)


class TestDeduplicatingHandler(unittest.TestCase):
    def setUp(self):
        self.stream = io.StringIO()
        self.handler = ConsecutiveDeduplicatingHandler(stream=self.stream)
        self.addCleanup(self.handler.close)

    def test_writes_real_newlines(self):
        # Regression: this previously emitted a literal backslash-n.
        self.handler.emit(_record("first"))
        self.handler.emit(_record("second"))
        output = self.stream.getvalue()
        self.assertNotIn("\\n", output)
        self.assertEqual(len(output.strip().splitlines()), 2)

    def test_consecutive_duplicates_are_collapsed(self):
        for _ in range(4):
            self.handler.emit(_record("same"))
        self.handler.flush_duplicates()
        output = self.stream.getvalue()
        self.assertEqual(output.count("same"), 1)
        self.assertIn("3 additional times", output)

    def test_a_single_repeat_is_reported_in_the_singular(self):
        self.handler.emit(_record("same"))
        self.handler.emit(_record("same"))
        self.handler.flush_duplicates()
        self.assertIn("1 additional time]", self.stream.getvalue())

    def test_no_summary_when_nothing_repeated(self):
        self.handler.emit(_record("only once"))
        self.handler.flush_duplicates()
        self.assertNotIn("additional time", self.stream.getvalue())

    def test_records_differing_only_in_args_are_not_collapsed(self):
        # Keying on the raw template rather than the interpolated message would
        # hide every distinct value behind one line.
        self.handler.emit(_record("processed %s", args=("alpha",)))
        self.handler.emit(_record("processed %s", args=("beta",)))
        output = self.stream.getvalue()
        self.assertIn("alpha", output)
        self.assertIn("beta", output)

    def test_same_text_from_different_loggers_is_not_collapsed(self):
        self.handler.emit(_record("shared", name="a"))
        self.handler.emit(_record("shared", name="b"))
        self.assertEqual(self.stream.getvalue().count("shared"), 2)

    def test_same_text_at_different_levels_is_not_collapsed(self):
        self.handler.emit(_record("shared", level=logging.INFO))
        self.handler.emit(_record("shared", level=logging.ERROR))
        self.assertEqual(self.stream.getvalue().count("shared"), 2)

    def test_a_new_message_flushes_the_pending_summary(self):
        self.handler.emit(_record("repeated"))
        self.handler.emit(_record("repeated"))
        self.handler.emit(_record("different"))
        output = self.stream.getvalue()
        self.assertIn("1 additional time", output)
        self.assertLess(output.index("additional time"), output.index("different"))

    def test_broken_stream_does_not_propagate(self):
        class Exploding(io.StringIO):
            def write(self, _: str):
                raise OSError("stream gone")

        handler = ConsecutiveDeduplicatingHandler(stream=Exploding())
        handler.handleError = lambda record: None
        handler.emit(_record("boom"))  # must not raise
        handler.close()


class TestSetupRootLogger(unittest.TestCase):
    def setUp(self):
        root = logging.getLogger()
        self._original = list(root.handlers)
        self._level = root.level
        self.addCleanup(self._restore)

    def _restore(self):
        root = logging.getLogger()
        for handler in list(root.handlers):
            root.removeHandler(handler)
        for handler in self._original:
            root.addHandler(handler)
        root.setLevel(self._level)

    def test_installs_a_single_deduplicating_handler(self):
        setup_root_logger()
        handlers = logging.getLogger().handlers
        self.assertEqual(len(handlers), 1)
        self.assertIsInstance(handlers[0], ConsecutiveDeduplicatingHandler)

    def test_is_idempotent(self):
        setup_root_logger()
        setup_root_logger()
        self.assertEqual(len(logging.getLogger().handlers), 1)


class _Collector(logging.Handler):
    """Keeps every record it handles."""

    def __init__(self, records: List[logging.LogRecord]) -> None:
        super().__init__()
        self.records = records

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


class TestAuditLogger(unittest.TestCase):
    def setUp(self) -> None:
        self.records: List[logging.LogRecord] = []
        self.logger = logging.getLogger(AUDIT_LOG_NAME)
        handler = _Collector(self.records)
        self.logger.addHandler(handler)
        self.logger.setLevel(logging.INFO)
        self.addCleanup(self.logger.removeHandler, handler)

    def _payload(self):
        return json.loads(self.records[-1].getMessage())

    def test_emits_structured_json(self):
        AuditLogger("BackupManager").log("backup.start", count=3)
        payload = self._payload()
        self.assertEqual(payload["event"], "backup.start")
        self.assertEqual(payload["source"], "BackupManager")
        self.assertEqual(payload["count"], "3")
        self.assertIn("ts", payload)

    def test_control_characters_cannot_forge_log_lines(self):
        AuditLogger("Sync").log("evt", workspace='ws1\n{"event": "forged"}')
        payload = self._payload()
        self.assertNotIn("\n", payload["workspace"])
        self.assertEqual(payload["event"], "evt")

    def test_source_is_sanitised(self):
        AuditLogger("Src\x00\x1b[31m").log("evt")
        self.assertNotIn("\x00", self._payload()["source"])

    def test_long_values_are_truncated(self):
        AuditLogger("Sync").log("evt", blob="A" * 500)
        self.assertLess(len(self._payload()["blob"]), 300)

    def test_output_is_ascii_safe(self):
        AuditLogger("Sync").log("evt", name="caf\u00e9 \u2615")
        self.records[-1].getMessage().encode("ascii")  # must not raise


if __name__ == "__main__":
    unittest.main()
