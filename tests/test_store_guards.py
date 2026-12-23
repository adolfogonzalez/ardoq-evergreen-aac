"""What the store's files refuse and where their limits lie (ADR 0066): a
symbolic link where a file is replaced, a name that is taken, a credential in
what is written, and the edge of each limit.
"""

import json
import os
import unittest
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

from test_databricks_store import StoreTestCase

from ardoq_sync.store import catalog_files, kept_files
from ardoq_sync.store.raw_files import raw_item
from ardoq_sync.utils.exceptions import IntegrationError, SecurityError
from ardoq_sync.utils.security import REDACTED

SECRET = "hunter2"
STORE_LOGGER = "ardoq_sync.store.databricks"


@dataclass
class Setting:
    """An application setting as a source returns one: a name and its value."""

    name: str
    value: str


class GuardTestCase(StoreTestCase):
    def path(self, *parts: str) -> str:
        return os.path.join(self.base, *parts)

    def write(self, name: str, text: str) -> str:
        path = self.path(name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def text(self, *parts: str) -> str:
        with open(self.path(*parts), encoding="utf-8") as handle:
            return handle.read()

    def link(self, name: str, target: str) -> str:
        """A link inside the store to another file inside it: the path is
        within the base, so only the check for a link refuses it."""
        path = self.path(name)
        os.symlink(target, path)
        return path


class TestALinkIsNeverReplaced(GuardTestCase):
    def test_a_catalogue_that_is_a_link_is_refused_and_its_target_kept(self) -> None:
        target = self.write("elsewhere.jsonl", "keep")
        link = self.link("aws_catalog.jsonl", target)
        with self.assertRaisesRegex(SecurityError, "symbolic link"):
            self.store.save_catalog_stream([{"id": "1"}], "aws")
        self.assertEqual(self.text("elsewhere.jsonl"), "keep")
        self.assertTrue(os.path.islink(link))
        self.assertEqual(sorted(os.listdir(self.base)), ["aws_catalog.jsonl", "elsewhere.jsonl"])

    def test_a_raw_copy_that_is_a_link_is_refused_and_its_target_kept(self) -> None:
        target = self.write("elsewhere.json", "keep")
        link = self.link("aws_raw.json", target)
        for data in ([{"id": "1"}], {"id": "1"}):
            with self.subTest(data=data), self.assertRaisesRegex(SecurityError, "symbolic link"):
                self.store.write_source_raw("aws", data)
        self.assertEqual(self.text("elsewhere.json"), "keep")
        self.assertTrue(os.path.islink(link))
        self.assertEqual(sorted(os.listdir(self.base)), ["aws_raw.json", "elsewhere.json"])

    def test_the_copy_of_a_damaged_state_is_not_written_through_a_link(self) -> None:
        target = self.write("elsewhere.json", "keep")
        self.link("state.json.corrupt", target)
        self.write("state.json", "{not json")
        with self.assertLogs(STORE_LOGGER, "ERROR") as logs, self.assertRaises(IntegrationError):
            self.store.load_state()
        self.assertEqual(self.text("elsewhere.json"), "keep")
        self.assertIn("Could not keep a copy", logs.output[0])

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "the platform cannot refuse a link on opening")
    def test_a_link_put_there_after_the_check_is_not_followed(self) -> None:
        target = self.write("elsewhere.json", "keep")
        copy = self.link("state.json.corrupt", target)
        self.write("state.json", "{not json")
        folder = self.store._state._folder
        resolve = folder.resolve

        def unresolved(path: str) -> str:
            return path if path == copy else resolve(path)

        # The link appears between the check and the opening: the check sees no
        # link and the path is resolved to itself.
        with (
            patch.object(os.path, "islink", return_value=False),
            patch.object(folder, "resolve", side_effect=unresolved),
            self.assertLogs(STORE_LOGGER, "ERROR") as logs,
            self.assertRaises(IntegrationError),
        ):
            self.store.load_state()
        self.assertEqual(self.text("elsewhere.json"), "keep")
        self.assertIn("Could not keep a copy", logs.output[0])


class TestANameThatIsTaken(GuardTestCase):
    def test_a_file_written_exclusively_never_replaces_one(self) -> None:
        path = self.write("archive.json", "keep")
        with self.assertRaises(FileExistsError):
            self.store._folder.write_exclusive(path, "new")
        self.assertEqual(self.text("archive.json"), "keep")

    def test_evidence_of_the_same_name_is_refused_and_the_first_kept(self) -> None:
        moment = MagicMock(wraps=datetime)
        moment.now.return_value = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
        with patch.object(kept_files, "datetime", moment):
            first = self.store.write_evidence("drift", "src", {"a": 1})
            with open(first, encoding="utf-8") as handle:
                written = handle.read()
            with self.assertRaisesRegex(IntegrationError, "refusing to overwrite"):
                self.store.write_evidence("drift", "src", {"a": 1})
        with open(first, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), written)

    def test_an_export_of_a_name_that_is_there_is_not_written_again(self) -> None:
        first = self.store.save_export("exports", "report-1.csv", "first")
        self.assertIsNotNone(first)
        self.assertIsNone(self.store.save_export("exports", "report-1.csv", "second"))
        self.assertEqual(self.text("exports", "report-1.csv"), "first")

    def test_an_export_s_name_is_a_plain_file_name(self) -> None:
        for name in ("", ".hidden", "-option", "a/b.csv", "../b.csv", "a b.csv", "a" * 122):
            with self.subTest(name=name), self.assertRaisesRegex(IntegrationError, "file name"):
                self.store.save_export("exports", name, "text")
        longest = "a" * 121
        self.assertEqual(
            self.store.save_export("exports", longest, "text"),
            os.path.join(os.path.realpath(self.base), "exports", longest),
        )
        self.assertEqual(os.listdir(self.path("exports")), [longest])


class TestNoCredentialIsWritten(GuardTestCase):
    def test_a_saved_catalogue_holds_none(self) -> None:
        self.store.save_catalog_stream([{"id": "1", "api_key": SECRET}], "aws")
        self.assertNotIn(SECRET, self.text("aws_catalog.jsonl"))
        self.assertEqual(list(self.store.stream_catalog("aws")), [{"id": "1", "api_key": REDACTED}])

    def test_a_publish_file_holds_none(self) -> None:
        path = self.store.write_publish_batch("run-1", "aws", [{"id": "1", "password": SECRET}])
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertNotIn(SECRET, text)
        self.assertEqual(json.loads(text), {"id": "1", "password": REDACTED})

    def test_a_raw_copy_that_is_no_list_holds_none(self) -> None:
        self.store.write_source_raw("aws", {"id": "1", "client_secret": SECRET})
        self.assertNotIn(SECRET, self.text("aws_raw.json"))
        self.assertEqual(
            json.loads(self.text("aws_raw.json")), {"id": "1", "client_secret": REDACTED}
        )

    def test_a_record_that_names_a_credential_loses_its_value_whatever_it_is(self) -> None:
        # A dataclass is read as the mapping it is written as, so the value
        # beside a credential's name goes as it does from a mapping.
        setting = Setting("DB_PASSWORD", SECRET)
        self.assertEqual(raw_item(setting), {"name": "DB_PASSWORD", "value": REDACTED})
        self.store.write_source_raw("app", [setting, {"name": "API_TOKEN", "value": SECRET}])
        self.assertNotIn(SECRET, self.text("app_raw.json"))
        self.assertEqual(
            self.store.read_source_raw("app"),
            [
                {"name": "DB_PASSWORD", "value": REDACTED},
                {"name": "API_TOKEN", "value": REDACTED},
            ],
        )
        self.assertEqual(setting.value, SECRET)


class TestTheCataloguesOfARun(GuardTestCase):
    def test_the_committed_catalogue_is_read_when_the_staged_one_is_not_asked_for(self) -> None:
        self.store.save_catalog_stream([{"id": "committed"}], "aws")
        self.store.stage_catalog_stream([{"id": "staged"}], "aws")
        self.assertEqual(list(self.store.stream_latest_catalog("aws")), [{"id": "staged"}])
        self.assertEqual(
            list(self.store.stream_latest_catalog("aws", prefer_staged=False)),
            [{"id": "committed"}],
        )

    def test_a_reset_leaves_nothing_staged(self) -> None:
        self.store.save_state({"stale_items": {}})
        self.store.stage_catalog_stream([{"id": "staged"}], "aws")
        self.assertEqual(len(os.listdir(self.base)), 2)
        self.store.reset_state()
        self.assertEqual(os.listdir(self.base), ["state.json"])
        self.assertEqual(list(self.store.stream_latest_catalog("aws")), [])

    def test_an_item_known_only_by_its_name_is_kept_while_it_is_stale(self) -> None:
        marked = "2026-12-01T00:00:00+00:00"
        self.store.save_catalog_stream([{"name": "Acme"}, {"name": "Other"}], "entrio")
        self.store.save_state({"stale_items": {"entrio": {"Acme": marked}}})
        self.store.reset_sources({"entrio"})
        self.assertEqual(list(self.store.stream_catalog("entrio")), [{"name": "Acme"}])

    def test_an_item_too_long_for_a_line_is_saved_as_the_caller_slims_it(self) -> None:
        seen: List[int] = []

        def slim(item: Any, size: int) -> Dict[str, Any]:
            seen.append(size)
            return {"id": item["id"], "slimmed": True}

        big = {"id": "big", "blob": "x" * 100}
        with (
            patch.object(catalog_files, "MAX_CATALOG_LINE_CHARS", 64),
            self.assertLogs(STORE_LOGGER, "WARNING"),
        ):
            self.store.save_catalog_stream([{"id": "small"}, big], "aws", slim=slim)
        self.assertEqual(
            list(self.store.stream_catalog("aws")),
            [{"id": "small"}, {"id": "big", "slimmed": True}],
        )
        self.assertEqual(seen, [len(json.dumps(big)) + 1])

    def test_what_follows_the_limit_on_a_line_is_never_read_as_an_item(self) -> None:
        # The rest of a line too long to read is an item's text by itself here:
        # read as a line of its own it would be taken for one.
        self.write("aws_catalog.jsonl", " " * 65 + '{"id": "rest"}\n{"id": "next"}\n')
        with (
            patch.object(catalog_files, "MAX_CATALOG_LINE_CHARS", 64),
            self.assertLogs(STORE_LOGGER, "WARNING") as logs,
        ):
            items = list(self.store.stream_catalog("aws"))
        self.assertEqual(items, [{"id": "next"}])
        self.assertIn("Oversized JSONL line skipped", logs.output[0])


class TestTheEdgeOfEachLimit(GuardTestCase):
    def test_a_line_of_the_limit_is_written_and_one_character_more_replaced(self) -> None:
        def lines(text: str) -> List[Any]:
            path = self.path("rows.jsonl")
            replaced = self.store._folder.atomic_write_jsonl(
                path, [text], max_line_chars=20, oversize=lambda row, size: size
            )
            with open(path, encoding="utf-8") as handle:
                return [replaced, *(json.loads(line) for line in handle)]

        # Two quotes and the newline are counted with the text.
        self.assertEqual(lines("x" * 17), [0, "x" * 17])
        self.assertEqual(lines("x" * 18), [1, 21])

    def test_counts_over_their_limit_are_not_read(self) -> None:
        path = self.store.save_backup("ws-1", {"components": []}, counts={"components": 1})
        counts = f"{path[: -len('.json')]}{kept_files.BACKUP_COUNTS_SUFFIX}"
        text = json.dumps({"components": 1, "references": 2})
        for size, read in ((4096, {"components": 1, "references": 2}), (4097, None)):
            with open(counts, "w", encoding="utf-8") as handle:
                handle.write(text.ljust(size))
            with self.subTest(size=size):
                self.assertEqual(self.store.backup_counts(path), read)

    def test_backups_are_listed_newest_first(self) -> None:
        os.makedirs(self.path("backups"))
        stamps = ("20261201T000000Z", "20261203T000000Z", "20261202T000000Z")
        key = self.store.workspace_key("ws-1")
        for stamp in stamps:
            self.write(os.path.join("backups", f"{key}_backup_full_{stamp}.json"), "{}")
        self.assertEqual(
            [os.path.basename(path)[-21:-5] for path in self.store.list_backups("ws-1")],
            sorted(stamps, reverse=True),
        )


if __name__ == "__main__":
    unittest.main()
