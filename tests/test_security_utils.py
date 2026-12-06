import logging
import re
import sys
import threading
import unittest
from contextlib import ExitStack
from typing import Any, Dict, List, Optional, Tuple, cast
from unittest.mock import MagicMock, patch

import requests
from requests.adapters import BaseAdapter, HTTPAdapter
from urllib3.exceptions import ReadTimeoutError
from urllib3.util.retry import Retry

from ardoq_sync.utils.exceptions import ConfigurationError, IntegrationError, ValidationError
from ardoq_sync.utils.logging import SafeFormatter
from ardoq_sync.utils.security import (
    JOB_ID_PATTERN,
    MAX_REDACTION_DEPTH,
    MAX_STRING_LENGTH,
    REDACTED,
    RETRY_AFTER_MAX_SECONDS,
    PerThreadSession,
    PostRetry,
    create_session_with_retries,
    http_status,
    is_same_host,
    mask_sensitive_value,
    quote_path_segment,
    redact_sensitive_fields,
    sanitize_dict_strings,
    sanitize_for_log,
    validate_date,
    validate_id,
    validate_url,
)


class TestHttpHelpers(unittest.TestCase):
    def test_http_status_reads_the_response_or_reports_none(self):
        response = requests.Response()
        response.status_code = 503
        self.assertEqual(http_status(requests.HTTPError(response=response)), "503")
        self.assertEqual(http_status(requests.ConnectionError("down")), "N/A")

    def test_job_id_pattern_accepts_only_api_job_ids(self):
        self.assertTrue(re.fullmatch(JOB_ID_PATTERN, "job_" + "0" * 32))
        for bad in ("job_../../x", "job_" + "0" * 31, "JOB_" + "0" * 32, "job_" + "g" * 32):
            self.assertIsNone(re.fullmatch(JOB_ID_PATTERN, bad))


class TestMasking(unittest.TestCase):
    def test_long_values_reveal_only_the_last_four_characters(self):
        self.assertEqual(mask_sensitive_value("abcdefghij"), "***...ghij")

    def test_short_values_are_fully_redacted(self):
        # Revealing 4 of a 5-character secret would disclose most of it.
        for value in ("", "a", "short", "12345678"):
            self.assertEqual(mask_sensitive_value(value), "***REDACTED***", value)

    def test_reveal_length_is_capped(self):
        self.assertEqual(mask_sensitive_value("a" * 40, show_last=32), "***...aaaa")

    def test_negative_reveal_length_cannot_leak(self):
        # A negative index would otherwise slice from the front of the value.
        self.assertEqual(mask_sensitive_value("sensitive-value", show_last=-1), "***REDACTED***")

    def test_never_returns_the_original_value(self):
        for value in ("x", "abcdefghijklmnop", "a" * 200):
            self.assertNotEqual(mask_sensitive_value(value), value)


class TestLogSanitisation(unittest.TestCase):
    def test_control_characters_are_stripped(self):
        self.assertEqual(sanitize_for_log("Clean\x00String"), "CleanString")

    def test_newlines_cannot_forge_log_entries(self):
        self.assertNotIn("\n", sanitize_for_log("user\nINFO: forged entry"))

    def test_ansi_escape_sequences_are_defanged(self):
        self.assertNotIn("\x1b", sanitize_for_log("\x1b[31mred\x1b[0m"))

    def test_long_values_are_truncated(self):
        self.assertTrue(sanitize_for_log("A" * 300).endswith("[TRUNCATED]"))

    def test_non_string_values_are_coerced(self):
        self.assertEqual(sanitize_for_log(42), "42")
        self.assertEqual(sanitize_for_log(None), "None")


class TestDictSanitisation(unittest.TestCase):
    def test_nested_strings_are_cleaned(self):
        cleaned = sanitize_dict_strings({"a": {"b": ["x\x00y"]}})
        self.assertEqual(cleaned["a"]["b"][0], "xy")

    def test_long_strings_are_capped(self):
        cleaned = sanitize_dict_strings({"k": "A" * (MAX_STRING_LENGTH + 50)})
        self.assertEqual(len(cleaned["k"]), MAX_STRING_LENGTH)

    def test_non_string_values_are_preserved(self):
        payload = {"n": 1, "f": 1.5, "b": True, "none": None}
        self.assertEqual(sanitize_dict_strings(payload), payload)

    def test_deep_nesting_is_bounded(self):
        payload: Dict[str, Any] = {}
        current = payload
        for _ in range(50):
            current["next"] = {}
            current = current["next"]
        sanitize_dict_strings(payload)  # must not recurse without limit


class TestUrlValidation(unittest.TestCase):
    def test_public_https_urls_are_accepted(self):
        self.assertEqual(validate_url("https://api.ardoq.com"), "https://api.ardoq.com")

    def test_loopback_is_blocked(self):
        for url in ("https://localhost/admin", "https://127.0.0.1/config", "https://[::1]/x"):
            with self.assertRaisesRegex(ConfigurationError, "Localhost", msg=url):
                validate_url(url)

    def test_internal_name_suffixes_are_blocked(self):
        for url in (
            "https://api.localhost/x",
            "https://printer.local/x",
            "https://vault.corp.internal/x",
            "https://kubernetes.default.svc.cluster.local/api",
            "https://METADATA.GOOGLE.INTERNAL/computeMetadata/v1/",
            "https://vault.internal./x",
        ):
            with self.assertRaisesRegex(ConfigurationError, "Internal host names", msg=url):
                validate_url(url)

    def test_public_names_that_only_contain_an_internal_suffix_are_accepted(self):
        for url in ("https://internal.example.com/", "https://local.example.com/"):
            self.assertEqual(validate_url(url), url)

    def test_private_and_link_local_ranges_are_blocked(self):
        for url in (
            "https://10.0.0.1/x",
            "https://192.168.1.1/x",
            "https://172.16.0.1/x",
            "https://169.254.169.254/latest/meta-data",  # cloud metadata service
            "https://0.0.0.0/x",
        ):
            with self.assertRaises(ConfigurationError, msg=url):
                validate_url(url)

    def test_every_scheme_but_https_is_blocked(self):
        for url in (
            "http://api.ardoq.com/x",
            "HTTP://api.ardoq.com/x",
            "file:///etc/passwd",
            "ftp://host/x",
            "gopher://host",
            "javascript:alert(1)",
        ):
            with self.assertRaisesRegex(ConfigurationError, "Scheme must be https", msg=url):
                validate_url(url)

    def test_embedded_credentials_are_rejected(self):
        with self.assertRaises(ConfigurationError):
            validate_url("https://user:pass@api.ardoq.com")

    def test_path_traversal_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            validate_url("https://api.ardoq.com/path/../secret")

    def test_encoded_path_traversal_is_rejected(self):
        for url in (
            "https://api.ardoq.com/a/%2e%2e/secret",
            "https://api.ardoq.com/a/%2E%2E/secret",
            "https://api.ardoq.com/a/%252e%252e/secret",
        ):
            with self.assertRaises(ConfigurationError, msg=url):
                validate_url(url)

    def test_alternative_ipv4_notations_are_rejected(self):
        # The resolver maps every one of these to 127.0.0.1 or 0.0.0.0.
        for url in (
            "https://2130706433/",
            "https://0x7f000001/",
            "https://017700000001/",
            "https://127.1/",
            "https://0/",
        ):
            with self.assertRaisesRegex(ConfigurationError, "dotted-quad", msg=url):
                validate_url(url)

    def test_trailing_dot_does_not_hide_localhost(self):
        with self.assertRaisesRegex(ConfigurationError, "Localhost"):
            validate_url("https://localhost./admin")

    def test_ipv4_mapped_ipv6_loopback_is_rejected(self):
        with self.assertRaisesRegex(ConfigurationError, "Private/internal"):
            validate_url("https://[::ffff:127.0.0.1]/")

    def test_public_dotted_quads_and_numeric_looking_hostnames_are_accepted(self):
        for url in ("https://8.8.8.8/", "https://10.example.com/", "https://1password.com/"):
            self.assertEqual(validate_url(url), url)

    def test_missing_host_is_rejected(self):
        for url in ("", "https://", "notaurl"):
            with self.assertRaises(ConfigurationError, msg=url):
                validate_url(url)

    def test_overlong_urls_are_rejected(self):
        with self.assertRaises(ConfigurationError):
            validate_url("https://api.ardoq.com/" + "a" * 3000)

    def test_fragments_are_stripped(self):
        self.assertNotIn("#", validate_url("https://api.ardoq.com/path#fragment"))

    def test_query_strings_are_preserved(self):
        self.assertIn("?a=1", validate_url("https://api.ardoq.com/p?a=1"))


class TestIdValidation(unittest.TestCase):
    def test_safe_identifiers_pass(self):
        self.assertEqual(validate_id("safe_id-123.X:y"), "safe_id-123.X:y")

    def test_injection_payloads_are_rejected(self):
        for value in (
            "illegal; DROP TABLE users",
            "illegal characters!",
            "../../etc/passwd",
            "id with spaces",
            "id\nnewline",
            "<script>",
            "id&cmd=1",
        ):
            with self.assertRaises(IntegrationError, msg=value):
                validate_id(value)

    def test_overlong_identifiers_are_rejected(self):
        with self.assertRaises(IntegrationError):
            validate_id("a" * 300)

    def test_empty_identifier_is_passed_through(self):
        self.assertEqual(validate_id(""), "")


class TestDateValidation(unittest.TestCase):
    def test_accepts_the_expected_format(self):
        self.assertEqual(validate_date("15-01-2024"), "15-01-2024")

    def test_rejects_other_formats_and_injection(self):
        for value in ("2024-01-15", "15/01/2024", "", "1-1-2024", "15-01-2024 OR 1=1"):
            with self.assertRaises(ValidationError, msg=value):
                validate_date(value)

    def test_rejects_dates_that_are_not_on_the_calendar(self):
        # The pattern alone accepted 99-99-9999.
        for value in ("99-99-9999", "31-02-2024", "00-01-2024", "29-02-2023"):
            with self.assertRaises(ValidationError, msg=value):
                validate_date(value)
        self.assertEqual(validate_date("29-02-2024"), "29-02-2024")


class _RedirectingAdapter(BaseAdapter):
    """Answers every request with a 302 to ``location`` and records what it was sent."""

    def __init__(self, location: str) -> None:
        super().__init__()
        self._location = location
        self.requested: List[Optional[str]] = []

    # The transport options are ignored: nothing leaves the process.
    def send(
        self,
        request: requests.PreparedRequest,
        stream: bool = False,
        timeout: Any = None,
        verify: Any = True,
        cert: Any = None,
        proxies: Any = None,
    ) -> requests.Response:
        self.requested.append(request.url)
        response = requests.Response()
        response.status_code = 302
        response.headers["Location"] = self._location
        response.url = request.url or ""
        response.request = request
        response._content = b""
        return response

    def close(self):
        pass


class TestSessionFactory(unittest.TestCase):
    def setUp(self):
        self.session = create_session_with_retries()
        self.addCleanup(self.session.close)

    def test_tls_verification_is_on(self):
        self.assertTrue(self.session.verify)

    def test_only_https_is_mounted(self):
        self.assertEqual(list(self.session.adapters), ["https://"])
        self.assertIsInstance(self.session.adapters["https://"], HTTPAdapter)

    def test_plain_http_requests_are_refused(self):
        with self.assertRaises(requests.exceptions.InvalidSchema):
            self.session.get("http://api.example.com/x", timeout=1)

    def test_redirects_are_refused_before_the_api_key_is_resent(self):
        # requests keeps custom headers on a cross-origin redirect, so following one
        # would hand the connector's API key to the redirect target.
        self.session.headers["api-token"] = "connector-key"
        adapter = _RedirectingAdapter("https://attacker.example.com/collect")
        self.session.mount("https://", adapter)
        for method in ("get", "post", "delete"):
            with self.subTest(method=method):
                with self.assertRaises(requests.TooManyRedirects):
                    getattr(self.session, method)("https://api.example.com/x", timeout=1)
        self.assertEqual(adapter.requested, ["https://api.example.com/x"] * 3)

    def test_same_origin_and_downgrade_redirects_are_refused_too(self):
        for location in ("/moved", "http://api.example.com/x", "//169.254.169.254/metadata"):
            with self.subTest(location=location):
                adapter = _RedirectingAdapter(location)
                self.session.mount("https://", adapter)
                with self.assertRaises(requests.TooManyRedirects):
                    self.session.get("https://api.example.com/x", timeout=1)
                self.assertEqual(len(adapter.requested), 1)

    def _mounted(self) -> HTTPAdapter:
        adapter = self.session.adapters["https://"]
        assert isinstance(adapter, HTTPAdapter)
        return adapter

    def test_retries_are_configured_for_transient_failures(self):
        retry = self._mounted().max_retries
        self.assertEqual(retry.total, 3)
        for status in (429, 500, 502, 503, 504):
            self.assertIn(status, retry.status_forcelist or ())

    def test_post_is_not_retried(self):
        # Retrying a batch that contains deletes could apply them twice.
        self.assertNotIn("POST", self._mounted().max_retries.allowed_methods or ())

    def test_no_response_headers_are_sent_as_request_headers(self):
        for header in ("X-Frame-Options", "Strict-Transport-Security", "X-Content-Type-Options"):
            self.assertNotIn(header, self.session.headers)


def mounted_retry(post_retry: PostRetry) -> Retry:
    session = create_session_with_retries(post_retry=post_retry)
    adapter = session.adapters["https://"]
    session.close()
    assert isinstance(adapter, HTTPAdapter)
    return adapter.max_retries


def read_timeout() -> ReadTimeoutError:
    return ReadTimeoutError(None, "/x", "timed out")  # type: ignore[arg-type]


class TestPostRetries(unittest.TestCase):
    """NFR-REL-04: a POST is sent again only where that cannot apply it twice."""

    def test_by_default_a_post_is_never_sent_again(self) -> None:
        retry = mounted_retry(PostRetry.NEVER)
        for status in (429, 503, 502):
            self.assertFalse(retry.is_retry("POST", status))
        self.assertTrue(retry.is_retry("GET", 502))

    def test_an_unprocessed_post_is_sent_again_only_when_it_was_refused(self) -> None:
        retry = mounted_retry(PostRetry.UNPROCESSED)
        self.assertTrue(retry.is_retry("POST", 429))
        self.assertTrue(retry.is_retry("POST", 503))
        # The warehouse may have run the statement before a 500, 502 or 504.
        for status in (500, 502, 504):
            self.assertFalse(retry.is_retry("POST", status))
        self.assertTrue(retry.is_retry("GET", 502))
        # Nor after a read error, when the request may have arrived.
        with self.assertRaises(ReadTimeoutError):
            retry.increment("POST", "/x", error=read_timeout())
        # The policy holds on every later attempt, not only the first.
        later = retry.increment("POST", "/x", error=None, response=None)
        self.assertIs(type(later), type(retry))
        self.assertFalse(later.is_retry("POST", 502))

    def test_an_idempotent_post_is_retried_as_a_read(self) -> None:
        retry = mounted_retry(PostRetry.IDEMPOTENT)
        for status in (429, 500, 502, 503, 504):
            self.assertTrue(retry.is_retry("POST", status))
        self.assertEqual(retry.increment("POST", "/x", error=read_timeout()).read, 2)

    def test_per_thread_sessions_carry_the_policy(self) -> None:
        sessions = PerThreadSession(post_retry=PostRetry.UNPROCESSED)
        session = sessions.get()
        self.addCleanup(session.close)
        adapter = session.adapters["https://"]
        assert isinstance(adapter, HTTPAdapter)
        self.assertTrue(adapter.max_retries.is_retry("POST", 503))
        self.assertFalse(adapter.max_retries.is_retry("POST", 502))


class TestRedaction(unittest.TestCase):
    def test_credential_named_keys_are_redacted_at_any_depth(self) -> None:
        record = {
            "id": "db-1",
            "Password": "p",
            "master_user_password": "p",
            "properties": {
                "MasterUserPassword": "p",
                "port": 5432,
                "tags": [{"Key": "owner", "api-key": "k"}],
            },
            "connectionString": "Server=x;Password=y",
            "SAS_Token": "t",
            "name": "db",
        }
        redacted = redact_sensitive_fields(record)
        self.assertEqual(redacted["id"], "db-1")
        self.assertEqual(redacted["name"], "db")
        self.assertEqual(redacted["properties"]["port"], 5432)
        for value in (
            redacted["Password"],
            redacted["master_user_password"],
            redacted["properties"]["MasterUserPassword"],
            redacted["properties"]["tags"][0]["api-key"],
            redacted["connectionString"],
            redacted["SAS_Token"],
        ):
            self.assertEqual(value, REDACTED)
        self.assertEqual(redacted["properties"]["tags"][0]["Key"], "owner")

    def test_the_callers_record_is_left_as_it_was(self) -> None:
        record = {"token": "t", "nested": {"secret": "s"}}
        redact_sensitive_fields(record)
        self.assertEqual(record, {"token": "t", "nested": {"secret": "s"}})

    def test_a_whole_credential_value_is_replaced_and_lookalikes_are_kept(self) -> None:
        redacted = redact_sensitive_fields(
            {
                "privateKey": {"pem": "x"},
                "tokens_used": 3,
                "secretArn": "arn:aws:secret",
                "ansible_password": "p",
                "db-password": "p",
                "client_secret": "s",
                "storageConnectionString": "c",
                "password_policy": "strict",
                "has_password": True,
                "admin_password": None,
            }
        )
        for key in (
            "privateKey",
            "ansible_password",
            "db-password",
            "client_secret",
            "storageConnectionString",
        ):
            self.assertEqual(redacted[key], REDACTED, key)
        self.assertEqual(redacted["tokens_used"], 3)
        self.assertEqual(redacted["secretArn"], "arn:aws:secret")
        self.assertEqual(redacted["password_policy"], "strict")
        # Flags and empty values hold no credential.
        self.assertIs(redacted["has_password"], True)
        self.assertIsNone(redacted["admin_password"])

    def test_the_common_names_of_a_credential_and_their_plurals_are_redacted(self) -> None:
        names = (
            "pwd",
            "db_pwd",
            "passphrase",
            "ssh_passphrase",
            "credential",
            "aws_credentials",
            "secret_value",
            "SecretString",
            "client_secret_value",
            "private_key_pem",
            "AccountKey",
            "primaryKey",
            "secondaryKey",
            "sharedKey",
            "SharedAccessKey",
            "master_key",
            "encryption_key",
            "license_key",
            "licence_key",
            "cookie",
            "Set-Cookie",
            "session_id",
            "sas_url",
            "blobSasUri",
            "secrets",
            "passwords",
            "tokens",
            "api_keys",
            "connection_strings",
        )
        redacted = redact_sensitive_fields(dict.fromkeys(names, "held"))
        self.assertEqual({name for name, value in redacted.items() if value != REDACTED}, set())
        kept = redact_sensitive_fields(
            {"address": "1 Main St", "status": "ok", "keys": 3, "class": "a", "pwd_policy": "x"}
        )
        self.assertNotIn(REDACTED, kept.values())

    def test_the_value_of_an_object_that_names_a_credential_is_redacted(self) -> None:
        redacted = redact_sensitive_fields(
            {
                "environment": [
                    {"name": "DB_PASSWORD", "value": "p"},
                    {"name": "LOG_LEVEL", "value": "debug"},
                    {"Name": "ApiKey", "Value": "k", "slotSetting": False},
                ],
                "Tags": [
                    {"Key": "connection-string", "Value": "c"},
                    {"Key": "owner", "Value": "me"},
                ],
                "name": "token",
                "description": "A component called token has no value to hide.",
            }
        )
        self.assertEqual(
            redacted["environment"],
            [
                {"name": "DB_PASSWORD", "value": REDACTED},
                {"name": "LOG_LEVEL", "value": "debug"},
                {"Name": "ApiKey", "Value": REDACTED, "slotSetting": False},
            ],
        )
        self.assertEqual(redacted["Tags"][0], {"Key": "connection-string", "Value": REDACTED})
        self.assertEqual(redacted["Tags"][1], {"Key": "owner", "Value": "me"})
        self.assertEqual(redacted["name"], "token")

    def test_hostile_nesting_is_bounded(self) -> None:
        deep: Any = {"password": "p"}
        for _ in range(MAX_REDACTION_DEPTH + 5):
            deep = {"next": deep}
        self.assertIsInstance(redact_sensitive_fields(deep), dict)
        self.assertEqual(redact_sensitive_fields(("a", {"token": "t"})), ["a", {"token": REDACTED}])
        # What lay below the bound was returned unredacted.
        leaf: Any = redact_sensitive_fields(deep)
        while isinstance(leaf, dict):
            node = cast(Dict[str, Any], leaf)
            leaf = node.get("next", node.get("password"))
        self.assertEqual(leaf, REDACTED)
        self.assertNotIn("'p'", repr(redact_sensitive_fields(deep)))


class TestRetryAfterCap(unittest.TestCase):
    def test_a_servers_retry_after_is_honoured_up_to_the_cap(self) -> None:
        # Urllib3 slept up to six hours on a Retry-After header.
        hours = MagicMock(headers={"Retry-After": "21600"})
        seconds = MagicMock(headers={"Retry-After": "5"})
        for post_retry in (PostRetry.NEVER, PostRetry.UNPROCESSED):
            adapter = create_session_with_retries(post_retry=post_retry).get_adapter(
                "https://x.example.com"
            )
            assert isinstance(adapter, HTTPAdapter)
            retry: Retry = adapter.max_retries
            with self.subTest(post_retry=post_retry):
                self.assertEqual(retry.get_retry_after(hours), RETRY_AFTER_MAX_SECONDS)
                self.assertEqual(retry.get_retry_after(seconds), 5)
                self.assertIsNone(retry.get_retry_after(MagicMock(headers={})))


class TestFindingsF07(unittest.TestCase):
    """Input and output gaps."""

    def test_a_base_url_takes_no_query_or_fragment(self) -> None:
        for url in (
            "https://a.example.com/api?x=1",
            "https://a.example.com/#f",
            "https://a.example.com/?",
        ):
            with (
                self.subTest(url=url),
                self.assertRaisesRegex(ConfigurationError, "query or fragment"),
            ):
                validate_url(url, allow_query=False)
        self.assertEqual(
            validate_url("https://login.example.com/keys?appid=1"),
            "https://login.example.com/keys?appid=1",
        )

    def test_cluster_and_single_label_hosts_are_refused(self) -> None:
        for url in (
            "https://kubernetes/",
            "https://redis:6380/",
            "https://redis.default.svc/",
            "https://api.default.svc.cluster/",
        ):
            with self.subTest(url=url), self.assertRaises(ConfigurationError):
                validate_url(url)

    def test_dot_segments_are_no_path_segment(self) -> None:
        for value in ("", ".", ".."):
            with self.subTest(value=value), self.assertRaises(IntegrationError):
                quote_path_segment(value)
        self.assertEqual(quote_path_segment("a/b c"), "a%2Fb%20c")
        self.assertEqual(quote_path_segment("..."), "...")

    def test_c1_controls_and_unicode_separators_are_stripped(self) -> None:
        self.assertEqual(sanitize_for_log("a\x85b\u2028c\u2029d\x9be"), "abcde")

    def test_a_traceback_cannot_forge_a_log_line(self) -> None:
        formatter = SafeFormatter("%(levelname)s %(message)s")
        try:
            raise RuntimeError("boom\nERROR forged admin login\x1b[2J")
        except RuntimeError:
            record = logging.LogRecord(
                "x", logging.ERROR, __file__, 1, "failed", None, sys.exc_info()
            )
        lines = formatter.format(record).splitlines()
        self.assertEqual(lines[0], "ERROR failed")
        self.assertTrue(all(line.startswith("    ") for line in lines[1:]))
        self.assertNotIn("\x1b", "\n".join(lines))


class TestPerThreadSession(unittest.TestCase):
    def test_each_thread_gets_its_own_session_and_keeps_it(self) -> None:
        sessions = PerThreadSession()
        mine = sessions.get()
        self.addCleanup(mine.close)
        self.assertIs(sessions.get(), mine)

        seen: List[Tuple[requests.Session, requests.Session]] = []

        def other_thread() -> None:
            session = sessions.get()
            seen.append((session, sessions.get()))
            session.close()

        thread = threading.Thread(target=other_thread)
        thread.start()
        thread.join(timeout=5)
        first, second = seen[0]
        self.assertIs(first, second)
        self.assertIsNot(first, mine)
        self.assertEqual(first.max_redirects, 0)

    def test_map_reads_in_order_each_worker_through_its_own_session(self) -> None:
        injected = requests.Session()
        self.addCleanup(injected.close)
        sessions = PerThreadSession(injected)
        barrier = threading.Barrier(3, timeout=5)

        def read(item: int) -> Tuple[int, int]:
            barrier.wait()
            return item, id(sessions.get())

        read_by = sessions.map(read, [3, 1, 2], 3, "map-test")
        self.assertEqual([item for item, _ in read_by], [3, 1, 2])
        self.assertEqual(len({session for _, session in read_by}), 3)
        self.assertNotIn(id(injected), {session for _, session in read_by})
        # The calling thread still has the injected session afterwards.
        self.assertIs(sessions.get(), injected)

    def test_map_of_one_item_or_one_worker_reads_on_the_calling_thread(self) -> None:
        sessions = PerThreadSession(MagicMock())
        caller = threading.get_ident()

        def read(item: int) -> int:
            return threading.get_ident()

        self.assertEqual(sessions.map(read, [1], 6, "map-test"), [caller])
        self.assertEqual(sessions.map(read, [1, 2], 1, "map-test"), [caller, caller])
        self.assertEqual(sessions.map(read, [], 6, "map-test"), [])

    def test_map_raises_the_first_failure_and_makes_no_read_not_yet_started(self) -> None:
        sessions = PerThreadSession(MagicMock())
        started: List[int] = []
        never = threading.Event()

        def read(item: int) -> int:
            started.append(item)
            if item == 0:
                raise ValueError("down")
            # Holds its worker until the failure has been seen.
            never.wait(0.2)
            return item

        with self.assertRaisesRegex(ValueError, "down"):
            sessions.map(read, list(range(40)), 2, "map-test")
        self.assertLess(len(started), 40)

    def test_an_injected_session_is_not_shared_between_threads(self) -> None:
        injected = requests.Session()
        self.addCleanup(injected.close)
        injected.headers["X-Key"] = "k"
        injected.verify = "/etc/ssl/ca.pem"
        injected.cert = ("/etc/ssl/client.pem", "/etc/ssl/client.key")
        injected.proxies = {"https": "https://proxy.example.com:8443"}
        injected.auth = ("user", "pw")
        sessions = PerThreadSession(injected)
        self.assertIs(sessions.get(), injected)
        seen: List[requests.Session] = []
        thread = threading.Thread(target=lambda: seen.append(sessions.get()))

        thread.start()
        thread.join(timeout=5)
        self.assertIs(sessions.get(), injected)
        other = seen[0]
        self.assertIsNot(other, injected)
        self.assertEqual(other.headers["X-Key"], "k")
        self.assertEqual(other.verify, "/etc/ssl/ca.pem")
        self.assertEqual(other.cert, injected.cert)
        self.assertEqual(other.proxies, injected.proxies)
        self.assertEqual(other.auth, ("user", "pw"))
        self.assertIs(other.adapters["https://"], injected.adapters["https://"])
        with patch.object(injected.adapters["https://"], "close") as close:
            sessions.close()
        close.assert_not_called()

    def test_a_session_double_is_handed_to_every_thread(self) -> None:
        injected = MagicMock(spec=requests.Session)
        sessions = PerThreadSession(injected)
        seen: List[Any] = []
        thread = threading.Thread(target=lambda: seen.append(sessions.get()))
        thread.start()
        thread.join(timeout=5)
        self.assertIs(seen[0], injected)

    def test_close_while_workers_ask_for_sessions_leaves_none_open(self) -> None:
        sessions = PerThreadSession()
        stop = threading.Event()
        handed: List[requests.Session] = []

        def worker() -> None:
            while not stop.is_set():
                handed.append(sessions.get())

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for _ in range(50):
            sessions.close()
        stop.set()
        for thread in threads:
            thread.join(timeout=5)
        sessions.close()
        self.assertEqual(sessions._created, [])
        self.assertEqual(sessions._by_thread, {})

    def test_close_closes_the_sessions_it_created_and_starts_afresh(self) -> None:
        sessions = PerThreadSession()
        created: List[requests.Session] = [sessions.get()]
        thread = threading.Thread(target=lambda: created.append(sessions.get()))
        thread.start()
        thread.join(timeout=5)
        self.assertIsNot(created[0], created[1])
        with ExitStack() as stack:
            closes = [stack.enter_context(patch.object(s, "close", wraps=s.close)) for s in created]
            sessions.close()
        for close in closes:
            close.assert_called_once_with()
        fresh = sessions.get()
        self.addCleanup(fresh.close)
        self.assertNotIn(fresh, created)
        sessions.close()

    def test_close_leaves_an_injected_session_open(self) -> None:
        injected = MagicMock(spec=requests.Session)
        sessions = PerThreadSession(injected)
        self.assertIs(sessions.get(), injected)
        sessions.close()
        injected.close.assert_not_called()


if __name__ == "__main__":
    unittest.main()


class TestIsSameHost(unittest.TestCase):
    def test_only_https_urls_on_the_base_host_match(self) -> None:
        base = "https://api.example.com/v1"
        self.assertTrue(is_same_host(base, "https://api.example.com/v1/next?page=2"))
        self.assertTrue(is_same_host(base, "https://API.example.com/v1/next"))
        self.assertTrue(is_same_host(base + "/", "https://api.example.com/v1"))
        self.assertTrue(is_same_host("https://api.example.com", "https://api.example.com/any"))
        # Under the path the API was configured with, or not at all.
        for elsewhere in ("/next", "/v10/next", "/v1x", "/admin/v1/next", ""):
            with self.subTest(path=elsewhere):
                self.assertFalse(is_same_host(base, f"https://api.example.com{elsewhere}"))
        for url in (
            "http://api.example.com/next",
            "https://evil.example.com/next",
            "/relative/path",
            "",
            None,
            42,
            "https://api.example.com.evil.io/x",
        ):
            with self.subTest(url=url):
                self.assertFalse(is_same_host(base, url))

    def test_the_default_port_is_the_same_whether_written_or_not(self) -> None:
        self.assertTrue(
            is_same_host("https://api.example.com/v1", "https://api.example.com:443/v1/x")
        )
        self.assertTrue(
            is_same_host("https://api.example.com:443/v1", "https://api.example.com/v1/x")
        )
        self.assertFalse(
            is_same_host("https://api.example.com/v1", "https://api.example.com:8443/v1/x")
        )
        self.assertFalse(
            is_same_host("https://api.example.com:8443/v1", "https://api.example.com/v1/x")
        )

    def test_a_count_of_tokens_is_not_a_credential(self) -> None:
        usage = {"max_tokens": 4096, "total_tokens": 12, "inputTokens": 7}
        self.assertEqual(redact_sensitive_fields(usage), usage)
        held = {"access_tokens": ["a"], "bearer_tokens": ["b"], "tokens": ["c"], "api_keys": ["d"]}
        self.assertEqual(redact_sensitive_fields(held), dict.fromkeys(held, REDACTED))

    def test_a_host_the_two_idna_versions_encode_differently_is_refused(self) -> None:
        # Sharp s, final sigma and the zero-width joiner: IDNA 2003 maps them
        # away and IDNA 2008 keeps them, so the two name different hosts.
        for host in ("exa\u00dfmple.com", "exampl\u03c2.com", "exa\u200dmple.com"):
            with self.subTest(host=ascii(host)):
                with self.assertRaisesRegex(ConfigurationError, "IDNA|Malformed"):
                    validate_url(f"https://{host}/")
                self.assertFalse(is_same_host(f"https://{host}/", f"https://{host}/x"))
        # A name both versions encode alike is still accepted, in its ASCII form.
        self.assertEqual(
            validate_url("https://b\u00fccher.example.com/"),
            "https://xn--bcher-kva.example.com/",
        )

    def test_site_local_ipv6_and_the_azure_wire_server_are_internal(self) -> None:
        for url in (
            "https://[fec0::1]/",
            "https://[feff::1]/",
            "https://168.63.129.16/",
            "https://[::ffff:168.63.129.16]/",
            "https://instance-data.ec2.internal/latest/meta-data/",
        ):
            with self.subTest(url=url), self.assertRaises(ConfigurationError):
                validate_url(url)

    def test_a_link_with_a_user_a_climb_or_no_end_is_refused(self) -> None:
        base = "https://api.example.com/v1"
        for url in (
            "https://user@api.example.com/next",
            "https://user:pw@api.example.com/next",
            "https://api.example.com/v1/../admin",
            "https://api.example.com/v1/%2e%2e/admin",
            "https://api.example.com/v1/%252e%252e/admin",
            "https://api.example.com/v1/next?" + "x" * 2100,
            "https://[bad/next",
        ):
            with self.subTest(url=url[:50]):
                self.assertFalse(is_same_host(base, url))


class TestSensitiveKeySpellings(unittest.TestCase):
    def test_spaces_dots_and_more_credential_names_are_redacted(self) -> None:
        record = {
            "API Key": "k",
            "db.password": "p",
            "Client Secret": "s",
            "session_token": "t",
            "id-token": "t",
            "ssh_key": "k",
            "signing_key": "k",
            "Authorization": "Bearer x",
            "proxy-authorization": "Basic x",
            "token_count": 3,
            "keyboard": "qwerty",
            "authorization_required": True,
        }
        redacted = redact_sensitive_fields(record)
        for key in list(record)[:9]:
            self.assertEqual(redacted[key], REDACTED, key)
        self.assertEqual(redacted["token_count"], 3)
        self.assertEqual(redacted["keyboard"], "qwerty")
        self.assertIs(redacted["authorization_required"], True)

    def test_mapping_proxies_namedtuples_and_dataclasses_are_redacted(self) -> None:
        from dataclasses import dataclass
        from types import MappingProxyType
        from typing import NamedTuple

        class CredTuple(NamedTuple):
            username: str
            password: str

        @dataclass(frozen=True)
        class NestedSecret:
            api_key: str
            host: str

        payload = MappingProxyType(
            {
                "cred": CredTuple("alice", "s3cr3t"),
                "nested": NestedSecret(api_key="tok-123", host="api.example.com"),
                "items": frozenset({"plain"}),
            }
        )
        redacted = redact_sensitive_fields(payload)
        self.assertEqual(redacted["cred"], {"username": "alice", "password": REDACTED})
        self.assertEqual(redacted["nested"], {"api_key": REDACTED, "host": "api.example.com"})
        self.assertEqual(redacted["items"], ["plain"])


class TestUrlParserDifferentialDefences(unittest.TestCase):
    def test_backslash_authorities_unicode_dots_and_empty_userinfo_are_refused(self) -> None:
        from ardoq_sync.store.sql_warehouse import validate_workspace_url

        hostile_urls = (
            "https://169.254.169.254\\example.com/",
            "https://attacker.example.com\\adb-123.7.azuredatabricks.net",
            "https://127.0.0\u30021/keys",
            "https://127.0.0\uff0e1/keys",
            "https://127.0.0\uff611/keys",
            "https://localhost\u3002localdomain/",
            "https://@api.example.com/v1",
            "https://api.example.com/v1\\x",
        )
        for url in hostile_urls:
            with self.subTest(url=url):
                with self.assertRaises(ConfigurationError):
                    validate_url(url, "URL")
                self.assertFalse(is_same_host("https://api.example.com", url))

        with self.assertRaises(ConfigurationError):
            validate_workspace_url("https://attacker.example.com\\adb-123.7.azuredatabricks.net")

    def test_idna2008_differential_and_b2bi_host_delimiters_are_refused(self) -> None:
        from ardoq_sync.connectors.b2bi import validated_connection_url

        # Eszett maps to "ss" under IDNA2003 but Punycode under urllib3/requests IDNA2008.
        self.assertFalse(
            is_same_host(
                "https://git.enterprise-access.com/api/v3",
                "https://git.enterprise-acce\u00df.com/api/v3/repos?page=2",
            )
        )
        self.assertFalse(
            is_same_host(
                "https://git.enterprise.com/api/v3",
                "https://git.enter\u200dprise.com/api/v3/repos",
            )
        )
        for bad_dsn in (
            "postgresql://u:p@metadata.google.internal\n:5432/b2bi",
            "postgresql://u:p@redis.default.svc :5432/b2bi",
            "postgresql://u:p@safe.corp.internal hostaddr=169.254.169.254:5432/b2bi",
            "mssql+pyodbc://u:p@safe.corp.internal;Server=127.0.0.1:1433/b2bi?driver=ODBC",
            "postgresql://u:p@127.0.0.1\x00.corp.internal:5432/b2bi",
        ):
            with self.subTest(dsn=bad_dsn), self.assertRaises(ConfigurationError):
                validated_connection_url(bad_dsn)
        clean = validated_connection_url("postgresql://u:p@DB.Corp.Internal.:5432/b2bi")
        self.assertEqual(clean.host, "db.corp.internal")
