import concurrent.futures
import ipaddress
import logging
import re
import socket
import threading
import time
from collections.abc import Mapping
from dataclasses import fields as dataclass_fields
from dataclasses import is_dataclass
from datetime import datetime
from enum import Enum
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Optional,
    Sequence,
    Tuple,
    TypeGuard,
    TypeVar,
    cast,
)
from urllib.parse import quote, unquote, urlparse, urlunparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import parse_url as parse_urllib3_url
from urllib3.util.retry import Retry

from ardoq_sync.utils.exceptions import (
    APIError,
    ConfigurationError,
    IntegrationError,
    ValidationError,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import ascii_digits_exceed, ascii_int
from ardoq_sync.utils.text import LINE_CONTROLS

logger = logging.getLogger(__name__)

MAX_URL_LENGTH: int = 2048
MAX_STRING_LENGTH: int = 1024
MAX_MASK_REVEAL: int = 4
# Bounds repeated percent-decoding of a path; each pass shortens an encoded '%'.
MAX_UNQUOTE_PASSES: int = 3

REDACTED: str = "***REDACTED***"
# Keys whose values are credentials, compared lower-cased without "_", "-", "." and
# spaces, so "Master_User_Password", "masterUserPassword" and "Master User Password"
# are the same key.
SENSITIVE_KEYS: FrozenSet[str] = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "secret",
        "clientsecret",
        "apikey",
        "accesskey",
        "secretkey",
        "secretaccesskey",
        "privatekey",
        "privatekeyfile",
        "privatekeycontent",
        "token",
        "authtoken",
        "accesstoken",
        "refreshtoken",
        "sastoken",
        "connectionstring",
        "dbconnectionstring",
        "masteruserpassword",
        "authorization",
        "sshkey",
        "signingkey",
        "pwd",
        "passphrase",
        "credential",
        "secretvalue",
        "secretstring",
        "privatekeypem",
        "accountkey",
        # Azure's name for an account key. A catalogue's "primary_key" column name
        # is hidden with it: a key shown is worse than a column name withheld.
        "primarykey",
        "secondarykey",
        "sharedkey",
        "sharedaccesskey",
        "masterkey",
        "encryptionkey",
        "licensekey",
        "licencekey",
        "cookie",
        "sessionid",
        "sasurl",
        "sasuri",
    }
)
# A key ending in one of these is a credential too, such as "ansible_password",
# "db_password" or "client_secret".
SENSITIVE_KEY_SUFFIXES: Tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "apikey",
    "apitoken",
    "accesskey",
    "secretkey",
    "privatekey",
    "privatekeyfile",
    "accesstoken",
    "authtoken",
    "refreshtoken",
    "sastoken",
    "bearertoken",
    "connectionstring",
    "token",
    "sshkey",
    "signingkey",
    "authorization",
    "pwd",
    "passphrase",
    "credential",
    "secretvalue",
    "secretstring",
    "privatekeypem",
    "accountkey",
    "primarykey",
    "secondarykey",
    "sharedkey",
    "sharedaccesskey",
    "masterkey",
    "encryptionkey",
    "licensekey",
    "licencekey",
    "cookie",
    "sessionid",
    "sasurl",
    "sasuri",
)
# An object that names a setting in one of these keys holds it in one of
# _PAIR_VALUE_KEYS, as environment variables, application settings and tags do:
# {"name": "DB_PASSWORD", "value": "..."}. Compared lower-cased.
_PAIR_NAME_KEYS: FrozenSet[str] = frozenset({"name", "key"})
_PAIR_VALUE_KEYS: FrozenSet[str] = frozenset({"value"})
# Words that, before "tokens", make the name a number of tokens and not a list of them.
_TOKEN_COUNT_WORDS: Tuple[str, ...] = (
    "max",
    "min",
    "total",
    "num",
    "input",
    "output",
    "prompt",
    "completion",
    "used",
    "remaining",
)
_KEY_NOISE = re.compile(r"[\s_.\-]+")
_KEY_TOKEN_SPLIT = re.compile(r"[\s_.\-]+|(?<=[a-z0-9])(?=[A-Z])")
# Deeper than any connector's records nest; bounds the recursion on hostile input.
MAX_REDACTION_DEPTH: int = 32
# Statuses that mean the server did not process a request, so sending a POST that
# is not idempotent again cannot apply it twice.
UNPROCESSED_STATUSES: FrozenSet[int] = frozenset({429, 503})

_SAFE_ID = re.compile(r"^[a-zA-Z0-9_\-:.]+$")
# Control-plane API job IDs: "job_" and a UUID4's 32 hex digits.
JOB_ID_PATTERN = r"^job_[0-9a-f]{32}$"
# Blocklist of loopback/wildcard hosts rejected by validate_url; not a bind address.
_LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # noqa: S104
# Names that resolve only inside a private network: loopback aliases (RFC 6761),
# multicast DNS, private-use zones and Kubernetes services (*.svc.cluster.local).
# A two-label cluster name ("redis.default") has no suffix to tell it from a
# public name, so it is not refused here: the egress policy of the workload is
# what keeps a request from an in-cluster service.
_INTERNAL_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".svc", ".cluster")
# Public addresses that answer only from inside a cloud network and hand out
# platform configuration: Azure's WireServer.
PLATFORM_SERVICE_ADDRESSES = frozenset({ipaddress.IPv4Address("168.63.129.16")})
_DATE_DDMMYYYY = re.compile(r"[0-9]{2}-[0-9]{2}-[0-9]{4}")


def mask_sensitive_value(value: str, show_last: int = MAX_MASK_REVEAL) -> str:
    """
    Masks sensitive data for safe logging/display.

    Reveals at most the last MAX_MASK_REVEAL characters, and only when the value
    is more than twice that length: revealing 4 of a 5-character secret would
    disclose most of it, so short values are redacted outright.
    """
    show_last = max(0, min(show_last, MAX_MASK_REVEAL))
    if not value or show_last == 0 or len(value) <= show_last * 2:
        return "***REDACTED***"
    return f"***...{value[-show_last:]}"


def sanitize_for_log(value: Any, max_len: int = 200) -> str:
    """Produces a safe string for log interpolation (strips control chars, caps length)."""
    s = LINE_CONTROLS.sub("", str(value))
    if len(s) > max_len:
        return s[:max_len] + " [TRUNCATED]"
    return s


def sanitize_dict_strings(
    data: Any,
    max_str_len: int = MAX_STRING_LENGTH,
    _depth: int = 0,
    _max_depth: int = 8,
) -> Any:
    """Recursively sanitizes all string values in a dict/list structure."""
    if _depth > _max_depth:
        return data
    if is_json_object(data):
        return {
            k: sanitize_dict_strings(v, max_str_len, _depth + 1, _max_depth)
            for k, v in data.items()
        }
    if is_json_array(data):
        return [sanitize_dict_strings(item, max_str_len, _depth + 1, _max_depth) for item in data]
    if isinstance(data, str):
        return LINE_CONTROLS.sub("", data)[:max_str_len]
    return data


def _is_sensitive_key(key: Any) -> bool:
    if not isinstance(key, str):
        return False
    normalised = _KEY_NOISE.sub("", key).lower()
    if normalised in SENSITIVE_KEYS or normalised.endswith(SENSITIVE_KEY_SUFFIXES):
        return True
    if normalised.endswith("s"):
        # "secrets", "api_keys" and "bearer_tokens" hold what their singular does.
        # "max_tokens" and "total_tokens" are counts, known by the word before.
        singular = normalised[:-1]
        counted = singular.endswith("token") and singular[:-5].endswith(_TOKEN_COUNT_WORDS)
        if not counted and (
            singular in SENSITIVE_KEYS or singular.endswith(SENSITIVE_KEY_SUFFIXES)
        ):
            return True
    tokens = [part.lower() for part in _KEY_TOKEN_SPLIT.split(key) if part]
    return bool(tokens) and tokens[-1] == "pass"


def _redacted_value(key: Any, value: Any, depth: int, named: bool = False) -> Any:
    # A flag or an empty value holds no credential, and says whether one is set.
    paired = named and isinstance(key, str) and key.lower() in _PAIR_VALUE_KEYS
    if (paired or _is_sensitive_key(key)) and value is not None and not isinstance(value, bool):
        return REDACTED
    return redact_sensitive_fields(value, depth + 1)


def _names_a_credential(data: Mapping[Any, Any]) -> bool:
    return any(
        isinstance(key, str) and key.lower() in _PAIR_NAME_KEYS and _is_sensitive_key(value)
        for key, value in data.items()
    )


def _is_any_mapping(value: object) -> TypeGuard[Mapping[Any, Any]]:
    return isinstance(value, Mapping)


def redact_sensitive_fields(data: Any, _depth: int = 0) -> Any:
    """``data`` with the value of every credential-named key (SENSITIVE_KEYS, a
    name ending in one of SENSITIVE_KEY_SUFFIXES, or the plural of either) replaced
    by REDACTED, and with it the ``value`` of an object whose ``name`` or ``key``
    is such a name.

    Mappings, tuples, sets and dataclass instances are copied, never changed in
    place, so a caller's record stays as it was read. Anything nested deeper than
    MAX_REDACTION_DEPTH is replaced by REDACTED: what was not checked is not returned.
    """
    if _depth > MAX_REDACTION_DEPTH:
        return REDACTED
    if _is_any_mapping(data):
        named = _names_a_credential(data)
        return {key: _redacted_value(key, value, _depth, named) for key, value in data.items()}
    if is_dataclass(data) and not isinstance(data, type):
        return {
            item.name: _redacted_value(item.name, getattr(data, item.name), _depth)
            for item in dataclass_fields(data)
        }
    if isinstance(data, tuple):
        as_dict = getattr(cast(object, data), "_asdict", None)
        if callable(as_dict):
            mapped = cast(Mapping[Any, Any], as_dict())
            return {key: _redacted_value(key, value, _depth) for key, value in mapped.items()}
        return [redact_sensitive_fields(item, _depth + 1) for item in cast(Iterable[Any], data)]
    if is_json_array(data):
        return [redact_sensitive_fields(item, _depth + 1) for item in data]
    if isinstance(data, (set, frozenset)):
        return [redact_sensitive_fields(item, _depth + 1) for item in cast(Iterable[Any], data)]
    return data


def quote_path_segment(value: str, context: str = "path segment") -> str:
    """``value`` percent-encoded as one URL path segment. "." and ".." are refused:
    quoting leaves them as they are, and a server-supplied one would climb the path."""
    if value in ("", ".", ".."):
        raise APIError(f"Security Validation Failed: {context} is not a path segment.")
    return quote(value, safe="")


def validate_id(identifier: str, context: str = "ID", max_length: int = 256) -> str:
    """Validates an external identifier before it is interpolated into a URL or query."""
    if not identifier:
        return identifier

    id_str = str(identifier)

    if len(id_str) > max_length:
        logger.warning("Invalid %s: exceeds maximum length of %d", context, max_length)
        raise IntegrationError(f"Security Validation Failed: {context} too long.")

    if not _SAFE_ID.match(id_str):
        logger.warning("Invalid %s format detected: %s", context, mask_sensitive_value(id_str))
        raise IntegrationError(f"Security Validation Failed: Invalid {context} format.")

    return id_str


def _is_internal_ip(ip: Any) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_internal_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            return _is_internal_ip(ip.sixtofour)
        if ip.teredo is not None:
            return _is_internal_ip(ip.teredo[0]) or _is_internal_ip(ip.teredo[1])
        if ip.is_site_local:
            return True
    return bool(
        ip in PLATFORM_SERVICE_ADDRESSES
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or not ip.is_global
    )


_UNICODE_DOTS = frozenset({"\u3002", "\uff0e", "\uff61"})
_ASCII_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _valid_ascii_host_syntax(host: str) -> bool:
    """True when ``host`` (stripped of trailing dot, lower-case) is an IP literal, an
    alternate IPv4 literal ``inet_aton`` parses, or valid RFC 1123 / STD3 labels."""
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if all(_ASCII_HOST_LABEL.fullmatch(label) is not None for label in host.split(".")):
        return True
    try:
        socket.inet_aton(host)
        return host.isascii() and not any(ch.isspace() for ch in host) and "\x00" not in host
    except (OSError, ValueError):
        return False


def _idna2008_host(hostname: str) -> Optional[str]:
    """``hostname`` encoded via ``idna`` (IDNA2008, matching ``requests``/``urllib3``)."""
    import idna

    stripped = hostname.rstrip(".")
    if not stripped:
        return None
    if stripped.isascii():
        return stripped.lower()
    try:
        return idna.encode(stripped, uts46=True).decode("ascii").lower()
    except idna.IDNAError:
        return None


def normalize_ascii_hostname(hostname: Optional[str], context: str) -> str:
    """Normalises a host name or IP literal to lower-case ASCII, rejecting Unicode dot
    lookalikes, zone identifiers, control characters and invalid STD3 / IDNA labels."""
    if not hostname:
        raise ConfigurationError(f"Invalid {context}: Missing network location.")
    if (
        any(dot in hostname for dot in _UNICODE_DOTS)
        or "\\" in hostname
        or "%" in hostname
        or LINE_CONTROLS.search(hostname)
        or any(ch.isspace() for ch in hostname)
    ):
        raise ConfigurationError(f"Invalid {context}: Malformed host.")
    if ":" in hostname:
        bare_v6 = hostname.strip("[]")
        try:
            ipaddress.IPv6Address(bare_v6)
        except ValueError as error:
            raise ConfigurationError(f"Invalid {context}: Malformed host.") from error
        return bare_v6.lower()
    stripped = hostname.rstrip(".")
    if not stripped or ".." in stripped or hostname.endswith(".."):
        raise ConfigurationError(f"Invalid {context}: Malformed host.")
    try:
        ascii_host = stripped.encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise ConfigurationError(f"Invalid {context}: Malformed host.") from error
    # The codec above is IDNA 2003 and the HTTP client encodes with IDNA 2008. A
    # name the two encode differently would be checked as one host and requested
    # as another, so it is refused.
    if not stripped.isascii() and _idna2008_host(stripped) != ascii_host:
        raise ConfigurationError(
            f"Invalid {context}: Host name is ambiguous between IDNA versions."
        )
    if not _valid_ascii_host_syntax(ascii_host):
        raise ConfigurationError(f"Invalid {context}: Malformed host.")
    return ascii_host + ("." if hostname.endswith(".") else "")


def _reject_internal_host(hostname: Optional[str], context: str) -> None:
    """
    Blocks loopback, private, link-local and reserved destinations (SSRF defence).

    Address literals and reserved internal name suffixes are checked. Any other
    DNS name that resolves to an internal address is not, because resolution
    here would not bind the later request.
    """
    if not hostname:
        return
    # Normalise IDNA labels before checking loopbacks, suffixes or IP literals.
    normalised = normalize_ascii_hostname(hostname, context)
    # A trailing dot is the same host to the resolver ("localhost." is localhost).
    host = normalised.rstrip(".")
    if host in _LOOPBACK_HOSTNAMES:
        raise ConfigurationError(f"Invalid {context}: Localhost URLs not allowed.")
    if host.endswith(_INTERNAL_HOST_SUFFIXES):
        raise ConfigurationError(f"Invalid {context}: Internal host names are not allowed.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is None:
        # The resolver also accepts integer, hex, octal and short IPv4 forms
        # ("2130706433", "0x7f000001", "127.1") that ipaddress rejects. Any host
        # inet_aton parses is an IP literal; only the dotted-quad form is allowed.
        try:
            packed = socket.inet_aton(host)
        except OSError:
            if "." not in host:
                # A single label ("kubernetes", "redis") resolves through the search
                # domains to an in-cluster or on-premises service; outbound hosts are
                # fully qualified names.
                raise ConfigurationError(
                    f"Invalid {context}: Host must be a fully qualified name."
                ) from None
            return
        ip = ipaddress.IPv4Address(packed)
        if str(ip) != host:
            raise ConfigurationError(
                f"Invalid {context}: IP addresses must use dotted-quad notation."
            )
    if _is_internal_ip(ip):
        raise ConfigurationError(f"Invalid {context}: Private/internal IP addresses not allowed.")


def _has_traversal(path: str) -> bool:
    """True if any decoding of ``path`` up to MAX_UNQUOTE_PASSES contains '..'."""
    for _ in range(MAX_UNQUOTE_PASSES + 1):
        if ".." in path:
            return True
        decoded = unquote(path)
        if decoded == path:
            return False
        path = decoded
    return ".." in path


def is_same_host(base_url: str, url: object) -> bool:
    """Whether ``url`` is an https URL on ``base_url``'s host and under its path, so
    a request to it may carry the credentials meant for that API. A server-supplied
    link (a next page, a contributors URL) is followed only when this holds: it
    names no user, climbs no directory, stays under the path the base URL was
    configured with and is no longer than MAX_URL_LENGTH. A caller that knows the
    exact path a link must have pins that too."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        return False
    if "\\" in url or LINE_CONTROLS.search(url) or any(ch.isspace() for ch in url):
        return False
    try:
        target, base = urlparse(url), urlparse(base_url)
        target_port, base_port = target.port, base.port
    except ValueError:
        return False
    if target.scheme != "https" or not target.netloc or "@" in target.netloc:
        return False
    try:
        target_host = normalize_ascii_hostname(target.hostname, "URL").rstrip(".")
        base_host = normalize_ascii_hostname(base.hostname, "URL").rstrip(".")
        u3_target = parse_urllib3_url(url)
        u3_base = parse_urllib3_url(base_url)
    except (ConfigurationError, ValueError):
        return False
    if (
        u3_target.scheme != "https"
        or u3_target.auth is not None
        or (u3_target.port or 443) != (u3_base.port or 443)
    ):
        return False
    idna2008_target = _idna2008_host((u3_target.host or "").strip("[]"))
    idna2008_base = _idna2008_host((u3_base.host or "").strip("[]"))
    if (
        idna2008_target is None
        or idna2008_base is None
        or idna2008_target != idna2008_base
        or idna2008_target != base_host
    ):
        return False
    if (target_host, target_port or 443) != (base_host, base_port or 443) or _has_traversal(
        target.path
    ):
        return False
    prefix = base.path.rstrip("/")
    return not prefix or target.path == prefix or target.path.startswith(prefix + "/")


def validate_url(url: str, context: str = "URL", allow_query: bool = True) -> str:
    """
    Validates an outbound URL and returns it stripped of its fragment with an ASCII host.
    Rejects every scheme but https, backslashes, embedded credentials, internal hosts and
    traversal, and, without ``allow_query``, a query or fragment: a base URL that paths
    are joined to must end at its path.
    """
    if not url:
        raise ConfigurationError(f"Missing {context}")

    if len(url) > MAX_URL_LENGTH:
        raise ConfigurationError(f"Invalid {context}: URL exceeds maximum length.")

    if "\\" in url or LINE_CONTROLS.search(url) or any(ch.isspace() for ch in url):
        raise ConfigurationError(f"Invalid {context}: Malformed URL.")

    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as e:
        raise ConfigurationError(f"Invalid {context}: Malformed URL.") from e

    if parsed.scheme != "https":
        raise ConfigurationError(f"Invalid {context}: Scheme must be https.")

    if not parsed.netloc or not parsed.hostname:
        raise ConfigurationError(f"Invalid {context}: Missing network location.")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigurationError(f"Invalid {context}: URLs must not contain embedded credentials.")

    if port is not None and not 1 <= port <= 65535:
        raise ConfigurationError(f"Invalid {context}: Invalid port.")

    normalised_host = normalize_ascii_hostname(parsed.hostname, context)
    try:
        _reject_internal_host(normalised_host, context)
    except ValueError as e:
        raise ConfigurationError(f"Invalid {context}: Malformed host.") from e

    if _has_traversal(parsed.path):
        raise ConfigurationError(f"Invalid {context}: Path traversal detected.")

    if not allow_query and (parsed.query or parsed.fragment or "?" in url or "#" in url):
        raise ConfigurationError(f"Invalid {context}: A base URL takes no query or fragment.")

    bare_host = normalised_host.rstrip(".")
    host_netloc = f"[{bare_host}]" if ":" in bare_host else bare_host
    rebuilt_netloc = f"{host_netloc}:{port}" if port is not None else host_netloc
    rebuilt = urlunparse(parsed._replace(netloc=rebuilt_netloc, fragment=""))
    try:
        u3 = parse_urllib3_url(rebuilt)
    except ValueError as e:
        raise ConfigurationError(f"Invalid {context}: Malformed URL.") from e
    u3_host = (u3.host or "").lower().rstrip(".").strip("[]")
    if u3.scheme != "https" or u3.auth is not None or u3_host != bare_host or u3.port != port:
        raise ConfigurationError(f"Invalid {context}: Malformed URL.")
    return rebuilt


def validate_date(date_str: str, context: str = "Date") -> str:
    """Validates a dd-mm-yyyy date string as accepted by the Entrio alerts API."""
    if not date_str:
        raise ValidationError(f"Missing {context}")
    if not _DATE_DDMMYYYY.fullmatch(date_str):
        raise ValidationError(f"Invalid {context} format. Expected dd-mm-yyyy.")
    try:
        datetime.strptime(date_str, "%d-%m-%Y")
    except ValueError as error:
        raise ValidationError(f"Invalid {context}: {date_str} is not a calendar date.") from error
    return date_str


def http_status(error: BaseException) -> str:
    """The HTTP status of a failed request, or "N/A" when no response arrived."""
    return str(getattr(getattr(error, "response", None), "status_code", None) or "N/A")


class PostRetry(Enum):
    """When a session sends a POST again."""

    # A POST may not be idempotent, such as an Ardoq batch.
    NEVER = "never"
    # Only on 429 and 503, and never after a read error, when the server may have
    # applied it: for POSTs that are not idempotent, such as SQL statements.
    UNPROCESSED = "unprocessed"
    # As GET is retried: for POSTs that only read, or that carry an idempotency key.
    IDEMPOTENT = "idempotent"


# The longest wait a Retry-After header is honoured for; urllib3 would otherwise
# sleep up to six hours on a server's say-so.
RETRY_AFTER_MAX_SECONDS = 30.0


class _CappedRetry(Retry):
    """urllib3's Retry with Retry-After waits bounded by RETRY_AFTER_MAX_SECONDS."""

    def get_retry_after(self, response: Any) -> Optional[float]:
        wait: Optional[float] = super().get_retry_after(response)
        return None if wait is None else min(wait, RETRY_AFTER_MAX_SECONDS)


class _UnprocessedPostRetry(_CappedRetry):
    """urllib3's Retry, which also retries a POST, only on UNPROCESSED_STATUSES.

    urllib3 retries a read error only for methods in ``allowed_methods``, which
    leaves POST out, so a POST the server may have received is never sent twice.
    """

    def is_retry(self, method: str, status_code: int, has_retry_after: bool = False) -> bool:
        if method.upper() == "POST":
            return status_code in UNPROCESSED_STATUSES and status_code in (
                self.status_forcelist or ()
            )
        return super().is_retry(method, status_code, has_retry_after)


# The most a session built here reads of one response body. Larger than any page a
# source returns; a client that knows a tighter bound passes its own.
MAX_RESPONSE_BYTES: int = 512 * 1024 * 1024
_READ_CHUNK_BYTES: int = 65536


class ResponseTooLarge(requests.RequestException):
    """A response body went past the bound its session reads."""


class _BoundedBody:
    """A urllib3 response body that fails once more than ``max_bytes`` of it, as
    decoded, have been read. Everything else is the body's own."""

    def __init__(self, raw: Any, max_bytes: int) -> None:
        self._raw = raw
        self._max_bytes = max_bytes
        self._size = 0

    def _counted(self, chunk: bytes) -> bytes:
        self._size += len(chunk)
        if self._size > self._max_bytes:
            raise ResponseTooLarge(f"Response body is larger than {self._max_bytes} bytes.")
        return chunk

    def stream(self, amt: int = _READ_CHUNK_BYTES, decode_content: Optional[bool] = None) -> Any:
        for chunk in self._raw.stream(amt, decode_content=decode_content):
            yield self._counted(chunk)

    def read(self, amt: Optional[int] = None, **kwargs: Any) -> bytes:
        if amt is None:
            # Never the whole of a body of unknown size: one byte past the bound.
            amt = self._max_bytes - self._size + 1
        return self._counted(self._raw.read(amt, **kwargs))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


def _keep_authorization(request: requests.PreparedRequest) -> requests.PreparedRequest:
    """Credentials for a request that names none: whatever its headers already hold."""
    return request


class BoundedSession(requests.Session):
    """A session that refuses a response body larger than ``max_response_bytes``.

    requests reads a whole body into memory before a caller can look at its size.
    Here every response is requested as a stream and its body read through a count
    that raises ResponseTooLarge, so an oversized or endless body is never held; the
    caller finds the body in ``content``, ``text`` and ``json()`` as usual, or reads
    the stream itself when it asked for one, under the same bound.

    A redirect is refused before its body is read: requests would read it whole to
    release the connection.

    Credentials come from the caller alone. requests gives a request that names
    none the ``~/.netrc`` entry of its host, as basic authentication that replaces
    an ``Authorization`` header; here such a request keeps the headers it has. The
    proxy and CA bundle settings of the environment still apply.
    """

    def __init__(self, max_response_bytes: int = MAX_RESPONSE_BYTES) -> None:
        super().__init__()
        self.max_response_bytes = max_response_bytes

    def prepare_request(self, request: requests.Request) -> requests.PreparedRequest:
        if not request.auth and not self.auth:
            request.auth = _keep_authorization
        return super().prepare_request(request)

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        wants_stream = bool(kwargs.get("stream"))
        follows_redirects = bool(kwargs.get("allow_redirects", True))
        kwargs["stream"] = True
        kwargs["allow_redirects"] = False
        response = super().send(request, **kwargs)
        try:
            if follows_redirects and response.is_redirect:
                raise requests.TooManyRedirects(
                    f"Exceeded {self.max_redirects} redirects.", response=response
                )
            declared = response.headers.get("Content-Length", "")
            if ascii_digits_exceed(declared, self.max_response_bytes):
                raise ResponseTooLarge(
                    f"Response body is larger than {self.max_response_bytes} bytes."
                )
            response.raw = _BoundedBody(response.raw, self.max_response_bytes)
            if not wants_stream:
                # Read now, as a session does for a request that asked for no stream.
                _ = response.content
        except BaseException:
            response.close()
            raise
        return response


DEFAULT_BACKOFF_FACTOR: float = 0.3


def create_session_with_retries(
    retries: int = 3,
    backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
    status_forcelist: Tuple[int, ...] = (500, 502, 503, 504, 429),
    post_retry: PostRetry = PostRetry.NEVER,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
) -> requests.Session:
    """
    Builds a requests.Session that speaks only verified HTTPS, with bounded retries.

    By default retries are limited to urllib3's idempotent method set: retrying
    POST would risk duplicating non-idempotent writes (e.g. Ardoq batch deletes)
    on a response that was in fact applied server-side. ``post_retry`` widens
    that for a client whose POSTs are safe to send again (PostRetry).

    Redirects are refused. requests drops only the Authorization header on a
    cross-origin redirect, so the API keys connectors set as session headers
    (t-api-key, api-token, X-Apikey) would follow one, and the target would never
    have passed validate_url. A redirect raises requests.TooManyRedirects.

    A response body larger than ``max_response_bytes`` raises ResponseTooLarge, a
    requests.RequestException, before it is held in memory (BoundedSession).
    """
    session = BoundedSession(max_response_bytes)
    retry_class = _UnprocessedPostRetry if post_retry is PostRetry.UNPROCESSED else _CappedRetry
    allowed_methods = Retry.DEFAULT_ALLOWED_METHODS
    if post_retry is PostRetry.IDEMPOTENT:
        allowed_methods = allowed_methods | frozenset({"POST"})
    retry = retry_class(
        total=retries,
        read=retries,
        connect=retries,
        backoff_factor=backoff_factor,
        status_forcelist=status_forcelist,
        allowed_methods=allowed_methods,
        raise_on_status=False,
        respect_retry_after_header=True,
    )
    session.mount("https://", HTTPAdapter(max_retries=retry))
    # requests mounts a plain-HTTP adapter by default; without it no request and no
    # redirect can leave TLS.
    session.adapters.pop("http://", None)
    session.verify = True
    session.max_redirects = 0
    return session


# What a request that is safe to send again is repeated after, as urllib3
# repeats it on a session built with retries.
REPEATED_STATUSES: Tuple[int, ...] = (500, 502, 503, 504, 429)
MAX_SEND_ATTEMPTS = 4


def send_repeated(
    send: Callable[[], requests.Response],
    attempts: int = MAX_SEND_ATTEMPTS,
    sleep: Optional[Callable[[float], None]] = None,
    backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
    statuses: Tuple[int, ...] = REPEATED_STATUSES,
) -> requests.Response:
    """What ``send`` answers, sent again, at most ``attempts`` times in all, after
    a connection that failed or timed out and after a status of ``statuses``,
    with a growing wait between two sends that honours a ``Retry-After`` up to
    RETRY_AFTER_MAX_SECONDS. The last answer or failure is the caller's. A caller
    that waits out a 429 in its own way leaves it out of ``statuses``.

    For a request that is safe to send again and whose address must reach no log
    line. Before each retry of its own urllib3 logs a warning that names the
    path and the query of the request, so such a session is built with
    ``retries=0`` and the repeats are made here, where nothing is logged. A
    failure of TLS is not repeated: it is no fault of the moment."""
    wait_for = sleep if sleep is not None else time.sleep
    attempts = max(1, attempts)
    for attempt in range(1, attempts + 1):
        asked: Optional[float] = None
        try:
            response = send()
        except requests.exceptions.SSLError:
            raise
        except (requests.ConnectionError, requests.Timeout):
            if attempt == attempts:
                raise
        else:
            if response.status_code not in statuses or attempt == attempts:
                return response
            header = str(response.headers.get("Retry-After") or "")
            # A header that is no plain number of seconds asks for nothing.
            seconds = ascii_int(header)
            asked = None if seconds is None else float(seconds)
            response.close()
        backoff = backoff_factor * (2 ** (attempt - 1))
        wait_for(min(RETRY_AFTER_MAX_SECONDS, asked if asked is not None else backoff))
    raise AssertionError("unreachable: the last attempt returns or raises")


def is_session(candidate: object) -> bool:
    """Whether ``candidate`` is a requests.Session by its real type. A double that
    only claims to be one has no settings to copy, and is shared as it is."""
    return issubclass(type(candidate), requests.Session)


def copy_settings(source: requests.Session, session: requests.Session) -> None:
    """Gives ``session`` the headers, credentials, TLS and proxy settings of
    ``source``, and nothing of its transport or its state."""
    session.headers.update(source.headers)
    session.auth = source.auth
    session.verify = source.verify
    session.cert = source.cert
    session.proxies = dict(source.proxies)
    session.trust_env = source.trust_env


def session_like(source: requests.Session) -> requests.Session:
    """A session with ``source``'s headers, credentials, TLS and proxy settings and
    its transport adapters, which are safe to share between threads; the cookies
    and the rest of a session's state are not, so each thread gets its own. It
    reads responses under ``source``'s bound when ``source`` has one."""
    session = (
        BoundedSession(source.max_response_bytes)
        if isinstance(source, BoundedSession)
        else requests.Session()
    )
    copy_settings(source, session)
    session.max_redirects = source.max_redirects
    session.adapters.clear()
    for prefix, adapter in source.adapters.items():
        session.mount(prefix, adapter)
    return session


_Item = TypeVar("_Item")
_Read = TypeVar("_Read")


class PerThreadSession:
    """Hands each calling thread its own session; requests.Session is not thread-safe.

    Given a requests.Session, the thread that asks first is handed that session
    and every other thread one configured like it (``session_like``). Any other
    object the caller passed in place of a session is handed to every thread as it
    is, so sharing it safely is then the caller's concern.
    """

    def __init__(
        self,
        injected: Optional[Any] = None,
        post_retry: PostRetry = PostRetry.NEVER,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
    ) -> None:
        self._injected = injected
        self._post_retry = post_retry
        self._max_response_bytes = max_response_bytes
        self._backoff_factor = backoff_factor
        # Guards the two below: ``close`` may run while workers still call ``get``.
        self._lock = threading.Lock()
        self._by_thread: Dict[int, requests.Session] = {}
        self._created: List[requests.Session] = []

    def get(self) -> requests.Session:
        injected = self._injected
        if injected is not None and not is_session(injected):
            return cast(requests.Session, injected)
        thread = threading.get_ident()
        with self._lock:
            session = self._by_thread.get(thread)
            if session is not None:
                return session
            if injected is None:
                session = create_session_with_retries(
                    backoff_factor=self._backoff_factor,
                    post_retry=self._post_retry,
                    max_response_bytes=self._max_response_bytes,
                )
                self._created.append(session)
            elif not self._by_thread:
                session = injected
            else:
                # Not closed with the rest: its adapters are the injected session's.
                session = session_like(injected)
            self._by_thread[thread] = session
            return session

    def map(
        self, read: Callable[[_Item], _Read], items: Sequence[_Item], workers: int, name: str
    ) -> List[_Read]:
        """``read`` of each of ``items``, in their order, at most ``workers`` at once
        on threads named ``name``; ``read`` takes its session from ``get``. The
        first failure is raised once the reads already started have ended, and the
        ones not yet started are not made. The workers' sessions are closed after."""
        if len(items) < 2 or workers < 2:
            return [read(item) for item in items]
        # Asked for here, so the calling thread keeps the injected session.
        self.get()
        try:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(workers, len(items)), thread_name_prefix=name
            ) as executor:
                futures = [executor.submit(read, item) for item in items]
                _, pending = concurrent.futures.wait(
                    futures, return_when=concurrent.futures.FIRST_EXCEPTION
                )
                for future in pending:
                    future.cancel()
                for future in futures:
                    if future.cancelled() or not future.done():
                        continue
                    error = future.exception()
                    if error is not None:
                        raise error
                return [future.result() for future in futures]
        finally:
            self.close()

    def close(self) -> None:
        """Closes the sessions this object created, never an injected one or its
        adapters. A thread that calls ``get`` afterwards is handed a new session."""
        with self._lock:
            created, self._created = self._created, []
            self._by_thread = {}
        for session in created:
            session.close()
