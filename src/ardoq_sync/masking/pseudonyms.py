"""Stable, keyed pseudonyms for sensitive values (ADR 0061).

A pseudonym is worked out from the value and a key with HMAC-SHA256, so the
same value always gives the same pseudonym under one key, two environments
with their own keys share none, and nobody without the key can find a value
by hashing guesses. Each kind keeps the shape its value has, so a field, a
join or a dashboard that worked on the value works on the pseudonym:

- ``name``: ``masked-`` and twelve hexadecimal digits.
- ``email``: ``u-<digits>@masked.invalid``, which is still a mail address.
- ``id``: a UUID, 32 hexadecimal digits, twelve digits (an AWS account) and
  three groups of four show their last four characters only, an asterisk for
  each of the others (``text_patterns.HIDDEN_PART``); anything else becomes a
  ``name`` pseudonym. Where such a value tells components apart, in a
  component's name, its keyed pseudonym (``identifier``) stands there
  instead, which keeps a UUID a UUID and twelve digits twelve digits: two
  values may end alike.
- ``ip``: an IPv4 address becomes one in ``10.0.0.0/8`` and an IPv6 address one
  in ``fd00::/16``, each keeping its prefix length; the addresses that name no
  one machine (``text_patterns.KEPT_ADDRESSES``: every network or none, the
  loopback, the private and documentation blocks written as networks) stay,
  and so does a MAC address, which is no approved kind. ``10.0.0.0/8`` is the
  largest private block, so an IPv4 pseudonym has 24 bits: among 10,000
  addresses about three pairs share one. An address is an attribute and never
  what a component is found by, so two machines then show one masked address
  and nothing is merged.
- ``cost``: the figure times one secret factor between 0.5 and 2 for the key,
  so order, sign, zero and every ratio hold. One figure known both ways gives
  the factor away; a factor for each figure would have broken sums and ranks.
- ``text``: free text keeps its words. The values of the approved kinds in it,
  as they are normally written, become their pseudonyms: mail addresses, the
  users and passwords of URLs, the names in LDAP distinguished names, Windows
  accounts written with their domain, the server of a UNC path and the
  account of a home directory, IP addresses, UUIDs, AWS accounts, Google Cloud
  project IDs, Oracle Cloud identifiers and hosts' qualified names. A UUID and
  an AWS account show their last four characters, as in an ``id`` field. A
  cloud resource's identifier written into it (an Azure resource ID, an ARN
  that names an identity, a Google Cloud resource path) keeps its shape, and
  the account, the resource group and the resources it names become theirs. What
  each is found by, and what is left as it is so that the text still reads, is
  ``ardoq_sync.masking.text_patterns``. A person's name, a host named by one
  word and a host under a suffix that is not listed have no shape to find them
  by and stay, unless a component of the tree being pushed or one of its
  fields holds the name (``ardoq_sync.masking.names``).
- ``url``: a URL, such as a web site's binding, keeps its scheme, its port and
  what follows them; its host becomes a ``name`` pseudonym, or an ``ip`` one
  when it is an address, and a host that is empty or ``*`` stays. What follows
  the port is masked as ``text``, a user written before the host as a
  ``name``, and text that is no URL as ``text``. The masked views have no
  function for it, so no view column is of this kind.

A kind ending in ``_list`` is one text holding several values between commas
or semicolons; each is replaced on its own. ``unclassified`` is what nothing
classifies: text becomes a ``name`` pseudonym and a number another number of as
many digits, worked out from it and the key.

**Numbers.** Only a ``cost`` is scaled, because sums and ranks of costs are
what a dashboard shows. A number under any other sensitive kind, an account
number held as a number for one, is replaced by a number of as many digits
that says nothing of it: its order is lost with it.

The SQL of the masked views (``ardoq_sync.masking.views``) gives the same
pseudonyms for ``name``, ``email``, ``id`` and IPv4 values, and the same text.
"""

import hashlib
import hmac
import re
from decimal import ROUND_HALF_UP, Decimal
from typing import (
    AbstractSet,
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    Match,
    Pattern,
    Sequence,
    Tuple,
)

from ardoq_sync.masking.names import is_placeholder
from ardoq_sync.masking.text_patterns import (
    ACCOUNT_DIGITS,
    ACCOUNT_PATTERN,
    ADDRESS_CHARACTER,
    COLON,
    DN_EMBEDDED,
    DN_LAST_EMBEDDED,
    DN_LAST_PASSES,
    FOUND_BEFORE,
    HIDDEN_PART,
    HOME_EMBEDDED,
    IPV4_PATTERN,
    IPV6_PATTERN,
    KEPT_ADDRESSES,
    KEPT_IPV4_PATTERN,
    KEPT_KINDS,
    LOCAL_CHARACTER,
    LOGIN_ANY_DOMAIN_EMBEDDED,
    LOGIN_EMBEDDED,
    LOGIN_PARTS,
    MAC_PATTERN,
    MAIL_ENCODED_EMBEDDED,
    MAIL_UNUSUAL_EMBEDDED,
    PERSONAL_EMBEDDED,
    SERVICE_ACCOUNT_EMBEDDED,
    SHOWN_LAST_VALUES,
    SLASH,
    UNC_EMBEDDED,
    URL_CREDENTIALS_EMBEDDED,
    URL_USER_EMBEDDED,
    UUID_PATTERN,
    engine_patterns,
    partly_shown,
)
from ardoq_sync.utils.bounded_lists import is_more, without_more
from ardoq_sync.utils.dog_tag import address_spans
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_mapping
from ardoq_sync.utils.numbers import ascii_number

KIND_PLAIN = "plain"
KIND_NAME = "name"
KIND_EMAIL = "email"
KIND_ID = "id"
KIND_IP = "ip"
KIND_COST = "cost"
KIND_TEXT = "text"
KIND_URL = "url"
KIND_UNCLASSIFIED = "unclassified"
LIST_SUFFIX = "_list"
_SINGLE_KINDS = (KIND_NAME, KIND_EMAIL, KIND_ID, KIND_IP, KIND_TEXT, KIND_URL)
KINDS = frozenset(
    {
        KIND_PLAIN,
        KIND_COST,
        KIND_UNCLASSIFIED,
        *_SINGLE_KINDS,
        *(f"{kind}{LIST_SUFFIX}" for kind in _SINGLE_KINDS if kind != KIND_TEXT),
    }
)
# The kinds only the engine masks: a published view masks its columns in SQL,
# which has a function for none of them.
ENGINE_ONLY_KINDS = frozenset({KIND_URL, f"{KIND_URL}{LIST_SUFFIX}"})

NAME_PREFIX = "masked-"
NAME_DIGITS = 12
EMAIL_DOMAIN = "masked.invalid"
KEY_HEX_LENGTH = 64
# The setting a deployment's masking key is read from at run time.
KEY_SETTING = "ARDOQ_MASKING_KEY"
COST_FACTOR_LOW = 0.5
COST_FACTOR_SPAN = 1.5

_KEY = re.compile(rf"^[0-9a-fA-F]{{{KEY_HEX_LENGTH}}}$")
_UUID = re.compile(UUID_PATTERN)
_ACCOUNT = re.compile(ACCOUNT_PATTERN)
_IPV4 = re.compile(IPV4_PATTERN)
_IPV6 = re.compile(IPV6_PATTERN)
_MAC = re.compile(MAC_PATTERN)
_KEPT_IPV4 = re.compile(KEPT_IPV4_PATTERN)
_SHOWN_LAST = tuple((kind, re.compile(pattern)) for kind, pattern in SHOWN_LAST_VALUES.items())
_CENT = Decimal("0.01")
# A figure this large holds no cent that can be told from its neighbour, and
# ``Decimal`` would run out of digits to write one.
_NO_CENTS_FROM = 1e15
_DELIMITER = re.compile(r"\s*[,;]\s*")
# A URL as a binding or a link writes it: a scheme, a user and an at sign if
# any, a host bare or in brackets, a port if any, then a path, a query or a
# fragment. Each part is bounded by the characters that end it.
_URL = re.compile(
    r"(?P<lead>\s*)(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{0,31}://)"
    r"(?:(?P<user>[^\s/?#@\[\]]+)@)?"
    r"(?P<host>\[[^\]\s/?#@]*\]|[^\s/:?#@\[\]]*)"
    r"(?::(?P<port>[^\s/?#]*))?"
    r"(?P<rest>[/?#].*)?",
    re.DOTALL,
)
# A port as a binding writes it, a number or any port at all; anything else
# in its place is no port and is masked as a name.
_PORT = re.compile(r"[0-9]*|[*]")
# What a binding writes for a site that answers on every host name.
_ANY_HOST = "*"
_URL_USER = re.compile(URL_USER_EMBEDDED)
_URL_CREDENTIALS = re.compile(URL_CREDENTIALS_EMBEDDED)
_MAIL_UNUSUAL = re.compile(MAIL_UNUSUAL_EMBEDDED)
_MAIL_ENCODED = re.compile(MAIL_ENCODED_EMBEDDED)
_ENCODED_AT = "%40"
_DN = re.compile(DN_EMBEDDED)
_DN_LAST = re.compile(DN_LAST_EMBEDDED)
_LOGIN_OR_PATH = re.compile(LOGIN_EMBEDDED)
_LOGIN_ANY_DOMAIN = re.compile(LOGIN_ANY_DOMAIN_EMBEDDED)
_LOGIN_PARTS = re.compile(LOGIN_PARTS, re.DOTALL)
_UNC = re.compile(UNC_EMBEDDED)
_HOME = re.compile(HOME_EMBEDDED)
_SERVICE_ACCOUNT = re.compile(SERVICE_ACCOUNT_EMBEDDED)
_PERSONAL = re.compile(PERSONAL_EMBEDDED)
# The separators of an Azure resource ID and of an ARN, as written or as a
# URL encodes them; each is kept as it was written.
_ARM_SLASH = re.compile(f"({SLASH})")
_ARN_COLON = re.compile(f"({COLON})")
_TYPED_SEPARATORS = ("/", ":", "%2F", "%2f", "%3A", "%3a")
# What stands for the figure of a cost written into text.
AMOUNT_SHOWN = "<amount>"
# The four numbers at the end of a version a text keeps.
_VERSION_NUMBER = re.compile("[0-9]{1,3}(?:[.][0-9]{1,3}){3}$")
# The parts of a Google Cloud resource path that name a place, not a resource.
_GCP_PLACES = frozenset({"zones", "regions", "locations"})
_LOCAL_CHARACTER = re.compile(LOCAL_CHARACTER)
_ADDRESS_CHARACTER = re.compile(ADDRESS_CHARACTER)
_NO_DOMAINS: FrozenSet[str] = frozenset()
# What free text shows by its last four characters, as an ``id`` field does.
_PARTLY_SHOWN = frozenset(HIDDEN_PART)


def _of_local(character: str) -> bool:
    """Whether the part of a mail address in free text before its at sign may
    hold ``character``."""
    return _LOCAL_CHARACTER.fullmatch(character) is not None


def _of_address(character: str) -> bool:
    """Whether the domain of a mail address in free text may hold
    ``character``."""
    return _ADDRESS_CHARACTER.fullmatch(character) is not None


def checked_key(value: object, setting: str) -> bytes:
    """The key a setting holds: 64 hexadecimal digits, 32 bytes. Anything else
    raises, naming the setting and never the value."""
    if not isinstance(value, str) or not _KEY.fullmatch(value.strip()):
        raise ConfigurationError(f"{setting} must be {KEY_HEX_LENGTH} hexadecimal digits.")
    return bytes.fromhex(value.strip())


class Pseudonymizer:
    """The pseudonyms of one key. ``public_domains`` are the domains an
    operator adds to the public ones, whose hosts free text keeps
    (``text_patterns.public_domains``)."""

    def __init__(self, key: bytes, public_domains: Sequence[str] = ()) -> None:
        if len(key) * 2 != KEY_HEX_LENGTH:
            raise ConfigurationError("A masking key is 32 bytes.")
        self._key = key
        self._public_domains = tuple(public_domains)
        self._patterns = engine_patterns(self._public_domains)
        self._single: Dict[str, Callable[[str], str]] = {
            KIND_NAME: self.name,
            KIND_EMAIL: self.email,
            KIND_ID: self.shown_identifier,
            KIND_IP: self.address,
            KIND_TEXT: self.text,
            KIND_URL: self.url,
            KIND_UNCLASSIFIED: self.name,
        }
        self._cost_factor = (
            COST_FACTOR_LOW
            + int(self.digest(KIND_COST, "factor")[:8], 16) / 2**32 * COST_FACTOR_SPAN
        )

    def __repr__(self) -> str:
        return "Pseudonymizer(<key>)"

    @property
    def public_domains(self) -> Tuple[str, ...]:
        return self._public_domains

    def digest(self, kind: str, value: str) -> str:
        """HMAC-SHA256 of ``<kind>:<value>`` in hexadecimal."""
        message = f"{kind}:{value}".encode("utf-8")
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def name(self, value: str) -> str:
        if not value:
            return value
        return f"{NAME_PREFIX}{self.digest(KIND_NAME, value)[:NAME_DIGITS]}"

    def email(self, value: str) -> str:
        if not value:
            return value
        return f"u-{self.digest(KIND_EMAIL, value.lower())[:NAME_DIGITS]}@{EMAIL_DOMAIN}"

    def identifier(self, value: str) -> str:
        """The keyed pseudonym of an identifier, which no other value shares:
        what stands for one that tells components apart."""
        if not value:
            return value
        digest = self.digest(KIND_ID, value.lower())
        if _UUID.fullmatch(value):
            return "-".join((digest[:8], digest[8:12], digest[12:16], digest[16:20], digest[20:32]))
        if _ACCOUNT.fullmatch(value):
            return str(int(digest[:15], 16) % 10**ACCOUNT_DIGITS).zfill(ACCOUNT_DIGITS)
        return f"{NAME_PREFIX}{digest[:NAME_DIGITS]}"

    def shown_identifier(self, value: str) -> str:
        """An identifier as a reader is shown it: a UUID or an AWS account by
        its last four characters (``text_patterns.HIDDEN_PART``), anything else
        by its keyed pseudonym."""
        for kind, pattern in _SHOWN_LAST:
            if pattern.fullmatch(value):
                return partly_shown(kind, value)
        return self.identifier(value)

    def shown_in_part(self, value: str) -> bool:
        """Whether ``value`` is, whole, an identifier a reader is shown by its
        last four characters."""
        return any(pattern.fullmatch(value) for _, pattern in _SHOWN_LAST)

    def _id(self, value: str, identity: bool) -> str:
        return self.identifier(value) if identity else self.shown_identifier(value)

    def address(self, value: str) -> str:
        """An IP address, with or without a prefix length; text that is neither
        has the addresses in it replaced."""
        if (
            not value
            or value in KEPT_ADDRESSES
            or _KEPT_IPV4.fullmatch(value)
            or _MAC.fullmatch(value)
        ):
            return value
        digest = self.digest(KIND_IP, value.lower())
        suffix = value[value.index("/") :] if "/" in value else ""
        if _IPV4.fullmatch(value):
            octets = (str(int(digest[index : index + 2], 16)) for index in (0, 2, 4))
            return f"10.{'.'.join(octets)}{suffix}"
        if _IPV6.fullmatch(value):
            return f"fd00:{digest[:4]}:{digest[4:8]}:{digest[8:12]}::{digest[12:16]}{suffix}"
        return self.text(value)

    def url(self, value: str) -> str:
        """A URL with its host masked as a name, or as an address when it is
        one. Its scheme and port stay, so a reader still sees how a site is
        reached; a host that is empty, ``*`` or a word for no value names no
        machine and stays. A user before the host is masked as a name, what
        follows the port as free text, and text that is no URL as free text."""
        found = _URL.fullmatch(value)
        if found is None:
            return self.text(value)
        user, port, rest = found.group("user", "port", "rest")
        if port is not None and not _PORT.fullmatch(port):
            port = self.name(port)
        return "".join(
            (
                found.group("lead"),
                found.group("scheme"),
                f"{self.name(user)}@" if user else "",
                self._url_host(found.group("host")),
                "" if port is None else f":{port}",
                self.text(rest) if rest else "",
            )
        )

    def _url_host(self, host: str) -> str:
        """The host of a URL, bare or in brackets, masked as a name or an address."""
        bracketed = host.startswith("[") and host.endswith("]")
        bare = host[1:-1] if bracketed else host
        if not bare or bare == _ANY_HOST or is_placeholder(bare):
            return host
        if _IPV4.fullmatch(bare) or _IPV6.fullmatch(bare):
            masked = self.address(bare)
        else:
            masked = self.name(bare)
        return f"[{masked}]" if bracketed else masked

    def cost(self, value: float) -> float:
        """A figure scaled by the key's factor: a whole number stays whole, so two
        small ones that are close may come out equal; any other is rounded to
        the cent."""
        scaled = value * self._cost_factor
        return int(round(scaled)) if isinstance(value, int) else to_the_cent(scaled)

    @property
    def cost_factor(self) -> float:
        return self._cost_factor

    def found_by_shape(self, value: str) -> bool:
        """Whether the scrub of free text takes the whole of ``value`` as one mail
        address, address or identifier: it is then replaced by its shape wherever
        text holds it, with the pseudonym the scrub gives it, and is no name for
        a tree to look for."""
        if not value:
            return False
        if self._mails(value) == [(0, len(value))]:
            return True
        found = self._patterns.embedded.fullmatch(value)
        return found is not None and found.lastgroup not in KEPT_KINDS

    def text(self, value: str, identity: bool = False) -> str:
        """Free text with each mail address and each embedded address or
        identifier replaced by its pseudonym, in one pass over the text. With
        ``identity`` the text is a component's name, which tells it apart: an
        identifier in it is replaced by its keyed pseudonym, never shown in
        part."""
        if not value:
            return value
        parts: List[str] = []
        kept = 0
        for start, end, shown in self.shaped(value, identity=identity):
            parts.append(value[kept:start])
            parts.append(shown)
            kept = end
        parts.append(value[kept:])
        return "".join(parts)

    def shaped(
        self, value: str, domains: AbstractSet[str] = _NO_DOMAINS, identity: bool = False
    ) -> List[Tuple[int, int, str]]:
        """What ``text`` finds in ``value`` by its shape, in the order it stands
        there: where each mail address, address or identifier begins and
        ends, and the pseudonym it is replaced by. Whoever replaces other
        things in the same text (the names of a tree) is told by it what is
        one value and is not to be taken apart. ``domains`` are the domains,
        in small letters, that the tree's own names use: an account written
        with one of them in small letters (``corpfake\\jo``) is found too.
        ``identity`` is ``text``'s."""
        found: List[Tuple[int, int, str]] = []
        kept = 0
        for start, end, shown in self._named(value, self._addressed(value), domains):
            found.extend(self._embedded(value, kept, start, identity))
            found.append((start, end, shown))
            kept = end
        found.extend(self._embedded(value, kept, len(value), identity))
        return found

    def _named(
        self, value: str, found: List[Tuple[int, int, str]], domains: AbstractSet[str]
    ) -> List[Tuple[int, int, str]]:
        """``found`` and, between what it holds, the values of the parts of
        distinguished names, the Windows accounts written with their domain,
        the servers of UNC paths and the accounts of home directories. Each is
        looked for as a view looks for it: in the text as the step before left
        it, where what was found is a placeholder that ends whatever stands
        against it."""
        if "=" in value:
            for pattern in (_DN, *(_DN_LAST,) * DN_LAST_PASSES):
                hidden = self._hidden(value, found)
                parts = [
                    (
                        match.end(1),
                        match.end(),
                        self.name(value[match.end(1) : match.end()].strip()),
                    )
                    for match in pattern.finditer(hidden)
                ]
                if not parts and pattern is _DN_LAST:
                    # Each pass after it reads what this one read.
                    break
                found = sorted([*found, *parts]) if parts else found
        if "\\" in value or "%5" in value:
            found = self._logins(value, found, _LOGIN_OR_PATH, _NO_DOMAINS)
            if domains:
                found = self._logins(value, found, _LOGIN_ANY_DOMAIN, domains)
        if "\\" in value:
            found = self._led(value, found, _UNC)
        if "/" in value or "\\" in value:
            found = self._led(value, found, _HOME)
        if "serviceaccount:" in value:
            found = self._led(value, found, _SERVICE_ACCOUNT)
        if "/personal/" in value:
            found = self._led(value, found, _PERSONAL)
        return found

    def _logins(
        self,
        value: str,
        found: List[Tuple[int, int, str]],
        pattern: Pattern[str],
        domains: AbstractSet[str],
    ) -> List[Tuple[int, int, str]]:
        """``found`` and the accounts ``pattern`` finds between what it holds;
        a path it finds is kept. With ``domains``, only an account whose domain
        is one of them."""
        hidden = self._hidden(value, found)
        logins = [
            (*match.span(), self._login(value[match.start() : match.end()]))
            for match in pattern.finditer(hidden)
            if match.group(1) is None and (not domains or match.group(2).lower() in domains)
        ]
        return sorted([*found, *logins]) if logins else found

    def _led(
        self, value: str, found: List[Tuple[int, int, str]], pattern: Pattern[str]
    ) -> List[Tuple[int, int, str]]:
        """``found`` and what ``pattern`` finds between what it holds, after
        what its first group keeps."""
        hidden = self._hidden(value, found)
        parts = [
            (match.end(1), match.end(), self.name(value[match.end(1) : match.end()]))
            for match in pattern.finditer(hidden)
        ]
        return sorted([*found, *parts]) if parts else found

    @staticmethod
    def _hidden(value: str, found: Sequence[Tuple[int, int, str]]) -> str:
        """``value`` with what was found in it written over, at its length."""
        pieces: List[str] = []
        kept = 0
        for start, end, _ in found:
            pieces.append(value[kept:start])
            pieces.append(FOUND_BEFORE * (end - start))
            kept = end
        pieces.append(value[kept:])
        return "".join(pieces)

    def _login(self, found: str) -> str:
        """An account with its domain, each under its pseudonym, with one
        backslash between them however many were written, or the encoded one
        of a URL: a view shows one placeholder for all of it, and what stands
        around it is the same in both."""
        parts = _LOGIN_PARTS.match(found)
        if parts is None:
            return self.name(found)
        domain, separator, account = parts.groups()
        between = separator if separator.startswith("%") else "\\"
        return f"{self.name(domain)}{between}{self.name(account)}"

    def _mails(self, text: str) -> List[Tuple[int, int]]:
        """Where each mail address of ``text`` begins and ends; what only
        looks like one (``text_patterns.mail_exceptions``) is none."""
        if "@" not in text:
            return []
        exceptions = self._patterns.not_a_mail
        return [
            (start, end)
            for start, end in address_spans(text, _of_local, _of_address)
            if exceptions.match(text, start) is None
        ]

    def _addressed(self, value: str) -> List[Tuple[int, int, str]]:
        """What ``value`` holds that is an address, in the order it stands
        there: the user, password and host of a URL that names a password,
        which are one address; the mail addresses; the users its other URLs
        name; and the mail addresses written in a rarer form. A user is read
        as far as a mail address found in the same place begins:
        ``ftp://jo.fake@files.fake.example`` is one address."""
        found: List[Tuple[int, int, str]] = []
        in_url = "//" in value or "\\/" in value
        if in_url and ":" in value:
            found = [
                (*match.span(), self.email(f"{match.group(1)}@{match.group(2)}"))
                for match in _URL_CREDENTIALS.finditer(value)
            ]
        hidden = self._hidden(value, found) if found else value
        mails = self._mails(hidden)
        found.extend((start, end, self.email(value[start:end])) for start, end in mails)
        if in_url:
            for match in _URL_USER.finditer(hidden):
                start, end = match.span()
                for mail_start, mail_end in mails:
                    if mail_start < end and start < mail_end:
                        end = max(start, mail_start)
                if end > start:
                    found.append((start, end, self.name(value[start:end])))
        found.sort()
        if "@" in value:
            hidden = self._hidden(value, found)
            found.extend(
                (*match.span(), self.email(value[match.start() : match.end()]))
                for match in _MAIL_UNUSUAL.finditer(hidden)
            )
            found.sort()
        if _ENCODED_AT in value:
            hidden = self._hidden(value, found)
            found.extend(
                (*match.span(), self._encoded_email(value[match.start() : match.end()]))
                for match in _MAIL_ENCODED.finditer(hidden)
            )
            found.sort()
        return found

    def _encoded_email(self, found: str) -> str:
        """A mail address a URL encodes, as its pseudonym encoded the same way."""
        return self.email(found.replace(_ENCODED_AT, "@")).replace("@", _ENCODED_AT)

    def _embedded(
        self, value: str, start: int, end: int, identity: bool
    ) -> List[Tuple[int, int, str]]:
        """The addresses and identifiers between two mail addresses, which
        are looked for there as in a text of its own."""
        if start >= end:
            return []
        found: List[Tuple[int, int, str]] = []
        for match in self._patterns.embedded.finditer(value[start:end]):
            if match.lastgroup in KEPT_KINDS:
                # Only the version's numbers are one value; the words before
                # them are text, which a tree's names may be found in.
                number = _VERSION_NUMBER.search(match.group(0))
                if number is not None:
                    first = start + match.start() + number.start()
                    found.append((first, start + match.end(), number.group(0)))
                continue
            found.append(
                (start + match.start(), start + match.end(), self._replacement(match, identity))
            )
        return found

    def _replacement(self, match: Match[str], identity: bool) -> str:
        found = match.group(0)
        kind = match.lastgroup or ""
        if not identity and kind in _PARTLY_SHOWN:
            return partly_shown(kind, found)
        if match.lastgroup == "ocid":
            head, _, unique = found.rpartition(".")
            return f"{head}.{self.digest(KIND_ID, unique.lower())[:32]}"
        if match.lastgroup in ("ipv4", "ipv6"):
            return self.address(found)
        if match.lastgroup == "arm":
            return self._arm(found, identity)
        if match.lastgroup == "arn":
            return self._arn(found, identity)
        if match.lastgroup == "uuid_bare":
            # The digits its hyphenated form is given, so the two still agree.
            spelt = "-".join(found[a:b] for a, b in ((0, 8), (8, 12), (12, 16), (16, 20), (20, 32)))
            return self.identifier(spelt).replace("-", "")
        if match.lastgroup in ("account_dashed", "account_spaced"):
            between = "-" if match.lastgroup == "account_dashed" else " "
            digits = self.identifier(found.replace(between, ""))
            return between.join(digits[index : index + 4] for index in (0, 4, 8))
        if match.lastgroup == "path":
            return self._gcp_path(found, identity)
        if match.lastgroup == "host":
            # As the field that holds a host's name shows it.
            return self.name(found)
        if match.lastgroup == "tenant":
            # The labels that name the tenant, and the suffix that says what
            # kind of host it is, which is kept.
            suffix = match.start(self._patterns.embedded.groupindex["tenant"] + 1)
            return self.name(found[: suffix - match.start()]) + found[suffix - match.start() :]
        if match.lastgroup == "amount":
            # What says the figure is money, before it or after it, is kept,
            # as a view keeps the groups of ``AMOUNT_EMBEDDED``.
            first = self._patterns.embedded.groupindex["amount"] + 1
            kept = [match.group(index) or "" for index in range(first, first + 4)]
            return kept[0] + AMOUNT_SHOWN + "".join(kept[1:])
        return self._id(found, identity)

    def _arn(self, found: str, identity: bool) -> str:
        """An ARN with its account and what it names replaced; its colons are
        kept as they were written."""
        pieces = _ARN_COLON.split(found, maxsplit=5)
        account, resource = pieces[8], pieces[10]
        if not account:
            # No account says whose it is: the whole of what it names does.
            return "".join((*pieces[:10], self.name(resource)))
        return "".join((*pieces[:8], self._id(account, identity), pieces[9], self._typed(resource)))

    def _typed(self, resource: str) -> str:
        """The resource part of an ARN: its type kept, what it names replaced."""
        for separator in _TYPED_SEPARATORS:
            kind, found, named = resource.partition(separator)
            if found and named:
                return f"{kind}{separator}{self.name(named)}"
        return self.name(resource)

    def _arm(self, found: str, identity: bool) -> str:
        """An Azure resource ID with its subscription, resource group and each
        resource replaced, or a management group's ID with its name replaced;
        the words between them, and a provider's namespace, say what kind of
        thing each is and stay."""
        pieces = _ARM_SLASH.split(found)
        parts, slashes = pieces[2::2], pieces[1::2]
        shown: List[str] = []
        index = 0
        while index < len(parts):
            key = parts[index]
            shown.append(key)
            if index + 1 >= len(parts):
                break
            value = parts[index + 1]
            if key.lower() == "providers":
                shown.append(value)
            elif key.lower() == "subscriptions":
                shown.append(self._id(value, identity))
            else:
                shown.append(self.name(value))
            index += 2
        return "".join(f"{slash}{part}" for slash, part in zip(slashes, shown, strict=True))

    def _gcp_path(self, found: str, identity: bool) -> str:
        """A Google Cloud resource path with its project and each resource
        replaced; a zone, a region or a location is no resource."""
        parts = found.split("/")
        shown: List[str] = []
        for index in range(0, len(parts), 2):
            key = parts[index]
            shown.append(key)
            if index + 1 >= len(parts):
                break
            value = parts[index + 1]
            if key == "projects":
                shown.append(self._id(value, identity))
            elif key in _GCP_PLACES:
                shown.append(value)
            else:
                shown.append(self.name(value))
        return "/".join(shown)

    def value(self, kind: str, value: Any) -> Any:
        """``value`` as a field of ``kind`` shows it: text, a number, or a list
        or mapping of either. A boolean, an empty value and a source's word for
        having none (``names.PLACEHOLDERS``) stay; a mapping keeps its keys. A
        list's count of the entries it left out (``bounded_lists``), as its
        last element or after its last entry, is no entry and stays."""
        if kind == KIND_PLAIN or value is None or isinstance(value, bool):
            return value
        if isinstance(value, str) and (is_placeholder(value) or is_more(value.strip())):
            return value
        if is_json_array(value):
            return [self.value(kind, item) for item in value]
        if is_mapping(value):
            return {key: self.value(kind, item) for key, item in value.items()}
        if isinstance(value, (int, float)):
            return self._number(kind, value)
        if not isinstance(value, str):
            return self.name(str(value))
        if kind == KIND_COST:
            return self._cost_text(value)
        if kind.endswith(LIST_SUFFIX):
            single = self._single[kind[: -len(LIST_SUFFIX)]]
            listed, more = without_more(value)
            items = _DELIMITER.split(listed.strip())
            shown = ", ".join(item if is_placeholder(item) else single(item) for item in items)
            return f"{shown}{more}"
        return self._single.get(kind, self.name)(value)

    def _number(self, kind: str, value: float) -> float:
        if kind == KIND_COST:
            return self.cost(value)
        return self.number(value)

    def number(self, value: float) -> float:
        """Another number of as many digits, and of the same sign, that says
        nothing of ``value``; a fraction keeps two places. Zero stays, and a
        figure that is no number (NaN, an infinity) does."""
        if not value or value != value or value in (float("inf"), float("-inf")):
            return value
        digest = self.digest(KIND_ID, repr(value))
        whole = abs(int(value))
        limit: int = 10 ** len(str(whole))
        opaque = int(digest[:15], 16) % limit
        sign = -1 if value < 0 else 1
        if isinstance(value, int):
            return sign * opaque
        return sign * (opaque + int(digest[15:17], 16) % 100 / 100)

    def _cost_text(self, value: str) -> str:
        figure = ascii_number(value)
        if figure is None:
            return self.name(value)
        return f"{to_the_cent(figure * self._cost_factor):.2f}"


def to_the_cent(value: float) -> float:
    """``value`` with two places, a half cent away from zero, as a SQL warehouse
    rounds a DOUBLE: by the digits it is written with. ``round`` goes by the
    binary value, which for 1.005 is a little less than a half."""
    if abs(value) >= _NO_CENTS_FROM:
        return value
    return float(Decimal(repr(value)).quantize(_CENT, ROUND_HALF_UP))


def split_values(value: str) -> Tuple[str, ...]:
    """The values one delimited text holds. A count of the values it left out
    (``bounded_lists``) is none of them."""
    listed = without_more(value)[0].strip()
    return tuple(_DELIMITER.split(listed)) if listed or not value.strip() else ()
