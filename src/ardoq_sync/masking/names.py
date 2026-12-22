"""The names of one tree, found again inside its free text (ADR 0061).

A component's name is replaced by its pseudonym. The same name is written into
other places of the tree it belongs to: a connector describes a machine as
``VMware host: <name>``, and a finding's text names the resource it is about.
Free text is searched for addresses and identifiers by their shape; a name has
none. But the names of the tree being pushed are known, so each is looked for
as a whole word, or run of words, and replaced by the pseudonym its component
is given.

Only the names a tree masks are found, and each of them is, however short and
whatever word it is: an account named ``Snowflake`` or a host named ``jo`` is
replaced wherever its tree's text holds it. A host a description mentions that
is no component of the tree stays, as any word does. So does the name of a
vendor, a cloud or a product (``PUBLIC_WORDS``) that no component the tree
masks is named: the part of a name a connector wrote with a bracketed part,
``AWS (eu-west-1)``, is looked for without it only when it is no such word.
"""

import bisect
import functools
import re
import string
import unicodedata
from typing import (
    AbstractSet,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.utils.numbers import is_ascii_digits

# A word is a run of letters and digits of any alphabet: a name written in
# Japanese, Cyrillic or with accents is found as one in Latin letters is. A
# text that is not ASCII is read letter by letter (``word_spans``).
_WORD = re.compile(r"[^\W_]+")
_LATIN, _OTHER, _DIGIT, _MARK = "latin", "other", "digit", "mark"
_SCRIPTS = (_LATIN, _OTHER)
# The most words of a name that are tried from one place in a text: a name
# longer than this is found only where it is the whole text.
MAX_NAME_WORDS = 24
# The names of vendors, clouds and their products. The part of a name that is
# one of them, and is not itself the name of a component, says nothing of the
# estate, and the same word in a finding or a kept name is the product's
# (``AWS Config should be enabled``): it is not looked for in them.
PUBLIC_WORDS = frozenset(
    word.casefold()
    for word in (
        "Amazon",
        "Amazon Web Services",
        "AWS",
        "EC2",
        "S3",
        "RDS",
        "EKS",
        "Azure",
        "Microsoft",
        "Microsoft Azure",
        "Entra",
        "AKS",
        "GCP",
        "Google",
        "Google Cloud",
        "GKE",
        "OCI",
        "Oracle",
        "Oracle Cloud",
        "OKE",
        "IBM",
        "Kubernetes",
        "K8s",
        "OpenShift",
        "Red Hat",
        "VMware",
        "vSphere",
        "vCenter",
        "ESXi",
        "Broadcom",
        "Linux",
        "Windows",
        "Docker",
        "Terraform",
        "HashiCorp",
        "GitHub",
        "GitLab",
        "ServiceNow",
        "Collibra",
        "IriusRisk",
        "Lucidchart",
        "Databricks",
        "Ardoq",
        "Cisco",
        "Salesforce",
        "SAP",
        "Atlassian",
        "Cloudflare",
        "Alibaba Cloud",
        "Okta",
        "Snowflake",
    )
)


# What a tree's duplicate names are told apart by (``ardoq_sync.models``): the
# name is followed by a parent's or a source's in brackets, which may hold
# brackets of their own, and where that is not enough by eight digits of a
# digest of the node's ID (``models.with_digest``).
_QUALIFIER = " ("
_ID_DIGEST = re.compile(r" \[[0-9a-f]{8}\]$")


# The words a source writes where it has no value: what it could not read, what
# is not there, what is not set and what does not apply (the ``NOT_REPORTED``,
# ``NONE``, ``NOT_SET``, ``UNKNOWN``, ``NOT_APPLICABLE`` and ``NOT_KNOWN`` of
# the connectors and their catalogues). None is a name, an identifier or an
# address: a field that holds one alone keeps it, masked or not, and it is never
# looked for in text as a name of its tree.
PLACEHOLDERS = frozenset(
    {"Not reported", "None", "Not set", "Unknown", "Not applicable", "Not known"}
)
# A placeholder is compared with A to Z alone folded to a to z, here and by the
# functions of a masked view (SQL's ``translate``): a letter beyond ASCII is
# folded by no rule, so Python and a warehouse cannot disagree on one.
ASCII_UPPER = string.ascii_uppercase
ASCII_LOWER = string.ascii_lowercase
_ASCII_FOLD = str.maketrans(ASCII_UPPER, ASCII_LOWER)
# As they are compared.
PLACEHOLDER_WORDS = frozenset(word.translate(_ASCII_FOLD) for word in PLACEHOLDERS)


def is_public_word(name: str) -> bool:
    """Whether ``name`` is the name of a vendor, a cloud or a product."""
    return name.strip().casefold() in PUBLIC_WORDS


def is_placeholder(value: str) -> bool:
    """Whether ``value`` is, whole and with nothing around it, a source's word
    for having no value (``PLACEHOLDERS``), however its letters A to Z are
    capitalised."""
    return value.translate(_ASCII_FOLD) in PLACEHOLDER_WORDS


def _without_last_qualifier(name: str) -> Optional[str]:
    """``name`` without the bracketed name it ends with, or None where it
    ends with none."""
    if not name.endswith(")"):
        return None
    depth = 0
    for index in range(len(name) - 1, -1, -1):
        if name[index] == ")":
            depth += 1
        elif name[index] == "(":
            depth -= 1
            if depth == 0:
                if index > 0 and name[index - 1 : index + 1] == _QUALIFIER:
                    return name[: index - 1]
                return None
    return None


def base_names(name: str) -> List[str]:
    """``name`` without what it was told apart by: ``web (Prod)`` and
    ``web (AWS (eu-west-1)) [1a2b3c4d]`` were ``web`` where the connector
    described them."""
    found: List[str] = []
    rest = _ID_DIGEST.sub("", name)
    if rest != name and rest:
        found.append(rest)
    while True:
        shorter = _without_last_qualifier(rest)
        if not shorter:
            return found
        rest = shorter
        found.append(rest)


def _kind_of(character: str) -> str:
    """What a character that is not ASCII is to a word: a Latin letter, a
    letter of another script, a digit, a mark that goes with the letter
    before it, or nothing."""
    category = unicodedata.category(character)
    if category[0] == "L":
        # A full-width letter and the Kelvin and Angstrom signs are Latin
        # letters by their compatibility form.
        plain = unicodedata.normalize("NFKC", character)[:1] or character
        return _LATIN if unicodedata.name(plain, "").startswith("LATIN ") else _OTHER
    if category[0] == "N":
        return _DIGIT
    return _MARK if category[0] == "M" else ""


_KIND_OF = functools.lru_cache(maxsize=4096)(_kind_of)


def word_spans(text: str) -> List[Tuple[int, int]]:
    """Where each word of ``text`` begins and ends. A word is a run of
    letters, digits and the marks that go with them, of any alphabet. Where
    a Latin letter stands next to a letter of another script, one word ends
    and the next begins: a text in Chinese, Japanese, Korean or Thai puts a
    host's name straight between its own words. Digits go with the Latin
    letters they stand beside, and are a word of their own beside a letter of
    another script, so a name that begins with a digit, or is a number, is
    found between such letters."""
    if text.isascii():
        return [match.span() for match in _WORD.finditer(text)]
    spans: List[Tuple[int, int]] = []
    start = -1
    script = ""
    digits = False
    for index, character in enumerate(text):
        if character.isascii():
            kind = _LATIN if character.isalpha() else _DIGIT if is_ascii_digits(character) else ""
        else:
            kind = _KIND_OF(character)
        if not kind or (kind == _MARK and start < 0):
            if start >= 0:
                spans.append((start, index))
                start = -1
            continue
        if start < 0:
            start, script = index, kind if kind in _SCRIPTS else ""
            digits = kind == _DIGIT
        elif kind in _SCRIPTS:
            # ``digits`` holds whether the word so far is digits alone.
            if (script and kind != script) or (digits and kind == _OTHER):
                spans.append((start, index))
                start = index
            script, digits = kind, False
        elif kind == _DIGIT and script == _OTHER:
            spans.append((start, index))
            start, script, digits = index, "", True
    if start >= 0:
        spans.append((start, len(text)))
    return spans


def folded(text: str) -> str:
    """``text`` as it is compared: without the difference between capital and
    small letters, between the ways an accented letter is written, or between
    a letter and its form of another width or use (a full-width letter, the
    Kelvin and Angstrom signs, a ligature): the compatibility form NFKC, case
    folded. The dotted and the dotless I of Turkish are read as ``i``, as a
    text that is not Turkish writes them. More is found by it, never less,
    and what it finds more of is masked."""
    if text.isascii():
        return text.lower()
    text = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).casefold())
    return text.replace("i\u0307", "i").replace("\u0131", "i")


# What replaces a name, and what the name has before its first letter or
# digit and after its last.
_Found = Tuple[str, str, str]
# A label of a domain the tree's own names use, as a Windows domain writes it:
# 2 to 15 letters, digits, hyphens or underscores, a letter among them.
_DOMAIN_LABEL = re.compile(r"^(?=[0-9_-]{0,14}[a-z])[a-z0-9_-]{2,15}$")
# The labels every estate's names hold, which say nothing of whose they are
# and which ordinary text writes before a backslash (``Dev\Test``).
_EVERY_ESTATE = frozenset(
    {
        "dev",
        "test",
        "qa",
        "uat",
        "prod",
        "production",
        "stage",
        "staging",
        "lab",
        "local",
        "internal",
        "private",
        "home",
        "www",
        "mail",
        "cloud",
        "app",
        "apps",
        "api",
        "web",
        "global",
        "common",
        "shared",
        "public",
        "default",
    }
)


def estate_domains(names: Iterable[str]) -> FrozenSet[str]:
    """The labels of the domains ``names`` use, in small letters: those of a
    mail address's or a user principal name's domain (``jo@corpfake.example``)
    and of a host's (``web01.corpfake.example``), but their last. An account
    written in small letters with one of them before a backslash
    (``corpfake\\jo``) is found as one (``Pseudonymizer.shaped``)."""
    labels: Set[str] = set()
    for name in names:
        if "." not in name or any(character.isspace() for character in name):
            continue
        domain = name.rpartition("@")[2] if "@" in name else name.partition(".")[2]
        for label in domain.lower().split(".")[:-1]:
            if (
                _DOMAIN_LABEL.fullmatch(label)
                and label not in _EVERY_ESTATE
                and label not in PUBLIC_WORDS
            ):
                labels.add(label)
    return frozenset(labels)


# What a text holds as one value, found by its shape: where it begins, where
# it ends and what it is replaced by (``Pseudonymizer.shaped``).
Shaped = Sequence[Tuple[int, int, str]]


class NamesInText:
    """The names of one tree and what each is replaced by: every one of them,
    whatever word it is. Which names a tree's text loses is decided by what
    it is given. A name is found however its letters are cased and however
    its accents are written, the name written exactly as the text has it
    first."""

    def __init__(self, names: Mapping[str, str], domains: AbstractSet[str] = frozenset()) -> None:
        # The labels of the domains the tree's names use (``estate_domains``).
        self.domains: FrozenSet[str] = frozenset(domains)
        # What stands between the first and the last letter or digit of a
        # name -> what replaces it, and what the name has around that.
        self._exact: Dict[str, _Found] = {}
        self._folded: Dict[str, _Found] = {}
        self._whole: Dict[str, str] = dict(names)
        self._first_words: Set[str] = set()
        self._words = 0
        for name, replacement in names.items():
            words = word_spans(name)
            if not words or name == replacement:
                continue
            # What stands between the first and the last letter or digit: the
            # brackets or quotes around a name are not what a text repeats.
            core = name[words[0][0] : words[-1][1]]
            found = (replacement, name[: words[0][0]], name[words[-1][1] :])
            self._exact.setdefault(core, found)
            self._folded.setdefault(folded(core), found)
            self._first_words.add(folded(name[words[0][0] : words[0][1]]))
            self._words = max(self._words, min(len(words), MAX_NAME_WORDS))

    def __bool__(self) -> bool:
        return bool(self._exact)

    def with_names(self, first: Mapping[str, str]) -> "NamesInText":
        """These names and those of ``first``, which are found before them."""
        names = dict(first)
        for held, shown in self._whole.items():
            names.setdefault(held, shown)
        return NamesInText(names, self.domains)

    def and_names(self, last: Mapping[str, str]) -> "NamesInText":
        """These names and those of ``last``, which are found after them."""
        names = dict(self._whole)
        for held, shown in last.items():
            names.setdefault(held, shown)
        return NamesInText(names, self.domains)

    def found_in(self, text: str) -> List[Tuple[int, int, str]]:
        """Where each name stands in ``text`` as whole words, the longest
        first, and what it is replaced by."""
        return self._names_in(text, ()) if text and self._exact else []

    def _found(self, piece: str) -> Optional[_Found]:
        exact = self._exact.get(piece)
        return exact if exact is not None else self._folded.get(folded(piece))

    def replaced(self, text: str, shaped: Shaped = ()) -> str:
        """``text`` with each name that stands in it as whole words replaced,
        the longest first, in one pass, and with each value of ``shaped``
        replaced by what it says. The values were found in the text as it
        was, before any name was replaced, and each is one thing: a name is
        replaced inside one only where it holds the whole of it. A host named
        ``web01.prod`` in the tree of a cluster named ``prod`` is replaced as
        the host it is, and an address is not taken apart by a component
        named ``10``."""
        if not text:
            return text
        whole = self._whole.get(text) if self._exact else None
        if whole is not None:
            return whole
        names = self._names_in(text, shaped) if self._exact else []
        if not names and not shaped:
            return text
        parts: List[str] = []
        kept = 0
        # A name before a value that begins where it does: it holds the value.
        for start, end, shown in sorted((*names, *shaped), key=_in_order):
            if start < kept:
                continue
            parts.append(text[kept:start])
            parts.append(shown)
            kept = end
        parts.append(text[kept:])
        return "".join(parts)

    def _names_in(self, text: str, shaped: Shaped) -> List[Tuple[int, int, str]]:
        spans = word_spans(text)
        ends = [end for _, end, _ in shaped]
        found: List[Tuple[int, int, str]] = []
        kept = 0
        index = 0
        while index < len(spans):
            start = spans[index][0]
            match: Optional[Tuple[int, _Found]] = None
            if start >= kept and folded(text[start : spans[index][1]]) in self._first_words:
                last = min(len(spans), index + self._words)
                for end in range(last - 1, index - 1, -1):
                    stop = spans[end][1]
                    if _cuts(start, stop, shaped, ends):
                        continue
                    held = self._found(text[start:stop])
                    if held is not None:
                        match = (end, held)
                        break
            if match is None:
                index += 1
                continue
            stop = spans[match[0]][1]
            shown, before, after = match[1]
            # The bracket or quote the name itself begins or ends with goes
            # with it where the text has it too.
            first = start - len(before)
            if before and first >= kept and text.startswith(before, first):
                start = start if _cuts(first, stop, shaped, ends) else first
            if after and text.startswith(after, stop):
                last = stop + len(after)
                stop = stop if _cuts(start, last, shaped, ends) else last
            kept = stop
            found.append((start, stop, shown))
            index = match[0] + 1
            while index < len(spans) and spans[index][0] < kept:
                index += 1
        return found


def _in_order(found: Tuple[int, int, str]) -> Tuple[int, int]:
    return found[0], -found[1]


def _cuts(start: int, stop: int, shaped: Shaped, ends: Sequence[int]) -> bool:
    """Whether the text from ``start`` to ``stop`` holds a part of a value of
    ``shaped`` and not the whole of it."""
    for position in range(bisect.bisect_right(ends, start), len(shaped)):
        first, last, _ = shaped[position]
        if first >= stop:
            return False
        if first < start or last > stop:
            return True
    return False
