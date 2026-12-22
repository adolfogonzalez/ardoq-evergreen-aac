"""What free text is searched for, by the engine and by the masked views alike
(ADR 0061).

Each pattern here is text that both forms run: the engine compiles it
(``ardoq_sync.masking.pseudonyms``) and the SQL of the masked views hands it to
the warehouse's regular expressions (``ardoq_sync.masking.views``). None holds a
quote, so that a SQL literal holds it whole, and a backslash is written into
SQL by its number (``views.sql_pattern``). Each is anchored so that a long run
of its own characters is tried from its start only: the search is linear in
the text. A look-behind has one width in the engine, so each way of writing
what stands before a value is a look-behind of its own.

DEV and QA are read by the people who develop and test against them, so free
text keeps its words: a pattern finds a value of an approved kind (a person's
name or mail address, an identity or account name, a cloud account,
subscription or tenant ID, an IP address, a host's name) as it is normally
written, and a rarer way of writing one, which a pattern could only catch by
changing ordinary text too, is a documented limit (ADR 0061). A value the
tree being pushed holds is replaced wherever its text repeats it, whatever
its shape (``ardoq_sync.masking.names``).
"""

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, List, Pattern, Sequence, Tuple

from ardoq_sync.masking.public_domains import PUBLIC_DOMAINS, TENANT_SUFFIXES, VENDOR_LABELS

ACCOUNT_DIGITS = 12
UUID_TEXT = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_OCTET = "(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])"
_GROUP = "[0-9A-Fa-f]{1,4}"
UUID_PATTERN = f"^{UUID_TEXT}$"
ACCOUNT_PATTERN_TEXT = f"[0-9]{{{ACCOUNT_DIGITS}}}"
ACCOUNT_PATTERN = f"^{ACCOUNT_PATTERN_TEXT}$"
# An identifier a reader is shown the last four characters of, an asterisk
# standing for each of the others and the hyphens kept (ADR 0061): a UUID
# (``********-****-****-****-********950e``), the same without its hyphens,
# an AWS account (``********9012``) and an account in three groups
# (``****-****-9012``, ``**** **** 9012``). Each kind's pattern holds those
# four as its one group.
# Where such a value is a component's name it tells the component apart, and
# its keyed pseudonym stands there instead: two accounts may end alike.
SHOWN_LAST = 4
HIDDEN_PART = {
    "uuid": "********-****-****-****-********",
    "uuid_bare": "*" * 28,
    "account": "*" * (ACCOUNT_DIGITS - SHOWN_LAST),
    "account_dashed": "****-****-",
    "account_spaced": "**** **** ",
}
# The whole of a field's value of each of those kinds.
SHOWN_LAST_VALUES = {
    "uuid": UUID_PATTERN,
    "uuid_bare": "^[0-9A-Fa-f]{32}$",
    "account": ACCOUNT_PATTERN,
    "account_dashed": "^[0-9]{4}-[0-9]{4}-[0-9]{4}$",
}


def partly_shown(kind: str, value: str) -> str:
    """``value``, a whole identifier of one of ``HIDDEN_PART``'s kinds, with
    only its last four characters shown."""
    return f"{HIDDEN_PART[kind]}{value[-SHOWN_LAST:]}"


IPV4_PATTERN = "^[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}(/[0-9]{1,2})?$"
IPV6_PATTERN = "^(?=[^:]*:[^:]*:)[0-9A-Fa-f:]{2,39}(/[0-9]{1,3})?$"
MAC_PATTERN = "^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$"
# The addresses that name no one machine of an estate, kept wherever they
# stand, in a field or in text: every network or none, the machine itself,
# the blocks every private, shared, link-local or documentation network is
# written as, the metadata and platform services every cloud machine
# reaches (``169.254.169.254``, Azure's ``168.63.129.16``) and the public
# resolvers. A specific address inside one of the blocks (``10.1.2.3``) is
# masked.
KEPT_ADDRESSES = frozenset(
    {
        "0.0.0.0",  # noqa: S104
        "0.0.0.0/0",
        "::",
        "::/0",
        "::1",
        "127.0.0.1",
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "169.254.169.254",
        "168.63.129.16",
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
    }
)
# What else an IPv4 address is kept by, by its shape: a netmask of
# contiguous ones (``255.255.254.0``), the wildcard mask that is its inverse
# (``0.0.0.255``), any address of the loopback block and the multicast group
# of a local network (``224.0.0.251``). None names a machine of an estate.
_MASK_OCTET = "254|252|248|240|224|192|128|0"
_WILDCARD_OCTET = "127|63|31|15|7|3|1"
KEPT_IPV4_SHAPES = (
    f"255[.]255[.]255[.](?:255|{_MASK_OCTET})"
    f"|255[.]255[.](?:{_MASK_OCTET})[.]0"
    f"|255[.](?:{_MASK_OCTET})[.]0[.]0"
    f"|(?:{_MASK_OCTET})[.]0[.]0[.]0"
    f"|0[.]0[.]0[.](?:255|{_WILDCARD_OCTET})"
    f"|0[.]0[.](?:{_WILDCARD_OCTET})[.]255"
    f"|0[.](?:{_WILDCARD_OCTET})[.]255[.]255"
    f"|(?:{_WILDCARD_OCTET})[.]255[.]255[.]255"
    f"|127(?:[.]{_OCTET}){{3}}"
    f"|224[.]0[.]0[.]{_OCTET}"
)
KEPT_IPV4_PATTERN = f"^(?:{KEPT_IPV4_SHAPES})$"

# The letters, marks and digits of every alphabet beyond ASCII, as ranges of
# code points in hexadecimal. They are those of the Unicode Character Database
# from version 15.0 to 17.0: a code point none of them assigns joins the
# ranges beside it, so a letter assigned since is likely one too, and a code
# point any of them makes punctuation, a symbol, a space or a control ends a
# range. A quotation mark, a dash, an ideographic full stop, a thin space or
# a bullet is therefore never part of a name, an address or a word, in any
# alphabet. Each is written into the patterns as the character it is,
# because neither form may hold a backslash.
_LETTER_RANGES = (
    "00aa 00b2-00b3 00b5 00b9-00ba 00bc-00be 00c0-00d6 00d8-00f6 00f8-02c1 02c6-02d1 "
    "02e0-02e4 02ec 02ee 0300-0374 0376-037d 037f 0386 0388-03f5 03f7-0481 0483-0559 "
    "0560-0588 0591-05bd 05bf 05c1-05c2 05c4-05c5 05c7-05f2 0610-061a 0620-0669 "
    "066e-06d3 06d5-06dc 06df-06e8 06ea-06fc 06ff 0710-07f5 07fa-07fd 0800-082d "
    "0840-085b 0860-0887 0889-088f 0897-08e1 08e3-0963 0966-096f 0971-09f1 09f4-09f9 "
    "09fc 09fe-0a75 0a81-0aef 0af9-0b6f 0b71-0bf2 0c00-0c6f 0c78-0c7e 0c80-0c83 "
    "0c85-0d4e 0d54-0d78 0d7a-0df3 0e01-0e3a 0e40-0e4e 0e50-0e59 0e81-0f00 0f18-0f19 "
    "0f20-0f33 0f35 0f37 0f39 0f3e-0f84 0f86-0fbc 0fc6 1000-1049 1050-109d 10a0-10fa "
    "10fc-135f 1369-138f 13a0-13fd 1401-166c 166f-167f 1681-169a 16a0-16ea 16ee-1734 "
    "1740-17d3 17d7 17dc-17f9 180b-180d 180f-193b 1946-19da 1a00-1a1b 1a20-1a99 1aa7 "
    "1ab0-1b4c 1b50-1b59 1b6b-1b73 1b80-1bf3 1c00-1c37 1c40-1c7d 1c80-1cbf 1cd0-1cd2 "
    "1cd4-1fbc 1fbe 1fc2-1fcc 1fd0-1fdb 1fe0-1fec 1ff2-1ffc 2070-2079 207f-2089 "
    "2090-209c 20d0-20f0 2102 2107 210a-2113 2115 2119-211d 2124 2126 2128 212a-212d "
    "212f-2139 213c-213f 2145-2149 214e 2150-2189 2460-249b 24ea-24ff 2776-2793 "
    "2c00-2ce4 2ceb-2cf3 2cfd 2d00-2d6f 2d7f-2dff 2e2f 3005-3007 3021-302f 3031-3035 "
    "3038-303c 3041-309a 309d-309f 30a1-30fa 30fc-318e 3192-3195 31a0-31bf 31f0-31ff "
    "3220-3229 3248-324f 3251-325f 3280-3289 32b1-32bf 3400-4dbf 4e00-a48c a4d0-a4fd "
    "a500-a60c a610-a672 a674-a67d a67f-a6f1 a717-a71f a722-a788 a78b-a827 a82c-a835 "
    "a840-a873 a880-a8c5 a8d0-a8f7 a8fb a8fd-a92d a930-a953 a960-a9c0 a9cf-a9d9 "
    "a9e0-aa59 aa60-aa76 aa7a-aadd aae0-aaef aaf2-ab5a ab5c-ab69 ab70-abea abec-d7fb "
    "f900-fb28 fb2a-fbb1 fbd3-fd3d fd50-fd8f fd92-fdc7 fdf0-fdfb fe00-fe0f fe20-fe2f "
    "fe70-fefc ff10-ff19 ff21-ff3a ff41-ff5a ff66-ffdc 10000-100fa 10107-10133 "
    "10140-10178 1018a-1018b 101fd-1039d 103a0-103cf 103d1-10563 10570-10855 10858-10876 "
    "10879-1091b 10920-10939 10940-10a48 10a60-10a7e 10a80-10ac7 10ac9-10aef 10b00-10b35 "
    "10b40-10b91 10ba9-10d6d 10d6f-10d85 10e60-10eac 10eb0-10ec7 10efa-10f54 10f70-10f85 "
    "10fb0-11046 11052-110ba 110c2 110d0-1113f 11144-11173 11176-111c4 111c9-111cc "
    "111ce-111da 111dc 111e1-11237 1123e-112a8 112b0-113d3 113e1-1144a 11450-11459 "
    "1145e-114c5 114c7-115c0 115d8-11640 11644-11659 11680-116b8 116c0-1173b 11740-1183a "
    "118a0-11943 11950-119e1 119e3-11a3e 11a47-11a99 11a9d 11ab0-11af8 11b60-11be0 "
    "11bf0-11c40 11c50-11c6c 11c72-11ef6 11f00-11f42 11f50-11fd4 12000-1246e 12480-12ff0 "
    "13000-1342f 13440-16a69 16a70-16af4 16b00-16b36 16b40-16b43 16b50-16d6c 16d70-16e96 "
    "16ea0-16fe1 16fe3-1bc99 1bc9d-1bc9e 1ccf0-1ccf9 1cf00-1cf46 1d165-1d169 1d16d-1d172 "
    "1d17b-1d182 1d185-1d18b 1d1aa-1d1ad 1d242-1d244 1d2c0-1d2f3 1d360-1d6c0 1d6c2-1d6da "
    "1d6dc-1d6fa 1d6fc-1d714 1d716-1d734 1d736-1d74e 1d750-1d76e 1d770-1d788 1d78a-1d7a8 "
    "1d7aa-1d7c2 1d7c4-1d7ff 1da00-1da36 1da3b-1da6c 1da75 1da84 1da9b-1e14e 1e290-1e2f9 "
    "1e4d0-1e5fa 1e6c0-1e959 1ec71-1ecab 1ecad-1ecaf 1ecb1-1ed2d 1ed2f-1eebb 1f100-1f10c "
    "1fbf0-1fbf9 20000-33479 e0100-e01ef"
)


def _letter_ranges(table: str) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    for token in table.split():
        first, _, last = token.partition("-")
        ranges.append((int(first, 16), int(last or first, 16)))
    return ranges


def _class(ranges: Sequence[Tuple[int, int]]) -> str:
    """``ranges`` as the inside of a bracketed class."""
    return "".join(chr(a) if a == b else f"{chr(a)}-{chr(b)}" for a, b in ranges)


# The warehouse's regular expressions try the ranges of a class one after
# another, so a class of all of ``_LETTER_RANGES`` costs some hundreds of
# steps for each character it is asked of. ``ONE_LETTER`` asks the same in a
# few tens: the ranges are split into a few groups, each tried only where the
# one range that spans it holds the character, and so on down to classes of a
# few ranges each.
_LEAF_RANGES = 12
_BRANCHES = 4


def _one_of(ranges: Sequence[Tuple[int, int]]) -> str:
    """A pattern that matches one character of ``ranges``, and nothing else."""
    if len(ranges) <= _LEAF_RANGES:
        return f"[{_class(ranges)}]"
    size = -(-len(ranges) // _BRANCHES)
    groups = [ranges[index : index + size] for index in range(0, len(ranges), size)]
    branches = (f"(?=[{chr(g[0][0])}-{chr(g[-1][1])}]){_one_of(g)}" for g in groups)
    return f"(?:{'|'.join(branches)})"


_LETTER_SPANS = _letter_ranges(_LETTER_RANGES)
# The letters as the inside of a class, for the engine's own tests of one
# character, and as a pattern that matches one of them.
LETTERS = _class(_LETTER_SPANS)
ONE_LETTER = _one_of(_LETTER_SPANS)
# One range from the first letter to the last: a first test, which a
# character outside it fails at once.
ANY_LETTER = f"{chr(_LETTER_SPANS[0][0])}-{chr(_LETTER_SPANS[-1][1])}"


def _literal(text: str) -> str:
    """``text`` as a pattern that matches it and nothing else, with no
    backslash: each character that means something in a pattern is a class."""
    return "".join(f"[{character}]" if character in ".()+*?|" else character for character in text)


# What stands beside a value decides whether it is one of its own or part of
# something longer: a digit of its own kind, or a separator with such a digit
# after it, as a version or an OID go on. The full stop that ends a sentence,
# a colon after an address and a hyphen that joins a value to a word
# (``mi-<uuid>``, ``backup-<uuid>``) leave it a value.
_HEX = "0-9A-Fa-f"
# A backslash is always written as a class of its own, ``[\\]``, or inside
# one: the views write it into SQL text by its number (``views.sql_pattern``),
# and never as a character of a SQL literal.
_BACKSLASH = "[\\\\]"
_WORD_CHARACTER = "0-9A-Za-z"
# A UUID, as it is written and without its hyphens. Either is part of a
# longer run only where a hexadecimal digit stands beside it, so one written
# into a word (``kv<uuid>prod``, ``idx<digits>``) is found; a longer run of
# such digits, a hash of 40 or 64, holds none.
# The last four characters of each are its one group (``HIDDEN_PART``). A
# character a URL encodes stands before one as three (``%2F<uuid>``): its
# last hexadecimal digit glues nothing to the value.
_ENCODED_BEFORE = "(?<=%[0-9A-Fa-f]{2})"
_NOT_IN_HEX = f"(?:(?<![{_HEX}])|{_ENCODED_BEFORE})"
UUID_EMBEDDED = (
    f"{_NOT_IN_HEX}[0-9a-fA-F]{{8}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-"
    f"[0-9a-fA-F]{{8}}([0-9a-fA-F]{{4}})(?![{_HEX}])"
)
UUID_BARE_EMBEDDED = f"{_NOT_IN_HEX}[0-9A-Fa-f]{{28}}([0-9A-Fa-f]{{4}})(?![{_HEX}])"
# An AWS account: twelve digits, three groups of four between hyphens, or
# three between spaces after a word that says it is an account
# (``AWS account 2109 8765 4321``). Twelve digits written straight after
# ``acct`` or ``account`` are one too (``acct210987654321``).
ACCOUNT_EMBEDDED = (
    f"(?:(?<![{_WORD_CHARACTER}])|{_ENCODED_BEFORE}|(?<=(?i:acct))|(?<=(?i:account)))"
    f"(?<![0-9][.])[0-9]{{8}}([0-9]{{4}})(?![{_WORD_CHARACTER}])(?![.][0-9])"
)
ACCOUNT_DASHED_EMBEDDED = (
    f"(?<![{_WORD_CHARACTER}])(?<![0-9][.-])[0-9]{{4}}-[0-9]{{4}}-([0-9]{{4}})"
    f"(?![{_WORD_CHARACTER}])(?![.-][0-9])"
)
_ACCOUNT_WORDS = ("account ", "account: ", "account id ", "account id: ", "account number ")
ACCOUNT_SPACED_EMBEDDED = (
    "(?i:"
    + "|".join(f"(?<={lead})" for lead in _ACCOUNT_WORDS)
    + f")[0-9]{{4}} [0-9]{{4}} ([0-9]{{4}})(?![{_WORD_CHARACTER}])(?![.-][0-9])"
)
OCID_EMBEDDED = "(?i:ocid1[.][a-z0-9]+[.][a-z0-9-]*[.][a-z0-9-]*[.][a-z0-9]+)"
# A Google Cloud project where a text says it names one: after the words
# that name a project's ID, any ID but a placeholder (``project=default``);
# after ``project`` alone, an ID that holds
# a digit and is no word with a number after it, so that ``project manager``,
# ``project follow-ups``, ``project pre-prod`` and ``project phase-2`` read
# as they were written. An ID of letters and hyphens after ``project`` alone
# (``project payments-prod``) is masked only where the tree holds it. A
# look-behind has one width, so each way of saying it is one of its own.
PROJECT_LEADS = (
    "project: ",
    "project:",
    "project=",
    "project = ",
    "project id ",
    "project id: ",
    "project id:",
    "project id=",
    "project_id ",
    "project_id: ",
    "project_id:",
    "project_id=",
    "project-id ",
    "project-id: ",
    "project-id:",
    "project-id=",
    "projectid: ",
    "projectid:",
    "projectid=",
    "--project ",
    "--project=",
    "gcp project ",
    "gcp project: ",
    "google cloud project ",
    "google cloud project: ",
)
PROJECT_LEAD_ALONE = "project "
# A Google Cloud project ID begins with a letter; a project's number, which
# a resource path or a setting may name instead, is all digits. After
# ``project`` alone, only an ID is looked for.
_PROJECT_ID = "[a-z0-9][a-z0-9-]{4,28}[a-z0-9]"
_PROJECT_ID_NAMED = "[a-z][a-z0-9-]{4,28}[a-z0-9]"
# What a setting holds when it names no project.
_PROJECT_PLACEHOLDERS = "default|missing|unknown|undefined|example|sample|pending|not-set"
PROJECT_EMBEDDED = (
    "(?:(?i:"
    + "|".join(f"(?<={_literal(lead)})" for lead in PROJECT_LEADS)
    + f")(?!(?:{_PROJECT_PLACEHOLDERS})(?![a-z0-9-])){_PROJECT_ID}"
    f"|(?i:(?<={PROJECT_LEAD_ALONE}))(?=[a-z0-9-]{{0,29}}[0-9])"
    f"(?![a-z]{{1,28}}-[0-9]{{1,2}}(?![a-z0-9-])){_PROJECT_ID_NAMED})(?![a-z0-9-])"
)

# An IPv4 address is four numbers between dots that are no part of a longer
# dotted run (an OID, a longer version), and no file's name
# (``app-1.2.3.4.jar``). In a view the four are replaced and a prefix length
# after them is left to read.
IPV4_BARE = f"(?:{_OCTET}[.]){{3}}{_OCTET}"
_BEFORE_IPV4 = "(?<![0-9])(?<![0-9][.])"
_FILE_EXTENSIONS = (
    "jar|war|ear|zip|tar|gz|tgz|msi|exe|dll|rpm|deb|nupkg|whl|pkg|dmg|iso|img|bin|log|"
    "txt|json|xml|ya?ml|pdf|md|html?|csv|ps1|sh|py"
)
_AFTER_IPV4 = f"(?![0-9])(?![.][0-9])(?![.](?i:{_FILE_EXTENSIONS})(?![A-Za-z0-9]))"
# A dotted quad that a word says is a version is one (``VERSION_EMBEDDED``):
# a version word straight before it (``v4.0.0.0``, ``AssemblyVersion("1.0.0.0")``,
# ``"version": "3.2.0.1"``, ``Section 2.1.3.4``, ``CIS 1.1.1.1``), or a
# product's name and a space, with up to two capitalised words of the
# product's between them (``Oracle 19.3.0.0``, ``Oracle Database 19.21.0.0``,
# ``Oracle WebLogic Server 12.2.1.4``). Only the products whose versions
# ordinary text writes as four numbers are named; after any other word a
# dotted quad is an address. A word that says an address follows (``host``,
# ``IP``, ``on``, written small or as a capitalised word of a product's name
# would not be) ends the product's name, and so does a port after the quad:
# ``Oracle on 10.1.2.3`` and ``Oracle 10.1.2.3:1521`` are addresses. No
# listed product writes a first number of three digits (Liberty, the highest,
# numbers its releases by the year, ``26.0.0.1``), so after a product's name
# a quad that begins with one is an address too (``Oracle 192.168.1.10``).
# ADR 0061 lists what the rule still gets wrong.
_VERSION_WORDS = (
    "v|ver|[a-z]{0,24}version|release|build|patch|update|hotfix|rev|firmware|bios|kernel|"
    "section|chapter|control|benchmark rule|benchmark|recommendation|cis"
)
_PRODUCT_WORDS = (
    "oracle|weblogic|websphere|liberty|tomcat|mq|iib|sterling|soa|db2|informix|big-ip|"
    "veeam|commvault|netbackup"
)
_ADDRESS_WORDS = "IP|IPv4|Ip|VM|DNS|NTP|SMTP|Host|Node|Address|Endpoint|Listener|At|On|From|To"
# What stands between a version word and its number: nothing, a space, a
# colon or an equals sign, and as XML (``<Version>``, ``version="``) and JSON
# (``"version": "``, ``"version":"``) write them.
_VERSION_SEPARATORS = (" ", ":", ": ", "=", "-", "_", '("', '= "', '="', ">", '":"', '": "')
_PRODUCT_NAME_WORD = (
    f" (?!(?:{_ADDRESS_WORDS})(?![A-Za-z0-9-]))[A-Z][A-Za-z0-9-]{{0,30}}(?![A-Za-z0-9-])"
)
_PORT_AFTER = "(?![:(][0-9]| (?i:port) [0-9])"
# The version's four numbers are its groups after the first, which is what
# stands before them: a view writes the full stops between them as
# ``VERSION_DOT`` until the addresses are replaced (``views.sql_embedded``).
VERSION_EMBEDDED = (
    "(?<![A-Za-z0-9.-])((?i:"
    f"(?:{_VERSION_WORDS})(?:{'|'.join(_literal(each) for each in _VERSION_SEPARATORS)})?"
    f"|(?:{_PRODUCT_WORDS})(?-i:{_PRODUCT_NAME_WORD}){{0,2}} (?![0-9]{{3}}[.])))"
    f"{_BEFORE_IPV4}({_OCTET})[.]({_OCTET})[.]({_OCTET})[.]({_OCTET}){_AFTER_IPV4}{_PORT_AFTER}"
)
# A Unicode noncharacter, which no text that is interchanged holds.
VERSION_DOT = "\ufdd0"


def _kept_ipv4(address: str) -> str:
    network, _, prefix = address.partition("/")
    written = "[.]".join(network.split("."))
    return f"{written}/{prefix}" if prefix else f"{written}(?!/[0-9])"


_NOT_KEPT_IPV4 = (
    "(?!(?:"
    + "|".join(_kept_ipv4(address) for address in sorted(KEPT_ADDRESSES) if "." in address)
    + f"|(?:{KEPT_IPV4_SHAPES})(?!/[0-9])){_AFTER_IPV4})"
)
# A cheap test first, so that the kept addresses are asked only before a
# dotted quad.
_IPV4_AHEAD = "(?=[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9])"
_IPV4_START = f"{_BEFORE_IPV4}{_IPV4_AHEAD}{_NOT_KEPT_IPV4}"
IPV4_EMBEDDED = f"{_IPV4_START}{IPV4_BARE}(?:/[0-9]{{1,2}})?{_AFTER_IPV4}"
IPV4_VIEW = f"{_IPV4_START}{IPV4_BARE}{_AFTER_IPV4}"
# An IPv6 address holds three groups at least, so a time of day, ``dead::beef``
# and a link-local ``fe80::1`` are none, and six pairs between colons or more
# are a MAC address, a Fibre Channel WWPN or a key's fingerprint, none of
# which is an approved kind. It begins no word, and goes on past a
# dot with the IPv4 address it may end with; one that ends in "::" has no
# colon after it (``arn:aws:s3:::*`` holds none). One that begins with "::"
# (``::ffff:a01:203``) has no word or colon before it.
_PAIR = f"[{_HEX}]{{2}}"
_BEFORE_IPV6 = f"(?<![{_WORD_CHARACTER}])"
_AFTER_IPV6 = f"(?![{_HEX}])(?![.][0-9])"
IPV6_EMBEDDED = (
    f"{_BEFORE_IPV6}(?!{_PAIR}(?::{_PAIR}){{5}}(?::{_PAIR}|(?![:{_HEX}])))"
    f"(?:{_GROUP}:){{5,7}}{_GROUP}{_AFTER_IPV6}"
    f"|{_BEFORE_IPV6}{_GROUP}(?::{_GROUP}){{1,5}}::{_GROUP}(?::{_GROUP}){{0,4}}{_AFTER_IPV6}"
    f"|{_BEFORE_IPV6}{_GROUP}(?::{_GROUP}){{2,6}}::(?!:){_AFTER_IPV6}"
    f"|{_BEFORE_IPV6}{_GROUP}::{_GROUP}(?::{_GROUP}){{1,5}}{_AFTER_IPV6}"
    f"|(?<![{_WORD_CHARACTER}:])::{_GROUP}:{_GROUP}(?::{_GROUP}){{0,5}}{_AFTER_IPV6}"
)

# A cloud resource's identifier. What ends one in text differs between the
# two forms, since a SQL literal can hold no quote: ``segment`` is that part.
# No group is repeated without a bound: the warehouse's regular expressions
# recurse once for each repetition of a group and fail on a text that repeats
# one some tens of thousands of times. Nothing real has as many parts as the
# bound allows; of a longer run, what is beyond it is left as it is.
MAX_PARTS = 64
ACCOUNT_OF_ARN = f"[0-9]{{{ACCOUNT_DIGITS}}}"


# What ends a part of a resource's identifier, in the engine and the views
# alike: a space of any script (what Python's ``\s`` matches, written out,
# since Java's matches ASCII spaces only), a separator, a quote, a bracket or
# a bar, none of which a subscription, a resource group, a resource, a
# project or an IAM identity is named with. The apostrophe is written by its
# number: a pattern of a view holds no quote.
_ID_END = (
    "\\t\\n\\x0b\\x0c\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a"
    '\\u2028\\u2029\\u202f\\u205f\\u3000,;\\x27"()<>\\[\\]{}|'
)
# A slash and a colon as they are written, or as a URL encodes them
# (``%2F``, ``%3A``): an identifier in a link's query is found as it is in
# text. A part goes on past any other percent sign.
SLASH = "(?:/|%2[Ff])"
COLON = "(?::|%3[Aa])"
SEGMENT = f"(?:[^/%{_ID_END}]++|%(?!2[Ff])){{1,{MAX_PARTS * 2}}}"
ARN_REST = f"(?:[^%{_ID_END}]++|%(?:2[Ff]|3[Aa])|%(?![0-9A-Fa-f]{{2}}))"


def arm_embedded(segment: str = SEGMENT) -> str:
    """An Azure resource ID, however its first word is cased, or the ID of a
    management group, whose name is the tenant's own."""
    return (
        f"(?i:{SLASH}subscriptions|{SLASH}providers{SLASH}Microsoft[.]Management{SLASH}"
        f"managementGroups){SLASH}{segment}(?:{SLASH}{segment}){{0,{MAX_PARTS}}}"
    )


# The ARNs that name an identity: an IAM user, role or group, an STS session
# and what IAM Identity Center holds. Of any other ARN only the account is an
# approved kind, and it is found as an account (``arn:aws:s3:::my-bucket``
# reads as it is). One of a policy AWS publishes names ``aws`` there and is no
# match, and neither is one that names every resource.
_ARN_IDENTITY = (
    f"(?:iam{COLON}[a-z0-9-]*{COLON}(?:{ACCOUNT_OF_ARN})?{COLON}"
    f"(?=(?:user|role|group)(?:[/:]|%2[Ff]|%3[Aa]|{_BACKSLASH}/))"
    f"|sts{COLON}[a-z0-9-]*{COLON}(?:{ACCOUNT_OF_ARN})?{COLON}"
    f"|(?:sso|sso-directory|identitystore){COLON}[a-z0-9-]*{COLON}(?:{ACCOUNT_OF_ARN})?{COLON})"
)


def arn_embedded(rest: str = ARN_REST) -> str:
    """An ARN that names an identity."""
    return f"arn{COLON}[a-z-]+{COLON}{_ARN_IDENTITY}(?![*]){rest}{{1,{MAX_PARTS * 4}}}"


def gcp_path_embedded(segment: str = SEGMENT) -> str:
    return f"(?<![A-Za-z0-9])projects/{_PROJECT_ID}(?:/{segment}){{0,{MAX_PARTS}}}"


# A host's name written into free text, found by its shape: labels between
# dots that end as a host's name does. Under a suffix a private network uses
# (``corp``, ``prod``, ``lab``, ``home.arpa``), two labels are a host
# (``web01.corp``); under a public one it takes three, so that a product's site
# (``acme.eu``) stays and a machine below a domain (``sql07.corp.example.com``)
# does not. A dotted name that ends otherwise (``main.sales.orders``, a
# version, a file) is none, and neither is a name under a public domain
# (``PUBLIC_DOMAINS``), a file's name (``.env.local``, ``config.prod``) or a
# package's (``com.example.app``). A host named by one word has no shape and
# stays, and so does one under a suffix that is not listed here.
#
# A label is taken loosely: letters of any alphabet, digits, hyphens and
# underscores, so a service record (``_ldap._tcp.dc01.corp.example.com``), a
# name that begins or is followed by a hyphen or an underscore and a name
# with an accented letter are each replaced whole. A quotation mark, a dash,
# a bullet or a space of any alphabet is no letter and ends a name as an
# ASCII one does (``LETTERS``).
_ASCII_LABEL = "A-Za-z0-9_"
_LABEL_CHARACTER = f"(?:[{_ASCII_LABEL}-]|{ONE_LETTER})"
# A label is a whole run of its characters, so it is never given back.
_LABEL = f"{_LABEL_CHARACTER}{{1,63}}+"
# A host's name ends before a letter that is not ASCII: a text in Chinese,
# Japanese, Korean or Thai puts its next word straight after a Latin one,
# with no space (``sql07.corp.example.com`` followed by an ideograph). An
# ASCII letter or digit after it, or a dot and another label, makes it part
# of a longer name, which is read as a whole or not at all.
_AFTER_HOST = f"(?![A-Za-z0-9]|[.]{_LABEL_CHARACTER})"
HOST_PRIVATE_SUFFIXES = (
    "corp|internal|local|localdomain|lan|intra|intranet|home[.]arpa|home|private|prod|lab"
)
HOST_PUBLIC_SUFFIXES = (
    "com|net|org|edu|gov|mil|int|io|co|cloud|dev|app|tech|info|biz|example|test|invalid|"
    "uk|de|fr|nl|es|it|se|no|fi|dk|ch|at|be|ie|pl|pt|us|ca|mx|br|ar|au|nz|jp|cn|in|sg|hk|kr|"
    "za|ae|sa|ru|tr|eu|ai|global|ad"
)
# A package or class named in reverse, its first label a top-level domain.
_REVERSED_FIRST = "com|org|net|io|edu|gov|mil"
# The first words of a file's or a configuration's name, which a private
# suffix may follow (``config.prod``, ``appsettings.Local``, ``release.lab``).
_FILE_WORDS = (
    "config|configuration|settings|appsettings|application|env|environment|release|values|"
    "compose|docker-compose|build|deploy|deployment|secrets|vars|variables|defaults|override|"
    "overrides|readme|manifest|package|global|common|base|main|feature|features|flags|"
    "logging|schema|policy|policies|rules|template|templates|profile|profiles|properties|"
    "launchsettings|kustomization|pipeline|workflow|local|hosts"
)


def _domains_pattern(domains: Sequence[str]) -> str:
    return "|".join("[.]".join(domain.split(".")) for domain in (*PUBLIC_DOMAINS, *domains))


_TENANT_SUFFIXES = "|".join(TENANT_SUFFIXES)
# Where a host's name may begin: no letter, digit, hyphen or underscore of
# any alphabet, and no full stop, stands before it (a full stop after an
# asterisk or another full stop may: ``*.apps.corp.example.com``), and a
# label and a dot follow. ASCII is asked first, then ``ONE_LETTER``, and the
# label is looked for by ``ANY_LETTER`` before it is read exactly. The last
# four characters an identifier is shown by, after its eight asterisks or
# its two groups of four, begin no host
# (``********9012.signin.aws.amazon.com``, ``****-****-9012.atlassian.net``),
# as the engine, which finds the identifier first, reads them; any other
# label after asterisks does.
_HOST_START = (
    f"(?<![{_ASCII_LABEL}@-])(?<![{_ASCII_LABEL}-][.])"
    f"(?!(?<=[*]{{8}})[0-9A-Fa-f]{{4}}[.])(?!(?<=[*]{{4}}-[*]{{4}})-[0-9]{{4}}[.])"
    f"(?!(?<=[*]{{4}} [*]{{4}} )[0-9]{{4}}[.])"
    f"(?<!{ONE_LETTER})(?<!{ONE_LETTER}[.])(?:(?<![.])|(?<=[*.][.]))"
    f"(?=[{_ASCII_LABEL}{ANY_LETTER}-]{{1,63}}[.])"
)
# The name an AWS instance is given inside its VPC, its private address
# written with hyphens (``ip-10-40-12-7``); with a domain after it, it is
# found as a host's name of the private suffix ``internal``.
_AWS_PRIVATE_NAME = (
    f"(?i:(?<![{_ASCII_LABEL}.-])ip(?:-{_OCTET}){{4}}(?![{_ASCII_LABEL}-]|[.]{_LABEL_CHARACTER}))"
)


def host_pattern(domains: Sequence[str] = ()) -> str:
    """A host's name in free text; a name under one of the public domains, or
    under one of ``domains`` (``public_domains``), is none, and so is one that
    ends with a tenant's suffix (``tenant_pattern``)."""
    return (
        f"(?i:{_HOST_START}"
        f"(?!(?:{_REVERSED_FIRST})[.])"
        f"(?!(?:{_FILE_WORDS})[.](?:{HOST_PRIVATE_SUFFIXES}){_AFTER_HOST})"
        f"(?!(?:{_LABEL}[.]){{0,{MAX_PARTS}}}"
        f"(?:{_domains_pattern(domains)}|{_TENANT_SUFFIXES}){_AFTER_HOST})"
        f"(?:(?:{_LABEL}[.]){{1,{MAX_PARTS}}}(?:{HOST_PRIVATE_SUFFIXES})"
        f"|(?:{_LABEL}[.]){{2,{MAX_PARTS}}}(?:{HOST_PUBLIC_SUFFIXES}))"
        f"{_AFTER_HOST})|{_AWS_PRIVATE_NAME}"
    )


# A host under a tenant's suffix (``public_domains.TENANT_SUFFIXES``): the
# labels in front are replaced and the suffix, the pattern's one group with
# the full stop before it, is kept: the longest suffix, so that the labels a
# vendor adds (``privatelink``, ``scm``) read as written. A vendor's own host
# under one of them (``help.okta.com``) is kept whole.
TENANT_EMBEDDED = (
    f"(?i:{_HOST_START}"
    f"(?!(?:{VENDOR_LABELS})[.](?:{_TENANT_SUFFIXES}){_AFTER_HOST})"
    f"{_LABEL}(?:[.]{_LABEL}){{0,{MAX_PARTS}}}?([.](?:{_TENANT_SUFFIXES})){_AFTER_HOST})"
)
HOST_PATTERN = host_pattern()

# The names of people, accounts and directories that free text writes in a
# shape of their own.
# The attributes of an LDAP distinguished name. A part whose key is ``CN``
# or ``UID``, ``CN=Jo Fake``, is a name by itself where its value is no bare
# number and no single word in small letters (``uid=1000``, ``cn=config`` are
# settings); one whose key names a person is one wherever its value is no
# number. These and ``OU`` and ``DC`` are one beside another part
# (``uid=jdoe,ou=people``), and only there: ``dc=eu-west-1`` alone is a data
# centre. The rest (``O``, ``L``, ``ST``, ``C``, ``E`` and the like) count only
# beside one of those: ``O=1, L=2`` and ``Priority: O=Open, C=Closed`` are
# assignments.
_DN_ALONE_KEYS = "CN|UID"
_DN_ANCHOR_KEYS = "CN|UID|OU|DC"
_DN_PERSON_KEYS = "GIVENNAME|SAMACCOUNTNAME|USERPRINCIPALNAME|EMAILADDRESS"
_DN_BESIDE_KEYS = "SN|STREET|MAIL|ST|O|L|C|E"
_DN_CHAIN_KEYS = f"{_DN_ANCHOR_KEYS}|{_DN_PERSON_KEYS}"
_DN_KEYS = f"{_DN_CHAIN_KEYS}|{_DN_BESIDE_KEYS}"
# The equals sign of a part, as OpenSSL writes it too: ``CN = Jo Fake``.
_DN_EQUALS = " ?+= ?+"
# What ends the value of one part of a distinguished name: the separators of
# its parts, and what closes the text around it. An equals sign does not: a
# name written without commas (``CN=Jo Fake OU=Staff``) is replaced whole.
_DN_END = ',;+|/"<>(){}\\\\\\n\\t\\r'
# A character of a value. A full stop is of it where the value goes on after
# it, a slash where no key follows it (``/C=GB/O=Fake Ltd``), a character
# written after a backslash always, and so is an aside in brackets
# (``CN=Jo Fake (Admin)``).
_DN_ASIDES = (
    f"|[.](?=[^ {_DN_END}.])"
    f"|/(?!(?:{_DN_KEYS}) ?=)"
    f"|{_BACKSLASH}[^<>\\n\\t\\r]"
    "|[(][^()<>\\n\\t\\r]{0,64}[)])"
)
_DN_CHARACTER = f"(?:[^{_DN_END}.]{_DN_ASIDES}"
# The same with no space: one word of a value.
_DN_WORD_CHARACTER = f"(?:[^ {_DN_END}.]{_DN_ASIDES}"
# A value between quotes holds the separators too: ``CN="Fake, Jo"``.
_DN_QUOTED = '"[^"<>\\n\\t\\r]{1,128}"'
# What stands between two parts.
_DN_SEPARATOR = "[,;+|/\\n]"
_DN_BETWEEN = f" ?(?:{_DN_SEPARATOR}|[.] ) ?"
_DN_NEXT = f"{_DN_BETWEEN}(?:{_DN_KEYS}) ?="
# As far as a key looks ahead for the part after it: a bound, so that a text
# of many keys and no separator is read once.
_DN_VALUE_AHEAD = f"(?:{_DN_QUOTED}|{_DN_CHARACTER}{{1,128}}+)"
# A word that begins with a capital, a digit or a bracket.
_DN_CAPITAL = f"(?-i:[A-Z0-9({chr(0xC0)}-{chr(0xD6)}{chr(0xD8)}-{chr(0xDE)}])"
# A value: to the next part where one follows within as far as a key looks
# ahead; where none does, its first word and the words after it that begin
# with a capital, a digit or a bracket, so that a name in a sentence leaves
# the sentence (``the admin CN=Jo is on call``). A host's name is one word.
# The bound keeps a text of many keys and no separator to one reading.
_DN_WORDS = f"{_DN_WORD_CHARACTER}++(?: (?={_DN_CAPITAL}){_DN_WORD_CHARACTER}++)*+"
_DN_VALUE = f"(?:{_DN_QUOTED}|{_DN_CHARACTER}{{1,128}}+(?={_DN_NEXT})|{_DN_WORDS})"
_DN_WEAK = f"(?-i:[a-z]++|[0-9]++)(?!{_DN_WORD_CHARACTER})"
_DN_NOT_A_NUMBER = "(?![0-9]++(?![A-Za-z0-9_.-]))"
# One part of an LDAP distinguished name: its key and its equals sign are
# the pattern's one group and are kept, its value is replaced. A part of a
# key that counts only beside another looks ahead for one, five parts at most.
DN_EMBEDDED = (
    "(?i:(?<![A-Za-z0-9_.-])"
    f"((?:(?:{_DN_ALONE_KEYS})(?={_DN_EQUALS}(?!{_DN_WEAK}))"
    f"|(?:{_DN_PERSON_KEYS})(?={_DN_EQUALS}{_DN_NOT_A_NUMBER})"
    f"|(?:{_DN_CHAIN_KEYS})(?={_DN_EQUALS}{_DN_VALUE_AHEAD}{_DN_NEXT})"
    f"|(?:{_DN_BESIDE_KEYS})(?={_DN_EQUALS}{_DN_VALUE_AHEAD}"
    f"(?:{_DN_BETWEEN}(?:{_DN_BESIDE_KEYS}){_DN_EQUALS}{_DN_VALUE_AHEAD}){{0,4}}"
    f"{_DN_BETWEEN}(?:{_DN_CHAIN_KEYS}) ?=))"
    f"{_DN_EQUALS})(?! )"
    f"{_DN_VALUE})"
)
# A part that stands after a part that was replaced, whose placeholder (in
# the engine, what hides it) ends with an angle bracket. Looked for after
# ``DN_EMBEDDED``, ``DN_LAST_PASSES`` times: each pass finds the part after
# the one the pass before replaced (``CN=Jo, OU=IT, O=Fake, L=Town, C=GB``).
DN_LAST_EMBEDDED = (
    "(?i:(?:"
    f"(?<=[<>]{_DN_SEPARATOR})|(?<=[<>]{_DN_SEPARATOR} )"
    f"|(?<=[<>] {_DN_SEPARATOR})|(?<=[<>] {_DN_SEPARATOR} )|(?<=[<>][.] ))"
    f"((?:{_DN_KEYS}){_DN_EQUALS})(?! )"
    f"{_DN_VALUE})"
)
DN_LAST_PASSES = 6
# One backslash, or two where the text is written as JSON writes it.
_SLASHES = "[\\\\]{1,2}"
# The roots of the Windows registry, which begin a path of their own.
REGISTRY_ROOTS = "HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]{1,24}"
# A Windows path: from a drive letter, from ``\\server`` or from a registry
# root to its end, and it is kept as it is but for the server's name
# (``UNC_EMBEDDED``) and the account of a home directory (``HOME_EMBEDDED``).
# A step of it may hold spaces where each word after the first begins with a
# capital, a digit or a bracket (``C:\Program Files\Fake``,
# ``HKLM\SOFTWARE\Microsoft\Windows NT``); a word in small letters ends it.
_PATH_END = ' \\\\/:*?"<>|\\n\\t\\r'
_PATH_WORD = f"[^{_PATH_END}]++"
_PATH_STEP = f"{_PATH_WORD}(?: [A-Z0-9(][^{_PATH_END}]*+)*+"
_PATH = (
    f"(?:(?<![A-Za-z0-9])[A-Za-z]:(?={_BACKSLASH})"
    f"|(?<![A-Za-z0-9_.\\\\-])[\\\\]{{2}}(?:[\\\\]{{2}})?{_PATH_WORD}"
    f"|(?<![A-Za-z0-9_])(?:{REGISTRY_ROOTS})(?={_BACKSLASH}))"
    f"(?:{_SLASHES}{_PATH_STEP})*+(?:{_SLASHES})?"
)
# How such a path begins, the look-behinds aside, and nothing else does: a
# view finds it again after the placeholder ``LOGIN_EMBEDDED`` wrote before
# it, and a text that already held the placeholder keeps it.
PATH_LEAD = (
    f"(?:[A-Za-z]:|{REGISTRY_ROOTS})(?={_BACKSLASH})|[\\\\]{{2}}(?=(?:[\\\\]{{2}})?[^{_PATH_END}])"
)
# A Windows account written with its domain, ``CORPFAKE\svc-fake``, with the
# backslash written as JSON or a URL writes it (``CORPFAKE%5Csvc-fake``), or
# with a full stop for the machine itself. The domain is a NetBIOS name:
# capitals, digits, hyphens and underscores, 2 to 15 of them and a capital
# among them, so ``either\or``, ``Dev\Test`` and ``50\50`` are words; or a
# qualified name that ends as a host's does (``corp.fake.example\jo``). A
# domain of one word in small letters is one only where the tree's own names
# use it (``Pseudonymizer.shaped``). The principals Windows itself names
# (``NT AUTHORITY\SYSTEM``, ``BUILTIN\Users``), its own folders
# (``WINDOWS\system32``) and a registry hive are none. The account has the
# shape of one: it begins with a small letter (``CORPFAKE\jdoe``), holds a
# full stop between two names (``CORPFAKE\Jane.Doe``), ends with ``$`` as a
# machine's does, or begins as a service account's (``svc``, ``srv``,
# ``sa_``, ``adm-``); a capitalised word is a folder (``HR\Payroll``,
# ``PROD\Payments``, ``FY27\Q1``) and so is a version (``API\v2``). After
# words that say a login follows (``log on as``, ``run as``,
# ``runas /user:``, ``user:``), any domain and account are one
# (``Corpfake\Jdoe``).
# A step of a path is none: nothing that follows a backslash or a slash
# begins one, and nothing a backslash follows ends one, and neither does an
# apostrophe (written by its number: a pattern of a view holds no quote). Nor
# is what an escape or a class of a regular expression is written as: the
# account has two characters at least (``\d+``), and is no escaped new line
# before a capital (``ERROR\nStack``). An account that is a number or a
# file's name (``bin\Release``, ``logs\app.log``) is none. What follows a
# colon may be one (``owner:CORPFAKE\jo``).
_LOGIN_END = ' /:,;"<>()|@\\\\\\n\\t\\r+*?\\[\\]{}=^\\x27'
_LOGIN_SEPARATOR = "(?:[\\\\]{1,2}|%5[Cc])"
_NETBIOS = "(?=[0-9_-]{0,14}[A-Z])[A-Z0-9_-]{2,15}"
_QUALIFIED = (
    "(?:[A-Za-z0-9_-]{1,63}[.]){1,8}"
    f"(?i:{HOST_PRIVATE_SUFFIXES}|{HOST_PUBLIC_SUFFIXES})(?=[\\\\%])"
)
_NOT_A_DOMAIN = (
    "(?<!NT )(?<!IIS )(?<!VIRTUAL )"
    f"(?!(?:BUILTIN|WINDOWS|WINNT|{REGISTRY_ROOTS}){_LOGIN_SEPARATOR})"
)
_ACCOUNT_FILES = (
    "py|sh|md|db|ps1|bat|cmd|exe|dll|log|txt|xml|ini|cfg|csv|sys|msi|zip|bak|tmp|dat|mdf|ldf|"
    "pdf|yml|json|yaml|conf|psm1|docx|xlsx|config"
)


def _not_ending_in(extensions: str) -> str:
    widths: Dict[int, List[str]] = {}
    for extension in extensions.split("|"):
        widths.setdefault(len(extension) + 1, []).append(extension)
    return "".join(
        f"(?<!(?i:[.](?:{'|'.join(sorted(widths[width]))})))" for width in sorted(widths)
    )


_LOGIN_ACCOUNT = (
    f"(?![ntr][A-Z])(?![0-9]++(?![^{_LOGIN_END}.]|[.][^{_LOGIN_END}.]))"
    f"(?:[^{_LOGIN_END}.]|[.](?=[^{_LOGIN_END}.])){{2,}}+(?!{_BACKSLASH})"
    f"{_not_ending_in(_ACCOUNT_FILES)}"
)
_SYSTEM_FOLDERS = (
    "system32|syswow64|sysnative|temp|tmp|winsxs|fonts|inf|logs|debug|drivers|tasks|prefetch|"
    "installer|assembly|servicing"
)
_ACCOUNT_SHAPE = (
    f"(?=[a-z]|[^{_LOGIN_END}.]{{1,64}}[.][A-Za-z]|[^{_LOGIN_END}.]{{1,64}}[$](?![^{_LOGIN_END}])"
    "|(?i:svc|srv)|(?i:sa|adm)[._-])"
    f"(?!(?i:{_SYSTEM_FOLDERS})(?![^{_LOGIN_END}]))(?!v[0-9]{{1,3}}(?![^{_LOGIN_END}]))"
)
_LOGIN_LEADS = (
    "log on as ",
    "log on as: ",
    "logon as ",
    "logon as: ",
    "run as ",
    "run as: ",
    "runas /user:",
    "user:",
    "user: ",
)
_LOGIN_SAID = "(?i:" + "|".join(f"(?<={_literal(lead)})" for lead in _LOGIN_LEADS) + ")"
_LOGIN_START = f"(?<![A-Za-z0-9_./\\\\-]){_NOT_A_DOMAIN}"
_LOGIN = (
    f"{_LOGIN_START}(?:(?:{_NETBIOS}|{_QUALIFIED}|[.]){_LOGIN_SEPARATOR}{_ACCOUNT_SHAPE}"
    f"|{_LOGIN_SAID}(?:[A-Za-z0-9][A-Za-z0-9_-]{{1,14}}|{_QUALIFIED}|[.]){_LOGIN_SEPARATOR})"
    f"{_LOGIN_ACCOUNT}"
)
# A path, which is the pattern's one group, or an account: a path is found
# first, so that no step of it is taken for an account.
LOGIN_EMBEDDED = f"({_PATH})|{_LOGIN}"
# The same with a domain of any case, its second group, for the engine to
# keep where the domain is one the tree's own names use.
LOGIN_ANY_DOMAIN_EMBEDDED = (
    f"({_PATH})|{_LOGIN_START}([A-Za-z0-9][A-Za-z0-9_-]{{1,14}}){_LOGIN_SEPARATOR}{_LOGIN_ACCOUNT}"
)
LOGIN_PARTS = f"^(.*?)({_LOGIN_SEPARATOR})(.*)$"
# The server of a UNC path, ``\\filesrv\share``: the backslashes are the
# pattern's one group. A server named by its qualified name or its address is
# found as a host or an address. Two backslashes after a drive letter are one
# that JSON doubled (``C:\\Users``), and no server follows them.
UNC_EMBEDDED = (
    "((?<![A-Za-z0-9_.\\\\-])(?<![A-Za-z]:)[\\\\]{2}(?:[\\\\]{2})?)"
    "(?!(?i:localhost)(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{1,63}+(?=[\\\\])"
)
# The account step of a home directory: ``/home/<user>/``, ``/Users/<user>/``,
# ``/export/home/<user>/``, ``~<user>/`` (in a URL's path too,
# ``/~<user>/``), ``C:\Users\<user>\`` and the home share of a file
# server (``\\fs01\users\<user>``, ``home$``, ``profiles$``), whose lead
# is the pattern's one group. A Windows step may hold spaces where a
# backslash follows it. The directories every machine has, and the accounts
# a cloud's machine images are made with (``ubuntu``, ``ec2-user``,
# ``azureuser``), name no one and are kept: after a Unix lead wherever no
# further character of a name follows (``cd /home/ubuntu && ./run.sh``,
# ``/home/ubuntu.``; ``/home/ubuntu.smith`` is a person's), and after a
# Windows lead where the step ends.
_HOME_KEPT = (
    "(?i:public|shared|default|default user|all users|defaultuser0|administrator|guest|"
    "user|username|ubuntu|ec2-user|azureuser|opc|centos|root|runner|debian|admin|cloud-user)"
)
HOME_EMBEDDED = (
    "((?:(?<![A-Za-z0-9_.~/\\\\-])/(?:home|Users|export/home)/"
    "|(?<![A-Za-z0-9_.~\\\\-])~(?=[A-Za-z0-9._-]{1,64}+/))"
    f"(?!{_HOME_KEPT}(?![A-Za-z0-9_-]|[.][A-Za-z0-9]))"
    f"|(?:(?<![A-Za-z0-9])[A-Za-z]:{_SLASHES}(?i:Users){_SLASHES}"
    "|(?<![A-Za-z0-9_.\\\\-])[\\\\]{2}(?:[\\\\]{2})?[^\\\\/\\n\\t\\r ]{1,64}+"
    f"{_SLASHES}(?i:users|home[$]?|profiles[$]?){_SLASHES})"
    f"(?!{_HOME_KEPT}(?![A-Za-z0-9._ -])))"
    '(?:[^\\\\/:*?"<>|%$\\n\\t\\r]{1,64}+(?=[\\\\])'
    "|[A-Za-z0-9_-](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9_-])?)"
)
# A Kubernetes service account written as the subject of a role binding,
# ``system:serviceaccount:<namespace>:<name>``: the name is an identity's,
# and the namespace and the words before it are the pattern's one group.
SERVICE_ACCOUNT_EMBEDDED = (
    "((?<![A-Za-z0-9_.-])system:serviceaccount:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?:)"
    "[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?![A-Za-z0-9_.-])"
)
# The folder of a person's OneDrive, ``/personal/<user>_<domain>_<tld>/``: a
# mail address with its at sign and full stops written as underscores. The
# lead is the pattern's one group.
PERSONAL_EMBEDDED = (
    "(/personal/)[A-Za-z0-9.-]{1,64}+(?:_[A-Za-z0-9-]{1,63}+){2,8}(?![A-Za-z0-9._-])"
)
# Where a URL names who signs in: after its two slashes, however they are
# written (``https:\/\/`` in JSON).
_URL_START = f"(?:(?<=//)|(?<={_BACKSLASH}/{_BACKSLASH}/))"
# The user and the password a URL names before its host, with the host: its
# groups are the user and the host, and all of it is replaced as the address
# ``user@host`` is. Neither holds a space, a tab or a new line, and neither
# holds a slash, which ends what names the host (RFC 3986): what follows one
# is the path. A password may hold any other character, an at sign, an angle
# bracket or a quotation mark included, up to 256 of them, and the host is a
# name, an address or an IPv6 address in brackets. It is looked for before
# anything else: nothing of a password is left for a later pattern to read.
URL_CREDENTIALS_EMBEDDED = (
    f'{_URL_START}([^ /:@"<>\\\\\\n\\t\\r]{{0,128}}+):'
    "(?:[^ @/\\n\\t\\r]{0,256}+@)++"
    "((?:[\\[][0-9A-Za-z:.%_-]{2,64}[\\]]"
    '|[^ /:?#@"<>,;()\\[\\]\\\\\\n\\t\\r]{0,255}+))'
)


def url_user_embedded(before_host: str) -> str:
    """The user a URL names before its host, ``https://svcfake@host``.
    ``before_host`` is what stands between it and the host: the at sign, or
    in a view what a mail address found there was replaced by. A password
    after it is read by ``URL_CREDENTIALS_EMBEDDED`` first; one that pattern
    could not read is still stepped over here, to the first at sign or
    placeholder."""
    return f'{_URL_START}[^ /:@"<>\\\\\\n\\t\\r]++(?=(?::[^ /@\\n\\t\\r]*?)?(?:{before_host}))'


URL_USER_EMBEDDED = url_user_embedded("@")

# The characters a mail address in free text is made of, before its at sign
# and after it: letters and digits of any alphabet and ``._%+-``, and before
# it ``#`` too (a guest's ``jo_example.com#EXT#@tenant.onmicrosoft.com``).
# Quotes of any alphabet, dashes, brackets and colons end one, so an address
# inside JSON, a resource ID or a sentence is replaced and what stands around
# it is kept. The engine reads one by these classes (``address_spans``), the
# views by ``sql_mail``.
_LOCAL_ASCII = "A-Za-z0-9._%+#-"
_DOMAIN_ASCII = "A-Za-z0-9._%+-"
LOCAL_CHARACTER = f"[A-Za-z0-9._%+#{LETTERS}-]"
ADDRESS_CHARACTER = f"[A-Za-z0-9._%+{LETTERS}-]"
# A run of them is never given back: no character of it could be the at sign.
_LOCAL_RUN = f"(?:[{_LOCAL_ASCII}]++|{ONE_LETTER})++"
_DOMAIN_RUN = f"(?:[{_DOMAIN_ASCII}]++|{ONE_LETTER})++"
# What an at sign joins that is no mail address: a package and its version
# of one to three numbers (``react@18.2.0``, ``node@20``, a Go module's
# ``x/y@v1.2.3``; four are an address, ``admin@10.1.2.3``), an image and its digest
# (``nginx@sha256:...``), a file's name (``icon@2x.png``), and the remote of a
# repository on a public host (``git@github.com:org/repo.git``).
_ADDRESS_FILES = (
    "png|jpe?g|gif|svg|webp|ico|bmp|tiff?|pdf|txt|log|json|ya?ml|xml|csv|html?|css|js|ts|"
    "jar|war|exe|dll|msi|tar|gz|tgz|whl|lock|conf|cfg|ini|toml|properties"
)


# The addresses a vendor's service writes from or is written to, which name
# no one (``noreply@github.com``, ``support@servicenow.com``).
_ROLE_ADDRESSES = (
    "noreply|no-reply|donotreply|do-not-reply|notification|notifications|support|help|info|"
    "security|abuse|postmaster|hostmaster|webmaster"
)


_LOGON_COMMANDS = ("ssh", "scp", "sftp", "mosh")
# Who documentation writes before an at sign in place of a person.
_PLACEHOLDER_USERS = "user|username|someone|yourname|your-name"


def mail_exceptions(domains: Sequence[str] = ()) -> str:
    """What looks like a mail address and is none, from where one would
    begin; ``domains`` are those an operator adds to the public ones. A
    domain holds a full stop between two labels, so that a branch and its
    commit (``main@4f2a9c1``) and ``jo@hostname`` are none, unless a
    command that logs on names it (``ssh jo@bastion01``) and not as the
    placeholder ``user@hostname``; the placeholder of the domains kept for
    examples (``user@example.com``) and a vendor's own role addresses are
    none either."""
    end = f"(?![#{_DOMAIN_ASCII}]|{ONE_LETTER})"
    logged_on = "".join(f"(?<!(?i:{command}) )" for command in _LOGON_COMMANDS)
    placeholder = f"(?i:{_PLACEHOLDER_USERS})@"
    return (
        f"{_LOCAL_RUN}@(?:v?[0-9]++(?:(?:[.][0-9]++){{1,2}}"
        f"(?![A-Za-z0-9_%+#]|[.][A-Za-z0-9]|{ONE_LETTER})"
        f"|{end})"
        "|(?i:sha1|sha224|sha256|sha384|sha512|md5):"
        f"|(?:[A-Za-z0-9_-]++[.])++(?i:{_ADDRESS_FILES})(?![{_DOMAIN_ASCII}]|{ONE_LETTER}))"
        f"|{placeholder}(?i:example[.](?:com|org|net)){end}"
        f"|(?:{logged_on}|(?={placeholder})){_LOCAL_RUN}@(?:[A-Za-z0-9_%+-]++|{ONE_LETTER})++"
        f"[.]*+{end}"
        f"|(?i:git)@(?:{_LABEL}[.]){{0,{MAX_PARTS}}}(?i:{_domains_pattern(domains)}):"
        f"|(?i:{_ROLE_ADDRESSES})@(?:{_LABEL}[.]){{0,{MAX_PARTS}}}"
        f"(?i:{_domains_pattern(domains)}){end}"
    )


def sql_mail(domains: Sequence[str] = ()) -> str:
    """A mail address as a view finds it: a run of its characters, an at sign
    and a run of them again, as the engine reads one (``address_spans``). It
    may begin only where such a run begins, so a long run without an at sign
    is read once and not once from each of its characters. Where the run's
    ASCII characters end neither in an at sign nor in a character that may be
    a letter of another alphabet, no address begins there; that is asked
    before ``ONE_LETTER``, which costs more."""
    return (
        f"(?<![{_LOCAL_ASCII}])(?=[{_LOCAL_ASCII}]*+[@{ANY_LETTER}])(?<!{ONE_LETTER})"
        f"(?!{mail_exceptions(domains)})"
        f"{_LOCAL_RUN}@{_DOMAIN_RUN}"
    )


# A mail address written in a rarer form: with its local part between
# quotes (``"jo fake"@example.com``), or with an address in brackets for its
# domain (``jo@[10.1.2.3]``). Looked for after the users of URLs.
MAIL_UNUSUAL_EMBEDDED = (
    f'"[^"<>@\\n\\t\\r]{{1,64}}+"@{_DOMAIN_RUN}'
    f"|(?<![{_LOCAL_ASCII}])(?<!{ONE_LETTER}){_LOCAL_RUN}@[\\[](?:IPv6:)?[0-9A-Fa-f:.]{{2,45}}+[\\]]"
)
# A mail address a URL encodes, its at sign written ``%40``
# (``login_hint=jo.fake%40corpfake.example``), after the plain ones.
MAIL_ENCODED_EMBEDDED = (
    f"(?:(?<![{_LOCAL_ASCII}])(?<!{ONE_LETTER})|{_ENCODED_BEFORE})"
    "[A-Za-z0-9._+-]{1,64}+%40(?:[A-Za-z0-9-]{1,63}[.]){1,8}[A-Za-z]{2,63}"
    "(?![A-Za-z0-9-]|[.][A-Za-z0-9])"
)
# What stands, while these are looked for, where a mail address or another of
# them was found before: what a view shows there begins and ends with an
# angle bracket, and none of them reads across one.
FOUND_BEFORE = "<"

# A cost written into text: a figure with a currency's sign or code before
# or after it, or after a word that says it is one (``Cost: $12,450.00/month``,
# ``48,000 EUR``, ``spend USD 7,812.55``, ``budget 50,000``, ``cost=1,200``).
# The figure is replaced and what says it is money is kept: what stands
# before it is the pattern's first group, and what stands after it its second,
# third or fourth. A figure is one run of digits with its separators (commas,
# full stops, apostrophes or spaces between thousands), which no digit, letter
# or further separated digit goes on from, and a range of two
# (``$10,000-15,000``) is one; a run of twelve is an account. Shell and
# configuration text reads as written: a sign after a figure counts only where
# no name goes on from it (``kill -9 $PID``), a dollar sign glued to a word
# not at all (``cut -f$1,2``), one before one digit only where a price goes on
# from it (``$5/month``, ``$5/user/month``, ``$5 a month``, not ``$1 $2``,
# ``cd $1/src``, ``mv $1 a.txt`` or ``seq $1 100``), one beside another
# argument not at all (``echo $10 $11``), and a code glued to a figure that
# begins with a nought is a name (``EUR01``). A code that is also a word
# (``CAD`` drawings, a ``SAR`` report, ``NOK`` for not OK) counts only beside a
# figure with a separator (``CAD 1,250.00``). After a word alone, a setting, a
# count, a year, a share or a quantity reads as written (``ip ospf cost 100``,
# ``token budget 4096``, ``costs 3 days``, ``budget 2027``, ``costs 10% more``,
# ``budget 1,500 hours``): the figure has a separator (a space between
# thousands only before three digits that end it, not ``amount 1 1000``), or
# three digits and a period after it (``cost of 1200 per month``), is no year
# and no percentage, and no unit follows it; a bill's or an invoice's number
# is no figure unless it has a separator (``Bill 1042``). After ``cost``,
# ``price``, ``spend`` or ``budget`` and a colon or an equals sign, a whole
# figure of three digits or more is one too (``Cost: 4500``, ``cost=1200``),
# and after one of them alone a figure with a multiplier (``budget 250k``),
# unless a setting's word goes just before (``ip ospf cost: 100``).
_CURRENCY_SIGNS = "$\u20ac\u00a3\u00a5"
_CURRENCY_CODES = (
    "USD|EUR|GBP|JPY|AUD|NZD|CHF|SEK|DKK|PLN|CZK|HUF|INR|CNY|HKD|SGD|ZAR|BRL|MXN|AED|KRW"
)
_WORD_CODES = "CAD|SAR|NOK"
_COST_WORDS = "cost|costs|spend|price|budget|charge|charges|amount"
_COST_OF_WORDS = "cost|costs|spend|price|budget"
_NUMBERED_COST_WORDS = "invoice|bill"
_APOSTROPHE = "\\x27"
_NO_BREAK_SPACES = "\\xa0\\u202f"
_THOUSANDS_SPACE = " " + _NO_BREAK_SPACES
_COUNT_UNITS = (
    "[kmgtpe]i?b|bytes?|ms|msecs?|secs?|seconds?|mins?|minutes?|hrs?|hours?|days?|weeks?|"
    "months?|years?|users?|requests?|reqs?|rps|qps|tps|calls?|nodes?|hosts?|servers?|"
    "instances?|vms?|v?cpus?|cores?|gpus?|iops|licen[cs]es?|seats?|items?|rows?|records?|"
    "tickets?|messages?|transactions?|tests?|story points?|points?|units?|pages?|lines?|"
    "components?|devices?|accounts?|employees?|people|tokens?|events?|files?|replicas?|"
    "pods?|workers?|containers?|clusters?|jobs?|tasks?|queries|errors?|alerts?|sessions?|"
    "connections?"
)
AMOUNT = (
    "(?:[0-9]{1,3}(?:,[0-9]{3}){1,6}(?:[.][0-9]{1,2})?"
    "|[0-9]{1,3}(?:[.][0-9]{3}){1,6}(?:,[0-9]{1,2})?"
    f"|[0-9]{{1,3}}(?:{_APOSTROPHE}[0-9]{{3}}){{1,6}}(?:[.][0-9]{{1,2}})?"
    f"|[0-9]{{1,3}}(?:[{_THOUSANDS_SPACE}][0-9]{{3}}){{1,6}}(?:[.,][0-9]{{1,2}})?"
    "|[0-9]{1,11}(?:[.,][0-9]{1,2})?)"
    "(?:[kKmMbB]|bn)?"
    "(?:-[0-9]{1,3}(?:,[0-9]{3}){0,6}(?:[.][0-9]{1,2})?(?:[kKmMbB]|bn)?)?"
    f"(?:(?=(?:{_CURRENCY_CODES}|{_WORD_CODES})(?![A-Za-z]))"
    f"|(?![0-9A-Za-z_]|[.,{_APOSTROPHE}-][0-9]))"
)
# A period a price is given for, and what else one is given per: after a
# figure a cost word goes before, and after a dollar sign and one digit.
_PERIODS = "mo|mos|months?|yrs?|years?|annum|hrs?|hours?|days?|weeks?|wks?|quarters?|qtrs?"
_PRICE_UNITS = (
    "mo|month|yr|year|annum|hr|hour|day|week|wk|quarter|qtr|"
    "user|seat|head|person|licen[cs]e|[mgt]b|unit|call|request"
)
_SEPARATED = f"(?=[0-9]{{1,11}}[.,{_APOSTROPHE}][0-9])"
# After a word: no year, no percentage and no unit or count after the figure.
_NO_YEAR_SHARE_OR_UNIT = (
    "(?!(?:19[5-9][0-9]|20[0-9]{2})(?![0-9]|[.,][0-9]))"
    f"(?![0-9.,{_APOSTROPHE}{_THOUSANDS_SPACE}]*+%)"
    f"(?![0-9.,{_APOSTROPHE}{_THOUSANDS_SPACE}]*+(?:[kKmMbB]|bn)?[{_THOUSANDS_SPACE}]?"
    f"(?i:{_COUNT_UNITS})(?![A-Za-z]))"
)
_FIGURE_AFTER_A_WORD = (
    f"(?=[0-9]{{1,11}}[.,{_APOSTROPHE}][0-9]"
    f"|[0-9]{{1,3}}[{_THOUSANDS_SPACE}][0-9]{{3}}(?![0-9A-Za-z_])"
    f"|[0-9]{{3,11}}(?:[kKmMbB]|bn)?(?: ?/ ?| (?:per|a|an|each|every) )"
    f"(?i:{_PERIODS})(?![A-Za-z])){_NO_YEAR_SHARE_OR_UNIT}"
)
# What a setting's value follows: one of these words and a space, a hyphen or
# an underscore just before the cost word (``ip ospf cost: 100``, ``OSPF
# interface cost: 100``, ``token budget 8k``, ``route cost=100``,
# ``spanning-tree cost: 200000``, ``path_cost=200``).
_SETTING_BEFORE = (
    "(?<!(?i:stp)[ _-])(?<!(?i:ospf|path|tree|port|link)[ _-])"
    "(?<!(?i:route|token|retry|error|crawl)[ _-])(?<!(?i:memory|metric)[ _-])"
    "(?<!(?i:latency)[ _-])(?<!(?i:interface)[ _-])"
)
# A whole figure after a cost word and a colon, an equals sign or a quote and
# one (``Cost: 4500``, ``cost=1200``, ``"cost": 1200``): three digits or more,
# or any with a multiplier; with a multiplier after the word alone too
# (``budget 250k``). The amount itself ends the figure.
_MULTIPLIED_FIGURE = "[0-9]{1,11}(?:[kKmMbB]|bn)"
_WHOLE_AFTER_A_SEPARATOR = f"(?=[0-9]{{3,11}}|{_MULTIPLIED_FIGURE}){_NO_YEAR_SHARE_OR_UNIT}"
_MULTIPLIED = f"(?={_MULTIPLIED_FIGURE}){_NO_YEAR_SHARE_OR_UNIT}"
_LONE_DIGIT = (
    f"[0-9](?![0-9]|[.,][0-9]|[{_APOSTROPHE}{_NO_BREAK_SPACES}][0-9]{{3}}|-[0-9]|[kKmMbB]"
    f"|/(?i:{_PRICE_UNITS})(?:/(?i:{_PRICE_UNITS}))?(?![A-Za-z0-9_/-]|[.][A-Za-z0-9])"
    f"| (?:per|each) [A-Za-z]| an? (?i:{_PRICE_UNITS})(?![A-Za-z]))"
)
# A shell's or awk's arguments side by side (``echo $10 $11``).
_BESIDE_AN_ARGUMENT = "(?<![$][0-9] )(?<![$][0-9]{2} )"
_BEFORE_AN_ARGUMENT = "[0-9]{1,2} [$]"
_AMOUNT_BEFORE = (
    f"((?<![A-Za-z0-9_]){_BESIDE_AN_ARGUMENT}[$] ?(?!{_LONE_DIGIT}|{_BEFORE_AN_ARGUMENT})"
    "|[\u20ac\u00a3\u00a5] ?"
    "|(?<![A-Za-z])[A-Z]{1,2}[$] ?"
    f"|(?<![A-Za-z])(?:{_CURRENCY_CODES})(?: |(?!0[0-9]))"
    f"|(?<![A-Za-z])(?:{_WORD_CODES}) ?(?!0[0-9]){_SEPARATED}"
    f"|[(](?:{_CURRENCY_CODES}|{_WORD_CODES})[)]:? ?"
    f'|(?<![A-Za-z])(?:(?i:{_COST_WORDS})[{_APOSTROPHE}"]?(?: ?[:=] ?| )'
    f"|(?i:{_COST_OF_WORDS}) of ){_FIGURE_AFTER_A_WORD}"
    f"|(?<![A-Za-z]){_SETTING_BEFORE}(?i:{_COST_OF_WORDS})"
    f'(?:[{_APOSTROPHE}"]? ?[:=] ?{_WHOLE_AFTER_A_SEPARATOR}|(?: | of ){_MULTIPLIED})'
    f'|(?<![A-Za-z])(?i:{_NUMBERED_COST_WORDS})[{_APOSTROPHE}"]?(?: ?[:=] ?| )'
    f"{_FIGURE_AFTER_A_WORD}{_SEPARATED})"
)
_AMOUNT_AFTER = (
    f"(?: ?[{_CURRENCY_SIGNS}](?![A-Za-z0-9_{{(?!@#*$])"
    f"| ?(?:{_CURRENCY_CODES})(?![A-Za-z])| (?i:dollars?|euros?)(?![A-Za-z]))"
)
# A figure alone begins where no other figure, word or shown identifier
# goes on to it: the last four characters an identifier is shown by are no
# figure, and three digits after a digit and a separator of thousands, which
# may be the last group of a figure written apart, are none by themselves.
_FIGURE_ALONE = (
    "(?<![0-9A-Za-z_.,*])(?<![*][ -])"
    f"(?!(?<=[0-9][{_APOSTROPHE}{_THOUSANDS_SPACE}])[0-9]{{3}}(?![0-9]))"
)
AMOUNT_EMBEDDED = (
    f"(?:{_AMOUNT_BEFORE}{AMOUNT}({_AMOUNT_AFTER})?"
    f"|{_FIGURE_ALONE}{AMOUNT}({_AMOUNT_AFTER})"
    f"|{_FIGURE_ALONE}{_SEPARATED}{AMOUNT}( ?(?:{_WORD_CODES})(?![A-Za-z])))"
)

# What the engine finds in free text after them, in the order it is tried;
# the views hold the same patterns in the same order (``views.sql_embedded``).
# A version is found so that the address it looks like is not, and is kept.
EMBEDDED_KINDS = (
    "arm",
    "arn",
    "path",
    "uuid",
    "uuid_bare",
    "account",
    "account_dashed",
    "account_spaced",
    "ocid",
    "project",
    "tenant",
    "host",
    "version",
    "ipv4",
    "ipv6",
    "amount",
)
# What the engine finds and keeps as it was written.
KEPT_KINDS = frozenset({"version"})


def embedded_patterns(domains: Sequence[str], ipv4: str) -> Dict[str, str]:
    """The pattern of each of ``EMBEDDED_KINDS``: only the IPv4 pattern
    differs between the engine and a view."""
    return {
        "arm": arm_embedded(),
        "arn": arn_embedded(),
        "path": gcp_path_embedded(),
        "uuid": UUID_EMBEDDED,
        "uuid_bare": UUID_BARE_EMBEDDED,
        "account": ACCOUNT_EMBEDDED,
        "account_dashed": ACCOUNT_DASHED_EMBEDDED,
        "account_spaced": ACCOUNT_SPACED_EMBEDDED,
        "ocid": OCID_EMBEDDED,
        "project": PROJECT_EMBEDDED,
        "tenant": TENANT_EMBEDDED,
        "host": host_pattern(domains),
        "version": VERSION_EMBEDDED,
        "ipv4": ipv4,
        "ipv6": IPV6_EMBEDDED,
        "amount": AMOUNT_EMBEDDED,
    }


@dataclass(frozen=True)
class EnginePatterns:
    """What the engine compiles of the patterns that depend on the public
    domains an operator adds."""

    embedded: Pattern[str]
    not_a_mail: Pattern[str]


@lru_cache(maxsize=16)
def engine_patterns(domains: Tuple[str, ...] = ()) -> EnginePatterns:
    """The engine's patterns for ``domains``, compiled once."""
    found = embedded_patterns(domains, IPV4_EMBEDDED)
    return EnginePatterns(
        re.compile("|".join(f"(?P<{kind}>{found[kind]})" for kind in EMBEDDED_KINDS)),
        re.compile(mail_exceptions(domains)),
    )
