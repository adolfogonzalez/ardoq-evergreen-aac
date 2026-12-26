"""Masked views of the Unity Catalog read model (ADR 0061).

A deployment whose readers must not see sensitive values names a Databricks
secret holding its masking key. The pseudonyms are worked out in SQL with the
same HMAC-SHA256 as ``ardoq_sync.masking.pseudonyms``: a name, a mail address,
an identifier or an IP address reads the same in a view as in the Ardoq
environment that shares the key. A cost is scaled by the same factor. Free
text has what the engine finds in it (``ardoq_sync.masking.text_patterns``:
mail addresses, the users of URLs, the names of distinguished names, Windows
accounts, Azure resource IDs, ARNs that name an identity, Google Cloud
resource paths, UUIDs, twelve-digit account numbers, Oracle Cloud identifiers,
Google Cloud project IDs, qualified host names, IPv4 and IPv6 addresses)
replaced by fixed placeholders, since SQL cannot work out a pseudonym for each
match. Neither side finds a person's name, or a host named by one word,
written into free text: nothing tells one from another word.

**The key stays with the publisher.** Databricks evaluates ``secret()`` as the
identity that runs the query, also inside a view and inside a function a view
calls: a reader of a view that called it would need READ on the secret scope,
and could then read the key. So no view calls it. The identity that publishes
writes the masked rows of each view into a table beside it,
``<view>__masked``, with the functions that read the key, and the view serves
those rows to every reader but the members of one account group, who are
served the view's own query. A reader needs SELECT on the view and nothing
else: no access to the scope, the functions or the table. The rows are written
again after each publication, so a masked reader sees the data as of the last
one. A view with no sensitive column is its query; its table holds its own
rows and only a copy of the view reads it.

The key never enters a statement: the functions read it with ``secret()``, as
the publisher. Base tables stay private, as they always were. The group is
required: the platform reads its own views (the canonical job for its data
quality tables, the sync for fields it writes to Ardoq), so its identities must
read them unmasked, and a publisher that is not a member itself refuses to mask
(``membership_probe``).

Where a view holds, beside a column, a column named ``masked_<column>``, the
publisher prepared the masked form itself and the masked rows take it: an
evidence envelope is masked before it is published, with its digest taken over
the masked form, so a reader can still verify it.

A Lakebase synced table does not carry a mask and copies what the identity
of its pipeline reads, which may well be a member of the unmasked group. So in
a masked deployment it is never synced from a view, whose rows depend on who
reads it, and never from a base table: it is synced from the table of the
view's masked rows, which holds the same rows for every identity. The
publisher therefore writes that table for every view, also for one with no
sensitive column, whose table holds the view's own rows; the Terraform that
declares the copies names it as their source (``infra/terraform/lakebase.tf``).
"""

import hashlib
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Dict, List, Optional, Sequence, Tuple

from ardoq_sync.masking.classification import Classification, load_classification
from ardoq_sync.masking.names import ASCII_LOWER, ASCII_UPPER, PLACEHOLDER_WORDS
from ardoq_sync.masking.pseudonyms import (
    COST_FACTOR_LOW,
    COST_FACTOR_SPAN,
    EMAIL_DOMAIN,
    KIND_COST,
    KIND_EMAIL,
    KIND_ID,
    KIND_IP,
    KIND_NAME,
    KIND_PLAIN,
    KIND_TEXT,
    KIND_UNCLASSIFIED,
    LIST_SUFFIX,
    NAME_DIGITS,
    NAME_PREFIX,
)
from ardoq_sync.masking.public_domains import PUBLIC_DOMAINS_SETTING, public_domains
from ardoq_sync.masking.text_patterns import (
    DN_EMBEDDED,
    DN_LAST_EMBEDDED,
    DN_LAST_PASSES,
    EMBEDDED_KINDS,
    HIDDEN_PART,
    HOME_EMBEDDED,
    IPV4_VIEW,
    IPV6_PATTERN,
    KEPT_ADDRESSES,
    KEPT_IPV4_SHAPES,
    LOGIN_EMBEDDED,
    MAC_PATTERN,
    MAIL_ENCODED_EMBEDDED,
    MAIL_UNUSUAL_EMBEDDED,
    PATH_LEAD,
    PERSONAL_EMBEDDED,
    SERVICE_ACCOUNT_EMBEDDED,
    SHOWN_LAST,
    SHOWN_LAST_VALUES,
    UNC_EMBEDDED,
    URL_CREDENTIALS_EMBEDDED,
    VERSION_DOT,
    embedded_patterns,
    sql_mail,
    url_user_embedded,
)
from ardoq_sync.utils.exceptions import ConfigurationError

if TYPE_CHECKING:
    # The API and the MCP server load this module with the view semantics, and
    # neither may load where the engine's settings come from.
    from ardoq_sync.settings_sources import SettingsSource

SECRET_SCOPE_SETTING = "READ_MODEL_MASKING_SECRET_SCOPE"  # noqa: S105
SECRET_KEY_SETTING = "READ_MODEL_MASKING_SECRET_KEY"  # noqa: S105
MASKING_REMOVED_SETTING = "READ_MODEL_MASKING_REMOVED"
UNMASKED_GROUP_SETTING = "READ_MODEL_UNMASKED_GROUP"
FUNCTION_PREFIX = "ardoq_mask_"
# What the table of a view's masked rows adds to the view's name.
MASKED_TABLE_SUFFIX = "__masked"
# What a column the publisher masked itself adds to the name of the column.
PREPARED_PREFIX = "masked_"
# The place a view's fingerprint writes the masking functions for: what they
# do, wherever they are made.
_ANY_PLACE = "place"
# As ``ardoq_sync.masking.policy.key_fingerprint`` works it out.
_FINGERPRINT = ("fingerprint", "ardoq-sync", 16)
PUBLISHED_VIEW_PREFIXES = ("v_", "vw_")

_SECRET_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_GROUP_NAME = re.compile(r"^[A-Za-z0-9_.-][A-Za-z0-9 _.-]{0,127}$")
# Quoted wherever it is written, so it may start with a digit, as the default
# schemas of the canonical model do.
_OBJECT_NAME = re.compile(r"^[A-Za-z0-9_]{1,255}$")
_COLUMN_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,254}$")
_TYPE = re.compile(r"^[a-z0-9_<>(), :]{1,2000}$")
_NUMERIC = re.compile(r"^(tinyint|smallint|int|bigint|float|double|decimal(\([0-9, ]+\))?)$")
# The patterns of pseudonyms.py as SQL text: no backslash in a literal, which
# a SQL string literal would need doubled (``sql_pattern``).
_SQL_IPV4 = "^[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}(/[0-9]{1,2})?$"
# What the engine finds in free text after the names (``EMBEDDED_KINDS``), in
# its order, each with the placeholder a masked reader is shown for it; the
# patterns are the engine's own text.
_PLACEHOLDERS = {
    "arm": "<resource>",
    "arn": "<resource>",
    "path": "<resource>",
    # Its last four characters, the pattern's one group, and an asterisk for
    # each of the others, as the engine shows it.
    **{kind: f"{hidden}$1" for kind, hidden in HIDDEN_PART.items()},
    "ocid": "<ocid>",
    "project": "<project>",
    # The tenant's labels, and the suffix after them, the pattern's one
    # group, as it was written.
    "tenant": "<host>$1",
    "host": "<host>",
    # A version's numbers, the pattern's groups after the first, with
    # ``VERSION_DOT`` between them until the addresses are replaced.
    "version": f"$1$2{VERSION_DOT}$3{VERSION_DOT}$4{VERSION_DOT}$5",
    "ipv4": "<ip>",
    "ipv6": "<ip>",
    # What says a figure is money, before it or after it, is kept.
    "amount": "$1<amount>$2$3$4",
}
# The user a URL names, read after the mail addresses: where one was found
# between the user and the host, its placeholder stands there.
SQL_URL_USER = url_user_embedded("@|<address>")
# A Windows path that ``LOGIN_EMBEDDED`` found and kept, with the placeholder
# that pattern writes before whatever it finds: the placeholder is taken
# away again. No account is followed by a letter and a colon, by two
# backslashes or by a letter at all, so one that stands there stands before a
# path: one from a drive letter, a server or a registry root, begun as
# ``PATH_LEAD`` begins it, so a placeholder the text held is kept.
SQL_PATH_KEPT = f"<login>({PATH_LEAD})"


_AFTER_ADDRESSES = EMBEDDED_KINDS.index("ipv4") + 1


def sql_embedded(domains: Sequence[str] = ()) -> Tuple[Tuple[str, str], ...]:
    """What the view's text function replaces, in its order, with what it
    writes for each: the engine's patterns in the engine's order.
    ``domains`` are the public domains an operator adds."""
    found = embedded_patterns(domains, IPV4_VIEW)
    return (
        # Before anything else: the user, the password and the host of a URL
        # that names a password are one address, and nothing of the password
        # is left for a later pattern to read.
        (URL_CREDENTIALS_EMBEDDED, "<address>"),
        (sql_mail(domains), "<address>"),
        (SQL_URL_USER, "<user>"),
        (MAIL_UNUSUAL_EMBEDDED, "<address>"),
        (MAIL_ENCODED_EMBEDDED, "<address>"),
        # The ones that keep a part of what they find, the pattern's first
        # group: the key of the attribute and its equals sign, then the same
        # for each part that stands after a part already replaced.
        (DN_EMBEDDED, "$1<name>"),
        *((DN_LAST_EMBEDDED, "$1<name>"),) * DN_LAST_PASSES,
        # A path is found with the accounts so that no step of it is taken
        # for one, and is written back after the placeholder, which the next
        # pattern takes away; then the server of a UNC path and the account
        # of a home directory are replaced inside it.
        (LOGIN_EMBEDDED, "<login>$1"),
        (SQL_PATH_KEPT, "$1"),
        (UNC_EMBEDDED, "$1<host>"),
        (HOME_EMBEDDED, "$1<user>"),
        (SERVICE_ACCOUNT_EMBEDDED, "$1<user>"),
        (PERSONAL_EMBEDDED, "$1<user>"),
        *((found[kind], _PLACEHOLDERS[kind]) for kind in EMBEDDED_KINDS[:_AFTER_ADDRESSES]),
        # A version's full stops are written back once no address is left
        # to find.
        (VERSION_DOT, "."),
        *((found[kind], _PLACEHOLDERS[kind]) for kind in EMBEDDED_KINDS[_AFTER_ADDRESSES:]),
    )


SQL_EMBEDDED = sql_embedded()
SQL_MAIL = sql_mail()


def sql_pattern(pattern: str) -> str:
    """``pattern`` as SQL text. A backslash is never a character of a SQL
    literal, where what it means depends on how the session reads escapes:
    the pattern is joined around ``chr(92)`` instead, and the warehouse's
    regular expressions are handed the very pattern the engine compiles."""
    if "'" in pattern:
        raise ValueError("A pattern of a view holds no quote.")
    parts = pattern.split("\\")
    if len(parts) == 1:
        return f"'{pattern}'"
    joined = ", chr(92), ".join(f"'{part}'" for part in parts)
    return f"concat({joined})"


_INTEGER = re.compile(r"^(tinyint|smallint|int|bigint)$")
_STRING_FUNCTIONS = {
    KIND_NAME: "name",
    KIND_EMAIL: "email",
    KIND_ID: "id",
    KIND_IP: "ip",
    KIND_TEXT: "text",
}


@dataclass(frozen=True)
class ViewMasking:
    """Where the published views find their key, and who reads them unmasked."""

    secret_scope: str
    secret_key: str
    unmasked_group: str
    # The public domains an operator adds, whose hosts free text keeps
    # (``text_patterns.public_domains``).
    public_domains: Tuple[str, ...] = ()

    def fingerprint(self) -> Tuple[str, ...]:
        """What a view's fingerprint holds of its masking: a view is rebuilt when
        the masking is switched on, off or over to another secret or group, and
        when the classification of the columns, the functions that mask them
        or the public domains change."""
        columns = json.dumps(sorted(load_classification().view_columns.items()))
        functions = "\n".join(self.function_statements(_ANY_PLACE, _ANY_PLACE))
        held = (
            "masked rows",
            self.secret_scope,
            self.secret_key,
            self.unmasked_group,
            hashlib.sha256(columns.encode("utf-8")).hexdigest(),
            hashlib.sha256(functions.encode("utf-8")).hexdigest(),
        )
        if not self.public_domains:
            return held
        domains = ",".join(self.public_domains)
        return (*held, hashlib.sha256(domains.encode("utf-8")).hexdigest())

    def membership_probe(self) -> str:
        """The statement that says whether the identity running it reads the
        views unmasked: one row, one truth."""
        return f"SELECT is_account_group_member('{self.unmasked_group}')"

    def key_fingerprint_query(self, catalog: str, schema: str) -> str:
        """The statement that gives the fingerprint of the key the functions of
        one schema read, as the identity that runs it: never the key."""
        kind, of, digits = _FINGERPRINT
        digest = self._function(catalog, schema, "digest")
        return f"SELECT substr({digest}('{kind}', '{of}'), 1, {digits})"

    def _function(self, catalog: str, schema: str, name: str) -> str:
        return f"`{catalog}`.`{schema}`.`{FUNCTION_PREFIX}{name}`"

    def function_statements(self, catalog: str, schema: str) -> List[str]:
        """The statements that create the masking functions of one schema. They
        hold the secret's name and never the key."""
        for object_name in (catalog, schema):
            if not _OBJECT_NAME.fullmatch(object_name):
                raise ConfigurationError("A masked view needs a plain catalog and schema name.")
        key = f"rpad(lower(secret('{self.secret_scope}', '{self.secret_key}')), 128, '0')"

        def pad(constant: int) -> str:
            return (
                "unhex(concat_ws('', transform(sequence(1, 64), i -> lpad(hex(cast(conv("
                f"substr({key}, 2 * i - 1, 2), 16, 10) as int) ^ {constant}), 2, '0'))))"
            )

        def part(digest_of: str, start: int, size: int) -> str:
            return f"substr({digest_of}, {start}, {size})"

        digest = self._function(catalog, schema, "digest")
        text = self._function(catalog, schema, "text")
        name = f"concat('{NAME_PREFIX}', substr({digest}('{KIND_NAME}', v), 1, {NAME_DIGITS}))"
        of_id = f"{digest}('{KIND_ID}', lower(v))"
        of_ip = f"{digest}('{KIND_IP}', lower(v))"
        suffix = "regexp_extract(v, '(/[0-9]+)?$', 1)"
        scrubbed = "v"
        for pattern, placeholder in sql_embedded(self.public_domains):
            scrubbed = f"regexp_replace({scrubbed}, {sql_pattern(pattern)}, '{placeholder}')"
        # An empty value, and a source's word for having none, are kept: the
        # word folded as the engine folds it, A to Z alone.
        words = ", ".join(f"'{word}'" for word in sorted(PLACEHOLDER_WORDS))
        folded = f"translate(v, '{ASCII_UPPER}', '{ASCII_LOWER}')"
        empty = f"CASE WHEN v IS NULL OR v = '' OR {folded} IN ({words}) THEN v"
        # A UUID and an AWS account by their last four characters. The length
        # is the whole value's: Java's ``$`` also matches before a last line
        # break, which the engine's whole match does not.
        shown_last = " ".join(
            f"WHEN length(v) = {len(HIDDEN_PART[kind]) + SHOWN_LAST} AND v RLIKE '{pattern}' "
            f"THEN concat('{HIDDEN_PART[kind]}', right(v, {SHOWN_LAST}))"
            for kind, pattern in SHOWN_LAST_VALUES.items()
        )
        kept = ", ".join(f"'{address}'" for address in sorted(KEPT_ADDRESSES))
        bodies: Dict[str, Tuple[str, str, str]] = {
            "digest": (
                "kind STRING, value STRING",
                "STRING",
                f"sha2(concat({pad(92)}, unhex(sha2(concat({pad(54)}, "
                "cast(concat(kind, ':', value) as binary)), 256))), 256)",
            ),
            "name": ("v STRING", "STRING", f"{empty} ELSE {name} END"),
            "email": (
                "v STRING",
                "STRING",
                f"{empty} ELSE concat('u-', substr({digest}('{KIND_EMAIL}', lower(v)), 1, "
                f"{NAME_DIGITS}), '@{EMAIL_DOMAIN}') END",
            ),
            "id": (
                "v STRING",
                "STRING",
                f"{empty} {shown_last} "
                f"ELSE concat('{NAME_PREFIX}', {part(of_id, 1, NAME_DIGITS)}) END",
            ),
            "text": ("v STRING", "STRING", f"{empty} ELSE {scrubbed} END"),
            "ip": (
                "v STRING",
                "STRING",
                f"{empty} WHEN v IN ({kept}) OR v RLIKE '{MAC_PATTERN}' "
                f"OR (regexp_replace(v, '[0-9.]', '') = '' AND v RLIKE '^(?:{KEPT_IPV4_SHAPES})$') "
                "THEN v "
                f"WHEN v RLIKE '{_SQL_IPV4}' THEN concat('10.', "
                + ", '.', ".join(f"conv({part(of_ip, start, 2)}, 16, 10)" for start in (1, 3, 5))
                + f", {suffix}) WHEN v RLIKE '{IPV6_PATTERN}' THEN concat('fd00:', "
                f"{part(of_ip, 1, 4)}, ':', {part(of_ip, 5, 4)}, ':', {part(of_ip, 9, 4)}, '::', "
                f"{part(of_ip, 13, 4)}, {suffix}) ELSE {text}(v) END",
            ),
            "cost_factor": (
                "",
                "DOUBLE",
                f"{COST_FACTOR_LOW} + cast(conv(substr({digest}('{KIND_COST}', 'factor'), 1, 8), "
                f"16, 10) as double) / 4294967296 * {COST_FACTOR_SPAN}",
            ),
        }
        # Each function before the ones that call it.
        order = ("digest", "name", "email", "id", "text", "ip", "cost_factor")
        return [
            f"CREATE OR REPLACE FUNCTION {self._function(catalog, schema, function)}"
            f"({bodies[function][0]}) RETURNS {bodies[function][1]} RETURN {bodies[function][2]}"
            for function in order
        ]

    def _masked(self, catalog: str, schema: str, column: str, kind: str, data_type: str) -> str:
        quoted = f"`{column}`"
        if kind == KIND_COST and _NUMERIC.fullmatch(data_type):
            factor = self._function(catalog, schema, "cost_factor")
            if _INTEGER.fullmatch(data_type):
                # As the engine rounds a whole figure: to the nearest, a half to
                # the even one. A cast alone would cut the fraction off.
                return f"CAST(bround({quoted} * {factor}()) AS {data_type})"
            return f"CAST(round({quoted} * {factor}(), 2) AS {data_type})"
        single = kind[: -len(LIST_SUFFIX)] if kind.endswith(LIST_SUFFIX) else kind
        # A cost held as text has no figure SQL can scale; it reads as a name.
        function = self._function(
            catalog, schema, _STRING_FUNCTIONS.get(single, _STRING_FUNCTIONS[KIND_NAME])
        )
        if data_type == "string":
            return f"{function}({quoted})"
        # A function cannot be called for each element of an array, and nothing
        # here can mask another type, so the reader gets no value.
        return f"CAST(NULL AS {data_type})"

    def _prepared(
        self, catalog: str, schema: str, column: str, data_type: str, known: Classification
    ) -> str:
        """A prepared column as a masked reader is served it: as it is when its
        kind is plain, and otherwise masked as that kind is. One the
        classification does not hold is refused where the view's columns are."""
        kind = known.column_kind(column)
        if kind in (KIND_PLAIN, KIND_UNCLASSIFIED):
            return f"`{column}`"
        return self._masked(catalog, schema, column, kind, data_type)

    def masked_select(
        self,
        catalog: str,
        schema: str,
        body: str,
        columns: Sequence[Tuple[str, str]],
        classification: Optional[Classification] = None,
    ) -> Optional[str]:
        """The query of a view's masked rows: ``body`` with each sensitive
        column of ``columns``, its (name, type) pairs as the warehouse describes
        them, replaced by its pseudonym, or by the masked form the publisher
        prepared: the column of its name after ``masked_``, itself masked as its
        own kind says, so a prepared text is still masked by the shapes it holds
        and a prepared form of the plain kind is served as it is. A prepared
        column that holds nothing serves nothing: the real value never stands in
        for it. None when no column is sensitive. A column the classification
        does not hold refuses the view. Only the publisher runs it."""
        known = classification or load_classification()
        types = dict(columns)
        selected: List[str] = []
        sensitive = False
        for column, data_type in columns:
            kind = known.column_kind(column)
            if not _COLUMN_NAME.fullmatch(column) or not _TYPE.fullmatch(data_type):
                raise ConfigurationError("A masked view holds a column this platform cannot name.")
            if kind == KIND_UNCLASSIFIED:
                raise ConfigurationError(
                    f"Column {column} is not classified in the masking classification; "
                    "its view is not published until it is."
                )
            prepared = f"{PREPARED_PREFIX}{column}"
            if prepared in types:
                sensitive = True
                served = self._prepared(catalog, schema, prepared, types[prepared], known)
                selected.append(f"{served} AS `{column}`")
            elif kind == KIND_PLAIN:
                selected.append(f"`{column}`")
            else:
                sensitive = True
                masked = self._masked(catalog, schema, column, kind, data_type)
                selected.append(f"{masked} AS `{column}`")
        if not selected:
            raise ConfigurationError("A masked view needs its columns described.")
        if not sensitive:
            return None
        return f"SELECT {', '.join(selected)} FROM ({body}) AS unmasked"  # noqa: S608

    def copied_select(self, body: str, columns: Sequence[Tuple[str, str]]) -> str:
        """The query of the rows of a view with no sensitive column, for the
        table a copy of the view is made from."""
        for column, _ in columns:
            if not _COLUMN_NAME.fullmatch(column):
                raise ConfigurationError("A masked view holds a column this platform cannot name.")
        names = ", ".join(f"`{column}`" for column, _ in columns)
        return f"SELECT {names} FROM ({body}) AS unmasked"  # noqa: S608

    def guarded_body(self, body: str, masked_table: str, columns: Sequence[Tuple[str, str]]) -> str:
        """The query of a masked view: the rows of ``body`` for a member of the
        unmasked group, and the rows of ``masked_table``, a quoted name, for
        everyone else. It calls nothing that reads the key."""
        for column, _ in columns:
            if not _COLUMN_NAME.fullmatch(column):
                raise ConfigurationError("A masked view holds a column this platform cannot name.")
        names = ", ".join(f"`{column}`" for column, _ in columns)
        member = f"is_account_group_member('{self.unmasked_group}')"
        return (
            f"SELECT {names} FROM ({body}) AS unmasked WHERE {member} "  # noqa: S608
            f"UNION ALL SELECT {names} FROM {masked_table} WHERE NOT {member}"
        )


def view_masking_from(source: "SettingsSource") -> Optional[ViewMasking]:
    """The masking of the published views ``source`` configures, or None. The
    scope, the key name and the group go together; the public domains are
    those the engine reads from the same setting."""
    scope = (source.get_secret(SECRET_SCOPE_SETTING) or "").strip()
    key = (source.get_secret(SECRET_KEY_SETTING) or "").strip()
    group = (source.get_secret(UNMASKED_GROUP_SETTING) or "").strip()
    if not scope and not key:
        if group:
            raise ConfigurationError(
                f"{UNMASKED_GROUP_SETTING} needs {SECRET_SCOPE_SETTING} and {SECRET_KEY_SETTING}."
            )
        return None
    if not _SECRET_NAME.fullmatch(scope) or not _SECRET_NAME.fullmatch(key):
        raise ConfigurationError(
            f"{SECRET_SCOPE_SETTING} and {SECRET_KEY_SETTING} are set together, each 1-128 "
            "letters, digits, '.', '-' or '_'."
        )
    if not _GROUP_NAME.fullmatch(group):
        raise ConfigurationError(
            f"{UNMASKED_GROUP_SETTING} is needed with the masking secret: the platform's own "
            "identities read the views unmasked through it. It is 1-128 letters, digits, "
            "spaces, '.', '-' or '_'."
        )
    return ViewMasking(scope, key, group, public_domains(source.get_secret(PUBLIC_DOMAINS_SETTING)))
