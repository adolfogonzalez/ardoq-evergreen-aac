"""Reads an AWS account's identities from IAM, whole or not at all (ADR 0054).

Three reads, each through a client of the session every AWS source signs in
with. IAM is one service for the whole account, so one client answers whatever
regions the inventory reads.

- The account's ID, from STS, which no policy can refuse.
- The authorization details: every user, group and role with its policies, its
  trust policy, its tags and when it was last used, and every managed policy
  that is attached. The tree is built from it, so it is read whole or the read
  fails: an identity left out would pass for one that was deleted.
- The credential report: each user's password, MFA device and access keys. It is
  optional: a read that is refused, or a report that is not ready in time, is
  said once as a warning and the fields it feeds say ``Not reported``. IAM
  keeps a report four hours, so what it says is as of the time it was made,
  which is read with it. A row is taken for the user its ``arn`` column names
  and only when it has the header's number of columns: a row that has not, and
  a user or an ARN the report names twice, are nobody's.

Nothing here writes. Asking IAM to prepare the credential report is a read by
IAM's own access levels and changes nothing an account holds.
"""

import csv
import io
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Mapping, Optional, Set

from ardoq_sync.connectors.aws import error_code
from ardoq_sync.connectors.identity_values import moment_of, records_of, text_of
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.numbers import is_ascii_digits
from ardoq_sync.utils.security import sanitize_for_log

# IAM's largest page (MaxItems) is 1,000; a page holds whole policy documents,
# so fewer are asked for.
PAGE_SIZE = 100
MAX_PAGES = 2000
MAX_RECORDS = 500_000
# Every entity the listing can return. AWS's own managed policies are asked for
# with the account's: the text of an attached one is what its privilege is read from.
ENTITY_FILTER = ("User", "Role", "Group", "LocalManagedPolicy", "AWSManagedPolicy")
_ENTITY_LISTS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")

# IAM prepares a credential report in a few seconds and keeps it four hours.
REPORT_ATTEMPTS = 15
REPORT_WAIT_SECONDS = 2.0
REPORT_COMPLETE = "COMPLETE"
MAX_REPORT_BYTES = 64 * 1024 * 1024

ACCESS_DENIED = frozenset({"AccessDenied", "AccessDeniedException"})
REQUIRED_ACTION = "iam:GetAccountAuthorizationDetails"
REPORT_ACTIONS = "iam:GenerateCredentialReport and iam:GetCredentialReport"


@dataclass
class AuthorizationDetails:
    """What one whole read of the account's authorization details returned.
    ``policies`` holds, by ARN, the text of each managed policy's default
    version; None for one whose text did not come with it."""

    users: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    groups: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    roles: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    policies: Dict[str, Optional[Dict[str, Any]]] = field(
        default_factory=dict[str, Optional[Dict[str, Any]]]
    )

    def __len__(self) -> int:
        return len(self.users) + len(self.groups) + len(self.roles) + len(self.policies)


@dataclass
class CredentialReport:
    """The credential report as it was read: each row by the ARN its ``arn``
    column names, and when IAM made the report (None when it did not say)."""

    rows: Dict[str, Dict[str, str]] = field(default_factory=dict[str, Dict[str, str]])
    generated: Optional[datetime] = None

    def row_of(self, arn: str, user: str) -> Optional[Dict[str, str]]:
        """The row of the user with this ARN and this name in the report; None
        when the report holds none that says both."""
        row = self.rows.get(arn)
        return row if row is not None and row.get("user") == user else None


def _default_document(policy: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The text of a managed policy's default version. The listing returns every
    version, which for one of AWS's own can be megabytes; only this one is kept."""
    for version in records_of(policy.get("PolicyVersionList")):
        document: object = version.get("Document")
        if version.get("IsDefaultVersion") is True and is_json_object(document):
            return dict(document)
    return None


_ERROR_CODE = re.compile(r"[A-Za-z0-9.]{1,64}")


def _reason(error: BaseException) -> str:
    """Why a request failed, in a word that is the SDK's error code or, without
    one, the kind of the exception: never the SDK's own message."""
    code = error_code(error)[:64]
    reason = code if _ERROR_CODE.fullmatch(code) else type(error).__name__
    return sanitize_for_log(reason, 64)


class IamReader:
    """Reads IAM through the clients it is given, and logs through its owner's logger."""

    def __init__(
        self,
        iam: Any,
        sts: Any,
        log: logging.Logger,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._iam = iam
        self._sts = sts
        self._log = log
        self._sleep = sleep

    def close(self) -> None:
        for client in (self._iam, self._sts):
            close_client = getattr(client, "close", None)
            if callable(close_client):
                close_client()

    def _failed(self, what: str, error: BaseException) -> APIError:
        """The failure of a read the tree cannot be built without. The SDK's own
        text names ARNs and endpoints, so only its error code is said, and the
        caller raises this ``from None`` so that no traceback carries the rest."""
        reason = _reason(error)
        hint = f" The identity needs {REQUIRED_ACTION}." if reason in ACCESS_DENIED else ""
        self._log.error("AWS IAM: %s failed (%s).%s", what, reason, hint)
        return APIError(f"AWS IAM: {what} failed ({reason}).{hint}")

    def caller(self) -> Dict[str, str]:
        """The account the credentials belong to and the caller's ARN, whose first
        parts name the partition."""
        try:
            answer: object = self._sts.get_caller_identity()
        except Exception as e:
            raise self._failed("the account's ID", e) from None
        account = text_of(answer.get("Account")) if is_json_object(answer) else ""
        arn = text_of(answer.get("Arn")) if is_json_object(answer) else ""
        if not (is_ascii_digits(account) and len(account) == 12):
            self._log.error("AWS IAM: STS named no account.")
            raise APIError("AWS IAM: STS named no account.")
        return {"account": account, "arn": arn}

    def authorization_details(self) -> AuthorizationDetails:
        """Every user, group, role and attached managed policy of the account, or
        ``APIError``: on a refusal, a failed page, a page that is no object, or
        more pages or records than the bounds allow."""
        what = "the authorization details"
        details = AuthorizationDetails()
        try:
            pages = self._iam.get_paginator("get_account_authorization_details").paginate(
                Filter=list(ENTITY_FILTER), PaginationConfig={"PageSize": PAGE_SIZE}
            )
            for count, page in enumerate(pages, 1):
                if count > MAX_PAGES:
                    raise APIError(f"AWS IAM: more than {MAX_PAGES} pages of {what}.")
                if not is_json_object(page):
                    raise APIError(f"AWS IAM: a page of {what} is not an object.")
                self._take(page, details)
                if len(details) > MAX_RECORDS:
                    raise APIError(f"AWS IAM: more than {MAX_RECORDS} records of {what}.")
        except APIError as e:
            # One of the bounds above: its text is this module's own.
            self._log.error("%s", sanitize_for_log(e))
            raise
        except Exception as e:
            raise self._failed(what, e) from None
        self._log.info(
            "AWS IAM: read %d users, %d groups, %d roles and %d managed policies.",
            len(details.users),
            len(details.groups),
            len(details.roles),
            len(details.policies),
        )
        return details

    @staticmethod
    def _take(page: Mapping[str, Any], details: AuthorizationDetails) -> None:
        details.users.extend(records_of(page.get(_ENTITY_LISTS[0])))
        details.groups.extend(records_of(page.get(_ENTITY_LISTS[1])))
        details.roles.extend(records_of(page.get(_ENTITY_LISTS[2])))
        for policy in records_of(page.get(_ENTITY_LISTS[3])):
            arn = policy.get("Arn")
            if isinstance(arn, str) and arn:
                details.policies[arn] = _default_document(policy)

    def credential_report(self) -> Optional[CredentialReport]:
        """The credential report, each row by the ARN it names, the root user
        under the account's root ARN; None, with one warning, when the report is
        refused, is not ready in time or cannot be read."""
        try:
            answer = self._report_answer()
        except Exception as e:
            reason = _reason(e)
            hint = f" The identity needs {REPORT_ACTIONS}." if reason in ACCESS_DENIED else ""
            self._log.warning(
                "AWS IAM: the credential report is not reported (%s).%s", reason, hint
            )
            return None
        content = self._report_content(answer)
        if content is None:
            return None
        try:
            rows = self._rows(content)
        except csv.Error:
            self._log.warning("AWS IAM: the credential report is not readable; it is not reported.")
            return None
        if rows is None:
            return None
        generated: object = answer.get("GeneratedTime") if is_json_object(answer) else None
        return CredentialReport(rows, moment_of(generated))

    def _rows(self, content: str) -> Optional[Dict[str, Dict[str, str]]]:
        """The report's rows by the ARN each names; None, with a warning, past
        the bound or without the columns that say whose a row is. A row whose
        number of columns is not the header's has a value that was split or
        joined, so no column of it can be trusted; a user or an ARN named twice
        has two rows and neither is known to be the user's. Such rows are
        counted in one warning, without their text, and left out: the user
        they were for then says ``Not reported``."""
        lines = csv.reader(io.StringIO(content))
        empty: List[str] = []
        first = next(lines, empty)
        header = [column.strip() for column in first]
        if "user" not in header or "arn" not in header or len(set(header)) != len(header):
            self._log.warning("AWS IAM: the credential report is not readable; it is not reported.")
            return None
        rows: Dict[str, Dict[str, str]] = {}
        users: Dict[str, str] = {}
        repeated: Set[str] = set()
        refused = 0
        for count, values in enumerate(lines, 1):
            if count > MAX_RECORDS:
                self._log.warning(
                    "AWS IAM: the credential report holds more than %d users; it is not reported.",
                    MAX_RECORDS,
                )
                return None
            if not values:
                continue
            row = dict(zip(header, values, strict=False))
            arn, user = row.get("arn", ""), row.get("user", "")
            if len(values) != len(header) or not arn or not user:
                refused += 1
            elif arn in rows or arn in repeated or users.get(user, arn) != arn:
                refused += 1
                repeated.update({arn, users.get(user, arn)})
            else:
                rows[arn] = row
                users[user] = arn
        for arn in repeated:
            if rows.pop(arn, None) is not None:
                refused += 1
        if refused:
            self._log.warning(
                "AWS IAM: %d row(s) of the credential report are not a whole row of one user; "
                "the users they were for say Not reported.",
                refused,
            )
        return rows

    def _report_answer(self) -> object:
        """IAM's answer with the report, once IAM has prepared it; None when it
        is not ready after the bounded wait."""
        for attempt in range(REPORT_ATTEMPTS):
            answer: object = self._iam.generate_credential_report()
            if is_json_object(answer) and answer.get("State") == REPORT_COMPLETE:
                break
            if attempt + 1 < REPORT_ATTEMPTS:
                self._sleep(REPORT_WAIT_SECONDS)
        else:
            self._log.warning(
                "AWS IAM: the credential report was not ready after %d requests; it is "
                "not reported.",
                REPORT_ATTEMPTS,
            )
            return None
        return self._iam.get_credential_report() or {}

    def _report_content(self, report: object) -> Optional[str]:
        """The report's text; None when the report was not ready, or is not text
        of a size this reads, which is said in a warning."""
        if report is None:
            return None
        content: object = report.get("Content") if is_json_object(report) else None
        if isinstance(content, str):
            content = content.encode("utf-8")
        if not isinstance(content, bytes) or len(content) > MAX_REPORT_BYTES:
            self._log.warning("AWS IAM: the credential report is not readable; it is not reported.")
            return None
        return content.decode("utf-8", errors="replace")
