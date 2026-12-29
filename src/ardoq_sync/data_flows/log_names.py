"""The names of the flow logs an operator gives in a setting (ADR 0087).

Each form is the whole of what may reach a request, so a text that does not
match it is refused when the settings are read. Oracle Cloud takes the name of a
log inside the text of a search, and an OCID holds no character that could end
the quoted name.
"""

import re
from typing import NamedTuple, Optional

PROJECT_ID = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
DATASET_NAME = re.compile(r"[A-Za-z0-9_]{1,1024}")


def _ocid(kinds: str) -> str:
    return rf"ocid1\.(?:{kinds})(?:\.[a-z0-9_-]{{0,64}}){{1,4}}"


OCI_LOG_NAME = re.compile(
    rf"({_ocid('compartment|tenancy')})/({_ocid('loggroup')})/({_ocid('log')})"
)


class Dataset(NamedTuple):
    """The BigQuery dataset linked to a log bucket, and the project it is in."""

    project: str
    name: str


class OciLog(NamedTuple):
    """A log of Oracle Cloud Logging, in its log group and compartment."""

    compartment: str
    group: str
    log: str


def dataset_named(text: str) -> Optional[Dataset]:
    """``project.dataset``, or None."""
    project, _, name = text.partition(".")
    named = PROJECT_ID.fullmatch(project) and DATASET_NAME.fullmatch(name)
    return Dataset(project, name) if named else None


def oci_log_named(text: str) -> Optional[OciLog]:
    """``compartment/log group/log``, an OCID each, or None."""
    named = OCI_LOG_NAME.fullmatch(text)
    return OciLog(named.group(1), named.group(2), named.group(3)) if named else None
