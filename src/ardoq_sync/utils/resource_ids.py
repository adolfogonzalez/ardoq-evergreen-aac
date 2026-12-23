"""The other names a cloud resource is known by.

An AWS resource is named by its ARN or by the last part of it, and a Google
Cloud resource by its asset name or by that name without its service. A
declared binding, a ServiceNow record and a finding may each use either, so
whatever matches them reads the short form from here.
"""

from typing import Tuple


def arn_tail(arn: str) -> str:
    """The resource part of an ARN, as the AWS connector's identifiers name it: after
    the last slash, or after the last colon when there is none."""
    resource = arn.split(":", 5)[-1]
    return resource.rsplit("/", 1)[-1] if "/" in resource else resource.rsplit(":", 1)[-1]


def gcp_alias_keys(full_name: object) -> Tuple[str, ...]:
    """The lower-cased name a Google Cloud resource is known by beside its asset
    name: the name without its service, as infrastructure as code writes an ID.
    ``//pubsub.googleapis.com/projects/p/topics/t`` is ``projects/p/topics/t``,
    and the bucket ``//storage.googleapis.com/b`` is ``b``, as seen live."""
    if not isinstance(full_name, str) or not full_name.startswith("//"):
        return ()
    _, _, path = full_name[2:].partition("/")
    path = path.strip().lower()
    return (path,) if path else ()
