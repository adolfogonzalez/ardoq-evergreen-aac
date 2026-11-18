"""GitHub Actions workflow commands (::error, ::warning) with the runner's escaping.

Message and property text can come from pull requests, manifests or provider
feeds; unescaped, a newline in it would start a second workflow command.
"""

from typing import List, Optional


def escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text: str) -> str:
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def workflow_command(
    level: str, message: str, *, title: Optional[str] = None, file: Optional[str] = None
) -> str:
    properties: List[str] = []
    if file:
        properties.append(f"file={escape_property(file)}")
    if title:
        properties.append(f"title={escape_property(title)}")
    head = f"::{level} {','.join(properties)}" if properties else f"::{level}"
    return f"{head}::{escape_data(message)}"
