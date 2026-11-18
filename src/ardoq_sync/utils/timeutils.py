from datetime import datetime, timezone
from typing import Any, Optional


def utc_now() -> datetime:
    """Timezone-aware current time. All persisted timestamps use this."""
    return datetime.now(timezone.utc)


def parse_iso_utc(value: Any) -> Optional[datetime]:
    """
    Parses an ISO-8601 timestamp into an aware UTC datetime, or returns None.

    Timestamps persisted by earlier versions of the sync are naive; they are
    interpreted as UTC so comparisons against ``utc_now()`` stay valid.
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
    else:
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)
