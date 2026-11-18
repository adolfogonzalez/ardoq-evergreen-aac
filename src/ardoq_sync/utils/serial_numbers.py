"""A hardware serial number as a key two systems may share (ADR 0032).

Firmware that was never given a serial number reports a placeholder, and a
virtual machine reports one its hypervisor made up. Neither names one machine,
so neither is a key. The canonical model applies the same rule in SQL
(``ardoq_sync.canonical.identity_keys``), from the constants here.
"""

from typing import Optional, Tuple

MIN_SERIAL_LENGTH = 4
# Lower-cased values that are no serial number.
PLACEHOLDER_SERIALS: Tuple[str, ...] = (
    "none",
    "n/a",
    "na",
    "unknown",
    "default string",
    "to be filled by o.e.m.",
    "system serial number",
    "not specified",
    "not applicable",
    "not available",
    "chassis serial number",
    "0123456789",
    "123456789",
    "0",
    "00000000",
)
# A serial number that starts so was made up by a hypervisor.
PLACEHOLDER_SERIAL_PREFIXES: Tuple[str, ...] = ("vmware-",)


def serial_key(value: object) -> Optional[str]:
    """``value`` with the spaces around it taken off, lower-cased, when it is a
    serial number that names one machine, else None."""
    if not isinstance(value, str):
        return None
    # Spaces only, as SQL trim does: both sides must make the same key.
    serial = value.strip(" ").lower()
    if len(serial) < MIN_SERIAL_LENGTH or serial in PLACEHOLDER_SERIALS:
        return None
    if serial.startswith(PLACEHOLDER_SERIAL_PREFIXES):
        return None
    return serial
