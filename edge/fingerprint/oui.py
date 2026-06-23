from __future__ import annotations

import re
from pathlib import Path
from typing import Final

# First 3 bytes (6 hex chars) of MAC; common separators stripped.
OUI_PREFIX_LEN: Final[int] = 6
_MAC_NON_HEX: Final[re.Pattern[str]] = re.compile(r"[^0-9A-Fa-f]")


def normalize_mac_prefix(mac: str, prefix_len: int = OUI_PREFIX_LEN) -> str:
    """
    Normalize MAC to uppercase hex and return the first prefix_len characters.

    Accepts formats like 00:50:C2, 00-50-C2, 0050C2.
    """
    stripped = _MAC_NON_HEX.sub("", mac)
    return stripped[:prefix_len].upper()


def load_oui_file(path: Path) -> dict[str, str]:
    """
    Load an OUI file into a prefix -> vendor name mapping.

    Expected format: one line per entry, "PREFIX\tVendor Name" or
    "PREFIX  Vendor Name". PREFIX is 3 bytes in hex (e.g. 00-50-C2 or 0050C2).
    Returns dict keyed by normalized 6-char prefix (uppercase, no separators).
    """
    result: dict[str, str] = {}
    if not path.exists():
        return result
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(maxsplit=1)
            if len(parts) < 2:
                continue
            prefix = normalize_mac_prefix(parts[0], OUI_PREFIX_LEN)
            if len(prefix) == OUI_PREFIX_LEN:
                result[prefix] = parts[1].strip()
    return result


class OuiResolver:
    """
    Resolves vendor name from MAC address using a loaded OUI table.
    """

    def __init__(self, oui_map: dict[str, str] | None = None) -> None:
        self._map = oui_map if oui_map is not None else {}

    @classmethod
    def from_path(cls, path: Path) -> OuiResolver:
        """Build resolver from an OUI file path."""
        return cls(oui_map=load_oui_file(path))

    def lookup(self, mac: str) -> str | None:
        """Return vendor name for the given MAC, or None if unknown."""
        prefix = normalize_mac_prefix(mac)
        if len(prefix) < OUI_PREFIX_LEN:
            return None
        return self._map.get(prefix)
