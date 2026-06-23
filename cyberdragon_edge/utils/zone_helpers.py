"""Zone / exposure helpers — lightweight, replace with real zone engine later."""

# Example OT subnet; replace with configurable zone engine
_OT_PREFIXES = ("172.21.", "10.10.", "192.168.10.")


def is_external(ip: str) -> bool:
    """True if IP is not in trusted OT/internal subnet."""
    return not any(ip.startswith(p) for p in _OT_PREFIXES)


def is_ot_subnet(ip: str) -> bool:
    """True if IP is in example OT subnet."""
    return ip.startswith("172.21.")
