"""Common v3 tier classification and action floors."""

from kinetic_trust_library._decimal import DecimalLike, as_decimal
from kinetic_trust_library.errors import ValidationError


_TIERS = ("hibernation", "observer", "analyst", "operator", "admin")
_CLASS_FLOORS = {
    "Heartbeat": "hibernation",
    "Read (public)": "observer",
    "Write (logs)": "observer",
    "Read (internal)": "analyst",
    "Read (private)": "analyst",
    "Read (sensitive)": "analyst",
    "Write (append)": "analyst",
    "Write (modify)": "operator",
    "Execute (safe)": "operator",
    "Write (sensitive)": "admin",
    "Execute (unsafe)": "admin",
    "Delete (recoverable)": "admin",
    "Delete (permanent)": "admin",
    "Admin (config)": "admin",
    "Admin (security)": "admin",
    "Admin (infra)": "admin",
}


def classify_trust_tier(effective_trust: DecimalLike) -> str:
    """Classify the current score under KTP-CONFORMANCE tier boundaries."""
    trust = as_decimal(effective_trust, name="effective trust", minimum=0, maximum=100)
    for floor, tier in ((85, "admin"), (72, "operator"), (58, "analyst"), (22, "observer")):
        if trust >= floor:
            return tier
    return "hibernation"


def tier_allows_action(tier: str, action_class: str) -> bool:
    """Check a trusted operation classification against the tier floor."""
    if tier not in _TIERS or type(action_class) is not str or action_class not in _CLASS_FLOORS:
        raise ValidationError("unknown trust tier or action class")
    return _TIERS.index(tier) >= _TIERS.index(_CLASS_FLOORS[action_class])
