"""Common v3 tier classification and action floors."""

from decimal import Decimal

from kinetic_trust_library._decimal import DecimalLike, as_decimal
from kinetic_trust_library.errors import ValidationError


# The ceiling name under which a proof carries its zone's Mass Ceiling.
ZONE_MASS_CEILING = "zone_mass"
_TIERS = ("hibernation", "observer", "analyst", "operator", "admin")
# "Read (sensitive)" covers credentials, keys and PHI. KTP-ENFORCE's capability
# matrix gives Analyst "Read (all)", but 5.1.2 and 5.1.3 bar Operator and Analyst
# from credentials. This Library follows the bar until the RFC settles it.
_CLASS_FLOORS = {
    "Heartbeat": "hibernation",
    "Read (public)": "observer",
    "Write (logs)": "observer",
    "Read (internal)": "analyst",
    "Read (private)": "analyst",
    "Read (sensitive)": "admin",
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
    """Classify the current score under KTP-CONFORMANCE tier boundaries.

    A score alone does not open Admin. Use ``software_trust_tier`` or
    ``person_trust_tier`` to decide what an actor may do.
    """
    trust = as_decimal(effective_trust, name="effective trust", minimum=0, maximum=100)
    for floor, tier in ((85, "admin"), (72, "operator"), (58, "analyst"), (22, "observer")):
        if trust >= floor:
            return tier
    return "hibernation"


def person_trust_tier(effective_trust: DecimalLike, *, risk: DecimalLike | None) -> str:
    """Return the tier a person may use: Admin also needs a measured R below 0.10.

    KTP-ENFORCE 5.1.1 also asks for "extensive" Proof of Resilience. It gives no
    number, so only the score's own resilience share stands for it here.
    """
    tier = classify_trust_tier(effective_trust)
    if tier == "admin" and (risk is None or as_decimal(risk, name="risk", minimum=0, maximum=1) >= Decimal("0.10")):
        return "operator"
    return tier


def software_trust_tier(
    effective_trust: DecimalLike, *, risk: DecimalLike | None, generation: int, zone_ceiling: DecimalLike | None,
) -> str:
    """Return the tier a software agent may use.

    Admin also needs generation 7 and a zone Mass Ceiling of at least 95. An
    unknown ceiling is not a sufficient one. A score that reaches Admin without
    these conditions leaves the agent in Operator.
    """
    if type(generation) is not int or generation < 0:
        raise ValidationError("generation must be a non-negative integer")
    tier = person_trust_tier(effective_trust, risk=risk)
    if tier == "admin" and (generation < 7 or zone_ceiling is None
                            or as_decimal(zone_ceiling, name="zone Mass Ceiling", minimum=0, maximum=100) < 95):
        return "operator"
    return tier


def tier_allows_action(tier: str, action_class: str) -> bool:
    """Check a trusted operation classification against the tier floor."""
    if tier not in _TIERS or type(action_class) is not str or action_class not in _CLASS_FLOORS:
        raise ValidationError("unknown trust tier or action class")
    return _TIERS.index(tier) >= _TIERS.index(_CLASS_FLOORS[action_class])
