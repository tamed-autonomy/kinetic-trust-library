"""Deterministic scoring of authenticated software resilience history."""

from dataclasses import dataclass
from decimal import Decimal, localcontext
from fractions import Fraction

from kinetic_trust_library._decimal import KTP_CONTEXT, as_decimal
from kinetic_trust_library.errors import ValidationError

from ._exact import finite_decimal


@dataclass(frozen=True, slots=True)
class SoftwareResilience:
    score: Decimal
    contribution: Decimal
    maximum_friction: Decimal


def friction_category(friction: Decimal) -> tuple[str, int]:
    """Return the category of an R in [0, 1] and its weight in the Resilience Score."""
    if friction <= Decimal("0.3"):
        return "CALM", 0
    if friction < Decimal("0.5"):
        return "ELEVATED", 1
    if friction < Decimal("0.7"):
        return "HIGH", 2
    if friction < Decimal("0.9"):
        return "SEVERE", 5
    return "CRISIS", 10


def score_software_resilience(history: list[dict[str, object]]) -> SoftwareResilience:
    """Score the complete applicable history selected by the authenticated source."""
    if type(history) is not list:
        raise ValidationError("software resilience history must be a list")
    seen = set()
    score = Fraction(0)
    maximum = Decimal(0)
    for act in history:
        if type(act) is not dict or set(act) != {
            "attestation_id", "friction", "friction_category", "action_risk", "outcome"
        }:
            raise ValidationError("software resilience attestation has invalid fields")
        identifier = act["attestation_id"]
        if type(identifier) is not str or not identifier or identifier in seen:
            raise ValidationError("software resilience history has an invalid or duplicate attestation ID")
        seen.add(identifier)
        friction = as_decimal(act["friction"], name="friction", minimum=0, maximum=1)
        risk = as_decimal(act["action_risk"], name="action risk", minimum=0, maximum=1)
        category, weight = friction_category(friction)
        outcome = act["outcome"]
        if act["friction_category"] != category or outcome not in ("success", "graceful_degrade"):
            raise ValidationError("software resilience attestation has inconsistent category or outcome")
        if outcome == "graceful_degrade" and friction < Decimal("0.5"):
            raise ValidationError("graceful degradation requires high or greater friction")
        # An act without risk scores nothing, so it is no exposure to adversity either.
        if weight and risk:
            maximum = max(maximum, friction)
            score += weight * Fraction(risk)
    exact_score = finite_decimal(score)
    with localcontext(KTP_CONTEXT):
        contribution = min(Decimal(70), 10 * (1 + exact_score).log10())
    return SoftwareResilience(exact_score, contribution, maximum)
