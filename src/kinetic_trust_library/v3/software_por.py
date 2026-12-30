"""Deterministic scoring of authenticated software resilience history."""

from dataclasses import dataclass
from decimal import Decimal, localcontext
from fractions import Fraction

from kinetic_trust_library._decimal import KTP_CONTEXT, DecimalLike, as_decimal
from kinetic_trust_library.errors import ValidationError

from ._exact import finite_decimal
from .wire_precision import wire_floor, wire_number


_LARGEST = 2**53 - 1
_NAMES = ("acts", "score", "maximum_friction")


@dataclass(frozen=True, slots=True)
class SoftwareResilience:
    score: Decimal
    contribution: Decimal
    maximum_friction: Decimal


def _resilience(score: Decimal, maximum_friction: Decimal) -> SoftwareResilience:
    with localcontext(KTP_CONTEXT):
        contribution = min(Decimal(70), 10 * (1 + score).log10())
    return SoftwareResilience(score, contribution, maximum_friction)


@dataclass(frozen=True, slots=True)
class SoftwareResilienceTotal:
    """What some acts add up to, so that later ones can be added without these.

    A list of acts shows by itself that none is in it twice. For a total, whoever keeps
    it answers for that, and for which acts are in it.
    """
    acts: int = 0
    score: Decimal = Decimal(0)
    maximum_friction: Decimal = Decimal(0)

    def __post_init__(self):
        if type(self.acts) is not int or not 0 <= self.acts <= _LARGEST:
            raise ValidationError("the number of acts in a total must be a nonnegative safe integer")
        if type(self.score) is not Decimal or type(self.maximum_friction) is not Decimal:
            raise ValidationError("a resilience total consists of exact decimals")
        as_decimal(self.maximum_friction, name="maximum friction", minimum=0, maximum=1)
        score = as_decimal(self.score, name="resilience score", minimum=0)
        if self.score.is_signed() or self.maximum_friction.is_signed():
            raise ValidationError("a resilience total has no negative zero")
        # Whoever reads its record takes no longer text than this.
        as_decimal(_text(score), name="resilience score")
        # Each act adds at most the weight of the worst friction there was.
        _, weight = friction_category(self.maximum_friction)
        if (score == 0) != (self.maximum_friction == 0) or score > weight * self.acts:
            raise ValidationError("no acts have this resilience total")

    def resilience(self) -> SoftwareResilience:
        return _resilience(self.score, self.maximum_friction)

    def continues(self, earlier: "SoftwareResilienceTotal") -> bool:
        """Tell whether some acts can have made this total of an earlier one."""
        if self.acts < earlier.acts or self.maximum_friction < earlier.maximum_friction:
            return False
        earned = Fraction(self.score) - Fraction(earlier.score)
        if self.maximum_friction > earlier.maximum_friction and earned <= 0:
            return False
        _, weight = friction_category(self.maximum_friction)
        return 0 <= earned <= weight * (self.acts - earlier.acts)

    def plus(self, other: "SoftwareResilienceTotal") -> "SoftwareResilienceTotal":
        """Return the total of the acts in both. None may be in each of them."""
        if type(other) is not SoftwareResilienceTotal:
            raise ValidationError("only another resilience total can be added to one")
        return SoftwareResilienceTotal(
            self.acts + other.acts, finite_decimal(Fraction(self.score) + Fraction(other.score)),
            max(self.maximum_friction, other.maximum_friction))

    def record(self) -> dict[str, object]:
        """Return the one written form. The numbers are texts, because they are exact."""
        return {"acts": self.acts, "score": _text(self.score), "maximum_friction": _text(self.maximum_friction)}

    @classmethod
    def read(cls, body: object) -> "SoftwareResilienceTotal":
        if type(body) is not dict or set(body) != set(_NAMES):
            raise ValidationError("a resilience total has exactly: " + ", ".join(_NAMES))
        numbers = (as_decimal(body[name], name=name) for name in ("score", "maximum_friction"))
        total = cls(body["acts"], *numbers)
        if total.record() != body:
            raise ValidationError("a resilience total is written in one form only")
        return total


def _text(number: Decimal) -> str:
    text = format(number, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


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


def _add(history: list[dict[str, object]], score: Fraction, maximum: Decimal) -> tuple[Fraction, Decimal]:
    """Add what each act earned to a score, and return it with the worst friction."""
    if type(history) is not list:
        raise ValidationError("software resilience history must be a list")
    seen = set()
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
    return score, maximum


def score_software_resilience(history: list[dict[str, object]]) -> SoftwareResilience:
    """Score the complete applicable history selected by the authenticated source."""
    score, maximum = _add(history, Fraction(0), Decimal(0))
    return _resilience(finite_decimal(score), maximum)


def add_software_resilience(total: SoftwareResilienceTotal, acts: list[dict[str, object]]) -> SoftwareResilienceTotal:
    """Continue a total with acts that are not in it yet.

    It then says exactly what ``score_software_resilience`` says about all of them.
    """
    if type(total) is not SoftwareResilienceTotal:
        raise ValidationError("a resilience history continues from its total")
    score, maximum = _add(acts, Fraction(total.score), total.maximum_friction)
    return SoftwareResilienceTotal(total.acts + len(acts), finite_decimal(score), maximum)


def software_resilience_act(identifier: str, *, friction: DecimalLike, action_risk: DecimalLike) -> dict[str, object] | None:
    """Return the attestation of an act that succeeded, or None if it earned none.

    ``action_risk`` counts from 0 to 100, as in a decision. Here it counts to 1.
    """
    if type(identifier) is not str or not identifier:
        raise ValidationError("an attestation needs its own ID")
    risk = attested_risk(action_risk)
    exact = as_decimal(friction, name="friction", minimum=0, maximum=1)
    category, weight = friction_category(exact)
    if not weight:
        return None
    return {"attestation_id": identifier, "friction": wire_number(exact), "friction_category": category,
            "action_risk": risk, "outcome": "success"}


def attested_risk(action_risk: DecimalLike) -> int | float:
    """Return the risk of an act as an attestation counts it, and never a higher one."""
    return wire_number(wire_floor(Fraction(as_decimal(action_risk, name="action risk", minimum=0, maximum=100)) / 100))
