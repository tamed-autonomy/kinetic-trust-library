"""Exact, non-authorizing capacity projection for the native v3 Core path.

Inputs on the installed path come from authenticated standing and classified
demand. This arithmetic module deliberately makes no permission decision.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from ._exact import finite_decimal

from kinetic_trust_library._decimal import DecimalLike, as_decimal
from kinetic_trust_library.errors import ValidationError

from .core import NativeCorePreflight
from .trust_tier import classify_trust_tier, tier_allows_action
from .wire_precision import wire_floor
from .base_trust import NativeBaseTrust
from .imported_standing import BoundedStanding,BOUNDED_STANDING_TYPES




@dataclass(frozen=True, slots=True, init=False)
class NativeCapacityProjection:
    base_trust: Decimal
    demand: Decimal
    measured_effective_trust: Decimal | None
    decision_effective_trust: Decimal
    relation: str

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise TypeError("NativeCapacityProjection values are derived by project_native_capacity()")

    @property
    def capacity_known(self) -> bool:
        return self.measured_effective_trust is not None


    @property
    def measured_tier(self) -> str | None:
        if self.measured_effective_trust is None:
            return None
        # Derived trust may carry more digits than a source number may. Tier
        # floors are whole numbers, so rounding down cannot cross one.
        return classify_trust_tier(wire_floor(self.measured_effective_trust))

    def passes_tier_check(self, action_class: str) -> bool:
        """Check the classified software action against the measured tier."""
        tier = self.measured_tier
        return tier is not None and tier_allows_action(tier, action_class)


def project_native_capacity(
    preflight: NativeCorePreflight,
    *,
    standing: BoundedStanding,
    demand: DecimalLike,
) -> NativeCapacityProjection | None:
    """Project exact E and A/E relation after clear Soul; never authorize.

    A missing factor retains unknown measured E. Its separate restrictive risk
    reading yields a conservative decision E without inventing a measurement.
    The refreshed five-factor proposal confirms exact decimal R/E without
    intermediate rounding. Wire serialization is a separate boundary.
    """
    if type(preflight) is not NativeCorePreflight:
        raise ValidationError("native Core preflight is required")
    if preflight.risk is None:
        return None
    if type(standing) not in BOUNDED_STANDING_TYPES:
        raise ValidationError("native derived base trust is required")
    base = standing.base_trust
    action_demand = as_decimal(demand, name="autonomy demand", minimum=0, maximum=100)
    risk = preflight.risk
    decision_e = finite_decimal(Fraction(base) * (1 - Fraction(risk.decision_risk)))
    measured_e = (None if risk.measured_risk is None else
                  finite_decimal(Fraction(base) * (1 - Fraction(risk.measured_risk))))
    relation = (
        "below" if action_demand < decision_e
        else "at" if action_demand == decision_e
        else "above"
    )
    result = object.__new__(NativeCapacityProjection)
    for name, value in (
        ("base_trust", base),
        ("demand", action_demand),
        ("measured_effective_trust", measured_e),
        ("decision_effective_trust", decision_e),
        ("relation", relation),
    ):
        object.__setattr__(result, name, value)
    return result


__all__ = ["NativeCapacityProjection", "project_native_capacity"]
