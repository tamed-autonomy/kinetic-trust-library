"""Provisional person tier and operational-capacity checks from RFC PR #165.

This is a pure projection of two checks, not execution permission. Eligibility,
Soul, proof, request binding and enforcement remain separate prerequisites.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal

from kinetic_trust_library._decimal import DecimalLike, as_decimal
from kinetic_trust_library.errors import ValidationError


from .person_standing import ACT_KINDS
from .trust_tier import person_trust_tier, tier_allows_action


@dataclass(frozen=True, slots=True)
class PersonActionChecks:
    """What was checked. A value is None where nothing was measured for this act."""

    tier: str | None
    tier_checked: bool
    capacity_checked: bool
    capacity_e: Decimal | None
    capacity_passed: bool | None
    silent_veto: bool
    veto_reason: str | None


def assess_person_tier_and_capacity(
    *,
    effective_trust: DecimalLike | None,
    operational_e: DecimalLike | None,
    action_risk: DecimalLike | None,
    action_class: str | None = None,
    ledger_act: str | None = None,
    zone_risk: DecimalLike | None = None,
) -> PersonActionChecks:
    """Check the two person-specific boundaries using authenticated inputs.

    KTP-CORE 5.1.1: standing is never a prerequisite for explanation, correction
    or review, so neither check applies to a contested decision. Its measurements
    may be None. They are not read, and the result reports none.

    Exactly one of an executed action class and a signed ledger act is needed.
    The caller must authenticate the adapter's E and classify the actual act.
    ``zone_risk`` is the measured R; without it no Admin action passes.
    """
    if (action_class is None) == (ledger_act is None):
        raise ValidationError("person check requires one action class or ledger act")
    if ledger_act is not None and ledger_act not in ACT_KINDS:
        raise ValidationError("unknown person ledger act")
    if ledger_act == "decision_contested":
        return PersonActionChecks(None, False, False, None, None, False, None)
    operational = as_decimal(operational_e, name="person operational E", minimum=0, maximum=100)
    risk = as_decimal(action_risk, name="person action risk", minimum=0, maximum=100)
    tier = person_trust_tier(effective_trust, risk=zone_risk)
    tier_checked = action_class is not None
    tier_passed = not tier_checked or tier_allows_action(tier, action_class)
    # KTP-CORE 6.7: capacity comes before the tier, and no trust left is a veto
    # even for an act without risk.
    capacity_passed = 0 < operational and risk <= operational
    reason = "TRUST_INSUFFICIENT" if not capacity_passed else "TIER_RESTRICTION" if not tier_passed else None
    return PersonActionChecks(tier, tier_checked, True, operational, capacity_passed, reason is not None, reason)


__all__ = ["PersonActionChecks", "assess_person_tier_and_capacity"]
