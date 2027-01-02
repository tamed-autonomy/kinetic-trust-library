"""Library rule for numbers that a signed or compared record carries.

KTP-Core limitation L23 leaves open how such a number is written. Until Core
closes it, this library writes every derived number at twelve decimal places,
rounded toward restriction: standing and trust down, stress, risk and demand
up. Twelve places leave at most fifteen significant digits for a value within
0 to 100, so the decimal survives a binary64 round trip and has one JCS
spelling. This is a library choice, not an RFC requirement. Core itself keeps
exact arithmetic; only a value with no finite expansion is rounded earlier.
"""
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction

from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library.errors import ValidationError
from .canonical_json import canonical_json
from ._exact import finite_decimal


WIRE_DECIMAL_PLACES = 12
_SCALE = 10**WIRE_DECIMAL_PLACES


def wire_floor(value: Decimal | Fraction) -> Decimal:
    return finite_decimal(Fraction(Fraction(value) * _SCALE // 1, _SCALE))


def wire_ceiling(value: Decimal | Fraction) -> Decimal:
    return finite_decimal(Fraction(-(-Fraction(value) * _SCALE // 1), _SCALE))


def agrees_at_wire_precision(reported: Decimal, exact: Decimal | Fraction) -> bool:
    """Tell whether a reported number is this exact one, apart from binary rounding.

    A total that lies between two numbers of twelve places may round either way.
    """
    rounded = wire_floor(Fraction(reported) + Fraction(1, 2 * _SCALE))
    return rounded in (wire_floor(exact), wire_ceiling(exact))


def finite_or_floor(value: Fraction) -> Decimal:
    """Keep exact standing where it terminates; otherwise round it down."""
    try:
        return finite_decimal(value)
    except ValueError:
        return wire_floor(value)


def ceiling_floor(value: Fraction) -> Decimal:
    """Keep a derived ceiling exact where a declared one could be so long; otherwise round it down."""
    try:
        return as_decimal(finite_decimal(value), name="derived ceiling")
    except (ValidationError, ValueError):
        return wire_floor(value)


def finite_or_ceiling(value: Fraction) -> Decimal:
    """Keep exact stress where a factor's Decimal can hold it; otherwise round it up."""
    try:
        return as_decimal(finite_decimal(value), name="factor stress")
    except (ValidationError, ValueError):
        return wire_ceiling(value)


def wire_number(value):
    """Return the JSON number whose canonical spelling is exactly this value."""
    if value is None:
        return None
    value = Decimal(value)
    number = int(value) if value == value.to_integral_value() else float(value)
    # Compare the actual JCS spelling, not Python's float repr (which may use
    # a different shortest spelling at the integer/scientific boundary).
    try:
        spelling = canonical_json(number).decode("ascii")
    except (ValueError, OverflowError) as error:
        raise ValidationError("Core number has no supported canonical wire representation") from error
    if Decimal(spelling) != value:
        raise ValidationError("Core number requires a declared wire precision rule")
    return number


def wire_bound(value: Decimal | Fraction, *, up: bool) -> Decimal:
    """Keep a declared value exactly as authenticated whenever it can be written."""
    rounded = wire_ceiling(value) if up else wire_floor(value)
    if type(value) is Decimal:
        try:
            wire_number(value)
        except ValidationError:
            return rounded
        return value
    return rounded


@dataclass(frozen=True, slots=True)
class WireTrust:
    """Numbers one proof carries; a verifier can recompute E from base and risk."""
    base_trust: Decimal
    stress: dict[str, Decimal | None]
    risk: Decimal
    effective_trust: Decimal
    measured: bool


def project_wire_trust(base_trust, risk, *, weights) -> WireTrust:
    """Write base, stress and risk first, then derive E from the written values.

    The written risk covers the exact risk and the weighted written stress, so
    a verifier that recomputes either from the proof never finds E too high.
    """
    written = {factor.factor: wire_ceiling(factor.decision_stress) for factor in risk.factors}
    recomputed = sum((Fraction(as_decimal(weights[name], name="Risk Factor weight")) * Fraction(stress)
                      for name, stress in written.items()), Fraction(0))
    base = wire_floor(base_trust)
    total = wire_ceiling(max(Fraction(risk.decision_risk), recomputed))
    return WireTrust(
        base, {factor.factor: None if factor.value is None else written[factor.factor] for factor in risk.factors},
        total, wire_floor(Fraction(base) * (1 - Fraction(total))), risk.has_complete_measurement,
    )


__all__ = ["WIRE_DECIMAL_PLACES", "wire_floor", "wire_ceiling", "wire_bound", "wire_number"]
