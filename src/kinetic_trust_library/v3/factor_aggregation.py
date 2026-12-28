"""Exact totals for the aggregation methods that the RFC names.

KTP-CORE 5.2 calls each Risk Factor "a named aggregation over a declared subset
of Context Signals". The deployment schema leaves the method name open and gives
weighted_average, max and min as examples. This Library calculates those three
and refuses any other, because a method nobody can calculate cannot be checked.
"""
from fractions import Fraction

from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library.errors import ValidationError


def factor_weights(aggregation: dict, count: int) -> list[Fraction]:
    """Return one positive weight for each signal, in declared order."""
    method, parameters = aggregation.get("method"), aggregation.get("parameters", {})
    if method not in ("weighted_average", "max", "min"):
        raise ValidationError("factor aggregation method is not one this Library can calculate")
    if type(parameters) is not dict or set(parameters) - ({"weights"} if method == "weighted_average" else set()):
        raise ValidationError("factor aggregation has parameters its method does not define")
    # KTP-SENSORS 2.2: an omitted weight is 1.0.
    weights = parameters.get("weights", [1] * count)
    if type(weights) is not list or len(weights) != count:
        raise ValidationError("factor aggregation requires one weight for each signal")
    weights = [Fraction(as_decimal(weight, name="factor aggregation weight", minimum=0)) for weight in weights]
    if 0 in weights:
        raise ValidationError("factor aggregation weights must be positive")
    return weights


def validate_factor_aggregation(aggregation: dict, signal_count: int) -> None:
    """Refuse a declaration that has no defined total."""
    factor_weights(aggregation, signal_count)


def aggregate_factor(aggregation: dict, values: tuple) -> Fraction:
    """Return the exact total of the complete signal values, in declared order."""
    weights = factor_weights(aggregation, len(values))
    readings = [Fraction(as_decimal(value, name="signal", minimum=0, maximum=1)) for value in values]
    if aggregation["method"] != "weighted_average":
        return max(readings) if aggregation["method"] == "max" else min(readings)
    return sum((w * r for w, r in zip(weights, readings)), Fraction(0)) / sum(weights)


__all__ = ["aggregate_factor", "factor_weights", "validate_factor_aggregation"]
