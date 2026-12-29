"""Exact decimal conversion at public scalar boundaries."""

from decimal import Context, Decimal, InvalidOperation, localcontext
from typing import TypeAlias

from .errors import ConfigurationError, ValidationError

DecimalLike: TypeAlias = int | float | str | Decimal
KTP_CONTEXT = Context(prec=34)
MAX_DECIMAL_SIGNIFICANT_DIGITS = 34
MIN_DECIMAL_ADJUSTED_EXPONENT = -6143
MAX_DECIMAL_ADJUSTED_EXPONENT = 6144
MAX_DECIMAL_TEXT_LENGTH = 128
_MAX_INTEGER_MAGNITUDE = 10**MAX_DECIMAL_SIGNIFICANT_DIGITS


def _limit(value: DecimalLike | None, name: str) -> Decimal | None:
    """Convert a limit. It is nearly always 0 or 1, for hundreds of numbers in a row."""
    if value is None:
        return None
    if type(value) is int and 0 <= value <= 100:
        return Decimal(value)
    return as_decimal(value, name=name)


def as_decimal(
    value: DecimalLike,
    *,
    name: str,
    minimum: DecimalLike | None = None,
    maximum: DecimalLike | None = None,
) -> Decimal:
    """Convert a finite scalar to Decimal and enforce optional inclusive bounds."""
    minimum_value = _limit(minimum, f"{name} minimum")
    maximum_value = _limit(maximum, f"{name} maximum")
    if (
        minimum_value is not None
        and maximum_value is not None
        and minimum_value > maximum_value
    ):
        raise ConfigurationError(f"{name} minimum exceeds maximum")
    if isinstance(value, bool):
        raise ValidationError(f"{name} must be numeric, not bool")
    # Decimal also accepts structured (sign, digits, exponent) sequences.
    # Only scalar DecimalLike inputs belong at this boundary.
    if not isinstance(value, (int, float, str, Decimal)):
        raise ValidationError(f"{name} must be a decimal scalar")
    if isinstance(value, str) and len(value) > MAX_DECIMAL_TEXT_LENGTH:
        raise ValidationError(f"{name} decimal text is too long")
    if isinstance(value, int) and abs(value) >= _MAX_INTEGER_MAGNITUDE:
        raise ValidationError(f"{name} exceeds decimal precision")
    try:
        source = repr(value) if isinstance(value, float) else value
        with localcontext(KTP_CONTEXT):
            result = Decimal(source)
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise ValidationError(f"{name} is not a decimal") from exc
    if not result.is_finite():
        raise ValidationError(f"{name} must be finite")
    if len(result.as_tuple().digits) > MAX_DECIMAL_SIGNIFICANT_DIGITS:
        raise ValidationError(f"{name} exceeds decimal precision")
    adjusted = result.adjusted()
    if (
        adjusted < MIN_DECIMAL_ADJUSTED_EXPONENT
        or adjusted > MAX_DECIMAL_ADJUSTED_EXPONENT
    ):
        raise ValidationError(f"{name} exceeds decimal exponent range")
    if minimum_value is not None and result < minimum_value:
        raise ValidationError(f"{name} is below its minimum")
    if maximum_value is not None and result > maximum_value:
        raise ValidationError(f"{name} is above its maximum")
    return result
