"""Context-independent conversion of terminating rational arithmetic."""
from decimal import Decimal
from fractions import Fraction


def finite_decimal(value: Fraction) -> Decimal:
    """Construct the exact Decimal without a rounded division or string limit."""
    numerator, denominator = value.numerator, value.denominator
    twos = (denominator & -denominator).bit_length() - 1
    denominator >>= twos
    fives = 0
    while denominator % 5 == 0:
        denominator //= 5
        fives += 1
    if denominator != 1:
        raise ValueError("rational has no finite decimal expansion")
    scale = max(twos, fives)
    coefficient = abs(numerator) * 2 ** (scale - twos) * 5 ** (scale - fives)
    # Decimal(int) uses str(int) on some Python builds, which rejects integers
    # above the interpreter's digit limit. Extract bounded base-10 chunks.
    if coefficient == 0:
        digits = (0,)
    else:
        chunks = []
        while coefficient:
            coefficient, chunk = divmod(coefficient, 10**9)
            chunks.append(chunk)
        rendered = list(str(chunks.pop()))
        for chunk in reversed(chunks):
            rendered.extend(f"{chunk:09d}")
        digits = tuple(int(digit) for digit in rendered)
    return Decimal((int(numerator < 0), digits, -scale))
