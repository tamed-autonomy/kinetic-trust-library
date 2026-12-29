"""Canonical JSON (JCS, RFC 8785), as the rfc8785 package writes it, but sooner.

Every source, digest and signature needs this form many times for one decision. The
writer of the standard library is far faster, and gives the same bytes for the values
that evidence usually has. Everything else goes to the rfc8785 package.
"""

from __future__ import annotations

import json
import math

_MAX_SAFE_INTEGER = 2**53 - 1
_WRITE = json.JSONEncoder(
    ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
).encode


def _is_usual(value: object) -> bool:
    """Say whether both writers give the same bytes for this value."""
    kind = type(value)
    if kind is str or kind is bool or value is None:
        return True
    if kind is int:
        return -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER
    if kind is float:
        # Python writes 1.0 where JavaScript writes 1, and uses an exponent sooner. That
        # leaves the numbers with a fraction, unless they are small. No large one has any.
        return 1e-4 <= abs(value) < math.inf and not value.is_integer()
    if kind is dict:
        # Python orders names by code point, and JCS by UTF-16. In ASCII it is the same.
        return all(
            type(name) is str and name.isascii() and _is_usual(member)
            for name, member in value.items()
        )
    return kind is list and all(map(_is_usual, value))


def canonical_json(value: object) -> bytes:
    """Return the one form of a JSON value that is hashed and signed.

    A value without such a form raises what ``rfc8785.dumps`` raises.
    """
    # Also for usual values, so that a missing package is noticed at once.
    import rfc8785

    if _is_usual(value):
        try:
            return _WRITE(value).encode("utf-8")
        except UnicodeEncodeError:
            # Half of a surrogate pair. The other writer says so in its own way.
            pass
    return rfc8785.dumps(value)


__all__ = ["canonical_json"]
