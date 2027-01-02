"""One readiness test for a declared range of parameters, as docs/parameter-ranges.md says.

This is a rule of this package and no part of KTP, which leaves a matcher for anything
but exact parameters to whoever specifies and tests one.
"""

from __future__ import annotations

import hashlib
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from kinetic_trust_library.errors import ProofFormatError, ValidationError
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.trust_proof_json import _MAX_SAFE_INTEGER, _parse_jcs_object

_VERSION = "parameter-range-v1"
_PREFIX = b"kinetic-trust-library/parameter-range-v1\x00"
_LARGEST_DECLARATION = 262_144
_MOST_PARAMETERS = 64
_LONGEST_NAME = 128
_MOST_ENTRIES = 256
_LONGEST_TEXT = 65_536

# Letters, symbols and the like in Unicode 3.2 that a person cannot see or would misread.
_UNSEEN = frozenset((0xAD, 0x115F, 0x1160, 0x1885, 0x1886, 0x2800, 0x3164, 0xFFA0, 0xFFFC, 0x1D159))

_Check = Callable[[object], bool]


def _is_plain(code: int) -> bool:
    """Whether this character can be declared at all."""
    if code in (0x0A, 0x20):
        return True
    # Every supported Python has these tables, so they all give the same answer.
    kind = unicodedata.ucd_3_2_0.category(chr(code))
    return kind[0] in "LNPS" and code not in _UNSEEN


def _texts(value: object) -> Iterator[str]:
    """Every name and every text in a value."""
    if type(value) is str:
        yield value
    elif type(value) is list:
        for one in value:
            yield from _texts(one)
    elif type(value) is dict:
        for name, one in value.items():
            yield name
            yield from _texts(one)


def _written(value: object) -> bytes:
    """The one way in which JCS writes a value: 5 and 5.0 are alike, 1 and true are not."""
    return canonical_json(value)


def _whole(value: object, smallest: int, largest: int) -> int:
    if type(value) is not int or not smallest <= value <= largest:
        raise ValidationError("a limit of a parameter range is no whole number in its bounds")
    return value


def _entries(value: object) -> list:
    if type(value) is not list or not 1 <= len(value) <= _MOST_ENTRIES:
        raise ValidationError("a list in a parameter range is empty, too long or no list")
    return value


def _fixed(value: object) -> _Check:
    only = _written(value)
    return lambda found: _written(found) == only


def _choice(values: object) -> _Check:
    each = [_written(value) for value in _entries(values)]
    if len(set(each)) != len(each):
        raise ValidationError("two choices of a parameter range are alike")
    return lambda found: _written(found) in each


def _integer(minimum: object, maximum: object) -> _Check:
    first = _whole(minimum, -_MAX_SAFE_INTEGER, _MAX_SAFE_INTEGER)
    last = _whole(maximum, first, _MAX_SAFE_INTEGER)
    return lambda found: type(found) is int and first <= found <= last


def _characters(entry: object) -> str:
    if type(entry) is str and len(entry) == 1:
        first = last = ord(entry)
    elif type(entry) is str and len(entry) == 3 and entry[1] == "-" and entry[0] < entry[2]:
        first, last = ord(entry[0]), ord(entry[2])
    else:
        raise ValidationError("an entry for characters is neither one nor a first and a last")
    codes = range(first, last + 1)
    if not all(map(_is_plain, codes)):
        raise ValidationError("a parameter range has characters that a person cannot see")
    return "".join(map(chr, codes))


def _text(min_length: object, max_length: object, characters: object) -> _Check:
    longest = _whole(max_length, 0, _LONGEST_TEXT)
    shortest = _whole(min_length, 0, longest)
    allowed = frozenset("".join(map(_characters, _entries(characters))))
    return lambda found: (
        type(found) is str and shortest <= len(found) <= longest and allowed.issuperset(found)
    )


_KINDS = {
    "fixed": (_fixed, {"value"}),
    "choice": (_choice, {"values"}),
    "integer": (_integer, {"minimum", "maximum"}),
    "text": (_text, {"min_length", "max_length", "characters"}),
}


def _check_of(declared: object) -> _Check:
    kind = declared.get("kind") if type(declared) is dict else None
    if type(kind) is not str or kind not in _KINDS:
        raise ValidationError("a parameter range has an unknown kind")
    make, names = _KINDS[kind]
    limits = {name: value for name, value in declared.items() if name != "kind"}
    if set(limits) != names:
        raise ValidationError("a parameter range has missing or unknown members")
    return make(**limits)


@dataclass(frozen=True, slots=True)
class InstalledParameterRange:
    """A declared range, in its canonical bytes. It says what was tested, and permits nothing."""

    range_bytes: bytes
    _checks: dict[str, _Check] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if type(self.range_bytes) is not bytes or len(self.range_bytes) > _LARGEST_DECLARATION:
            raise ValidationError("a parameter range is not made of bytes or is too large")
        try:
            declared = _parse_jcs_object(self.range_bytes)
        except ProofFormatError as error:
            raise ValidationError("a parameter range is not canonical JSON") from error
        if set(declared) != {"version", "parameters"} or declared["version"] != _VERSION:
            raise ValidationError("a parameter range has another form or version")
        parameters = declared["parameters"]
        if type(parameters) is not dict or not 1 <= len(parameters) <= _MOST_PARAMETERS:
            raise ValidationError("a parameter range has no parameters or too many")
        if not all(1 <= len(name) <= _LONGEST_NAME for name in parameters):
            raise ValidationError("a name in a parameter range is empty or too long")
        if not all(_is_plain(ord(one)) for text in _texts(parameters) for one in text):
            raise ValidationError("a parameter range has characters that a person cannot see")
        checks = {name: _check_of(one) for name, one in parameters.items()}
        object.__setattr__(self, "_checks", checks)

    def digest(self, conformance_level: int) -> str:
        """What stands as ``parameters_digest`` in the scope of a test of this range."""
        if type(conformance_level) is not int or conformance_level not in (1, 2, 3):
            raise ValidationError("a parameter range needs a conformance level")
        name = "sha384" if conformance_level == 3 else "sha256"
        return f"{name}:{hashlib.new(name, _PREFIX + self.range_bytes).hexdigest()}"

    def covers(self, parameters: object) -> bool:
        """Whether these parameters are inside. What JSON cannot hold is outside."""
        try:
            found = _parse_jcs_object(_written(parameters))
        except (ProofFormatError, ValueError, TypeError, RecursionError):
            return False
        return set(found) == set(self._checks) and all(
            check(found[name]) for name, check in self._checks.items()
        )


__all__ = ["InstalledParameterRange"]
