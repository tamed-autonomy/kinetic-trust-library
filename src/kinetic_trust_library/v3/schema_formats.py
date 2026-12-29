"""Installed schema formats, independent of jsonschema optional extras."""
from functools import lru_cache

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library._uri import _MAX_ABSOLUTE_URI_LENGTH, validate_absolute_uri


@lru_cache(maxsize=1024)
def _is_absolute_uri(value):
    """One decision asks about the same few addresses hundreds of times."""
    try:
        validate_absolute_uri(value,name="schema URI")
    except ValidationError:
        return False
    return True


def installed_format_checker():
    from jsonschema import FormatChecker
    checker=FormatChecker()
    @checker.checks("uri")
    def absolute_uri(value):
        if type(value) is not str:
            return True  # JSON Schema applies this format only to strings.
        # What is longer is none, and must not fill the memory of earlier answers.
        return len(value) <= _MAX_ABSOLUTE_URI_LENGTH and _is_absolute_uri(value)
    return checker
