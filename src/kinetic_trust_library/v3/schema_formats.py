"""Installed schema formats, independent of jsonschema optional extras."""
from functools import lru_cache

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library._uri import validate_absolute_uri


@lru_cache(maxsize=1024)
def _checked_uri(value):
    """Return a URI, or raise. Only a URI is remembered.

    One decision asks about the same few hundreds of times. A refusal can have another
    reason than the text, such as a full stack, so the next question gets a new answer.
    """
    return validate_absolute_uri(value,name="schema URI")


def installed_format_checker():
    from jsonschema import FormatChecker
    checker=FormatChecker()
    @checker.checks("uri")
    def absolute_uri(value):
        if type(value) is not str:
            return True  # JSON Schema applies this format only to strings.
        try:
            _checked_uri(value)
        except ValidationError:
            return False
        return True
    return checker
