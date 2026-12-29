"""Remember which bytes have passed a check that depends on nothing but them, and what
was calculated from nothing but them.

One decision needs the same declaration and proof in many places, and each of them
checks what it gets. Whether bytes are canonical JSON, or a complete declaration, never
changes, and neither does the score of the history in them. This says nothing about who
wrote them, or whether they still hold.

It is remembered for exact bytes only, because nobody can change them later. A refusal
or an error is not remembered. It can have a reason that goes away, such as a full stack.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import TypeVar

_Result = TypeVar("_Result")

# When there are more, all are forgotten and checked again.
_MOST = 1024


class Passed:
    """The digests of bytes that passed one check. Add them only after all of it."""

    __slots__ = ("_digests",)

    def __init__(self):
        self._digests: dict[bytes, None] = {}

    def __contains__(self, raw: object) -> bool:
        # A subclass could give each caller something else.
        return type(raw) is bytes and hashlib.sha256(raw).digest() in self._digests

    def add(self, raw: object) -> None:
        if type(raw) is bytes:
            if len(self._digests) >= _MOST:
                self._digests.clear()
            self._digests[hashlib.sha256(raw).digest()] = None


class Calculated:
    """What was calculated from bytes. It must be something that nobody can change."""

    __slots__ = ("_results",)

    def __init__(self):
        self._results: dict[bytes, object] = {}

    def of(self, raw: object, calculate: Callable[[], _Result]) -> _Result:
        """Return what ``calculate`` makes of these bytes, and nothing else."""
        if type(raw) is not bytes:
            return calculate()
        name = hashlib.sha256(raw).digest()
        try:
            return self._results[name]
        except KeyError:
            pass
        result = calculate()
        if len(self._results) >= _MOST:
            self._results.clear()
        self._results[name] = result
        return result


__all__ = ["Calculated", "Passed"]
