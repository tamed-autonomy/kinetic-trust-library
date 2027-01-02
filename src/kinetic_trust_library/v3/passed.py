"""Remember which bytes have passed a check that depends on nothing but them, and what
was calculated from nothing but them.

One decision needs the same declaration and proof in many places, and each of them
checks what it gets. Whether bytes are canonical JSON, or a complete declaration, never
changes, and neither does the score of the history in them. This says nothing about who
wrote them, or whether they still hold.

It is remembered for exact bytes only, because nobody can change them later. A refusal
or an error is not remembered. It can have a reason that goes away, such as a full stack.

What rests on current evidence is another matter. ``once_a_decision`` keeps it until the
decision ends, and never for another one.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TypeVar

from .canonical_json import exact_json

_Result = TypeVar("_Result")

# When there are more, all are forgotten and checked again.
_MOST = 1024
# The longest request has so many bytes. Of what is longer, nothing is written here.
_LONGEST = 65_536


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


def _is_short(value: object) -> bool:
    """Say whether all texts and members of a value together are not too many."""
    room, left = _LONGEST, [value]
    while left:
        each = left.pop()
        if type(each) is str:
            room -= len(each)
        elif type(each) is list or type(each) is dict:
            room -= len(each)
            if room >= 0:
                left.extend(each)
                if type(each) is dict:
                    left.extend(each.values())
        if room < 0:
            return False
    return True


class Fitting:
    """Which values fit one schema. Only the first look at a value takes long.

    To write one takes several times its size. So a long value is only checked, because
    the schema can refuse it for its length.
    """

    __slots__ = ("_validator", "_passed")

    def __init__(self, validator: Callable[[], object]):
        self._validator, self._passed = validator, Passed()

    def __call__(self, value: object) -> bool:
        raw = exact_json(value) if _is_short(value) else None
        if raw is None:
            return self._validator().is_valid(value)
        if raw in self._passed:
            return True
        # Somebody can change the value after it was written, but not its bytes.
        if not self._validator().is_valid(json.loads(raw)):
            return False
        self._passed.add(raw)
        return True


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


class _Decision:
    """What one decision has calculated. None when it has ended."""

    __slots__ = ("results", "thread")

    def __init__(self):
        self.thread = threading.get_ident()
        self.results: dict[tuple, tuple[object, object]] | None = {}


_DECISION: ContextVar[_Decision | None] = ContextVar("the decision", default=None)


@contextmanager
def one_decision() -> Iterator[None]:
    """Let ``once_a_decision`` remember until the end of this. It can decorate a function.

    Another thread remembers nothing, also if it has a copy of the context. A decision
    within this one has its own memory.
    """
    decision = _Decision()
    token = _DECISION.set(decision)
    try:
        yield
    finally:
        _DECISION.reset(token)
        # A task that began meanwhile can still hold the decision.
        decision.results = None


def once_a_decision(
    calculate: Callable[[], _Result], *name: str | int | bytes, about: object
) -> _Result:
    """Return what ``calculate`` gives, and the same again until the decision ends.

    ``name`` has to hold all that goes into it, and ``about`` is the installed object
    that takes part. Only the very same one counts, whatever it says it is equal to.
    """
    decision = _DECISION.get()
    if decision is None or decision.thread != threading.get_ident():
        return calculate()
    results = decision.results
    if results is None:
        return calculate()
    name = (*name, id(about))
    if name not in results:
        # It is kept with the result, so that no other object gets its id meanwhile.
        results[name] = about, calculate()
    return results[name][1]


__all__ = ["Calculated", "Fitting", "Passed", "once_a_decision", "one_decision"]
