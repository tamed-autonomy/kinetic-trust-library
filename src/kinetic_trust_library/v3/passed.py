"""Remember what has passed a check that depends on nothing but the value.

One decision needs the same declaration, operation and proof in dozens of places, and
each place checks what it gets. The first check settles whether bytes are canonical, or
fit a schema. This says nothing about who wrote them, or whether they still hold.

A refusal is not remembered. It can have a reason that passes, such as a full stack.
"""

from __future__ import annotations

import hashlib

from .canonical_json import usual_json


class Passed:
    """The digests of the last few values that passed one check."""

    __slots__ = ("_digests", "_size")

    def __init__(self, size: int = 1024):
        self._size = size
        self._digests: dict[bytes, None] = {}

    def __contains__(self, raw: bytes) -> bool:
        return hashlib.sha256(raw).digest() in self._digests

    def add(self, raw: bytes) -> None:
        if len(self._digests) >= self._size:
            self._digests.clear()
        self._digests[hashlib.sha256(raw).digest()] = None


class RememberingValidator:
    """A JSON Schema validator that does not check again what has passed.

    It must not look at anything but its schema and the value.
    """

    __slots__ = ("_passed", "_validator")

    def __init__(self, validator):
        self._validator = validator
        self._passed = Passed()

    @property
    def schema(self):
        return self._validator.schema

    def is_valid(self, value: object) -> bool:
        return next(self.iter_errors(value), None) is None

    def iter_errors(self, value: object):
        # Only the bytes of a usual value say everything about it.
        raw = usual_json(value)
        if raw is not None and raw in self._passed:
            return
        passed = True
        for error in self._validator.iter_errors(value):
            passed = False
            yield error
        if passed and raw is not None:
            self._passed.add(raw)


__all__ = ["Passed", "RememberingValidator"]
