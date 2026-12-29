"""Remember which bytes have passed a check that depends on nothing but them.

One decision needs the same declaration and proof in many places, and each of them
checks what it gets. Whether bytes are canonical JSON, or a complete declaration, never
changes. This says nothing about who wrote them, or whether they still hold.

Only bytes are remembered, because nobody can change them after their check. A refusal is
not remembered. It can have a reason that goes away, such as a full stack.
"""

from __future__ import annotations

import hashlib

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


__all__ = ["Passed"]
