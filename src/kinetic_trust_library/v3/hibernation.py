"""When an agent enters and leaves Hibernation (KTP-ENFORCE, Hibernation).

A score below 22 enters it. Leaving it takes 24 or more, sustained for at least
60 seconds, without a Soul veto. One score cannot show that, so the product
keeps one small state per agent and zone, and advances it at every reading.
"""
from dataclasses import dataclass

from kinetic_trust_library._decimal import DecimalLike, as_decimal
from kinetic_trust_library.errors import ValidationError
from .root_lifecycle import _time

EXIT_TRUST = 24
EXIT_SECONDS = 60
# The RFC does not say what "sustained" means between two readings. A Trust Proof
# lives at most 10 seconds, so this package lets a reading speak for no longer.
MAXIMUM_READING_GAP = 10


@dataclass(frozen=True, slots=True)
class HibernationState:
    """What the last reading left behind.

    An agent that was never below 22 starts as ``(False, None, <its first moment>)``.
    ``recovering_since`` is the first of the unbroken readings that count
    towards leaving Hibernation.
    """

    hibernating: bool
    recovering_since: int | None
    read_at: int

    def __post_init__(self):
        since = self.recovering_since
        if (type(self.hibernating) is not bool or not _time(self.read_at)
                or since is not None and (not self.hibernating or not _time(since) or since > self.read_at)):
            raise ValidationError("invalid hibernation state")


@dataclass(frozen=True, slots=True)
class AuthenticatedHibernationState:
    """The stored state of one agent in one zone, from an installed trusted source.

    The source vouches that no reading since ``previous`` was below 22.
    """

    actor: str
    zone: str
    checked_at: int
    previous: HibernationState


def advance_hibernation(
    previous: HibernationState, *, effective_trust: DecimalLike | None, soul_clear: bool, now: int,
) -> HibernationState:
    """Return the state after one reading.

    ``effective_trust`` is None when it could not be measured. Such a reading, or
    one with a Soul gate that is not clear, never counts towards recovery.
    """
    if (type(previous) is not HibernationState or type(soul_clear) is not bool
            or not _time(now) or now < previous.read_at):
        raise ValidationError("hibernation requires the earlier state, the Soul gate and a current time")
    trust = None if effective_trust is None else as_decimal(effective_trust, name="effective trust", minimum=0, maximum=100)
    if trust is not None and trust < 22:
        return HibernationState(True, None, now)
    if not previous.hibernating:
        return HibernationState(False, None, now)
    if trust is None or trust < EXIT_TRUST or not soul_clear:
        return HibernationState(True, None, now)
    since = previous.recovering_since
    if since is None or now - previous.read_at > MAXIMUM_READING_GAP:
        since = now
    # Whole seconds can hide a part of one at the start, so 60 of them can be less.
    if now - since > EXIT_SECONDS:
        return HibernationState(False, None, now)
    return HibernationState(True, since, now)


__all__ = ("AuthenticatedHibernationState", "HibernationState", "advance_hibernation")
