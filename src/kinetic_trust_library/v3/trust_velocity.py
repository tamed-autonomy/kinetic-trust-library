"""Trust velocity: how fast an agent's E_trust changes (KTP-CORE, Trust Velocity).

It is telemetry. It informs an agent or an auditor and never changes a decision.
"""
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction

from kinetic_trust_library._decimal import DecimalLike, as_decimal
from kinetic_trust_library.errors import ValidationError
from .root_lifecycle import _time
from .wire_precision import wire_floor


@dataclass(frozen=True, slots=True)
class AuthenticatedTrustMeasurement:
    """One score of a software agent, as the product authenticated it.

    ``effective_trust`` is the ``e_trust`` that a proof carried, and
    ``measured_at`` is that proof's ``iat``.
    """

    subject: str
    zone: str
    deployment_digest: str
    effective_trust: DecimalLike
    measured_at: int

    def __post_init__(self):
        if (any(type(name) is not str or not name for name in (self.subject, self.zone, self.deployment_digest))
                or self.subject.lower().startswith("person:") or not _time(self.measured_at)):
            raise ValidationError("a trust measurement names a software agent, its zone, deployment and time")
        as_decimal(self.effective_trust, name="effective trust", minimum=0, maximum=100)


def calculate_trust_velocity(
    previous: AuthenticatedTrustMeasurement, current: AuthenticatedTrustMeasurement,
) -> Decimal | None:
    """Return points per second; negative means that conditions get worse.

    Two scores of the same second have no velocity, so the answer is None. The
    result is rounded down at the twelfth decimal place.
    """
    if (type(previous) is not AuthenticatedTrustMeasurement or type(current) is not AuthenticatedTrustMeasurement
            or any(getattr(previous, name) != getattr(current, name) for name in ("subject", "zone", "deployment_digest"))
            or previous.measured_at > current.measured_at):
        raise ValidationError("trust velocity compares two scores of one agent, zone and deployment in order of time")
    seconds = current.measured_at - previous.measured_at
    if seconds == 0:
        return None
    change = (Fraction(as_decimal(current.effective_trust, name="effective trust"))
              - Fraction(as_decimal(previous.effective_trust, name="effective trust")))
    return wire_floor(change / seconds)


__all__ = ("AuthenticatedTrustMeasurement", "calculate_trust_velocity")
