"""Raw readings, current feeds and ordered, equivalent feed alternatives.

The provider authenticates observations, clock, evaluation-specific responses,
coverage and independence for the installed signal. These inputs are not a
wire format. Only the installed profile can choose aggregation and weights.
"""
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction

from kinetic_trust_library._decimal import DecimalLike, as_decimal
from kinetic_trust_library.errors import ValidationError
from .root_lifecycle import _time
from .wire_precision import finite_or_ceiling


@dataclass(frozen=True, slots=True)
class ReadingScale:
    """The declared raw values that mean 0 and 1 (KTP-SENSORS 2.2, normalization)."""
    minimum: DecimalLike
    maximum: DecimalLike
    invert: bool = False
    clamp: bool = True

    def __post_init__(self):
        low = as_decimal(self.minimum, name="scale minimum")
        if not low < as_decimal(self.maximum, name="scale maximum"):
            raise ValidationError("a reading scale needs a minimum below its maximum")

    def normalize(self, raw: object) -> Decimal | None:
        """Return the reading's position on the scale, or None if it has none.

        The position is exact. One without a finite decimal rounds up, toward
        stress. A value outside a scale that does not clamp is no measurement.
        """
        if type(raw) not in (int, float, Decimal):
            return None
        try:
            value = Fraction(as_decimal(raw, name="raw reading"))
        except ValidationError:
            return None
        low, high = (Fraction(as_decimal(end, name="scale end")) for end in (self.minimum, self.maximum))
        position = (value - low) / (high - low)
        if self.clamp:
            position = min(max(position, Fraction(0)), Fraction(1))
        elif not 0 <= position <= 1:
            return None
        return finite_or_ceiling(1 - position if self.invert else position)


@dataclass(frozen=True, slots=True)
class FeedObservation:
    name: str
    enabled: bool
    answered: bool
    authenticated: bool
    observed_at_ms: int | None
    value: DecimalLike | None
    threshold_ms: int
    # Provider attests a fresh observation for this evaluation. Re-signing or
    # returning a cached measurement does not qualify.
    new_response: bool
    independence_group: str | None
    independence_confirmed: bool


# A feed that is read on demand must answer for this evaluation, but a deployment declares
# no age for that. This package allows the longest life of a Trust Proof.
MAXIMUM_ON_DEMAND_AGE_MS = 10_000


def assess_feed(feed: FeedObservation, *, evaluated_at_ms: int, clock_healthy: bool) -> dict:
    """Project one normalized feed under the effective installed freshness rule."""
    if (type(feed) is not FeedObservation or type(feed.name) is not str or not feed.name
            or not _time(feed.threshold_ms)
            or any(type(flag) is not bool for flag in
                   (feed.enabled, feed.answered, feed.authenticated, feed.new_response, clock_healthy))):
        raise ValidationError("invalid feed declaration or observation flags")
    if not feed.enabled:
        reason = "absent"
    elif not feed.answered:
        reason = "unanswered"
    elif (not feed.authenticated or type(feed.value) not in (int, float, str, Decimal)
          or not clock_healthy or not _time(evaluated_at_ms) or not _time(feed.observed_at_ms)
          or feed.observed_at_ms > evaluated_at_ms):
        reason = "undefined"
    elif ((feed.threshold_ms > 0 and evaluated_at_ms - feed.observed_at_ms > feed.threshold_ms)
          or (feed.threshold_ms == 0 and (not feed.new_response
                                          or evaluated_at_ms - feed.observed_at_ms > MAXIMUM_ON_DEMAND_AGE_MS))):
        reason = "stale"
    else:
        try:
            value = as_decimal(feed.value, name=feed.name, minimum=0, maximum=1)
        except ValidationError:
            reason = "undefined"
        else:
            return dict(input=feed.name, layer="feed", state="current", value=value,
                        observed_at_ms=feed.observed_at_ms)
    return dict(input=feed.name, layer="feed", state="unavailable", reason=reason)


def _established_group(feed: FeedObservation) -> str | None:
    """Name the failure domain the source confirmed, or None if nobody knows it."""
    group = feed.independence_group
    if feed.independence_confirmed is not True or type(group) is not str:
        return None
    return group.strip() or None


def populate_signal(
    alternatives: tuple[FeedObservation, ...], *, evaluated_at_ms: int, clock_healthy: bool,
    coverage_complete: bool, denominator: int, equivalent_backups: frozenset[str],
    failed: frozenset[str] = frozenset(),
) -> Decimal | None:
    """Select the first usable reading under a complete-population rule.

    The first feed is primary. A backup needs affirmative equivalence and a
    failure domain that differs from that of every failed feed before it
    (missing-evidence section 3). ``failed`` names feeds that already failed in
    this evaluation. Unknowns stay absent.
    """
    if (type(alternatives) is not tuple or type(equivalent_backups) is not frozenset or type(failed) is not frozenset
            or any(type(item) is not FeedObservation or type(item.name) is not str for item in alternatives)
            or len({item.name for item in alternatives}) != len(alternatives)
            or not equivalent_backups <= {item.name for item in alternatives[1:]}):
        raise ValidationError("invalid signal alternative mapping")
    if not alternatives or coverage_complete is not True or not _time(denominator) or denominator == 0:
        return None
    lost: set[str | None] = set()
    for feed in alternatives:
        group = _established_group(feed)
        record = assess_feed(feed, evaluated_at_ms=evaluated_at_ms, clock_healthy=clock_healthy)
        if feed.name in failed or record["state"] != "current":
            lost.add(group)
        elif not lost or (feed.name in equivalent_backups and None not in lost and group not in {None, *lost}):
            return record["value"]
    return None


__all__ = ["FeedObservation", "ReadingScale", "assess_feed", "populate_signal"]
