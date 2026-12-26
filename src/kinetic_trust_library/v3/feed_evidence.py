"""Current normalized measurements and ordered, equivalent feed alternatives.

The provider authenticates observations, clock, evaluation-specific responses,
coverage and independence for the installed signal. These inputs are not a
wire format. Only the installed profile can choose aggregation and weights.
"""
from dataclasses import dataclass
from decimal import Decimal

from kinetic_trust_library._decimal import DecimalLike, as_decimal
from kinetic_trust_library.errors import ValidationError
from .root_lifecycle import _time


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
          or (feed.threshold_ms == 0 and not feed.new_response)):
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


def populate_signal(
    alternatives: tuple[FeedObservation, ...], *, evaluated_at_ms: int, clock_healthy: bool,
    coverage_complete: bool, denominator: int, equivalent_backups: frozenset[str],
) -> Decimal | None:
    """Select the first usable reading under a complete-population rule.

    The first feed is primary. A backup needs affirmative equivalence and
    independent support relative to the failed primary. Unknowns stay absent.
    """
    if (type(alternatives) is not tuple or type(equivalent_backups) is not frozenset
            or any(type(item) is not FeedObservation or type(item.name) is not str for item in alternatives)
            or len({item.name for item in alternatives}) != len(alternatives)
            or not equivalent_backups <= {item.name for item in alternatives[1:]}):
        raise ValidationError("invalid signal alternative mapping")
    if not alternatives or coverage_complete is not True or not _time(denominator) or denominator == 0:
        return None
    primary = alternatives[0]
    for feed in alternatives:
        if feed is not primary:
            groups = (primary.independence_group, feed.independence_group)
            if (feed.name not in equivalent_backups or feed.independence_confirmed is not True
                    or primary.independence_confirmed is not True or groups[0] == groups[1]
                    or any(type(group) is not str or not group.strip() for group in groups)):
                continue
        record = assess_feed(feed, evaluated_at_ms=evaluated_at_ms, clock_healthy=clock_healthy)
        if record["state"] == "current":
            return record["value"]
    return None
