"""Installed authenticated environment evidence and factor-state boundary.

The adapter authenticates raw readings and says when each was taken, whether it
covers the signal's whole population, and whether its feed is independent. The
Library decides from the installed sensor configurations which readings are
current, places each on its scale, picks the feed that fills each slot and
calculates each factor's total. Operational provider failures propagate.
"""
from dataclasses import dataclass, field
from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library.errors import ValidationError
from .risk import _FACTORS
from .factor_aggregation import aggregate_factor
from .feed_evidence import FeedObservation, assess_feed, populate_signal
from .sensor_config import ConfiguredFeed, installed_signal_slots
from .wire_precision import WIRE_DECIMAL_PLACES, finite_or_ceiling, wire_ceiling, wire_floor
from .evidence_state import FactorEvidenceState, UndefinedInputState, assess_required_factor,_factor_state,canonical_undefined_inputs
from .installed_ambient_repair import InstalledAmbientRepairVerifier,AmbientRepairAssessment
from decimal import Decimal
from fractions import Fraction
from .demand_operation import canonical_demand_operation_bytes, digest_demand_operation
from .demand_supplier import _digest
from .trust_proof_json import _parse_jcs_object
from .root_lifecycle import _time


def read_aggregation_statistic(entry: dict, statistic: str = "value") -> Decimal | None:
    """Read a statistic from an authenticated aggregation entry.

    The verifier reads ``value`` itself when a raw reading is such an entry. An
    adapter that measures another statistic calls this and reports the number.
    Missing or invalid sample counts and omitted statistics are None.
    """
    if type(entry) is not dict or statistic not in ("value", "variance", "min", "max", "p95"):
        raise ValidationError("invalid aggregation entry or statistic")
    count = entry.get("sample_count")
    minimum_count = 2 if statistic == "variance" else 1
    if type(count) is not int or not minimum_count <= count <= 2**53 - 1:
        return None
    value = entry.get(statistic)
    if type(value) not in (int, float, Decimal):
        return None
    try:
        return as_decimal(value, name=f"aggregation {statistic}")
    except ValidationError:
        return None


def _checked_total(aggregation: dict, values: tuple, candidate: dict) -> Decimal:
    """Calculate the total. A reported one may only confirm it."""
    total = aggregate_factor(aggregation, values)
    if "measured_stress" in candidate:
        reported = as_decimal(candidate["measured_stress"], name="reported total")
        # Compared at the wire precision, which absorbs binary rounding by the
        # reporter. A total that lies between two such numbers may round either way.
        rounded = wire_floor(Fraction(reported) + Fraction(1, 2 * 10**WIRE_DECIMAL_PLACES))
        if not 0 <= reported <= 1 or rounded not in (wire_floor(total), wire_ceiling(total)):
            raise ValidationError("a factor's reported total does not follow from its signals")
    return finite_or_ceiling(total)


# One feed has one state in an evaluation. When its readings failed for
# different reasons, the reason that says the least about the feed counts.
_FAILURES = ("absent", "unanswered", "undefined", "stale")
_SIGNAL_MEMBERS = {"coverage_complete", "denominator", "equivalent_backups", "readings"}
_READING_MEMBERS = {"observation_id", "observed_at_ms", "authenticated", "new_response", "independence_confirmed"}


def _observation(feed: ConfiguredFeed, reading: dict | None) -> FeedObservation:
    """Combine what is installed about a feed with what it reported, if anything."""
    if reading is None:
        # The deployment still says what a silent feed depends on.
        return FeedObservation(feed.name, feed.enabled, False, False, None, None, feed.stale_threshold_ms,
                               False, feed.independence_group, True)
    member = "normalized" if feed.scale is None else "raw"
    if (type(reading) is not dict or set(reading) != _READING_MEMBERS | {member}
            or type(reading["observation_id"]) is not str or not reading["observation_id"].strip()
            or any(type(reading[flag]) is not bool for flag in ("authenticated", "new_response", "independence_confirmed"))):
        raise ValidationError("authenticated feed reading is invalid")
    value = reading[member]
    if feed.scale is not None:
        value = feed.scale.normalize(read_aggregation_statistic(value) if type(value) is dict else value)
    elif type(value) not in (int, float):
        value = None
    return FeedObservation(feed.name, feed.enabled, True, reading["authenticated"], reading["observed_at_ms"], value,
                           feed.stale_threshold_ms, reading["new_response"], feed.independence_group,
                           reading["independence_confirmed"])


@dataclass(frozen=True, slots=True)
class _Population:
    """What a source reported for one signal, with every installed feed in order."""
    feeds: tuple[FeedObservation, ...]
    coverage_complete: object
    denominator: object
    equivalent_backups: frozenset[str]
    observation_ids: tuple[str, ...]


def _population(feeds: tuple[ConfiguredFeed, ...], reported: dict | None) -> _Population:
    if reported is None:
        return _Population(tuple(_observation(feed, None) for feed in feeds), False, None, frozenset(), ())
    if type(reported) is not dict or set(reported) != _SIGNAL_MEMBERS:
        raise ValidationError("authenticated signal population is invalid")
    readings, backups = reported["readings"], reported["equivalent_backups"]
    if (type(readings) is not dict or not set(readings) <= {feed.name for feed in feeds}
            or type(backups) is not list or any(type(name) is not str for name in backups)):
        raise ValidationError("authenticated signal population names a feed that is not installed for it")
    observations = tuple(_observation(feed, readings.get(feed.name)) for feed in feeds)
    return _Population(observations, reported["coverage_complete"], reported["denominator"], frozenset(backups),
                       tuple(reading["observation_id"] for reading in readings.values()))


@dataclass(frozen=True, slots=True)
class AuthenticatedEnvironmentEvidence:
    body_bytes: bytes
    label_set_dependencies: tuple[str, ...]


@dataclass(frozen=True, slots=True, init=False)
class NativeEnvironmentAssessment:
    factors: tuple[FactorEvidenceState, ...]
    label_set_dependencies: tuple[str, ...]
    original_evidence: bytes
    authenticated_body_bytes: bytes
    deployment_digest: str
    operation_digest: str
    evaluated_at: int
    evaluated_at_ms: int
    ambient: AmbientRepairAssessment | None
    sensor_config_bytes: tuple[bytes, ...]
    # (factor, current feeds, configured feeds): feeds_active and feeds_total in KTP-AUDIT 3.2.
    feeds_active: tuple[tuple[str, int, int], ...]
    # Signals whose 0 to 1 value came from the source, because no scale applies.
    attested_normalizations: tuple[str, ...]

    def __init__(self, *args, **kwargs):
        raise TypeError("NativeEnvironmentAssessment is derived by an installed environment verifier")


@dataclass(frozen=True, slots=True)
class InstalledEnvironmentVerifier:
    deployment_profile_bytes: bytes
    adapter: object
    algorithm: str
    sensor_config_bytes: tuple[bytes, ...]
    ambient_verifier: InstalledAmbientRepairVerifier | None = None
    _slots: dict = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        if (type(self.deployment_profile_bytes) is not bytes or self.algorithm not in ("sha256", "sha384")
                or not callable(getattr(self.adapter, "verify", None))):
            raise ValidationError("installed environment verifier is invalid")
        profile = _parse_jcs_object(self.deployment_profile_bytes)
        from .deployment_declaration import validate_environment_declaration
        validate_environment_declaration(profile)
        if self.ambient_verifier is not None and (type(self.ambient_verifier) is not InstalledAmbientRepairVerifier
                or self.ambient_verifier.deployment_profile_bytes!=self.deployment_profile_bytes or self.ambient_verifier.algorithm!=self.algorithm):
            raise ValidationError("ambient and environment policies must share the deployment and digest algorithm")
        declared = profile.get("risk_factors")
        if type(declared) is not dict or set(declared) != set(_FACTORS):
            raise ValidationError("installed environment requires exactly five Risk Factors")
        for config in declared.values():
            signals = config.get("signals") if type(config) is dict else None
            if (type(signals) is not list or not signals or any(type(s) is not str or not s for s in signals)
                    or len(set(signals)) != len(signals)):
                raise ValidationError("installed factor signal subset is invalid")
        object.__setattr__(self, "_slots", installed_signal_slots(self.sensor_config_bytes, profile))

    def evaluate(self, evidence: bytes, *, actual_operation: dict, evaluated_at: int, evaluated_at_ms: int,
                 clock_healthy: bool) -> NativeEnvironmentAssessment:
        """Assess the environment at one moment, given in seconds and in milliseconds.

        Feed freshness is declared in milliseconds, everything else in seconds.
        """
        if (type(evidence) is not bytes or not _time(evaluated_at) or not _time(evaluated_at_ms)
                or evaluated_at_ms // 1000 != evaluated_at or type(clock_healthy) is not bool):
            raise ValidationError("environment evidence or evaluation time is invalid")
        operation_bytes = canonical_demand_operation_bytes(actual_operation)
        operation = _parse_jcs_object(operation_bytes)
        profile = _parse_jcs_object(self.deployment_profile_bytes)
        authenticated = self.adapter.verify(evidence, deployment_profile_bytes=self.deployment_profile_bytes,
                                            sensor_config_bytes=self.sensor_config_bytes, operation_bytes=operation_bytes,
                                            evaluated_at=evaluated_at, evaluated_at_ms=evaluated_at_ms)
        if type(authenticated) is not AuthenticatedEnvironmentEvidence or type(authenticated.body_bytes) is not bytes:
            raise ValidationError("environment adapter returned invalid evidence")
        from .deployment_declaration import required_label_signals
        dependencies=authenticated.label_set_dependencies
        aggregated={signal for factor in profile['risk_factors'].values() for signal in factor['signals']}
        if (type(dependencies) is not tuple or any(type(s) is not str for s in dependencies)
                or len(set(dependencies))!=len(dependencies) or not set(dependencies)<=aggregated
                or not set(dependencies)<=set(profile.get('label_sets',{}))
                or not required_label_signals(profile)<=set(dependencies)):
            raise ValidationError('authenticated category dependencies require installed signal label sets')
        body = _parse_jcs_object(authenticated.body_bytes)
        supplied = body.get("factors")
        if set(body) != {"factors"} or type(supplied) is not dict or not set(supplied) <= set(_FACTORS):
            raise ValidationError("authenticated environment factor population is invalid")
        populations, observation_ids = {}, []
        for name, slots in self._slots.items():
            candidate = supplied.get(name, {"signals": {}})
            if type(candidate) is not dict or not {"signals"} <= set(candidate) <= {"signals", "measured_stress"}:
                raise ValidationError("authenticated factor fields are invalid")
            signals = candidate["signals"]
            if type(signals) is not dict or not set(signals) <= set(slots):
                raise ValidationError("authenticated factor signal population is invalid")
            populations[name] = {signal: _population(feeds, signals.get(signal)) for signal, feeds in slots.items()}
            observation_ids += [one for population in populations[name].values() for one in population.observation_ids]
        # missing-evidence section 3: no observation counts twice, also not
        # under another feed's name.
        if len(set(observation_ids)) != len(observation_ids):
            raise ValidationError("one observation may not fill two places in an evaluation")
        clock = dict(evaluated_at_ms=evaluated_at_ms, clock_healthy=clock_healthy)
        # A feed that failed for one signal failed for every signal it
        # populates, so every factor that reads it records the failure.
        reasons = {}
        for feed in (feed for signals in populations.values() for one in signals.values() for feed in one.feeds):
            record = assess_feed(feed, **clock)
            if record["state"] != "current":
                reasons[feed.name] = min(reasons.get(feed.name, record["reason"]), record["reason"], key=_FAILURES.index)
        factors, feeds_active, attested = [], [], []
        for name in _FACTORS:
            required = tuple(profile["risk_factors"][name]["signals"])
            values = {}
            for signal in required:
                one = populations[name][signal]
                values[signal] = populate_signal(
                    one.feeds, **clock, coverage_complete=one.coverage_complete, denominator=one.denominator,
                    equivalent_backups=one.equivalent_backups, failed=frozenset(reasons))
                if values[signal] is not None and self._slots[name][signal][0].scale is None:
                    attested.append(signal)
            stress = None if None in values.values() else _checked_total(
                profile["risk_factors"][name]["aggregation"], tuple(values.values()), supplied[name])
            feeds = {feed.name for one in populations[name].values() for feed in one.feeds}
            feeds_active.append((name, len(feeds - set(reasons)), len(feeds)))
            factors.append(assess_required_factor(factor=name, required_signals=required,
                populated_signals=values, measured_stress=stress, feed_undefined=tuple(
                    UndefinedInputState(feed, "feed", reasons[feed]) for feed in sorted(feeds & set(reasons)))))
        ambient=None
        if self.ambient_verifier is not None:
            ambient=self.ambient_verifier.evaluate(actual_operation=operation,evaluated_at=evaluated_at,clock_healthy=clock_healthy)
            for index,factor in enumerate(factors):
                if factor.factor!="adversarial_pressure":continue
                if ambient.pressure_floor is None:
                    missing=canonical_undefined_inputs((*factor.undefined_inputs,UndefinedInputState(
                        "ambient_repair","feed","undefined"),UndefinedInputState(factor.factor,"term","undefined")))
                    factors[index]=_factor_state(factor.factor,"unobservable",None,Decimal(1),missing)
                elif factor.state=="observable":
                    value=max(factor.value,ambient.pressure_floor)
                    factors[index]=_factor_state(factor.factor,"observable",value,value,factor.undefined_inputs)
        result = object.__new__(NativeEnvironmentAssessment)
        for name, value in (("factors", tuple(factors)), ("label_set_dependencies",dependencies), ("original_evidence", evidence),
                            ("authenticated_body_bytes", authenticated.body_bytes),
                            ("deployment_digest", _digest(profile, self.algorithm)),
                            ("operation_digest", digest_demand_operation(operation, algorithm=self.algorithm)),
                            ("evaluated_at", evaluated_at), ("evaluated_at_ms", evaluated_at_ms), ("ambient",ambient),
                            ("sensor_config_bytes", self.sensor_config_bytes), ("feeds_active", tuple(feeds_active)),
                            ("attested_normalizations", tuple(sorted(set(attested))))):
            object.__setattr__(result, name, value)
        return result


__all__ = ["AuthenticatedEnvironmentEvidence", "NativeEnvironmentAssessment", "InstalledEnvironmentVerifier",
           "read_aggregation_statistic"]
