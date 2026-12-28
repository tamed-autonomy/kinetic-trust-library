"""Installed authenticated environment evidence and factor-state boundary.

The adapter establishes feed authenticity/currentness, signal population,
independent redundancy and normalization. The Library enforces required signal
coverage against the declared feeds and calculates each factor's total from its
signals. Operational provider failures propagate.
"""
from dataclasses import dataclass
from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library._uri import validate_absolute_uri
from kinetic_trust_library.errors import ValidationError
from .risk import _FACTORS
from .factor_aggregation import aggregate_factor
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

    Use before normalization in an environment adapter. Missing or invalid
    sample counts and omitted statistics represent unavailable measurements.
    Feed authentication, freshness and source admission belong to the adapter.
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


def _has_current_feed(signal: str, feeds: dict, failed: set[str]) -> bool:
    """Tell whether a declared feed can still populate the signal.

    deployment-profile.md, Feeds: a signal with no sufficient declared current
    population reports unknown, not zero. missing-evidence.md section 3: a feed
    replaces a failed one only with separately declared independence.
    """
    populating = {name for name, feed in feeds.items() if signal in feed["populates"]}
    lost = populating & failed
    if not lost:
        return bool(populating)
    def group(name):
        # A blank name, or evidence that is not a reference, declares nothing.
        declared = feeds[name].get("independence_group")
        try:
            validate_absolute_uri(feeds[name].get("independence_evidence"), name="independence evidence")
        except ValidationError:
            return None
        return declared.strip() or None if type(declared) is str else None
    lost_groups = {group(name) for name in lost}
    if None in lost_groups:
        return False
    return any(group(name) not in {None, *lost_groups} for name in populating - failed)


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


def _feed_failures(candidate: dict, feeds: dict) -> tuple[UndefinedInputState, ...]:
    """Read the feed failures that one factor reports."""
    failures = candidate.get("feed_undefined", [])
    if type(failures) is not list:
        raise ValidationError("authenticated factor signal population is invalid")
    for failure in failures:
        if (type(failure) is not dict or set(failure) != {"input", "layer", "state"}
                or failure["layer"] != "feed" or type(failure["input"]) is not str):
            raise ValidationError("authenticated feed failure is invalid")
        if failure["input"] not in feeds:
            raise ValidationError("authenticated feed failure names an undeclared feed")
    return tuple(UndefinedInputState(**failure) for failure in failures)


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
    ambient: AmbientRepairAssessment | None

    def __init__(self, *args, **kwargs):
        raise TypeError("NativeEnvironmentAssessment is derived by an installed environment verifier")


@dataclass(frozen=True, slots=True)
class InstalledEnvironmentVerifier:
    deployment_profile_bytes: bytes
    adapter: object
    algorithm: str
    ambient_verifier: InstalledAmbientRepairVerifier | None = None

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

    def evaluate(self, evidence: bytes, *, actual_operation: dict, evaluated_at: int) -> NativeEnvironmentAssessment:
        if type(evidence) is not bytes or not _time(evaluated_at):
            raise ValidationError("environment evidence or evaluation time is invalid")
        operation_bytes = canonical_demand_operation_bytes(actual_operation)
        operation = _parse_jcs_object(operation_bytes)
        profile = _parse_jcs_object(self.deployment_profile_bytes)
        authenticated = self.adapter.verify(evidence, deployment_profile_bytes=self.deployment_profile_bytes,
                                            operation_bytes=operation_bytes, evaluated_at=evaluated_at)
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
        feeds, reported = profile.get("feeds", {}), {}
        for name, candidate in supplied.items():
            if type(candidate) is not dict or not set(candidate) <= {"signals", "measured_stress", "feed_undefined"}:
                raise ValidationError("authenticated factor fields are invalid")
            reported[name] = _feed_failures(candidate, feeds)
        # A feed that failed for one factor failed for every signal it populates,
        # so every factor that reads such a signal records the failure.
        failures = canonical_undefined_inputs(tuple(failure for own in reported.values() for failure in own))
        failed = {failure.input for failure in failures}
        factors = []
        for name in _FACTORS:
            required = tuple(profile["risk_factors"][name]["signals"])
            candidate = supplied.get(name, {})
            signals = candidate.get("signals", {})
            if type(signals) is not dict or not set(signals) <= set(required):
                raise ValidationError("authenticated factor signal population is invalid")
            values = {signal: signals.get(signal) if _has_current_feed(signal, feeds, failed) else None for signal in required}
            stress = None if None in values.values() else _checked_total(
                profile["risk_factors"][name]["aggregation"], tuple(values.values()), candidate)
            factors.append(assess_required_factor(factor=name, required_signals=required,
                populated_signals=values, measured_stress=stress, feed_undefined=tuple(
                    failure for failure in failures if failure in reported.get(name, ())
                    or not set(feeds[failure.input]["populates"]).isdisjoint(required))))
        ambient=None
        if self.ambient_verifier is not None:
            ambient=self.ambient_verifier.evaluate(actual_operation=operation,evaluated_at=evaluated_at,clock_healthy=True)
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
                            ("evaluated_at", evaluated_at),("ambient",ambient)):
            object.__setattr__(result, name, value)
        return result


__all__ = ["AuthenticatedEnvironmentEvidence", "NativeEnvironmentAssessment", "InstalledEnvironmentVerifier",
           "read_aggregation_statistic"]
