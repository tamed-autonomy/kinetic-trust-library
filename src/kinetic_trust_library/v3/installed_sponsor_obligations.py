"""What this actor currently owes as a sponsor, from an installed source.

The source authenticates every bond the actor answers for in any zone, its signed
penalty rate, adjudicated violations, prior closure and inherited liabilities. An
empty list is its signed statement that there are none. The product stores bonds,
adjudicates violations and informs the parties.
"""
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction

from kinetic_trust_library.errors import ValidationError
from .demand_operation import canonical_demand_operation_bytes, digest_demand_operation
from .demand_supplier import _digest
from .federated_sponsorship import _commitments
from .root_lifecycle import _time
from .sponsorship_capital import BondPenalty, BondViolation, SponsorObligation, project_sponsor_obligations
from .trust_proof_json import _parse_jcs_object
from .wire_precision import finite_or_floor

# The ceiling name under which a proof carries the standing left after penalties.
SPONSOR_PENALTY_CEILING = "sponsor_penalty"
_FORMULA = "severity-liable-amount-rate-v1"


def _profile(raw):
    profile = _parse_jcs_object(raw)
    if (set(profile) != {"id", "version", "zone", "formula"}
            or any(type(profile[name]) is not str or not profile[name] for name in ("id", "zone"))
            or not _time(profile["version"]) or profile["version"] == 0 or profile["formula"] != _FORMULA):
        raise ValidationError("invalid sponsor obligations policy")
    return profile


def _obligation(item):
    if (type(item) is not dict or set(item) != {"capital", "penalty_rate", "violations"}
            or type(item["violations"]) is not list
            or any(type(entry) is not dict or set(entry) != {"anchor", "severity", "occurred_at", "after_closure"}
                   for entry in item["violations"])):
        raise ValidationError("incomplete sponsor obligation record")
    capital, = _commitments([item["capital"]])
    return SponsorObligation(capital, item["penalty_rate"], tuple(BondViolation(**entry) for entry in item["violations"]))


@dataclass(frozen=True, slots=True)
class AuthenticatedSponsorObligations:
    state_bytes: bytes
    evidence_bytes: bytes


@dataclass(frozen=True, slots=True, init=False)
class SponsorObligationsAssessment:
    zone: str
    penalties: tuple[BondPenalty, ...]
    total_penalty: Fraction
    profile_bytes: bytes
    evaluated_at: int
    expires_at: int
    authenticated_state_bytes: bytes
    source_evidence_bytes: bytes

    def __init__(self, *args, **kwargs):
        raise TypeError("sponsor obligations require installed verification")

    def standing_left(self, base_trust) -> Decimal:
        """Return E_base after every penalty, never below zero."""
        return finite_or_floor(max(Fraction(0), Fraction(base_trust) - self.total_penalty))


@dataclass(frozen=True, slots=True)
class InstalledSponsorObligationsVerifier:
    deployment_profile_bytes: bytes
    profile_bytes: bytes
    context_source: object
    algorithm: str

    def __post_init__(self):
        if (type(self.deployment_profile_bytes) is not bytes or type(self.profile_bytes) is not bytes
                or self.algorithm not in ("sha256", "sha384") or not callable(getattr(self.context_source, "resolve", None))):
            raise ValidationError("invalid installed sponsor obligations verifier")
        _parse_jcs_object(self.deployment_profile_bytes)
        _profile(self.profile_bytes)

    @property
    def zone(self) -> str:
        return _profile(self.profile_bytes)["zone"]

    def evaluate(self, *, actual_operation, evaluated_at, clock_healthy) -> SponsorObligationsAssessment:
        if not _time(evaluated_at) or clock_healthy is not True:
            raise ValidationError("sponsor obligations require a healthy current clock")
        operation_bytes = canonical_demand_operation_bytes(actual_operation)
        operation = _parse_jcs_object(operation_bytes)
        source = self.context_source.resolve(
            deployment_profile_bytes=self.deployment_profile_bytes, profile_bytes=self.profile_bytes,
            operation_bytes=operation_bytes, evaluated_at=evaluated_at)
        if (type(source) is not AuthenticatedSponsorObligations or type(source.state_bytes) is not bytes
                or type(source.evidence_bytes) is not bytes or not source.evidence_bytes):
            raise ValidationError("the source must authenticate the complete current obligations")
        state = _parse_jcs_object(source.state_bytes)
        if (set(state) != {"deployment_digest", "profile_digest", "operation_digest", "sponsor", "checked_at",
                           "expires_at", "obligations"}
                or state["deployment_digest"] != _digest(_parse_jcs_object(self.deployment_profile_bytes), self.algorithm)
                or state["profile_digest"] != _digest(_profile(self.profile_bytes), self.algorithm)
                or state["operation_digest"] != digest_demand_operation(operation, algorithm=self.algorithm)
                or state["sponsor"] != operation["actor"]
                or not _time(state["checked_at"]) or state["checked_at"] != evaluated_at
                or not _time(state["expires_at"]) or state["expires_at"] <= evaluated_at
                or type(state["obligations"]) is not list or len(state["obligations"]) > 4096):
            raise ValidationError("sponsor obligations differ from the current actor, operation, policy or time")
        # The penalties do not depend on the standing that they are taken from.
        projected = project_sponsor_obligations(
            sponsor_base=0, obligations=tuple(_obligation(item) for item in state["obligations"]), now=evaluated_at)
        result = object.__new__(SponsorObligationsAssessment)
        for name, value in dict(
                zone=self.zone, penalties=projected.penalties, total_penalty=projected.total_penalty,
                profile_bytes=self.profile_bytes, evaluated_at=evaluated_at, expires_at=state["expires_at"],
                authenticated_state_bytes=source.state_bytes, source_evidence_bytes=source.evidence_bytes).items():
            object.__setattr__(result, name, value)
        return result


__all__ = ("AuthenticatedSponsorObligations", "InstalledSponsorObligationsVerifier", "SponsorObligationsAssessment",
           "SPONSOR_PENALTY_CEILING")
