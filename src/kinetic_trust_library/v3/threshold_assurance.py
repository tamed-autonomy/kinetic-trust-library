"""Bind independently verified threshold participation to readiness artifacts."""

from dataclasses import dataclass
from hashlib import sha256, sha384
from typing import Protocol

from kinetic_trust_library.errors import ValidationError
from ._source_outage import consult


@dataclass(frozen=True, slots=True)
class ThresholdBinding:
    profile_id: str
    request_sha256: str
    proof_sha256: str
    attestation_sha256: str
    decision_sha256: str
    evaluated_at: int


@dataclass(frozen=True, slots=True)
class Level3ThresholdBinding:
    profile_id: str
    request_sha384: str
    proof_sha384: str
    attestation_sha384: str
    decision_sha384: str
    evaluated_at: int


@dataclass(frozen=True, slots=True)
class AuthenticatedThresholdParticipation:
    binding: ThresholdBinding | Level3ThresholdBinding
    participants: tuple[str, ...]
    expires_at: int


class ThresholdParticipationSource(Protocol):
    def verify(self, binding: ThresholdBinding | Level3ThresholdBinding) -> AuthenticatedThresholdParticipation | None:
        """Verify participation under installed keys and return authenticated evidence."""
        ...


@dataclass(frozen=True, slots=True)
class InstalledThresholdPolicy:
    profile_id: str
    members: tuple[str, ...]
    minimum_signers: int
    source: ThresholdParticipationSource
    level: int = 2

    def __post_init__(self):
        if (
            type(self.profile_id) is not str or not self.profile_id
            or type(self.members) is not tuple
            or any(type(member) is not str or not member for member in self.members)
            or len(set(self.members)) != len(self.members)
            or type(self.minimum_signers) is not int
            or type(self.level) is not int or self.level not in (2, 3)
            or len(self.members) < (5 if self.level == 3 else 3)
            or not (3 if self.level == 3 else 2) <= self.minimum_signers <= len(self.members)
            or not callable(getattr(self.source, "verify", None))
        ):
            raise ValidationError("invalid installed threshold participation policy")

    def verify(self, request: bytes, proof: bytes, attestation: bytes, decision: bytes, *, now: int) -> int | None:
        binding_type, digest = (Level3ThresholdBinding, sha384) if self.level == 3 else (ThresholdBinding, sha256)
        binding = binding_type(
            self.profile_id, digest(request).hexdigest(), digest(proof).hexdigest(),
            digest(attestation).hexdigest(), digest(decision).hexdigest(), now,
        )
        try:
            evidence = consult("readiness threshold", self.source.verify, binding)
        except ValidationError:
            return None
        if (
            type(evidence) is not AuthenticatedThresholdParticipation
            or evidence.binding != binding
            or type(evidence.expires_at) is not int
            or not now < evidence.expires_at <= 2**53 - 1
            or type(evidence.participants) is not tuple
            or any(type(member) is not str or member not in self.members for member in evidence.participants)
            or len(set(evidence.participants)) != len(evidence.participants)
            or len(evidence.participants) < self.minimum_signers
        ):
            return None
        return evidence.expires_at
