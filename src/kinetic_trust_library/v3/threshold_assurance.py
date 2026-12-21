"""Bind independently verified threshold participation to readiness artifacts."""

from dataclasses import dataclass
from hashlib import sha256
from typing import Protocol

from kinetic_trust_library.errors import ValidationError


@dataclass(frozen=True, slots=True)
class ThresholdBinding:
    profile_id: str
    request_sha256: str
    proof_sha256: str
    attestation_sha256: str
    decision_sha256: str
    evaluated_at: int


@dataclass(frozen=True, slots=True)
class AuthenticatedThresholdParticipation:
    binding: ThresholdBinding
    participants: tuple[str, ...]
    expires_at: int


class ThresholdParticipationSource(Protocol):
    def verify(self, binding: ThresholdBinding) -> AuthenticatedThresholdParticipation | None:
        """Verify participation under installed keys and return authenticated evidence."""
        ...


@dataclass(frozen=True, slots=True)
class InstalledThresholdPolicy:
    profile_id: str
    members: tuple[str, ...]
    minimum_signers: int
    source: ThresholdParticipationSource

    def __post_init__(self):
        if (
            type(self.profile_id) is not str or not self.profile_id
            or type(self.members) is not tuple
            or any(type(member) is not str or not member for member in self.members)
            or len(set(self.members)) != len(self.members)
            or type(self.minimum_signers) is not int
            or len(self.members) < 3
            or not 2 <= self.minimum_signers <= len(self.members)
            or not callable(getattr(self.source, "verify", None))
        ):
            raise ValidationError("invalid installed threshold participation policy")

    def verify(self, request: bytes, proof: bytes, attestation: bytes, decision: bytes, *, now: int) -> int | None:
        binding = ThresholdBinding(
            self.profile_id, sha256(request).hexdigest(), sha256(proof).hexdigest(),
            sha256(attestation).hexdigest(), sha256(decision).hexdigest(), now,
        )
        try:
            evidence = self.source.verify(binding)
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
