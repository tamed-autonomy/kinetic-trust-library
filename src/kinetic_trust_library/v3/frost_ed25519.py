"""Optional RFC 9591 FROST provider using the Library's verification bridge."""

import json
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol

from kinetic_trust_library.errors import ValidationError

from .canonical_json import canonical_json
from .threshold_assurance import (
    AuthenticatedThresholdParticipation,
    InstalledThresholdPolicy,
    ThresholdBinding, Level3ThresholdBinding,
)


@dataclass(frozen=True, slots=True)
class FrostTranscript:
    signing_package: bytes
    shares: tuple[tuple[str, bytes], ...]
    expires_at: int


class FrostTranscriptSource(Protocol):
    def fetch(self, binding: ThresholdBinding | Level3ThresholdBinding) -> FrostTranscript | None:
        ...


def frost_participation_message(binding: ThresholdBinding | Level3ThresholdBinding, expires_at: int) -> bytes:
    """Encode the versioned message signed by the installed FROST group."""

    return b"KTP-FROST-ED25519-PARTICIPATION-V1\x00" + canonical_json({
        "binding": asdict(binding), "expires_at": expires_at,
    })


@dataclass(frozen=True, slots=True)
class _FrostSource:
    verifier: Path
    public_keys: bytes
    members: tuple[tuple[str, bytes], ...]
    minimum_signers: int
    transcripts: FrostTranscriptSource

    def verify(self, binding: ThresholdBinding | Level3ThresholdBinding) -> AuthenticatedThresholdParticipation | None:
        transcript = self.transcripts.fetch(binding)
        if (
            type(transcript) is not FrostTranscript
            or type(transcript.expires_at) is not int
            or not binding.evaluated_at < transcript.expires_at <= 2**53 - 1
            or type(transcript.signing_package) is not bytes
            or not 0 < len(transcript.signing_package) <= 65536
            or type(transcript.shares) is not tuple
            or not self.minimum_signers <= len(transcript.shares) <= len(self.members)
        ):
            return None
        enrolled = dict(self.members)
        shares = {}
        for record in transcript.shares:
            if type(record) is not tuple or len(record) != 2:
                return None
            member, share = record
            if (
                type(member) is not str or member not in enrolled or member in shares
                or type(share) is not bytes or len(share) != 32
            ):
                return None
            shares[member] = share
        payload = {
            "public_keys": list(self.public_keys),
            "minimum_signers": self.minimum_signers,
            "enrolled": [list(identifier) for _, identifier in self.members],
            "message": list(frost_participation_message(binding, transcript.expires_at)),
            "signing_package": list(transcript.signing_package),
            "shares": [
                {"identifier": list(enrolled[member]), "signature": list(share)}
                for member, share in shares.items()
            ],
        }
        try:
            verification = subprocess.run(
                [str(self.verifier)], input=json.dumps(payload).encode("ascii"),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if verification.returncode != 0:
            return None
        return AuthenticatedThresholdParticipation(binding, tuple(shares), transcript.expires_at)


def install_frost_ed25519_policy(
    *, verifier: Path, profile_id: str, public_keys: bytes,
    members: tuple[tuple[str, bytes], ...], minimum_signers: int,
    transcripts: FrostTranscriptSource, level: int = 2,
) -> InstalledThresholdPolicy:
    """Install locally trusted executable, public-key package and member mapping."""
    if (
        not isinstance(verifier, Path) or not verifier.is_absolute()
        or type(public_keys) is not bytes or not 0 < len(public_keys) <= 65536
        or type(members) is not tuple
        or any(type(entry) is not tuple or len(entry) != 2
               or type(entry[0]) is not str or type(entry[1]) is not bytes
               or len(entry[1]) != 32 for entry in members)
        or len({identifier for _, identifier in members}) != len(members)
        or not callable(getattr(transcripts, "fetch", None))
    ):
        raise ValidationError("invalid installed FROST verifier configuration")
    source = _FrostSource(verifier, public_keys, members, minimum_signers, transcripts)
    return InstalledThresholdPolicy(profile_id, tuple(name for name, _ in members), minimum_signers, source, level)
