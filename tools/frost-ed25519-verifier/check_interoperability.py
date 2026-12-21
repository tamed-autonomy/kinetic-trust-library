"""Exercise the Python Standard gate and Rust FROST bridge with real shares."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kinetic_trust_library.v3.frost_ed25519 import (
    FrostTranscript,
    frost_participation_message,
    install_frost_ed25519_policy,
)
from kinetic_trust_library.v3.threshold_assurance import ThresholdBinding


def main():
    target = Path(__file__).resolve().parent / "target/debug"
    artifacts = (b"request", b"compact-proof", b"readiness-attestation", b"decision")
    now, expiry = 1000, 1004
    profile = "urn:ktp:interop:frost-ed25519-2of3"
    binding = ThresholdBinding(profile, *(sha256(value).hexdigest() for value in artifacts), now)
    message = frost_participation_message(binding, expiry)
    fixture = json.loads(subprocess.check_output(
        [target / "examples/fixture"], input=message, timeout=10,
    ))
    Ed25519PublicKey.from_public_bytes(bytes(fixture["group_key"])).verify(
        bytes(fixture["signature"]), message,
    )

    class Source:
        def fetch(self, binding):
            return self.transcript

    source = Source()
    members = tuple((f"member-{index}", bytes(identifier))
                    for index, identifier in enumerate(fixture["enrolled"]))
    policy = install_frost_ed25519_policy(
        verifier=target / "ktp-frost-ed25519-verifier", profile_id=profile,
        public_keys=bytes(fixture["public_keys"]), members=members,
        minimum_signers=2, transcripts=source,
    )
    first, second = (bytes(share) for share in fixture["shares"])
    valid = FrostTranscript(bytes(fixture["signing_package"]),
                            (("member-0", first), ("member-1", second)), expiry)
    source.transcript = valid
    assert policy.verify(*artifacts, now=now) == expiry
    assert policy.verify(*artifacts, now=now + 1) is None
    for index in range(len(artifacts)):
        substituted = list(artifacts)
        substituted[index] += b"-changed"
        assert policy.verify(*substituted, now=now) is None

    for invalid in (
        replace(valid, shares=(("member-0", first),)),
        replace(valid, shares=(("member-0", first), ("member-0", second))),
        replace(valid, shares=(("member-0", second), ("member-1", first))),
        replace(valid, shares=(("member-2", first), ("member-1", second))),
        replace(valid, shares=(("unknown", first), ("member-1", second))),
        replace(valid, expires_at=expiry + 1),
        replace(valid, expires_at=now),
    ):
        source.transcript = invalid
        assert policy.verify(*artifacts, now=now) is None
    print("FROST 2-of-3 interoperates with Ed25519 verification; all binding and signer negatives rejected")


if __name__ == "__main__":
    main()
