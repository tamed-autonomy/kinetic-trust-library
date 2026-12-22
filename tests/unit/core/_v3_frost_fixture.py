"""Build FROST evidence for the exact signed readiness artifacts under test."""

import json
from pathlib import Path
import subprocess


def install_fixture_frost(tools, binding, members, minimum, *, level, share_count=None):
    from kinetic_trust_library.v3.frost_ed25519 import (
        FrostTranscript, frost_participation_message, install_frost_ed25519_policy,
    )

    directory = Path(tools).resolve()
    expires_at = 1004
    fixture = json.loads(subprocess.check_output(
        [directory / "examples/fixture", str(len(members)), str(minimum)],
        input=frost_participation_message(binding, expires_at), timeout=10,
    ))
    shares = tuple((name, bytes(raw)) for name, raw in zip(members, fixture["shares"][:share_count]))

    class Transcript:
        def fetch(self, expected):
            if expected == binding:
                return FrostTranscript(bytes(fixture["signing_package"]), shares, expires_at)
            return None

    return install_frost_ed25519_policy(
        verifier=directory / "ktp-frost-ed25519-verifier", profile_id=binding.profile_id,
        public_keys=bytes(fixture["public_keys"]),
        members=tuple((name, bytes(raw)) for name, raw in zip(members, fixture["enrolled"])),
        minimum_signers=minimum, transcripts=Transcript(), level=level,
    )
