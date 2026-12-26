"""The exact released Trust Proof vectors under the packaged native policy."""

import base64
from dataclasses import replace
import hashlib
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.v3.complete_proof_verifier import AuthenticatedProofKeys, InstalledProofVerifier
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.installed_root import InstalledRootVerifier
from kinetic_trust_library.v3.live_root import AuthenticatedRootInventory, InstalledLiveRootVerifier
from kinetic_trust_library.v3.native_proof_profile import native_schema_bundle
from tests.unit.core._v3_root_fixture import RootFixtureAdapter


_SPEC = Path(__file__).parents[3] / "spec/proposals"


class TaggedInstrumentAdapter(RootFixtureAdapter):
    """Verify tagged instrument signatures and model the institutional standing feed."""

    def __init__(self, vectors, proof_context):
        # Model the PS16 sponsor's proofing independently of the signed wire claims.
        super().__init__(vectors, sponsor_ial=3 if proof_context.get("root_instrument_fixture") == "person-bond" else None)
        self.context = proof_context
        self.event_jws = tuple(vectors["events"][name]["jws"] for name in proof_context.get("root_events", ()))

    def verify(self, evidence, *, context_bytes, evaluated_at):
        import rfc8785

        result = super().verify(evidence, context_bytes=context_bytes, evaluated_at=evaluated_at)
        instrument = json.loads(result.body_bytes)
        if self.context["subject_kind"] != "person":
            return result
        if instrument["kind"] == "sponsorship_bond":
            return replace(result, issuer_zone=self.context["zone"])
        facts = dict(
            instrument_digest="sha256:" + hashlib.sha256(evidence).hexdigest(),
            context_digest=_digest(json.loads(context_bytes), "sha256"),
            subject=instrument["subject"], terminator=instrument["terminator"],
            standing=80, anchor="urn:fixture:institutional-standing",
            as_of=evaluated_at, expires_at=instrument["end_time"],
        )
        return replace(result, person_standing_bytes=rfc8785.dumps(facts))


def installed_root(vectors, context):
    import rfc8785

    root_context = {
        "subject": context["subject"], "hop_bound": 4,
        "subject_profile": "person" if context["subject_kind"] == "person" else "software",
    }
    instruments = ()
    fixture = context.get("root_instrument_fixture")
    if fixture is not None:
        encoded = vectors["instruments"][fixture]["complete_bytes_base64url"]
        instruments = (base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)),)
        if fixture == "attestation" and root_context["subject_profile"] == "software":
            root_context.update(generation=7, lineage="guarantor")

    class Inventory:
        def resolve(self, *, context_bytes, evaluated_at):
            return AuthenticatedRootInventory(instruments, b"tagged fixture inventory", context_bytes, evaluated_at)

    return InstalledLiveRootVerifier(
        InstalledRootVerifier(TaggedInstrumentAdapter(vectors, context), "sha256"),
        Inventory(), rfc8785.dumps(root_context), context["zone"],
    )


@unittest.skipUnless(all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class TaggedInstalledProofTests(unittest.TestCase):
    def test_every_tagged_outcome_under_installed_native_policy(self):
        import rfc8785

        proofs = json.loads((_SPEC / "trust-proof-v3.json").read_text())
        roots = json.loads((_SPEC / "external-root-v1.json").read_text())
        keys = rfc8785.dumps({key["kid"]: key for key in proofs["keys"]})
        bundle = native_schema_bundle()

        def key_source(*, issuer, zone, evaluated_at):
            return AuthenticatedProofKeys(issuer, zone, evaluated_at, keys, None)

        for case in proofs["cases"]:
            with self.subTest(case=case["id"]):
                context = {**proofs["context"], **case.get("context", {})}
                algorithms = ("ES256", "EdDSA") if context["crypto_profile"] == "fixture-es256-ed25519" else ("ES256",)
                policy = InstalledProofVerifier(
                    bundle, b"{}", rfc8785.dumps(context), algorithms,
                    installed_root(roots, context), key_source=key_source,
                )
                result = policy.verify(case["jws"], now=context["now"], clock_healthy=context["clock_healthy"])
                expected = case["expected"]
                self.assertEqual(result.reason, expected["reason"])
                self.assertEqual(result.stage == 8, expected["valid"])
                self.assertEqual(result.reason == "TP_CLEAR", expected["continue_authorization"])
                if expected["valid"]:
                    self.assertTrue(result.root_verification.valid)
