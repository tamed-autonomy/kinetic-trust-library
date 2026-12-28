"""Installed root boundary with authenticated fixture-body adapter."""
import base64
from decimal import Decimal
import hashlib
import json
import unittest
from pathlib import Path
from importlib.util import find_spec
from kinetic_trust_library.v3.installed_root import AuthenticatedRootInstrument, InstalledRootVerifier
from kinetic_trust_library.v3.installed_root import RootVerificationFailure
from tests.unit.core._v3_root_fixture import RootFixtureAdapter


@unittest.skipUnless(find_spec("rfc8785") and find_spec("jsonschema"), "install v3-proofs")
class InstalledRootTests(unittest.TestCase):
    def test_adapter_operational_errors_are_not_lifecycle_findings(self):
        import rfc8785
        class Broken:
            def verify(self, *args, **kwargs):
                raise ValueError("source unavailable")
        with self.assertRaisesRegex(ValueError, "source unavailable"):
            InstalledRootVerifier(Broken(), "sha256").evaluate(
                b"evidence", context_bytes=rfc8785.dumps({"hop_bound": 4}), evaluated_at=10)

    def test_generation_binding_and_repeating_score_handoff(self):
        import rfc8785
        from kinetic_trust_library.v3.base_trust import calculate_native_base_trust
        vectors = json.loads((Path(__file__).parents[3] / "spec/proposals/external-root-v1.json").read_text())
        body = vectors["instruments"]["attestation"]["body"]
        body["inputs"]["declared_exposure"] = 1
        body["inputs"]["anchored_capacity"] = 3
        class Adapter:
            def verify(self, evidence, **kwargs):
                return AuthenticatedRootInstrument(rfc8785.dumps(body), (), issuer_zone="zone:fixture")
        verifier = InstalledRootVerifier(Adapter(), "sha256")
        context = dict(hop_bound=4, subject_profile="software", lineage="guarantor", generation=7, subject=body["subject"])
        result = verifier.evaluate(b"authenticated fixture", context_bytes=rfc8785.dumps(context), evaluated_at=1800000004)
        standing = calculate_native_base_trust(por_contribution=70, root_score=result.score,
            peer_share=0, peer_score=0, ceilings=dict(generation=100, ial=95, trajectory=100, adversity=100))
        self.assertGreater(standing.base_trust, 70)
        self.assertEqual((result.score_numerator, result.score_denominator), (100, 3))
        for generation in (0, None, True):
            invalid = {**context, "lineage": "independent", "generation": generation}
            assessed = verifier.evaluate(b"authenticated fixture", context_bytes=rfc8785.dumps(invalid), evaluated_at=1800000004)
            self.assertEqual(assessed.score, 0)

    def test_agent_sponsor_stake_follows_its_identity_assurance_level(self):
        import rfc8785
        vectors = json.loads((Path(__file__).parents[3] / "spec/proposals/external-root-v1.json").read_text())
        body = vectors["instruments"]["bond"]["body"]
        self.assertFalse(body["issuer"].startswith("person:"))
        context = rfc8785.dumps(dict(hop_bound=4, subject_profile="software", lineage="sponsored", generation=2,
                                     subject=body["subject"]))

        def score(ial, *, base=80, percentage=25):
            body["inputs"].update(sponsor_e_base=base, stake_percentage=percentage)

            class Adapter:
                def verify(self, *args, **kwargs):
                    return AuthenticatedRootInstrument(rfc8785.dumps(body), (), issuer_zone="zone:fixture",
                                                       sponsor_ial=ial, sponsor_commitments=())
            return InstalledRootVerifier(Adapter(), "sha256").evaluate(
                b"bond", context_bytes=context, evaluated_at=1800000004)

        # KTP-IDENTITY: IAL2 stakes at most 20 E_base and IAL3 at most 50, whoever posts the bond.
        self.assertEqual(score(2).score, 40)
        self.assertEqual(score(3, percentage=50).score, 80)
        self.assertEqual(score(3, base=95, percentage=1).score, Decimal("1.9"))
        # Section 7.1 also bounds the standing that such a sponsor can hold at all.
        for refused in (score(2, base=81, percentage=1), score(3, base=96, percentage=1)):
            self.assertEqual(refused.score, 0)
        for refused in (score(2, percentage=26), score(1), score(None), score(True), score(4)):
            self.assertEqual(refused.score, 0)
            self.assertEqual(json.loads(refused.projection_bytes),
                             dict(kind="none", status="none", reason="invalid_instrument"))

    def test_sponsor_cannot_stake_standing_it_already_committed(self):
        import rfc8785
        from kinetic_trust_library.v3.sponsorship_capital import BondCapital
        vectors = json.loads((Path(__file__).parents[3] / "spec/proposals/external-root-v1.json").read_text())
        body = vectors["instruments"]["bond"]["body"]
        body["inputs"].update(sponsor_e_base=80, stake_percentage=25)  # Stakes 20.
        context = rfc8785.dumps(dict(hop_bound=4, subject_profile="software", lineage="sponsored", generation=2,
                                     subject=body["subject"]))
        opened = body["start_time"]

        def held(name, amount, **changes):
            return BondCapital(name, amount, 0, 1, opened - 100, opened + 100, violated=False, **changes)

        def assess(commitments):
            class Adapter:
                def verify(self, *args, **kwargs):
                    return AuthenticatedRootInstrument(rfc8785.dumps(body), (), issuer_zone="zone:fixture",
                                                       sponsor_ial=3, sponsor_commitments=commitments)
            return InstalledRootVerifier(Adapter(), "sha256").evaluate(
                b"bond", context_bytes=context, evaluated_at=1800000004)

        for commitments in ((), (held("a", 40), held("b", 20)), (held("closed", 50, previously_closed=True),)):
            self.assertEqual(assess(commitments).score, 40)
        # KTP-IDENTITY 6.3: available = E_base - sum of every bond and residual.
        for refused, reason in (((held("a", 40), held("b", "20.1")), "invalid_instrument"),
                                ((held("a", 40), held("a", 1)), "invalid_instrument"),
                                (None, "unverifiable"), ([], "unverifiable")):
            result = assess(refused)
            self.assertEqual((result.score, json.loads(result.projection_bytes)["reason"]), (0, reason))

    @unittest.skipUnless(find_spec("cryptography"), "install v3-proofs")
    def test_published_deterministic_projection_cases(self):
        import rfc8785

        raw = (Path(__file__).parents[3] / "spec/proposals/external-root-v1.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "8fe96541b3b5986d91d2731cbfd839d0887051f1046e83535b55b92da22b364c")
        vectors = json.loads(raw)

        class FixtureSource(RootFixtureAdapter):
            """Verify signed bytes, then apply the modeled authoritative source facts.

            The published cases do not state the sponsor's assurance level.
            """

            def __init__(self, given):
                super().__init__(vectors, sponsor_ial=3)
                self.given = given
                self.event_jws = tuple(vectors["events"][name]["jws"] for name in given["events"])
                if "trusted_issuer" in given:
                    issuer = vectors["instruments"][given["instrument"]]["body"]["issuer"]
                    self.keys = {kid: dict(key, issuer=given["trusted_issuer"]) if key["issuer"] == issuer
                                 else key for kid, key in self.keys.items()}

            def verify(self, evidence, **kwargs):
                authenticated = super().verify(evidence, **kwargs)
                if not self.given.get("authoritative_status_available", True):
                    raise RootVerificationFailure("unverifiable")
                if (self.given.get("authenticated_chain_cycle", False)
                        or not self.given.get("terminator_outside_graph", True)):
                    raise RootVerificationFailure("invalid_instrument")
                return authenticated

        self.assertEqual(len(vectors["projection_cases"]), 46)
        for case in vectors["projection_cases"]:
            with self.subTest(case=case["id"]):
                given = case["given"]
                instrument = vectors["instruments"][given["instrument"]]
                raw = instrument["complete_bytes_base64url"]
                evidence = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
                if not given.get("instrument_present", True):
                    evidence = b""
                if "signature_mutation" in given:
                    envelope = json.loads(evidence)
                    prefix, signature = envelope["instrument_jws"].rsplit(".", 1)
                    data = bytearray(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)))
                    data[0] ^= 1
                    envelope["instrument_jws"] = prefix + "." + base64.urlsafe_b64encode(data).decode().rstrip("=")
                    evidence = rfc8785.dumps(envelope)
                context = {k: v for k, v in given.items() if k in {
                    "hop_bound", "subject_profile", "lineage", "generation", "subject",
                    "proof_exp", "proof_sponsor", "candidate_projection"}}
                verifier = InstalledRootVerifier(FixtureSource(given), "sha256")
                result = verifier.evaluate(evidence, context_bytes=rfc8785.dumps(context), evaluated_at=given["now"])
                self.assertEqual(json.loads(result.projection_bytes), case["expected"]["projection"])
                self.assertEqual(result.score > 0, case["expected"]["rootCreditEligible"])
                self.assertEqual(result.complete_instrument_bytes, evidence)


if __name__ == "__main__": unittest.main()
