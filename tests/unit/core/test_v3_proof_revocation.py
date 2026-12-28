"""A Trust Proof can be revoked before it expires (KTP-ORACLE, Revocation)."""
from dataclasses import replace
from importlib.util import find_spec
import unittest

from kinetic_trust_library.errors import ValidationError

NOW = 1000


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class ProofRevocationTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        self.installed = NativeDeployment()

    def verifier(self, answer):
        """Install one revocation answer and keep every question it was asked."""
        self.asked = []

        def source(**question):
            self.asked.append(question)
            return answer(**question)
        return replace(self.installed.proof_verifier(self.installed.core()[1].roots), revocation_source=source)

    @staticmethod
    def status(*, issuer, zone, jti, evaluated_at, revoked=False, **changes):
        from kinetic_trust_library import AuthenticatedProofStatus
        return replace(AuthenticatedProofStatus(issuer, zone, jti, evaluated_at, revoked), **changes)

    def test_revoked_proof_is_invalid_before_its_gate_is_read(self):
        issued = self.installed.issue()
        for revoked, stage, reason in ((False, 8, "TP_CLEAR"), (True, 7, "TP_PROOF_REVOKED")):
            with self.subTest(revoked=revoked):
                verifier = self.verifier(lambda **question: self.status(**question, revoked=revoked))
                result = verifier.verify(issued.compact, now=NOW, clock_healthy=True)
                self.assertEqual((result.stage, result.reason), (stage, reason))
                self.assertEqual(self.asked, [dict(
                    issuer="https://oracle.example.com", zone="zone:alpha", jti="native-fixture-proof", evaluated_at=NOW)])

    def test_missing_current_revocation_state_prevents_use(self):
        """Trust Proof section 4: missing current revocation state MUST prevent use."""
        issued = self.installed.issue()

        def outage(**question):
            raise ConnectionError("fixture outage")
        answers = dict(
            nothing=lambda **q: None, label=lambda **q: "valid", mapping=lambda **q: dict(q, revoked=False),
            stale=lambda **q: self.status(**q, checked_at=NOW - 1), future=lambda **q: self.status(**q, checked_at=NOW + 1),
            other_proof=lambda **q: self.status(**q | dict(jti="another-proof")),
            other_issuer=lambda **q: self.status(**q | dict(issuer="https://other.example.com")),
            other_zone=lambda **q: self.status(**q | dict(zone="zone:beta")),
            not_boolean=lambda **q: self.status(**q, revoked=0))
        for name, answer in answers.items():
            with self.subTest(answer=name), self.assertNoLogs("kinetic_trust_library.v3"):
                result = self.verifier(answer).verify(issued.compact, now=NOW, clock_healthy=True)
                self.assertEqual((result.stage, result.reason), (7, "TP_REVOCATION_STATE"))

        def rejecting(**question):
            raise ValidationError("contradictory revocation list")
        self.assertEqual(self.verifier(rejecting).verify(issued.compact, now=NOW, clock_healthy=True).reason,
                         "TP_REVOCATION_STATE")
        with self.assertLogs("kinetic_trust_library.v3", "WARNING") as logged:
            result = self.verifier(outage).verify(issued.compact, now=NOW, clock_healthy=True)
        self.assertEqual((result.stage, result.reason), (7, "TP_REVOCATION_STATE"))
        self.assertNotIn("fixture outage", logged.output[0])

    def test_an_earlier_failure_keeps_its_published_reason(self):
        issued = self.installed.issue()
        revoked = lambda **question: self.status(**question, revoked=True)
        self.assertEqual(self.verifier(revoked).verify(issued.compact, now=2000, clock_healthy=True).reason, "TP_TIME")
        unrooted = replace(self.verifier(revoked), root_verifier=lambda payload, now: False)
        self.assertEqual(unrooted.verify(issued.compact, now=NOW, clock_healthy=True).reason, "TP_INVARIANT")
        self.assertEqual(self.asked, [])

    def test_source_must_be_installable(self):
        for source in ("https://oracle.example.com/revoked", ("native-fixture-proof",), False):
            with self.subTest(source=source), self.assertRaisesRegex(ValidationError, "revocation"):
                replace(self.installed.proof_verifier(self.installed.core()[1].roots), revocation_source=source)

    def test_signer_never_signs_a_revoked_proof_identifier(self):
        from kinetic_trust_library import InstalledProofIssuer
        signed = []

        class Signer:
            def sign(signer, signing_input, **kwargs):
                signed.append(signing_input)
                return self.installed.sign(signing_input)
        issuer = InstalledProofIssuer(
            self.installed.claims()[0], Signer(), self.verifier(lambda **q: self.status(**q, revoked=True)),
            "EdDSA", self.installed.key["kid"])
        with self.assertRaisesRegex(ValidationError, "TP_PROOF_REVOKED"):
            issuer.issue(now=NOW, clock_healthy=True)
        self.assertEqual(signed, [])

    def test_proof_revoked_after_issuance_stops_the_action(self):
        self.assertEqual(self.installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        self.installed.live_revoked = True
        result = self.installed.evaluate()
        self.assertEqual((result.reason, result.association.proof_reason), ("RB_PROOF", "TP_PROOF_REVOKED"))
        self.assertEqual(result.supervision, "silent_veto")

    def test_evaluator_requires_a_revocation_source(self):
        def without(policy):
            proof = replace(policy.association_verifier.proof_verifier, revocation_source=None)
            return replace(
                policy, association_verifier=replace(policy.association_verifier, proof_verifier=proof),
                readiness_verifier=replace(policy.readiness_verifier, proof_verifier=proof),
                local_geometry_verifier=replace(policy.local_geometry_verifier, proof_verifier=proof))
        result = self.installed.evaluate(change_policy=without)
        self.assertEqual((result.reason, result.supervision), ("PROOF_REVOCATION_REQUIRED", "silent_veto"))
        self.assertIn("proof_revocation", result.checks_not_installed)
        self.assertNotIn("proof_revocation", self.installed.evaluate().checks_not_installed)


if __name__ == "__main__":
    unittest.main()
