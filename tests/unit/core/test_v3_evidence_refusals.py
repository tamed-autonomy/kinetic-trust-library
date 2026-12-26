"""Malformed, contradictory or premature evidence never reads as acceptable."""
from dataclasses import replace
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class EvidenceRefusalTests(unittest.TestCase):
    def installed(self, **options):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        return NativeDeployment(**options)

    def test_malformed_required_ceiling_does_not_match_a_missing_one(self):
        import rfc8785
        installed = self.installed()
        issued = installed.issue()
        verifier = installed.proof_verifier(installed.core()[1].roots)
        context = json.loads(verifier.expected_context_bytes)
        for value in (None, "90", True):
            changed = replace(verifier, expected_context_bytes=rfc8785.dumps(
                dict(context, required_ceilings={"undeclared": value})))
            with self.subTest(value=value):
                self.assertEqual(changed.verify(issued.compact, now=1000, clock_healthy=True).reason, "TP_INVARIANT")

    def test_signer_never_sees_claims_that_break_a_proof_invariant(self):
        import rfc8785
        from kinetic_trust_library.v3.native_issuance import InstalledProofIssuer
        installed = self.installed()
        source = installed.claims()[0]
        claims = json.loads(source.produce(evaluated_at=1000))
        claims["ktp"]["e_trust"] = claims["ktp"]["e_base"] + 1
        signed = []

        class Changed:
            def produce(self, *, evaluated_at):
                return rfc8785.dumps(claims)

        class Signer:
            def sign(self, signing_input, **kwargs):
                signed.append(signing_input)
                return installed.sign(signing_input)
        issuer = InstalledProofIssuer(Changed(), Signer(), installed.proof_verifier(source.standing.roots),
                                      "EdDSA", installed.key["kid"])
        with self.assertRaisesRegex(ValidationError, "TP_INVARIANT"):
            issuer.issue(now=1000, clock_healthy=True)
        self.assertEqual(signed, [])

    def test_repeat_breach_keeps_the_reduction_applied_before_it(self):
        from tests.unit.core.test_v3_installed_repair import fixture
        verifier, state, operation, profile, _ = fixture()
        evaluate = lambda: verifier.evaluate(actual_operation=operation, evaluated_at=1000, clock_healthy=True)
        first = state["breaches"][0]
        first.update(record_facts=None, previous_delta="0.4")
        state["breaches"].append(dict(first, breach_anchor="sha256:" + "7" * 64, breached_at=950, previous_delta="0"))
        with self.assertRaisesRegex(ValidationError, "earlier breach"):
            evaluate()
        state["breaches"][1]["previous_delta"] = "0.4"
        self.assertEqual(evaluate().standing_ceiling, 48)
        state["breaches"].reverse()
        self.assertEqual(evaluate().standing_ceiling, 48)

    def test_geometry_profile_may_name_an_immutable_baseline(self):
        import rfc8785
        installed = self.installed()
        original = installed.geometry_profile
        for release, accepted in (("v3.0.0", True), ("unreleased-v3.0.0", True), ("main", False), ("v2.1.0", False),
                                  ("v3.0.0-draft", False), ("latest", False), ("", False)):
            installed.geometry_profile = lambda: dict(original(), release=release)
            with self.subTest(release=release):
                if accepted:
                    self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
                else:
                    with self.assertRaisesRegex(ValidationError, "geometry profile"):
                        installed.evaluate()


if __name__ == "__main__":
    unittest.main()
