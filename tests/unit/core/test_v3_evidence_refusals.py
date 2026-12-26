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

    def test_live_soul_veto_is_reported_before_a_missing_adjudication(self):
        from tests.unit.core.test_v3_adjudication import fixture
        installed = self.installed()
        gate = lambda policy: replace(policy, adjudication_verifier=fixture(installed.operation, installed.deployment)["verifier"])
        self.assertEqual(installed.evaluate(change_policy=gate).reason, "ADJ_GATE_UNSATISFIED")
        installed.live_soul = "veto"
        result = installed.evaluate(change_policy=gate)
        self.assertEqual((result.reason, result.supervision), ("SOVEREIGNTY_CONSTRAINT", "silent_veto"))

    def test_valid_result_names_every_check_that_was_not_installed(self):
        installed = self.installed()
        result = installed.evaluate()
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        self.assertEqual(result.checks_not_installed, (
            "adjudication", "ambient", "federation", "normative_demand", "readiness_threshold", "repair"))
        self.assertNotIn("federation", self.installed(federated=True).evaluate().checks_not_installed)

    def test_source_outages_give_a_recorded_restrictive_result(self):
        installed = self.installed()

        class Outage:
            def __getattr__(self, name):
                if name.startswith("__"):
                    raise AttributeError(name)

                def fail(*args, **kwargs):
                    raise ConnectionError("fixture outage")
                return fail

        def association(policy, **changes):
            changed = replace(policy.association_verifier, **changes)
            return replace(policy, association_verifier=changed)

        def readiness(policy):
            inner = replace(policy.readiness_verifier.readiness_verifier, adapter=Outage())
            return replace(policy, readiness_verifier=replace(policy.readiness_verifier, readiness_verifier=inner))
        cases = {
            "RB_CONTEXT": lambda p: association(p, invocation_adapter=Outage()),
            "RB_REPLAY_STATE": lambda p: association(p, replay_adapter=Outage()),
            "READINESS_UNAVAILABLE": readiness,
            "DG_REPRODUCTION_UNAVAILABLE": lambda p: replace(p, local_geometry_verifier=replace(
                p.local_geometry_verifier, reproduction_adapter=Outage())),
            "BOUNDARY_UNAVAILABLE": lambda p: replace(p, boundary_verifier=replace(
                p.boundary_verifier, context_source=Outage())),
            "SOFTWARE_SOURCE_UNAVAILABLE": lambda p: replace(p, software_source=Outage()),
        }
        for reason, change in cases.items():
            with self.subTest(reason=reason), self.assertLogs("kinetic_trust_library.v3", "WARNING") as logged:
                result = installed.evaluate(change_policy=change)
                self.assertEqual(len(logged.records), 1)
                self.assertNotIn("fixture outage", logged.output[0])
                self.assertEqual((result.reason, result.supervision, result.expires_at), (reason, "silent_veto", None))

    def test_key_source_outage_leaves_the_key_untrusted(self):
        import rfc8785
        installed = self.installed()
        issued = installed.issue()

        def unreachable(**kwargs):
            raise ConnectionError("fixture outage")
        verifier = replace(installed.proof_verifier(installed.core()[1].roots),
                           trusted_keys_bytes=rfc8785.dumps({}), key_source=unreachable)
        with self.assertLogs("kinetic_trust_library.v3", "WARNING"):
            result = verifier.verify(issued.compact, now=1000, clock_healthy=True)
        self.assertEqual((result.reason, result.authenticated_payload_bytes), ("TP_KEY_UNTRUSTED", None))

    def test_expired_proof_is_recognised_with_a_live_key_source(self):
        import rfc8785
        from kinetic_trust_library.v3.complete_proof_verifier import AuthenticatedProofKeys
        from tests.unit.core.test_v3_proof_expiry import fixture
        verifier, proof, operation, now, _ = fixture()
        static = verifier.proof_verifier

        def keys(*, issuer, zone, evaluated_at):
            return AuthenticatedProofKeys(issuer, zone, evaluated_at, static.trusted_keys_bytes, None)
        live = replace(verifier, proof_verifier=replace(static, trusted_keys_bytes=rfc8785.dumps({}), key_source=keys))
        result = live.evaluate(proof, actual_operation=operation, evaluated_at=now + 10, clock_healthy=True)
        self.assertTrue(result.expired)
        self.assertEqual(result.proof_expires_at, now + 10)


if __name__ == "__main__":
    unittest.main()
