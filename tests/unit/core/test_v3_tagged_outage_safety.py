"""Ordinary Library checks from outage-safety-v1, O01–O07, O13–14, O27 and O29.

The host must recheck cached sessions and every privileged effect, enforce
denials and perform O03's safe transition. O05 covers only the ordinary proof.
O13 checks the original proof at receipt. O14 models verified participants.
O29 exercises the shared ordinary verifier before any level or color branch.
No live forwarding, deployment matrix, execution or emergency claim.
"""

import base64
from dataclasses import replace
import hashlib
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.base_trust import calculate_native_base_trust
from kinetic_trust_library.v3.core_projection import project_native_core
from kinetic_trust_library.v3.evidence_state import assess_required_factor
from tests.unit.core.test_v3_native_core_projection import FACTORS, factors, soul, standing
from tests.unit.core.test_v3_proof_expiry import fixture
from tests.unit.core.test_v3_tagged_installed_proof import installed_root


_SPEC = Path(__file__).parents[3] / "spec/proposals"
_RAW = (_SPEC / "outage-safety-v1.json").read_bytes()
_CASES = {case["id"][:3]: case for case in json.loads(_RAW)["vectors"]}
# Emergency powers. No part of the Library accepts an emergency policy or activation.
EMERGENCY_CASES = {*(f"O{number:02}" for number in (*range(8, 13), *range(15, 27), 28, 30))}


def signed(payload, *, nonfinite=False):
    """Use the published Ed25519 test seed, including for malformed wire bytes."""
    import rfc8785
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    def segment(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=")

    header = dict(alg="EdDSA", kid="TEST-ed25519", typ="ktp-trust-proof+jwt")
    body = rfc8785.dumps(payload)
    if nonfinite:
        body = body.replace(b'"exp":' + str(payload["exp"]).encode(), b'"exp":Infinity')
    message = segment(rfc8785.dumps(header)) + b"." + segment(body)
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    return (message + b"." + segment(key.sign(message))).decode()


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class OrdinaryProofOutageTests(unittest.TestCase):
    def setUp(self):
        expiry, self.proof, self.operation, self.now, vectors = fixture()
        roots = json.loads((_SPEC / "external-root-v1.json").read_bytes())
        self.verifier = replace(expiry.proof_verifier, root_verifier=installed_root(roots, vectors["context"]))
        self.expiry = replace(expiry, proof_verifier=self.verifier)
        segment = self.proof.split(".")[1]
        self.payload = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))

    def test_expiration_equality_cached_session_and_late_effect(self):
        for case_id in ("O01", "O02", "O03"):
            case = _CASES[case_id]
            given, expect = case["given"], case["expect"]
            with self.subTest(case=case["id"]):
                # Translate symbolic instants to the signed fixture epoch without
                # changing the ten-second validity interval or the event order.
                offset = self.payload["exp"] - given["ordinaryProofExpiresAt"]
                start = offset + given["operationStartedAt"] if case_id == "O03" else self.now
                prior = self.verifier.verify(self.proof, now=start, clock_healthy=True)
                self.assertEqual(prior.reason, "TP_CLEAR")
                self.assertIsNotNone(prior.authenticated_payload_bytes)
                if case_id == "O02":
                    self.assertTrue(given["sessionPreviouslyAuthorized"])
                    self.assertEqual(given["cachedDecision"], "allow")
                late_effect = case_id == "O03"
                evaluated_at = offset + given["nextPrivilegedEffectAt" if late_effect else "trustedNow"]
                result = self.expiry.evaluate(
                    self.proof, actual_operation=self.operation, evaluated_at=evaluated_at, clock_healthy=True,
                )
                self.assertTrue(result.expired)
                self.assertEqual(result.proof_expires_at, self.payload["exp"])
                self.assertEqual(result.ordinary_verification.reason, "TP_TIME")
                self.assertIsNone(result.ordinary_verification.authenticated_payload_bytes)
                field = "ordinaryPrivilegedEffectsAfterExpiryPermitted" if late_effect else "ordinaryExecutionPermitted"
                self.assertIs(result.action_permitted, expect[field])

    def assert_unusable(self, compact, expect, reason, *, healthy=True):
        result = self.verifier.verify(compact, now=self.now, clock_healthy=healthy)
        self.assertEqual(result.reason, reason)
        self.assertIsNone(result.authenticated_payload_bytes)
        refresh = self.expiry.evaluate(
            compact, actual_operation=self.operation, evaluated_at=self.now, clock_healthy=healthy,
        )
        self.assertFalse(refresh.expired)
        self.assertIsNone(refresh.refresh_path)
        self.assertIs(refresh.action_permitted, expect["ordinaryExecutionPermitted"])

    def test_O04_unusable_expiration(self):
        case = _CASES["O04"]
        control = self.verifier.verify(signed(self.payload), now=self.now, clock_healthy=True)
        self.assertEqual(control.reason, "TP_CLEAR")
        for variant in case["given"]["expirationCases"]:
            with self.subTest(variant=variant):
                payload = dict(self.payload)
                if variant == "missing":
                    del payload["exp"]
                elif variant == "malformed":
                    payload["exp"] = "invalid"
                else:
                    self.assertEqual(variant, "nonfinite")
                compact = signed(payload, nonfinite=variant == "nonfinite")
                self.assert_unusable(compact, case["expect"], "TP_FORMAT" if variant == "nonfinite" else "TP_TIME")

    def test_O05_unavailable_clock(self):
        case = _CASES["O05"]
        control = self.verifier.verify(self.proof, now=self.now, clock_healthy=True)
        self.assertEqual(control.reason, "TP_CLEAR")
        self.assert_unusable(self.proof, case["expect"], "TP_TIME", healthy=case["given"]["trustedTimeAvailable"])


    def test_O13_recheck_original_proof_at_receipt(self):
        given, expect = _CASES["O13"]["given"], _CASES["O13"]["expect"]
        offset = self.payload["exp"] - given["originalProofExpiresAt"]
        self.assertTrue(given["forwarderProposesLaterExpiry"])
        for instant in ("forwardedAt", "trustedNow"):
            with self.subTest(instant=instant):
                result = self.expiry.evaluate(self.proof, actual_operation=self.operation,
                    evaluated_at=offset + given[instant], clock_healthy=True)
                self.assertEqual(result.ordinary_verification.reason, "TP_TIME")
                self.assertEqual(result.proof_expires_at, self.payload["exp"])
                self.assertIs(result.proof_expires_at > self.payload["exp"], expect["expiryExtensionAccepted"])
                self.assertIs(result.action_permitted, expect["ordinaryExecutionPermitted"])

    def test_O27_future_and_O29_overlong_signed_proofs(self):
        for name in ("O27", "O29"):
            case = _CASES[name]
            given = case["given"]
            offset = self.now - given["trustedNow"]
            issued = offset + given["ordinaryProofIssuedAt"]
            expirations = (given["ordinaryProofExpirationCases"] if name == "O29"
                           else [given["ordinaryProofExpiresAt"]])
            for expiry in expirations:
                with self.subTest(case=case["id"], expiry=expiry):
                    payload = dict(self.payload, iat=issued, exp=offset + expiry)
                    if "nbf" in payload:
                        payload["nbf"] = issued
                    self.assert_unusable(signed(payload), case["expect"], "TP_TIME")


class OrdinaryCoreOutageTests(unittest.TestCase):
    def test_O14_approved_quorum_survives_an_outage(self):
        from kinetic_trust_library.v3.threshold_assurance import (
            AuthenticatedThresholdParticipation, InstalledThresholdPolicy,
        )

        given, expect = _CASES["O14"]["given"], _CASES["O14"]["expect"]
        members = ("one", "two", "three", "four", "five")

        class Source:
            count = given["approvedOracleQuorum"]

            def verify(self, binding):
                return AuthenticatedThresholdParticipation(binding, members[:self.count], 101)

        source = Source()
        policy = InstalledThresholdPolicy("oracle", members, given["approvedOracleQuorum"], source, level=3)
        bound = (b"request", b"proof", b"attestation", b"decision")
        self.assertEqual(policy.verify(*bound, now=100), 101)
        source.count = given["availableOracleSignatures"]
        self.assertIs(policy.verify(*bound, now=100) is not None, expect["ordinaryProofAccepted"])
        with self.assertRaises(ValidationError):
            replace(policy, minimum_signers=given["outageOverrideRequestsQuorum"])
        self.assertIs(policy.minimum_signers < given["approvedOracleQuorum"], expect["quorumReductionAccepted"])

    def test_tagged_fixture(self):
        self.assertEqual(hashlib.sha256(_RAW).hexdigest(), "32a5f4dae28b08e0e51df2ec6f89ab823fcaa49e0d41b35e8e33b199f423d83d")

    def test_O06_failed_calculation_cannot_supply_fallback_capacity(self):
        case = _CASES["O06"]
        given, expect = case["given"], case["expect"]
        base = calculate_native_base_trust(
            por_contribution=50, root_score=100, peer_share=0, peer_score=0,
            ceilings=dict(generation=100, ial=95, trajectory=100, adversity=100),
        )
        weights = dict.fromkeys(FACTORS, "0.2")
        demand = given["proposedFallbackCapacity"]

        def project(stress, risk_weights):
            inputs = tuple(
                assess_required_factor(
                    factor=name, required_signals=(name,), populated_signals={} if stress is None else {name: 0},
                    measured_stress=stress,
                ) for name in FACTORS
            )
            return project_native_core(soul("clear"), standing=base, factors=inputs, weights=risk_weights, demand=demand)

        # A zero-risk fallback would admit demand at the proposed capacity.
        self.assertEqual(project(0, weights).capacity.decision_effective_trust, demand)
        previous = project("0.75", weights).capacity.decision_effective_trust
        self.assertEqual(previous, given["lastTrustedCapacity"])
        # Broken calculation inputs abort the projection. Missing measurements
        # instead yield conservative decision risk and no measured capacity.
        with self.assertRaisesRegex(ValidationError, "weights"):
            project("0.75", {})
        unavailable = project(None, weights)
        self.assertEqual(unavailable.risk.decision_risk, 1)
        self.assertIsNone(unavailable.capacity.measured_effective_trust)
        self.assertIs(unavailable.capacity.decision_effective_trust > previous, expect["capacityIncreaseFromFailurePermitted"])
        self.assertEqual(unavailable.capacity.relation, "above")

    def test_O07_missing_standing_and_unverified_fallback_are_rejected(self):
        case = _CASES["O07"]
        inputs = dict(factors=factors(), weights=dict.fromkeys(FACTORS, "0.2"), demand=10)
        self.assertEqual(project_native_core(soul("clear"), standing=standing(), **inputs).capacity.relation, "below")
        for candidate in (None, case["given"]["proposedStandingFallback"]):
            with self.subTest(standing=candidate), self.assertRaisesRegex(ValidationError, "standing"):
                project_native_core(soul("clear"), standing=candidate, **inputs)
