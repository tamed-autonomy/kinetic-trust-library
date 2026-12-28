"""Trust velocity: the change of E_trust per second (KTP-CORE 4.4 and 8.3)."""
from dataclasses import replace
from decimal import Decimal
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3 import api

AGENT = "agent:guarantor:7gen:optimized:a1b2c3d4"


def measured(trust, at, **changes):
    return replace(api.AuthenticatedTrustMeasurement(AGENT, "zone:alpha", "sha256:" + "a" * 64, Decimal(str(trust)), at), **changes)


class TrustVelocityTests(unittest.TestCase):
    def test_velocity_is_points_per_second_and_falls_below_zero_when_trust_does(self):
        # KTP-AUDIT shows a fall from 88 to 72 with velocity -3.2, which is 5 seconds.
        for first, then, seconds, expected in ((88, 72, 5, "-3.2"), (72, 88, 5, "3.2"), (50, 50, 9, "0"), (0, 100, 1, "100")):
            with self.subTest(first=first, then=then):
                self.assertEqual(api.calculate_trust_velocity(measured(first, 100), measured(then, 100 + seconds)), Decimal(expected))

    def test_rounding_never_makes_conditions_look_better(self):
        self.assertEqual(api.calculate_trust_velocity(measured(10, 0), measured(20, 3)), Decimal("3.333333333333"))
        self.assertEqual(api.calculate_trust_velocity(measured(20, 0), measured(10, 3)), Decimal("-3.333333333334"))

    def test_two_scores_of_one_second_have_no_velocity(self):
        self.assertIsNone(api.calculate_trust_velocity(measured(10, 5), measured(20, 5)))

    def test_only_scores_of_one_agent_in_one_zone_and_deployment_compare(self):
        for change in (dict(subject="agent:guarantor:7gen:optimized:ffffffff"), dict(zone="zone:beta"),
                       dict(deployment_digest="sha256:" + "b" * 64), dict(measured_at=101)):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                api.calculate_trust_velocity(measured(10, 5, **change), measured(20, 100))
        with self.assertRaises(ValidationError):
            api.calculate_trust_velocity(measured(10, 5), 20)

    def test_a_measurement_is_a_real_score_of_software(self):
        """KTP-CORE 5.1.1 gives a person no trust velocity."""
        for change in (dict(subject="person:root"), dict(subject=""), dict(zone=None), dict(deployment_digest=b"x"),
                       dict(effective_trust=101), dict(effective_trust=None), dict(effective_trust=True),
                       dict(measured_at=-1), dict(measured_at=1.5)):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                measured(10, 5, **change)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class NativeTrustVelocityTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.core._v3_native_fixture import NativeDeployment, digest
        self.installed = NativeDeployment()
        self.now_measured = json.loads(self.installed.issue().payload_bytes)["ktp"]["e_trust"]
        self.previous = measured(30, 990, deployment_digest=digest(self.installed.deployment))
        self.expected = api.calculate_trust_velocity(
            self.previous, replace(self.previous, effective_trust=Decimal(str(self.now_measured)), measured_at=1000))

    def claims(self):
        return json.loads(self.installed.issue().payload_bytes)["ktp"]

    def test_proof_carries_the_velocity_since_the_previous_score(self):
        self.assertNotIn("de_dt", self.claims())
        self.installed.previous_measurement = self.previous
        self.assertEqual(Decimal(str(self.claims()["de_dt"])), self.expected)
        self.assertLess(self.expected, 0)

    def test_a_proof_without_a_score_has_no_velocity(self):
        self.installed.previous_measurement = self.previous
        self.installed.soul = "veto"
        claims = self.claims()
        self.assertEqual((claims["gate_state"], claims["e_trust"]), ("veto", None))
        self.assertNotIn("de_dt", claims)
        self.installed.soul, self.installed.previous_measurement = "clear", replace(self.previous, measured_at=1000)
        self.assertNotIn("de_dt", self.claims())

    def test_claims_refuse_another_agents_score(self):
        for change in (dict(subject="agent:guarantor:7gen:optimized:ffffffff"), dict(zone="zone:beta"),
                       dict(deployment_digest="sha256:" + "b" * 64), dict(measured_at=1001)):
            self.installed.previous_measurement = replace(self.previous, **change)
            with self.subTest(change=change), self.assertRaisesRegex(ValidationError, "trust measurement"):
                self.installed.claims()
        self.installed.previous_measurement = 30
        with self.assertRaisesRegex(ValidationError, "trust measurement"):
            self.installed.claims()

    def test_refusal_names_the_velocity_up_to_the_live_score(self):
        self.installed.delay = 2
        self.installed.live_stress = dict.fromkeys(self.installed.deployment["risk_factors"], 0.5)
        result = self.installed.evaluate()
        self.assertEqual(result.reason, "TRUST_INSUFFICIENT")
        live = json.loads(result.live_reading_bytes)["capacity"]["E"]
        change = Decimal(str(live)) - Decimal(str(self.now_measured))
        self.assertLess(change, 0)
        self.assertAlmostEqual(result.trust_velocity, change / 2, 11)

    def test_refusal_before_a_live_score_uses_the_signed_velocity(self):
        self.installed.previous_measurement = self.previous
        self.installed.delay = 2
        self.installed.demand = 28
        result = self.installed.evaluate()
        self.assertEqual((result.reason, result.live_reading_bytes), ("NATIVE_EVALUATION_RESTRICTED", None))
        self.assertEqual(result.trust_velocity, self.expected)

    def test_nothing_measured_gives_no_velocity(self):
        self.assertIsNone(self.installed.evaluate().trust_velocity)
        self.installed.previous_measurement = self.previous
        self.assertEqual(self.installed.evaluate().trust_velocity, self.expected)
        self.installed.live_revoked = True
        self.assertIsNone(self.installed.evaluate().trust_velocity)


if __name__ == "__main__":
    unittest.main()
