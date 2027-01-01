"""Capacity lost after the proof was issued is reported as lost capacity (KTP-CORE 6.7 and 6.11)."""
from importlib.util import find_spec
import json
import unittest

UNIT = "urn:ktp:unit:action-risk-points"


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class LostCapacityTests(unittest.TestCase):
    def evaluate(self, *, stress=None, **changes):
        """Issue at E 30 for A 24, then read the environment again."""
        from tests.unit.core._v3_native_fixture import NativeDeployment, history
        native = NativeDeployment()
        native.history = history((100, 0.9, "CRISIS", 0.999))
        native.demand = 24
        if stress is not None:
            native.live_stress = stress if type(stress) is dict else dict.fromkeys(native.deployment["risk_factors"], stress)
        for name, value in changes.items():
            setattr(native, name, value)
        return native.evaluate()

    def reading(self, result):
        return json.loads(result.live_reading_bytes)

    def test_lost_capacity_is_not_called_a_tier_change(self):
        result = self.evaluate(stress=.22)
        self.assertEqual((result.reason, result.supervision), ("TRUST_INSUFFICIENT", "silent_veto"))
        self.assertIsNone(result.expires_at)

    def test_the_refusal_carries_the_numbers_it_used(self):
        result = self.evaluate(stress=.22)
        self.assertEqual(self.reading(result), dict(
            evaluated_at=1000, risk=.22, undefined_inputs=[],
            capacity=dict(A=24, E=23.4, unit=UNIT, capacityKnown=True, relation="over")))
        # The geometry is still the signed evidence from before the change.
        self.assertEqual(json.loads(result.canonical_geometry_bytes)["capacity"]["E"], 30)

    def test_the_reading_and_the_geometry_write_the_same_numbers(self):
        """The same inputs give the same risk and E, so the two records can be compared."""
        from tests.unit.core._v3_native_fixture import NativeDeployment, history
        for step in range(1, 9):
            native = NativeDeployment()
            native.history, native.demand = history((97, 0.913, "CRISIS", 0.997)), 5
            native.stress = {name: 1 / (6 + step + place) for place, name in enumerate(native.deployment["risk_factors"])}
            result = native.evaluate()
            with self.subTest(step=step):
                self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
                geometry = json.loads(result.canonical_geometry_bytes)
                self.assertEqual(self.reading(result)["capacity"], geometry["capacity"])
                proof = json.loads(result.association.proof_verification.authenticated_payload_bytes)["ktp"]
                self.assertEqual(self.reading(result)["risk"], proof["r"])

    def test_a_margin_at_the_veto_line_is_insufficient_trust(self):
        result = self.evaluate(stress=.2)
        self.assertEqual(result.reason, "TRUST_INSUFFICIENT")
        self.assertEqual(self.reading(result)["capacity"], dict(A=24, E=24, unit=UNIT, capacityKnown=True, relation="within"))

    def test_no_capacity_left_is_relation_zero(self):
        self.assertEqual(self.reading(self.evaluate(stress=1))["capacity"]["relation"], "zero")

    def test_an_unknown_factor_is_named_and_its_capacity_is_called_an_estimate(self):
        result = self.evaluate(stress={"evidence_density": None})
        self.assertEqual(result.reason, "TRUST_INSUFFICIENT")
        reading = self.reading(result)
        # 21.3 is what the highest stress of this factor leaves of 30.
        self.assertEqual(reading["capacity"], dict(A=24, E=21.3, unit=UNIT, capacityKnown=False, relation="over"))
        self.assertIn("evidence_density", {item["name"] for item in reading["undefined_inputs"]})

    def test_a_tier_refusal_keeps_its_reason_and_shows_enough_capacity(self):
        result = self.evaluate(action_class="Admin (security)")
        self.assertEqual(result.reason, "SOFTWARE_TIER_RESTRICTED")
        self.assertEqual(self.reading(result)["capacity"]["relation"], "within")

    def test_a_permitted_result_carries_its_reading(self):
        result = self.evaluate()
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        self.assertEqual(self.reading(result)["capacity"], dict(A=24, E=30, unit=UNIT, capacityKnown=True, relation="within"))

    def test_a_stop_before_the_reading_carries_none(self):
        result = self.evaluate(live_soul="veto")
        self.assertEqual(result.reason, "SOVEREIGNTY_CONSTRAINT")
        self.assertIsNone(result.live_reading_bytes)


if __name__ == "__main__":
    unittest.main()
