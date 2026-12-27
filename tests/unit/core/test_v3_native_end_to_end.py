"""Raw evidence through a signed proof to a native evaluation, with no canned step."""
from decimal import Decimal
from importlib.util import find_spec
import json
import unittest


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class NativeEndToEndTests(unittest.TestCase):
    def deployment(self, **options):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        return NativeDeployment(**options)

    def test_exactly_representable_history_is_evaluated(self):
        from tests.unit.core._v3_native_fixture import history
        installed = self.deployment()
        installed.history = history((100, 0.9, "CRISIS", 0.999))
        result = installed.evaluate()
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        self.assertEqual(json.loads(installed.issued.payload_bytes)["ktp"]["e_trust"], 30)

    def test_ordinary_history_and_stress_reach_a_valid_evaluation(self):
        # log10 of an ordinary history is irrational; a deployment cannot choose its past.
        installed = self.deployment()
        installed.stress = dict(evidence_density=0.123, adversarial_pressure=0.0471)
        result = installed.evaluate()
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        claims = json.loads(installed.issued.payload_bytes)["ktp"]
        core = installed.core()[0]
        self.assertLessEqual(Decimal(str(claims["e_base"])), core.standing.base_trust)
        self.assertLessEqual(Decimal(str(claims["e_trust"])), core.capacity.measured_effective_trust)
        self.assertGreaterEqual(Decimal(str(claims["r"])), core.risk.measured_risk)
        self.assertLess(core.capacity.measured_effective_trust - Decimal(str(claims["e_trust"])), Decimal("1e-9"))


if __name__ == "__main__":
    unittest.main()
