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

    def test_the_repair_account_is_calculated_once_for_each_evaluation(self):
        """The core reading and the breach gate need it. The next evaluation begins anew."""
        from unittest.mock import patch
        from kinetic_trust_library.v3 import installed_ambient_repair as ambient
        installed = self.deployment()
        self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        asked, real = [], installed.policy.ambient_verifier.context_source.resolve
        with (patch.object(installed.policy.ambient_verifier.context_source, "resolve",
                           lambda **question: asked.append(question) or real(**question), create=True),
              patch.object(ambient, "read_ledger", wraps=ambient.read_ledger) as work):
            for turn in (1, 2):
                result = installed.again()
                self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
                self.assertEqual((len(asked), work.call_count), (2 * turn, turn))

    def test_a_ledger_that_changes_within_an_evaluation_counts(self):
        installed = self.deployment()
        self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        source = installed.policy.ambient_verifier.context_source
        real = source.resolve

        def unknown_rate():
            source.state["reproduction_at_idle"] = None

        def gone():
            raise OSError

        for change, reason in ((unknown_rate, "AMBIENT_INPUT_UNAVAILABLE"), (gone, "AMBIENT_UNAVAILABLE")):
            asked = []

            def resolve(**question):
                asked.append(question)
                if len(asked) == 2:
                    change()
                return real(**question)

            kept = dict(source.state)
            source.resolve = resolve
            with self.subTest(reason=reason):
                self.assertEqual(installed.again().reason, reason)
            source.state.clear()
            source.state.update(kept)


if __name__ == "__main__":
    unittest.main()
