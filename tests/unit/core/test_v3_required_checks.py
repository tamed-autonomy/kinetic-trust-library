"""Checks a deployment cannot leave out."""
from dataclasses import replace
from importlib.util import find_spec
import json
import unittest


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class RequiredCheckTests(unittest.TestCase):
    def installed(self, **options):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        return NativeDeployment(**options)

    def test_missing_breach_policies_refuse_every_action(self):
        """KTP-REPAIR (Standing) and KTP-CORE 6.8: an unasked breach question permits nothing."""
        for absent in (("repair_verifier",), ("ambient_verifier",), ("repair_verifier", "ambient_verifier")):
            with self.subTest(absent=absent):
                result = self.installed().evaluate(
                    change_policy=lambda policy: replace(policy, **dict.fromkeys(absent)))
                self.assertEqual((result.reason, result.supervision, result.expires_at),
                                 ("REPAIR_POLICY_REQUIRED", "silent_veto", None))

    def test_soul_stop_is_reported_before_a_missing_breach_policy(self):
        installed = self.installed()
        installed.live_soul = "veto"
        result = installed.evaluate(change_policy=lambda policy: replace(policy, repair_verifier=None))
        self.assertEqual(result.reason, "SOVEREIGNTY_CONSTRAINT")

    def test_new_zone_uses_its_declared_capacity(self):
        installed = self.installed()
        result = installed.evaluate()
        self.assertEqual((result.reason, result.supervision), ("NATIVE_PREREQUISITES_VALID", "stable"))
        self.assertIsNone(result.ambient.capacity.demonstrated_capacity)
        self.assertEqual(result.ambient.capacity.effective_capacity, 4)

    def test_zone_that_declares_no_capacity_is_refused(self):
        """Official case BR23, through the whole evaluator."""
        installed = self.installed()
        installed.zone.change_ambient_profile(declared_capacity=None)
        result = installed.evaluate()
        self.assertEqual((result.reason, result.supervision), ("RB_GATE", "silent_veto"))
        self.assertIsNone(json.loads(installed.issued.payload_bytes)["ktp"]["e_trust"])
        self.assertIsNone(installed.core()[0].environment_assessment.ambient.capacity.effective_capacity)

    def test_unreconciled_breach_is_refused(self):
        from tests.unit.core.test_v3_installed_repair import fixture
        installed = self.installed()
        installed.live_breach = dict(fixture()[1]["breaches"][0], record_facts=None)
        self.assertEqual(installed.evaluate().reason, "REPAIR_UNRECONCILED")


if __name__ == "__main__":
    unittest.main()
