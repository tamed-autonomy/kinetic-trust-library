"""Checks a deployment cannot leave out: breach state, repair capacity and 2-of-3 signing."""
from dataclasses import replace
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError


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

    def test_an_open_breach_ends_the_use_of_an_untested_declaration(self):
        """The windows deny a backlog that the carried stock shows."""
        installed = self.installed()
        current = installed.zone.ambient_state["current"]
        name = next(iter(current["prior_stock_by_class"]))
        current["prior_stock_by_class"][name] = current["prior_stock"] = 1
        self.assertEqual(installed.evaluate().reason, "RB_GATE")
        ambient = installed.core()[0].environment_assessment.ambient
        self.assertEqual(ambient.capacity.effective_capacity, 0)
        self.assertEqual({key: value.effective_capacity for key, value in ambient.class_capacities},
                         {key: 0 if key == name else 4 for key in current["prior_stock_by_class"]})

    def test_a_breach_that_arrives_now_counts_as_open(self):
        """KTP-REPAIR 5.4: the stock changes by arrival, not only by what was carried over."""
        installed = self.installed()
        zone = installed.zone
        zone.change_ambient_profile(single_lineage_share=1)
        name, other = list(zone.ambient_state["current"]["prior_stock_by_class"])[:2]
        arrivals = zone.ambient_state["current"]["arrivals"]
        arrivals.append(dict(lineage="lineage:new", counts={name: 1}))
        self.assertEqual(installed.evaluate().reason, "RB_GATE")
        ambient = installed.core()[0].environment_assessment.ambient
        self.assertEqual(ambient.metrics.open_stock, 1)
        self.assertEqual(ambient.capacity.effective_capacity, 0)
        capacities = dict(ambient.class_capacities)
        self.assertEqual(capacities[name].effective_capacity, 0)
        self.assertEqual(capacities[other].effective_capacity, 4)
        # Repaired in the last window, it leaves nothing open, but it shows the rate.
        window = zone.ambient_state["capacity_windows"][-1]
        window["records"].append(dict(anchor="sha256:" + "1" * 64, repairer="root:repairer", anchored_at=window["ends_at"] - 1,
                                      entry_class=name, current_anchor_verified=True, anchor_order=1))
        ambient = installed.core()[0].environment_assessment.ambient
        self.assertEqual((ambient.metrics.open_stock, ambient.capacity.effective_capacity), (0, 1))

    def test_unreconciled_breach_is_refused(self):
        from tests.unit.core.test_v3_installed_repair import fixture
        installed = self.installed()
        installed.live_breach = dict(fixture()[1]["breaches"][0], record_facts=None)
        self.assertEqual(installed.evaluate().reason, "REPAIR_UNRECONCILED")

    def test_standard_requires_threshold_signing(self):
        """KTP-CRYPTO Level 2: threshold signatures are REQUIRED, at least 2-of-3."""
        installed = self.installed()
        installed.evaluate()
        with self.assertRaisesRegex(ValidationError, "2-of-3 threshold"):
            replace(installed.policy.readiness_verifier, threshold_policy=None)

    def test_basic_accepts_one_oracle_signature(self):
        result = self.installed(level=1).evaluate()
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        self.assertEqual(result.readiness.verified_signature_scope, "classical_artifacts")


if __name__ == "__main__":
    unittest.main()
