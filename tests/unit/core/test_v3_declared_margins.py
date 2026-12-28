"""Declared deployment margins bind every later evaluation (KTP-CORE 6.7)."""
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError

BANDS = dict(veto=.1, assisted_floor=.2, metacognitive_floor=.4, allow=.5)


def declare(deployment):
    deployment["envelope_thresholds"] = dict(m_veto=.1, m_allow=.5)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class DeclaredMarginTests(unittest.TestCase):
    def deployment(self, demand, **options):
        from tests.unit.core._v3_native_fixture import NativeDeployment, history
        options = dict(dict(edit=declare, thresholds=BANDS), **options)
        installed = NativeDeployment(**options)
        installed.history = history((100, 0.9, "CRISIS", 0.999))  # Effective trust is exactly 30.
        installed.demand = demand
        return installed

    def claim(self, supervision):
        def change(body):
            for name in ("result", "consumer_result"):
                if name in body:
                    body[name]["supervision"] = supervision
            body["gates"]["envelope"] = "passed"
            body["reason_codes"] = ["SUPERVISION_REQUIRED"]
        return change

    def test_produced_geometry_keeps_its_declared_band(self):
        for demand, supervision in ((12, "stable"), (17, "metacognitive"), (20, "assisted"), (26, "regulated")):
            with self.subTest(demand=demand):
                result = self.deployment(demand).evaluate()
                self.assertEqual((result.reason, result.supervision), (
                    "NATIVE_PREREQUISITES_VALID" if supervision == "stable" else "SUPERVISION_POLICY_REQUIRED", supervision))

    def test_geometry_cannot_call_a_margin_inside_the_band_stable(self):
        result = self.deployment(20).evaluate(change_geometry=self.claim("stable"))
        self.assertEqual((result.reason, result.supervision), ("DG_CONSTRAINTS", "silent_veto"))

    def test_geometry_cannot_escape_the_declared_veto_margin(self):
        # 28 of 30 leaves a margin of 0.067: positive, but at or below m_veto.
        result = self.deployment(28).evaluate(change_geometry=self.claim("regulated"))
        self.assertEqual((result.reason, result.supervision), ("DG_ORDER", "silent_veto"))

    def test_omitted_margins_keep_the_zero_default(self):
        installed = self.deployment(28, edit=lambda d: d.pop("envelope_thresholds"), thresholds=None)
        self.assertEqual(installed.evaluate().supervision, "stable")

    def test_live_core_stricter_than_the_geometry_is_refused(self):
        # Live effective trust falls to 23.1, then 22.2; both still pass the action tier.
        # The second leaves a margin of 0.099, at or below the declared veto margin.
        for demand, stress, geometry, reason in ((12, .23, "stable", "SOFTWARE_SUPERVISION_RAISED"),
                                                 (20, .26, "assisted", "TRUST_INSUFFICIENT")):
            installed = self.deployment(demand)
            with self.subTest(demand=demand):
                self.assertEqual(installed.evaluate().supervision, geometry)
                installed.live_stress = dict.fromkeys(installed.deployment["risk_factors"], stress)
                result = installed.evaluate()
                self.assertEqual((result.reason, result.supervision), (reason, "silent_veto"))

    def test_consumer_profiles_cannot_loosen_declared_margins(self):
        import rfc8785
        from dataclasses import replace
        from tests.unit.core._v3_software_fixture import evidence_fixture
        deployment = {"profile_id": "deployment:software", "envelope_thresholds": dict(m_veto=.1, m_allow=.5)}
        verifier = evidence_fixture()["v"]
        profile = json.loads(verifier.profile_bytes)
        from tests.unit.core._v3_native_fixture import digest

        def install(bands):
            return replace(verifier, deployment_profile_bytes=rfc8785.dumps(deployment), profile_bytes=rfc8785.dumps(
                dict(profile, deployment_digest=digest(deployment), envelope_thresholds=bands)))
        install(BANDS)
        install(dict(BANDS, allow=.8))
        for bands in (None, dict(BANDS, veto=.05), dict(BANDS, allow=.45)):
            with self.subTest(bands=bands), self.assertRaisesRegex(ValidationError, "declared envelope"):
                install(bands)


if __name__ == "__main__":
    unittest.main()
