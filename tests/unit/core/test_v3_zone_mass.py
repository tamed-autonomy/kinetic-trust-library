"""Every zone defines a Mass Ceiling: the most E_base one agent may hold (KTP-ENFORCE, Mass Ceiling)."""
from dataclasses import replace
from decimal import Decimal
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3 import api


class ZoneMassCeilingTests(unittest.TestCase):
    def test_the_setting_is_one_exact_number_for_one_zone(self):
        for value in (95, "95", Decimal("95.0")):
            with self.subTest(value=value):
                self.assertEqual(api.InstalledZoneMassCeiling("zone:alpha", value), api.InstalledZoneMassCeiling("zone:alpha", 95))
        for zone, value in (("", 95), (None, 95), ("zone:alpha", None), ("zone:alpha", True), ("zone:alpha", -1),
                            ("zone:alpha", 101), ("zone:alpha", "NaN")):
            with self.subTest(zone=zone, value=value), self.assertRaises(ValidationError):
                api.InstalledZoneMassCeiling(zone, value)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class InstalledZoneMassTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        self.installed = NativeDeployment()

    def ceilings(self):
        claims = json.loads(self.installed.issue().payload_bytes)["ktp"]
        return claims["e_base"], {item["ceiling"]: item["value"] for item in claims["applicable_ceilings"]}

    def test_the_zones_setting_caps_standing_and_reaches_the_proof(self):
        uncapped, declared = self.ceilings()
        self.assertEqual(declared["zone_mass"], 95)
        self.installed.zone_mass = 20
        capped, declared = self.ceilings()
        self.assertEqual((capped, declared["zone_mass"]), (20, 20))
        self.assertLess(capped, uncapped)

    def test_the_standing_source_cannot_choose_the_ceiling(self):
        for setting in (95, None):
            self.installed.zone_mass = setting
            self.installed.additional_ceilings = {"zone_mass": 100}
            with self.subTest(setting=setting), self.assertRaisesRegex(ValidationError, "built-in"):
                self.installed.core()

    def test_an_agent_that_would_exceed_the_ceiling_is_flagged_for_review(self):
        """KTP-ENFORCE caps E_base and flags the agent for mass review."""
        base = Decimal(str(self.ceilings()[0]))
        for ceiling, expected in ((95, False), (base + 1, False), (base - 1, True), (None, False)):
            self.installed.zone_mass = ceiling
            with self.subTest(ceiling=ceiling):
                self.assertIs(self.installed.core()[1].mass_review_required, expected)
        # Another ceiling already holds this agent lower.
        self.installed.zone_mass, self.installed.additional_ceilings = 20, {"fixture": 15}
        self.assertFalse(self.installed.core()[1].mass_review_required)

    def test_a_missing_ceiling_is_reported_and_never_assumed(self):
        self.assertEqual(self.installed.evaluate().settings_missing, ())
        self.installed.zone_mass = None
        result = self.installed.evaluate()
        self.assertEqual((result.reason, result.settings_missing), ("NATIVE_PREREQUISITES_VALID", ("zone_mass_ceiling",)))
        self.assertNotIn("zone_mass", self.ceilings()[1])

    def test_a_proof_without_the_zones_ceiling_is_invalid(self):
        for issued_with in (None, 94):
            self.installed.zone_mass = issued_with
            issued = self.installed.issue()
            self.installed.zone_mass = 95
            verifier = self.installed.proof_verifier(self.installed.core()[1].roots)
            with self.subTest(issued_with=issued_with):
                self.assertEqual(verifier.verify(issued.compact, now=1000, clock_healthy=True).reason, "TP_INVARIANT")

    def test_a_live_reading_under_another_ceiling_is_refused(self):
        for live in (94, None):
            self.setUp()
            original = self.installed.core

            def core(*, live=False, other=live):
                previous, self.installed.zone_mass = self.installed.zone_mass, other if live else self.installed.zone_mass
                try:
                    return original(live=live)
                finally:
                    self.installed.zone_mass = previous
            self.installed.core = core
            with self.subTest(live=live):
                self.assertEqual(self.installed.evaluate().reason, "SOFTWARE_CORE_BINDING")

    def test_installation_requires_one_zone_and_one_value(self):
        self.installed.evaluate()
        policy = self.installed.policy
        for setting in (95, api.InstalledZoneMassCeiling("zone:beta", 95), api.InstalledZoneMassCeiling("zone:alpha", 94)):
            with self.subTest(setting=setting), self.assertRaisesRegex(ValidationError, "Mass Ceiling"):
                replace(policy, zone_mass=setting)

    def test_standing_takes_only_the_installed_setting(self):
        from unittest.mock import Mock
        for setting in (95, {"zone_mass": 95}):
            with self.subTest(setting=setting), self.assertRaisesRegex(ValidationError, "Mass Ceiling"):
                api.InstalledStandingVerifier(self.installed.raw, Mock(), "sha256", zone_mass=setting)

    def test_claims_for_another_zone_cannot_use_this_ceiling(self):
        import rfc8785
        source = self.installed.claims()[0]
        metadata = json.loads(source.assertion_metadata_bytes)
        elsewhere = replace(source.standing.zone_mass, zone_id="zone:beta")
        object.__setattr__(source.standing, "zone_mass", elsewhere)
        with self.assertRaisesRegex(ValidationError, "Mass Ceiling"):
            replace(source, assertion_metadata_bytes=rfc8785.dumps(metadata))


if __name__ == "__main__":
    unittest.main()
