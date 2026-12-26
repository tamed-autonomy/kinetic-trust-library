"""A declared Enclosure Domain takes part in every evaluation (KTP-ZONES invariant 5)."""
from importlib.util import find_spec
import unittest

from kinetic_trust_library.errors import ValidationError


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class DeclaredEnclosureTests(unittest.TestCase):
    PROFILE = dict(id="urn:test:enclosure", version=1, formula="reference-floor-v1", zone_id="zone:alpha", depth=1,
                   reach="0.5", attenuation_per_class_step="0.25", overlap_policy_id="urn:test:overlap")

    def context(self, declared, profile):
        import rfc8785
        from kinetic_trust_library.v3.core_projection import NativeCoreContext
        from tests.unit.core._v3_native_fixture import NOW, NativeDeployment
        installed = NativeDeployment(edit=lambda d: None if declared is None else d.update(enclosure=declared))
        return NativeCoreContext(installed.raw, rfc8785.dumps(installed.operation), NOW, "sha256",
                                 None if profile is None else rfc8785.dumps(profile))

    def test_matching_declaration_and_profile_install(self):
        self.context(dict(reach=0.5, attenuation_per_class_step=0.25), self.PROFILE)
        self.context(None, dict(self.PROFILE, depth=0, reach=0))
        self.context(None, None)

    def test_declared_enclosure_cannot_be_left_out_or_contradicted(self):
        declared = dict(reach=0.5, attenuation_per_class_step=0.25)
        for profile in (None, dict(self.PROFILE, depth=0, reach=0), dict(self.PROFILE, reach="0.1"),
                        dict(self.PROFILE, attenuation_per_class_step="0")):
            with self.subTest(profile=profile), self.assertRaisesRegex(ValidationError, "enclosure"):
                self.context(declared, profile)

    def test_nested_ring_must_declare_its_enclosure(self):
        with self.assertRaisesRegex(ValidationError, "enclosure"):
            self.context(None, self.PROFILE)

    def test_evaluator_refuses_a_top_level_policy_for_a_ring_with_an_enclosure(self):
        from dataclasses import replace
        import rfc8785
        from tests.unit.core._v3_native_fixture import NativeDeployment
        installed = NativeDeployment()
        installed.evaluate()
        readiness = installed.policy.readiness_verifier
        deployment = dict(installed.deployment, enclosure=dict(reach=0.5, attenuation_per_class_step=0.25))
        changed = replace(readiness.readiness_verifier, deployment_profile_bytes=rfc8785.dumps(deployment))
        with self.assertRaisesRegex(ValidationError, "enclosure"):
            replace(installed.policy, readiness_verifier=replace(readiness, readiness_verifier=changed),
                    boundary_verifier=replace(installed.policy.boundary_verifier,
                                              deployment_profile_bytes=rfc8785.dumps(deployment)))

    def test_evaluator_refuses_a_nested_policy_without_a_declared_enclosure(self):
        """KTP-ZONES 3.7: a ring at depth 1 or more MUST declare an Enclosure Domain."""
        from dataclasses import replace
        import json
        import rfc8785
        from tests.unit.core._v3_native_fixture import NativeDeployment
        installed = NativeDeployment()
        installed.evaluate()
        policy = installed.policy
        proof = policy.association_verifier.proof_verifier
        nested = replace(proof, expected_context_bytes=rfc8785.dumps(
            dict(json.loads(proof.expected_context_bytes), ring_depth=1)))
        with self.assertRaisesRegex(ValidationError, "enclosure"):
            replace(policy, association_verifier=replace(policy.association_verifier, proof_verifier=nested),
                    readiness_verifier=replace(policy.readiness_verifier, proof_verifier=nested),
                    local_geometry_verifier=replace(policy.local_geometry_verifier, proof_verifier=nested),
                    boundary_verifier=replace(policy.boundary_verifier, enclosing_deployment_profile_bytes=installed.raw))

    def test_person_claims_refuse_an_enclosure_they_cannot_apply(self):
        from tests.unit.core.test_v3_person_claims import fixture
        fixture()["source"]()
        with self.assertRaisesRegex(ValidationError, "enclosure"):
            fixture(enclosure=dict(reach=0.5, attenuation_per_class_step=0.25))["source"]()


if __name__ == "__main__":
    unittest.main()
