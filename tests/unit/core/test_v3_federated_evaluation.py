"""An admitted foreign agent reaches a native evaluation through its own evidence."""
from dataclasses import replace
from importlib.util import find_spec
import json
import unittest


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class FederatedEvaluationTests(unittest.TestCase):
    def deployment(self):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        return NativeDeployment(federated=True)

    def test_admitted_agent_is_evaluated_without_a_local_history(self):
        installed = self.deployment()
        installed.demand = 10
        result = installed.evaluate()
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        self.assertTrue(result.federation.admitted)
        self.assertEqual(json.loads(installed.issued.payload_bytes)["ktp"]["e_base"],
                         float(installed.core()[1].federation.exportable_base * result.federation.factor.applied_factor))

    def test_live_admission_must_be_the_evaluated_admission(self):
        import rfc8785
        installed = self.deployment()
        installed.demand = 10
        evaluated = installed.federation
        profile = json.loads(evaluated.profile_bytes)
        original_core = installed.core

        def core(*, live=False):
            if not live:
                return original_core()
            installed.federation = replace(evaluated, profile_bytes=rfc8785.dumps(dict(profile, version=profile["version"] + 1)))
            from tests.unit.core._v3_native_fixture import digest
            saved = installed.federation_state["profile_digest"]
            installed.federation_state["profile_digest"] = digest(json.loads(installed.federation.profile_bytes))
            try:
                return original_core(live=True)
            finally:
                installed.federation = evaluated
                installed.federation_state["profile_digest"] = saved
        installed.core = core
        self.assertEqual(installed.evaluate().reason, "SOFTWARE_ADMISSION_REQUIRED")

    def test_provider_asserted_resilience_is_refused_for_either_agent(self):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        for federated in (False, True):
            installed = NativeDeployment(federated=federated)
            installed.demand = 10
            original = installed.core

            def core(*, live=False):
                values = original(live=live)
                if live:
                    object.__setattr__(values[1], "resilience_history_verified", False)
                return values
            installed.core = core
            with self.subTest(federated=federated):
                self.assertEqual(installed.evaluate().reason, "SOFTWARE_HISTORY_REQUIRED")


if __name__ == "__main__":
    unittest.main()
