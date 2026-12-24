import json
import unittest
from pathlib import Path
from importlib.util import find_spec
from kinetic_trust_library.v3.geometry_carrier import InstalledGeometryCarrierVerifier
from kinetic_trust_library.v3.geometry_verifier import InstalledGeometryVerifier, AuthenticatedGeometryReproduction
from kinetic_trust_library.v3.complete_proof_verifier import InstalledProofVerifier
from kinetic_trust_library.v3.native_proof_profile import native_schema_bundle
from tests.unit.core.test_v3_tagged_installed_proof import installed_root


@unittest.skipUnless(all(find_spec(m) for m in ("rfc8785","jsonschema","cryptography")), "install v3-proofs")
class GeometryCarrierTests(unittest.TestCase):
    def test_all_published_signed_carriers(self):
        import rfc8785
        root=Path(__file__).parents[3]
        vectors=json.loads((root/"spec/proposals/decision-geometry-v1.json").read_text())
        proofs=json.loads((root/"spec/proposals/trust-proof-v3.json").read_text())
        bundle = native_schema_bundle()
        instruments = json.loads((root / "spec/proposals/external-root-v1.json").read_text())
        keys = rfc8785.dumps({key["kid"]: key for key in proofs["keys"]})
        for case in vectors["carrier_cases"]:
            with self.subTest(case=case["id"]):
                context={**vectors["contexts"][case["context"]],**case.get("context_overrides",{})}
                expected=vectors["bodies"][case["context"]]
                class Source:
                    def reproduce(self, *, evaluated_at):
                        return AuthenticatedGeometryReproduction(rfc8785.dumps(expected),rfc8785.dumps(context["request"]),context["proof"],True)
                proof_context = proofs["context"]
                pv = InstalledProofVerifier(bundle, keys, rfc8785.dumps(proof_context),
                    ("ES256",), installed_root(instruments, proof_context))
                body_verifier=InstalledGeometryVerifier(Source(),pv,context["digest_algorithm"])
                carrier=InstalledGeometryCarrierVerifier(rfc8785.dumps({k["kid"]:k for k in vectors["keys"]}),
                    rfc8785.dumps(context),body_verifier,(context["signature_algorithm"],))
                result=carrier.verify(case["jws"],now=context["now"],clock_healthy=context["clock_healthy"])
                self.assertEqual(result.reason,case["expected"])
                self.assertEqual(result.compact,case["jws"])


if __name__ == "__main__": unittest.main()
