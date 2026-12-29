import json
import unittest
from pathlib import Path
from importlib.util import find_spec
from unittest.mock import patch
from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.geometry_verifier import InstalledGeometryVerifier, AuthenticatedGeometryReproduction
from kinetic_trust_library.v3.complete_proof_verifier import InstalledProofVerifier
from kinetic_trust_library.v3.native_proof_profile import native_schema_bundle
from tests.unit.core.test_v3_tagged_installed_proof import installed_root


@unittest.skipUnless(all(find_spec(m) for m in ("rfc8785","jsonschema","cryptography")), "install v3-proofs")
class GeometryVerifierTests(unittest.TestCase):
    def test_all_current_published_bodies_without_preimage_workarounds(self):
        import rfc8785
        root=Path(__file__).parents[3]
        vectors=json.loads((root/"spec/proposals/decision-geometry-v1.json").read_text())
        proofs=json.loads((root/"spec/proposals/trust-proof-v3.json").read_text())
        bundle = native_schema_bundle()
        instruments = json.loads((root / "spec/proposals/external-root-v1.json").read_text())
        keys = rfc8785.dumps({key["kid"]: key for key in proofs["keys"]})
        for case in vectors["body_cases"]:
            with self.subTest(case=case["id"]):
                context={**vectors["contexts"][case["context"]],**case.get("context_overrides",{})}
                expected=json.loads(json.dumps(vectors["bodies"][case["context"]]))
                for key,field in (("gates","expected_gates"),("inputs","expected_inputs"),("result","expected_result"),("reason_codes","expected_reasons")):
                    expected[key]=context[field]
                if expected["gates"]["consumer"]=="passed" and "consumer_result" not in expected:
                    expected["consumer_result"]=json.loads(json.dumps(expected["result"]))
                class Source:
                    def reproduce(self, *, evaluated_at):
                        return AuthenticatedGeometryReproduction(rfc8785.dumps(expected),rfc8785.dumps(context["request"]),context["proof"],context["clock_healthy"])
                person=context["identity"]["actor"].startswith("person:")
                proof_context=dict(proofs["context"])
                if person:
                    proof_context.update(
                        subject=context["identity"]["actor"], subject_kind="person",
                        required_ceilings={"ial": 95, "trajectory_length": 70},
                        root_instrument_fixture="person-attestation",
                    )
                pv = InstalledProofVerifier(bundle, keys, rfc8785.dumps(proof_context),
                    ("ES256",), installed_root(instruments, proof_context))
                verifier=InstalledGeometryVerifier(Source(),pv,context["digest_algorithm"])
                body=json.loads(json.dumps(vectors["bodies"][case["base"]]))
                for mutation in case.get("mutations",[]):
                    target=body
                    for key in mutation["path"][:-1]: target=target[int(key) if type(target) is list else key]
                    key=mutation["path"][-1]
                    if type(target) is list: key=int(key)
                    if mutation.get("remove"): target.pop(key,None)
                    else: target[key]=mutation["value"]
                raw=case.get("raw_json",json.dumps(body)).encode()
                result=verifier.verify(raw,evaluated_at=context["identity"]["evaluated_at"])
                self.assertEqual(result.reason,case["expected"])

    def test_a_record_is_held_to_its_schema_once(self):
        """The record that somebody has, and the one that is calculated again, are equal."""
        import rfc8785
        from kinetic_trust_library.v3 import geometry_verifier
        root = Path(__file__).parents[3]
        vectors = json.loads((root / "spec/proposals/decision-geometry-v1.json").read_text())
        proofs = json.loads((root / "spec/proposals/trust-proof-v3.json").read_text())
        instruments = json.loads((root / "spec/proposals/external-root-v1.json").read_text())
        case = next(c for c in vectors["body_cases"] if c["expected"] == "DG_VALID"
                    and not c.get("mutations") and "raw_json" not in c
                    and vectors["contexts"][c["context"]]["identity"]["actor"].startswith("agent:"))
        context = {**vectors["contexts"][case["context"]], **case.get("context_overrides", {})}
        again = json.loads(json.dumps(vectors["bodies"][case["context"]]))

        class Source:
            def reproduce(self, *, evaluated_at):
                return AuthenticatedGeometryReproduction(rfc8785.dumps(again), rfc8785.dumps(context["request"]),
                                                         context["proof"], context["clock_healthy"])

        keys = rfc8785.dumps({key["kid"]: key for key in proofs["keys"]})
        verifier = InstalledGeometryVerifier(
            Source(), InstalledProofVerifier(native_schema_bundle(), keys, rfc8785.dumps(proofs["context"]), ("ES256",),
                                             installed_root(instruments, proofs["context"])),
            context["digest_algorithm"])

        def verify(body):
            return verifier.verify(rfc8785.dumps(body), evaluated_at=context["identity"]["evaluated_at"]).reason

        body = json.loads(json.dumps(again))
        self.assertEqual(verify(body), "DG_VALID")
        with patch.object(geometry_verifier, "_geometry_validator", side_effect=AssertionError):
            self.assertEqual(verify(body), "DG_VALID")
            # Everything else is compared each time.
            again["reason_codes"] = [*again["reason_codes"], "ANOTHER"]
            with self.assertRaises(AssertionError):
                verify(body)
        with self.subTest("a wrong one"):
            for _ in range(3):
                self.assertEqual(verify({**body, "unknown": 1}), "DG_SCHEMA")
        with self.subTest("a wrong one that is calculated"):
            again["unknown"] = 1
            for _ in range(3):
                with self.assertRaisesRegex(ValidationError, "reproduction is invalid"):
                    verify(body)


if __name__ == "__main__": unittest.main()
