import json
import unittest
from pathlib import Path
from importlib.util import find_spec
from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.geometry_carrier import InstalledGeometryCarrierVerifier, verify_archived_carrier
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


@unittest.skipUnless(all(find_spec(m) for m in ("rfc8785","jsonschema","cryptography")), "install v3-proofs")
class ArchivedGeometryCarrierTests(unittest.TestCase):
    """What can still be said about a signed record long after its proof has ended."""

    # What only the present can answer: the clock, the proof and the request.
    AUTHENTIC = {
        "exact-expiry", "clock-unhealthy", "signed-request-mismatch", "malformed-supporting-proof",
    }

    def setUp(self):
        import rfc8785
        self.dumps = rfc8785.dumps
        root = Path(__file__).parents[3]
        self.vectors = json.loads((root/"spec/proposals/decision-geometry-v1.json").read_text())
        self.cases = {case["id"]: case["jws"] for case in self.vectors["carrier_cases"]}
        self.keys = {key["kid"]: key for key in self.vectors["keys"]}

    def verify(self, compact, **more):
        return verify_archived_carrier(compact, **{"trusted_keys_bytes": self.dumps(self.keys), **more})

    def changed(self, **members):
        key = {**self.keys["TEST-geometry-evaluator"], **members}
        return self.dumps({**self.keys, key["kid"]: key})

    def test_all_published_signed_carriers(self):
        for case in self.vectors["carrier_cases"]:
            with self.subTest(case=case["id"]):
                expected = case["expected"]
                if expected == "DG_CARRIER_VALID" or case["id"] in self.AUTHENTIC:
                    expected = "DG_ARCHIVE_AUTHENTIC"
                result = self.verify(case["jws"])
                self.assertEqual(result.reason, expected)
                self.assertEqual(result.compact, case["jws"])

    def test_the_body_is_returned_only_if_it_is_authentic(self):
        result = self.verify(self.cases["valid-carrier"])
        payload = json.loads(result.canonical_payload_bytes)
        self.assertEqual(payload["geometry"], self.vectors["bodies"]["complete"])
        for name in ("bad-signature", "geometry-digest-mismatch", "revoked-key", "extra-header"):
            with self.subTest(case=name):
                self.assertIsNone(self.verify(self.cases[name]).canonical_payload_bytes)

    def test_the_key_must_have_been_this_evaluators_then(self):
        body = self.vectors["bodies"]["complete"]
        payload = json.loads(self.verify(self.cases["valid-carrier"]).canonical_payload_bytes)
        for members, expected in (
            ({"issuer": "urn:ktp:evaluator:other"}, "DG_CARRIER_KEY"),
            ({"audience": "zone:beta"}, "DG_CARRIER_KEY"),
            ({"role": "trust-proof-oracle"}, "DG_CARRIER_KEY"),
            ({"revoked": True}, "DG_CARRIER_KEY"),
            ({"revoked": None}, "DG_CARRIER_KEY"),
            ({"not_before": "1799999900"}, "DG_CARRIER_KEY"),
            ({"not_before": body["evaluated_at"] + 1}, "DG_CARRIER_TIME"),
            ({"not_before": body["evaluated_at"]}, "DG_ARCHIVE_AUTHENTIC"),
            ({"not_after": payload["expires_at"] - 1}, "DG_CARRIER_TIME"),
            ({"not_after": payload["expires_at"]}, "DG_ARCHIVE_AUTHENTIC"),
        ):
            with self.subTest(members=members):
                result = self.verify(self.cases["valid-carrier"], trusted_keys_bytes=self.changed(**members))
                self.assertEqual(result.reason, expected)

    def test_what_is_no_carrier_is_refused(self):
        import base64
        header, _, signature = self.cases["valid-carrier"].split(".")
        def segment(value): return base64.urlsafe_b64encode(self.dumps(value)).rstrip(b"=").decode()
        for payload in ({}, {"geometry": None}, {"geometry": []}):
            with self.subTest(payload=payload):
                result = self.verify(f"{header}.{segment(payload)}.{signature}")
                self.assertEqual(result.reason, "DG_CARRIER_BINDING")
        for compact in (None, b"", "", "a.b", "\u00e9.a.b", "a" * 524289):
            with self.subTest(compact=str(compact)[:10]):
                self.assertEqual(self.verify(compact).reason, "DG_CARRIER_FORMAT")

    def test_a_result_cannot_be_made_by_hand(self):
        with self.assertRaises(TypeError):
            type(self.verify(self.cases["valid-carrier"]))("DG_ARCHIVE_AUTHENTIC")

    def test_an_algorithm_that_does_not_fit_the_strength_is_refused(self):
        with self.assertRaises(ValidationError):
            self.verify(self.cases["valid-carrier"], algorithm="sha384")
        with self.assertRaises(ValidationError):
            self.verify(self.cases["valid-carrier"], trusted_keys_bytes=b"{")


if __name__ == "__main__": unittest.main()
