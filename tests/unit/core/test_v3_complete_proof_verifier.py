"""Ordered verifier integration using the explicitly composed fixture profile."""
import json
import unittest
from pathlib import Path
from importlib.util import find_spec
from dataclasses import replace
from kinetic_trust_library.v3.complete_proof_verifier import InstalledProofVerifier, InstalledSchemaBundle


@unittest.skipUnless(all(find_spec(m) for m in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class CompleteProofVerifierTests(unittest.TestCase):
    def test_schemas_are_prepared_once_for_all_proofs(self):
        from kinetic_trust_library.v3.native_proof_profile import native_schema_bundle
        from unittest.mock import patch
        from jsonschema import Draft202012Validator

        first = native_schema_bundle()
        self.assertFalse(first.valid(b"{}"))
        with patch.object(Draft202012Validator, "check_schema", side_effect=AssertionError):
            again = native_schema_bundle()
        with patch("referencing.Registry", side_effect=AssertionError):
            self.assertFalse(again.valid(b"{}"))

    def test_other_schemas_with_the_same_name_are_other_schemas(self):
        import rfc8785

        identity = "https://example.org/one"
        for kind, valid in (("object", True), ("array", False), ("object", True)):
            schema = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": identity, "type": kind}
            bundle = InstalledSchemaBundle((rfc8785.dumps(schema),), identity)
            self.assertIs(bundle.valid(b"{}"), valid)

    def test_native_verifier_rejects_arbitrary_or_legacy_schema_selection(self):
        import rfc8785
        from kinetic_trust_library.errors import ValidationError
        for identity in ("urn:test:any-proof","https://kinetic-trust-protocol.net/specs/schemas/v2/trust-proof.json"):
            schema={"$schema":"https://json-schema.org/draft/2020-12/schema","$id":identity,"type":"object"}
            bundle=InstalledSchemaBundle((rfc8785.dumps(schema),),identity)
            with self.subTest(identity=identity),self.assertRaisesRegex(ValidationError,"native v3 schema"):
                InstalledProofVerifier(bundle,b"{}",rfc8785.dumps({"subject_kind":"software_agent"}),
                    ("ES256",),lambda payload,now:True)

    def test_live_inventory_handles_rotation_and_revocation(self):
        import rfc8785
        from kinetic_trust_library.v3.complete_proof_verifier import AuthenticatedProofKeys
        from kinetic_trust_library.v3.native_proof_profile import native_schema_bundle

        vectors = json.loads((Path(__file__).parents[3] / "spec/proposals/trust-proof-v3.json").read_text())
        old = next(case["jws"] for case in vectors["cases"] if case["id"] == "clear")
        import base64
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        from kinetic_trust_library.v3._readiness_crypto import ORDERS

        def segment(raw):
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        private = ec.generate_private_key(ec.SECP384R1())
        point = private.public_key().public_numbers()
        header = segment(rfc8785.dumps(dict(alg="ES384", kid="TEST-p384", typ="ktp-trust-proof+jwt")))
        message = f"{header}.{old.split('.')[1]}"
        r, raw_s = utils.decode_dss_signature(private.sign(message.encode("ascii"), ec.ECDSA(hashes.SHA384())))
        order = ORDERS["ES384"]
        low_s = min(raw_s, order - raw_s)
        new = f"{message}.{segment(r.to_bytes(48, 'big') + low_s.to_bytes(48, 'big'))}"
        high_s = f"{message}.{segment(r.to_bytes(48, 'big') + (order - low_s).to_bytes(48, 'big'))}"
        context = vectors["context"]
        now = context["now"]
        keys = {key["kid"]: key for key in vectors["keys"]}
        keys["TEST-p384"] = {
            **keys["TEST-oracle-p256"], "kid": "TEST-p384", "alg": "ES384", "crv": "P-384",
            "x": segment(point.x.to_bytes(48, "big")), "y": segment(point.y.to_bytes(48, "big")),
        }

        class Source:
            available = True
            age = 0

            def __call__(self, *, issuer, zone, evaluated_at):
                if not self.available:
                    return None
                return AuthenticatedProofKeys(
                    issuer, zone, evaluated_at - self.age, rfc8785.dumps(keys), "TEST-p384",
                )

        source = Source()
        verifier = InstalledProofVerifier(
            native_schema_bundle(), b"{}", rfc8785.dumps(context), ("ES256", "ES384"),
            lambda payload, now: True, fixture_software_default=True, key_source=source,
        )
        self.assertEqual(verifier.verify(old, now=now, clock_healthy=True).reason, "TP_CLEAR")
        self.assertEqual(verifier.verify(new, now=now, clock_healthy=True).reason, "TP_CLEAR")
        self.assertEqual(verifier.verify(high_s, now=now, clock_healthy=True).reason, "TP_SIGNATURE")
        stronger = replace(verifier, installed_algorithms=("ES384",))
        self.assertEqual(stronger.verify(old, now=now, clock_healthy=True).reason, "TP_ALGORITHM")
        self.assertEqual(stronger.verify(new, now=now, clock_healthy=True).reason, "TP_CLEAR")
        keys["TEST-oracle-p256"]["revoked"] = True
        self.assertEqual(verifier.verify(old, now=now, clock_healthy=True).reason, "TP_KEY_REVOKED")
        self.assertEqual(verifier.verify(new, now=now, clock_healthy=True).reason, "TP_CLEAR")
        from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        ed448 = Ed448PrivateKey.generate()
        header = segment(rfc8785.dumps(dict(alg="EdDSA", kid="TEST-ed448", typ="ktp-trust-proof+jwt")))
        message = f"{header}.{old.split('.')[1]}"
        compact = f"{message}.{segment(ed448.sign(message.encode('ascii')))}"
        keys["TEST-ed448"] = {
            **keys["TEST-p384"], "kid": "TEST-ed448", "alg": "EdDSA", "kty": "OKP", "crv": "Ed448",
            "x": segment(ed448.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
        }
        eddsa = replace(verifier, installed_algorithms=("EdDSA",))
        self.assertEqual(eddsa.verify(compact, now=now, clock_healthy=True).reason, "TP_KEY_ALGORITHM")
        self.assertEqual(replace(eddsa, eddsa_curve="Ed448").verify(
            compact, now=now, clock_healthy=True,
        ).reason, "TP_CLEAR")
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

        pq = MLDSA65PrivateKey.generate()
        keys["TEST-ed448"]["mldsa65_public_key"] = segment(
            pq.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        pq_signature = pq.sign(compact.encode("ascii"), context=b"KTP-NATIVE-PROOF-HYBRID-MLDSA65-V1")
        hybrid = replace(eddsa, eddsa_curve="Ed448", hybrid_signature_source=lambda *args, **kwargs: pq_signature)
        self.assertEqual(hybrid.verify(compact, now=now, clock_healthy=True).reason, "TP_CLEAR")
        invalid = replace(hybrid, hybrid_signature_source=lambda *args, **kwargs: bytes(3309))
        self.assertEqual(invalid.verify(compact, now=now, clock_healthy=True).reason, "TP_HYBRID_SIGNATURE")
        keys["TEST-ed448"]["revoked"] = True
        self.assertEqual(hybrid.verify(compact, now=now, clock_healthy=True).reason, "TP_KEY_REVOKED")
        source.age = 1
        self.assertEqual(verifier.verify(new, now=now, clock_healthy=True).reason, "TP_KEY_UNTRUSTED")
        source.age = 0
        source.available = False
        self.assertEqual(verifier.verify(new, now=now, clock_healthy=True).reason, "TP_KEY_UNTRUSTED")

    def test_all_published_ordered_outcomes_under_fixture_schema_composition(self):
        import rfc8785
        root = Path(__file__).parents[3]
        vectors = json.loads((root / "spec/proposals/trust-proof-v3.json").read_text())
        schema = json.loads((root / "spec/proposals/trust-proof-schema-v3.json").read_text())
        risk = json.loads((root / "src/kinetic_trust_library/v3/schemas/risk-factors-native-v3.json").read_text())
        # Refreshed upstream proof and native five-factor schema close directly.
        soul = json.loads((root / "src/kinetic_trust_library/v3/schemas/soul-constraint-v2.json").read_text())
        external_root = json.loads((root / "src/kinetic_trust_library/v3/schemas/root-instrument-v3.json").read_text())
        bundle = InstalledSchemaBundle(tuple(rfc8785.dumps(s) for s in (schema, risk, soul, external_root)), schema["$id"])
        for case in vectors["cases"]:
            with self.subTest(case=case["id"]):
                context = {**vectors["context"], **case.get("context", {})}
                verifier = InstalledProofVerifier(
                    schema_bundle=bundle, trusted_keys_bytes=rfc8785.dumps({k["kid"]:k for k in vectors["keys"]}),
                    expected_context_bytes=rfc8785.dumps(context),
                    installed_algorithms=("ES256", "EdDSA") if context["crypto_profile"] == "fixture-es256-ed25519" else ("ES256",),
                    root_verifier=lambda payload, now: True,
                    fixture_software_default=True,
                )
                result = verifier.verify(case["jws"], now=context["now"], clock_healthy=context["clock_healthy"])
                self.assertEqual(result.reason, case["expected"]["reason"])
                self.assertEqual(result.compact, case["jws"])
                if case["id"] == "clear":
                    rejected = replace(verifier, root_verifier=lambda payload, now: False).verify(
                        case["jws"], now=context["now"], clock_healthy=True)
                    self.assertEqual((rejected.stage, rejected.reason), (7, "TP_INVARIANT"))


if __name__ == "__main__": unittest.main()
