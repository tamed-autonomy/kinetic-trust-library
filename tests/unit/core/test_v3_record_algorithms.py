"""Records can be signed at Level 3 strength, and only so in a SHA-384 deployment.

KTP-CRYPTO Level 3 requires ES384 and Ed448. The trajectory companion, whose
algorithm rules the evidence contract applies, refuses weaker choices there.
Asking the same of SHA-384 at lower levels is the Library's own restriction.
"""
from dataclasses import replace
from importlib.util import find_spec
import hashlib
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from tests.unit.core._v3_record_signer import CHOICES, STRONG, record_signer, segment

ROOT = Path(__file__).parents[3]
FORMULAS = {"sha256": "software-decision-es256-ed25519-v1", "sha384": "software-decision-es384-ed448-v1"}


def stronger(value):
    """Rewrite every modeled SHA-256 digest as a SHA-384 one."""
    if type(value) is dict:
        return {name: stronger(item) for name, item in value.items()}
    if type(value) is list:
        return [stronger(item) for item in value]
    if type(value) is str and value.startswith("sha256:"):
        return "sha384:" + hashlib.sha384(value.encode()).hexdigest()
    return value


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class GeometryCarrierAlgorithmTests(unittest.TestCase):
    def issuer(self, curve, *, digest="sha256", installed=None):
        import rfc8785
        from kinetic_trust_library.v3.complete_proof_verifier import InstalledProofVerifier, InstalledSchemaBundle
        from kinetic_trust_library.v3.geometry_carrier import InstalledGeometryCarrierVerifier
        from kinetic_trust_library.v3.geometry_issuance import InstalledGeometryCarrierIssuer
        from kinetic_trust_library.v3.geometry_verifier import AuthenticatedGeometryReproduction, InstalledGeometryVerifier
        from kinetic_trust_library.v3.request_binding import digest_canonical_request, digest_complete_proof
        vectors = json.loads((ROOT / "spec/proposals/decision-geometry-v1.json").read_text())
        proofs = json.loads((ROOT / "spec/proposals/trust-proof-v3.json").read_text())
        context, body = vectors["contexts"]["complete"], vectors["bodies"]["complete"]
        if digest == "sha384":
            context, body = stronger(context), stronger(body)
            body["association"].update(
                request_digest=digest_canonical_request(context["request"], algorithm=digest),
                proof_digest=digest_complete_proof(context["proof"], algorithm=digest))
        schemas = [json.loads((ROOT / "src/kinetic_trust_library/v3/schemas" / name).read_text()) for name in (
            "trust-proof-v3.json", "risk-factors-native-v3.json", "soul-constraint-v2.json", "root-instrument-v3.json")]
        proof_verifier = InstalledProofVerifier(
            InstalledSchemaBundle(tuple(rfc8785.dumps(s) for s in schemas), schemas[0]["$id"]),
            rfc8785.dumps({k["kid"]: k for k in proofs["keys"]}), rfc8785.dumps(proofs["context"]),
            ("ES256",), lambda *_: True, fixture_software_default=True)

        class Source:
            def produce(self, **kwargs):
                return rfc8785.dumps(body)

            def reproduce(self, **kwargs):
                return AuthenticatedGeometryReproduction(
                    rfc8785.dumps(body), rfc8785.dumps(context["request"]), context["proof"], True)

        jwk, private = record_signer(curve)
        key = {name: value for name, value in vectors["keys"][0].items() if name not in ("x", "y")}
        key.update({name: value for name, value in jwk.items() if name not in ("kty", "crv")}, kid="evaluator", curve=curve)

        class Signer:
            def sign(self, message, **kwargs):
                return private(message)
        self.now, algorithm = context["now"], CHOICES[curve]
        verifier = InstalledGeometryCarrierVerifier(
            rfc8785.dumps({"evaluator": key}), rfc8785.dumps(context),
            InstalledGeometryVerifier(Source(), proof_verifier, digest), (algorithm,) if installed is None else installed)
        return InstalledGeometryCarrierIssuer(Source(), Signer(), verifier, algorithm, "evaluator")

    def test_every_choice_signs_a_carrier(self):
        for curve in CHOICES:
            with self.subTest(curve=curve):
                issued = self.issuer(curve).issue(now=self.now, clock_healthy=True)
                self.assertEqual(issued.verification.reason, "DG_CARRIER_VALID")

    def test_a_sha384_carrier_needs_a_strong_key(self):
        for curve in STRONG:
            with self.subTest(curve=curve):
                issued = self.issuer(curve, digest="sha384").issue(now=self.now, clock_healthy=True)
                self.assertEqual(issued.verification.reason, "DG_CARRIER_VALID")
        with self.assertRaisesRegex(ValidationError, "key binding"):
            self.issuer("Ed25519", digest="sha384").issue(now=self.now, clock_healthy=True)
        with self.assertRaises(ValidationError):
            self.issuer("P-256", digest="sha384")

    def test_a_receiver_refuses_a_weak_key_and_an_unknown_algorithm(self):
        weak = self.issuer("Ed25519").issue(now=self.now, clock_healthy=True).compact
        self.assertEqual(self.issuer("Ed25519", digest="sha384").verifier.verify(
            weak, now=self.now, clock_healthy=True).reason, "DG_CARRIER_KEY")
        with self.assertRaises(ValidationError):
            self.issuer("P-256", installed=("ES256", "ES512"))

    def test_the_curve_must_belong_to_the_algorithm(self):
        import rfc8785
        issuer = self.issuer("P-384")
        compact = issuer.issue(now=self.now, clock_healthy=True).compact
        keys = json.loads(issuer.verifier.trusted_keys_bytes)
        keys["evaluator"]["curve"] = "P-256"
        changed = replace(issuer.verifier, trusted_keys_bytes=rfc8785.dumps(keys))
        self.assertEqual(changed.verify(compact, now=self.now, clock_healthy=True).reason, "DG_CARRIER_KEY")


    def test_an_unreadable_key_is_refused_not_raised(self):
        import rfc8785
        issuer = self.issuer("P-384")
        compact = issuer.issue(now=self.now, clock_healthy=True).compact
        for unreadable in ("not base64!", "AB", "AB=", None, 7):
            keys = json.loads(issuer.verifier.trusted_keys_bytes)
            keys["evaluator"]["x"] = unreadable
            with self.subTest(x=unreadable):
                changed = replace(issuer.verifier, trusted_keys_bytes=rfc8785.dumps(keys))
                self.assertEqual(changed.verify(compact, now=self.now, clock_healthy=True).reason, "DG_CARRIER_KEY")


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class SoftwareDecisionAlgorithmTests(unittest.TestCase):
    def verify(self, curve, *, digest="sha256", formula=None, algorithms=None):
        import rfc8785
        from kinetic_trust_library.v3.software_decision_signature import InstalledSoftwareDecisionSignatureVerifier
        from tests.unit.core.test_v3_software_decision_signature import fixture
        _, key, profile, body, _ = fixture()
        if digest == "sha384":
            body, profile = stronger(body), stronger(profile)
        jwk, private = record_signer(curve)
        key = {name: value for name, value in key.items() if name not in ("x", "y")} | jwk
        strong = curve in STRONG
        profile.update(formula=formula or FORMULAS["sha384" if strong else "sha256"],
                       algorithms=algorithms or (["ES384", "EdDSA"] if strong else ["ES256", "EdDSA"]))
        header = dict(alg=key["alg"], kid=key["kid"], typ="ktp-software-substrate-decision-v1")
        unsigned = {name: value for name, value in body.items() if name != "signature"}
        message = segment(rfc8785.dumps(header)) + "." + segment(rfc8785.dumps(unsigned))
        body["signature"] = message + "." + segment(private(message.encode("ascii")))
        verifier = InstalledSoftwareDecisionSignatureVerifier(rfc8785.dumps({key["kid"]: key}), rfc8785.dumps(profile))
        return verifier.verify(rfc8785.dumps(body), now=100, clock_healthy=True).verified

    def test_every_choice_signs_a_decision_under_its_profile(self):
        for curve in CHOICES:
            with self.subTest(curve=curve):
                self.assertTrue(self.verify(curve))

    def test_a_sha384_profile_needs_the_strong_formula(self):
        for curve in STRONG:
            with self.subTest(curve=curve):
                self.assertTrue(self.verify(curve, digest="sha384"))
        for curve in ("P-256", "Ed25519"):
            with self.subTest(curve=curve), self.assertRaises(ValidationError):
                self.verify(curve, digest="sha384")

    def test_a_profile_accepts_only_the_curves_it_names(self):
        self.assertFalse(self.verify("Ed25519", formula=FORMULAS["sha384"], algorithms=["EdDSA"]))
        self.assertFalse(self.verify("Ed448", formula=FORMULAS["sha256"], algorithms=["EdDSA"]))
        with self.assertRaises(ValidationError):
            self.verify("P-256", formula=FORMULAS["sha384"], algorithms=["ES256"])
        with self.assertRaises(ValidationError):
            self.verify("P-384", formula=FORMULAS["sha256"], algorithms=["ES384"])


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class ActionEvidenceAlgorithmTests(unittest.TestCase):
    def deployment(self, curve, algorithm="sha256"):
        import rfc8785
        from tests.unit.core.test_v3_consequential_evidence import fixture
        evidence = fixture(algorithm=algorithm)
        jwk, private = record_signer(curve)
        for name in ("x", "y"):
            evidence["key"].pop(name, None)
        evidence["key"].update(jwk)
        evidence["p"]["algorithms"] = [CHOICES[curve]]
        from kinetic_trust_library.v3.demand_supplier import _digest
        evidence["source"]["profile_digest"] = _digest(evidence["p"], algorithm)
        header = dict(alg=jwk["alg"], kid=evidence["key"]["kid"], typ=evidence["body"]["artifact_type"])
        body = {name: value for name, value in evidence["body"].items() if name != "signature"}
        message = segment(rfc8785.dumps(header)) + "." + segment(rfc8785.dumps(body))
        body["signature"] = message + "." + segment(private(message.encode("ascii")))
        return evidence, rfc8785.dumps(evidence["p"]), rfc8785.dumps(body)

    def test_every_choice_signs_action_evidence(self):
        for curve in CHOICES:
            with self.subTest(curve=curve):
                evidence, profile, record = self.deployment(curve)
                result = replace(evidence["v"], profile_bytes=profile).evaluate(
                    record, actual_operation=evidence["op"], consumption_decision_bytes=evidence["decision"],
                    evaluated_at=102, clock_healthy=True)
                self.assertTrue(result.verified)

    def test_a_sha384_profile_refuses_es256_at_installation(self):
        for curve in CHOICES:
            evidence, profile, _ = self.deployment(curve)
            with self.subTest(curve=curve):
                if curve == "P-256":
                    with self.assertRaises(ValidationError):
                        replace(evidence["v"], profile_bytes=profile, algorithm="sha384")
                else:
                    replace(evidence["v"], profile_bytes=profile, algorithm="sha384")

    def test_a_sha384_deployment_accepts_only_strong_keys(self):
        for curve in ("Ed25519", "Ed448", "P-384"):
            with self.subTest(curve=curve):
                evidence, profile, record = self.deployment(curve, "sha384")
                result = replace(evidence["v"], profile_bytes=profile).evaluate(
                    record, actual_operation=evidence["op"], consumption_decision_bytes=evidence["decision"],
                    evaluated_at=102, clock_healthy=True)
                self.assertEqual(result.verified, curve in STRONG)


if __name__ == "__main__":
    unittest.main()
