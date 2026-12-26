"""Library portions of native-transport-v1, pinned to RFC v3.0.0.

The suite references existing artifacts with their own trusted fixture
contexts. The modeled profile is preselected. These checks deliberately
exercise owning contracts, not HTTP routing, negotiation, migration, actual
invocation authentication, persistent replay, or execution permission.
"""
import base64
from hashlib import sha256
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.carrier_association import AssociationGeometryCarrier
from kinetic_trust_library.v3.complete_proof_verifier import InstalledProofVerifier
from kinetic_trust_library.v3.geometry_carrier import InstalledGeometryCarrierVerifier
from kinetic_trust_library.v3.geometry_verifier import AuthenticatedGeometryReproduction, InstalledGeometryVerifier
from kinetic_trust_library.v3.native_proof_profile import native_schema_bundle
from kinetic_trust_library.v3.request_association import InstalledRequestAssociationVerifier
from tests.unit.core.test_v3_tagged_installed_proof import installed_root

SPEC = Path(__file__).parents[3] / "spec/proposals"
PINS = {
    "native-transport-v1.json": "32bf51263c0d8a6305f0d170486d94f457f89887d05781289f40c9bd24cc9ade",
    "trust-proof-v3.json": "922129d3291eaf9104402d783913955d8f77aab1f9346f5b4dd9267a9881d1fc",
    "request-binding-v1.json": "6be3c7624ea3ee5a08226a85025e90cf82b58cd1cb5901f181c4b8d45fd8cd32",
    "decision-geometry-v1.json": "63f95f2d58a77bbea595cf8a9e39b82d5a88c4439fece39c9f2e1d40766ebd81",
}

# These cases have no native artifact or actual protocol input to check.
DEPLOYMENT_ONLY = {
    "bare-v1-ambiguous", "api-route-does-not-select-semantics",
    "legacy-websocket-subprotocol", "legacy-capability-list",
    "unknown-transport-profile", "unsupported-protobuf-request",
    "unsupported-protobuf-response-only", "future-protobuf-name-without-artifacts",
    "failed-native-cannot-activate-legacy", "legacy-route-isolated",
    "renamed-protobuf-not-migration", "migration-requires-fresh-evaluation",
}


class Replay:
    """One test transaction. Record whether validation reached reservation."""
    def __init__(self):
        self.reservations = []

    def reserve(self, **scope):
        if self.reservations:
            return "RB_REPLAY"
        self.reservations.append(scope)
        return "RB_BOUND"


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class TaggedTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import rfc8785
        cls.suites = {}
        for filename, digest in PINS.items():
            raw = (SPEC / filename).read_bytes()
            if sha256(raw).hexdigest() != digest:
                raise AssertionError(f"{filename} differs from RFC v3.0.0")
            cls.suites["specifications/conformance/" + filename] = json.loads(raw)
        transport = cls.suites["specifications/conformance/native-transport-v1.json"]
        cls.cases = {v["id"]: v for v in transport["vectors"]}
        cls.proofs = cls.suites["specifications/conformance/trust-proof-v3.json"]
        cls.context = cls.proofs["context"]
        cls.bundle = native_schema_bundle()
        roots = json.loads((SPEC / "external-root-v1.json").read_bytes())
        cls.proof = InstalledProofVerifier(cls.bundle,
            rfc8785.dumps({k["kid"]: k for k in cls.proofs["keys"]}), rfc8785.dumps(cls.context),
            ("ES256",), installed_root(roots, cls.context))
        cls.clear = next(c["jws"] for c in cls.proofs["cases"] if c["id"] == "clear")

    def resolve(self, ref):
        suite = self.suites[ref["suite"]]
        return suite, next(c for c in suite[ref["collection"]] if c["id"] == ref["id"])

    def test_pinned_artifact_portions(self):
        checks = {
            self.proof_shape: ("base-proof-exact-bytes", "api-v1-with-native-selection",
                "flat-proof-disagrees-with-jws", "flat-proof-even-with-matching-summary",
                "reserialized-proof-is-not-signed-bytes", "heartbeat-does-not-renew-proof"),
            self.claim_schema: ("retired-factor-object", "conflicting-artifact-version"),
            self.request: ("base-request-json", "missing-authenticated-api-mapping"),
            self.geometry: ("base-boundary-carrier", "unsigned-boundary-geometry",
                            "enum-only-authorization", "denied-enum-is-not-geometry"),
        }
        assigned = set(DEPLOYMENT_ONLY)
        for check, names in checks.items():
            for name in names:
                self.assertNotIn(name, assigned)
                assigned.add(name)
                vector = self.cases[name]
                with self.subTest(case=name):
                    accepted = check(name, vector["given"])
                    self.assertIs(accepted, vector["expect"]["nativeArtifactAccepted"])
        self.assertEqual(assigned, self.cases.keys())
        self.assertEqual(len(assigned), 26)

    def proof_shape(self, name, given):
        # API version and heartbeat are deliberately not proof policy inputs.
        ref = given.get("proof", given.get("artifact"))
        compact = self.resolve(ref)[1]["jws"] if ref else self.clear
        now = self.context["now"]
        valid = self.proof.verify(compact, now=now, clock_healthy=True)
        self.assertEqual(valid.reason, "TP_CLEAR")
        self.assertEqual(valid.compact.encode("ascii"), compact.encode("ascii"))
        claims = json.loads(valid.authenticated_payload_bytes)
        if "flat_fields" in given:
            # A raw JSON envelope (even a matching view) is not a compact
            # JWS. Whether a gateway strips fields first is deployment-owned.
            flat = given["flat_fields"] if isinstance(given["flat_fields"], dict) else claims
            compact = json.dumps(dict(flat, proof=compact))
        elif name == "reserialized-proof-is-not-signed-bytes":
            header, _, signature = compact.split(".")
            changed = json.dumps(claims, indent=2).encode()
            self.assertNotEqual(changed, valid.authenticated_payload_bytes)
            segment = base64.urlsafe_b64encode(changed).decode("ascii").rstrip("=")
            compact = ".".join((header, segment, signature))
        elif name == "heartbeat-does-not-renew-proof":
            now = claims["exp"]
        result = self.proof.verify(compact, now=now, clock_healthy=True)
        if name == "heartbeat-does-not-renew-proof":
            self.assertEqual(result.reason, "TP_TIME")
        return result.stage == 8

    def claim_schema(self, name, given):
        import rfc8785
        # Check the owning five-factor and contract-version slots directly,
        # without confusing a bad signature with rejection by the schema.
        valid = self.proof.verify(self.clear, now=self.context["now"], clock_healthy=True)
        self.assertTrue(self.bundle.valid(valid.authenticated_payload_bytes))
        payload = json.loads(valid.authenticated_payload_bytes)
        if name == "retired-factor-object":
            payload["ktp"]["context"] = given["legacy_payload"]
        else:
            self.assertEqual(payload["ktp"]["version"], given["selected_artifact_contract"])
            payload["ktp"]["version"] = given["candidate_artifact_contract"]
        return self.bundle.valid(rfc8785.dumps(payload))

    def request(self, name, given):
        import rfc8785
        suite, case = self.resolve(given["artifact"])
        step, = case["steps"]
        context = suite["context"]
        class Invocation:
            def reconstruct(self, evidence, *, evaluated_at):
                return rfc8785.dumps(context["actual_request"])

        replay = Replay()
        if not given.get("authenticated_binding_installed", True):
            with self.assertRaisesRegex(ValidationError, "association policy"):
                InstalledRequestAssociationVerifier(None, self.proof, replay, context["digest_algorithm"])
            self.assertFalse(replay.reservations)
            return False
        verifier = InstalledRequestAssociationVerifier(Invocation(), self.proof, replay,
            context["digest_algorithm"], context["crosses_trust_boundary"])
        result = verifier.verify(step["request_json"].encode(), step["association_json"].encode(), step["proof"],
            invocation_evidence=b"fixture invocation", now=self.context["now"], clock_healthy=True)
        self.assertEqual(result.compact_proof, step["proof"])
        self.assertEqual(result.canonical_request_bytes, rfc8785.dumps(context["actual_request"]))
        self.assertEqual(len(replay.reservations), 1)
        return result.reason == "RB_BOUND"

    def geometry(self, name, given):
        import rfc8785
        if "artifact" in given:
            suite, case = self.resolve(given["artifact"])
        else:
            suite = self.suites["specifications/conformance/decision-geometry-v1.json"]
            case = {"context": "complete"}
        context = suite["contexts"][case["context"]]
        body = suite["bodies"][case["context"]]
        request = rfc8785.dumps(context["request"])
        canonical = rfc8785.dumps(body)
        now = context["now"]

        class Reproduction:
            def reproduce(self, *, evaluated_at):
                return AuthenticatedGeometryReproduction(canonical, request, context["proof"], context["clock_healthy"])

        class Invocation:
            def reconstruct(self, evidence, *, evaluated_at):
                return request

        geometry = InstalledGeometryVerifier(Reproduction(), self.proof, context["digest_algorithm"])
        self.assertEqual(geometry.verify(canonical, evaluated_at=now).reason, "DG_VALID")
        if "response" in given:
            result = geometry.verify(rfc8785.dumps(given["response"]), evaluated_at=now)
            self.assertEqual(result.reason, "DG_SCHEMA")
            return result.reason == "DG_VALID"

        carrier = InstalledGeometryCarrierVerifier(rfc8785.dumps({k["kid"]: k for k in suite["keys"]}),
            rfc8785.dumps(context), geometry, (context["signature_algorithm"],))
        compact = case.get("jws", canonical.decode())
        replay = Replay()
        verifier = InstalledRequestAssociationVerifier(Invocation(), self.proof, replay,
            context["digest_algorithm"], True, AssociationGeometryCarrier(compact, carrier))
        result = verifier.verify(request, rfc8785.dumps(body["association"]), context["proof"],
            invocation_evidence=b"fixture invocation", now=now, clock_healthy=context["clock_healthy"])
        if "jws" in case:
            self.assertEqual(result.reason, "RB_BOUND")
            self.assertEqual(result.carrier_binding.compact_carrier, compact)
            self.assertEqual(result.carrier_binding.canonical_geometry_bytes, canonical)
            self.assertEqual(result.carrier_binding.compact_proof, context["proof"])
            self.assertEqual(len(replay.reservations), 1)
        else:
            self.assertEqual(result.reason, "RB_CARRIER")
            self.assertIsNone(result.carrier_binding)
            self.assertFalse(replay.reservations)
        return result.reason == "RB_BOUND"
