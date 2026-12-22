"""End-to-end Level 3 readiness fixture with optional real FROST transcripts."""

from dataclasses import replace
import base64
import hashlib
import json
import os


def check_level3(test, *, level3, deployment, profile, request, state, attestation, decision,
                 ordinary, operation_bytes, proof_verifier, replay, key, native_check, classifier, demand_vectors):
    import rfc8785
    from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from kinetic_trust_library.v3.complete_proof_verifier import AuthenticatedProofKeys
    from kinetic_trust_library.v3.installed_readiness import (
        AuthenticatedReadinessContext, InstalledReadinessVerifier,
    )
    from kinetic_trust_library.v3.readiness_decision import InstalledReadinessDecisionVerifier
    from kinetic_trust_library.v3.request_association import InstalledRequestAssociationVerifier
    from kinetic_trust_library.v3.request_binding import digest_canonical_request, digest_complete_proof
    from kinetic_trust_library.v3.threshold_assurance import (
        AuthenticatedThresholdParticipation, InstalledThresholdPolicy, Level3ThresholdBinding,
    )

    now = 1000

    def segment(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    def digest(raw):
        return "sha384:" + hashlib.sha384(raw).hexdigest()

    def sign(claims, signer, kid, purpose):
        payload = {name: value for name, value in claims.items() if name != "signature"}
        header = segment(rfc8785.dumps(dict(alg="EdDSA", kid=kid, typ=purpose)))
        message = f"{header}.{segment(rfc8785.dumps(payload))}".encode("ascii")
        return message.decode("ascii") + "." + segment(signer.sign(message))

    def public(signer):
        return segment(signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))

    assessor, issuer = Ed448PrivateKey.generate(), Ed448PrivateKey.generate()
    old, new = Ed448PrivateKey.generate(), Ed448PrivateKey.generate()
    old_pq, new_pq = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    readiness_keys = {
        "assessor": dict(key, kid="assessor", crv="Ed448", x=public(assessor)),
        "issuer": dict(key, kid="issuer", crv="Ed448", x=public(issuer),
                       purpose="ktp-readiness-decision-v1", subject="oracle-1"),
    }
    proof_keys = {
        kid: dict(key, kid=kid, issuer=ordinary["iss"], zone="zone:alpha", role="trust-proof-oracle",
                  crv="Ed448", x=public(classical), mldsa65_public_key=public(pq))
        for kid, classical, pq in (("old", old, old_pq), ("new", new, new_pq))
    }
    hybrids = {}

    def keys(*, issuer, zone, evaluated_at):
        return AuthenticatedProofKeys(issuer, zone, evaluated_at, rfc8785.dumps(proof_keys), "new")

    def companion(raw, *, evaluated_at):
        return hybrids.get(raw)

    proof_verifier = replace(
        proof_verifier, trusted_keys_bytes=b"{}", key_source=keys, eddsa_curve="Ed448",
        hybrid_signature_source=companion,
    )
    actual = level3(json.loads(operation_bytes))
    actual["classification_profile"]["digest"] = digest(rfc8785.dumps(classifier))
    actual_bytes = rfc8785.dumps(actual)
    scope = dict(level3(request["scope"]), parameters_digest=digest(rfc8785.dumps(actual["parameters"])))
    profile = dict(profile, operations=[dict(item, scope=scope) for item in profile["operations"]])
    profile_digest = digest(rfc8785.dumps(profile))
    for name in ("supplier_profile", "verification_profile"):
        deployment["demand_inputs"]["moment_criticality"][name]["digest"] = digest(
            rfc8785.dumps(demand_vectors[name + "_payload"]))
    deployment_bytes = rfc8785.dumps(dict(
        deployment, standing_policy=dict(deployment["standing_policy"], digest=profile_digest),
    ))
    deployment_digest = digest(deployment_bytes)
    request = dict(level3(request), scope=scope, deployment_profile_digest=deployment_digest,
                   readiness_profile_digest=profile_digest)
    attestation = dict(level3(attestation), scope=scope, deployment_profile_digest=deployment_digest,
                       readiness_profile_digest=profile_digest)
    attestation["signature"] = sign(attestation, assessor, "assessor", "ktp-readiness-attestation-v1")
    attestation_bytes = rfc8785.dumps(attestation)
    state = dict(level3(state), deployment_profile_digest=deployment_digest, profile_digest=profile_digest,
                 active_attestation_digest=digest(attestation_bytes))

    class CurrentReadiness:
        def resolve(self, **kwargs):
            return AuthenticatedReadinessContext(
                rfc8785.dumps(request), rfc8785.dumps(state), rfc8785.dumps(readiness_keys),
            )

    readiness = InstalledReadinessVerifier(
        deployment_bytes, rfc8785.dumps(profile), CurrentReadiness(), 3, "zone:alpha",
    )
    # The fixture invocation source must reconstruct the SHA-384 bound request.
    class Invocation:
        def reconstruct(self, *args, **kwargs):
            return actual_bytes

    association_verifier = InstalledRequestAssociationVerifier(Invocation(), proof_verifier, replay, "sha384")

    def sign_hybrid(claims, kid, private, pq):
        compact = sign(claims, private, kid, "ktp-trust-proof+jwt")
        raw = compact.encode("ascii")
        hybrids[raw] = pq.sign(raw, context=b"KTP-NATIVE-PROOF-HYBRID-MLDSA65-V1")
        return compact

    def bind(kid, private, pq):
        compact = sign_hybrid(ordinary, kid, private, pq)
        raw = compact.encode("ascii")
        association = association_verifier.verify(
            actual_bytes, rfc8785.dumps(dict(
                version="request-proof-association-v1",
                request_digest=digest_canonical_request(actual, algorithm="sha384"),
                proof_digest=digest_complete_proof(compact, algorithm="sha384"), proof_jti=ordinary["jti"],
            )), compact, invocation_evidence=b"level3-fixture", now=now, clock_healthy=True,
        )
        test.assertEqual(association.reason, "RB_BOUND")
        sidecar = dict(level3(decision), request_digest=digest(rfc8785.dumps(request)),
                       proof_digest=digest(raw), attestation_digest=digest(attestation_bytes),
                       readiness_profile_digest=profile_digest, deployment_profile_digest=deployment_digest)
        sidecar["signature"] = sign(sidecar, issuer, "issuer", "ktp-readiness-decision-v1")
        return association, rfc8785.dumps(sidecar)

    def verify(association, sidecar, *, share_count=3, check_native=False):
        class Threshold:
            def verify(self, binding):
                test.assertIs(type(binding), Level3ThresholdBinding)
                return AuthenticatedThresholdParticipation(binding, ("one", "two", "three")[:share_count], 1004)

        profile_id = "urn:ktp:fixture:level3-3of5"
        members = ("one", "two", "three", "four", "five")
        policy = InstalledThresholdPolicy(profile_id, members, 3, Threshold(), level=3)
        tools = os.environ.get("KTP_FROST_TEST_TOOLS")
        if tools:
            from tests.unit.core._v3_frost_fixture import install_fixture_frost

            artifacts = (actual_bytes, association.compact_proof.encode("ascii"), attestation_bytes, sidecar)
            binding = Level3ThresholdBinding(
                profile_id, *(hashlib.sha384(raw).hexdigest() for raw in artifacts), now,
            )
            policy = install_fixture_frost(tools, binding, members, 3, level=3, share_count=share_count)
        verifier = InstalledReadinessDecisionVerifier(readiness, proof_verifier, policy)
        if check_native:
            native_check(association_verifier, verifier, actual_bytes, association.canonical_association_bytes,
                         association.compact_proof, sidecar, attestation_bytes,
                         lambda claims: sign_hybrid(claims, "old", old, old_pq),
                         lambda payload: dict(payload, signature=sign(
                             payload, issuer, "issuer", "ktp-readiness-decision-v1")))
        return verifier.verify(
            sidecar, attestation_bytes, association, evaluated_at=now, clock_healthy=True,
        )

    old_association, old_sidecar = bind("old", old, old_pq)
    result = verify(old_association, old_sidecar, check_native=True)
    test.assertEqual(result.reason, "READINESS_DECISION_VALID")
    test.assertEqual(result.expires_at, 1004)
    test.assertEqual(result.verified_signature_scope, "hybrid_proof_and_threshold_participation")
    test.assertEqual(verify(old_association, old_sidecar, share_count=2).reason,
                     "READINESS_THRESHOLD_UNVERIFIED")
    proof_keys["old"]["revoked"] = True
    test.assertEqual(verify(old_association, old_sidecar).reason, "READINESS_PROOF_INVALID")
    new_association, new_sidecar = bind("new", new, new_pq)
    test.assertEqual(verify(new_association, new_sidecar).reason, "READINESS_DECISION_VALID")
