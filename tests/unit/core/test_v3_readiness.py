"""Fresh signed readiness, independent current state and exact scope binding."""
import json
import os
import unittest
from pathlib import Path
from importlib.util import find_spec
from kinetic_trust_library.v3.installed_readiness import InstalledReadinessVerifier, AuthenticatedReadinessContext
from tests.unit.core._v3_native_fixture import never_hibernated, never_revoked


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785","jsonschema","cryptography")), "install v3-proofs")
class ReadinessTests(unittest.TestCase):
    def test_reference_signature_strength_and_low_s_boundaries(self):
        import rfc8785
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec,ed25519,ed448,utils
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        from kinetic_trust_library.v3._readiness_crypto import b64,verify_jws,InvalidRecord,ORDERS
        from kinetic_trust_library.v3.installed_readiness import _binding
        purpose="ktp-readiness-attestation-v1"
        payload={"fixture":"readiness-strength-test"}
        for algorithm,curve,level in (("ES256","P-256",2),("ES384","P-384",3),("EdDSA","Ed25519",2),("EdDSA","Ed448",3)):
            with self.subTest(algorithm=algorithm,curve=curve):
                if algorithm.startswith("ES"):
                    private=ec.derive_private_key(3,ec.SECP256R1() if curve=="P-256" else ec.SECP384R1())
                    size=32 if curve=="P-256" else 48
                    numbers=private.public_key().public_numbers()
                    key=dict(kty="EC",x=b64(numbers.x.to_bytes(size,"big")),y=b64(numbers.y.to_bytes(size,"big")))
                else:
                    private=ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32))) if curve=="Ed25519" else ed448.Ed448PrivateKey.from_private_bytes(bytes(range(57)))
                    key=dict(kty="OKP",x=b64(private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)))
                key.update(kid="strength-key",subject="assessor-1",zone_id="zone:alpha",purpose=purpose,alg=algorithm,
                    crv=curve,revoked=False,not_before=0,not_after=2000)
                message=(b64(rfc8785.dumps(dict(alg=algorithm,kid=key["kid"],typ=purpose)))+"."+b64(rfc8785.dumps(payload))).encode()
                if algorithm.startswith("ES"):
                    r,s=utils.decode_dss_signature(private.sign(message,ec.ECDSA(hashes.SHA256() if curve=="P-256" else hashes.SHA384())))
                    s=min(s,ORDERS[algorithm]-s)
                    signature=r.to_bytes(size,"big")+s.to_bytes(size,"big")
                else: signature=private.sign(message)
                compact=message.decode()+"."+b64(signature)
                binding,_=_binding({key["kid"]:key},compact)
                verify_jws(compact,payload,binding,level=level)
                if level==2:
                    with self.assertRaises(InvalidRecord):verify_jws(compact,payload,binding,level=3)
                if algorithm.startswith("ES"):
                    high_s=message.decode()+"."+b64(r.to_bytes(size,"big")+(ORDERS[algorithm]-s).to_bytes(size,"big"))
                    with self.assertRaises(InvalidRecord):verify_jws(high_s,payload,binding,level=level)

    def test_signed_assessment_current_state_and_restrictive_failures(self):
        self.check_signed_evaluation(2)

    def test_basic_signed_evaluation(self):
        self.check_signed_evaluation(1)

    def check_signed_evaluation(self, level):
        import base64
        import hashlib
        import rfc8785
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        def digest(value): return "sha256:"+hashlib.sha256(rfc8785.dumps(value)).hexdigest()
        d=lambda label:digest({"fixture":label})
        operation=json.loads((Path(__file__).parents[3]/"spec/proposals/demand-supplier-v1.json").read_text())["operation"]
        operation={**operation,"actor":"agent:guarantor:7gen:optimized:a1b2c3d4"}
        scope=dict(zone_id="zone:alpha",resource_id=operation["resource"],environment_digest=d("environment"),parameters_digest=digest(operation["parameters"]))
        subject=dict(agent_id=operation["actor"],lineage_id="fixture-lineage",**{n+"_digest":d(n) for n in
            ("software","model","configuration","toolchain","permissions")})
        profile=dict(profile_version="ktp-readiness-profile-v1",profile_id="fixture-readiness",version=2,conformance_level=level,
            assessor_registry_digest=d("registry"),operations=[dict(operation_id=operation["operation"],scope=scope,
                assessment_spec_digest=d("assessment-spec"),max_age_seconds=300,required_checks=["rollback","permissions"],assessor_ids=["assessor-1"])])
        deployment=json.loads((Path(__file__).parents[3]/"spec/proposals/demand-supplier-v1.json").read_text())["deployment_profile"]
        from tests.unit.core._v3_hand_back_declaration import DECLARED
        deployment["hand_back"]=DECLARED
        # The modeled live history supports 36.02, not the published geometry's 45,
        # so a declared allow margin would correctly refuse demand 35. Declared
        # margins are exercised in test_v3_declared_margins.
        deployment.pop("envelope_thresholds")
        from tests.unit.core._v3_declaration_fixture import declare_sources,modeled_factors
        declare_sources(deployment)
        from tests.unit.core._v3_aggregation_window_cases import declare_host_feeds
        declare_host_feeds(deployment)
        deployment["standing_policy"]=dict(mode="history-with-scoped-readiness-v1",profile_id=profile["profile_id"],version=2,digest=digest(profile))
        from tests.unit.core._v3_human_fixture import human_fixture
        human_fixture_data=human_fixture(operation)
        deployment["human_policy"]=dict(mode="operation-eligibility-v1",profile_id=human_fixture_data["profile"]["profile_id"],
            version=2,digest=digest(human_fixture_data["profile"]))
        deployment["boundary"]=dict(resources=[operation["resource"]],entitled_subjects=["guarantor"],
            affected_outside=[dict(**{"class":"customer"},review_route="urn:review:customer")],jurisdictions=["test"],authority_limits=["test approved scope"])
        request=dict(request_id=operation["request_id"],subject=subject,operation_id=operation["operation"],scope=scope,
            deployment_profile_digest=digest(deployment),readiness_profile_digest=digest(profile))
        challenge=dict(challenge_id="challenge-1",nonce=base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode(),issued_at=900)
        attestation=dict(attestation_version="ktp-readiness-attestation-v1",attestation_id="attestation-1",subject=subject,
            deployment_profile_digest=digest(deployment),readiness_profile_digest=digest(profile),readiness_epoch=3,
            operation_id=operation["operation"],scope=scope,challenge=challenge,assessment_spec_digest=d("assessment-spec"),
            checks=[dict(check_id="rollback",observed_at=920,evidence_digest=d("rollback")),dict(check_id="permissions",observed_at=930,evidence_digest=d("permissions"))],
            assessed_at=940,issued_at=945,expires_at=1220,assessor_id="assessor-1",outcome="passed")
        private=Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        key=dict(kid="assessor-key",subject="assessor-1",zone_id="zone:alpha",purpose="ktp-readiness-attestation-v1",alg="EdDSA",
            kty="OKP",crv="Ed25519",x=base64.urlsafe_b64encode(private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).rstrip(b"=").decode(),
            revoked=False,not_before=800,not_after=2000)
        def segment(raw): return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        def seal():
            payload=rfc8785.dumps({k:v for k,v in attestation.items() if k!="signature"})
            message=(segment(rfc8785.dumps(dict(alg="EdDSA",kid=key["kid"],typ=key["purpose"])))+"."+segment(payload)).encode()
            attestation["signature"]=message.decode()+"."+segment(private.sign(message))
        seal()
        keys={key["kid"]:key}
        state=dict(profile_id=profile["profile_id"],profile_digest=digest(profile),deployment_profile_digest=digest(deployment),
            assessor_registry_digest=d("registry"),minimum_profile_version=2,readiness_epoch=3,active_attestation_digest=digest(attestation),
            challenge=challenge,checked_at=1000,status="active")
        class Adapter:
            calls=0
            def resolve(self,**kwargs):
                self.calls+=1
                return AuthenticatedReadinessContext(rfc8785.dumps(request),rfc8785.dumps(state),rfc8785.dumps(keys))
        adapter=Adapter()
        verifier=InstalledReadinessVerifier(rfc8785.dumps(deployment),rfc8785.dumps(profile),adapter,level,"zone:alpha")
        def evaluate(raw=None,**kwargs):
            return verifier.evaluate(rfc8785.dumps(attestation) if raw is None else raw,actual_operation=operation,
                evaluated_at=kwargs.get("now",1000),clock_healthy=kwargs.get("clock",True))
        result=evaluate()
        self.assertEqual(result.reason,"READINESS_VALID")
        self.assertEqual(result.attestation_digest,digest(attestation))
        self.assertEqual(result.actual_request_bytes,rfc8785.dumps(request))
        self.assertEqual(result.expires_at,1220)
        from kinetic_trust_library.v3.readiness_decision import InstalledReadinessDecisionVerifier
        from kinetic_trust_library.v3.complete_proof_verifier import InstalledProofVerifier
        from kinetic_trust_library.v3.native_proof_profile import native_schema_bundle
        from kinetic_trust_library.v3.request_binding import digest_canonical_request,digest_complete_proof
        from kinetic_trust_library.v3.request_association import InstalledRequestAssociationVerifier
        root=Path(__file__).parents[3]
        proof_vectors=json.loads((root/"spec/proposals/trust-proof-v3.json").read_text())
        compact=next(c["jws"] for c in proof_vectors["cases"] if c["id"]=="clear")
        ordinary=json.loads(base64.urlsafe_b64decode(compact.split(".")[1]+"=="))
        ordinary.update(sub=operation["actor"],aud=operation["audience"],iat=998,exp=1008,jti="readiness-proof")
        ordinary["ktp"].update(subject_kind="software_agent",root_instrument=dict(kind="none",status="none",reason="missing"))
        ordinary["ktp"]["applicable_ceilings"].append(dict(ceiling="repair_reentry",value=75))
        ordinary_key={**key,"kid":"ordinary-key","issuer":ordinary["iss"],"zone":"zone:alpha","role":"trust-proof-oracle"}
        def sign_ordinary(claims):
            header = segment(rfc8785.dumps(dict(alg="EdDSA", kid=ordinary_key["kid"], typ="ktp-trust-proof+jwt")))
            signing = f"{header}.{segment(rfc8785.dumps(claims))}".encode("ascii")
            return signing.decode("ascii") + "." + segment(private.sign(signing))

        ordinary_compact = sign_ordinary(ordinary)
        from kinetic_trust_library.v3.live_root import InstalledLiveRootVerifier,AuthenticatedRootInventory
        from kinetic_trust_library.v3.installed_root import InstalledRootVerifier
        root_context=rfc8785.dumps(dict(subject=operation["actor"],subject_profile="software"))
        class RootInventory:
            def resolve(self,*,context_bytes,evaluated_at):
                return AuthenticatedRootInventory((),b"fixture-current-complete-empty-root-inventory",context_bytes,evaluated_at)
        class RootInstrument:
            def verify(self,*args,**kwargs):raise AssertionError("empty inventory has no instrument")
        live_root=InstalledLiveRootVerifier(InstalledRootVerifier(RootInstrument(),"sha256"),RootInventory(),root_context,"zone:alpha")
        pv=InstalledProofVerifier(native_schema_bundle(),rfc8785.dumps({ordinary_key["kid"]:ordinary_key}),rfc8785.dumps(dict(
            issuer=ordinary["iss"],audience=operation["audience"],zone="zone:alpha",subject=operation["actor"],subject_kind="software_agent",required_ceilings={},ring_depth=0)),
            ("EdDSA",),live_root,revocation_source=never_revoked)
        software_classifier = dict(
            id="urn:ktp:classifier:readiness-test", version="test",
            unit="urn:ktp:unit:action-risk-points", formula="fixed fixture demand",
        )
        actual={**operation,"version":"request-binding-v1","demand":{"value":35,"unit":"urn:ktp:unit:action-risk-points"},
            "classification_profile":dict(id=software_classifier["id"], digest=digest(software_classifier))}
        actual_bytes=rfc8785.dumps(actual)
        association_bytes=rfc8785.dumps(dict(version="request-proof-association-v1",request_digest=digest_canonical_request(actual,algorithm="sha256"),
            proof_digest=digest_complete_proof(ordinary_compact,algorithm="sha256"),proof_jti=ordinary["jti"]))
        class Invocation:
            def reconstruct(self,*args,**kwargs):return actual_bytes
        class Replay:
            def reserve(self,**kwargs):return "RB_BOUND"
        association=InstalledRequestAssociationVerifier(Invocation(),pv,Replay(),"sha256").verify(actual_bytes,association_bytes,ordinary_compact,
            invocation_evidence=b"fixture-actual-invocation",now=1000,clock_healthy=True)
        self.assertEqual(association.reason,"RB_BOUND")
        self.assertEqual(association.proof_verification.root_verification.checked_at,1000)
        issuer_key={**key,"kid":"decision-key","subject":"oracle-1","purpose":"ktp-readiness-decision-v1"}
        keys[issuer_key["kid"]]=issuer_key
        decision=dict(decision_version="ktp-readiness-decision-v1",request_digest=digest(request),
            proof_digest="sha256:"+hashlib.sha256(ordinary_compact.encode("ascii")).hexdigest(),attestation_digest=digest(attestation),
            readiness_profile_digest=digest(profile),deployment_profile_digest=digest(deployment),readiness_epoch=3,evaluated_at=1000,expires_at=1008,issuer_id="oracle-1")
        def sign_decision(payload):
            header = segment(rfc8785.dumps(dict(alg="EdDSA", kid=issuer_key["kid"], typ=issuer_key["purpose"])))
            body = segment(rfc8785.dumps({k: v for k, v in payload.items() if k != "signature"}))
            message = f"{header}.{body}".encode("ascii")
            return dict(payload, signature=message.decode("ascii") + "." + segment(private.sign(message)))

        def seal_decision():
            decision.update(sign_decision(decision))
        seal_decision()
        from kinetic_trust_library.errors import ValidationError
        from kinetic_trust_library.v3.threshold_assurance import (
            AuthenticatedThresholdParticipation, InstalledThresholdPolicy,
        )

        class SignedThreshold:
            def verify(self, binding):
                return AuthenticatedThresholdParticipation(binding, ("one", "two"), 1008)

        threshold_policy = None if level == 1 else InstalledThresholdPolicy(
            "urn:fixture:standard-threshold", ("one", "two", "three"), 2, SignedThreshold())
        dv=InstalledReadinessDecisionVerifier(verifier,pv,threshold_policy)
        def check_decision(now=1000):return dv.verify(rfc8785.dumps(decision),rfc8785.dumps(attestation),association,evaluated_at=now,clock_healthy=True)
        valid_decision = check_decision()
        self.assertEqual(valid_decision.reason, "READINESS_DECISION_VALID")
        self.assertEqual(valid_decision.verified_signature_scope,
                         "classical_artifacts" if level == 1 else "classical_and_threshold_participation")
        from dataclasses import replace

        if level == 2:
            class ThresholdSource:
                def verify(self, binding):
                    self.binding = binding
                    return self.evidence

            threshold_source = ThresholdSource()
            threshold_source.evidence = None
            with self.assertRaises(ValidationError):
                InstalledThresholdPolicy("urn:fixture:standard-threshold", ("one", "two"), 2, threshold_source)
            threshold_verifier = replace(dv, threshold_policy=InstalledThresholdPolicy(
                "urn:fixture:standard-threshold", ("one", "two", "three"), 2, threshold_source,
            ))

            def check_threshold():
                return threshold_verifier.verify(
                    rfc8785.dumps(decision), rfc8785.dumps(attestation), association,
                    evaluated_at=1000, clock_healthy=True,
                )

            self.assertEqual(check_threshold().reason, "READINESS_THRESHOLD_UNVERIFIED")
            binding = threshold_source.binding
            self.assertEqual(binding.proof_sha256, hashlib.sha256(ordinary_compact.encode("ascii")).hexdigest())
            self.assertEqual(binding.decision_sha256, hashlib.sha256(rfc8785.dumps(decision)).hexdigest())
            participation = AuthenticatedThresholdParticipation(binding, ("one", "two"), 1004)
            threshold_source.evidence = participation
            verified_threshold = check_threshold()
            self.assertEqual(verified_threshold.verified_signature_scope, "classical_and_threshold_participation")
            self.assertEqual(verified_threshold.expires_at, 1004)
            for invalid in (
                replace(participation, participants=("one", "one")),
                replace(participation, participants=("one", "unknown")),
                replace(participation, expires_at=1000),
                replace(participation, binding=replace(binding, decision_sha256="0" * 64)),
            ):
                threshold_source.evidence = invalid
                self.assertEqual(check_threshold().reason, "READINESS_THRESHOLD_UNVERIFIED")
        issuer_key["revoked"] = True
        revoked = check_decision()
        self.assertEqual(revoked.reason, "READINESS_DECISION_INVALID")
        self.assertIsNone(revoked.verified_signature_scope)
        issuer_key["revoked"] = False
        self.assertEqual(check_decision(1001).reason, "READINESS_BINDING_INVALID")
        from dataclasses import replace
        other_policy = InstalledReadinessDecisionVerifier(verifier, replace(pv), threshold_policy)
        self.assertEqual(other_policy.verify(
            rfc8785.dumps(decision), rfc8785.dumps(attestation), association,
            evaluated_at=1000, clock_healthy=True,
        ).reason, "READINESS_BINDING_INVALID")
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        from kinetic_trust_library.v3._readiness_crypto import ORDERS
        from kinetic_trust_library.v3.complete_proof_verifier import AuthenticatedProofKeys

        rotating_keys = {}
        for kid in ("p384-old", "p384-new"):
            signing_key = ec.generate_private_key(ec.SECP384R1())
            point = signing_key.public_key().public_numbers()
            rotating_keys[kid] = dict(
                ordinary_key, kid=kid, alg="ES384", kty="EC", crv="P-384",
                x=segment(point.x.to_bytes(48, "big")), y=segment(point.y.to_bytes(48, "big")),
            )
            if kid == "p384-old":
                header = segment(rfc8785.dumps(dict(alg="ES384", kid=kid, typ="ktp-trust-proof+jwt")))
                message = f"{header}.{segment(rfc8785.dumps(ordinary))}"
                r, signature_s = utils.decode_dss_signature(
                    signing_key.sign(message.encode("ascii"), ec.ECDSA(hashes.SHA384()))
                )
                low_s = min(signature_s, ORDERS["ES384"] - signature_s)
                strong_proof = f"{message}.{segment(r.to_bytes(48, 'big') + low_s.to_bytes(48, 'big'))}"

        def rotated_registry(*, issuer, zone, evaluated_at):
            return AuthenticatedProofKeys(issuer, zone, evaluated_at, rfc8785.dumps(rotating_keys), "p384-new")

        stronger_proof_verifier = replace(
            pv, trusted_keys_bytes=b"{}", installed_algorithms=("ES384",), key_source=rotated_registry,
        )
        stronger_association = rfc8785.dumps(dict(
            json.loads(association_bytes), proof_digest=digest_complete_proof(strong_proof, algorithm="sha256"),
        ))
        rotated = InstalledRequestAssociationVerifier(
            Invocation(), stronger_proof_verifier, Replay(), "sha256",
        ).verify(actual_bytes, stronger_association, strong_proof,
                 invocation_evidence=b"fixture-actual-invocation", now=1000, clock_healthy=True)
        self.assertEqual(rotated.reason, "RB_BOUND")
        original_decision = decision.copy()
        decision["proof_digest"] = "sha256:" + hashlib.sha256(strong_proof.encode("ascii")).hexdigest()
        seal_decision()
        stronger_decision_verifier = InstalledReadinessDecisionVerifier(verifier, stronger_proof_verifier, threshold_policy)
        self.assertEqual(stronger_decision_verifier.verify(
            rfc8785.dumps(decision), rfc8785.dumps(attestation), rotated,
            evaluated_at=1000, clock_healthy=True,
        ).reason, "READINESS_DECISION_VALID")
        rotating_keys["p384-old"]["revoked"] = True
        self.assertEqual(stronger_decision_verifier.verify(
            rfc8785.dumps(decision), rfc8785.dumps(attestation), rotated,
            evaluated_at=1000, clock_healthy=True,
        ).reason, "READINESS_PROOF_INVALID")
        decision = original_decision
        from kinetic_trust_library.v3.native_evaluation import InstalledNativeEvaluationVerifier
        from kinetic_trust_library.v3.geometry_verifier import InstalledGeometryVerifier,AuthenticatedGeometryReproduction
        geometry=json.loads((root/"spec/proposals/decision-geometry-v1.json").read_text())["bodies"]["complete"]
        geometry.update(evaluated_at=1000,ktp_release="unreleased-v3.0.0",subject=operation["subject"],actor=operation["actor"],
            audience=operation["audience"],association=json.loads(association_bytes))
        class Reproduction:
            def reproduce(self,*,evaluated_at):
                return AuthenticatedGeometryReproduction(rfc8785.dumps(geometry),actual_bytes,ordinary_compact,True)
        gv=InstalledGeometryVerifier(Reproduction(),pv,"sha256")
        av=InstalledRequestAssociationVerifier(Invocation(),pv,Replay(),"sha256")
        from kinetic_trust_library.v3.boundary import InstalledBoundaryVerifier,AuthenticatedBoundaryContext
        from kinetic_trust_library.v3.demand_operation import digest_demand_operation
        boundary_state=dict(deployment_digest=digest(deployment),operation_digest=digest_demand_operation(operation,algorithm="sha256"),
            enclosing_deployment_digest=None,checked_at=1000,expires_at=1008,zone_id="zone:alpha",enclosure_zone=None,topology_epoch=5,
            subject=operation["actor"],subject_class="guarantor",resource=operation["resource"],affected_outside_classes=["customer"],
            authority_within_limits=True,resolved_resources={operation["resource"]:[operation["resource"]]},enclosing_resolved_resources=None)
        class BoundarySource:
            def resolve(self,**kwargs):return AuthenticatedBoundaryContext(rfc8785.dumps(boundary_state),b"modeled-current-boundary")
        bv=InstalledBoundaryVerifier(rfc8785.dumps(deployment),BoundarySource(),"sha256")
        from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
        from kinetic_trust_library.v3.core_projection import NativeCoreContext, project_classified_native_core
        from kinetic_trust_library.v3.demand_classification import InstalledDemandClassifier
        from kinetic_trust_library.v3.installed_demand import DemandVerificationFailure, InstalledDemandVerifier
        from kinetic_trust_library.v3.installed_environment import AuthenticatedEnvironmentEvidence, InstalledEnvironmentVerifier
        from kinetic_trust_library.v3.installed_soul import AuthenticatedSoulResponse, InstalledSoulVerifier
        from kinetic_trust_library.v3.installed_standing import AuthenticatedStandingEvidence, InstalledStandingVerifier

        class History:
            def verify(self, evidence, *, operation_bytes, **kwargs):
                if evidence != b"authenticated-fixture-history" or json.loads(operation_bytes) != operation:
                    raise ValidationError("unknown fixture history")
                return AuthenticatedStandingEvidence(rfc8785.dumps(dict(
                    subject=operation["actor"], generation=7, identity_assurance_level=3,
                    trajectory_length=20000, peer_score=0, additional_ceilings={},
                    resilience_history=[
                        dict(attestation_id=f"act-{index}", friction=0.9, friction_category="CRISIS",
                             action_risk=1, outcome="success")
                        for index in range(400)
                    ],
                )))

        class Soul:
            state = "clear"

            def query(self, *, required_frameworks, **kwargs):
                return tuple(AuthenticatedSoulResponse(name, self.state, b"fixture-authenticated")
                             for name in required_frameworks)

        from kinetic_trust_library.v3.installed_environment import read_aggregation_statistic
        from tests.unit.core._v3_aggregation_window_cases import check_aggregation_windows

        class Environment:
            missing_factor = False
            aggregation_entries = None

            def verify(self, *args, **kwargs):
                factors = modeled_factors(deployment["risk_factors"])
                if self.missing_factor:
                    factors["evidence_density"] = {"signals": {}}
                if self.aggregation_entries is not None:
                    signals = deployment["risk_factors"]["evidence_density"]["signals"]
                    readings = [read_aggregation_statistic(entry) for entry in self.aggregation_entries]
                    if len(readings) == 1:
                        readings *= len(signals)
                    failures = [
                        {"input": entry["host"], "layer": "feed", "state": "undefined"}
                        for entry in self.aggregation_entries if read_aggregation_statistic(entry) is None
                    ]
                    factors["evidence_density"] = {
                        "signals": dict(zip(signals, (None if value is None else float(value) for value in readings))),
                        "measured_stress": None if failures else float(readings[0]),
                        "feed_undefined": failures,
                    }
                return AuthenticatedEnvironmentEvidence(rfc8785.dumps({"factors": factors}),
                    ("body.hardware.bmc_reachable",))

        class Demand:
            def verify(self, *args, **kwargs):
                raise DemandVerificationFailure("use the conservative fixture demand")

            def classify(self, *args, **kwargs):
                return self.value

        demand_vectors = json.loads((root / "spec/proposals/demand-supplier-v1.json").read_text())
        deployment_bytes = rfc8785.dumps(deployment)

        environment = Environment()
        soul_source = Soul()

        class Software:
            action_class = "Write (logs)"
            demand_value = 35

            def __init__(self, full_deployment=None, full_boundary=None):
                self.full_deployment = full_deployment
                self.full_boundary = full_boundary

            def assess(self, operation_bytes, *, evaluated_at):
                algorithm = "sha256" if self.full_deployment is None else "sha384"
                source_bytes = deployment_bytes if self.full_deployment is None else self.full_deployment
                source_boundary = bv if self.full_boundary is None else self.full_boundary
                source_profile = json.loads(source_bytes)
                source_digest = algorithm + ":" + hashlib.new(algorithm, source_bytes).hexdigest()
                actual_operation = json.loads(operation_bytes)
                roots = select_assessed_roots((), context_bytes=rfc8785.dumps(dict(
                    subject=operation["actor"], subject_profile="software", generation=7,
                    lineage="guarantor", hop_bound=source_profile["external_root"]["hop_bound"],
                    deployment_digest=source_digest,
                )), evaluated_at=evaluated_at, algorithm=algorithm)
                admission = native.federation_verifier if self.full_deployment is None else None
                from tests.unit.core._v3_sponsor_obligations import obligations_policy
                standing = InstalledStandingVerifier(
                    source_bytes, History(), algorithm, require_resilience_history=True,
                    federation_verifier=admission,
                    # A foreign agent's own zone knows what it owes.
                    sponsor_obligations_verifier=None if admission is not None else obligations_policy(
                        (), deployment=source_profile, zone="zone:alpha", algorithm=algorithm),
                ).evaluate(b"authenticated-fixture-history", roots=roots,
                           actual_operation=actual_operation, evaluated_at=evaluated_at)
                facts = dict(actual_operation=actual_operation, evaluated_at=evaluated_at)
                adapter = Demand()
                adapter.value = self.demand_value
                demand = InstalledDemandVerifier(
                    source_bytes, rfc8785.dumps(demand_vectors["supplier_profile_payload"]),
                    rfc8785.dumps(demand_vectors["verification_profile_payload"]), adapter, algorithm,
                ).evaluate(b"unavailable", clock_healthy=True, **facts)
                normative = native.normative_demand_verifier if self.full_deployment is None else None
                selected = (native.normative_classifier_profile_bytes if normative is not None
                            else rfc8785.dumps(software_classifier))
                classified = InstalledDemandClassifier(
                    source_bytes, adapter, algorithm, selected, normative,
                ).classify(demand, clock_healthy=True, **facts)
                context = NativeCoreContext(
                    source_bytes, operation_bytes, evaluated_at, algorithm,
                    normative_demand_profile_bytes=None if normative is None else normative.profile_bytes,
                    federation_profile_bytes=None if admission is None else admission.profile_bytes,
                )
                core = project_classified_native_core(
                    InstalledSoulVerifier(source_bytes, soul_source, algorithm).evaluate(**facts),
                    standing=standing, context=context, demand=classified,
                    environment=InstalledEnvironmentVerifier(
                        source_bytes, environment, algorithm,
                    ).evaluate(b"authenticated-environment", **facts),
                    boundary=source_boundary.evaluate(clock_healthy=True, **facts),
                )
                return core, self.action_class

        software = Software()
        from tests.unit.core._v3_breach_fixture import breach_free_zone
        zone=breach_free_zone(operation,deployment)
        zone_input=zone.geometry_input(operation,1000)
        geometry["inputs"].append(zone_input)
        native=InstalledNativeEvaluationVerifier(av,dv,gv,1000,1006,boundary_verifier=bv,software_source=software,
            repair_verifier=zone.repair,ambient_verifier=zone.ambient,software_requesters=(operation["subject"],),
            hibernation_source=never_hibernated)
        from dataclasses import replace
        from tests.unit.core._v3_signed_core_cases import (
            check_capacity_cases, check_constraints, check_declaration_installation, check_prior_veto, check_proof_times, check_soul_cases, check_tier_cases,
        )

        def check_full_native(association_verifier, decision_verifier, actual, bound, compact, sidecar, attestation,
                              sign_full, sign_full_decision):
            full_deployment = decision_verifier.readiness_verifier.deployment_profile_bytes
            full_boundary_state = dict(boundary_state,
                deployment_digest="sha384:" + hashlib.sha384(full_deployment).hexdigest(),
                operation_digest=digest_demand_operation(operation, algorithm="sha384"))

            class FullBoundary:
                def resolve(self, **kwargs):
                    return AuthenticatedBoundaryContext(rfc8785.dumps(full_boundary_state), b"full-fixture-boundary")

            full_boundary = InstalledBoundaryVerifier(full_deployment, FullBoundary(), "sha384")
            full_zone = breach_free_zone(operation, json.loads(full_deployment), algorithm="sha384")
            full_geometry = dict(level3(geometry), association=json.loads(bound))
            full_geometry["inputs"] = [full_zone.geometry_input(operation, 1000) if entry["name"] == "ambient_repair"
                                       else entry for entry in full_geometry["inputs"]]

            class FullGeometry:
                def reproduce(self, *, evaluated_at):
                    return AuthenticatedGeometryReproduction(rfc8785.dumps(full_geometry), actual, compact, True)

            full = InstalledNativeEvaluationVerifier(
                association_verifier, decision_verifier,
                InstalledGeometryVerifier(FullGeometry(), association_verifier.proof_verifier, "sha384"),
                1000, 1006, boundary_verifier=full_boundary,
                repair_verifier=full_zone.repair, ambient_verifier=full_zone.ambient,
                software_requesters=(operation["subject"],), hibernation_source=never_hibernated,
                software_source=Software(full_deployment, full_boundary),
            )

            def evaluate(candidate=compact):
                association = dict(json.loads(bound), proof_digest=digest_complete_proof(candidate, algorithm="sha384"))
                return full.verify(actual, rfc8785.dumps(association), candidate, decision_bytes=sidecar,
                    attestation_bytes=attestation, invocation_evidence=b"level3-fixture",
                    now=1000, clock_healthy=True, geometry_body_bytes=rfc8785.dumps(full_geometry))

            valid = evaluate()
            self.assertEqual(valid.reason, "NATIVE_PREREQUISITES_VALID")
            self.assertEqual(valid.readiness.verified_signature_scope, "hybrid_proof_and_threshold_participation")
            check_declaration_installation(self, "Full", full)
            check_constraints(self, "Full", full_geometry, evaluate)
            check_proof_times(self, "Full", ordinary, sign_full, evaluate)
            check_soul_cases(self, "Full", soul_source, evaluate)
            check_prior_veto(self, "Full", full_geometry, evaluate)
            check_aggregation_windows(self, "Full", environment, rfc8785.dumps(operation), full.software_source, evaluate)
            check_capacity_cases(self, "Full", full, actual, full_geometry, ordinary, sign_full, sign_full_decision, sidecar, attestation, full.software_source)
            check_tier_cases(self, "Full", full, actual, full_geometry, ordinary, sign_full, sign_full_decision,
                             sidecar, attestation, full.software_source)
            environment.missing_factor = True
            try:
                missing = evaluate()
                self.assertEqual(missing.reason, "TRUST_INSUFFICIENT")
                self.assertEqual(missing.supervision, "silent_veto")
            finally:
                environment.missing_factor = False

        if level == 2:
            def level3(value):
                if type(value) is dict:return {k:level3(v) for k,v in value.items()}
                if type(value) is list:return [level3(v) for v in value]
                if type(value) is str and value.startswith("sha256:"):return "sha384:"+hashlib.sha384(value.encode()).hexdigest()
                return value
            stronger=level3(profile);stronger["conformance_level"]=3
            stronger_deployment=json.loads(rfc8785.dumps(deployment))
            stronger_deployment["standing_policy"]["digest"]="sha384:"+hashlib.sha384(rfc8785.dumps(stronger)).hexdigest()
            stronger_readiness=InstalledReadinessVerifier(rfc8785.dumps(stronger_deployment),rfc8785.dumps(stronger),adapter,3,"zone:alpha")
            from kinetic_trust_library.errors import ValidationError
            with self.assertRaisesRegex(ValidationError,"Level 3"):
                InstalledReadinessDecisionVerifier(stronger_readiness,pv)
            from tests.unit.core._v3_level3_assurance import check_level3
            check_level3(
                self, level3=level3, deployment=stronger_deployment, profile=stronger,
                request=request, state=state, attestation=attestation, decision=decision,
                ordinary=ordinary, operation_bytes=actual_bytes, proof_verifier=pv,
                replay=Replay(), key=key, native_check=check_full_native,
                classifier=software_classifier, demand_vectors=demand_vectors,
            )
        for missing in ("boundary","label_sets"):
            incomplete=dict(deployment);del incomplete[missing]
            incomplete_readiness=replace(dv.readiness_verifier,deployment_profile_bytes=rfc8785.dumps(incomplete))
            with self.subTest(missing=missing),self.assertRaises(ValidationError):
                replace(native,readiness_verifier=replace(dv,readiness_verifier=incomplete_readiness))
        fixture_pv=replace(pv,fixture_software_default=True)
        with self.assertRaisesRegex(ValidationError,"fixture"):
            replace(native,association_verifier=replace(av,proof_verifier=fixture_pv),
                readiness_verifier=replace(dv,proof_verifier=fixture_pv),
                local_geometry_verifier=replace(gv,proof_verifier=fixture_pv))
        for execution_profile in ("software-substrate-decision","consequential-action-evidence","emergency","oracle-consensus"):
            with self.subTest(execution_profile=execution_profile),self.assertRaisesRegex(ValidationError,"unsupported"):
                replace(native,execution_profile=execution_profile)
        for optional in ("emergency_policy","oracle_consensus"):
            unsupported_deployment=dict(deployment,**{optional:{}})
            unsupported_readiness=replace(dv.readiness_verifier,deployment_profile_bytes=rfc8785.dumps(unsupported_deployment))
            with self.subTest(optional=optional),self.assertRaisesRegex(ValidationError,"unsupported"):
                replace(native,readiness_verifier=replace(dv,readiness_verifier=unsupported_readiness))
        def whole(body=None,token=None,tokens=(),human=None):
            return native.verify(actual_bytes,association_bytes,ordinary_compact,
                decision_bytes=rfc8785.dumps(decision),attestation_bytes=rfc8785.dumps(attestation),
                invocation_evidence=b"fixture-actual-invocation",now=1000,clock_healthy=True,
                geometry_body_bytes=rfc8785.dumps(geometry if body is None else body),adjudication_token=token,adjudication_tokens=tokens,
                human_claims_bytes=human)
        def check_signed_core(selected, label):
            def evaluate(candidate=ordinary_compact):
                association = dict(json.loads(association_bytes),
                    proof_digest=digest_complete_proof(candidate, algorithm="sha256"))
                return selected.verify(actual_bytes, rfc8785.dumps(association), candidate,
                    decision_bytes=rfc8785.dumps(decision), attestation_bytes=rfc8785.dumps(attestation),
                    invocation_evidence=b"fixture-actual-invocation", now=1000, clock_healthy=True,
                    geometry_body_bytes=rfc8785.dumps(geometry))

            self.assertEqual(evaluate().reason, "NATIVE_PREREQUISITES_VALID")
            check_declaration_installation(self, label, selected)
            check_constraints(self, label, geometry, evaluate)
            check_proof_times(self, label, ordinary, sign_ordinary, evaluate)
            check_soul_cases(self, label, soul_source, evaluate)
            check_prior_veto(self, label, geometry, evaluate)
            check_aggregation_windows(self, label, environment, rfc8785.dumps(operation), software, evaluate)
            check_capacity_cases(self, label, selected, actual_bytes, geometry, ordinary, sign_ordinary, sign_decision,
                                 rfc8785.dumps(decision), rfc8785.dumps(attestation), software)
            check_tier_cases(self, label, selected, actual_bytes, geometry, ordinary, sign_ordinary, sign_decision,
                             rfc8785.dumps(decision), rfc8785.dumps(attestation), software)

        if level == 2:
            threshold_source.evidence = participation
            tools = os.environ.get("KTP_FROST_TEST_TOOLS")
            if tools:
                from tests.unit.core._v3_frost_fixture import install_fixture_frost

                policy = install_fixture_frost(tools, binding, ("one", "two", "three"), 2, level=2)
                threshold_verifier = replace(threshold_verifier, threshold_policy=policy)
            check_signed_core(replace(native, readiness_verifier=threshold_verifier), "Standard")
        else:
            check_signed_core(native, "Basic")
        from tests.unit.core._v3_readiness_lifecycle import check_readiness_lifecycle

        check_readiness_lifecycle(
            self, verifier=verifier, evaluate=evaluate, check_decision=check_decision,
            request=request, operation=operation, state=state, keys=keys,
            attestation=attestation, decision=decision, seal=seal, seal_decision=seal_decision,
            digest=digest, whole=whole, soul_source=soul_source, software=software,
            boundary_state=boundary_state,
        )
        combined=whole()
        self.assertEqual(combined.reason,"NATIVE_PREREQUISITES_VALID")
        self.assertEqual(combined.supervision,"stable")
        self.assertEqual(combined.expires_at,1006)
        environment.missing_factor = True
        missing_factor = whole()
        self.assertEqual(missing_factor.reason, "TRUST_INSUFFICIENT")
        self.assertEqual(missing_factor.supervision, "silent_veto")
        self.assertIsNone(missing_factor.expires_at)
        environment.missing_factor = False
        history_enabled = native
        native = replace(native, software_source=None)
        self.assertEqual(whole().reason, "SOFTWARE_HISTORY_REQUIRED")
        native = history_enabled
        software.action_class = "Admin (security)"
        tier_denial = whole()
        self.assertEqual(tier_denial.reason, "SOFTWARE_TIER_RESTRICTED")
        self.assertEqual(tier_denial.supervision, "silent_veto")
        self.assertIsNone(tier_denial.expires_at)
        software.action_class = "Write (logs)"
        if level == 1:
            return
        from tests.unit.core._v3_existing_native_checks import check_native_revalidation
        reservation_verifier,reservation_state=check_native_revalidation(self,native,combined,state,boundary_state)
        from tests.unit.core._v3_clearance_fixture import fixture as clearance_fixture
        cf=clearance_fixture(native,combined,operation,deployment)
        def clearance(value=combined):return cf["verifier"].evaluate(value,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        cleared=clearance()
        self.assertTrue(cleared.valid);self.assertEqual(cleared.kind,"Clear");self.assertTrue(cleared.conditional_clear)
        self.assertFalse(cleared.action_permitted)
        self.assertEqual(cleared.supervision,combined.supervision)
        self.assertEqual(cleared.tightened_constraints_bytes,combined.tightened_constraints_bytes)
        self.assertEqual(cleared.expires_at,1006)
        from tests.unit.core._v3_software_consumption_checks import check_consumption
        check_consumption(self,native,combined,operation,deployment,(reservation_verifier,reservation_state,state,boundary_state))
        from tests.unit.core._v3_soul_stop_checks import check_soul_stop
        check_soul_stop(self,native,operation,deployment,actual_bytes,association_bytes,ordinary,ordinary_key,private,decision,attestation,geometry)
        from tests.unit.core._v3_capacity_stop_checks import check_capacity_stop
        check_capacity_stop(self,native,whole,geometry,operation,deployment)
        from tests.unit.core._v3_clearance_fixture import install_authority
        authority_cf=clearance_fixture(native,combined,operation,deployment)
        authority_f=install_authority(authority_cf,operation,deployment)
        def authority_clearance():return authority_cf["verifier"].evaluate(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        self.assertTrue(authority_clearance().conditional_clear)
        self.assertTrue(authority_clearance().authority_separation.valid)
        authority_f["s"]["inventory"]["lease_constructor_processes"].append("process:helper")
        authority_f["refresh"]()
        self.assertEqual(authority_clearance().reason,"AGENT_CAN_CONSTRUCT_LEASE")
        self.assertFalse(authority_clearance().conditional_clear)
        from tests.unit.core._v3_clearance_fixture import install_management
        # Expiry is classified using a real signed ordinary proof at its actual
        # expiry instant, with current independent management and grant state.
        from kinetic_trust_library.v3.proof_expiry import InstalledProofExpiryVerifier
        expired_native=native.verify(actual_bytes,association_bytes,ordinary_compact,
            decision_bytes=rfc8785.dumps(decision),attestation_bytes=rfc8785.dumps(attestation),
            invocation_evidence=b"fixture-actual-invocation",now=1008,clock_healthy=True)
        self.assertEqual(expired_native.association.proof_verification.reason,"TP_TIME")
        expiry_cf=clearance_fixture(native,expired_native,operation,deployment,now=1008)
        install_management(expiry_cf,operation,deployment,expired_native,now=1008)
        ep=dict(id="proof-expiry:clear",version=1,zone="zone:alpha",
            formula="signed-ordinary-expiry-refresh-v1",refresh_path="proof:refresh")
        ev=InstalledProofExpiryVerifier(pv,rfc8785.dumps(ep))
        cp=expiry_cf["profiles"]["clearance"];cp["proof_expiry_profile_digest"]=digest(ep)
        expiry_cf["state"]["profile_digest"]=digest(cp)
        expiry_cf["verifier"]=replace(expiry_cf["verifier"],profile_bytes=rfc8785.dumps(cp),proof_expiry_verifier=ev)
        def expiry_clearance():return expiry_cf["verifier"].evaluate(expired_native,actual_operation=operation,
            evaluated_at=1008,clock_healthy=True)
        expired_result=expiry_clearance()
        self.assertEqual(expired_result.kind,"Expired");self.assertEqual(expired_result.reissue_path,"proof:refresh")
        self.assertFalse(expired_result.action_permitted);self.assertFalse(expired_result.hand_back_required)
        self.assertEqual(expired_result.lease.expires_at,1108)
        other_operation=dict(operation,resource="resource:different")
        from kinetic_trust_library.v3.demand_operation import digest_demand_operation
        expiry_cf["state"]["operation_digest"]=digest_demand_operation(other_operation,algorithm="sha256")
        # Current management is also bound to the invocation: no substitution
        # may turn the old native result into a refreshed action.
        with self.assertRaises(ValidationError):
            expiry_cf["verifier"].evaluate(expired_native,actual_operation=other_operation,
                evaluated_at=1008,clock_healthy=True)
        expiry_cf["state"]["operation_digest"]=digest_demand_operation(operation,algorithm="sha256")
        expiry_cf["state"]["lease"]["revoked"]=True
        self.assertEqual(expiry_clearance().reason,"LEASE_REVOKED")
        self.assertTrue(expiry_clearance().hand_back_required)
        expiry_cf["state"]["lease"]["revoked"]=False
        expiry_cf["state"]["current_grant_epoch"]+=1
        self.assertEqual(expiry_clearance().reason,"LEASE_EPOCH_CHANGED")
        expiry_cf["state"]["current_grant_epoch"]-=1
        saved_lease=expiry_cf["state"]["lease"];saved_intent=expiry_cf["state"]["intent"]
        expiry_cf["state"].update(lease=None,intent=None)
        no_grant=expiry_clearance()
        self.assertEqual(no_grant.kind,"Expired");self.assertEqual(no_grant.reissue_path,"proof:refresh")
        self.assertIsNone(no_grant.lease);self.assertFalse(no_grant.hand_back_required)
        self.assertFalse(no_grant.action_permitted)
        saved_template_digest=expiry_cf["state"]["template_digest"]
        expiry_cf["state"]["template_digest"]=None
        self.assertEqual(expiry_clearance().kind,"Expired")
        expiry_cf["state"]["template_digest"]=saved_template_digest
        expiry_cf["state"]["mutates_relation"]=True
        self.assertEqual(expiry_clearance().reason,"CLEARANCE_LEASE_INVALID")
        expiry_cf["state"]["mutates_relation"]=False
        expiry_cf["state"]["management_admission_anchor"]="audit:wrong-admission"
        self.assertEqual(expiry_clearance().reason,"CLEARANCE_MANAGEMENT_GRANT_BINDING")
        expiry_cf["state"]["management_admission_anchor"]="audit:admission"
        expiry_cf["state"]["intent"]=saved_intent
        self.assertEqual(expiry_clearance().reason,"CLEARANCE_LEASE_INVALID")
        expiry_cf["state"].update(lease=saved_lease,intent=saved_intent)
        saved_lease["expires_at"]=1008
        lease_expired=expiry_clearance()
        self.assertEqual(lease_expired.kind,"Expired")
        self.assertEqual(lease_expired.reissue_path,"admission:reissue")
        self.assertIsNone(lease_expired.proof_expiry)
        saved_lease["expires_at"]=1108
        expiry_cf["state"]["adverse_stop"]={"kind":"Revoked"}
        self.assertEqual(expiry_clearance().reason,"CLEARANCE_HAND_BACK_REQUIRED")
        self.assertIsNone(expiry_clearance().proof_expiry)
        with self.assertRaises(ValidationError):
            replace(expiry_cf["verifier"],proof_expiry_verifier=None)
        # Without the optional refresh policy an expired proof is still routine
        # expiry, never an adverse stop (hand-back section 3).
        plain_cf=clearance_fixture(native,expired_native,operation,deployment,now=1008)
        def plain_clearance():return plain_cf["verifier"].evaluate(expired_native,actual_operation=operation,
            evaluated_at=1008,clock_healthy=True)
        plain=plain_clearance()
        self.assertEqual((plain.kind,plain.reason,plain.reissue_path),("Expired","CLEARANCE_PROOF_EXPIRED","admission:reissue"))
        self.assertFalse(plain.hand_back_required);self.assertFalse(plain.action_permitted)
        plain_cf["state"]["lease"]["revoked"]=True
        self.assertEqual(plain_clearance().reason,"LEASE_REVOKED")
        plain_cf["state"]["lease"]["revoked"]=False
        install_management(plain_cf,operation,deployment,expired_native,now=1008)
        granted=dict(lease=plain_cf["state"]["lease"],intent=plain_cf["state"]["intent"])
        plain_cf["state"].update(lease=None,intent=None)
        no_lease=plain_clearance()
        self.assertEqual((no_lease.kind,no_lease.reason,no_lease.reissue_path),("Expired","CLEARANCE_PROOF_EXPIRED","admission:reissue"))
        self.assertFalse(no_lease.hand_back_required);self.assertFalse(no_lease.action_permitted)
        plain_cf["state"].update(granted)
        class Unreachable:
            def resolve(self,**facts):raise ConnectionError("fixture outage")
        with self.assertLogs("kinetic_trust_library.v3","WARNING"):
            outage=replace(plain_cf["verifier"],context_source=Unreachable()).evaluate(expired_native,
                actual_operation=operation,evaluated_at=1008,clock_healthy=True)
        self.assertEqual((outage.reason,outage.kind,outage.hand_back_required),("CLEARANCE_SOURCE_UNAVAILABLE",None,True))
        management_cf=clearance_fixture(native,combined,operation,deployment)
        management_state,management_records=install_management(management_cf,operation,deployment,combined)
        def management_clearance(previous=None):return management_cf["verifier"].evaluate(combined,actual_operation=operation,
            evaluated_at=1000,clock_healthy=True,previous_management=previous)
        managed=management_clearance();self.assertTrue(managed.conditional_clear)
        management_cf["state"]["management_admission_anchor"]="another:admission"
        self.assertEqual(management_clearance().reason,"CLEARANCE_MANAGEMENT_GRANT_BINDING")
        management_cf["state"]["management_admission_anchor"]="audit:admission"
        management_state["regime"]="unmanaged";management_state["event_count"]=2
        management_cf["wire"]["reason"]=management_cf["hand_back_state"]["reason"]="demotion"
        management_state["history"].append(dict(kind="demoted",anchor="audit:demotion",sequence=6,occurred_at=1000,
            authority="authority:a",hand_back_digest=digest(management_cf["wire"])))
        management_state["ledger_head"]=dict(anchor="audit:head:6",sequence=6)
        from kinetic_trust_library.v3.installed_management import HistoricalDemotionHandBack
        management_records.append(HistoricalDemotionHandBack(rfc8785.dumps(operation),rfc8785.dumps(management_cf["wire"])))
        demoted=management_clearance(managed.management)
        self.assertEqual(demoted.reason,"CLEARANCE_UNMANAGED");self.assertFalse(demoted.conditional_clear)
        self.assertEqual(demoted.management.public_response.status,401)
        formation=cf["state"]["formation"]
        cf["state"]["formation"]=None
        self.assertEqual(clearance().reason,"CLEARANCE_FORMATION_REQUIRED")
        cf["state"]["formation"]=formation
        formation["objection_at"]=950
        self.assertEqual(clearance().reason,"CLEARANCE_FORMATION_CLASSIFICATION_REQUIRED")
        original_signature=(formation['countersigned_at'],formation['countersignature_anchor'])
        formation['countersigned_at']=formation['countersignature_anchor']=None
        unsigned=clearance()
        self.assertEqual(unsigned.reason,'CLEARANCE_FORMATION_CLASSIFICATION_REQUIRED')
        self.assertFalse(unsigned.conditional_clear)
        formation['countersigned_at'],formation['countersignature_anchor']=original_signature
        formation["objection_at"]=None
        formation["counterparty"]=""
        self.assertEqual(clearance().reason,"CLEARANCE_FORMATION_INVALID")
        formation["counterparty"]="person:counterparty"
        self.assertTrue(clearance().conditional_clear)
        cf["state"]["lease"]["expires_at"]=1002
        self.assertEqual(clearance().expires_at,1002)
        cf["state"]["lease"]["expires_at"]=1000
        expired=clearance()
        self.assertTrue(expired.valid);self.assertEqual(expired.kind,"Expired");self.assertFalse(expired.conditional_clear)
        cf["state"]["lease"]["expires_at"]=1100
        cf["state"]["lease"]["revoked"]=True
        self.assertTrue(clearance().hand_back_required)
        cf["state"]["lease"]["revoked"]=False
        cf["state"]["adverse_stop"]=dict(id="stop:1",kind="Exceeded",reason=cf["wire"]["reason"],
            issued_at=cf["wire"]["issued_at"],hand_back_digest=digest(cf["wire"]))
        cf["state"]["stop_evaluation"]=dict(proof_digest="sha256:"+"c"*64,evaluated_at=999,soul_stop=None,soul_authorities=[])
        self.assertTrue(clearance().hand_back_required)
        cf["records"]["hand_back"]=rfc8785.dumps(cf["wire"])
        stopped=clearance()
        self.assertTrue(stopped.valid);self.assertEqual(stopped.kind,"Exceeded");self.assertFalse(stopped.conditional_clear)
        self.assertEqual(stopped.non_clearance.hand_back.delivery_state,"parked")
        cf["state"]["adverse_stop"]=None;cf["state"].pop("stop_evaluation",None);cf["records"]["hand_back"]=None
        cf["template_state"]["registration_status"]="withdrawn"
        self.assertEqual(clearance().reason,"CLEARANCE_TEMPLATE_UNAVAILABLE")
        cf["template_state"]["registration_status"]="registered"
        cf["template_state"]["template"]["registered_at"]=cf["state"]["lease"]["issued_at"]+1
        late_digest=digest(cf["template_state"]["template"])
        old_template_digest=cf["state"]["lease"]["template_digest"]
        cf["state"]["template_digest"]=cf["state"]["lease"]["template_digest"]=late_digest
        self.assertEqual(clearance().reason,"CLEARANCE_TEMPLATE_BINDING")
        cf["template_state"]["template"]["registered_at"]=900
        cf["state"]["template_digest"]=cf["state"]["lease"]["template_digest"]=old_template_digest
        cf["state"]["consequence_class"]=cf["state"]["lease"]["consequence_class"]=cf["state"]["intent"]["consequence_class"]="Relational"
        cf["state"]["mutates_relation"]=True;cf["state"]["lease"].update(kind="single-use",nonce="nonce:one-step",expires_at=None)
        self.assertEqual(clearance().reason,"CLEARANCE_RELATIONAL_UNSUPPORTED")
        from dataclasses import replace
        other_policy=replace(native)
        self.assertEqual(replace(cf["verifier"],native_verifier=other_policy).evaluate(combined,
            actual_operation=operation,evaluated_at=1000,clock_healthy=True).reason,"CLEARANCE_NATIVE_POLICY")
        from tests.unit.core._v3_clearance_fixture import install_reissue
        from tests.unit.core.test_v3_hand_back_hysteresis import event as hysteresis_event
        rcf=clearance_fixture(native,combined,operation,deployment)
        rv,rs,refresh_grant=install_reissue(rcf,operation,deployment)
        def reissue_clear():return rcf["verifier"].evaluate(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        self.assertTrue(reissue_clear().conditional_clear)
        prior=hysteresis_event(2,operation["actor"],occurred=940);prior["adjudications"][0]["decided_at"]=941
        rs["history"].append(prior);rs["pricing_profiles"][prior["stop_anchor"]]=json.loads(rv.profile_bytes)["hysteresis_profile_digest"]
        blocked=reissue_clear()
        self.assertEqual(blocked.reason,"REISSUE_TOO_EARLY");self.assertTrue(blocked.hand_back_required)
        rcf["state"]["lease"]["issued_at"]=970;refresh_grant()
        self.assertTrue(reissue_clear().conditional_clear)
        rs["expires_at"]=1002
        self.assertEqual(reissue_clear().expires_at,1002)
        rs["current_grant_epoch"]=6
        self.assertEqual(reissue_clear().reason,"CLEARANCE_REISSUE_BINDING")
        with self.assertRaisesRegex(ValidationError,"symmetric"):replace(rcf["verifier"],reissue_verifier=None)
        from tests.unit.core._v3_clearance_fixture import install_relational
        relational_cf=clearance_fixture(native,combined,operation,deployment)
        commit_fixture,relational_history=install_relational(relational_cf,operation,deployment)
        human=commit_fixture["f"]
        def relational_clear(token=True):
            return relational_cf["verifier"].evaluate(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True,
                relational_token_bytes=human["f"]["sign"]() if token else None)
        relational=relational_clear()
        self.assertTrue(relational.conditional_clear);self.assertFalse(relational.action_permitted)
        self.assertTrue(relational.relational_commit.conditional_commit)
        self.assertEqual(relational.expires_at,1005)
        self.assertEqual(relational.supervision,combined.supervision)
        self.assertEqual(relational.tightened_constraints_bytes,combined.tightened_constraints_bytes)
        relational_cf["template_state"]["expires_at"]=1002
        short_relational=relational_clear()
        self.assertEqual(short_relational.expires_at,1002)
        self.assertEqual(short_relational.relational_commit.expires_at,1002)
        relational_cf["template_state"]["expires_at"]=1007
        self.assertFalse(relational_clear(False).conditional_clear)
        human["rs"]["nonce_state"]["consumed"]=True
        self.assertFalse(relational_clear().conditional_clear)
        human["rs"]["nonce_state"]["consumed"]=False
        commit_fixture["s"]["nonce"]["consumed_at"]=999
        self.assertFalse(relational_clear().conditional_clear)
        commit_fixture["s"]["nonce"]["consumed_at"]=None
        human["s"]["topology_epoch"]=human["s"]["decision"]["topology_epoch"]=6
        human["f"]["state"]["topology_epoch"]=human["f"]["payload"]["topology_epoch"]=6
        commit_fixture["s"]["topology_epoch"]=6;human["refresh"]()
        self.assertEqual(relational_clear().reason,"CLEARANCE_RELATIONAL_COMMIT_BINDING")
        human["s"]["topology_epoch"]=human["s"]["decision"]["topology_epoch"]=5
        human["f"]["state"]["topology_epoch"]=human["f"]["payload"]["topology_epoch"]=5
        commit_fixture["s"]["topology_epoch"]=5;human["refresh"]()
        relational_cf["template_state"]["registration_status"]="withdrawn"
        self.assertFalse(relational_clear().conditional_clear)
        relational_cf["template_state"]["registration_status"]="registered"
        with self.assertRaises(ValidationError):replace(relational_cf["verifier"],relational_commit_verifier=None)
        wrong_route_cf=clearance_fixture(native,combined,operation,deployment)
        wrong_commit,_=install_relational(wrong_route_cf,operation,deployment,"repair:other-route")
        wrong_route=wrong_route_cf["verifier"].evaluate(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True,
            relational_token_bytes=wrong_commit["f"]["f"]["sign"]())
        self.assertEqual(wrong_route.reason,"CLEARANCE_RELATIONAL_REPAIR_BINDING")
        full_cf=clearance_fixture(native,combined,operation,deployment)
        full_commit,_=install_relational(full_cf,operation,deployment,production_review=True)
        from tests.unit.core.test_v3_relational_commit import install_commit_review
        review_state=full_commit["review_state"]
        review_state["history"][0]["reviewed_at"]=review_state["history"][0]["acknowledged_at"]
        install_commit_review(full_commit,review_state)
        def full_clear():return full_cf["verifier"].evaluate(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True,
            relational_token_bytes=full_commit["f"]["f"]["sign"]())
        full=full_clear();self.assertTrue(full.conditional_clear);self.assertFalse(full.action_permitted)
        self.assertTrue(full.relational_commit.decision.production_review.review_current)
        self.assertEqual(full.supervision,combined.supervision)
        from copy import deepcopy
        saved_review=deepcopy(review_state)
        from tests.unit.core.test_v3_decision_review import event as production_event
        second=production_event(2,same_time=True,actor=operation["actor"])
        second.update(sequence=101,decided_at=999,acknowledged_at=998,reviewed_at=998)
        second["sample"].update(sequence=102,drawn_at=999);second["reviews"][0].update(sequence=103,completed_at=1000)
        review_state["history"].append(second);review_state["governing_profiles"][second["anchor"]]=review_state["profile_digest"]
        review_state["ledger_head"].update(anchor="sha256:"+"9"*64,sequence=110);review_state["state_revision"]+=1
        rubber_stamp=full_clear();self.assertFalse(rubber_stamp.conditional_clear)
        self.assertEqual(rubber_stamp.reason,"DECISION_REVIEW_RUBBER_STAMP_FINDING")
        self.assertTrue(rubber_stamp.hand_back_required)
        review_state.clear();review_state.update(deepcopy(saved_review))
        prior=review_state["history"][0];prior["reviews"]=[]
        review_state["open_obligations"]=[prior["sample"]["anchor"]]
        overdue=full_clear();self.assertFalse(overdue.conditional_clear)
        self.assertEqual(overdue.reason,"DECISION_REVIEW_OVERDUE");self.assertTrue(overdue.hand_back_required)
        prior["sample"]["drawn_at"]=992
        install_commit_review(full_commit,review_state)
        bounded=full_clear();self.assertTrue(bounded.conditional_clear)
        self.assertEqual(bounded.expires_at,1002);self.assertEqual(bounded.relational_commit.expires_at,1002)
        old_policy=deepcopy(review_state["profile_registry"][review_state["profile_digest"]])
        old_policy.update(version=2,review_sla_seconds=30);old_policy["sampling_rate"]=dict(numerator=2,denominator=2)
        old_policy_digest=digest(old_policy)
        review_state["profile_registry"][old_policy_digest]=old_policy
        review_state["registries"][old_policy_digest]=deepcopy(review_state["registries"][review_state["profile_digest"]])
        prior["sample"]["draw"]=1;review_state["governing_profiles"][prior["anchor"]]=old_policy_digest
        review_state["state_revision"]+=1;install_commit_review(full_commit,review_state)
        historical=full_clear();self.assertTrue(historical.conditional_clear)
        self.assertEqual(historical.relational_commit.decision.production_review.projection.pending_reviews[0][2],1022)
        self.assertEqual(historical.expires_at,1005)
        boundary_state["subject_class"]="outsider"
        denied_boundary=whole()
        self.assertEqual(denied_boundary.reason,"BOUNDARY_SUBJECT")
        self.assertIsNone(denied_boundary.canonical_geometry_bytes)
        self.assertIsNone(denied_boundary.readiness)
        self.assertEqual(denied_boundary.boundary.review_routes,(("customer","urn:review:customer"),))
        boundary_state["subject_class"]="guarantor"
        boundary_state["expires_at"]=1002
        self.assertEqual(whole().expires_at,1002)
        boundary_state["expires_at"]=1008
        self.assertEqual(combined.readiness.proof_verification.root_verification.checked_at,1000)
        from dataclasses import replace
        nested_pv=replace(pv,expected_context_bytes=rfc8785.dumps({**json.loads(pv.expected_context_bytes),"ring_depth":1}))
        with self.assertRaisesRegex(ValidationError,"enclosing"):
            replace(native,association_verifier=replace(av,proof_verifier=nested_pv),
                readiness_verifier=replace(dv,proof_verifier=nested_pv),local_geometry_verifier=replace(gv,proof_verifier=nested_pv))
        from kinetic_trust_library.v3.native_stop_resolution import InstalledNativeReadinessStopResolver,PreparedNativeStop
        state["status"]="inactive"
        unready=whole();self.assertEqual(unready.reason,"READINESS_INVALID")
        unready=native.revalidate_existing(combined,reservation_verifier=reservation_verifier,
            invocation_evidence=b"fixture-actual-invocation",now=1000,clock_healthy=True)
        self.assertEqual(unready.reason,"READINESS_INVALID");self.assertEqual(unready.association.reason,"RB_CURRENT")
        ready_stop_cf=clearance_fixture(native,unready,operation,deployment)
        ready_management,_=install_management(ready_stop_cf,operation,deployment,unready)
        ready_management["expires_at"]=1002
        ready_stop_policy=dict(id="native-stop:readiness",version=1,zone="zone:alpha",formula="native-readiness-return-path-v1",
            clearance_profile_digest=digest(ready_stop_cf["profiles"]["clearance"]))
        class ReadyStopPreparation:
            def prepare(self,**kwargs):
                wire=ready_stop_cf["wire"];wire["reason"]="exceeded_permit_condition"
                ready_stop_cf["hand_back_state"].update(reason=wire["reason"],stop_origin="system")
                ready_stop_cf["state"]["adverse_stop"]=dict(id="audit:readiness-stop",kind="Exceeded",reason=wire["reason"],
                    issued_at=wire["issued_at"],hand_back_digest=digest(wire))
                ready_stop_cf["state"]["stop_evaluation"]=json.loads(kwargs["cause_bytes"])["stop_evaluation"]
                ready_stop_cf["records"]["hand_back"]=rfc8785.dumps(wire)
                return PreparedNativeStop(kwargs["cause_bytes"],"audit:readiness-stop",rfc8785.dumps(wire),b"modeled original readiness failure stop")
        ready_resolver=InstalledNativeReadinessStopResolver(ready_stop_cf["verifier"],rfc8785.dumps(ready_stop_policy),ReadyStopPreparation())
        ready_resolved=ready_resolver.evaluate(unready,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        self.assertEqual(ready_resolved.clearance.kind,"Exceeded");self.assertEqual(ready_resolved.expires_at,1002)
        self.assertEqual(json.loads(ready_resolved.cause_bytes)["native_reason"],"READINESS_INVALID")
        self.assertEqual(json.loads(ready_resolved.cause_bytes)["readiness_input_digests"],[digest(decision),digest(attestation)])
        self.assertEqual(json.loads(ready_resolved.cause_bytes)["readiness_context_digests"],[digest(request),digest(state),digest(keys)])
        self.assertIsNone(unready.readiness.readiness.authenticated_state_bytes)
        with self.assertRaises(ValidationError):ready_resolver.evaluate(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        state["status"]="active"
        from tests.unit.core.test_v3_adjudication import fixture as adjudication_fixture
        adjudication=adjudication_fixture(operation,deployment,1000)
        no_norm=native
        native=replace(native,adjudication_verifier=adjudication["verifier"])
        absent=whole()
        self.assertEqual(absent.reason,"ADJ_GATE_UNSATISFIED")
        self.assertEqual(absent.supervision,combined.supervision)
        self.assertEqual(absent.tightened_constraints_bytes,combined.tightened_constraints_bytes)
        favorable=whole(token=adjudication["sign"]())
        self.assertEqual(favorable.reason,"NATIVE_PREREQUISITES_VALID")
        self.assertEqual(favorable.canonical_geometry_bytes,combined.canonical_geometry_bytes)
        self.assertTrue(favorable.adjudication.gate_satisfied)
        self.assertEqual(favorable.expires_at,1006)
        gate_reservation,gate_reservation_state=check_native_revalidation(self,native,favorable,state,boundary_state,(adjudication["state"],))
        check_consumption(self,native,favorable,operation,deployment,(gate_reservation,gate_reservation_state,state,boundary_state,(adjudication["state"],),(adjudication,)))
        gate_cf=clearance_fixture(native,favorable,operation,deployment)
        gate_clear=gate_cf["verifier"].evaluate(favorable,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        self.assertTrue(gate_clear.conditional_clear)
        gate_stop=gate_cf["verifier"].evaluate(absent,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        self.assertFalse(gate_stop.valid);self.assertTrue(gate_stop.hand_back_required)
        from kinetic_trust_library.v3.native_stop_resolution import InstalledNativeAdjudicationStopResolver,PreparedNativeStop
        gate_management,_=install_management(gate_cf,operation,deployment,absent)
        gate_management["expires_at"]=1002
        stop_policy=dict(id="native-stop:adjudication",version=1,zone="zone:alpha",formula="native-adjudication-return-path-v1",
            clearance_profile_digest=digest(gate_cf["profiles"]["clearance"]))
        prepared=[]
        class StopPreparation:
            def prepare(self,**kwargs):
                prepared.append(kwargs)
                wire=gate_cf["wire"];wire["reason"]="exceeded_permit_condition"
                gate_cf["hand_back_state"].update(reason=wire["reason"],stop_origin="system")
                gate_cf["state"]["adverse_stop"]=dict(id="audit:native-stop",kind="Exceeded",reason=wire["reason"],
                    issued_at=wire["issued_at"],hand_back_digest=digest(wire))
                gate_cf["state"]["stop_evaluation"]=json.loads(kwargs["cause_bytes"])["stop_evaluation"]
                gate_cf["records"]["hand_back"]=rfc8785.dumps(wire)
                return PreparedNativeStop(kwargs["cause_bytes"],"audit:native-stop",rfc8785.dumps(wire),b"modeled appended exact cause and sealed current stop")
        resolver=InstalledNativeAdjudicationStopResolver(gate_cf["verifier"],rfc8785.dumps(stop_policy),StopPreparation())
        resolved=resolver.evaluate(absent,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        self.assertEqual(resolved.clearance.kind,"Exceeded");self.assertFalse(resolved.action_permitted)
        self.assertEqual(resolved.clearance.expires_at,1002);self.assertEqual(resolved.expires_at,1002)
        self.assertEqual(resolved.clearance.non_clearance.hand_back.delivery_state,"parked")
        self.assertTrue(resolved.clearance.non_clearance.hand_back.delivery_effort_required)
        self.assertEqual(json.loads(resolved.cause_bytes)["native_reason"],"ADJ_GATE_UNSATISFIED")
        self.assertEqual(prepared[0]["template_bytes"],resolved.template.template_bytes)
        with self.assertRaises(ValidationError):resolver.evaluate(favorable,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        self.assertEqual(len(prepared),1)
        gate_cf["state"]["adverse_stop"]=None;gate_cf["state"].pop("stop_evaluation",None);gate_cf["records"]["hand_back"]=None
        class UnregisteredPreparation:
            def prepare(self,**kwargs):return PreparedNativeStop(kwargs["cause_bytes"],"audit:missing",rfc8785.dumps(gate_cf["wire"]),b"no current stop record")
        with self.assertRaises(ValidationError):replace(resolver,preparation_source=UnregisteredPreparation()).evaluate(
            absent,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        class WrongCausePreparation:
            def prepare(self,**kwargs):return PreparedNativeStop(b"{}","audit:other",rfc8785.dumps(gate_cf["wire"]),b"wrong cause")
        with self.assertRaises(ValidationError):replace(resolver,preparation_source=WrongCausePreparation()).evaluate(
            absent,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        class OfflinePreparation:
            def prepare(self,**kwargs):raise OSError("stop ledger unavailable")
        with self.assertRaises(OSError):replace(resolver,preparation_source=OfflinePreparation()).evaluate(
            absent,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        class ChangedGrantPreparation(StopPreparation):
            def prepare(self,**kwargs):
                value=super().prepare(**kwargs)
                gate_cf["state"]["lease"]["revoked"]=True
                return value
        with self.assertRaises(ValidationError):replace(resolver,preparation_source=ChangedGrantPreparation()).evaluate(
            absent,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        gate_cf["state"]["lease"]["revoked"]=False
        gate_cf["state"]["adverse_stop"]=None;gate_cf["state"].pop("stop_evaluation",None);gate_cf["records"]["hand_back"]=None
        adjudication["payload"]["favorable"]=False
        self.assertEqual(whole(token=adjudication["sign"]()).reason,"ADJ_GATE_UNSATISFIED")
        adjudication["payload"]["favorable"]=True
        adjudication["state"]["evidence_digest"]="sha256:"+"0"*64
        self.assertEqual(whole(token=adjudication["sign"]()).reason,"ADJ_GATE_UNSATISFIED")
        optional_profile=dict(adjudication["profile"],gate_required=False)
        optional_verifier=replace(adjudication["verifier"],profile_bytes=rfc8785.dumps(optional_profile))
        native=replace(no_norm,adjudication_verifier=optional_verifier)
        adjudication["source"].unavailable=True
        unchanged=whole(token=adjudication["sign"]())
        self.assertEqual(unchanged.reason,"NATIVE_PREREQUISITES_VALID")
        self.assertEqual(unchanged.supervision,combined.supervision)
        self.assertEqual(unchanged.canonical_geometry_bytes,combined.canonical_geometry_bytes)
        optional_reservation,optional_reservation_state=check_native_revalidation(self,native,unchanged,state,boundary_state,(adjudication["state"],))
        check_consumption(self,native,unchanged,operation,deployment,(optional_reservation,optional_reservation_state,state,boundary_state,(adjudication["state"],),(adjudication,)))
        native=no_norm
        first=adjudication_fixture(operation,deployment,1000,gate_id="first")
        second=adjudication_fixture(operation,deployment,1000,gate_id="second")
        native=replace(no_norm,adjudication_verifiers=(first["verifier"],second["verifier"]))
        self.assertEqual(whole(tokens=(("first",first["sign"]()),)).reason,"ADJ_GATE_UNSATISFIED")
        both=(("first",first["sign"]()),("second",second["sign"]()))
        multiple=whole(tokens=both)
        self.assertEqual(multiple.reason,"NATIVE_PREREQUISITES_VALID")
        self.assertEqual(len(multiple.adjudications),2)
        self.assertEqual(multiple.canonical_geometry_bytes,combined.canonical_geometry_bytes)
        self.assertEqual(multiple.tightened_constraints_bytes,combined.tightened_constraints_bytes)
        self.assertEqual(multiple.supervision,combined.supervision)
        multi_reservation,multi_reservation_state=check_native_revalidation(self,native,multiple,state,boundary_state,(first["state"],second["state"]))
        check_consumption(self,native,multiple,operation,deployment,(multi_reservation,multi_reservation_state,state,boundary_state,(first["state"],second["state"]),(first,second)))
        self.assertEqual(whole(tokens=(("first",second["sign"]()),("second",first["sign"]()))).reason,"ADJ_GATE_UNSATISFIED")
        second["payload"]["favorable"]=False
        self.assertEqual(whole(tokens=(("first",first["sign"]()),("second",second["sign"]()))).reason,"ADJ_GATE_UNSATISFIED")
        second["payload"]["favorable"]=True
        second["payload"]["exp"]=1003
        self.assertEqual(whole(tokens=(("first",first["sign"]()),("second",second["sign"]()))).expires_at,1003)
        native=replace(native,adjudication_verifiers=tuple(reversed(native.adjudication_verifiers)))
        self.assertEqual(whole(tokens=(("first",first["sign"]()),("second",second["sign"]()))).expires_at,1003)
        with self.assertRaises(ValidationError):whole(tokens=(("first",first["sign"]()),("first",first["sign"]())))
        with self.assertRaises(ValidationError):whole(tokens=(("unknown",first["sign"]()),))
        with self.assertRaises(ValidationError):replace(native,adjudication_verifiers=(first["verifier"],first["verifier"]))
        with self.assertRaises(ValidationError):replace(native,adjudication_verifier=first["verifier"])
        native=no_norm
        from tests.unit.core.test_v3_normative_demand import fixture as normative_fixture
        nv,ns,_,_=normative_fixture(operation,deployment,1000,"zone:alpha")
        for value in ns["inputs"]:value["demand"]=34
        classifier=dict(id="urn:test:normative-classifier",version="test",unit="urn:ktp:unit:action-risk-points",formula="installed reference",
            normative_input_profile_digest=digest(json.loads(nv.profile_bytes)))
        saved_actual=actual_bytes;saved_association=association_bytes;saved_geometry=json.loads(rfc8785.dumps(geometry))
        normative_actual=json.loads(actual_bytes)
        normative_actual["classification_profile"]=dict(id=classifier["id"],digest=digest(classifier))
        actual_bytes=rfc8785.dumps(normative_actual)
        association_body=json.loads(association_bytes);association_body["request_digest"]=digest_canonical_request(normative_actual,algorithm="sha256")
        association_bytes=rfc8785.dumps(association_body);geometry["association"]=association_body
        native=replace(no_norm,normative_demand_verifier=nv,normative_classifier_profile_bytes=rfc8785.dumps(classifier))
        self.assertEqual(whole().reason,"NORMATIVE_DEMAND_BINDING")
        current_norm=nv.evaluate(actual_operation=operation,baseline_demand=35,evaluated_at=1000,clock_healthy=True)
        norm_term=dict(name="normative_demand",layer="term",state="modeled",source="urn:test:external-demand",
            value=current_norm.geometry_value(),evidence_digests=sorted([current_norm.profile_digest,current_norm.frame_digest]))
        geometry["inputs"].append(norm_term)
        clear=whole()
        self.assertEqual(clear.reason,"NATIVE_PREREQUISITES_VALID")
        self.assertEqual(clear.expires_at,1005)
        self.assertEqual(clear.supervision,combined.supervision)
        native=no_norm
        self.assertEqual(whole().reason,"NORMATIVE_DEMAND_POLICY_REQUIRED")
        native=replace(no_norm,normative_demand_verifier=nv,normative_classifier_profile_bytes=rfc8785.dumps(classifier))
        ns["inputs"][0]["demand"]=36
        self.assertEqual(whole().reason,"NORMATIVE_DEMAND_INCREASED")
        ns["inputs"][0]["demand"]=34
        ns["inputs"][0]["payload"]["importance"]=.8
        self.assertEqual(whole().reason,"NORMATIVE_DEMAND_BINDING")
        ns["inputs"][0]["payload"]["importance"]=.9
        ns["topology_epoch"]=6
        self.assertEqual(whole().reason,"NORMATIVE_DEMAND_TOPOLOGY")
        ns["topology_epoch"]=5
        class NormativeOutage:
            def resolve(self,**kwargs):raise ConnectionError("fixture outage")
        available=native
        native=replace(native,normative_demand_verifier=replace(nv,context_source=NormativeOutage()))
        with self.assertLogs("kinetic_trust_library.v3","WARNING"):
            self.assertEqual(whole().reason,"NORMATIVE_DEMAND_UNAVAILABLE")
        native=available
        first=adjudication_fixture(operation,deployment,1000,gate_id="norm-first")
        second=adjudication_fixture(operation,deployment,1000,gate_id="norm-second")
        native=replace(native,adjudication_verifiers=(first["verifier"],second["verifier"]))
        tokens=(("norm-first",first["sign"]()),("norm-second",second["sign"]()))
        self.assertEqual(whole(tokens=tokens).reason,"NATIVE_PREREQUISITES_VALID")
        self.assertEqual(whole(tokens=tokens[:1]).reason,"ADJ_GATE_UNSATISFIED")
        second["payload"]["favorable"]=False
        self.assertEqual(whole(tokens=(("norm-first",first["sign"]()),("norm-second",second["sign"]()))).reason,"ADJ_GATE_UNSATISFIED")
        actual_bytes=saved_actual;association_bytes=saved_association;geometry=saved_geometry;native=no_norm
        from tests.unit.core.test_v3_installed_repair import fixture as repair_fixture
        repair_verifier,repair_state,_,_,_=repair_fixture(operation,deployment)
        native=replace(no_norm,repair_verifier=repair_verifier)
        repair_state["breaches"][0]["standing_at_breach"]="40"
        repair_state["breaches"][0]["record_facts"]["standing_at_breach"]="40"
        # The accepted ordinary proof exceeds this repaired standing ceiling of 30.
        self.assertEqual(whole().reason,"REPAIR_STANDING")
        repair_state["breaches"][0]["standing_at_breach"]="100"
        repair_state["breaches"][0]["record_facts"]["standing_at_breach"]="100"
        def set_repair_ceiling(value):
            nonlocal ordinary_compact,association_bytes
            ordinary["ktp"]["applicable_ceilings"]=[item for item in ordinary["ktp"]["applicable_ceilings"] if item["ceiling"]!="repair_reentry"]
            if value is not None:ordinary["ktp"]["applicable_ceilings"].append(dict(ceiling="repair_reentry",value=value))
            message=(segment(rfc8785.dumps(dict(alg="EdDSA",kid=ordinary_key["kid"],typ="ktp-trust-proof+jwt")))+"."+segment(rfc8785.dumps(ordinary))).encode()
            ordinary_compact=message.decode()+"."+segment(private.sign(message))
            association_body=json.loads(association_bytes);association_body["proof_digest"]=digest_complete_proof(ordinary_compact,algorithm="sha256")
            association_bytes=rfc8785.dumps(association_body);geometry["association"]=association_body
            decision["proof_digest"]="sha256:"+hashlib.sha256(ordinary_compact.encode("ascii")).hexdigest()
            seal_decision()
        set_repair_ceiling(None)
        self.assertEqual(whole().reason,"REPAIR_CEILING")
        set_repair_ceiling(76)
        self.assertEqual(whole().reason,"REPAIR_CEILING")
        set_repair_ceiling(75)
        # Current assessment at 940 predates the reconciliation anchor at 950.
        self.assertEqual(whole().reason,"REPAIR_READINESS_STALE")
        repair_state["breaches"][0]["breached_at"]=850
        repair_state["breaches"][0]["record_facts"].update(breached_at=850,anchored_at=900)
        repaired=whole()
        self.assertEqual(repaired.reason,"NATIVE_PREREQUISITES_VALID")
        self.assertTrue(repaired.repair.reentry_eligible)
        self.assertEqual(repaired.canonical_geometry_bytes,combined.canonical_geometry_bytes)
        repair_state["expires_at"]=1002
        self.assertEqual(whole().expires_at,1002)
        repair_state["breaches"][0]["record_facts"]=None
        self.assertEqual(whole().reason,"REPAIR_UNRECONCILED")
        native=no_norm
        from tests.unit.core.test_v3_installed_ambient import fixture as ambient_fixture
        ambient_verifier,ambient_state,_,ambient_profile,_=ambient_fixture(operation,deployment,1000,"zone:alpha",None)
        ambient_state["current"].update(prior_stock=2,arrivals=[])
        ambient_state["current"]["prior_stock_by_class"]["act-outside-decision"]=2
        native=replace(no_norm,ambient_verifier=ambient_verifier)
        ambient_state["topology_epoch"]=4
        self.assertEqual(whole().reason,"AMBIENT_TOPOLOGY")
        ambient_state["topology_epoch"]=5
        self.assertEqual(whole().reason,"AMBIENT_BINDING")
        current_ambient=ambient_verifier.evaluate(actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        item=dict(name="ambient_repair",layer="term",state="modeled",source="urn:test:ambient-source",
            value=current_ambient.geometry_value(),evidence_digests=sorted([current_ambient.profile_digest,current_ambient.frame_digest]))
        geometry["inputs"].remove(zone_input);geometry["inputs"].append(item)
        with_ambient=whole()
        self.assertEqual(with_ambient.reason,"NATIVE_PREREQUISITES_VALID")
        self.assertEqual(with_ambient.ambient.pressure_floor,0)
        from tests.unit.core.test_v3_rule_repair import fixture as rule_fixture
        from kinetic_trust_library.v3.demand_supplier import _digest
        ambient_profile["recovery"]=dict(margin="0.1",stock_target=1,amendment_rate_limit="0.1",nonattendance_rate_limit="0.1",
            crisis_invariants_preserved=True,contingency=None,rule_repair=dict(recurrence_limit=2))
        ambient_state["recovery"]=dict(previous_tier="normal",history=[dict(starts_at=980,ends_at=990,
            utilization=0,open_stock=0,banked_excess=0,amendment_rate=0,nonattendance_rate=0)],
            amendment_rate=0,nonattendance_rate=0,rule_repair=rule_fixture())
        ambient_state["profile_digest"]=_digest(ambient_profile,"sha256")
        rule_verifier=replace(ambient_verifier,profile_bytes=rfc8785.dumps(ambient_profile))
        native=replace(native,ambient_verifier=rule_verifier)
        current_ambient=rule_verifier.evaluate(actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        item["value"]=current_ambient.geometry_value();item["evidence_digests"]=sorted([current_ambient.profile_digest,current_ambient.frame_digest])
        self.assertEqual(whole().ambient.rule_repair.closed_patterns,("pattern:profile",))
        ambient_state["recovery"]["rule_repair"]["patterns"][0]["amendment"]["cites"]=[]
        self.assertEqual(whole().reason,"AMBIENT_BINDING")
        current_ambient=rule_verifier.evaluate(actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        item["value"]=current_ambient.geometry_value();item["evidence_digests"]=sorted([current_ambient.profile_digest,current_ambient.frame_digest])
        self.assertEqual(whole().ambient.rule_repair.open_patterns,("pattern:profile",))
        del ambient_profile["recovery"];del ambient_state["recovery"]
        ambient_state["profile_digest"]=_digest(ambient_profile,"sha256");native=replace(native,ambient_verifier=ambient_verifier)
        current_ambient=ambient_verifier.evaluate(actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        item["value"]=current_ambient.geometry_value();item["evidence_digests"]=sorted([current_ambient.profile_digest,current_ambient.frame_digest])
        ambient_state["expires_at"]=1002
        self.assertEqual(whole().expires_at,1002)
        ambient_state["expires_at"]=1007;ambient_state["ledger_head"]="sha256:"+"b"*64;ambient_state["window_ledger_head"]=ambient_state["ledger_head"]
        self.assertEqual(whole().reason,"AMBIENT_BINDING")
        current_ambient=ambient_verifier.evaluate(actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        item["value"]=current_ambient.geometry_value()
        self.assertEqual(whole().reason,"AMBIENT_BINDING")
        item["evidence_digests"]=sorted([current_ambient.profile_digest,current_ambient.frame_digest])
        self.assertEqual(whole().reason,"NATIVE_PREREQUISITES_VALID")
        ambient_state["current"].update(prior_stock=10,arrivals=[dict(lineage="lineage:"+str(i),counts={"act-outside-decision":1}) for i in range(3)])
        ambient_state["current"]["prior_stock_by_class"]["act-outside-decision"]=10
        self.assertEqual(whole().reason,"AMBIENT_PRESSURE")
        ambient_state["reproduction_at_idle"]=".5"
        self.assertEqual(whole().reason,"AMBIENT_PROFILE_INVALID")
        ambient_state["reproduction_at_idle"]=".1"
        ambient_profile["declared_capacity"]=0
        from kinetic_trust_library.v3.demand_supplier import _digest
        zero=replace(ambient_verifier,profile_bytes=rfc8785.dumps(ambient_profile))
        ambient_state["profile_digest"]=_digest(ambient_profile,"sha256")
        native=replace(native,ambient_verifier=zero)
        self.assertEqual(whole().reason,"AMBIENT_HOSTING_FORBIDDEN")
        ambient_profile["declared_capacity"]=4
        ambient_profile["recovery"]=dict(margin="0.1",stock_target=1,amendment_rate_limit="0.1",nonattendance_rate_limit="0.1",
            crisis_invariants_preserved=False,contingency=None)
        ambient_state["recovery"]=dict(previous_tier="normal",history=[dict(starts_at=980,ends_at=990,
            utilization=0,open_stock=0,banked_excess=0,amendment_rate=0,nonattendance_rate=0)],amendment_rate=0,nonattendance_rate=0)
        ambient_state["profile_digest"]=_digest(ambient_profile,"sha256")
        native=replace(native,ambient_verifier=replace(ambient_verifier,profile_bytes=rfc8785.dumps(ambient_profile)))
        self.assertEqual(whole().reason,"AMBIENT_HOSTING_FORBIDDEN")
        geometry["inputs"].remove(item);geometry["inputs"].append(zone_input);native=no_norm
        from tests.unit.core.test_v3_federation import fixture as federation_fixture
        federation_policy,federation_state,_,federation_profile,_=federation_fixture(operation,deployment,1000,"zone:alpha")
        federation_profile["standing_binding"]="admission-digest-ceiling-v1"
        federation_profile["enforcement_classes"]["blue"]["factor_ceiling"]=1
        federation_state["profile_digest"]=_digest(federation_profile,"sha256")
        federation_policy=replace(federation_policy,profile_bytes=rfc8785.dumps(federation_profile))
        current_federation=federation_policy.evaluate(actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        marker=current_federation.standing_ceiling_name
        ordinary["ktp"]["applicable_ceilings"].append(dict(ceiling=marker,value=60));set_repair_ceiling(75)
        self.assertEqual(whole().reason,"FEDERATION_POLICY_REQUIRED")
        native=replace(no_norm,federation_verifier=federation_policy)
        self.assertEqual(whole().reason,"FEDERATION_BINDING")
        federation_term=dict(name="federation",layer="term",state="modeled",source="urn:test:federation-source",
            value=current_federation.geometry_value(),evidence_digests=sorted([current_federation.profile_digest,current_federation.frame_digest]))
        geometry["inputs"].append(federation_term)
        self.assertEqual(whole().reason,"NATIVE_PREREQUISITES_VALID")
        self.assertTrue(whole().federation.admitted)
        federation_state["expires_at"]=1002
        self.assertEqual(whole().expires_at,1002)
        federation_state["expires_at"]=1007;federation_state["admission_id"]="admission:replaced"
        self.assertEqual(whole().reason,"FEDERATION_BINDING")
        federation_state["admission_id"]="admission:1"
        original_ingress=federation_state["ingress_at"];federation_state["ingress_at"]=999
        later_admission=federation_policy.evaluate(actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        next(entry for entry in ordinary["ktp"]["applicable_ceilings"] if entry["ceiling"]==marker)["ceiling"]=later_admission.standing_ceiling_name
        set_repair_ceiling(75)
        self.assertEqual(whole().reason,"FEDERATION_ADMISSION")  # A correctly named marker still cannot predate its ingress.
        next(entry for entry in ordinary["ktp"]["applicable_ceilings"] if entry["ceiling"]==later_admission.standing_ceiling_name)["ceiling"]=marker
        federation_state["ingress_at"]=original_ingress;set_repair_ceiling(75)
        federation_state["lowered_factors"]=[dict(policy="decay",factor="0.5")]
        self.assertEqual(whole().reason,"FEDERATION_STANDING")
        federation_state["lowered_factors"]=[dict(policy="decay",factor="0.75")]
        self.assertEqual(whole().reason,"FEDERATION_BINDING")  # Still enough standing, but the old semantic frame is stale.
        current_federation=federation_policy.evaluate(actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        federation_term["value"]=current_federation.geometry_value()
        federation_term["evidence_digests"]=sorted([current_federation.profile_digest,current_federation.frame_digest])
        self.assertEqual(whole().reason,"NATIVE_PREREQUISITES_VALID")
        federation_state["lowered_factors"]=[];federation_state["attestation"]["current_valid"]=False
        self.assertEqual(whole().reason,"FEDERATION_EVIDENCE_INVALID")
        federation_state["attestation"]["current_valid"]=True
        ordinary["ktp"]["applicable_ceilings"].append(dict(ceiling=marker+"extra",value=60));set_repair_ceiling(75)
        self.assertEqual(whole().reason,"FEDERATION_BINDING")
        ordinary["ktp"]["applicable_ceilings"]=[entry for entry in ordinary["ktp"]["applicable_ceilings"] if not entry["ceiling"].startswith("federation_ingress.")]
        set_repair_ceiling(75);geometry["inputs"].remove(federation_term);native=no_norm
        from kinetic_trust_library.v3.human_eligibility import InstalledHumanEligibilityVerifier,AuthenticatedHumanContext
        class HumanSource:
            def resolve(self,*,checked_at,**kwargs):return AuthenticatedHumanContext(rfc8785.dumps(human_fixture_data["request"]),
                rfc8785.dumps(dict(human_fixture_data["context"],checked_at=checked_at)),b"fixture-authenticated-human-origin")
        hv=InstalledHumanEligibilityVerifier(rfc8785.dumps(deployment),rfc8785.dumps(human_fixture_data["profile"]),HumanSource(),2,"zone:alpha","service-recovery")
        # The same operation, now from a requester the deployment does not know as software.
        def by_person():return whole(human=rfc8785.dumps(human_fixture_data["claims"]))
        native=replace(no_norm,software_requesters=())
        self.assertEqual(by_person().reason,"HUMAN_POLICY_REQUIRED")
        native=replace(native,human_verifier=hv)
        self.assertEqual(whole().reason,"HUMAN_CLAIMS_REQUIRED")
        joined=by_person()
        self.assertEqual(joined.reason,"NATIVE_PREREQUISITES_VALID")
        self.assertEqual(joined.human.reason,"HUMAN_ELIGIBLE")
        self.assertEqual(joined.supervision,combined.supervision)
        self.assertEqual(joined.expires_at,combined.expires_at)
        # Commit conditions name the person's evidence, and a later check asks again.
        check_consumption(self,native,joined,operation,deployment,(reservation_verifier,reservation_state,state,boundary_state))
        human_fixture_data["request"]["request_id"]="other-human-invocation"
        self.assertEqual(by_person().reason,"HUMAN_INVALID")
        human_fixture_data["request"]["request_id"]=operation["request_id"]
        delegation=human_fixture_data["claims"]["delegations"][0]
        delegation.update(expires_at=1002,version=2)
        human_fixture_data["context"]["active_delegations"][delegation["delegation_id"]]=digest(delegation)
        human_fixture_data["context"]["state_epoch"]+=1
        self.assertEqual(by_person().expires_at,1002)
        delegation.update(expires_at=1150,version=3)
        human_fixture_data["context"]["active_delegations"][delegation["delegation_id"]]=digest(delegation)
        human_fixture_data["context"]["state_epoch"]+=1
        human_fixture_data["context"]["status"]="suspended"
        self.assertEqual(by_person().supervision,"silent_veto")
        human_fixture_data["context"]["status"]="active"
        state["status"]="revoked"
        # H01/H08: a current human delegation cannot restore revoked software readiness.
        restricted=by_person()
        self.assertEqual(restricted.human.reason,"HUMAN_ELIGIBLE")
        self.assertEqual((restricted.reason,restricted.supervision,restricted.expires_at),("READINESS_INVALID","silent_veto",None))
        native=no_norm
        self.assertEqual(restricted.tightened_constraints_bytes,combined.tightened_constraints_bytes)
        state["status"]="active"
        calls=adapter.calls
        wrong={**geometry,"association":{**geometry["association"],"request_digest":d("different-request")}}
        self.assertEqual(whole(wrong).reason,"DG_BINDING")
        self.assertEqual(adapter.calls,calls)
        geometry["gates"]["consumer"]="passed"
        geometry["consumer_result"]={"supervision":"stable","tightenedConstraints":{
            "profile":geometry["evaluation_profile"]["id"],"ceilings":[{"magnitude":"max_calls","max":9}]}}
        self.assertEqual(whole().reason,"DG_CONSTRAINTS")
        geometry["consumer_result"]["supervision"]="assisted"
        geometry["consumer_result"]["tightenedConstraints"]["ceilings"][0]["max"]=5
        tightened=whole()
        self.assertEqual(tightened.supervision,"assisted")
        self.assertEqual(json.loads(tightened.tightened_constraints_bytes)["ceilings"][0]["max"],5)
        geometry.pop("consumer_result");geometry["gates"]["consumer"]="not_evaluated"
        geometry["capacity"]["capacityKnown"]=False
        self.assertEqual(whole().reason,"DG_CONSTRAINTS")
        geometry["capacity"]["capacityKnown"]=True
        geometry["capacity"]["E"]=46
        self.assertEqual(whole().reason,"DG_INPUTS")
        geometry["capacity"]["E"]=45
        geometry["capacity"]["A"]=34
        self.assertEqual(whole().reason,"DG_INPUTS")
        geometry["capacity"]["A"]=35
        from kinetic_trust_library.v3.geometry_carrier import InstalledGeometryCarrierVerifier
        from kinetic_trust_library.v3.geometry_issuance import InstalledGeometryCarrierIssuer
        from kinetic_trust_library.v3.carrier_association import AssociationGeometryCarrier
        carrier_key={**key,"kid":"geometry-key","curve":"Ed25519","role":"decision-geometry-evaluator",
            "issuer":geometry["evaluator"],"audience":operation["audience"]}
        carrier_context=rfc8785.dumps(dict(identity=dict(evaluator=geometry["evaluator"],audience=operation["audience"],evaluated_at=1000),
            request=actual,proof=ordinary_compact,profile_expires_at=1006))
        cv=InstalledGeometryCarrierVerifier(rfc8785.dumps({carrier_key["kid"]:carrier_key}),carrier_context,gv,("EdDSA",))
        class GeometrySource:
            def produce(self,*,evaluated_at):return rfc8785.dumps(geometry)
        class GeometrySigner:
            def sign(self,message,**kwargs):return private.sign(message)
        carrier=InstalledGeometryCarrierIssuer(GeometrySource(),GeometrySigner(),cv,"EdDSA",carrier_key["kid"]).issue(now=1000,clock_healthy=True)
        protected_av=InstalledRequestAssociationVerifier(Invocation(),pv,Replay(),"sha256",True,AssociationGeometryCarrier(carrier.compact,cv))
        protected=InstalledNativeEvaluationVerifier(protected_av,dv,boundary_verifier=bv,software_source=software,
            repair_verifier=zone.repair,ambient_verifier=zone.ambient,software_requesters=(operation["subject"],),
            hibernation_source=never_hibernated)
        protected_result=protected.verify(actual_bytes,association_bytes,ordinary_compact,decision_bytes=rfc8785.dumps(decision),
            attestation_bytes=rfc8785.dumps(attestation),invocation_evidence=b"fixture-actual-invocation",now=1000,clock_healthy=True)
        self.assertEqual(protected_result.reason,"NATIVE_PREREQUISITES_VALID")
        self.assertEqual(protected_result.expires_at,1006)
        protected_reservation,protected_reservation_state=check_native_revalidation(self,protected,protected_result,state,boundary_state)
        check_consumption(self,protected,protected_result,operation,deployment,
            (protected_reservation,protected_reservation_state,state,boundary_state))
        substitution=protected.verify(actual_bytes,association_bytes,ordinary_compact,decision_bytes=rfc8785.dumps(decision),
            attestation_bytes=rfc8785.dumps(attestation),invocation_evidence=b"fixture-actual-invocation",now=1000,clock_healthy=True,
            geometry_body_bytes=rfc8785.dumps(geometry))
        self.assertEqual(substitution.reason,"DG_BINDING")
        state["status"]="revoked"
        self.assertEqual(check_decision().reason,"READINESS_INVALID")
        state["status"]="active"
        decision["expires_at"]=1009;seal_decision()
        self.assertEqual(check_decision().reason,"READINESS_DECISION_INVALID")
        decision["expires_at"]=1008;seal_decision()
        calls=adapter.calls
        self.assertEqual(evaluate(clock=False).reason,"READINESS_UNAVAILABLE")
        self.assertEqual(adapter.calls,calls)
        for field,value in (("status","revoked"),("readiness_epoch",4),("checked_at",999),("active_attestation_digest",d("unregistered"))):
            with self.subTest(field=field):
                original=state[field];state[field]=value
                self.assertEqual(evaluate().reason,"READINESS_INVALID")
                state[field]=original
        key["revoked"]=True
        self.assertEqual(evaluate().reason,"READINESS_INVALID")
        key["revoked"]=False
        request["subject"]["software_digest"]=d("changed-software")
        self.assertEqual(evaluate().reason,"READINESS_INVALID")
        request["subject"]["software_digest"]=d("software")
        original=request["scope"]["parameters_digest"]
        request["scope"]["parameters_digest"]=d("wrong-parameters")
        self.assertEqual(evaluate().reason,"READINESS_INVALID")
        request["scope"]["parameters_digest"]=original
        self.assertEqual(evaluate(raw=rfc8785.dumps(attestation).replace(b'"readiness_epoch":3',b'"readiness_epoch":3.0')).reason,"READINESS_INVALID")
        attestation["checks"][0]["observed_at"]=899;seal();state["active_attestation_digest"]=digest(attestation)
        self.assertEqual(evaluate().reason,"READINESS_INVALID")


if __name__ == "__main__": unittest.main()
