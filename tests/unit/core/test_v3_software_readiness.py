"""A software decision in a zone without hand-back: readiness is its required prerequisite, and there is no lease."""
from dataclasses import fields, replace
import hashlib
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError
from tests.unit.core._v3_supervision_fixture import Supervising

USABLE, PREPARED = "SOFTWARE_CONDITIONAL_CONSUMPTION", "SOFTWARE_ISSUANCE_PREPARED"
FORMULA = "native-readiness-software-consumption-v1"


def sha256(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class Zone:
    """One request in a small zone that declares no hand-back, and a signed software decision about it.

    The native evaluation, the decision's signature and every check are production code.
    """

    def __init__(self, *, edit=None, agreed=None, silent=(), gate=False, change_evidence=None, **changes):
        import rfc8785
        from tests.unit.core._v3_native_fixture import ZONE, NativeDeployment, digest, history
        from tests.unit.core._v3_software_fixture import evidence_fixture
        from tests.unit.core.test_v3_software_decision_signature import fixture as signed
        native = self.native = NativeDeployment(edit=edit)
        # Trust is exactly 30.
        native.history, native.demand, native.live_stress = history((100, 0.9, "CRISIS", 0.999)), 6, dict.fromkeys(silent)
        self.evidence = evidence_fixture(native.operation, native.deployment, zone=ZONE, thresholds=native.thresholds)
        policy = native.supervision = Supervising(native.operation, native.deployment)
        policy.profile["participants"] = self.evidence["profile"]["supervision_participants"]
        if agreed is not None:
            native.supervision_evidence = dict(supervision_statements=policy.statements(agreed))
        for name, value in changes.items():
            setattr(native, name, value)
        self.change_policy = None
        if gate:
            from tests.unit.core.test_v3_adjudication import fixture
            self.gate = fixture(native.operation, native.deployment, 1000)
            self.change_policy = lambda policy: replace(policy, adjudication_verifier=self.gate["verifier"])
            native.supervision_evidence = dict(native.supervision_evidence, adjudication_token=self.gate["sign"]())
        self.result = native.evaluate(change_policy=self.change_policy)
        profile = self.evidence["profile"]
        if change_evidence is not None:
            change_evidence(profile, self.evidence)
        self.evidence["state"]["profile_digest"] = digest(profile)
        self.evidence["state"]["assessment"].update(autonomyDemand=6, environmentalCapacity=30)
        self.evidence["refresh"]()
        _, self.key, self.signature_profile, self.body, self.sign = signed()
        self.signature_profile.update({name: profile[name] for name in ("zone", "execution_profile_digest", "policy_digest")})
        self.key.update(self.evidence["key"])
        self.profile = dict(id="software-consumer:a", version=1, zone=ZONE, formula=FORMULA, prerequisite_order=["readiness"],
                            evidence_profile_digest=digest(profile), signature_profile_digest=digest(self.signature_profile))
        self.evidence_verifier = replace(self.evidence["v"], profile_bytes=rfc8785.dumps(profile))
        binding = self.evidence["state"]["request_binding"]
        self.body.update(
            request_binding=binding, request_digest=digest(binding), evidence_digest=digest(self.evidence["records"]),
            proof_digest=sha256(self.result.association.compact_proof.encode("ascii")), consumption_epoch=1,
            evaluated_at=1000, expires_at=1004, prerequisite_digests=self.prerequisites())
        self.body["result"] = dict(
            autonomyDemand=6, environmentalCapacity=30, capacityKnown=True, repairPathVerified=True, supervisionAvailable=True,
            supervision="stable", rationale=["current calibrated software assessment"],
            tightenedConstraints=dict(profile="software-substrate-execution-v1", ceilings=[
                dict(magnitude=name, max=limit) for name, limit in self.evidence["state"]["requested_magnitudes"].items()]))

    def prerequisites(self):
        ready = () if self.result.readiness is None else (self.result.readiness.decision_bytes,)
        return [sha256(raw) for raw in (*ready, *(one.token_bytes for one in self.result.adjudications))]

    def measure(self, **numbers):
        """Let the evidence and the decision state the same numbers."""
        self.body["result"].update(numbers)
        self.evidence["state"]["assessment"].update(numbers)

    def verifier(self, policy=None, evidence=None, signature=None, **changes):
        import rfc8785
        from kinetic_trust_library.v3.software_readiness import InstalledSoftwareReadinessVerifier
        return InstalledSoftwareReadinessVerifier(
            self.native.policy if policy is None else policy, self.evidence_verifier if evidence is None else evidence,
            rfc8785.dumps(self.signature_profile) if signature is None else signature, rfc8785.dumps(dict(self.profile, **changes)))

    def facts(self, **changes):
        return dict(dict(actual_operation=self.native.operation, evaluated_at=1000, clock_healthy=True), **changes)

    def use(self, verifier=None, result=None, decision=None, **changes):
        return (verifier or self.verifier()).evaluate(
            decision or self.sign(), self.result if result is None else result, **self.facts(**changes))

    def unsigned(self):
        import rfc8785
        return rfc8785.dumps({name: value for name, value in self.body.items() if name != "signature"})

    def prepare(self, verifier=None):
        return (verifier or self.verifier()).prepare_issuance(
            self.unsigned(), self.result, algorithm="EdDSA", kid=self.key["kid"], **self.facts())


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class SoftwareReadinessTests(unittest.TestCase):
    def assertRefused(self, zone, reason, **options):
        use = zone.use(**options)
        self.assertEqual((use.reason, use.conditional_consumption, use.commit_conditions_bytes), (reason, False, None))
        return use

    def test_a_request_without_a_lease_may_go_on(self):
        zone = Zone()
        zone.body["result"]["margin"] = .8
        raw = zone.sign()
        use = zone.use(decision=raw)
        self.assertEqual((use.reason, use.verified, use.conditional_consumption), (USABLE, True, True))
        self.assertEqual((use.supervision, use.expires_at, use.decision_bytes), ("stable", 1001, raw))
        self.assertEqual(dict(use.ceilings), dict(effectBytes=1024, affectedObjects=1, fanoutTargets=1))
        self.assertEqual(use.native_constraints_bytes, zone.result.tightened_constraints_bytes)
        self.assertIs(use.native_result, zone.result)
        # It is a condition for the action, never the permission itself.
        self.assertFalse(use.action_permitted)
        self.assertFalse(use.issuance_prepared)

    def test_the_conditions_for_the_commit_name_everything_it_rests_on(self):
        zone = Zone()
        use = zone.use()
        conditions = json.loads(use.commit_conditions_bytes)
        readiness = zone.result.readiness
        self.assertEqual(
            {name: conditions[name] for name in ("consumer_profile_digest", "decision_digest", "proof_digest", "prerequisite_digests",
                                                 "readiness_state", "supervision", "software_ceilings", "expires_at")},
            dict(consumer_profile_digest=sha256(zone.verifier().profile_bytes), decision_digest=sha256(use.decision_bytes),
                 proof_digest=zone.body["proof_digest"], prerequisite_digests=[sha256(readiness.decision_bytes)],
                 readiness_state=json.loads(readiness.readiness.authenticated_state_bytes), supervision="stable",
                 software_ceilings=dict(use.ceilings), expires_at=1001))
        # There is no lease, so nothing here may look as if somebody had checked one.
        self.assertFalse({"clearance_state", "management_state", "authority_state"} & set(conditions))
        self.assertFalse({"clearance", "hand_back_required"} & {field.name for field in fields(use)})

    def test_the_signed_official_cases(self):
        from tests.unit.core.test_v3_tagged_software import check_signed_cases
        zone, ordinary = Zone(), dict(revoked=False)
        verifier = zone.verifier()
        zone.native.live_stress = dict.fromkeys(zone.native.deployment["risk_factors"], 1)
        refused = zone.native.again()
        self.assertEqual(refused.reason, "TRUST_INSUFFICIENT")
        check_signed_cases(self, zone.body, lambda: zone.use(verifier, refused if ordinary["revoked"] else zone.result), ordinary)

    def test_each_changed_fact_is_refused(self):
        other = "sha256:" + "0" * 64
        binding, widened = "SOFTWARE_CURRENT_BINDING_INVALID", "SOFTWARE_ASSESSMENT_WIDENED_OR_SUBSTITUTED"
        for name, reason, change in (
                ("proof", binding, lambda z: z.body.update(proof_digest=other)),
                ("evidence", binding, lambda z: z.body.update(evidence_digest=other)),
                ("epoch", binding, lambda z: z.body.update(consumption_epoch=2)),
                ("request digest", binding, lambda z: z.body.update(request_digest=other)),
                ("workload", binding, lambda z: z.body.update(request_binding=dict(z.body["request_binding"], workload_id="workload:other"))),
                ("readiness left out", binding, lambda z: z.body.update(prerequisite_digests=[])),
                ("readiness replaced", binding, lambda z: z.body.update(prerequisite_digests=[other])),
                ("prerequisite added", binding, lambda z: z.body["prerequisite_digests"].append(other)),
                ("decided before its evidence", "SOFTWARE_EVALUATION_PRECEDES_INPUTS", lambda z: z.body.update(evaluated_at=999)),
                ("outlives its evidence", "SOFTWARE_VALIDITY_WIDENED", lambda z: z.body.update(expires_at=1005)),
                ("less demand", widened, lambda z: z.measure(autonomyDemand=5)),
                ("more trust", widened, lambda z: z.measure(environmentalCapacity=30.1)),
                ("other numbers than the evidence", widened, lambda z: z.body["result"].update(environmentalCapacity=29)),
                ("wider ceiling", "SOFTWARE_CEILINGS_WIDENED",
                 lambda z: z.body["result"]["tightenedConstraints"]["ceilings"][0].update(max=1025)),
                ("wrong margin", "SOFTWARE_MARGIN_INVALID", lambda z: z.body["result"].update(margin=.7))):
            with self.subTest(change=name):
                zone = Zone()
                change(zone)
                self.assertRefused(zone, reason)
                prepared = zone.prepare() if zone.body["evaluated_at"] == 1000 else None
                self.assertFalse(prepared is not None and prepared.issuance_prepared)

    def test_a_signature_or_key_that_does_not_fit_is_refused(self):
        zone = Zone()
        raw = json.loads(zone.sign())
        raw["result"]["rationale"] = ["changed after it was signed"]
        import rfc8785
        self.assertRefused(zone, "SOFTWARE_SIGNATURE_INVALID", decision=rfc8785.dumps(raw))
        from tests.unit.core._v3_native_fixture import digest
        zone.evidence["key"]["revoked"] = True
        zone.evidence["state"]["signing_keys_digest"] = digest({zone.key["kid"]: zone.evidence["key"]})
        self.assertFalse(zone.use().verified)
        self.assertEqual(zone.prepare().reason, "SOFTWARE_ISSUANCE_KEY_INVALID")

    def test_a_decision_never_outlives_what_it_rests_on(self):
        def lasting(profile, evidence):
            for source, record in zip(profile["sources"], evidence["records"], strict=True):
                source["max_age_seconds"] = record["max_age_seconds"] = 100
                evidence["heads"][source["kind"]]["health_expires_at"] = 1100
            evidence["state"]["expires_at"] = 1100
            profile["checkpoint_seconds"] = 100
        for limit, last, changes in (("geometry", 1006, {}), ("readiness", 1005, dict(readiness_expires_at=1005))):
            with self.subTest(limit=limit):
                zone = Zone(change_evidence=lasting, **changes)
                zone.body["expires_at"] = last
                self.assertEqual(zone.use().reason, USABLE)
                zone.body["expires_at"] = last + 1
                self.assertRefused(zone, "SOFTWARE_VALIDITY_WIDENED")
        # What was looked up only for this evaluation shortens its use, not the signed decision.
        zone = Zone(change_evidence=lasting, live_obligations_lifetime=3)
        use = zone.use()
        self.assertEqual((use.reason, use.expires_at, json.loads(use.commit_conditions_bytes)["expires_at"]), (USABLE, 1003, 1003))

    def test_only_a_current_permitting_result_of_this_evaluator_counts(self):
        zone, unclear = Zone(), "SOFTWARE_NATIVE_NOT_CLEAR"
        verifier = zone.verifier()
        # Another evaluator with the same policies has answered.
        self.assertRefused(zone, unclear, verifier=verifier, result=zone.native.evaluate())
        self.assertRefused(zone, unclear, verifier=verifier, evaluated_at=1001)
        self.assertRefused(zone, unclear, verifier=verifier, actual_operation=dict(zone.native.operation, request_id="request:other"))
        refusal = Zone(demand=31)
        # What a refused evaluation would have allowed is no constraint of a decision.
        self.assertIsNone(self.assertRefused(refusal, unclear).native_constraints_bytes)
        self.assertEqual(refusal.prepare().reason, unclear)
        with self.assertRaises(ValidationError):
            verifier.evaluate(zone.sign(), object(), **zone.facts())
        for changes in (dict(clock_healthy=False), dict(evaluated_at=1000.0)):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValidationError, "software use requires healthy"):
                zone.use(verifier, **changes)

    def test_a_lease_has_no_place_here(self):
        import rfc8785
        from kinetic_trust_library.v3.software_evidence import AuthenticatedSoftwarePrerequisite
        zone = Zone()
        zone.evidence["prerequisites"].append(AuthenticatedSoftwarePrerequisite(
            "lease", "source-contract-original-bytes", b"some original lease", rfc8785.dumps(dict(id="lease:a"))))
        self.assertRefused(zone, "SOFTWARE_PREREQUISITES_INVALID")

    def test_a_relational_step_needs_its_own_single_use_grant(self):
        zone = Zone(change_evidence=lambda profile, _: profile.update(authority_classes={"class:coordination": "Relational"}))
        self.assertRefused(zone, "SOFTWARE_NATIVE_PREREQUISITES_UNSUPPORTED")
        logistics = Zone(change_evidence=lambda profile, _: profile.update(authority_classes={"class:coordination": "Logistics"}))
        self.assertEqual(logistics.use().reason, USABLE)

    def test_unusable_evidence_keeps_its_own_reason(self):
        zone = Zone()
        zone.evidence["heads"]["resource_pressure"]["status"] = "unhealthy"
        self.assertRefused(zone, "SOFTWARE_SOURCE_UNAVAILABLE")

    def test_a_middle_level_needs_its_evidence(self):
        zone = Zone()
        zone.body["result"]["supervision"] = "assisted"
        self.assertEqual(self.assertRefused(zone, "SOFTWARE_SUPERVISION_REQUIRED").supervision, "assisted")
        zone = Zone(agreed="assisted", silent=("update_resistance",))
        zone.measure(environmentalCapacity=26.4, capacityKnown=False)
        zone.body["result"]["supervision"] = "assisted"
        use = zone.use()
        self.assertEqual((use.reason, use.supervision), (USABLE, "assisted"))
        conditions = json.loads(use.commit_conditions_bytes)
        self.assertEqual(conditions["supervision_evidence"]["level"], "assisted")
        # Only the reading of this moment names the silent input, so the record needs it.
        self.assertEqual(conditions["live_reading"], json.loads(zone.result.live_reading_bytes))
        self.assertIn("update_resistance", [each["name"] for each in conditions["live_reading"]["undefined_inputs"]])
        # The silent input binds the decision, whatever the earlier geometry said.
        zone.measure(capacityKnown=True)
        self.assertRefused(zone, "SOFTWARE_ASSESSMENT_WIDENED_OR_SUBSTITUTED")

    def test_a_decision_cannot_lower_the_level_of_the_evaluation(self):
        zone = Zone(agreed="assisted")
        zone.native.supervision_evidence["minimum_supervision"] = "assisted"
        zone.result = zone.native.again()
        self.assertEqual((zone.result.reason, zone.result.supervision), ("NATIVE_PREREQUISITES_VALID", "assisted"))
        zone.body["prerequisite_digests"] = zone.prerequisites()
        self.assertRefused(zone, "SOFTWARE_SUPERVISION_LOWERED")
        zone.body["result"]["supervision"] = "assisted"
        self.assertEqual(zone.use().reason, USABLE)

    def test_an_earlier_restriction_stays(self):
        zone = Zone()
        zone.evidence["state"]["existing_supervision"] = "assisted"
        self.assertRefused(zone, "SOFTWARE_SUPERVISION_LOWERED")
        zone = Zone()
        zone.evidence["state"]["existing_ceilings"]["effectBytes"] = 512
        self.assertRefused(zone, "SOFTWARE_CEILINGS_WIDENED")
        zone.body["result"]["tightenedConstraints"]["ceilings"][0]["max"] = 512
        # A true decision, but the request asks for more than it allows.
        self.assertTrue(self.assertRefused(zone, "SOFTWARE_REVISED_OPERATION_REQUIRED").verified)

    def test_a_retained_assessment_keeps_the_history_of_holds(self):
        zone = Zone()
        verifier, state = zone.verifier(), zone.evidence["state"]
        first = zone.use(verifier)
        state["restriction_history"] = [dict(kind="impose", anchor="hold:a", sequence=1, occurred_at=999,
                                             authority="authority:software-hold", cause_anchor="cause:a")]
        state["state_revision"] = 2
        zone.evidence["refresh"]()
        held = self.assertRefused(zone, "SOFTWARE_RESTRICTION_UNRESOLVED", verifier=verifier, previous_assessment=first)
        # A refusal for another reason does not forget the hold.
        refused = self.assertRefused(zone, "SOFTWARE_NATIVE_NOT_CLEAR", verifier=verifier, previous_assessment=held,
                                     result=zone.native.evaluate())
        state["restriction_history"], state["state_revision"] = [], 3
        zone.evidence["refresh"]()
        for previous in (held, refused):
            with self.assertRaisesRegex(ValidationError, "erase"):
                zone.use(verifier, previous_assessment=previous)
        self.assertEqual(zone.use(verifier).reason, USABLE)
        elsewhere = dict(zone.native.operation, request_id="request:other")
        for name, used, options in (
                ("another check", zone.verifier(id="software-consumer:b"), dict(previous_assessment=first)),
                ("another request", verifier, dict(previous_assessment=first, actual_operation=elsewhere)),
                ("an earlier time", verifier, dict(previous_assessment=first, evaluated_at=999)),
                ("another kind", verifier, dict(previous_assessment=object()))):
            with self.subTest(previous=name), self.assertRaisesRegex(ValidationError, "another installed"):
                zone.use(used, **options)

    def test_a_required_gate_is_a_prerequisite_too(self):
        from tests.unit.core._v3_native_fixture import digest
        zone = Zone(gate=True)
        self.assertEqual(zone.result.reason, "NATIVE_PREREQUISITES_VALID")
        profile = json.loads(zone.gate["verifier"].profile_bytes)
        zone.profile.update(prerequisite_order=["readiness", "adjudication:gate-1"], adjudication_profiles=[
            dict(gate_id="gate-1", profile_digest=digest(profile), required=True)])
        self.assertEqual(len(zone.body["prerequisite_digests"]), 2)
        self.assertEqual(zone.use().reason, USABLE)
        for name, change in (("left out", lambda digests: digests.pop()), ("in another order", lambda digests: digests.reverse())):
            with self.subTest(gate=name):
                change(zone.body["prerequisite_digests"])
                self.assertRefused(zone, "SOFTWARE_CURRENT_BINDING_INVALID")
                zone.body["prerequisite_digests"] = zone.prerequisites()
        zone.profile.update(prerequisite_order=["readiness"])
        with self.assertRaises(ValidationError):
            zone.verifier()

    def test_a_zone_that_declares_hand_back_needs_the_check_with_a_lease(self):
        from tests.unit.core._v3_hand_back_declaration import DECLARED
        with self.assertRaisesRegex(ValidationError, "hand-back"):
            Zone(edit=lambda deployment: deployment.update(hand_back=DECLARED)).verifier()

    def test_it_is_installed_only_with_the_declarations_it_names(self):
        import rfc8785
        zone = Zone()
        zone.verifier()
        other = "sha256:" + "1" * 64
        for changes in (dict(formula="native-duration-software-consumption-v1"), dict(prerequisite_order=[]),
                        dict(prerequisite_order=["readiness", "lease", "intent"]), dict(evidence_profile_digest=other),
                        dict(signature_profile_digest=other), dict(zone="zone:other"), dict(version=0), dict(id=""),
                        dict(original_artifact_contract="authenticated-vendor-grant-intent-v1"), dict(adjudication_profiles=[])):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                zone.verifier(**changes)
        for name, options in (("native", dict(policy=object())), ("evidence", dict(evidence=object())),
                              ("signature", dict(signature="not bytes"))):
            with self.subTest(wrong_type=name), self.assertRaises(ValidationError):
                zone.verifier(**options)
        supervision = zone.native.policy.supervision_verifier
        profile = json.loads(supervision.profile_bytes)
        profile["participants"]["assisted"][0]["id"] = "peer:other"
        with self.assertRaisesRegex(ValidationError, "same supervisors"):
            zone.verifier(policy=replace(zone.native.policy, supervision_verifier=replace(
                supervision, profile_bytes=rfc8785.dumps(profile))))
        with self.assertRaisesRegex(ValidationError, "supplemental"):
            from tests.unit.core._v3_native_fixture import NativeDeployment
            abroad = NativeDeployment(federated=True)
            abroad.evaluate()
            zone.verifier(policy=replace(zone.native.policy, federation_verifier=abroad.policy.federation_verifier))
        from tests.unit.core._v3_native_fixture import ZONE, digest
        from tests.unit.core.test_v3_normative_demand import fixture as normative_fixture
        normative = normative_fixture(zone.native.operation, zone.native.deployment, 1000, ZONE)[0]
        with self.assertRaisesRegex(ValidationError, "supplemental"):
            zone.verifier(policy=replace(zone.native.policy, normative_demand_verifier=normative, normative_classifier_profile_bytes=(
                rfc8785.dumps(dict(normative_input_profile_digest=digest(json.loads(normative.profile_bytes)))))))

    def test_all_its_parts_belong_to_one_zone_and_one_deployment(self):
        import rfc8785
        from tests.unit.core._v3_native_fixture import digest
        other = "sha256:" + "1" * 64
        zone = Zone()
        for name in ("zone", "execution_profile_digest", "policy_digest"):
            signature = dict(zone.signature_profile, **{name: "zone:other" if name == "zone" else other})
            with self.subTest(signature=name), self.assertRaises(ValidationError):
                zone.verifier(signature=rfc8785.dumps(signature), signature_profile_digest=digest(signature))
        # Evidence, signatures and profile agree on a zone that is not the evaluator's.
        profile = dict(zone.evidence["profile"], zone="zone:other")
        signature = dict(zone.signature_profile, zone="zone:other")
        with self.assertRaises(ValidationError):
            zone.verifier(evidence=replace(zone.evidence_verifier, profile_bytes=rfc8785.dumps(profile)),
                          signature=rfc8785.dumps(signature), zone="zone:other", evidence_profile_digest=digest(profile),
                          signature_profile_digest=digest(signature))
        deployment = dict(zone.native.deployment, profile_id="deployment:other")
        profile = dict(zone.evidence["profile"], deployment_digest=digest(deployment))
        with self.assertRaises(ValidationError):
            zone.verifier(evidence=replace(zone.evidence_verifier, profile_bytes=rfc8785.dumps(profile),
                                           deployment_profile_bytes=rfc8785.dumps(deployment)),
                          evidence_profile_digest=digest(profile))
        # Everything beside the evaluator uses the stronger digests.
        from kinetic_trust_library.v3.demand_supplier import _digest
        profile = dict(zone.evidence["profile"], deployment_digest=_digest(zone.native.deployment, "sha384"))
        signature = dict(zone.signature_profile, formula="software-decision-es384-ed448-v1", algorithms=["ES384", "EdDSA"])
        with self.assertRaisesRegex(ValidationError, "declaration bindings"):
            zone.verifier(evidence=replace(zone.evidence_verifier, profile_bytes=rfc8785.dumps(profile), algorithm="sha384"),
                          signature=rfc8785.dumps(signature), evidence_profile_digest=_digest(profile, "sha384"),
                          signature_profile_digest=_digest(signature, "sha384"))

    def test_the_issuer_signs_only_what_would_be_accepted(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from kinetic_trust_library.v3.software_issuance import InstalledSoftwareDecisionIssuer
        from kinetic_trust_library.v3.software_readiness import SoftwareReadinessAssessment
        zone, signed = Zone(), []

        class Claims:
            def produce(self, **question):
                return zone.unsigned()

        class Signer:
            def sign(self, message, *, algorithm, kid):
                signed.append((algorithm, kid))
                return Ed25519PrivateKey.from_private_bytes(bytes(range(32))).sign(message)
        prepared = zone.prepare()
        self.assertEqual((prepared.reason, prepared.issuance_prepared, prepared.verified), (PREPARED, True, False))
        self.assertEqual((prepared.conditional_consumption, prepared.decision_bytes, prepared.commit_conditions_bytes), (False, None, None))
        issuer = InstalledSoftwareDecisionIssuer(zone.verifier(), Claims(), Signer(), "EdDSA", zone.key["kid"])
        issued = issuer.issue(zone.result, **zone.facts())
        self.assertIs(type(issued.verification), SoftwareReadinessAssessment)
        self.assertEqual((issued.verification.reason, signed), (USABLE, [("EdDSA", zone.key["kid"])]))
        self.assertEqual(zone.use(issuer.consumer, decision=issued.decision_bytes).reason, USABLE)
        zone.measure(environmentalCapacity=31)
        with self.assertRaisesRegex(ValidationError, "WIDENED"):
            issuer.issue(zone.result, **zone.facts())
        self.assertEqual(len(signed), 1)  # Input that would be refused never reaches the key.

    def test_it_never_stands_in_for_the_check_with_a_lease(self):
        from kinetic_trust_library.v3.existing_association import InstalledExistingAssociationVerifier
        from kinetic_trust_library.v3.software_checkpoint import InstalledSoftwareCheckpointVerifier
        from kinetic_trust_library.v3.software_readiness import SoftwareReadinessAssessment
        reservations = object.__new__(InstalledExistingAssociationVerifier)
        with self.assertRaisesRegex(ValidationError, "installed software consumer"):
            InstalledSoftwareCheckpointVerifier(Zone().verifier(), reservations, b"{}")
        with self.assertRaises(TypeError):
            SoftwareReadinessAssessment()


if __name__ == "__main__":
    unittest.main()
