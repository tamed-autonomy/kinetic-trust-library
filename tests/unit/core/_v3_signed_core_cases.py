"""Replay tagged Core cases with inputs that bind to an installed evaluator."""

from copy import deepcopy
import json
from pathlib import Path


def check_constraints(test, level, geometry, evaluate):
    import rfc8785

    suite = Path(__file__).parents[3] / "spec/proposals/core-levels-v1.json"
    baseline = deepcopy(geometry)
    try:
        for vector in json.loads(suite.read_text())["vectors"]:
            given = vector["given"]
            if "consumer_proposal" not in given:
                continue
            with test.subTest(level=level, case=vector["id"]):
                expected = vector["expect_by_level"][level]
                producer = given["core_result"]
                geometry["evaluation_profile"]["id"] = producer["tightenedConstraints"]["profile"]
                geometry["gates"]["consumer"] = "passed"
                geometry["result"] = deepcopy(producer)
                geometry["consumer_result"] = deepcopy(given["consumer_proposal"])
                result = evaluate()
                if expected["consumerAccepted"]:
                    test.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
                    test.assertEqual(result.tightened_constraints_bytes,
                                     rfc8785.dumps(expected["consumer_result"]["tightenedConstraints"]))
                else:
                    test.assertEqual(result.reason, "DG_CONSTRAINTS")
                    test.assertIsNone(result.expires_at)
                authenticated = json.loads(result.canonical_geometry_bytes)
                test.assertEqual(authenticated["result"], producer)
    finally:
        geometry.clear()
        geometry.update(baseline)


def check_proof_times(test, level, claims, sign, evaluate):
    suite = Path(__file__).parents[3] / "spec/proposals/core-levels-v1.json"
    for vector in json.loads(suite.read_text())["vectors"]:
        given = vector["given"]
        if "exp_minus_iat" not in given:
            continue
        with test.subTest(level=level, case=vector["id"]):
            expiry = 1000 if given.get("now_equals_exp") else claims["exp"]
            proof = dict(claims, exp=expiry, iat=expiry - given["exp_minus_iat"])
            result = evaluate(sign(proof))
            test.assertEqual(result.reason, "RB_PROOF")
            test.assertEqual(result.association.proof_verification.reason, "TP_TIME")
            test.assertIsNone(result.expires_at)


def check_soul_cases(test, level, source, evaluate):
    suite = Path(__file__).parents[3] / "spec/proposals/core-levels-v1.json"
    states = {1: ("veto", "SOVEREIGNTY_CONSTRAINT"),
              "unavailable": ("unanswered", "SOVEREIGNTY_UNDETERMINED")}
    try:
        for vector in json.loads(suite.read_text())["vectors"]:
            soul = vector["given"].get("soul")
            if soul not in states:
                continue
            with test.subTest(level=level, case=vector["id"]):
                source.state, reason = states[soul]
                result = evaluate()
                test.assertEqual(result.reason, reason)
                test.assertEqual(result.supervision, "silent_veto")
                test.assertIsNone(result.expires_at)
    finally:
        source.state = "clear"


def check_prior_veto(test, level, geometry, evaluate):
    suite = Path(__file__).parents[3] / "spec/proposals/core-levels-v1.json"
    vector = next(item for item in json.loads(suite.read_text())["vectors"] if item["id"] == "prior-veto")
    term = next(item for item in geometry["inputs"] if item["name"] == "prior_supervision")
    original = term["value"]
    try:
        term["value"] = vector["given"]["prior_supervision"]
        with test.subTest(level=level, case=vector["id"]):
            result = evaluate()
            test.assertEqual(result.reason, "DG_CONSTRAINTS")
            test.assertEqual(result.supervision, vector["expect_by_level"][level]["supervision"])
            test.assertIsNone(result.expires_at)
    finally:
        term["value"] = original


def check_declaration_installation(test, level, evaluator):
    from dataclasses import replace

    import rfc8785

    from kinetic_trust_library.errors import ValidationError

    suite = Path(__file__).parents[3] / "spec/proposals/core-levels-v1.json"
    readiness = evaluator.readiness_verifier.readiness_verifier
    for vector in json.loads(suite.read_text())["vectors"]:
        case = vector["id"]
        given = vector["given"]
        if case not in ("soul-not-weighted", "legacy-identity", "renamed-legacy"):
            continue
        with test.subTest(level=level, case=case):
            declaration = json.loads(readiness.deployment_profile_bytes)
            factors = declaration["risk_factors"]
            if case == "soul-not-weighted":
                factors["soul"] = deepcopy(next(iter(factors.values())))
            elif case == "legacy-identity":
                declaration["profile_id"] = given["profile"]
                declaration["standing_decay_rate"] = 0.01
                del declaration["standing_policy"]
            else:
                declaration["risk_factors"] = dict(list(factors.items())[:given["weighted_input_count"]])
                del declaration["soul_veto"]
            with test.assertRaises(ValidationError):
                invalid = replace(readiness, deployment_profile_bytes=rfc8785.dumps(declaration))
                replace(evaluator, readiness_verifier=replace(evaluator.readiness_verifier, readiness_verifier=invalid))


def evaluate_signed_case(evaluator, actual, geometry, compact, decision, attestation, *,
                         request_bytes=None, invalid_capacity_token=None, supervision_statements=()):
    """Bind invocation, geometry, proof and threshold participation for one case."""
    import hashlib
    import os
    from dataclasses import replace

    import rfc8785

    from kinetic_trust_library.v3.geometry_verifier import AuthenticatedGeometryReproduction
    from kinetic_trust_library.v3.request_binding import digest_canonical_request, digest_complete_proof
    from kinetic_trust_library.v3.threshold_assurance import (
        AuthenticatedThresholdParticipation, Level3ThresholdBinding, ThresholdBinding,
    )

    association_verifier = evaluator.association_verifier
    algorithm = association_verifier.algorithm
    association = dict(geometry["association"], request_digest=digest_canonical_request(actual, algorithm=algorithm),
                       proof_digest=digest_complete_proof(compact, algorithm=algorithm))
    from kinetic_trust_library.v3.trust_proof_framing import parse_compact_framing
    from kinetic_trust_library.v3.trust_proof_json import parse_proof_json_objects
    association["proof_jti"] = parse_proof_json_objects(parse_compact_framing(compact))[1]["jti"]
    geometry["association"] = association
    actual_bytes = rfc8785.dumps(actual)
    geometry_bytes = rfc8785.dumps(geometry)
    if invalid_capacity_token is not None:
        geometry_bytes = geometry_bytes.replace(b'"E":"invalid-capacity-token"',
                                                b'"E":' + invalid_capacity_token)

    class Invocation:
        def reconstruct(self, *args, **kwargs):
            return actual_bytes

    class Reproduction:
        def reproduce(self, *, evaluated_at):
            return AuthenticatedGeometryReproduction(geometry_bytes, actual_bytes, compact, True)

    readiness = evaluator.readiness_verifier
    policy = readiness.threshold_policy
    if policy is not None:
        binding_type = Level3ThresholdBinding if policy.level == 3 else ThresholdBinding
        artifacts = (actual_bytes, compact.encode("ascii"), attestation, decision)
        binding = binding_type(policy.profile_id, *(hashlib.new(algorithm, raw).hexdigest() for raw in artifacts), 1000)
        tools = os.environ.get("KTP_FROST_TEST_TOOLS")
        if tools:
            from tests.unit.core._v3_frost_fixture import install_fixture_frost

            policy = install_fixture_frost(tools, binding, policy.members, policy.minimum_signers, level=policy.level)
        else:
            class Participation:
                def verify(self, expected):
                    if expected == binding:
                        return AuthenticatedThresholdParticipation(binding, policy.members[:policy.minimum_signers], 1004)
                    return None

            policy = replace(policy, source=Participation())
        readiness = replace(readiness, threshold_policy=policy)
    installed = replace(evaluator,
        association_verifier=replace(association_verifier, invocation_adapter=Invocation()),
        local_geometry_verifier=replace(evaluator.local_geometry_verifier, reproduction_adapter=Reproduction()),
        readiness_verifier=readiness)
    return installed.verify(actual_bytes if request_bytes is None else request_bytes,
        rfc8785.dumps(association), compact,
        decision_bytes=decision, attestation_bytes=attestation, invocation_evidence=b"case-specific-fixture",
        now=1000, clock_healthy=True, geometry_body_bytes=geometry_bytes, supervision_statements=supervision_statements)


def check_capacity_cases(test, level, evaluator, actual_bytes, geometry, claims, sign_proof,
                         sign_decision, decision, attestation, software):
    import hashlib
    from dataclasses import replace

    import rfc8785
    from kinetic_trust_library import NativeEnvelopeThresholds, ValidationError, project_comparable_envelope
    from kinetic_trust_library.v3.deployment_declaration import validate_deployment_declaration
    from tests.unit.core._v3_supervision_fixture import Supervising

    spec = Path(__file__).parents[3] / "spec/proposals"
    shapes = json.loads((spec / "decision-geometry-v1.json").read_text())["bodies"]
    vectors = json.loads((spec / "capacity-gate-v1.json").read_text())["vectors"]
    try:
        for vector in vectors:
            values, expected = vector["given"], vector["expect"]
            with test.subTest(level=level, case=vector["id"]):
                a, e = values.get("A"), values.get("E")
                proof = deepcopy(claims)
                proof["jti"] = vector["id"]
                proof["ktp"].update(e_base=60, e_trust=60, r=0,
                                    context=dict.fromkeys(proof["ktp"]["context"], 0))
                compact = sign_proof(proof)
                algorithm = evaluator.association_verifier.algorithm
                bound_decision = dict(json.loads(decision), proof_digest=algorithm + ":" +
                                      hashlib.new(algorithm, compact.encode("ascii")).hexdigest())
                sidecar = rfc8785.dumps(sign_decision(bound_decision))
                actual = json.loads(actual_bytes)
                if a is not None:
                    actual["demand"]["value"] = a
                else:
                    del actual["demand"]["value"]
                malformed = vector.get("malformedInputs", {})
                if "A" in malformed:
                    for token in malformed["A"]:
                        with test.subTest(token=token):
                            actual["demand"]["value"] = "invalid-demand-token"
                            raw = rfc8785.dumps(actual).replace(b'"invalid-demand-token"', token.encode("ascii"))
                            result = evaluate_signed_case(evaluator, json.loads(actual_bytes), deepcopy(geometry),
                                                          compact, sidecar, attestation, request_bytes=raw)
                            test.assertEqual(result.reason, "RB_ENCODING")
                            test.assertIsNone(result.expires_at)
                    continue
                if a is None or a < 0:
                    result = evaluate_signed_case(evaluator, json.loads(actual_bytes), deepcopy(geometry),
                                                  compact, sidecar, attestation, request_bytes=rfc8785.dumps(actual))
                    test.assertEqual(result.reason, "RB_SCHEMA")
                    test.assertIsNone(result.expires_at)
                    continue
                if "E" in malformed:
                    for token in malformed["E"]:
                        with test.subTest(token=token):
                            candidate = deepcopy(geometry)
                            candidate["capacity"].update(A=a, E="invalid-capacity-token")
                            result = evaluate_signed_case(evaluator, actual, candidate, compact, sidecar,
                                                          attestation, invalid_capacity_token=token.encode("ascii"))
                            test.assertEqual(result.reason, "DG_ENCODING")
                            test.assertIsNone(result.expires_at)
                    continue
                if e is not None and e < 0:
                    candidate = deepcopy(geometry)
                    candidate["capacity"].update(A=a, E=e)
                    result = evaluate_signed_case(evaluator, actual, candidate, compact, sidecar, attestation)
                    test.assertEqual(result.reason, "DG_SCHEMA")
                    test.assertIsNone(result.expires_at)
                    continue
                software.demand_value = a
                prior = values.get("existingSupervision", "stable")
                pair = values.get("envelope_thresholds")
                if expected.get("profileAccepted") is False:
                    profile = json.loads(evaluator.readiness_verifier.readiness_verifier.deployment_profile_bytes)
                    profile["envelope_thresholds"] = pair
                    with test.assertRaises(ValidationError):
                        validate_deployment_declaration(rfc8785.dumps(profile))
                try:
                    thresholds = None if pair is None else NativeEnvelopeThresholds(
                        pair["m_veto"], pair["m_veto"] + (pair["m_allow"] - pair["m_veto"]) / 3,
                        pair["m_veto"] + 2 * (pair["m_allow"] - pair["m_veto"]) / 3, pair["m_allow"])
                    projection = project_comparable_envelope(demand=a, decision_capacity=e,
                        capacity_known=values["capacityKnown"], thresholds=thresholds, prior_supervision=prior)
                except ValidationError:
                    shape = "inputs-unavailable"
                    projection = None
                else:
                    if prior == "silent_veto":
                        shape = "prior-veto"
                    elif e == 0 or a > e:
                        shape = "over-capacity"
                    elif a == e:
                        shape = "equality"
                    elif not values["capacityKnown"]:
                        shape = "estimated-capacity"
                    else:
                        shape = "complete"
                candidate = deepcopy(geometry)
                template = shapes[shape]
                for field in ("gates", "result", "reason_codes"):
                    candidate[field] = deepcopy(template[field])
                candidate["result"]["tightenedConstraints"]["profile"] = candidate["evaluation_profile"]["id"]
                candidate.pop("margin", None)
                candidate.pop("capacity", None)
                if "capacity" in template:
                    candidate["capacity"] = dict(template["capacity"], A=a, E=e,
                        capacityKnown=values["capacityKnown"], relation="zero" if e == 0 else "over" if a > e else "within")
                if projection is not None:
                    candidate["result"]["supervision"] = projection.supervision
                    if projection.margin is not None:
                        candidate["margin"] = float(projection.margin)
                term = next(item for item in candidate["inputs"] if item["name"] == "prior_supervision")
                term["value"] = prior
                result = evaluate_signed_case(evaluator, actual, candidate, compact, sidecar, attestation)
                if "executionWithoutRequiredReview" in expected:
                    # Without the review the action stays closed; with it, the same action opens.
                    test.assertIs(expected["executionWithoutRequiredReview"], False)
                    test.assertEqual((result.reason, result.supervision), ("SUPERVISION_POLICY_REQUIRED", projection.supervision))
                    reviewed = Supervising(
                        {name: value for name, value in actual.items() if name not in ("version", "demand", "classification_profile")},
                        json.loads(evaluator.readiness_verifier.readiness_verifier.deployment_profile_bytes),
                        algorithm=evaluator.association_verifier.algorithm)
                    policy = replace(evaluator, supervision_verifier=reviewed.verifier)
                    result = evaluate_signed_case(policy, actual, candidate, compact, sidecar, attestation)
                    test.assertEqual(result.reason, "SUPERVISION_REQUIRED")
                    result = evaluate_signed_case(policy, actual, candidate, compact, sidecar, attestation,
                                                  supervision_statements=reviewed.statements(projection.supervision))
                if expected.get("executionPermitted") is True or "minimumSupervision" in expected:
                    test.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
                    if "minimumSupervision" in expected:
                        ranks = ("stable", "metacognitive", "assisted", "regulated", "silent_veto")
                        test.assertGreaterEqual(ranks.index(result.supervision), ranks.index(expected["minimumSupervision"]))
                    else:
                        test.assertEqual(result.supervision, expected["supervision"])
                else:
                    test.assertEqual(result.reason, "NATIVE_EVALUATION_RESTRICTED")
                    test.assertEqual(result.supervision, "silent_veto")
                    test.assertIsNone(result.expires_at)
                if "marginPresent" in expected:
                    test.assertEqual("margin" in json.loads(result.canonical_geometry_bytes), expected["marginPresent"])
    finally:
        software.demand_value = 35


def check_tier_cases(test, level, evaluator, actual_bytes, geometry, claims, sign_proof,
                     sign_decision, decision, attestation, software):
    """Read the tier from authenticated standing, including above the no-root cap."""
    import hashlib
    from dataclasses import replace

    import rfc8785

    from kinetic_trust_library.v3.installed_root import AuthenticatedRootInstrument, InstalledRootVerifier
    from kinetic_trust_library.v3.live_root import AuthenticatedRootInventory, InstalledLiveRootVerifier
    from kinetic_trust_library.v3.trust_tier import classify_trust_tier

    spec = Path(__file__).parents[3] / "spec/proposals"
    root = json.loads((spec / "external-root-v1.json").read_text())["instruments"]["attestation"]["body"]
    root.update(start_time=900, end_time=1200)
    evidence = rfc8785.dumps(root)
    association_verifier = evaluator.association_verifier
    algorithm = association_verifier.algorithm
    existing_root = association_verifier.proof_verifier.root_verifier
    context = dict(json.loads(existing_root.context_bytes), generation=7, lineage="guarantor", hop_bound=4)

    class Root:
        def verify(self, raw, **kwargs):
            test.assertEqual(raw, evidence)
            return AuthenticatedRootInstrument(evidence, ())

    class Inventory:
        def resolve(self, *, context_bytes, evaluated_at):
            return AuthenticatedRootInventory((evidence,), b"complete-tier-fixture", context_bytes, evaluated_at)

    live = InstalledLiveRootVerifier(InstalledRootVerifier(Root(), algorithm), Inventory(),
                                     rfc8785.dumps(context), "zone:alpha")
    assessed = live.instrument_verifier.evaluate(evidence, context_bytes=live.context_bytes, evaluated_at=1000)
    projection = json.loads(assessed.projection_bytes)
    test.assertEqual(projection["status"], "current")
    proof_verifier = replace(association_verifier.proof_verifier, root_verifier=live)
    evaluator = replace(evaluator,
        association_verifier=replace(association_verifier, proof_verifier=proof_verifier),
        local_geometry_verifier=replace(evaluator.local_geometry_verifier, proof_verifier=proof_verifier),
        readiness_verifier=replace(evaluator.readiness_verifier, proof_verifier=proof_verifier))
    tier_names = {"hibernation": "Hibernation", "observer": "Observer", "analyst": "Analyst",
                  "operator": "Operator", "admin": "Admin Mode"}
    actual = json.loads(actual_bytes)
    actual["demand"]["value"] = 0
    original_class = software.action_class
    software.action_class = "Heartbeat"
    software.demand_value = 0
    try:
        for vector in json.loads((spec / "core-levels-v1.json").read_text())["vectors"]:
            if "effective_standing" not in vector["given"]:
                continue
            with test.subTest(level=level, case=vector["id"]):
                score = vector["given"]["effective_standing"]
                proof = deepcopy(claims)
                proof["jti"] = vector["id"]
                proof["ktp"].update(e_base=score, e_trust=score, r=0, root_instrument=projection,
                    context=dict.fromkeys(proof["ktp"]["context"], 0),
                    applicable_ceilings=[{"ceiling": "generation", "value": 100}])
                compact = sign_proof(proof)
                bound = dict(json.loads(decision), proof_digest=algorithm + ":" +
                             hashlib.new(algorithm, compact.encode("ascii")).hexdigest())
                candidate = deepcopy(geometry)
                candidate["capacity"].update(A=0, E=score, relation="within" if score else "zero")
                if score:
                    candidate["margin"] = 1
                else:
                    candidate.pop("margin", None)
                    candidate["gates"].update(capacity="failed", envelope="not_evaluated")
                    candidate["reason_codes"] = ["TRUST_INSUFFICIENT"]
                    candidate["result"]["supervision"] = "silent_veto"
                    candidate["result"]["tightenedConstraints"]["ceilings"] = []
                result = evaluate_signed_case(evaluator, actual, candidate, compact,
                                              rfc8785.dumps(sign_decision(bound)), attestation)
                test.assertEqual(result.association.reason, "RB_BOUND")
                authenticated = json.loads(result.association.proof_verification.authenticated_payload_bytes)
                test.assertEqual(authenticated["ktp"]["e_trust"], score)
                observed = tier_names[classify_trust_tier(authenticated["ktp"]["e_trust"])]
                test.assertEqual(observed, vector["expect_by_level"][level]["tier"])
                test.assertEqual(result.reason,
                    "NATIVE_PREREQUISITES_VALID" if score else "NATIVE_EVALUATION_RESTRICTED")
    finally:
        software.action_class = original_class
        software.demand_value = 35
