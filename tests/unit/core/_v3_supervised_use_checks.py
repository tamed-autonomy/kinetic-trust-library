"""Later uses of a supervised action keep its level and ask for its evidence again."""


def check_supervised_use(test, evaluate, operation, deployment, states):
    import hashlib
    import json

    import rfc8785
    from kinetic_trust_library.errors import ValidationError
    from kinetic_trust_library.v3.demand_supplier import _digest
    from kinetic_trust_library.v3.software_checkpoint import InstalledSoftwareCheckpointVerifier
    from tests.unit.core._v3_existing_native_checks import check_native_revalidation
    from tests.unit.core._v3_software_consumption_checks import consumption_inputs
    from tests.unit.core._v3_software_fixture import evidence_fixture
    from tests.unit.core._v3_supervision_fixture import Supervising

    policy = Supervising(operation, deployment)
    policy.profile["participants"] = evidence_fixture(operation, deployment, zone="zone:alpha")["profile"]["supervision_participants"]
    digest = lambda raw: "sha256:" + hashlib.sha256(raw).hexdigest()
    levels = ("metacognitive", "assisted", "regulated")
    for level in levels:
        with test.subTest(supervised=level):
            statements = policy.statements(level)
            claims = (("urn:person:nobody-asked", b"{}"),)
            result = evaluate(policy.verifier, supervision_statements=statements, supervision_human_claims=claims, minimum_supervision=level)
            test.assertEqual((result.reason, result.supervision), ("NATIVE_PREREQUISITES_VALID", level))
            native = result.verifier
            reservation, _ = check_native_revalidation(test, native, result, *states)

            def again(**changes):
                return native.revalidate_existing(result, reservation_verifier=reservation, now=1000, clock_healthy=True,
                                                  invocation_evidence=b"fixture-actual-invocation", **changes)
            current = again()
            test.assertEqual((current.reason, current.supervision), ("NATIVE_PREREQUISITES_VALID", level))
            test.assertEqual((current.supervision_evidence.presented_statements, current.supervision_evidence.presented_human_claims),
                             (statements, claims))
            # The earlier level stays, and evidence that no longer holds is not reused.
            test.assertEqual((again(supervision_statements=()).reason, again(minimum_supervision="stable").supervision),
                             ("SUPERVISION_REQUIRED", level))
            policy.state = dict(cnf_jkt="another-key")
            test.assertEqual(again().reason, "SUPERVISION_REQUIRED")
            policy.state = {}

            given = consumption_inputs(native, result, operation, deployment)
            for decided in levels[levels.index(level):]:
                given.body["result"]["supervision"] = decided
                raw = given.sign()
                use = given.v.evaluate(raw, result, actual_operation=operation, evaluated_at=1000, clock_healthy=True)
                test.assertEqual(use.supervision, decided)
                if decided != level:
                    # The decision raised the level after the evidence was given.
                    test.assertEqual((use.reason, use.conditional_consumption, use.commit_conditions_bytes),
                                     ("SOFTWARE_SUPERVISION_REQUIRED", False, None))
                    continue
                test.assertTrue(use.conditional_consumption, use.reason)
                test.assertEqual(json.loads(use.commit_conditions_bytes)["supervision_evidence"], dict(
                    level=level, statement_digests=[digest(one.payload_bytes) for one in result.supervision_evidence.statements],
                    current_state_digest=digest(result.supervision_evidence.authenticated_state_bytes)))
                checkpoint = InstalledSoftwareCheckpointVerifier(given.v, reservation, rfc8785.dumps(dict(
                    id="software-checkpoint:a", version=1, zone="zone:alpha", formula="native-software-checkpoint-v1",
                    consumer_profile_digest=_digest(given.p, "sha256"),
                    reservation_profile_digest=_digest(json.loads(reservation.profile_bytes), "sha256"))))

                def recheck(**changes):
                    return checkpoint.evaluate(raw, use, actual_operation=operation, invocation_evidence=b"fixture-actual-invocation",
                                               evaluated_at=1000, clock_healthy=True, **changes)
                test.assertTrue(recheck().conditional_consumption)
                test.assertEqual(recheck(supervision_statements=()).native_result.reason, "SUPERVISION_REQUIRED")
                test.assertEqual(recheck(supervision_human_claims=()).native_result.supervision_evidence.presented_human_claims, ())
                test.assertEqual(recheck(minimum_supervision="regulated").native_result.supervision, "regulated")
    # Two installed lists of supervisors must agree.
    policy.profile["participants"] = dict(policy.profile["participants"], regulated=[])
    other = evaluate(policy.verifier)
    test.assertEqual((other.reason, other.supervision_evidence), ("NATIVE_PREREQUISITES_VALID", None))
    with test.assertRaisesRegex(ValidationError, "same supervisors"):
        consumption_inputs(other.verifier, other, operation, deployment)
