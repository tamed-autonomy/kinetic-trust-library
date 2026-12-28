"""Executable Library dispositions for the tagged readiness lifecycle scenarios."""

from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_library.v3.installed_readiness import ReadinessVerificationFailure


VECTORS = Path(__file__).parents[3] / "spec/proposals/readiness-lifecycle-v1.json"

# Scenarios whose remaining acceptance evidence belongs to the deployment.
DEPLOYMENT_CASES = {
    "R14": "authoritative Oracle consensus",
    "R22": "independent assessment authority and isolated facility",
    "R24": "safe assessment provisioning and bootstrap",
    "R28": "incumbent emergency-policy amendment",
    "R30": "empirical coverage, calibration and access evidence",
}
# Scenarios that need an agent's history or a stateful replay store.
HISTORY_CASES = ("R02", "R04", "R26", "R27")  # In test_v3_official_history_cases.


def check_readiness_lifecycle(test, *, verifier, evaluate, check_decision, request, operation,
                              state, keys, attestation, decision, seal, seal_decision, digest,
                              whole, soul_source, software, boundary_state):
    import rfc8785

    def invalid(result, reason="READINESS_INVALID"):
        test.assertEqual(result.reason, reason)
        test.assertIsNone(result.expires_at)

    def signed_change(record, changes, sign, verify, *, register=False, expected="READINESS_INVALID"):
        old = deepcopy(record)
        try:
            record.update(changes)
            sign()
            if register:
                with patch.dict(state, active_attestation_digest=digest(record)):
                    invalid(verify(), expected)
            else:
                invalid(verify(), expected)
        finally:
            record.clear()
            record.update(old)

    def expired_history():
        before, _ = software.assess(rfc8785.dumps(operation), evaluated_at=1000)
        with patch.dict(boundary_state, checked_at=1220, expires_at=1228):
            after, _ = software.assess(rfc8785.dumps(operation), evaluated_at=1220)
        test.assertEqual(after.standing.base_trust, before.standing.base_trust)
        with patch.dict(state, checked_at=1220):
            invalid(evaluate(now=1220))

    def scoped_requalification():
        before, _ = software.assess(rfc8785.dumps(operation), evaluated_at=1000)
        test.assertTrue(evaluate().valid)
        after, _ = software.assess(rfc8785.dumps(operation), evaluated_at=1000)
        test.assertEqual(before.standing, after.standing)
        missing_operation()

    def missing_operation():
        different = dict(operation, operation="urn:fixture:unassessed-operation")
        invalid(verifier.evaluate(rfc8785.dumps(attestation), actual_operation=different,
                                  evaluated_at=1000, clock_healthy=True))

    def migrated():
        with patch.dict(state, status="inactive"):
            invalid(whole())

    def changed_subject(field, value):
        with patch.dict(request, subject=dict(request["subject"], **{field: value})):
            invalid(evaluate())

    def unrelated_scope():
        with patch.dict(request, scope=dict(request["scope"], environment_digest=digest("other environment"))):
            invalid(evaluate())

    def copied_artifacts():
        actual = dict(operation, parameters={"fixture": "changed parameters"})
        invalid(verifier.evaluate(rfc8785.dumps(attestation), actual_operation=actual,
                                  evaluated_at=1000, clock_healthy=True))

    def unapproved_assessor():
        kid = next(kid for kid, row in keys.items() if row["purpose"] == "ktp-readiness-attestation-v1")
        with patch.dict(keys, {kid: dict(keys[kid], subject="self-appointed-assessor")}):
            signed_change(attestation, {"assessor_id": "self-appointed-assessor"}, seal, evaluate, register=True)

    def unregistered():
        with patch.dict(state, active_attestation_digest=digest("unregistered assessment")):
            invalid(check_decision())

    def unavailable():
        def unavailable_source(**_):
            raise ReadinessVerificationFailure("current registry unavailable")
        with patch.object(verifier.adapter, "resolve", unavailable_source):
            invalid(check_decision(), "READINESS_UNAVAILABLE")

    def oldest_evidence():
        test.assertEqual(evaluate().expires_at, 1220)
        signed_change(attestation, {"expires_at": 1221, "issued_at": 999}, seal, evaluate, register=True)

    def expiration():
        with patch.dict(state, checked_at=attestation["expires_at"]):
            invalid(evaluate(now=attestation["expires_at"]))
        for expiry in (state["checked_at"], 1009):
            signed_change(decision, {"expires_at": expiry}, seal_decision, check_decision,
                          expected="READINESS_DECISION_INVALID")

    def veto():
        test.assertTrue(check_decision().valid)
        with patch.object(soul_source, "state", "veto"):
            invalid(whole(), "SOVEREIGNTY_CONSTRAINT")

    def policy_change():
        with patch.dict(state, minimum_profile_version=state["minimum_profile_version"] + 1):
            invalid(check_decision())
        signed_change(attestation, {"assessment_spec_digest": digest("unapproved rubric")}, seal,
                      evaluate, register=True)

    def one_challenge_one_assessment():
        rival = {"attestation_id": "attestation-of-another-worker"}
        signed_change(attestation, rival, seal, evaluate)
        with patch.dict(state, active_attestation_digest=digest(dict(attestation, **rival))):
            invalid(evaluate())
        with patch.dict(state, challenge=dict(state["challenge"], challenge_id="consumed-by-another-worker")):
            invalid(evaluate())

    def revoked_after_the_check():
        # The Library checks again. Joining that check to the effect is the deployment's.
        test.assertTrue(check_decision().valid)
        with patch.dict(state, status="revoked"):
            invalid(check_decision())

    def restored_backup():
        # The recovered current state holds the higher epoch, so the old signatures are worth nothing.
        with patch.dict(state, readiness_epoch=state["readiness_epoch"] + 1):
            invalid(evaluate())
            invalid(check_decision())

    def relabelled():
        signed_change(attestation, {"subject": dict(attestation["subject"], lineage_id="fresh-installation")},
                      seal, evaluate, register=True)
        signed_change(attestation, {"readiness_profile_digest": digest("renamed policy")}, seal, evaluate, register=True)

    def continuing_operation():
        test.assertEqual(whole().reason, "NATIVE_PREREQUISITES_VALID")
        with patch.dict(state, status="inactive"):
            further = whole()
        invalid(further)
        test.assertEqual(further.supervision, "silent_veto")

    executable = {
        "R01": expired_history, "R03": scoped_requalification, "R05": migrated,
        "R06": missing_operation, "R07": lambda: changed_subject("software_digest", digest("upgrade")),
        "R08": lambda: changed_subject("lineage_id", "different-lineage"),
        "R09": unrelated_scope, "R10": copied_artifacts, "R11": unapproved_assessor,
        "R13": unregistered, "R16": unavailable, "R19": oldest_evidence, "R20": expiration,
        "R23": missing_operation, "R25": veto, "R29": policy_change,
        "R12": one_challenge_one_assessment, "R15": revoked_after_the_check, "R17": restored_backup,
        "R18": relabelled, "R21": continuing_operation,
    }
    vectors = json.loads(VECTORS.read_text())["vectors"]
    assigned = [*executable, *DEPLOYMENT_CASES, *HISTORY_CASES]
    test.assertCountEqual([case["id"].split("-", 1)[0] for case in vectors], assigned)
    for case in vectors:
        check = executable.get(case["id"].split("-", 1)[0])
        if check is not None:
            with test.subTest(lifecycle=case["id"]):
                check()
