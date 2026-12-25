"""Executable Library dispositions for the tagged readiness lifecycle scenarios."""

from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_library.v3.installed_readiness import ReadinessVerificationFailure


VECTORS = Path(__file__).parents[3] / "spec/proposals/readiness-lifecycle-v1.json"

# Scenarios whose remaining acceptance evidence belongs to the deployment.
DEPLOYMENT_CASES = {
    "R02": "authenticated correction and original record retention",
    "R04": "actual assessment conditions and credit adjudication",
    "R12": "atomic challenge issuance and consumption",
    "R14": "authoritative Oracle consensus",
    "R15": "atomic effect fence after current-state revalidation",
    "R17": "recovery of the authoritative state and epoch floor",
    "R18": "authoritative lineage continuity and policy floor",
    "R21": "bounded safe transition of a continuing operation",
    "R22": "independent assessment authority and isolated facility",
    "R24": "safe assessment provisioning and bootstrap",
    "R26": "atomic deployment replay and budget enforcement",
    "R27": "durable signed trajectory commit and authenticated final head",
    "R28": "incumbent emergency-policy amendment",
    "R30": "empirical coverage, calibration and access evidence",
}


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

    executable = {
        "R01": expired_history, "R03": scoped_requalification, "R05": migrated,
        "R06": missing_operation, "R07": lambda: changed_subject("software_digest", digest("upgrade")),
        "R08": lambda: changed_subject("lineage_id", "different-lineage"),
        "R09": unrelated_scope, "R10": copied_artifacts, "R11": unapproved_assessor,
        "R13": unregistered, "R16": unavailable, "R19": oldest_evidence, "R20": expiration,
        "R23": missing_operation, "R25": veto, "R29": policy_change,
    }
    vectors = json.loads(VECTORS.read_text())["vectors"]
    test.assertEqual({case["id"].split("-", 1)[0] for case in vectors}, executable.keys() | DEPLOYMENT_CASES.keys())
    for case in vectors:
        check = executable.get(case["id"].split("-", 1)[0])
        if check is not None:
            with test.subTest(lifecycle=case["id"]):
                check()
