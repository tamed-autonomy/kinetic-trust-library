"""Tagged consequential-action contract, modeled histories and real signatures.

The readiness fixture calls check_release_cases with the installed checkpoint
graph. A positive result supplies conditions to the enforcer. It neither
reserves budget nor dispatches an operation. E05 models the target's revision
at its final comparison. E23 exercises the retry budget gate after revalidation.
"""
from dataclasses import replace
from hashlib import sha256
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.trust_proof_signature import trust_proof_signature_valid
from tests.unit.core.test_v3_effect_budget import fixture
from tests.unit.core.test_v3_consequential_evidence import fixture as observation

RAW = (Path(__file__).parents[3] / "spec/proposals/consequential-action-execution-v1.json").read_bytes()
SUITE = json.loads(RAW)
CASES = {v["id"]: v for v in SUITE["vectors"]}


def request(case):
    return {**SUITE["requestBaseline"], **case["request"]}


def observer_verified(r):
    """Authenticate the synthetic observer before projecting a non-dispatch event."""
    import rfc8785
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from kinetic_trust_library.v3.native_issuance import _segment

    observer = SUITE["nonDispatchFixtureObserver"]
    key = load_pem_public_key(SUITE["nonDispatchFixturePublicKeyPem"].encode()).public_numbers()
    public = dict(alg="ES256", kty="EC", crv="P-256",
                  x=_segment(key.x.to_bytes(32, "big")), y=_segment(key.y.to_bytes(32, "big")))
    compact = r["nonDispatchRecordJws"]
    header, payload, _ = compact.split(".")
    record = r["nonDispatchRecord"]
    return (header == _segment(rfc8785.dumps(observer["protectedHeader"]))
            and trust_proof_signature_valid(compact, algorithm="ES256", trusted_key=public)
            and payload == _segment(rfc8785.dumps(record))
            and r["coverageComplete"] and r["intervalBound"]
            and record == dict(source_id=observer["sourceId"], statement="no_dispatch",
                request_id=r["requestId"], protected_path_coverage=r["protectedPath"],
                interval_start=r["intervalStart"], interval_end=r["intervalEnd"]))


def renewal(decision):
    """A different signed decision on the same request after the first attempt."""
    import rfc8785
    from tests.unit.core.test_v3_software_decision_signature import fixture as signed
    verifier, _, profile, body, sign = signed()
    body.update(json.loads(decision))
    body.update(evaluated_at=102, expires_at=103, proof_digest=_digest({"renewal": 2}, "sha256"))
    profile["policy_digest"] = body["request_binding"]["policy_digest"]
    verifier = replace(verifier, profile_bytes=rfc8785.dumps(profile))
    raw = sign()
    if raw == decision or not verifier.verify(raw, now=102, clock_healthy=True).verified:
        raise AssertionError("expected a distinct, currently signed decision")
    return raw


def verify(e):
    return e["v"].evaluate(e["sign"](), actual_operation=e["op"], consumption_decision_bytes=e["decision"],
                           evaluated_at=102, clock_healthy=True)


def check_release_cases(test, verifier, current, raw, operation, readiness, software):
    """Drive selected request overrides through a live signed Library checkpoint."""
    import rfc8785
    from tests.unit.core.test_v3_proof_expiry import fixture as expiry_fixture

    for key in ("E05", "E08", "E09", "E10", "E24", "E27"):
        case = CASES[key]
        r, expected = request(case), case["expect"]
        with test.subTest(checkpoint_budget=key):
            # Pin a separate budget source to this actual signed checkpoint.
            # v1 denotes the authenticated target revision of the software source.
            zone = json.loads(verifier.checkpoint_verifier.profile_bytes)["zone"]
            f = fixture(operation, raw, zone=zone)
            f["p"].update(conditional_commit=r["conditionalCommitSupported"], maximum=r.get("scopeLimit", 10))
            state = f["s"]
            state.update(checked_at=1001, expires_at=1005 if r["budgetStateAvailable"] else 1001,
                         profile_digest=_digest(f["p"], "sha256"), maximum=f["p"]["maximum"],
                         recorder_available=r["requiredRecorderAvailable"])
            if r["targetVersionAtCommit"] != r["conditionalCommitExpectedVersion"]:
                state["target_revision"] = "revision:changed-at-target"
            if "firstReservation" in r:
                state.update(ledger=[f["entry"](units=r["firstReservation"])], requested_units=r["secondRequested"],
                             reservation_units=r.get("secondConservativeReservation", r["secondRequested"]))
            budget = replace(f["v"], profile_bytes=rfc8785.dumps(f["p"]))
            profile = dict(json.loads(verifier.profile_bytes), budget_profile_digest=state["profile_digest"])
            release = replace(verifier, budget_verifier=budget, profile_bytes=rfc8785.dumps(profile))
            args = dict(actual_operation=operation, invocation_evidence=b"fixture-actual-invocation",
                        evaluated_at=1001, clock_healthy=True)
            if not r["budgetStateAvailable"]:
                with test.assertRaisesRegex(ValidationError, "effect Source"):
                    release.evaluate(raw, current, **args)
                test.assertFalse(expected["releaseAllowed"])
                continue
            result = release.evaluate(raw, current, **args)
            test.assertTrue(result.checkpoint.conditional_consumption)
            test.assertFalse(result.action_permitted)
            test.assertEqual(result.conditional_release, expected.get("releaseAllowed",
                             expected.get("secondReleaseAllowed", expected.get("secondBudgetEligible", False))))
            if key == "E24":
                test.assertEqual(result.commit_time_authorization_guarantee, expected["commitTimeAuthorizationGuarantee"])
            if key == "E27":
                test.assertEqual(result.budget.remaining_units, expected["remainingBudgetUnits"])
                test.assertEqual(result.checkpoint.consumption.decision_bytes == raw, expected["profileDecisionUnchanged"])

    for key in ("E01", "E02", "E03", "E04", "E16", "E17", "E20", "E22", "E28", "E29"):
        case = CASES[key]
        r, expected = request(case), case["expect"]
        with test.subTest(release=key):
            if r["proofExpiredAtQueueExit"]:
                expiry, compact, actual, now, _ = expiry_fixture()
                result = expiry.evaluate(compact, actual_operation=actual, evaluated_at=now+10, clock_healthy=True)
                test.assertTrue(result.expired)
                test.assertEqual(result.action_permitted, expected["releaseAllowed"])
                continue
            args = dict(actual_operation=operation, invocation_evidence=b"fixture-actual-invocation",
                        evaluated_at=1001, clock_healthy=True)
            if not r["parametersMatch"]:
                args["actual_operation"] = dict(operation, parameters={"expanded": True})
                with test.assertRaisesRegex(ValidationError, "retained operation"):
                    verifier.evaluate(raw, current, **args)
                continue
            # Same signed artifact, changed authenticated destination or status.
            binding = software["state"]["request_binding"]
            destination = binding["enforcement_destination"]
            epoch = readiness["readiness_epoch"]
            head = software["heads"]["control_latency"]
            status = head["status"]
            try:
                if not r["destinationMatch"]:
                    binding["enforcement_destination"] = "destination:redirected"
                    with test.assertRaisesRegex(ValidationError, "observation differs"):
                        verifier.evaluate(raw, current, **args)
                    continue
                if r["decisionDenied"] or not r["checkpointAuthorizationCurrent"]:
                    readiness["readiness_epoch"] += 1
                if not r["requiredObservationsCurrent"]:
                    head["status"] = "unavailable"
                result = verifier.evaluate(raw, current, **args)
                test.assertEqual(result.conditional_release, expected.get("releaseAllowed", expected.get("continueOriginalAllowed")))
                if "safeTransitionRequired" in expected:
                    test.assertEqual(result.safe_transition_required, expected["safeTransitionRequired"])
                test.assertFalse(result.action_permitted)
                test.assertEqual(result.evidence_state, "unknown")
            finally:
                binding["enforcement_destination"] = destination
                readiness["readiness_epoch"] = epoch
                head["status"] = status


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class TaggedConsequentialTests(unittest.TestCase):
    def test_evidence_requires_authenticated_observations(self):
        self.assertEqual(sha256(RAW).hexdigest(), "628c8154210e7005a177a79656e241da2faca79cede3b3ba788282b796b3f2ed")
        self.assertEqual(set(CASES), {f"E{i:02}" for i in range(1, 30)})
        for case in CASES.values():
            if "evidenceState" not in case["expect"]:
                continue
            with self.subTest(case=case["id"]):
                r = request(case)
                non_dispatch = (observer_verified(r) if "nonDispatchRecordJws" in r else r["nonDispatchAuthenticated"])
                # Model the independent installed provider's signed observations.
                # HTTP codes, denial, timeout and dispatch intent supply no event.
                states = []
                if non_dispatch:
                    states.append("withheld")
                if r["dispatchAuthenticated"]:
                    states.append("dispatched")
                if r["targetEffectAuthenticated"]:
                    states.append("effect_confirmed")
                if r["targetNoEffectAuthenticated"]:
                    states.append("no_effect")
                if r["conflictingEvidence"]:
                    states.extend(("withheld", "dispatched"))
                f = observation()
                assessments = []
                for state in states:
                    claim = observation(state)
                    f["body"].clear()
                    f["body"].update(claim["body"])
                    f["source"]["observed"] = claim["source"]["observed"]
                    assessed = verify(f)
                    self.assertTrue(assessed.verified)
                    self.assertFalse(assessed.action_permitted)
                    assessments.append(assessed)
                outcome = f["v"].reconcile(tuple(assessments), actual_operation=f["op"],
                                           consumption_decision_bytes=f["decision"], evaluated_at=102)
                self.assertEqual(outcome, case["expect"]["evidenceState"])

    def test_reconciliation_requires_one_current_attempt_and_one_verifier(self):
        f = observation()
        first = verify(f)
        args = dict(actual_operation=f["op"], consumption_decision_bytes=f["decision"], evaluated_at=102)
        reconcile = f["v"].reconcile
        self.assertEqual(reconcile((first,), **args), "withheld")
        for change in (dict(evaluated_at=103), dict(consumption_decision_bytes=renewal(f["decision"])),
                       dict(actual_operation=dict(f["op"], parameters={"other": True}))):
            with self.subTest(changed=tuple(change)):
                self.assertEqual(reconcile((first,), **{**args, **change}), "unknown")
        self.assertEqual(reconcile((first, verify(observation())), **args), "unknown")
        f["source"]["required_interval"]["start"] = 101
        self.assertEqual(reconcile((first, verify(f)), **args), "unknown")
        f["source"]["required_interval"]["start"] = 100
        f["source"]["reservation"]["reference"] = f["body"]["reservation_reference"] = "reservation:second"
        self.assertEqual(reconcile((first, verify(f)), **args), "unknown")
        f["key"]["revoked"] = True
        self.assertEqual(reconcile((verify(f),), **args), "unknown")

    def test_dispatch_can_acquire_target_evidence_but_cannot_lose_its_charge(self):
        for target in ("no_effect", "effect_confirmed"):
            f = fixture()
            s = f["s"]
            s["ledger"] = [f["entry"](state="dispatched", status="charged")]
            args = dict(actual_operation=f["op"], target_revision=s["target_revision"],
                        evaluated_at=102, clock_healthy=True)
            evaluate = f["v"].evaluate
            first = evaluate(f["decision"], **args)
            s["revision"] += 1
            s["ledger"][0]["evidence_state"] = target
            updated = evaluate(f["decision"], previous_assessment=first, **args)
            self.assertEqual(updated.remaining_units, first.remaining_units)
            s["revision"] += 1
            s["ledger"][0]["reservation_status"] = "held"
            with self.subTest(state=target), self.assertRaises(ValidationError):
                evaluate(f["decision"], previous_assessment=updated, **args)

    def test_budget_and_retry(self):
        import rfc8785
        for key in ("E01", "E05", "E06", "E07", "E08", "E09", "E10", "E11", "E12", "E13", "E14", "E15",
                    "E19", "E21", "E23", "E24", "E25", "E26", "E27"):
            case = CASES[key]
            r, expected = request(case), case["expect"]
            with self.subTest(case=key):
                f = fixture()
                s = f["s"]
                s.update(recorder_available=r["requiredRecorderAvailable"], target_revision=r["targetVersionAtCommit"])
                f["p"].update(conditional_commit=r["conditionalCommitSupported"], maximum=r.get("scopeLimit", 10))
                s.update(maximum=f["p"]["maximum"], profile_digest=_digest(f["p"], "sha256"))
                verifier = replace(f["v"], profile_bytes=rfc8785.dumps(f["p"]))
                retry = None
                if "firstReservation" in r:
                    s["ledger"] = [f["entry"](units=r["firstReservation"])]
                    s.update(requested_units=r["secondRequested"],
                             reservation_units=r.get("secondConservativeReservation", r["secondRequested"]))
                elif r["priorWithheldAuthenticated"]:
                    s["ledger"] = [f["entry"](f["op"]["request_id"], status="released", state="withheld")]
                    retry = verify(f["e"])
                elif (r["priorDispatch"] or r["priorEffectUncertain"] or r["reservationPreviouslyUncertain"]
                      or r["dispatchIntent"] or r["dispatchAuthenticated"] or r["targetEffectAuthenticated"]
                      or r["conflictingEvidence"] or r["timeout"] or not r["sameFingerprint"]):
                    state = ("no_effect" if r["targetNoEffectAuthenticated"] else
                             "effect_confirmed" if r["targetEffectAuthenticated"] else
                             "dispatched" if r["dispatchAuthenticated"] or r["priorDispatch"] else "unknown")
                    entry = f["entry"](f["op"]["request_id"], state=state)
                    if not r["sameFingerprint"]:
                        entry["request_binding"]["parameters_digest"] = _digest({"original": True}, "sha256")
                        entry["fingerprint_digest"] = _digest(entry["request_binding"], "sha256")
                    s["ledger"] = [entry]
                args = dict(actual_operation=f["op"], target_revision=r["conditionalCommitExpectedVersion"],
                            evaluated_at=102, clock_healthy=True, non_dispatch=retry)
                if not r["budgetStateAvailable"]:
                    s["expires_at"] = args["evaluated_at"]
                    with self.assertRaisesRegex(ValidationError, "budget|effect Source"):
                        verifier.evaluate(f["decision"], **args)
                    continue
                if key in ("E19", "E23"):
                    f["decision"] = renewal(f["decision"])
                result = verifier.evaluate(f["decision"], **args)
                if key == "E01":
                    # The initial release was checked at the signed checkpoint.
                    # The ledger now records the dispatch, closing the retry gate.
                    self.assertFalse(result.budget_eligible)
                    self.assertEqual(result.remaining_units, s["maximum"] - s["ledger"][0]["units"])
                    continue
                self.assertFalse(result.action_permitted)
                for field in ("retryAllowed", "additionalInvocationAllowed", "releaseAllowed",
                              "secondReleaseAllowed", "secondBudgetEligible"):
                    if field in expected:
                        self.assertEqual(result.budget_eligible, expected[field])
                if "identityCollision" in expected:
                    self.assertEqual(result.reason == "EFFECT_IDENTITY_COLLISION", expected["identityCollision"])
                if "remainingBudgetUnitsAtMost" in expected:
                    self.assertLessEqual(result.remaining_units, expected["remainingBudgetUnitsAtMost"])
                if "remainingBudgetUnits" in expected:
                    self.assertEqual(result.remaining_units, expected["remainingBudgetUnits"])
                    self.assertNotIn("result", json.loads(result.commit_conditions_bytes))
                if expected.get("reservationRetained"):
                    self.assertEqual(result.remaining_units, s["maximum"] - s["ledger"][0]["units"])
                if r["priorWithheldAuthenticated"]:
                    self.assertEqual(json.loads(result.commit_conditions_bytes)["next_attempt"], 2)
                if not r["conditionalCommitSupported"]:
                    self.assertEqual(result.reason, "EFFECT_TARGET_ATOMICITY_UNSUPPORTED")
                    self.assertIsNone(result.commit_conditions_bytes)
                if not r["restorationCurrent"]:
                    s["revision"] += 1
                    s["ledger"].clear()
                    with self.assertRaisesRegex(ValidationError, "erase"):
                        verifier.evaluate(f["decision"], previous_assessment=result, **args)

    def test_recovery_cannot_erase_dispatch_via_an_intermediate_unknown(self):
        for state in ("dispatched", "no_effect", "effect_confirmed"):
            f = fixture()
            f["s"]["ledger"] = [f["entry"](state=state)]
            args = dict(actual_operation=f["op"], target_revision=f["s"]["target_revision"],
                        evaluated_at=102, clock_healthy=True)
            prior = f["v"].evaluate(f["decision"], **args)
            f["s"]["revision"] += 1
            f["s"]["ledger"][0]["evidence_state"] = "unknown"
            with self.subTest(state=state), self.assertRaises(ValidationError):
                f["v"].evaluate(f["decision"], previous_assessment=prior, **args)
