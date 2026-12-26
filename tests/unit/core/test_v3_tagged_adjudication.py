"""Replay tagged adjudication semantics through the installed Library boundaries."""

from dataclasses import replace
import json
from pathlib import Path
import unittest

from kinetic_trust_library.v3.demand_operation import digest_demand_operation
from kinetic_trust_library.v3.native_envelope import project_comparable_envelope
from kinetic_trust_library.v3.soul import SoulGateState, SoulQueryState, assess_soul_queries
from kinetic_trust_library.v3.supervision_rails import LEVELS, project_supervision_rails
from tests.unit.core.test_v3_adjudication import HAS_EXTRAS, fixture as adjudication_fixture
from tests.unit.core.test_v3_normative_demand import fixture as demand_fixture
from tests.unit.core.test_v3_supervision_rails import hold, release, scope


VECTORS = Path(__file__).parents[3] / "spec/proposals/adjudication-token-v1.json"


@unittest.skipUnless(HAS_EXTRAS, "install v3-proofs")
class TaggedAdjudicationTests(unittest.TestCase):
    def test_tagged_contract(self):
        vectors = json.loads(VECTORS.read_text())["vectors"]
        self.assertEqual([case["id"].split("-", 1)[0] for case in vectors],
                         [f"AT{index:02}" for index in range(1, 24)])
        for index, case in enumerate(vectors, 1):
            with self.subTest(case=case["id"]):
                given, expected = case["given"], case["expect"]
                if 6 <= index <= 11:
                    self.check_rails(index, given, expected)
                elif 12 <= index <= 14:
                    self.check_demand(given, expected)
                elif index in (22, 23):
                    self.check_combined(given, expected)
                else:
                    self.check_token(given, expected)

    def check_token(self, given, expected):
        from kinetic_trust_library.v3._readiness_crypto import canonical, digest

        tokens = given["tokens"] if "tokens" in given else [given["token"]]
        for token in tokens:
            fixture = adjudication_fixture(now=given["trustedNow"])
            context = {**token, **given.get("evaluationContext", {})}
            fixture["operation"]["actor"] = context["actor"]
            fixture["profile"].update(zone_id=context["zone_id"], gate_required=given["gateDeclared"])
            state = fixture["state"]
            for name in ("actor", "action_digest", "cnf_jkt", "grant_digest", "evidence_digest", "zone_id", "topology_epoch"):
                state[name] = context[name]
            state["profile_digest"] = digest(fixture["profile"], 2)
            state["operation_digest"] = digest_demand_operation(fixture["operation"], algorithm="sha256")
            fixture["payload"].update(token)
            verifier = replace(fixture["verifier"], profile_bytes=canonical(fixture["profile"]))
            signed = fixture["sign"]()
            if not given.get("signatureVerifies", True):
                head, body, signature = signed.split(b".")
                changed = (b"A" if signature[:1] != b"A" else b"B") + signature[1:]
                signed = b".".join((head, body, changed))
            result = verifier.evaluate(signed, actual_operation=fixture["operation"],
                                       evaluated_at=fixture["now"], clock_healthy=True)
            self.assertTrue(result.gate_required)
            self.assertEqual(result.gate_satisfied, expected["gateSatisfied"])
            baseline = given.get("noNormResult")
            if baseline is not None:
                if "executionPermitted" in expected:
                    self.assertEqual(baseline["executionPermitted"] and result.gate_satisfied,
                                     expected["executionPermitted"])
                if "supervision" in expected:
                    floor = LEVELS[baseline["supervision"]]
                    projected = project_comparable_envelope(demand=baseline["A"],
                        decision_capacity=baseline["E_trust"], capacity_known=True, prior_supervision=floor)
                    self.assertEqual(projected.supervision, LEVELS[expected["supervision"]])

            missing = any(expected.get(key) is True for key in ("tokenAbsent", "tokenVoid")) or any(
                expected.get(key) is False for key in ("tokenPresentForThisAction", "tokenPresentForThisActor")
            )
            if missing:
                self.assertEqual(result.reason, "ADJ_ABSENT")
                self.assertIsNone(result.expires_at)
                self.assertIsNone(result.authenticated_payload_bytes)
            else:
                self.assertEqual(result.reason, "ADJ_FAVORABLE" if token["favorable"] else "ADJ_UNFAVORABLE")

    def check_rails(self, index, given, expected):
        floor = LEVELS[given["environmentSupervision"]]
        if index == 11:
            prior = scope()
            current = replace(prior, evaluation_id="evaluation-2")
            old = project_supervision_rails(prior, floor, (hold(before=floor, frame=prior),),
                                            (release(target=floor, frame=prior),))
            self.assertEqual(old.supervision, floor)
            fresh = hold(before=floor, after=LEVELS[given["nextEvaluation"]["normativeRailRaisesTo"]], frame=current)
            result = project_supervision_rails(current, floor, (fresh,), (release(target=floor, frame=prior),))
            self.assertEqual(result.supervision, LEVELS[expected["nextEvaluationSupervision"]])
            self.assertFalse(result.release_outcomes[0].applied)
            return

        candidate = given["release"]
        released_scope = replace(scope(), actor=candidate["actor"], action_digest=candidate["action_digest"])
        signed_releases = (release(candidate["by"], LEVELS[candidate["to"]], released_scope),) if candidate["signed"] else ()
        if index == 10:
            for entry, outcome in zip(given["holds"], expected["supervisionAfter"], strict=True):
                frame = replace(scope(), actor=entry["actor"], action_digest=entry["action_digest"])
                increment = hold(entry["raisedBy"], before=floor, after=LEVELS[entry["supervision"]], frame=frame)
                result = project_supervision_rails(frame, floor, (increment,), signed_releases)
                self.assertEqual(result.supervision, LEVELS[outcome["supervision"]])
        else:
            change, = given["supervisionIncrements"]
            increment = hold(change["raisedBy"], before=LEVELS[change["from"]], after=LEVELS[change["to"]],
                             frame=released_scope)
            result = project_supervision_rails(released_scope, floor, (increment,), signed_releases)
            self.assertEqual(result.supervision, LEVELS[expected["supervision"]])
            self.assertEqual(any(outcome.requested_level_permitted for outcome in result.release_outcomes),
                             expected["releasePermitted"])

    def demand(self, baseline, supplied, importance):
        verifier, state, operation, _ = demand_fixture()
        state["inputs"][0].update(demand=supplied, payload={"importance": importance})
        state["inputs"][1]["demand"] = baseline
        return verifier.evaluate(actual_operation=operation, baseline_demand=baseline,
                                 evaluated_at=1000, clock_healthy=True).demand

    def check_demand(self, given, expected):
        if "actions" in given:
            measured = [dict(id=action["id"], executionPermitted=project_comparable_envelope(
                demand=self.demand(action["A"], 0, 1), decision_capacity=action["E_trust"],
                capacity_known=True).supervision != "silent_veto") for action in given["actions"]]
            self.assertEqual(measured, expected["perAction"])
            return
        baseline = given["noNormResult"]
        demand = self.demand(baseline["A"], given.get("demandWithClaim", 0),
                             given["importanceClaim"]["urgency"])
        prior = baseline["supervision"]
        floor = LEVELS[prior] if isinstance(prior, int) else prior
        envelope = project_comparable_envelope(demand=demand, decision_capacity=baseline["E_trust"],
                                                capacity_known=True, prior_supervision=floor)
        self.assertEqual(demand, expected["A"])
        self.assertEqual(envelope.supervision, LEVELS[expected["supervision"]] if isinstance(expected["supervision"], int)
                         else expected["supervision"])

    def check_combined(self, given, expected):
        baseline, content = given["noNormResult"], given["normContent"]
        supplied = content["suppliedInput"]
        demand = self.demand(baseline["A"], supplied["demandWithInput"], supplied["value"])
        soul = assess_soul_queries(required_frameworks=("fixture",), responses=(
            SoulQueryState("fixture", "veto" if content["veto"]["soul"] else "clear"),
        ))
        self.check_token(dict(token=content["gate"], gateDeclared=True, trustedNow=given["trustedNow"]),
                                 dict(gateSatisfied=content["gate"]["favorable"]))
        self.assertEqual(demand, expected["A"])
        if expected.get("vetoedBy") == "soul":
            self.assertIs(soul.state, SoulGateState.VETO)
            self.assertFalse(content["gate"]["favorable"])
        else:
            self.assertIs(soul.state, SoulGateState.CLEAR)
            self.assertTrue(content["gate"]["favorable"])
            floor = LEVELS[baseline["supervision"]]
            result = project_comparable_envelope(demand=demand, decision_capacity=baseline["E_trust"],
                                                  capacity_known=True, prior_supervision=floor)
            self.assertEqual(result.supervision, LEVELS[expected["supervision"]])
