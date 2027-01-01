"""An input that goes silent after the proof was signed counts as the highest stress (KTP-CORE 5.2, 6.7 and 6.8)."""
from importlib.util import find_spec
import json
import unittest

from tests.unit.core._v3_supervision_fixture import Supervising

UNIT = "urn:ktp:unit:action-risk-points"
VALID = "NATIVE_PREREQUISITES_VALID"
# What each silent input leaves of an effective trust of 30, by its declared weight.
LEFT = dict(update_resistance=26.4, attestation_coverage=24.9, trust_trend=24.6, adversarial_pressure=22.8, evidence_density=21.3)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class UnknownInputAtUseTests(unittest.TestCase):
    def deployed(self, demand=5, silent="update_resistance", *, agreed=None, minimum="stable", banded=False, **changes):
        """Issue at a measured trust of 30. Then the named inputs stop answering."""
        from tests.unit.core._v3_native_fixture import NativeDeployment, history
        from tests.unit.core.test_v3_declared_margins import BANDS, declare
        # Without bands, the margins are those of the official capacity cases: 0 and 0.2.
        native = NativeDeployment(**(dict(edit=declare, thresholds=BANDS) if banded else {}))
        native.history, native.demand = history((100, 0.9, "CRISIS", 0.999)), demand
        native.live_stress = dict.fromkeys((silent,) if type(silent) is str else silent)
        policy = native.supervision = Supervising(native.operation, native.deployment)
        native.supervision_evidence = dict(minimum_supervision=minimum,
                                           supervision_statements=() if agreed is None else policy.statements(agreed))
        for name, value in changes.items():
            setattr(native, name, value)
        return native

    def evaluate(self, *args, **options):
        return self.deployed(*args, **options).evaluate()

    def assertOutcome(self, result, reason, supervision):
        self.assertEqual((result.reason, result.supervision), (reason, supervision))

    def reading(self, result):
        return json.loads(result.live_reading_bytes)

    def test_the_action_waits_for_agreement_and_then_goes_on(self):
        waiting = self.evaluate()
        self.assertOutcome(waiting, "SUPERVISION_REQUIRED", "assisted")
        self.assertIsNone(waiting.expires_at)
        agreed = self.evaluate(agreed="assisted")
        self.assertOutcome(agreed, VALID, "assisted")
        self.assertEqual(agreed.expires_at, 1006)
        # The geometry is from before the silence, so it still says stable.
        self.assertEqual(json.loads(agreed.canonical_geometry_bytes)["result"]["supervision"], "stable")

    def test_nobody_who_could_agree_means_no_action(self):
        self.assertOutcome(self.evaluate(supervision=None, supervision_evidence={}), "SUPERVISION_POLICY_REQUIRED", "assisted")

    def test_the_record_shows_the_estimate_and_calls_it_one(self):
        reading = self.reading(self.evaluate(agreed="assisted"))
        self.assertEqual(reading["risk"], .12)
        self.assertEqual(reading["capacity"], dict(A=5, E=26.4, unit=UNIT, capacityKnown=False, relation="within"))
        self.assertIn(dict(name="update_resistance", layer="term", state="undefined"), reading["undefined_inputs"])

    def test_each_input_counts_as_the_highest_stress(self):
        for silent, left in LEFT.items():
            with self.subTest(silent=silent):
                result = self.evaluate(silent=silent, agreed="assisted")
                self.assertEqual(self.reading(result)["capacity"]["E"], left)
                # Below 22, the tier of the estimate no longer allows this action.
                self.assertEqual(result.reason, VALID if left >= 22 else "SOFTWARE_TIER_RESTRICTED")
        pair = self.evaluate(silent=("update_resistance", "attestation_coverage"), demand=1, agreed="assisted")
        self.assertEqual(self.reading(pair)["capacity"]["E"], 21.3)

    def test_official_estimate_cases_through_the_whole_evaluation(self):
        """C14, C16 and C17 of capacity-gate-v1, with the estimate that a silent sensor leaves."""
        with self.subTest(case="C14-positive-conservative-estimate"):
            self.assertOutcome(self.evaluate(demand=1), "SUPERVISION_REQUIRED", "assisted")
        with self.subTest(case="C16-unknown-capacity-over-demand"):
            over = self.evaluate(demand=27, agreed="assisted")
            self.assertOutcome(over, "TRUST_INSUFFICIENT", "silent_veto")
            self.assertEqual(self.reading(over)["capacity"]["relation"], "over")
        with self.subTest(case="C17-unknown-capacity-existing-regulated"):
            self.assertOutcome(self.evaluate(demand=1, prior="regulated", agreed="assisted"), "SUPERVISION_REQUIRED", "regulated")
            self.assertOutcome(self.evaluate(demand=1, prior="regulated", agreed="regulated"), VALID, "regulated")

    def test_a_margin_between_the_declared_ones_needs_the_strictest_agreement(self):
        """Only the geometry's own profile knows the middle bands, and the geometry is older than the silence."""
        for demand, level in ((12, "assisted"), (14, "regulated"), (17, "regulated"), (23, "regulated")):
            with self.subTest(demand=demand):
                self.assertOutcome(self.evaluate(demand=demand, banded=True, agreed="assisted"),
                                   *(VALID, level) if level == "assisted" else ("SUPERVISION_REQUIRED", level))
        self.assertOutcome(self.evaluate(demand=14, banded=True, agreed="regulated"), VALID, "regulated")
        # 24 of 26.4 leaves a margin of 0.09, at or below the declared veto margin of 0.1.
        self.assertOutcome(self.evaluate(demand=24, banded=True, agreed="regulated"), "TRUST_INSUFFICIENT", "silent_veto")

    def test_the_caller_can_still_ask_for_more(self):
        self.assertOutcome(self.evaluate(minimum="metacognitive", agreed="assisted"), VALID, "assisted")
        self.assertOutcome(self.evaluate(minimum="regulated", agreed="assisted"), "SUPERVISION_REQUIRED", "regulated")

    def test_an_estimate_of_zero_permits_nothing(self):
        result = self.evaluate(silent=tuple(LEFT), demand=0, agreed="regulated")
        self.assertOutcome(result, "TRUST_INSUFFICIENT", "silent_veto")
        self.assertEqual(self.reading(result)["capacity"], dict(A=0, E=0, unit=UNIT, capacityKnown=False, relation="zero"))

    def test_an_estimate_never_changes_hibernation(self):
        from kinetic_trust_library import HibernationState
        awake = self.evaluate(silent="evidence_density", agreed="assisted")
        self.assertEqual(awake.hibernation, HibernationState(False, None, 1000))
        # Awake long enough by the clock, but this reading measured nothing.
        asleep = self.evaluate(agreed="assisted", hibernation=HibernationState(True, 900, 995))
        self.assertEqual((asleep.reason, asleep.hibernation), ("SOFTWARE_HIBERNATING", HibernationState(True, None, 1000)))

    def test_an_estimate_is_no_change_of_trust(self):
        self.assertIsNone(self.evaluate(agreed="assisted", delay=3).trust_velocity)
        self.assertIsNotNone(self.evaluate(silent=(), delay=3).trust_velocity)

    def test_an_input_that_was_silent_before_the_proof_permits_nothing(self):
        """A proof that permits needs every input measured, so no agreement helps."""
        for agreed in ("assisted", "regulated"):
            result = self.evaluate(silent=(), stress=dict(update_resistance=None), live_stress={}, agreed=agreed)
            with self.subTest(agreed=agreed):
                self.assertEqual(result.supervision, "silent_veto")
                self.assertIsNone(result.expires_at)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class SoftwareDecisionAtUseTests(unittest.TestCase):
    """A signed software decision claims no more than the reading taken when the action is used."""

    def decide(self, *, capacity, known, level, live_stress, stress={}):
        """Evaluate one action, then consume and prepare a decision with these numbers."""
        import rfc8785
        from tests.unit.core._v3_hand_back_declaration import DECLARED
        from tests.unit.core._v3_native_fixture import NativeDeployment, history
        from tests.unit.core._v3_software_consumption_checks import consumption_inputs
        from tests.unit.core._v3_software_fixture import evidence_fixture

        def declare(deployment):
            del deployment["envelope_thresholds"]
            deployment["hand_back"] = DECLARED
        native = NativeDeployment(edit=declare, thresholds=None)
        native.history, native.demand = history((100, 0.9, "CRISIS", 0.999)), 5
        native.stress, native.live_stress = stress, live_stress
        policy = native.supervision = Supervising(native.operation, native.deployment)
        policy.profile["participants"] = evidence_fixture(
            native.operation, native.deployment, zone="zone:alpha")["profile"]["supervision_participants"]
        if level != "stable":
            native.supervision_evidence = dict(supervision_statements=policy.statements(level))
        result = native.evaluate()
        self.assertEqual((result.reason, result.supervision), (VALID, level))
        given = consumption_inputs(native.policy, result, native.operation, native.deployment)
        given.body["result"]["supervision"] = level
        del given.body["result"]["margin"]
        for numbers in (given.body["result"], given.f["state"]["assessment"]):
            numbers.update(autonomyDemand=5, environmentalCapacity=capacity, capacityKnown=known)
        facts = dict(actual_operation=native.operation, evaluated_at=1000, clock_healthy=True)
        unsigned = rfc8785.dumps({name: value for name, value in given.body.items() if name != "signature"})
        prepared = given.v.prepare_issuance(unsigned, result, algorithm="EdDSA", kid=given.key["kid"], **facts)
        use = given.v.evaluate(given.sign(), result, **facts)
        self.assertEqual(use.conditional_consumption, prepared.issuance_prepared)
        return use.reason

    def check(self, cases, **options):
        for known, capacity, accepted in cases:
            with self.subTest(known=known, capacity=capacity):
                self.assertEqual(self.decide(known=known, capacity=capacity, **options),
                                 "SOFTWARE_CONDITIONAL_CONSUMPTION" if accepted else "SOFTWARE_ASSESSMENT_WIDENED_OR_SUBSTITUTED")

    def test_a_decision_cannot_call_an_estimate_known_or_exceed_it(self):
        self.check(((False, 26.4, True), (False, 26.5, False), (True, 26.4, False)),
                   level="assisted", live_stress=dict(update_resistance=None))

    def test_a_decision_cannot_claim_trust_that_was_lost_since_the_geometry(self):
        self.check(((True, 27.45, True), (True, 27.46, False)), level="stable", live_stress=dict(attestation_coverage=.5))

    def test_a_decision_cannot_claim_trust_that_the_geometry_did_not_have(self):
        self.check(((True, 27.45, True), (True, 27.46, False)), level="stable",
                   stress=dict(attestation_coverage=.5), live_stress=dict(attestation_coverage=0))


if __name__ == "__main__":
    unittest.main()
