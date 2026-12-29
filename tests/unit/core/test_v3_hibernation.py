"""Leaving Hibernation takes 24 or more for 60 seconds without a Soul veto (KTP-ENFORCE, Hibernation)."""
from importlib.util import find_spec
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3 import api

AWAKE = (False, None)


class HibernationExitTests(unittest.TestCase):
    def play(self, *readings, start=(False, None, 0)):
        """Advance through (time, trust[, soul_clear]) and return (hibernating, recovering_since)."""
        state = api.HibernationState(*start)
        for at, trust, *soul in readings:
            state = api.advance_hibernation(state, effective_trust=trust, soul_clear=soul[0] if soul else True, now=at)
            self.assertEqual(state.read_at, at)
        return state.hibernating, state.recovering_since

    @staticmethod
    def every(start, end, trust, *soul):
        return [(at, trust, *soul) for at in range(start, end + 1, 5)]

    def test_only_a_score_below_22_enters_hibernation(self):
        for trust, expected in ((90, AWAKE), ("22", AWAKE), ("21.999999999999", (True, None)), (0, (True, None))):
            with self.subTest(trust=trust):
                self.assertEqual(self.play((1, trust)), expected)

    def test_a_brief_rise_does_not_end_hibernation(self):
        self.assertEqual(self.play((1, 21), (2, 22)), (True, None))
        self.assertEqual(self.play((1, 21), (2, "23.999")), (True, None))
        self.assertEqual(self.play((1, 21), (2, 90)), (True, 2))

    def test_sixty_unbroken_seconds_at_24_end_it(self):
        """Whole seconds count, and only more than 60 of them always hold a minute:
        from 10.9 to 70.0 is less."""
        self.assertEqual(self.play((5, 21), *self.every(10, 70, 24)), (True, 10))
        self.assertEqual(self.play((5, 21), *self.every(10, 70, 24), (71, 24)), AWAKE)

    def test_each_interruption_starts_the_minute_again(self):
        for name, broken in dict(low=(40, "23.9"), veto=(40, 24, False), unknown=(40, None)).items():
            with self.subTest(interruption=name):
                self.assertEqual(self.play((5, 21), *self.every(10, 35, 24), broken, *self.every(45, 105, 24)), (True, 45))
                self.assertEqual(self.play((5, 21), *self.every(10, 35, 24), broken, *self.every(45, 110, 24)), AWAKE)

    def test_a_gap_longer_than_a_proof_lives_is_not_sustained(self):
        """Nobody measured the agent in between, so the minute starts again."""
        self.assertEqual(self.play((5, 21), (10, 24), (20, 24)), (True, 10))
        self.assertEqual(self.play((5, 21), (10, 24), (21, 24)), (True, 21))
        self.assertEqual(self.play((5, 21), (10, 24), (70, 24)), (True, 70))

    def test_an_awake_agent_stays_awake_without_a_score_below_22(self):
        self.assertEqual(self.play((1, None)), AWAKE)
        self.assertEqual(self.play((1, 24, False), (500, 22)), AWAKE)

    def test_impossible_states_and_readings_are_refused(self):
        for state in ((1, None, 0), (False, 5, 10), (True, 11, 10), (True, True, 10), (True, None, -1), (True, None, 1.0)):
            with self.subTest(state=state), self.assertRaises(ValidationError):
                api.HibernationState(*state)
        previous = api.HibernationState(False, None, 10)
        for change in (dict(now=9), dict(now=True), dict(effective_trust=101), dict(effective_trust=True),
                       dict(soul_clear=None), dict(soul_clear=1)):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                api.advance_hibernation(previous, **(dict(effective_trust=50, soul_clear=True, now=11) | change))
        with self.assertRaises(ValidationError):
            api.advance_hibernation(None, effective_trust=50, soul_clear=True, now=11)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class HibernationEvaluationTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        self.installed = NativeDeployment()

    def evaluate(self, *state, **options):
        self.installed.hibernation = api.HibernationState(*state)
        return self.installed.evaluate(**options)

    def test_a_recovering_agent_may_only_send_a_heartbeat(self):
        for since, reason in ((940, "SOFTWARE_HIBERNATING"), (939, "NATIVE_PREREQUISITES_VALID")):
            with self.subTest(since=since):
                self.assertEqual(self.evaluate(True, since, 995).reason, reason)
        self.assertEqual(self.evaluate(True, None, 995).reason, "SOFTWARE_HIBERNATING")
        self.installed.action_class = "Heartbeat"
        self.assertEqual(self.evaluate(True, None, 995).reason, "NATIVE_PREREQUISITES_VALID")

    def test_the_result_carries_the_state_to_store(self):
        result = self.evaluate(True, 941, 995)
        self.assertEqual(result.hibernation, api.HibernationState(True, 941, 1000))
        self.assertEqual(self.evaluate(True, 939, 995).hibernation, api.HibernationState(False, None, 1000))
        self.assertEqual(self.installed.asked_hibernation, dict(
            actor=self.installed.operation["actor"], zone="zone:alpha", evaluated_at=1000))

    def test_a_refusal_still_reports_the_reading(self):
        self.installed.live_additional_ceilings = {"fixture": 21}
        self.installed.demand = 21.5
        result = self.evaluate(False, None, 995)
        self.assertEqual((result.reason, result.hibernation), ("TRUST_INSUFFICIENT", api.HibernationState(True, None, 1000)))
        self.setUp()
        self.installed.live_soul = "veto"
        result = self.evaluate(True, 941, 995)
        self.assertEqual((result.reason, result.hibernation),
                         ("SOVEREIGNTY_CONSTRAINT", api.HibernationState(True, None, 1000)))

    def early_refusals(self):
        """Yield deployments that a gate before the live software check refuses."""
        def too_risky(installed):
            installed.demand = 31

        def too_late(installed):
            installed.delay = 7

        def not_software(installed):
            installed.policy_changes = dict(software_requesters=())

        def no_repair_policy(installed):
            installed.policy_changes = dict(repair_verifier=None)

        def sponsor_who_may_owe(installed):
            from tests.unit.core._v3_native_fixture import NativeDeployment
            self.installed = NativeDeployment(generation=7)
            self.installed.live_sponsor_obligations = None
        for change, reason in ((too_risky, "NATIVE_EVALUATION_RESTRICTED"), (too_late, "DG_CONTEXT"),
                               (not_software, "HUMAN_POLICY_REQUIRED"), (no_repair_policy, "REPAIR_POLICY_REQUIRED"),
                               (sponsor_who_may_owe, "SPONSOR_OBLIGATIONS_REQUIRED")):
            self.setUp()
            change(self.installed)
            yield reason

    def refused(self, *state, trust, reason, source=None):
        from dataclasses import replace
        self.installed.live_additional_ceilings = {"fixture": trust}
        changes = getattr(self.installed, "policy_changes", {}) | ({} if source is None else dict(hibernation_source=source))
        result = self.evaluate(*(state or (False, None, 995)), change_policy=lambda policy: replace(policy, **changes))
        self.assertEqual(result.reason, reason)
        return result

    def test_an_earlier_refusal_does_not_hide_a_low_score(self):
        """Otherwise asking for too much would keep the agent awake."""
        for reason in self.early_refusals():
            with self.subTest(reason=reason):
                result = self.refused(False, None, 995, trust=21, reason=reason)
                asleep = api.HibernationState(True, None, result.checked_at)
                self.assertEqual(result.hibernation, asleep)
                # 22 to 24 starts the minute again.
                self.assertEqual(self.refused(True, 941, 995, trust=23, reason=reason).hibernation, asleep)

    def test_an_earlier_refusal_vouches_for_nothing_good(self):
        """Its gate might have shown that this score does not hold."""
        for reason in self.early_refusals():
            with self.subTest(reason=reason):
                self.assertIsNone(self.refused(False, None, 995, trust=23, reason=reason).hibernation)
                result = self.refused(True, 941, 995, trust=30, reason=reason)
                self.assertEqual((result.hibernation, result.live_reading_bytes), (None, None))

    def test_a_low_score_needs_no_earlier_state(self):
        def outage(**question):
            raise ConnectionError("fixture outage")
        self.installed.demand = 10
        for source in (outage, lambda **question: None):
            result = self.refused(trust=21, reason="HIBERNATION_UNAVAILABLE", source=source)
            self.assertEqual(result.hibernation, api.HibernationState(True, None, 1000))
        self.installed.policy_changes = dict(hibernation_source=None)
        result = self.refused(trust=21, reason="HIBERNATION_POLICY_REQUIRED")
        self.assertEqual(result.hibernation, api.HibernationState(True, None, 1000))

    def test_a_low_score_of_another_moment_does_not_count(self):
        from dataclasses import replace
        self.installed.live_additional_ceilings = {"fixture": 21}
        kept = []

        def keeping(policy):
            source = policy.software_source

            class Kept:
                def assess(self, *args, **kwargs):
                    if not kept:
                        kept.append(source.assess(*args, **kwargs))
                    return kept[0]
            return replace(policy, software_source=Kept())
        self.assertEqual(self.evaluate(False, None, 995, change_policy=keeping).hibernation, api.HibernationState(True, None, 1000))
        self.installed.delay = 1
        result = self.evaluate(False, None, 995, change_policy=keeping)
        self.assertEqual((result.reason, result.checked_at, result.hibernation), ("SOFTWARE_CORE_BINDING", 1001, None))

    def test_the_source_is_asked_once(self):
        asked = []

        def source(**question):
            asked.append(question)
            return api.AuthenticatedHibernationState(question["actor"], question["zone"], question["evaluated_at"],
                                                     api.HibernationState(False, None, 995))
        self.refused(trust=30, reason="NATIVE_PREREQUISITES_VALID", source=source)
        self.assertEqual(len(asked), 1)

    def test_missing_state_never_permits(self):
        from dataclasses import replace
        result = self.evaluate(False, None, 995, change_policy=lambda policy: replace(policy, hibernation_source=None))
        self.assertEqual((result.reason, result.hibernation), ("HIBERNATION_POLICY_REQUIRED", None))
        self.assertIn("hibernation", result.checks_not_installed)
        self.assertNotIn("hibernation", self.evaluate(False, None, 995).checks_not_installed)

    def test_an_unusable_answer_is_unavailable(self):
        from dataclasses import replace
        actor, awake = self.installed.operation["actor"], api.HibernationState(False, None, 995)
        answers = dict(
            nothing=None, state_alone=awake,
            stale=api.AuthenticatedHibernationState(actor, "zone:alpha", 999, awake),
            other_actor=api.AuthenticatedHibernationState("agent:guarantor:7gen:optimized:ffffffff", "zone:alpha", 1000, awake),
            other_zone=api.AuthenticatedHibernationState(actor, "zone:beta", 1000, awake),
            later=api.AuthenticatedHibernationState(actor, "zone:alpha", 1000, api.HibernationState(False, None, 1001)),
            untyped=api.AuthenticatedHibernationState(actor, "zone:alpha", 1000, (False, None, 995)))
        for name, answer in answers.items():
            with self.subTest(answer=name):
                result = self.installed.evaluate(
                    change_policy=lambda policy: replace(policy, hibernation_source=lambda **question: answer))
                self.assertEqual((result.reason, result.hibernation), ("HIBERNATION_UNAVAILABLE", None))

    def test_a_rejecting_source_never_hides_another_stop(self):
        from dataclasses import replace

        def rejecting(**question):
            raise ValidationError("contradictory stored state")
        for soul, reason in ((None, "HIBERNATION_UNAVAILABLE"), ("veto", "SOVEREIGNTY_CONSTRAINT")):
            self.installed.live_soul = soul
            with self.subTest(soul=soul):
                result = self.installed.evaluate(change_policy=lambda policy: replace(policy, hibernation_source=rejecting))
                self.assertEqual((result.reason, result.hibernation), (reason, None))

    def test_source_must_be_installable(self):
        from dataclasses import replace
        self.installed.evaluate()
        with self.assertRaisesRegex(ValidationError, "hibernation"):
            replace(self.installed.policy, hibernation_source=api.HibernationState(False, None, 995))


if __name__ == "__main__":
    unittest.main()
