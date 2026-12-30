"""A running total of attested acts gives the same standing as the acts themselves."""
import json
import random
import unittest
from dataclasses import replace
from decimal import Decimal
from importlib.util import find_spec
from pathlib import Path
from types import SimpleNamespace

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.software_por import (
    SoftwareResilienceTotal, add_software_resilience, friction_category, score_software_resilience,
    software_resilience_act,
)
from tests.unit.core.test_v3_installed_repair import fixture

INSTALLED = all(find_spec(name) for name in ("rfc8785", "jsonschema"))


def act(number, friction, risk=0.4, **changes):
    category, _ = friction_category(Decimal(str(friction)))
    return dict(attestation_id=f"act-{number}", friction=friction, friction_category=category,
                action_risk=risk, outcome="success") | changes


class ResilienceTotalTests(unittest.TestCase):
    def test_a_total_that_is_continued_says_the_same_as_the_whole_history(self):
        chance = random.Random(7)
        for _ in range(50):
            acts = [act(number, round(chance.random(), 3), round(chance.random(), 6))
                    for number in range(chance.randrange(1, 40))]
            cut = chance.randrange(len(acts) + 1)
            total = add_software_resilience(add_software_resilience(SoftwareResilienceTotal(), acts[:cut]), acts[cut:])
            self.assertEqual(total.acts, len(acts))
            self.assertEqual(total.resilience(), score_software_resilience(acts))
            chance.shuffle(acts)
            self.assertEqual(add_software_resilience(SoftwareResilienceTotal(), acts), total)

    def test_no_act_and_a_calm_act_earn_nothing(self):
        nothing = SoftwareResilienceTotal()
        self.assertEqual(nothing.resilience(), score_software_resilience([]))
        calm = add_software_resilience(nothing, [act(1, 0.3)])
        self.assertEqual(calm, SoftwareResilienceTotal(acts=1))
        self.assertEqual(calm.resilience().contribution, 0)

    def test_a_total_has_one_written_form(self):
        total = add_software_resilience(SoftwareResilienceTotal(), [act(1, 0.95, 0.5), act(2, 0.4, 0.25), act(3, 0.4, 0.25)])
        written = {"acts": 3, "score": "5.5", "maximum_friction": "0.95"}
        self.assertEqual(total.record(), written)
        self.assertEqual(SoftwareResilienceTotal.read(json.loads(json.dumps(written))), total)
        self.assertEqual(SoftwareResilienceTotal().record(), {"acts": 0, "score": "0", "maximum_friction": "0"})
        hundred = SoftwareResilienceTotal(acts=100, score=Decimal(100), maximum_friction=Decimal("0.4"))
        self.assertEqual(hundred.record()["score"], "100")
        self.assertEqual(SoftwareResilienceTotal.read(hundred.record()), hundred)
        for wrong in (None, [], {}, {**written, "more": 1}, {**written, "score": 5.5}, {**written, "score": "5.50"},
                      {**written, "score": "5,5"}, {**written, "maximum_friction": 0.95}, {**written, "acts": "3"},
                      {**written, "acts": 3.0}, {**written, "acts": True}, {"acts": 3, "score": "5.5"}):
            with self.subTest(wrong=wrong), self.assertRaises(ValidationError):
                SoftwareResilienceTotal.read(wrong)

    def test_a_total_that_no_acts_can_have_is_refused(self):
        for acts, score, friction in (
            (-1, 0, 0), (1, -1, "0.4"), (1, 1, 0), (1, 0, "0.4"), (1, 1, "0.3"), (1, "1.1", "0.4"), (1, "2.1", "0.6"),
            (1, "5.1", "0.8"), (1, "10.1", 1), (1, 1, "1.1"), (0, 1, "0.4"), (2**53, 1, "0.4"), (1, "NaN", "0.4"),
        ):
            with self.subTest(acts=acts, score=score, friction=friction), self.assertRaises(ValidationError):
                SoftwareResilienceTotal(acts, Decimal(score), Decimal(friction))
        for acts, score, friction in ((1, 1, "0.4"), (1, 2, "0.6"), (1, 5, "0.8"), (1, 10, 1), (2**53 - 1, 1, "0.4")):
            SoftwareResilienceTotal(acts, Decimal(score), Decimal(friction))
        for wrong in ((1, 1, Decimal("0.4")), (1, Decimal(1), 0.4), (1.0, Decimal(1), Decimal("0.4"))):
            with self.subTest(wrong=wrong), self.assertRaises(ValidationError):
                SoftwareResilienceTotal(*wrong)

    def test_an_act_that_a_history_cannot_have_is_no_part_of_a_total(self):
        total = add_software_resilience(SoftwareResilienceTotal(), [act(1, 0.4)])
        for wrong in ([act(2, 0.4), act(2, 0.4)], [act(2, 0.4, friction_category="HIGH")], [act(2, 0.4, 1.1)],
                      [act(2, 0.4, outcome="graceful_degrade")], [act(2, 0.4, more=1)], (act(2, 0.4),), None):
            with self.subTest(wrong=wrong), self.assertRaises(ValidationError):
                add_software_resilience(total, wrong)
        with self.assertRaises(ValidationError):
            add_software_resilience(total.record(), [])
        # A sum that has no exact written form is refused, and never rounded.
        with self.assertRaises(ValidationError):
            add_software_resilience(total, [act(2, 0.4, "1e-40")])

    def test_only_an_act_under_stress_is_attested(self):
        self.assertIsNone(software_resilience_act("a", friction=0.3, action_risk=40))
        found = software_resilience_act("a", friction=0.300001, action_risk=40)
        self.assertEqual(found, act(1, 0.300001, attestation_id="a"))
        self.assertEqual(software_resilience_act("a", friction=0.9, action_risk=85)["friction_category"], "CRISIS")
        for risk, normalized in ((0, 0), (100, 1), (12.5, 0.125), (33.333333333333, 0.333333333333)):
            self.assertEqual(software_resilience_act("a", friction=0.5, action_risk=risk)["action_risk"], normalized)
        for changes in (dict(friction=1.1), dict(friction=-0.1), dict(friction=None), dict(action_risk=100.1),
                        dict(action_risk=-1), dict(action_risk=None), dict(identifier=""), dict(identifier=5)):
            given = dict(identifier="a", friction=0.5, action_risk=40) | changes
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                software_resilience_act(given.pop("identifier"), **given)
        score_software_resilience([found])


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class StandingFromTotalTests(unittest.TestCase):
    def setUp(self):
        import rfc8785
        from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
        from kinetic_trust_library.v3.demand_supplier import _digest
        from kinetic_trust_library.v3.installed_standing import AuthenticatedStandingEvidence, InstalledStandingVerifier
        vectors = json.loads((Path(__file__).parents[3] / "spec/proposals/demand-supplier-v1.json").read_text())
        profile, operation = vectors["deployment_profile"], vectors["operation"]
        self.body = dict(subject=operation["actor"], generation=7, identity_assurance_level=3, trajectory_length=20000,
                         peer_score=0, additional_ceilings={})
        adapter = SimpleNamespace(verify=lambda *_, **__: AuthenticatedStandingEvidence(rfc8785.dumps(self.body)))
        context = rfc8785.dumps(dict(subject=operation["actor"], subject_profile="software", generation=7,
                                     lineage="guarantor", hop_bound=3, deployment_digest=_digest(profile, "sha256")))
        self.facts = dict(actual_operation=operation, evaluated_at=1030, roots=select_assessed_roots(
            (), context_bytes=context, evaluated_at=1030, algorithm="sha256"))
        self.lists = InstalledStandingVerifier(rfc8785.dumps(profile), adapter, "sha256", require_resilience_history=True)
        self.totals = replace(self.lists, accept_resilience_total=True)

    def evaluate(self, verifier, **more):
        original, self.body = self.body, {**self.body, **more}
        try:
            return verifier.evaluate(b"evidence", **self.facts)
        finally:
            self.body = original

    def test_a_total_gives_the_standing_of_its_acts(self):
        for frictions in ((), (0.2,), (0.4,), (0.5, 0.4), (0.7,), (0.95, 0.95, 0.1)):
            acts = [act(number, friction, 0.9) for number, friction in enumerate(frictions)]
            total = add_software_resilience(SoftwareResilienceTotal(), acts)
            with self.subTest(frictions=frictions):
                expected = self.evaluate(self.lists, resilience_history=acts)
                found = self.evaluate(self.totals, resilience_total=total.record())
                self.assertEqual(found.base, expected.base)
                self.assertEqual(found.resilience_total, total)
                self.assertIsNone(expected.resilience_total)
                self.assertTrue(found.resilience_history_verified)
                # Who accepts a total still accepts the acts.
                self.assertEqual(self.evaluate(self.totals, resilience_history=acts).base, expected.base)

    def test_a_total_counts_only_where_it_was_agreed(self):
        total = SoftwareResilienceTotal(1, Decimal(9), Decimal("0.95")).record()
        for verifier, more in (
            (self.lists, dict(resilience_total=total)),
            (self.lists, dict(resilience_total=total, resilience_history=[])),
            (self.totals, dict(resilience_total=total, resilience_history=[])),
            (self.totals, dict(resilience_total=total, por_contribution=70)),
            (self.totals, dict(resilience_total={**total, "score": "11"})),
            (self.totals, dict(resilience_total=None)),
            (self.totals, {}),
        ):
            with self.subTest(more=more), self.assertRaises(ValidationError):
                self.evaluate(verifier, **more)
        for wrong in (dict(accept_resilience_total=1), dict(accept_resilience_total=True, require_resilience_history=False)):
            with self.subTest(wrong=wrong), self.assertRaises(ValidationError):
                replace(self.lists, **wrong)


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class CeilingLiftTests(unittest.TestCase):
    """KTP-REPAIR, The Cost: the ceiling lifts only by acts recorded after the record."""

    def setUp(self):
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        self.dumps, self.digest = rfc8785.dumps, lambda body: _digest(body, "sha256")
        self.lift = dict(id="urn:test:gain", version=1, unit="ktp-standing-points", formula="resilience-gain-v1")
        self.before = SoftwareResilienceTotal(1, Decimal(9), Decimal("0.95"))
        self.now = SoftwareResilienceTotal(20, Decimal(99), Decimal("0.95"))
        self.install()

    def install(self, peer_share=0):
        verifier, self.state, self.operation, profile, _ = fixture(
            deployment=dict(profile_id="repair-test", version=1, peer_share=peer_share))
        profile["ceiling_lift"] = dict(id=self.lift["id"], version=1, digest=self.digest(self.lift))
        self.state["profile_digest"] = self.digest(profile)
        self.verifier = replace(verifier, profile_bytes=self.dumps(profile), ceiling_lift_profile_bytes=self.dumps(self.lift))
        self.entry, = self.state["breaches"]
        self.entry["resilience_since_record"] = dict(before=self.before.record(), now=self.now.record())

    def ceiling(self):
        result = self.verifier.evaluate(actual_operation=self.operation, evaluated_at=1000, clock_healthy=True)
        self.assertEqual(result.lifted_ceilings, ((self.entry["breach_anchor"], result.standing_ceiling),))
        return result.standing_ceiling

    def test_an_act_lifts_the_ceiling_by_what_it_adds_to_the_standing(self):
        # From 10 * log10(10) to 10 * log10(100).
        self.assertEqual(self.ceiling(), 70)
        self.install(peer_share=20)
        self.assertEqual(self.ceiling(), 68)

    def test_without_a_new_act_nothing_rises(self):
        self.entry["resilience_since_record"]["now"] = self.before.record()
        self.assertEqual(self.ceiling(), 60)

    def test_a_lift_is_never_rounded_up(self):
        self.entry["resilience_since_record"]["now"] = replace(self.now, score=Decimal(50)).record()
        lift = replace(self.now, score=Decimal(50)).resilience().contribution - 10
        self.assertLessEqual(self.ceiling(), 60 + lift)
        self.assertGreater(self.ceiling(), 60 + lift - Decimal("1e-11"))

    def test_a_ceiling_ends_at_100(self):
        self.entry["resilience_since_record"]["now"] = SoftwareResilienceTotal(
            10**9, Decimal(10**8), Decimal("0.95")).record()
        self.assertEqual(self.ceiling(), 100)

    def test_an_open_breach_has_nothing_to_lift(self):
        self.entry.update(record_facts=None, resilience_since_record=None)
        result = self.verifier.evaluate(actual_operation=self.operation, evaluated_at=1000, clock_healthy=True)
        self.assertEqual((result.standing_ceiling, result.lifted_ceilings), (60, ()))

    def test_totals_that_do_not_fit_are_refused(self):
        good = self.entry["resilience_since_record"]
        for wrong in (
            None, {}, dict(before=good["before"]), {**good, "more": 1},
            dict(before=good["now"], now=good["before"]),
            {**good, "now": replace(self.now, acts=99, score=Decimal(8)).record()},
            {**good, "before": replace(self.before, acts=21).record()},
            {**good, "now": replace(self.now, maximum_friction=Decimal("0.9")).record()},
        ):
            self.entry["resilience_since_record"] = wrong
            with self.subTest(wrong=wrong), self.assertRaises(ValidationError):
                self.ceiling()
        self.entry["resilience_since_record"] = good
        self.entry["record_facts"] = None
        with self.assertRaises(ValidationError):
            self.ceiling()
        del self.entry["resilience_since_record"]
        with self.assertRaises(ValidationError):
            self.ceiling()

    def test_the_formula_needs_no_adapter_and_takes_none(self):
        with self.assertRaises(ValidationError):
            replace(self.verifier, ceiling_lift_adapter=SimpleNamespace(project=lambda **_: 100))
        with self.assertRaises(ValidationError):
            replace(self.verifier, ceiling_lift_profile_bytes=None)
        self.lift["formula"] = "another formula"
        with self.assertRaises(ValidationError):
            self.install()

    def test_the_share_of_the_peers_has_to_be_known(self):
        _, _, _, profile, _ = fixture()
        profile["ceiling_lift"] = dict(id=self.lift["id"], version=1, digest=self.digest(self.lift))
        with self.assertRaises(ValidationError):
            replace(self.verifier, deployment_profile_bytes=self.dumps(dict(profile_id="repair-test", version=1)))


if __name__ == "__main__":
    unittest.main()
