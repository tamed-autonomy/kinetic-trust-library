"""A signed record must also be possible: its numbers have to follow from each other."""
from copy import deepcopy
from dataclasses import replace
from importlib.util import find_spec
import unittest

from kinetic_trust_library.errors import ValidationError

INSTALLED = all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography"))


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class RecordStateTests(unittest.TestCase):
    """The same rules for one record, with the evaluation profile installed."""

    def setUp(self):
        from tests.unit.core._v3_trajectory_history import History
        self.history = History(2)

    def refused(self, change, index=1):
        from kinetic_trust_library.v3 import _trajectory_reference as t
        from kinetic_trust_library.v3.trajectory import _check_state
        record = deepcopy(self.history.records[index])
        change(record)
        previous = self.history.records[index - 1] if index else None
        weights = {name: one["weight"] for name, one in self.history.profile["risk_factors"].items()}
        try:
            _check_state(record, previous, weights)
        except t.InvalidRecord as error:
            return str(error)
        return None

    @staticmethod
    def state(**values):
        return lambda record: record["current_state"].update(values)

    @staticmethod
    def action(**values):
        return lambda record: record["action"].update(values)

    def test_a_consistent_record_passes(self):
        for index in (0, 1):
            self.assertIsNone(self.refused(lambda record: None, index))

    def test_friction_is_the_risk_of_the_signed_snapshot(self):
        for friction in (0, 0.0999, 0.1001, 1):
            with self.subTest(friction=friction):
                self.assertIn("friction", self.refused(lambda record: record.update(friction=friction)))
        # A binary rounding by the writer is not a different number.
        self.assertIsNone(self.refused(lambda record: record.update(friction=0.1 + 1e-14)))

        def stressed(record):
            for name in record["oracle_attestation"]["risk_factors"]:
                record["oracle_attestation"]["risk_factors"][name] = 1.0
        self.assertIn("friction", self.refused(stressed))

    @staticmethod
    def stressed(factor, friction, **state):
        def change(record):
            snapshot = record["oracle_attestation"]["risk_factors"]
            snapshot.update(dict.fromkeys(snapshot, factor))
            record["friction"] = friction
            record["action"].update(action_risk=0)
            record["current_state"].update(dict(e_trust=0) | state)
        return change

    def test_a_binary_rounding_never_changes_the_friction_category(self):
        """KTP-IDENTITY 5: the intervals are exact, and a category sets the credit for an act."""
        for factor, friction in ((0.3, 0.30000000000000004), (0.4999999999999, 0.5), (0.8999999999999, 0.9), (0.7, 0.6999999999999)):
            with self.subTest(factor=factor):
                self.assertIn("category", self.refused(self.stressed(factor, friction)))
                self.assertIsNone(self.refused(self.stressed(factor, factor)))

    def test_every_factor_counts_with_its_declared_weight(self):
        for name, declared in self.history.profile["risk_factors"].items():
            def change(record, friction):
                record["oracle_attestation"]["risk_factors"][name] = 0.6
                record["friction"] = friction
                record["current_state"]["e_trust"] = 1
            right = 0.1 + 0.5 * declared["weight"]
            with self.subTest(factor=name):
                self.assertIsNone(self.refused(lambda record: change(record, right)))
                self.assertIn("friction", self.refused(lambda record: change(record, 0.2)))

    def test_effective_trust_stays_within_base_and_friction(self):
        self.assertIn("effective trust", self.refused(self.state(e_trust=18.0001)))
        # A binary rounding of friction adds nothing.
        self.assertIn("effective trust", self.refused(self.stressed(0.1, 0.09999999999999999, e_trust=18.000000000001)))
        self.assertIsNone(self.refused(self.stressed(0.1, 0.09999999999999999, e_trust=18)))
        # Another limit, such as an enclosing zone, may lower it.
        self.assertIsNone(self.refused(self.state(e_trust=17)))

    def test_the_tier_is_never_above_the_score(self):
        self.assertIn("tier", self.refused(self.state(tier="observer")))
        self.assertIsNone(self.refused(self.state(e_base=25, e_trust=22.5, tier="observer")))
        self.assertIn("tier", self.refused(self.state(e_base=25, e_trust=22.5, tier="analyst")))
        # A zone may hold an agent lower than its score.
        self.assertIsNone(self.refused(self.state(e_base=25, e_trust=22.5, tier="hibernation")))

    def test_admin_needs_the_last_generation_and_low_risk(self):
        def calm(record, factor, **state):
            snapshot = record["oracle_attestation"]["risk_factors"]
            snapshot.update(dict.fromkeys(snapshot, factor))
            record["friction"] = factor
            record["current_state"].update(state)
        admin = dict(e_base=95, e_trust=85.6, tier="admin", lineage="guarantor")
        self.assertIsNone(self.refused(lambda r: calm(r, 0.09, generation=7, **admin)))
        self.assertIn("tier", self.refused(lambda r: calm(r, 0.1, generation=7, **{**admin, "e_trust": 85.5})))
        self.assertIsNone(self.refused(lambda r: calm(r, 0.1, generation=7, **{**admin, "e_trust": 85.5, "tier": "operator"})))
        rounded = self.stressed(0.1, 0.09999999999999999, generation=7, **{**admin, "e_trust": 85.5})
        self.assertIn("tier", self.refused(rounded))

    def test_base_trust_stays_under_the_generation_ceiling(self):
        for generation, ceiling in enumerate((25, 35, 45, 55, 65, 75, 85)):
            with self.subTest(generation=generation):
                self.assertIsNone(self.refused(self.state(generation=generation, e_base=ceiling)))
                self.assertIn("generation", self.refused(self.state(generation=generation, e_base=ceiling + 0.5)))
        self.assertIsNone(self.refused(self.state(generation=7, e_base=100)))

    def test_a_success_never_exceeds_the_trust_it_was_done_with(self):
        self.assertIsNone(self.refused(self.action(action_risk=18)))
        self.assertIn("demand", self.refused(self.action(action_risk=18.01)))
        self.assertIsNone(self.refused(self.action(action_risk=90, result="denied")))

        def raised(record):
            # Standing gained by this act cannot pay for it.
            record["current_state"].update(e_base=25, e_trust=22.5)
            record["action"].update(action_risk=20)
        self.assertIn("demand", self.refused(raised))

    def test_a_success_never_exceeds_the_effective_trust_that_was_recorded(self):
        """Another limit may have lowered it. One of the two values applied when the act was done."""
        def held(before, after, risk, result="success"):
            def change(record):
                record["current_state"].update(e_trust=after)
                record["action"].update(action_risk=risk, result=result)
            self.history.records[0]["current_state"]["e_trust"] = before
            return self.refused(change)
        self.assertIn("demand", held(0, 0, 1))
        self.assertIsNone(held(0, 0, 0))
        self.assertIsNone(held(0, 0, 1, result="denied"))
        for before, after in ((5, 1), (1, 5)):
            with self.subTest(before=before, after=after):
                self.assertIsNone(held(before, after, 5))
                self.assertIn("demand", held(before, after, 5.1))

    def test_one_readiness_decision_covers_one_completed_act(self):
        """The decision is for one request, and a request is accepted once."""
        decision = dict(decision_version="ktp-readiness-decision-v1", evaluated_at=1)
        before = self.history.records[0]["action"]
        before["details"] = dict(readiness=decision)
        again = self.action(details=dict(readiness=dict(decision)))
        self.assertIn("readiness decision", self.refused(again))
        self.assertIsNone(self.refused(self.action(details=dict(readiness=dict(decision, evaluated_at=2)))))
        self.assertIsNone(self.refused(self.action(details=dict(readiness=dict(decision)), result="denied")))
        before["result"] = "denied"
        self.assertIsNone(self.refused(again))
        before.update(result="success", details={})
        self.assertIsNone(self.refused(self.action(details={})))

    def test_only_the_first_record_is_a_genesis_and_it_happened(self):
        self.assertIn("GENESIS", self.refused(self.action(action_type="GENESIS")))
        self.assertIn("GENESIS", self.refused(self.action(result="denied"), index=0))

    def test_one_record_id_names_one_record(self):
        self.assertIn("record ID", self.refused(lambda r: r.update(record_id=self.history.records[0]["record_id"])))


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class InstalledProfileTests(unittest.TestCase):
    def chain(self, *, install=True, **changes):
        from tests.unit.core._v3_trajectory_history import History
        from tests.unit.core.test_v3_tagged_trajectory_lifecycle import Chain
        history, chain = History(1), Chain()
        chain.context["trusted_profile_digest"] = chain.t.digest(history.profile, 2)
        chain.genesis["evaluation_profile_digest"] = chain.context["trusted_profile_digest"]
        chain.genesis["current_state"].update(changes)
        chain.state["context"] = dict(chain.context)
        chain.seal(chain.genesis)
        chain.select(chain.genesis)
        chain.verifier = replace(chain.verifier, expected_context_bytes=chain.t.canonical(chain.context))
        if install:
            chain.verifier = replace(chain.verifier, evaluation_profile_bytes=chain.t.canonical(history.profile))
        return chain

    def test_T06_signed_but_invalid_transition(self):
        """Official case T06: valid signatures and hashes, a state that is not allowed."""
        self.assertEqual(self.chain(tier="hibernation").verify().reason, "TRAJECTORY_VERIFIED")
        for change in (dict(tier="admin"), dict(tier="hibernation", e_base=100), dict(tier="hibernation", e_trust=20)):
            with self.subTest(**change):
                self.assertEqual(self.chain(**change).verify().reason, "TRAJECTORY_INVALID")

    def test_the_result_says_whether_the_state_was_checked(self):
        self.assertTrue(self.chain(tier="hibernation").verify().state_checked)
        unchecked = self.chain(install=False, tier="admin").verify()
        self.assertEqual((unchecked.reason, unchecked.state_checked), ("TRAJECTORY_VERIFIED", False))
        self.assertFalse(self.chain(tier="admin").verify().state_checked)

    def test_the_profile_must_be_the_one_that_records_name(self):
        chain = self.chain(tier="hibernation")
        from tests.unit.core._v3_trajectory_history import History
        profile = History(1).profile
        profile["version"] += 1
        for wrong in (chain.t.canonical(profile), b"{}", "text"):
            with self.subTest(kind=type(wrong)), self.assertRaises(ValidationError):
                replace(chain.verifier, evaluation_profile_bytes=wrong)

    def test_a_ring_inside_another_is_refused(self):
        """Its R also carries the enclosure's exposure, and a record does not show that."""
        from tests.unit.core._v3_trajectory_history import History
        chain = self.chain(tier="hibernation")
        profile = dict(History(1).profile, enclosure={})
        chain.context["trusted_profile_digest"] = chain.t.digest(profile, 2)
        with self.assertRaisesRegex(ValidationError, "enclos"):
            replace(chain.verifier, expected_context_bytes=chain.t.canonical(chain.context),
                    evaluation_profile_bytes=chain.t.canonical(profile))

    def test_the_profile_must_itself_be_a_valid_declaration(self):
        """The right digest does not make a declaration complete."""
        from tests.unit.core._v3_trajectory_history import History
        chain = self.chain(tier="hibernation")
        profile = History(1).profile
        profile["risk_factors"]["trust_trend"]["weight"] = 0.5
        chain.context["trusted_profile_digest"] = chain.t.digest(profile, 2)
        with self.assertRaises(ValidationError):
            replace(chain.verifier, expected_context_bytes=chain.t.canonical(chain.context),
                    evaluation_profile_bytes=chain.t.canonical(profile))


if __name__ == "__main__":
    unittest.main()
