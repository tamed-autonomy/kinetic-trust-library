"""When a history may begin and when an agent may move up a generation (KTP-IDENTITY 8.6, A.1)."""
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from importlib.util import find_spec

from kinetic_trust_library.errors import ValidationError

INSTALLED = all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography"))
MINIMUM_DAYS = {0: 90, 1: 90, 2: 365, 3: 180, 4: 180, 5: 180, 6: 2555}
FLOORS = [1, 2, 3, 4, 5, 6, 7]


def lineage(generation):
    return "sponsored" if generation < 3 else "independent" if generation < 7 else "guarantor"


def moment(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def text(value):
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def install_floors(chain, profile):
    """Install the floors and name them in the deployment's approved context."""
    from kinetic_trust_library.v3.demand_supplier import _digest
    chain.context["advancement_profile_digest"] = _digest(profile, "sha256")
    chain.state["context"] = deepcopy(chain.context)
    chain.verifier = replace(chain.verifier, expected_context_bytes=chain.t.canonical(chain.context),
                             advancement_profile_bytes=chain.t.canonical(profile))


def later(chain, elapsed):
    """Move the second record this long after the first."""
    at = text(moment(chain.genesis["timestamp"]) + elapsed)
    chain.next["timestamp"] = chain.next["oracle_attestation"]["attestation_time"] = at


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class AdvancementTests(unittest.TestCase):
    PROFILE = dict(id="urn:test:advancement", version=1, formula="generation-advancement-v1", minimum_resilience=FLOORS)

    def chain(self, leaving, *, elapsed=None, profile=PROFILE, to=None, since_previous=None, **evidence):
        """A later pair of records in which the agent moves up from this generation."""
        from tests.unit.core.test_v3_tagged_trajectory_lifecycle import Chain
        chain = Chain()
        after = leaving + 1 if to is None else to
        before = dict(chain.genesis["current_state"], generation=leaving, lineage=lineage(leaving))
        # Not the first record: sequence 1 follows sequence 0 somewhere before it.
        chain.genesis.update(sequence=1, previous_hash=chain.genesis["record_hash"], previous_state=deepcopy(before),
                             current_state=deepcopy(before), action=dict(chain.genesis["action"], action_type="READ"))
        chain.seal(chain.genesis)
        chain.next.update(sequence=2, previous_state=deepcopy(before),
                          current_state=dict(before, generation=after, lineage=lineage(after)))
        if since_previous is not None:
            later(chain, since_previous)
        chain.continue_chain()
        from kinetic_trust_library.v3.trajectory import TRAJECTORY_RULES
        chain.state["predecessor_rules"] = TRAJECTORY_RULES
        elapsed = timedelta(days=MINIMUM_DAYS.get(leaving, 0)) if elapsed is None else elapsed
        chain.state["advancement"] = {
            **dict(generation=leaving, started_at=text(moment(chain.next["timestamp"]) - elapsed), as_of=chain.next["timestamp"],
                   resilience_score=FLOORS[min(leaving, 6)], critical_violations=0), **evidence}
        if profile is not None:
            install_floors(chain, profile)
        return chain

    def check(self, reason, leaving, **options):
        chain = self.chain(leaving, **options)
        self.assertEqual(chain.verify(chain.next).reason, reason, (leaving, options))

    def test_each_step_has_its_minimum_time(self):
        for generation, days in MINIMUM_DAYS.items():
            with self.subTest(generation=generation):
                self.check("TRAJECTORY_VERIFIED", generation)
                self.check("TRAJECTORY_INVALID", generation, elapsed=timedelta(days=days) - timedelta(seconds=1))
                self.check("TRAJECTORY_INVALID", generation, elapsed=timedelta(seconds=20))

    def test_resilience_floor_and_survival_must_hold(self):
        self.check("TRAJECTORY_INVALID", 3, resilience_score=3.99)
        self.check("TRAJECTORY_VERIFIED", 3, resilience_score=4.01)
        self.check("TRAJECTORY_INVALID", 3, critical_violations=1)
        # A deployment without attestable friction declares zero.
        self.check("TRAJECTORY_VERIFIED", 3, resilience_score=0, profile=dict(self.PROFILE, minimum_resilience=[0] * 7))

    def test_unproven_or_mismatched_evidence_never_advances(self):
        for change in (dict(generation=2), dict(critical_violations=None), dict(critical_violations=False),
                       dict(resilience_score=None), dict(started_at=None), dict(extra=1), dict(as_of=None),
                       # A score earned later says nothing about the step.
                       dict(as_of="2026-12-01T00:00:00Z")):
            with self.subTest(**change):
                self.check("TRAJECTORY_INVALID", 3, **change)
        chain = self.chain(3)
        for missing in ("null", "absent"):
            if missing == "null":
                chain.state["advancement"] = None
            else:
                del chain.state["advancement"]
            self.assertEqual(chain.verify(chain.next).reason, "TRAJECTORY_INVALID")
        self.check("TRAJECTORY_INVALID", 3, profile=None)

    def test_a_boolean_is_not_a_generation(self):
        self.check("TRAJECTORY_INVALID", 0, generation=False)
        self.check("TRAJECTORY_INVALID", 1, generation=True)

    def test_a_text_is_not_a_number(self):
        for text in ("1", "1e3", "\uff11", None, True):
            with self.subTest(text=text):
                self.check("TRAJECTORY_INVALID", 3, resilience_score=text)
        chain = self.chain(3)
        floors = dict(self.PROFILE, minimum_resilience=["0"] * 7)
        chain.context["advancement_profile_digest"] = chain.t.digest(floors, 2)
        with self.assertRaises(ValidationError):
            replace(chain.verifier, expected_context_bytes=chain.t.canonical(chain.context),
                    advancement_profile_bytes=chain.t.canonical(floors))

    def test_full_evidence_never_permits_a_skip_or_a_return(self):
        self.check("TRAJECTORY_VERIFIED", 3, to=4)
        self.check("TRAJECTORY_INVALID", 3, to=5)
        self.check("TRAJECTORY_INVALID", 3, to=2)

    def test_a_generation_began_no_later_than_a_record_made_in_it(self):
        hundred = timedelta(days=100)
        self.check("TRAJECTORY_VERIFIED", 1, since_previous=hundred, elapsed=hundred)
        self.check("TRAJECTORY_INVALID", 1, since_previous=hundred, elapsed=hundred - timedelta(seconds=1))

    def test_a_generation_begins_with_the_record_that_stepped_into_it(self):
        """The predecessor's own signed step dates its generation, whatever the evidence says."""
        from kinetic_trust_library.v3.trajectory import TRAJECTORY_RULES
        minimum = timedelta(days=90)
        for since_step, claimed, reason in ((timedelta(days=1), minimum, "TRAJECTORY_INVALID"), (minimum, minimum, "TRAJECTORY_VERIFIED"),
                (minimum, minimum + timedelta(days=9), "TRAJECTORY_INVALID"), (minimum + timedelta(days=9), minimum, "TRAJECTORY_INVALID")):
            with self.subTest(since_step=since_step, claimed=claimed):
                chain = self.chain(1, since_previous=since_step, elapsed=claimed)
                chain.genesis["previous_state"].update(generation=0)
                chain.seal(chain.genesis)
                chain.continue_chain()
                chain.state["predecessor_rules"] = TRAJECTORY_RULES
                self.assertEqual(chain.verify(chain.next).reason, reason)

    def test_floors_must_be_the_ones_the_deployment_approved(self):
        from kinetic_trust_library.v3.demand_supplier import _digest
        chain = self.chain(3)
        for floors in (chain.t.canonical(dict(self.PROFILE, minimum_resilience=[0] * 7)), None):
            with self.subTest(floors=floors), self.assertRaisesRegex(ValidationError, "advancement"):
                replace(chain.verifier, advancement_profile_bytes=floors)
        unnamed = {name: value for name, value in chain.context.items() if name != "advancement_profile_digest"}
        with self.assertRaisesRegex(ValidationError, "advancement"):
            replace(chain.verifier, expected_context_bytes=chain.t.canonical(unnamed))
        self.assertEqual(chain.context["advancement_profile_digest"], _digest(self.PROFILE, "sha256"))

    def test_a_later_predecessor_must_have_been_checked_under_these_rules(self):
        """Only the first two records show their own birth and steps."""
        from kinetic_trust_library.v3.trajectory import TRAJECTORY_RULES
        for step in (3, 4):
            chain = self.chain(3, to=step)
            self.assertEqual(chain.verify(chain.next).reason, "TRAJECTORY_VERIFIED")
            for rules in ("an older rule set", None, True):
                chain.state["predecessor_rules"] = rules
                with self.subTest(step=step, rules=rules):
                    self.assertEqual(chain.verify(chain.next).reason, "TRAJECTORY_HISTORY_REQUIRED")
            del chain.state["predecessor_rules"]
            result = chain.verify(chain.next)
            self.assertEqual((result.reason, result.verification_rules), ("TRAJECTORY_HISTORY_REQUIRED", None))
        from tests.unit.core.test_v3_tagged_trajectory_lifecycle import Chain
        first = Chain()
        self.assertEqual(first.verify().verification_rules, TRAJECTORY_RULES)
        first.continue_chain()
        self.assertEqual(first.verify(first.next).verification_rules, TRAJECTORY_RULES)

    def test_a_step_without_a_published_minimum_is_refused(self):
        self.check("TRAJECTORY_INVALID", 7, elapsed=timedelta(days=9000))

    def test_staying_in_a_generation_needs_no_evidence(self):
        chain = self.chain(3, to=3, profile=None)
        del chain.state["advancement"]
        self.assertEqual(chain.verify(chain.next).reason, "TRAJECTORY_VERIFIED")

    def test_the_first_generation_begins_with_the_first_record(self):
        from tests.unit.core.test_v3_tagged_trajectory_lifecycle import Chain
        second = timedelta(seconds=1)
        for migrated, early, reason in ((False, 0 * second, "TRAJECTORY_VERIFIED"), (False, second, "TRAJECTORY_INVALID"),
                                        (False, -second, "TRAJECTORY_INVALID"), (True, second, "TRAJECTORY_VERIFIED"),
                                        (True, -second, "TRAJECTORY_INVALID")):
            chain = Chain()
            if migrated:
                chain.migrate(chain.checkpoint())
            born = moment(chain.genesis["timestamp"])
            later(chain, timedelta(days=91))
            chain.next["current_state"]["generation"] = 1
            chain.continue_chain()
            chain.state["advancement"] = dict(generation=0, started_at=text(born - early), as_of=chain.next["timestamp"],
                                              resilience_score=1, critical_violations=0)
            install_floors(chain, self.PROFILE)
            with self.subTest(migrated=migrated, early=early):
                self.assertEqual(chain.verify(chain.next).reason, reason)

    def test_profile_is_closed(self):
        for change in (dict(minimum_resilience=FLOORS[:6]), dict(minimum_resilience=[-1] * 7), dict(minimum_resilience=[True] * 7),
                       dict(formula="other"), dict(version=0), dict(id=""), dict(extra=1)):
            with self.subTest(**change), self.assertRaises(ValidationError):
                self.chain(3, profile={**self.PROFILE, **change})


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class FirstRecordTests(unittest.TestCase):
    def verify(self, *, action=None, migrated=False, sponsored=True, continued=False, next_lineage=None, **state):
        from kinetic_trust_library.v3.trajectory import InstalledTrajectoryVerifier
        from tests.unit.core.test_v3_tagged_trajectory_lifecycle import Chain
        chain = Chain()
        chain.genesis["current_state"].update(state)
        if action is not None:
            chain.genesis["action"]["action_type"] = action
        if not sponsored:
            chain.bond = None
            del chain.context["sponsorship_repair_profile_digest"]
            chain.state["context"] = dict(chain.context)
            chain.verifier = InstalledTrajectoryVerifier(chain.t.canonical(chain.context), chain)
        chain.seal(chain.genesis)
        chain.select(chain.genesis)
        if migrated:
            chain.migrate(chain.checkpoint())
        if continued:
            chain.next.update(previous_state=deepcopy(chain.genesis["current_state"]),
                              current_state=deepcopy(chain.genesis["current_state"]))
            if next_lineage is not None:
                chain.next["current_state"]["lineage"] = next_lineage
            chain.continue_chain()
            return chain.verify(chain.next).reason
        return chain.verify().reason

    def test_first_record_declares_genesis(self):
        self.assertEqual(self.verify(), "TRAJECTORY_VERIFIED")
        for migrated in (False, True):
            for continued in (False, True):
                with self.subTest(migrated=migrated, continued=continued):
                    self.assertEqual(self.verify(migrated=migrated, continued=continued), "TRAJECTORY_VERIFIED")
                    self.assertEqual(self.verify(action="WRITE", migrated=migrated, continued=continued), "TRAJECTORY_INVALID")

    def test_only_an_approved_migration_may_start_above_generation_zero(self):
        self.assertEqual(self.verify(generation=7, lineage="guarantor"), "TRAJECTORY_INVALID")
        self.assertEqual(self.verify(generation=1), "TRAJECTORY_INVALID")
        self.assertEqual(self.verify(generation=1, continued=True), "TRAJECTORY_INVALID")
        # The successor carries a right stage itself, so only the first record is at fault.
        for generation, migrated, right, wrong in ((0, False, "sponsored", "guarantor"), (7, True, "guarantor", "sponsored")):
            for continued in (False, True):
                facts = dict(generation=generation, migrated=migrated, continued=continued, next_lineage=right)
                with self.subTest(**facts):
                    self.assertEqual(self.verify(lineage=right, **facts), "TRAJECTORY_VERIFIED")
                    self.assertEqual(self.verify(lineage=wrong, **facts), "TRAJECTORY_INVALID")
        for continued in (False, True):
            self.assertEqual(self.verify(generation=7, lineage="guarantor", migrated=True, continued=continued), "TRAJECTORY_VERIFIED")

    def test_an_ordinary_first_record_needs_an_installed_sponsorship_check(self):
        self.assertEqual(self.verify(sponsored=False), "TRAJECTORY_SPONSORSHIP_REQUIRED")
        self.assertEqual(self.verify(sponsored=False, migrated=True), "TRAJECTORY_VERIFIED")


if __name__ == "__main__":
    unittest.main()
