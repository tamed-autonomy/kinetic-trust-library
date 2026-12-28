"""Whole histories: every link, step, sponsor and state (KTP-IDENTITY, Chain Verification)."""
from copy import deepcopy
from dataclasses import replace
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError
from tests.unit.core._v3_trajectory_history import NOW, History as history

INSTALLED = all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography"))
VERIFIED, INVALID = "TRAJECTORY_CHAIN_VERIFIED", "TRAJECTORY_CHAIN_INVALID"


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class WholeChainTests(unittest.TestCase):
    def assertRefused(self, chain, index, reason=INVALID, **options):
        result = chain.verify(**options)
        self.assertEqual((result.reason, result.failed_index), (reason, index))
        for name in ("scope", "head_bytes", "checkpoint_bytes", "transaction_count", "verification_rules", "canonical_records"):
            self.assertIsNone(getattr(result, name), name)
        return result

    def test_a_whole_history_is_verified_from_its_birth(self):
        from kinetic_trust_library.v3.trajectory import TRAJECTORY_STATE_RULES
        for level in (1, 2, 3):
            for length in (1, 2, 5):
                with self.subTest(level=level, length=length):
                    chain = history(length, level=level)
                    result = chain.verify()
                    self.assertEqual((result.reason, result.scope, result.failed_index), (VERIFIED, "full", None))
                    self.assertEqual(result.transaction_count, length - 1)
                    self.assertEqual(json.loads(result.head_bytes), chain.t.head_binding(chain.records[-1]))
                    self.assertEqual(len(result.canonical_records), length)
                    self.assertEqual(result.generation_started_at, chain.records[0]["timestamp"])
                    self.assertEqual(result.verification_rules, TRAJECTORY_STATE_RULES)
                    self.assertTrue(result.genesis_sponsorship.eligible)

    def test_the_result_lets_the_single_record_check_continue(self):
        """Its rules are what a third record needs about its predecessor."""
        chain = history(3)
        rules = chain.verify().verification_rules
        verifier = chain.verifier().verifier
        state = dict(checked_at=NOW, context=chain.expected, head=chain.t.head_binding(chain.records[2]),
                     predecessor=chain.records[1], predecessor_context=chain.expected, migration=None, predecessor_rules=rules)

        class One:
            def resolve(self, **kwargs):
                from kinetic_trust_library.v3.trajectory import AuthenticatedTrajectoryContext
                return AuthenticatedTrajectoryContext(chain.t.canonical(state), chain.t.canonical(chain.signing.keys), b"registry")
        from kinetic_trust_library.v3.trajectory import TRAJECTORY_RULES
        raw = chain.t.canonical(chain.records[2])
        plain = replace(verifier, adapter=One())
        stateful = replace(plain, evaluation_profile_bytes=chain.t.canonical(chain.profile))
        for one, wanted in ((plain, TRAJECTORY_RULES), (stateful, rules)):
            result = one.verify(raw, now=NOW, clock_healthy=True)
            self.assertEqual((result.reason, result.verification_rules), ("TRAJECTORY_VERIFIED", wanted))
        # A check without the profile says nothing about the numbers in earlier records.
        state["predecessor_rules"] = TRAJECTORY_RULES
        self.assertEqual(plain.verify(raw, now=NOW, clock_healthy=True).reason, "TRAJECTORY_VERIFIED")
        self.assertEqual(stateful.verify(raw, now=NOW, clock_healthy=True).reason, "TRAJECTORY_HISTORY_REQUIRED")

    def test_a_second_record_does_not_hide_an_impossible_birth(self):
        chain = history(2)
        for one in chain.records:
            one["current_state"]["e_base"] = 100
        chain.records[1]["current_state"]["e_base"] = 20
        chain.sign()
        self.assertEqual(chain.verify().failed_index, 0)
        verifier = chain.verifier().verifier
        from kinetic_trust_library.v3.trajectory import AuthenticatedGenesisSponsorship, AuthenticatedTrajectoryContext

        class One:
            state = dict(checked_at=NOW, context=chain.expected, head=chain.t.head_binding(chain.records[1]),
                         predecessor=chain.records[0], predecessor_context=chain.expected, migration=None)

            def resolve(self, **kwargs):
                return AuthenticatedTrajectoryContext(
                    chain.t.canonical(self.state), chain.t.canonical(chain.signing.keys), b"registry", AuthenticatedGenesisSponsorship(
                        chain.records[0]["record_hash"], chain.bond, chain.bond_context, sponsor_ial=3, sponsor_commitments=()))
        verifier = replace(verifier, adapter=One(), evaluation_profile_bytes=chain.t.canonical(chain.profile))
        raw = chain.t.canonical(chain.records[1])
        self.assertEqual(verifier.verify(raw, now=NOW, clock_healthy=True).reason, "TRAJECTORY_INVALID")
        # Under another profile the numbers of the birth cannot be compared here. The whole chain can show them.
        from kinetic_trust_library.v3.trajectory import TRAJECTORY_RULES, TRAJECTORY_STATE_RULES
        older = history(2, level=2)
        first = dict(older.context, trusted_profile_digest="sha256:" + "0" * 64)
        older.contexts = [dict(from_sequence=0, trusted_level=2, trusted_profile_digest=first["trusted_profile_digest"]),
                          dict(from_sequence=1, trusted_level=2, trusted_profile_digest=older.context["trusted_profile_digest"])]
        older.sign()
        chain = older
        verifier = replace(chain.verifier().verifier, adapter=One(), evaluation_profile_bytes=chain.t.canonical(chain.profile))
        One.state = dict(checked_at=NOW, context=chain.expected, head=chain.t.head_binding(chain.records[1]), predecessor=chain.records[0],
                         predecessor_context=dict(chain.expected, trusted_profile_digest=first["trusted_profile_digest"]), migration=None)
        raw = chain.t.canonical(chain.records[1])
        self.assertEqual(verifier.verify(raw, now=NOW, clock_healthy=True).reason, "TRAJECTORY_HISTORY_REQUIRED")
        One.state["predecessor_rules"] = TRAJECTORY_RULES
        self.assertEqual(verifier.verify(raw, now=NOW, clock_healthy=True).reason, "TRAJECTORY_HISTORY_REQUIRED")
        One.state["predecessor_rules"] = TRAJECTORY_STATE_RULES
        self.assertEqual(verifier.verify(raw, now=NOW, clock_healthy=True).reason, "TRAJECTORY_VERIFIED")

    def test_a_readiness_decision_is_used_for_one_completed_act(self):
        decision = dict(details=dict(readiness=dict(evaluated_at=1)))
        chain = history(5)
        chain.edit(1, lambda r: r["action"].update(decision)).edit(4, lambda r: r["action"].update(decision))
        self.assertEqual(chain.verify().failed_index, 4)
        chain.edit(4, lambda r: r["action"].update(result="denied"))
        self.assertEqual(chain.verify().reason, VERIFIED)

    def test_the_agents_key_still_held_when_the_oracle_signed(self):
        """A timestamp inside a record does not show that its key was authorized then."""
        from kinetic_trust_library.v3.trajectory import _seconds
        for seconds, reason in ((61, VERIFIED), (60, INVALID)):
            chain = history(2)
            record = chain.records[1]
            chain.signing.keys["agent"]["not_after"] = int(_seconds(record["timestamp"])) + seconds
            record["oracle_attestation"]["attestation_time"] = "2026-09-06T12:01:01Z"
            chain.signing.seal(record)
            with self.subTest(seconds=seconds):
                self.assertEqual(chain.verify().reason, reason)

    def test_the_agent_is_not_its_own_oracle(self):
        chain = history(2)
        chain.signing.keys["oracle"]["subject"] = chain.context["expected_agent"]
        for record in chain.records:
            record["oracle_attestation"]["oracle_id"] = chain.context["expected_agent"]
        chain.sign()
        self.assertEqual(chain.verify().failed_index, 0)

    def test_a_broken_link_anywhere_is_found(self):
        """The third record on used to need only the resolver's word."""
        changes = {
            "previous hash": lambda r: r.update(previous_hash="sha256:" + "0" * 64),
            "previous state": lambda r: r["previous_state"].update(e_trust=17),
            "sequence": lambda r: r.update(sequence=r["sequence"] + 1),
            "time": lambda r: r.update(timestamp="2026-09-06T12:00:00Z"),
        }
        for index in (1, 2, 3):
            for name, change in changes.items():
                with self.subTest(index=index, change=name):
                    chain = history(4)
                    # Signed correctly, and linked correctly from here on.
                    change(chain.records[index])
                    chain.records[index]["oracle_attestation"]["attestation_time"] = chain.records[index]["timestamp"]
                    chain.signing.seal(chain.records[index])
                    self.assertRefused(chain, index)

    def test_missing_reordered_and_repeated_records_are_found(self):
        chain = history(4)
        first, second, third, last = chain.records
        for records, index in (((first, third, last), 1), ((first, third, second, last), 1), ((first, first, second, third, last), 1),
                               ((first, second, third), None)):
            with self.subTest(records=[r["sequence"] for r in records]):
                self.assertRefused(chain, index, records=records)

    def test_an_altered_or_wrongly_signed_record_is_found(self):
        for index in range(3):
            chain = history(3)
            chain.records[index]["action"]["details"]["classification"] = "changed"
            with self.subTest(index=index):
                self.assertRefused(chain, index)
        chain = history(3)
        chain.signing.keys["oracle"]["revoked"] = True
        self.assertRefused(chain, 0)

    def test_the_head_comes_from_outside(self):
        chain = history(3)
        chain.state["head"] = chain.t.head_binding(chain.records[1])
        self.assertRefused(chain, None)
        chain.state["head"] = None
        self.assertRefused(chain, None)

    def test_an_impossible_state_anywhere_is_refused(self):
        """Official case T06 for a whole history."""
        for index in (0, 2):
            with self.subTest(index=index):
                self.assertRefused(history(4).edit(index, lambda r: r["current_state"].update(tier="admin")), index)
        chain = history(4)
        chain.edit(2, lambda r: r.update(record_id=chain.records[0]["record_id"]))
        self.assertRefused(chain, 2)

    def test_the_first_record_needs_its_sponsor(self):
        chain = history(3)
        chain.sponsored = False
        self.assertRefused(chain, 0, "TRAJECTORY_CHAIN_SPONSORSHIP_REQUIRED")

    def test_a_birth_above_generation_zero_needs_a_migration(self):
        chain = history(3)
        for record in chain.records:
            record["current_state"].update(generation=1)
        chain.sign()
        self.assertRefused(chain, 0)

    def test_an_oversized_record_is_refused(self):
        def padded(size):
            return history(2).edit(1, lambda r: r["action"]["details"].update(classification="x" * size))
        self.assertEqual(padded(20000).verify().reason, VERIFIED)
        self.assertRefused(padded(60000), 1)

    def test_a_failed_bond_check_is_not_hidden(self):
        chain = history(2)
        verifier = chain.verifier()

        class Broken:
            def resolve(self, **kwargs):
                raise ValidationError("bond registry returned nonsense")
        policy = replace(verifier.verifier.sponsorship_repair_verifier, context_source=Broken())
        verifier = replace(verifier, verifier=replace(verifier.verifier, sponsorship_repair_verifier=policy))
        with self.assertRaisesRegex(ValidationError, "nonsense"):
            verifier.verify(tuple(map(chain.t.canonical, chain.records)), now=NOW, clock_healthy=True)

    def test_only_successes_after_the_first_record_count(self):
        chain = history(5).edit(2, lambda r: r["action"].update(result="denied"))
        self.assertEqual(chain.verify().transaction_count, 3)

    def test_declared_limits_are_applied_to_every_pair(self):
        limits = dict(id="urn:test:continuity", version=1, formula="adjacent-record-continuity-v1",
                      maximum_transaction_rate=10, minimum_traversal_seconds=[dict({"from": "a", "to": "b"}, seconds=10)])
        chain = history(4)
        self.assertFalse(chain.verify().continuity_checked)
        chain.limits = limits
        self.assertTrue(chain.verify().continuity_checked)
        self.assertRefused(chain.edit(3, lambda r: r.update(velocity=11)), 3)
        moved = history(4)
        moved.limits = limits
        self.assertRefused(moved.edit(2, lambda r: r["current_state"].update(location="elsewhere")), 2)

    def test_unusable_time_or_state_gives_no_verdict(self):
        chain = history(2)
        unavailable = "TRAJECTORY_CHAIN_UNAVAILABLE"
        self.assertRefused(chain, None, unavailable, healthy=False)
        chain.available = False
        self.assertRefused(chain, None, unavailable)
        chain.available = True
        for change in (dict(checked_at=NOW - 1), dict(context={}), dict(extra=1)):
            chain.state = change
            with self.subTest(change=change):
                self.assertRefused(chain, None, unavailable)

    def test_arguments_and_installation_are_checked(self):
        from kinetic_trust_library.v3.trajectory_chain import InstalledTrajectoryChainVerifier, TrajectoryChainResult
        chain = history(1)
        verifier = chain.verifier()
        raw = chain.t.canonical(chain.records[0])
        for records, now in (([raw], 1), ((), 1), ((raw, "x"), 1), ((raw,), True)):
            with self.assertRaises(ValidationError):
                verifier.verify(records, now=now, clock_healthy=True)
        for wrong in ((object(), chain), (verifier.verifier, object())):
            with self.assertRaises(ValidationError):
                InstalledTrajectoryChainVerifier(*wrong)

        class Wrong:
            def resolve_history(self, **kwargs):
                return b"state"
        with self.assertRaisesRegex(ValidationError, "history source"):
            replace(verifier, source=Wrong()).verify((raw,), now=NOW, clock_healthy=True)
        with self.assertRaises(TypeError):
            TrajectoryChainResult()


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class ProfileHistoryTests(unittest.TestCase):
    """The deployment may have changed its profile while the agent lived."""

    def changed(self):
        chain = history(4)
        newer = deepcopy(chain.profile)
        newer["risk_factors"]["trust_trend"]["weight"], newer["risk_factors"]["update_resistance"]["weight"] = 0.12, 0.18
        digest = chain.t.digest(newer, 2)
        chain.contexts.append(dict(from_sequence=2, trusted_level=2, trusted_profile_digest=digest))
        chain.profiles.append(newer)
        chain.context["trusted_profile_digest"] = digest
        chain.sign()
        return chain

    def test_each_record_is_held_to_the_profile_of_its_time(self):
        chain = self.changed()
        self.assertEqual(chain.verify().reason, VERIFIED)

        def stressed(trend_weight):
            def change(record):
                record["oracle_attestation"]["risk_factors"]["trust_trend"] = 0.6
                record["friction"] = 0.1 + 0.5 * trend_weight
                record["current_state"]["e_trust"] = 10
            return change
        for index, right, wrong in ((1, 0.18, 0.12), (3, 0.12, 0.18)):
            with self.subTest(index=index):
                self.assertEqual(self.changed().edit(index, stressed(right)).verify().reason, VERIFIED)
                self.assertEqual(self.changed().edit(index, stressed(wrong)).verify().failed_index, index)

    def test_a_record_made_under_the_wrong_profile_is_refused(self):
        chain = self.changed()
        chain.contexts[1]["from_sequence"] = 3
        self.assertEqual((chain.verify().reason, chain.verify().failed_index), (INVALID, 2))

    def test_every_profile_must_be_there(self):
        chain = self.changed()
        chain.profiles.pop(0)
        self.assertEqual(chain.verify().reason, INVALID)

    def test_the_list_of_contexts_is_complete_and_ends_with_the_current_one(self):
        first, last = self.changed().contexts
        for contexts in ([], [last], [first], [last, first], [first, first, last], [first, dict(last, from_sequence=True)], [dict(first, from_sequence=False), last],
                         [first, dict(last, extra=1)], [first, last, dict(first, from_sequence=9)], {}, [None]):
            chain = self.changed()
            chain.state["contexts"] = contexts
            with self.subTest(contexts=contexts):
                self.assertEqual(chain.verify().reason, INVALID)


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class GenerationHistoryTests(unittest.TestCase):
    def test_every_step_is_checked_against_the_start_that_the_chain_shows(self):
        chain = history(6).step(2, 1, days=90).step(4, 2, days=90)
        result = chain.verify()
        self.assertEqual((result.reason, result.generation_started_at), (VERIFIED, chain.records[4]["timestamp"]))
        for index, evidence, change in ((2, 0, dict(critical_violations=1)), (4, 1, dict(resilience_score=0)),
                                        (4, 1, dict(started_at=chain.records[0]["timestamp"])),
                                        (2, 0, dict(started_at="2026-09-05T12:00:00Z")), (2, 0, dict(generation=5))):
            with self.subTest(index=index, change=change):
                wrong = history(6).step(2, 1, days=90).step(4, 2, days=90)
                wrong.advancements[evidence].update(change)
                self.assertEqual((wrong.verify().reason, wrong.verify().failed_index), (INVALID, index))

    def test_a_step_that_came_too_early_is_refused(self):
        self.assertEqual(history(4).step(2, 1, days=89).verify().failed_index, 2)
        self.assertEqual(history(6).step(2, 1, days=90).step(4, 2, days=89).verify().failed_index, 4)

    def test_missing_or_doubled_evidence_is_refused(self):
        chain = history(4).step(2, 1, days=90)
        chain.advancements.append(dict(chain.advancements[0]))
        self.assertEqual(chain.verify().reason, INVALID)
        chain.advancements.clear()
        self.assertEqual(chain.verify().failed_index, 2)
        chain.state["advancements"] = None
        self.assertEqual(chain.verify().reason, INVALID)

    def test_a_migrated_start_dates_its_generation_only_by_evidence(self):
        chain = history(3).migrate(generation=3, lineage="independent", e_base=20)
        result = chain.verify()
        self.assertEqual((result.reason, result.generation_started_at, result.genesis_sponsorship), (VERIFIED, None, None))
        chain.step(2, 4, days=180)
        chain.advancements[0]["started_at"] = "2026-01-01T00:00:00Z"
        self.assertEqual(chain.verify().reason, VERIFIED)
        # The first later record must not predate the activation.
        chain.migration["activated_at"] = "2026-09-06T12:00:01.5Z"
        self.assertEqual((chain.verify().reason, chain.verify().failed_index), (INVALID, 1))
        chain.migration["activated_at"] = "2026-09-06T12:00:01Z"
        chain.migration["approved_state"]["e_base"] = 19
        self.assertEqual((chain.verify().reason, chain.verify().failed_index), (INVALID, 0))
        chain.migration = None
        self.assertEqual(chain.verify().reason, INVALID)


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class ContinuedChainTests(unittest.TestCase):
    """A long history need not be read again: an earlier result is a checkpoint."""

    def continued(self, kept=3, length=6):
        chain = history(length)
        everything = chain.records
        chain.records = everything[:kept]
        first = chain.verify()
        self.assertEqual(first.reason, VERIFIED)
        chain.records = everything
        chain.checkpoint = json.loads(first.checkpoint_bytes)
        chain.sponsored = False
        return chain

    def test_the_rest_is_checked_from_the_last_verified_record(self):
        chain = self.continued()
        result = chain.verify(records=chain.records[2:])
        self.assertEqual((result.reason, result.scope), ("TRAJECTORY_CHAIN_CONTINUED", "continued"))
        self.assertEqual((result.transaction_count, result.generation_started_at), (5, chain.records[0]["timestamp"]))
        whole = history(6).verify()
        self.assertEqual(result.checkpoint_bytes, whole.checkpoint_bytes)

    def test_the_first_record_given_is_the_checkpoint(self):
        chain = self.continued()
        for start in (0, 1, 3):
            with self.subTest(start=start):
                self.assertEqual(chain.verify(records=chain.records[start:]).failed_index, 0)

    def test_a_migrated_first_record_is_no_checkpoint(self):
        """Its successor must not predate the activation, which only the migration evidence shows."""
        chain = history(3).migrate()
        everything, chain.records = chain.records, chain.records[:1]
        chain.checkpoint = json.loads(chain.verify().checkpoint_bytes)
        chain.records, chain.migration = everything, None
        self.assertEqual(chain.verify().reason, "TRAJECTORY_CHAIN_HISTORY_REQUIRED")

    def test_evidence_about_a_birth_does_not_belong_to_a_continued_check(self):
        chain = self.continued()
        chain.sponsored = True
        self.assertEqual(chain.verify(records=chain.records[2:]).failed_index, 0)
        chain = self.continued()
        chain.migration = dict(token="x")
        self.assertEqual(chain.verify(records=chain.records[2:]).failed_index, 0)

    def test_a_fault_after_the_checkpoint_is_found(self):
        chain = self.continued()
        chain.edit(4, lambda r: r["current_state"].update(tier="admin"))
        self.assertEqual(chain.verify(records=chain.records[2:]).failed_index, 2)

    def test_a_generation_begun_before_the_checkpoint_keeps_its_date(self):
        chain = self.continued()
        chain.step(4, 1, days=90)
        self.assertEqual(chain.verify(records=chain.records[2:]).generation_started_at, chain.records[4]["timestamp"])
        chain.checkpoint["generation_started_at"] = "2026-09-06T12:00:01Z"
        self.assertEqual(chain.verify(records=chain.records[2:]).failed_index, 2)

    def test_the_decision_of_the_checkpoints_record_is_used_up(self):
        chain = self.continued()
        decision = dict(details=dict(readiness=dict(evaluated_at=1)))
        chain.records[2]["action"].update(decision)
        chain.records[3]["action"].update(decision)
        chain.sign(2)
        chain.checkpoint["head"] = chain.t.head_binding(chain.records[2])
        self.assertEqual(chain.verify(records=chain.records[2:]).failed_index, 1)

    def test_a_checkpoint_from_other_rules_or_no_checkpoint_needs_the_history(self):
        from kinetic_trust_library.v3.trajectory import TRAJECTORY_RULES
        chain = self.continued()
        # The rules of the single-record check say nothing about states or counts.
        for rules in (TRAJECTORY_RULES, "older", None):
            chain.checkpoint["rules"] = rules
            with self.subTest(rules=rules):
                self.assertEqual(chain.verify(records=chain.records[2:]).reason, "TRAJECTORY_CHAIN_HISTORY_REQUIRED")
        chain.checkpoint = None
        self.assertEqual(chain.verify(records=chain.records[2:]).reason, "TRAJECTORY_CHAIN_HISTORY_REQUIRED")

    def test_a_checkpoint_is_closed_and_plausible(self):
        for change in (dict(extra=1), dict(transaction_count=3), dict(transaction_count=True), dict(transaction_count=-1),
                       dict(generation_started_at=1), dict(generation_started_at="2026-09-06T12:00:03Z"), dict(head=None)):
            chain = self.continued()
            chain.checkpoint.update(change)
            with self.subTest(change=change):
                self.assertEqual((chain.verify(records=chain.records[2:]).reason), INVALID)
        chain = self.continued()
        chain.state["checkpoint"] = "text"
        self.assertEqual(chain.verify(records=chain.records[2:]).reason, INVALID)


if __name__ == "__main__":
    unittest.main()
