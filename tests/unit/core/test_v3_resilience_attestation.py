"""Attestations of resilience, tied to their agent, record and Oracle (KTP-IDENTITY 5, Proof of Resilience)."""
from dataclasses import replace
from decimal import Decimal
from fractions import Fraction
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.wire_precision import wire_floor
from tests.unit.core._v3_trajectory_history import NOW, History

INSTALLED = all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography"))
VERIFIED, INVALID = "RESILIENCE_HISTORY_VERIFIED", "RESILIENCE_HISTORY_INVALID"
AGENT = "agent:sponsored:sponsor-1:worker:a1b2c3d4"
PURPOSE = "ktp-resilience-attestation-v1"


def under(friction, *, risk=2, result="success"):
    """Edit a record so that its act happened under this friction."""
    def change(record):
        factors = record["oracle_attestation"]["risk_factors"]
        factors.update(dict.fromkeys(factors, friction))
        record["friction"] = friction
        record["current_state"]["e_trust"] = float(wire_floor(20 * (1 - Fraction(str(friction)))))
        record["action"].update(action_risk=risk, result=result)
    return change


class Attesting:
    """An Oracle that attests the acts of one modeled agent, and its registry."""

    def __init__(self, *frictions, level=2, results=()):
        self.level = level
        self.history = History(1 + len(frictions), level=level).rename(AGENT)
        self.t = self.history.t
        for index, friction in enumerate(frictions, 1):
            self.history.edit(index, under(friction, result=dict(enumerate(results, 1)).get(index, "success")))
        self.keys = self.history.signing.keys
        self.history.signing.add_key("attest", PURPOSE, "oracle-test", "Ed448" if level == 3 else "Ed25519")
        self.chain = self.history.verify()
        assert self.chain.reason == "TRAJECTORY_CHAIN_VERIFIED", self.chain.reason
        self.facts, self.state, self.corrections, self.calls = {}, {}, [], 0
        self.unavailable, self.spoil = False, None

    def sign(self, message, *, algorithm, kid):
        self.calls += 1
        signature = self.history.signing.signers[kid].sign(message)
        return self.spoil(signature) if self.spoil else signature

    def answer(self, kind, state):
        from kinetic_trust_library.v3.trajectory import TrajectoryStateUnavailable
        if self.unavailable:
            raise TrajectoryStateUnavailable()
        return kind(self.t.canonical(state), self.t.canonical(self.keys), b"oracle ledger")

    def resolve_facts(self, *, expected_context_bytes, record_hash, checked_at):
        from kinetic_trust_library.v3.resilience_attestation import AuthenticatedResilienceFacts
        return self.answer(AuthenticatedResilienceFacts, dict(
            checked_at=checked_at, context=json.loads(expected_context_bytes), record_hash=record_hash,
            attestation_id="attestation-" + record_hash[-8:], friction_measured=True, zone_wide=True, dormancy_verified=True,
            already_attested=False) | self.facts)

    def resolve_history(self, *, expected_context_bytes, checked_at):
        from kinetic_trust_library.v3.resilience_attestation import AuthenticatedResilienceState
        return self.answer(AuthenticatedResilienceState, dict(
            checked_at=checked_at, context=json.loads(expected_context_bytes), corrections=self.corrections,
            head=self.t.head_binding(self.history.records[-1])) | self.state)

    @property
    def issuer(self):
        from kinetic_trust_library.v3.resilience_attestation import InstalledResilienceAttestationIssuer
        return InstalledResilienceAttestationIssuer(
            self.t.canonical(self.history.expected), self.t.canonical(self.history.profile), self, self, "EdDSA", "attest", "oracle-test")

    @property
    def verifier(self):
        from kinetic_trust_library.v3.resilience_attestation import InstalledResilienceHistoryVerifier
        return InstalledResilienceHistoryVerifier(self.t.canonical(self.history.expected), self)

    def issue(self, index, *, chain=None, now=NOW, healthy=True):
        return self.issuer.issue(self.chain if chain is None else chain, self.history.records[index]["record_hash"],
                                 now=now, clock_healthy=healthy)

    def all(self):
        return tuple(self.issue(index).attestation_bytes for index in range(1, len(self.history.records)))

    def resign(self, raw, *, kid="attest", purpose=None, **changes):
        """Return the attestation with other facts and a good signature."""
        body = {name: value for name, value in json.loads(raw).items() if name != "oracle_signature"} | changes
        return self.t.canonical(dict(body, oracle_signature=self.history.signing.sign(body, kid, purpose=purpose)))

    def verify(self, attestations=None, *, chains=None, now=NOW, healthy=True):
        return self.verifier.verify(self.all() if attestations is None else attestations,
                                    chains=(self.chain,) if chains is None else chains, now=now, clock_healthy=healthy)


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class IssuingTests(unittest.TestCase):
    def assertUnsigned(self, attesting, index=1, message="precondition", **options):
        attesting.calls = 0
        with self.assertRaisesRegex(ValidationError, message):
            attesting.issue(index, **options)
        self.assertEqual(attesting.calls, 0)

    def test_an_attestation_copies_the_verified_record(self):
        for level in (1, 2, 3):
            with self.subTest(level=level):
                attesting = Attesting(0.6, level=level)
                issued = attesting.issue(1)
                record = attesting.history.records[1]
                self.assertEqual(issued.reason, "RESILIENCE_ATTESTATION_SIGNED")
                body = json.loads(issued.attestation_bytes)
                self.assertEqual(attesting.t.unb64(body.pop("oracle_signature").split(".")[1]), attesting.t.canonical(body))
                self.assertEqual(body, dict(
                    attestation_id=issued.attestation_id, agent_id=AGENT, transaction_ref=record["record_hash"], friction=0.6,
                    friction_category="HIGH", action_risk=0.02, outcome="success", timestamp="2027-12-28T13:20:00Z"))

    def test_routine_work_earns_nothing(self):
        for friction in (0, 0.1, 0.3):
            self.assertUnsigned(Attesting(friction))
        self.assertEqual(json.loads(Attesting(0.300001).issue(1).attestation_bytes)["friction_category"], "ELEVATED")

    def test_a_birth_is_no_achievement(self):
        attesting = Attesting(0.6)
        attesting.history.edit(0, under(0.6, risk=0))
        attesting.chain = attesting.history.verify()
        self.assertUnsigned(attesting, 0)

    def test_a_refused_act_counts_only_as_verified_dormancy_under_high_friction(self):
        attesting = Attesting(0.5, 0.49, results=("denied", "denied"))
        self.assertEqual(json.loads(attesting.issue(1).attestation_bytes)["outcome"], "graceful_degrade")
        self.assertUnsigned(attesting, 2)
        attesting.facts = dict(dormancy_verified=False)
        self.assertUnsigned(attesting, 1)
        # A completed act needs no dormancy.
        completed = Attesting(0.6)
        completed.facts = dict(dormancy_verified=False)
        self.assertEqual(completed.issue(1).reason, "RESILIENCE_ATTESTATION_SIGNED")

    def test_a_crisis_must_be_zone_wide(self):
        attesting = Attesting(0.9, 0.89)
        for value in (False, None, 1):
            attesting.facts = dict(zone_wide=value)
            self.assertUnsigned(attesting, 1)
        attesting.facts = dict(zone_wide=False)
        self.assertEqual(attesting.issue(2).reason, "RESILIENCE_ATTESTATION_SIGNED")

    def test_every_fact_must_be_there(self):
        for change in (dict(friction_measured=False), dict(friction_measured=1), dict(already_attested=True), dict(already_attested=None),
                       dict(attestation_id=""), dict(attestation_id=7), dict(checked_at=1), dict(context={}), dict(extra=1),
                       dict(record_hash="sha256:" + "0" * 64)):
            with self.subTest(change=change):
                attesting = Attesting(0.6)
                attesting.facts = change
                self.assertUnsigned(attesting)

    def test_only_a_record_of_a_verified_chain_of_this_agent(self):
        attesting, other = Attesting(0.6), Attesting(0.6)
        with self.assertRaisesRegex(ValidationError, "precondition"):
            attesting.issuer.issue(attesting.chain, "sha256:" + "0" * 64, now=NOW, clock_healthy=True)
        other.history.records[1]["record_hash"] = "sha256:" + "0" * 64
        self.assertUnsigned(attesting, chain=other.history.verify())
        stranger = Attesting(0.6)
        stranger.history.context["expected_zone"] = "zone-other"
        self.assertUnsigned(attesting, chain=replace_state(stranger.chain, expected_zone="zone-other"))
        self.assertUnsigned(attesting, chain=object(), message="chain result")
        self.assertUnsigned(attesting, now=NOW - 1)

    def test_the_key_is_checked_before_it_is_used(self):
        for change in (dict(revoked=True), dict(subject="other"), dict(zone_id="zone-other"), dict(purpose="ktp-trajectory-oracle-v3"),
                       dict(not_after=NOW), dict(not_before=NOW + 1), dict(not_before=NOW - 3 * 366 * 86400)):
            with self.subTest(change=change):
                attesting = Attesting(0.6)
                attesting.keys["attest"].update(change)
                self.assertUnsigned(attesting)

    def test_a_consensus_deployment_is_refused_at_installation(self):
        """One Oracle of a mesh cannot vouch for the ledger alone."""
        from unittest.mock import patch
        from kinetic_trust_library.v3 import resilience_attestation as module
        attesting = Attesting(0.6)
        with patch.object(module, "validate_native_capabilities", side_effect=ValidationError("consensus")) as check:
            with self.assertRaisesRegex(ValidationError, "consensus"):
                attesting.issuer
        self.assertEqual(check.call_args.args, (attesting.history.profile,))
        for wrong in (attesting.t.canonical(dict(attesting.history.profile, version=99)), b"{}", "text"):
            with self.assertRaises(ValidationError):
                replace(attesting.issuer, evaluation_profile_bytes=wrong)

    def test_the_agent_does_not_attest_itself(self):
        attesting = Attesting(0.6)
        with self.assertRaisesRegex(ValidationError, "its own Oracle"):
            replace(attesting.issuer, oracle_id=AGENT)

    def test_a_clock_in_milliseconds_is_refused(self):
        for now in (NOW * 1000, 2 ** 53 - 1):
            self.assertUnsigned(Attesting(0.6), now=now)

    def test_time_source_signer_and_installation(self):
        from kinetic_trust_library.v3.resilience_attestation import IssuedResilienceAttestation
        from kinetic_trust_library.v3.trajectory import TrajectoryStateUnavailable
        attesting = Attesting(0.6)
        self.assertUnsigned(attesting, healthy=False, message="healthy clock")
        attesting.spoil = lambda signature: signature[:-1] + bytes([signature[-1] ^ 1])
        with self.assertRaisesRegex(ValidationError, "local verification"):
            attesting.issue(1)
        attesting.unavailable = True
        with self.assertRaises(TrajectoryStateUnavailable):
            attesting.issue(1)
        for change in (dict(expected_context_bytes=b"{}"), dict(source=object()), dict(signer=object()), dict(algorithm="none"),
                       dict(kid=""), dict(oracle_id="")):
            with self.subTest(change=list(change)), self.assertRaises(ValidationError):
                replace(attesting.issuer, **change)
        with self.assertRaises(TypeError):
            IssuedResilienceAttestation()


def replace_state(chain, **context):
    """A modeled chain result for another context. Only an installed verifier makes real ones."""
    import rfc8785
    copy = object.__new__(type(chain))
    for name in type(chain).__slots__:
        object.__setattr__(copy, name, getattr(chain, name))
    state = json.loads(chain.authenticated_state_bytes)
    state["context"].update(context)
    object.__setattr__(copy, "authenticated_state_bytes", rfc8785.dumps(state))
    return copy


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class HistoryTests(unittest.TestCase):
    def assertRefused(self, attesting, attestations=None, index=0, reason=INVALID, **options):
        result = attesting.verify(attestations, **options)
        self.assertEqual((result.reason, result.failed_index), (reason, index))
        for name in ("resilience", "transaction_count", "head_bytes", "agent_id"):
            self.assertIsNone(getattr(result, name))

    def test_the_score_follows_from_verified_attestations(self):
        for level in (1, 2, 3):
            with self.subTest(level=level):
                attesting = Attesting(0.4, 0.5, 0.7, 0.9, level=level)
                result = attesting.verify()
                self.assertEqual((result.reason, result.agent_id, result.zone_id), (VERIFIED, AGENT, "zone-test"))
                self.assertEqual(result.resilience.score, Decimal("0.02") * (1 + 2 + 5 + 10))
                self.assertEqual((result.resilience.maximum_friction, result.transaction_count, result.generation), (Decimal("0.9"), 4, 0))
                self.assertEqual(json.loads(result.head_bytes)["record_hash"], attesting.history.records[-1]["record_hash"])
        self.assertEqual(Attesting(0.1).verify(()).resilience.score, 0)

    def test_an_altered_or_foreign_attestation_is_refused(self):
        attesting = Attesting(0.6, 0.6)
        first, second = attesting.all()
        for name, wrong in {
            "unsigned change": attesting.t.canonical(dict(json.loads(second), friction=0.95)),
            "agent": attesting.resign(second, agent_id="agent:sponsored:sponsor-1:other:a1b2c3d4"),
            "transaction": attesting.resign(second, transaction_ref="sha256:" + "0" * 64),
            "friction": attesting.resign(second, friction=0.65), "category": attesting.resign(second, friction_category="SEVERE"),
            "risk": attesting.resign(second, action_risk=1), "record scale": attesting.resign(second, action_risk=2),
            "outcome": attesting.resign(second, outcome="graceful_degrade"), "recovery": attesting.resign(second, outcome="recovery"),
            "future": attesting.resign(second, timestamp="2028-01-01T00:00:00Z"),
            "before the act": attesting.resign(second, timestamp="2026-09-06T12:00:01Z"),
            "extra": attesting.resign(second, extra=1), "id": attesting.resign(second, attestation_id=""),
            "other role": attesting.resign(second, kid="oracle"), "other purpose": attesting.resign(second, purpose="ktp-trajectory-oracle-v3"),
            "spelling": second + b" ", "nothing": b"{}",
        }.items():
            with self.subTest(name):
                self.assertRefused(attesting, (first, wrong), 1)

    def test_one_act_earns_credit_once(self):
        attesting = Attesting(0.6, 0.6)
        first, second = attesting.all()
        self.assertRefused(attesting, (first, second, first), 2)
        self.assertRefused(attesting, (first, attesting.resign(first, attestation_id="another")), 1)
        self.assertRefused(attesting, (first, attesting.resign(second, attestation_id=json.loads(first)["attestation_id"])), 1)

    def test_credit_that_no_rule_allows_is_refused(self):
        """A good signature does not make a routine act or a birth an achievement."""
        attesting = Attesting(0.6, 0.3, 0.4, results=("success", "success", "denied"))
        first = attesting.issue(1).attestation_bytes
        for index, changes in ((2, dict(friction=0.3, friction_category="CALM")),
                               (3, dict(friction=0.4, friction_category="ELEVATED", outcome="graceful_degrade")),
                               (3, dict(friction=0.4, friction_category="ELEVATED"))):
            wrong = attesting.resign(first, attestation_id="x", transaction_ref=attesting.history.records[index]["record_hash"], **changes)
            with self.subTest(changes=changes):
                self.assertRefused(attesting, (wrong,))
        born = attesting.resign(first, transaction_ref=attesting.history.records[0]["record_hash"], friction=0.1,
                                friction_category="CALM", action_risk=0)
        self.assertRefused(attesting, (born,))

    def test_the_attesting_key_is_checked(self):
        for change in (dict(revoked=True), dict(zone_id="zone-other"), dict(not_after=NOW), dict(not_before=NOW + 1),
                       dict(not_before=NOW - 3 * 366 * 86400)):
            attesting = Attesting(0.6)
            attestations = attesting.all()
            attesting.keys["attest"].update(change)
            with self.subTest(change=change):
                self.assertRefused(attesting, attestations)

    def test_a_correction_takes_credit_away_and_never_adds_any(self):
        attesting = Attesting(0.5, 0.9)
        first, second = attesting.all()
        correction = dict(attestation_id=json.loads(second)["attestation_id"], authority="urn:test:auditor",
                          reason="the crisis was local", recorded_at=NOW)
        attesting.corrections = [correction]
        result = attesting.verify((first, second))
        self.assertEqual((result.reason, result.corrected), (VERIFIED, (correction["attestation_id"],)))
        self.assertEqual((result.resilience.score, result.resilience.maximum_friction), (Decimal("0.04"), Decimal("0.5")))
        self.assertEqual((result.acts, attesting.verify((first,)).acts), (1, 1))
        for wrong in (dict(correction, recorded_at=NOW + 1), dict(correction, authority=""), dict(correction, reason=None),
                      dict(correction, extra=1), dict(correction, attestation_id=""), None):
            attesting.corrections = [wrong]
            with self.subTest(wrong=wrong):
                self.assertRefused(attesting, (first, second), None)
        attesting.corrections = {}
        self.assertRefused(attesting, (first, second), None)

    def test_an_act_without_risk_shows_no_adversity(self):
        attesting = Attesting(0.6)
        attesting.history.edit(1, under(0.9, risk=0))
        attesting.chain = attesting.history.verify()
        result = attesting.verify()
        self.assertEqual((result.resilience.score, result.resilience.maximum_friction), (0, 0))

    def test_the_risk_is_rounded_down(self):
        attesting = Attesting(0.6)
        attesting.history.edit(1, under(0.6, risk=1.23456789012))
        attesting.chain = attesting.history.verify()
        self.assertEqual(json.loads(attesting.issue(1).attestation_bytes)["action_risk"], 0.012345678901)
        self.assertEqual(attesting.verify().reason, VERIFIED)

    def test_the_chain_must_be_whole_and_reach_the_current_head(self):
        attesting = Attesting(0.6, 0.6, 0.6)
        attestations = attesting.all()
        records, history = attesting.history.records, attesting.history
        history.records = records[:2]
        first = history.verify()
        history.records, history.sponsored = records, False
        history.checkpoint = json.loads(first.checkpoint_bytes)
        rest = history.verify(records=records[1:])
        self.assertEqual(rest.scope, "continued")
        # Without its sponsor the expected context differs, so install the same one again.
        history.sponsored, history.checkpoint = True, None
        attesting.chain = history.verify()
        whole = attesting.verify(attestations)
        joined = attesting.verify(attestations, chains=(first, replace_state(rest, **history.expected)))
        self.assertEqual((joined.reason, joined.resilience, joined.transaction_count), (VERIFIED, whole.resilience, 3))
        rest = replace_state(rest, **history.expected)
        self.assertRefused(attesting, attestations, None, "RESILIENCE_HISTORY_INCOMPLETE", chains=(rest,))
        self.assertRefused(attesting, attestations, None, "RESILIENCE_HISTORY_INCOMPLETE", chains=(rest, first))
        self.assertRefused(attesting, attestations, None, "RESILIENCE_HISTORY_INCOMPLETE", chains=(attesting.chain, rest))
        self.assertRefused(attesting, attestations, None, "RESILIENCE_HISTORY_INCOMPLETE", chains=(first, attesting.chain))
        # Verified, but no longer the end of the chain.
        self.assertRefused(attesting, attestations, None, "RESILIENCE_HISTORY_INCOMPLETE", chains=(first,))

    def split(self, attesting, at, **checkpoint):
        """Return a full result up to a record and one that continued, perhaps from another checkpoint."""
        history = attesting.history
        records, history.records = history.records, history.records[:at]
        first = history.verify()
        history.records, history.sponsored = records, False
        history.checkpoint = json.loads(first.checkpoint_bytes) | checkpoint
        rest = history.verify(records=records[at - 1:])
        history.sponsored, history.checkpoint = True, None
        history.verifier()
        self.assertEqual((first.scope, rest.scope), ("full", "continued"))
        return first, replace_state(rest, **history.expected)

    def test_joined_results_continue_each_other_exactly(self):
        attesting = Attesting(0.6, 0.6, 0.6)
        self.assertEqual(attesting.verify((), chains=self.split(attesting, 3)).transaction_count, 3)
        for change in (dict(transaction_count=1), dict(generation_started_at=None)):
            with self.subTest(change=change):
                self.assertRefused(attesting, (), None, chains=self.split(attesting, 3, **change))

    def test_joined_results_repeat_neither_a_record_id_nor_a_decision(self):
        attesting = Attesting(0.6, 0.6, 0.6)
        attesting.history.edit(3, lambda r: r.update(record_id=attesting.history.records[1]["record_id"]))
        self.assertRefused(attesting, (), None, chains=self.split(attesting, 3))
        decision = dict(details=dict(readiness=dict(evaluated_at=1)))
        for result, reason in (("success", INVALID), ("denied", VERIFIED)):
            attesting = Attesting(0.6, 0.6, 0.6)
            attesting.history.edit(1, lambda r: r["action"].update(decision))
            attesting.history.edit(3, lambda r: r["action"].update(decision, result=result))
            with self.subTest(result=result):
                self.assertEqual(attesting.verify((), chains=self.split(attesting, 3)).reason, reason)

    def test_the_result_says_whether_the_limits_were_checked(self):
        attesting = Attesting(0.6, 0.6)
        self.assertFalse(attesting.verify(()).continuity_checked)
        attesting.history.limits = dict(id="urn:test:limits", version=1, formula="adjacent-record-continuity-v1",
                                        maximum_transaction_rate=3, minimum_traversal_seconds=[])
        limited = attesting.history.verify()
        self.assertTrue(attesting.verify((), chains=(limited,)).continuity_checked)
        first, rest = self.split(attesting, 2)
        attesting.history.limits = None
        unlimited, _ = self.split(attesting, 2)
        self.assertTrue(attesting.verify((), chains=(first, rest)).continuity_checked)
        self.assertFalse(attesting.verify((), chains=(unlimited, rest)).continuity_checked)

    def test_an_attestation_is_not_older_than_its_record(self):
        attesting = Attesting(0.6)
        record = attesting.history.records[1]
        record["oracle_attestation"]["attestation_time"] = "2026-09-06T12:10:00Z"
        attesting.history.signing.seal(record)
        attesting.chain = attesting.history.verify()
        good = attesting.issue(1).attestation_bytes
        for issued, reason in (("2026-09-06T12:09:59Z", INVALID), ("2026-09-06T12:10:00Z", VERIFIED)):
            with self.subTest(issued=issued):
                self.assertEqual(attesting.verify((attesting.resign(good, timestamp=issued),)).reason, reason)

    def test_an_attestation_signed_by_the_agent_is_refused(self):
        attesting = Attesting(0.6)
        good = attesting.issue(1).attestation_bytes
        attesting.keys["attest"]["subject"] = AGENT
        self.assertRefused(attesting, (good,), 0)

    def test_a_chain_that_was_not_verified_for_this_agent_is_refused(self):
        attesting = Attesting(0.6)
        attestations = attesting.all()
        self.assertRefused(attesting, attestations, None, chains=(replace_state(attesting.chain, expected_chain="other"),))
        self.assertRefused(attesting, attestations, None, chains=(replace_state(attesting.chain, trusted_level=1),))
        attesting.history.records[1]["record_hash"] = "sha256:" + "0" * 64
        self.assertRefused(attesting, attestations, None, chains=(attesting.history.verify(),))
        for chains in ((), (object(),), [attesting.chain]):
            with self.assertRaises(ValidationError):
                attesting.verify(attestations, chains=chains)

    def test_no_current_state_gives_no_verdict(self):
        attesting = Attesting(0.6)
        attestations, unavailable = attesting.all(), "RESILIENCE_HISTORY_UNAVAILABLE"
        self.assertRefused(attesting, attestations, None, unavailable, healthy=False)
        # A chain that was verified later than now is no evidence.
        self.assertRefused(attesting, attestations, None, now=NOW - 1)
        for change in (dict(checked_at=1), dict(context={}), dict(extra=1)):
            attesting.state = change
            with self.subTest(change=change):
                self.assertRefused(attesting, attestations, None, unavailable)
        attesting.unavailable = True
        self.assertRefused(attesting, attestations, None, unavailable)

    def test_arguments_source_and_installation(self):
        from kinetic_trust_library.v3.resilience_attestation import VerifiedResilienceHistory
        attesting = Attesting(0.6)
        for attestations in ([], ("text",)):
            with self.assertRaises(ValidationError):
                attesting.verify(attestations)
        for change in (dict(expected_context_bytes=b"{}"), dict(source=object())):
            with self.assertRaises(ValidationError):
                replace(attesting.verifier, **change)
        broken = type("Broken", (), dict(resolve_history=lambda self, **k: b""))()
        with self.assertRaisesRegex(ValidationError, "source"):
            replace(attesting.verifier, source=broken).verify((), chains=(attesting.chain,), now=NOW, clock_healthy=True)
        with self.assertRaises(TypeError):
            VerifiedResilienceHistory()


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class StandingTests(unittest.TestCase):
    """Standing takes its history from this agent's own records."""

    def setUp(self):
        import rfc8785
        from pathlib import Path
        from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
        from kinetic_trust_library.v3.demand_supplier import _digest
        self.attesting = Attesting(0.5, 0.9)
        self.history = self.attesting.verify()
        self.profile = self.attesting.history.profile
        operation = json.loads((Path(__file__).parents[3] / "spec/proposals/demand-supplier-v1.json").read_text())["operation"]
        self.operation = {**operation, "actor": AGENT}
        self.body = dict(subject=AGENT, generation=0, identity_assurance_level=3, peer_score=0, additional_ceilings={},
                         trajectory_head=self.attesting.history.records[-1]["record_hash"])
        self.roots = select_assessed_roots((), evaluated_at=NOW, algorithm="sha256", context_bytes=rfc8785.dumps(dict(
            subject=AGENT, subject_profile="software", generation=0, lineage="sponsored",
            hop_bound=self.profile["external_root"]["hop_bound"], deployment_digest=_digest(self.profile, "sha256"))))

    def test_a_foreign_agents_records_stay_in_its_home_zone(self):
        from unittest.mock import patch
        from kinetic_trust_library.v3.installed_standing import InstalledStandingVerifier
        original = InstalledStandingVerifier._check_history

        def with_federation(verifier, *args):
            # The admission itself is tested elsewhere. Here only the refusal counts.
            object.__setattr__(verifier, "federation_verifier", object())
            return original(verifier, *args)
        with patch.object(InstalledStandingVerifier, "_check_history", with_federation):
            with self.assertRaisesRegex(ValidationError, "home zone"):
                self.evaluate()

    def test_the_records_belong_to_the_zone_of_the_other_limits(self):
        from kinetic_trust_library.v3.zone_mass import InstalledZoneMassCeiling
        from types import SimpleNamespace
        from kinetic_trust_library.v3.installed_standing import InstalledStandingVerifier
        home = self.history.zone_id
        self.assertIs(self.evaluate(installed=dict(zone_mass=InstalledZoneMassCeiling(home, 90))).agent_history, self.history)
        with self.assertRaisesRegex(ValidationError, "another zone"):
            self.evaluate(installed=dict(zone_mass=InstalledZoneMassCeiling("zone:other", 90)))
        original = InstalledStandingVerifier._check_history
        from unittest.mock import patch
        for zone in (home, "zone:other"):
            def with_obligations(verifier, *args):
                object.__setattr__(verifier, "sponsor_obligations_verifier", SimpleNamespace(zone=zone))
                return original(verifier, *args)
            with self.subTest(zone=zone), patch.object(InstalledStandingVerifier, "_check_history", with_obligations):
                if zone == home:
                    self.assertIs(self.evaluate().agent_history, self.history)
                else:
                    with self.assertRaisesRegex(ValidationError, "another zone"):
                        self.evaluate()

    def evaluate(self, *, history="own", required=True, installed=None, **body):
        import rfc8785
        from kinetic_trust_library.v3.installed_standing import AuthenticatedStandingEvidence, InstalledStandingVerifier
        content = {name: value for name, value in (self.body | body).items() if value is not None}

        class Adapter:
            def verify(self, *args, **kwargs):
                return AuthenticatedStandingEvidence(rfc8785.dumps(content))
        return InstalledStandingVerifier(
            rfc8785.dumps(self.profile), Adapter(), "sha256", require_resilience_history=required, **(installed or {}),
        ).evaluate(b"standing", roots=self.roots, actual_operation=self.operation, evaluated_at=NOW,
                   history=self.history if history == "own" else history)

    def test_score_exposure_and_length_come_from_the_records(self):
        result = self.evaluate()
        ceilings = dict(result.base.ceilings)
        self.assertEqual((ceilings["trajectory"], ceilings["adversity"]), (50, 100))
        self.assertEqual(result.base.raw_base, Fraction(self.history.resilience.contribution))
        self.assertIs(result.agent_history, self.history)
        self.assertTrue(result.resilience_history_verified)

    def test_a_ceiling_is_lifted_by_as_many_acts_as_the_records_have(self):
        from dataclasses import replace
        from kinetic_trust_library.v3.software_por import SoftwareResilienceTotal
        from .test_v3_resilience_total import lifting
        self.assertEqual(self.history.acts, 2)
        score = self.history.resilience.score
        total = SoftwareResilienceTotal(2, score, self.history.resilience.maximum_friction)
        for acts in (2, 3):
            repair = lifting(self.profile, SoftwareResilienceTotal(), replace(total, acts=acts),
                             operation=self.operation, now=NOW)[0]
            with self.subTest(acts=acts):
                if acts == 2:
                    found = self.evaluate(installed=dict(repair_verifier=repair))
                    self.assertEqual(found.repair.resilience_now, total)
                else:
                    with self.assertRaisesRegex(ValidationError, "other acts"):
                        self.evaluate(installed=dict(repair_verifier=repair))

    def test_the_provider_cannot_add_its_own_numbers(self):
        for name, value in dict(resilience_history=[], trajectory_length=20000, por_contribution=70, maximum_adversity_friction=0.9,
                                crisis_exposure=True).items():
            with self.subTest(name), self.assertRaises(ValidationError):
                self.evaluate(**{name: value})
        with self.assertRaises(ValidationError):
            self.evaluate(required=False, por_contribution=70, maximum_adversity_friction=0.9, crisis_exposure=True)

    def test_the_history_must_be_current_and_belong_to_this_agent(self):
        self.operation["actor"] = "agent:sponsored:sponsor-1:other:a1b2c3d4"
        with self.assertRaises(ValidationError):
            self.evaluate(subject=self.operation["actor"])
        self.setUp()
        for body in (dict(trajectory_head=self.attesting.history.records[1]["record_hash"]), dict(trajectory_head=None)):
            with self.subTest(body=body), self.assertRaises(ValidationError):
                self.evaluate(**body)
        for name, value in dict(agent_id="agent:sponsored:sponsor-1:other:a1b2c3d4", generation=1, checked_at=NOW - 1,
                                deployment_digest="sha256:" + "0" * 64, reason=INVALID).items():
            changed = object.__new__(type(self.history))
            for member in type(self.history).__slots__:
                object.__setattr__(changed, member, getattr(self.history, member))
            object.__setattr__(changed, name, value)
            with self.subTest(name), self.assertRaises(ValidationError):
                self.evaluate(history=changed)
        with self.assertRaises(ValidationError):
            self.evaluate(history=object())

    def test_without_a_history_nothing_changes(self):
        acts = [dict(attestation_id="a", friction=0.9, friction_category="CRISIS", action_risk=0.9, outcome="success")]
        result = self.evaluate(history=None, trajectory_head=None, trajectory_length=20000, resilience_history=acts)
        self.assertIsNone(result.agent_history)
        self.assertEqual(dict(result.base.ceilings)["trajectory"], 100)
        with self.assertRaises(ValidationError):
            self.evaluate(history=None)


if __name__ == "__main__":
    unittest.main()
