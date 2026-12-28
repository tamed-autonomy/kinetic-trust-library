"""Building a record for the agent and co-signing it for the Oracle (KTP-ORACLE, Trajectory Co-Signer)."""
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError
from tests.unit.core._v3_trajectory_history import BORN, History, text

INSTALLED = all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography"))
AGENT = "agent:sponsored:sponsor-1:worker:a1b2c3d4"
SIGNED, PROPOSED = "TRAJECTORY_SIGNED_UNANCHORED", "TRAJECTORY_PROPOSED"


def decided(record, **changes):
    """A modeled readiness decision for this record. The real verifier is used in ReadinessBindingTests."""
    import rfc8785
    from kinetic_trust_library.v3.readiness_decision import ReadinessDecisionResult
    from kinetic_trust_library.v3.request_association import RequestAssociationResult
    from kinetic_trust_library.v3.trajectory import _seconds
    at = int(_seconds(record["timestamp"]))
    facts = dict(actor=record["agent_id"], demand=record["action"]["action_risk"], reason="READINESS_DECISION_VALID",
                 deployment_profile_digest=record["evaluation_profile_digest"], evaluated_at=at, expires_at=at + 8) | changes
    association, result = object.__new__(RequestAssociationResult), object.__new__(ReadinessDecisionResult)
    object.__setattr__(association, "canonical_request_bytes", rfc8785.dumps(dict(
        actor=facts["actor"], demand=dict(value=facts["demand"], unit="urn:ktp:unit:action-risk-points"))))
    decision = dict(decision_version="ktp-readiness-decision-v1", evaluated_at=facts["evaluated_at"],
                    deployment_profile_digest=facts["deployment_profile_digest"])
    for name, value in dict(association=association, reason=facts["reason"], expires_at=facts["expires_at"],
                            decision_bytes=rfc8785.dumps(decision)).items():
        object.__setattr__(result, name, value)
    return result


class Issuing:
    """An agent and its Oracle that extend one chain, second by second."""

    def __init__(self, length=1, *, level=2, agent=AGENT):
        self.history = History(length, level=level).rename(agent)
        self.t, self.level = self.history.t, level
        self.rules = None if length == 1 else self.history.verify().verification_rules
        self.calls, self.spoil = [], None
        self.state, self.signing_state, self.transaction = {}, {}, {}
        self.sponsored, self.unavailable = True, False
        self.migration = self.advancement = self.readiness = None
        self.changes = {}

    # What the products supply.
    def sign(self, message, *, algorithm, kid):
        self.calls.append(kid)
        assert algorithm == self.history.signing.keys[kid]["alg"]
        signature = self.history.signing.signers[kid].sign(message)
        return self.spoil(signature) if self.spoil else signature

    def common(self, checked_at):
        previous = self.history.records[-1] if self.history.records else None
        return dict(checked_at=checked_at, context=self.expected, risk_factors=self.factors, predecessor=previous,
                    predecessor_context=previous and self.expected, head=previous and self.t.head_binding(previous))

    def resolve_proposal(self, *, expected_context_bytes, checked_at):
        from kinetic_trust_library.v3.trajectory import TrajectoryStateUnavailable
        from kinetic_trust_library.v3.trajectory_issuance import AuthenticatedTrajectoryProposal
        if self.unavailable:
            raise TrajectoryStateUnavailable()
        return AuthenticatedTrajectoryProposal(
            self.t.canonical(self.common(checked_at) | self.state), self.t.canonical(self.history.signing.keys), b"agent state")

    def resolve_signing(self, *, expected_context_bytes, body_bytes, agent_signature, checked_at):
        from kinetic_trust_library.v3.trajectory import AuthenticatedGenesisSponsorship, TrajectoryStateUnavailable
        from kinetic_trust_library.v3.trajectory_issuance import AuthenticatedTrajectorySigning
        if self.unavailable:
            raise TrajectoryStateUnavailable()
        state = self.common(checked_at) | dict(migration=self.migration, position_free=True, action_permitted=True)
        if self.advancement is not None:
            state["advancement"] = self.advancement
        if self.rules is not None:
            state["predecessor_rules"] = self.rules
        sponsorship = None
        if self.sponsored and len(self.history.records) < 2:
            born = self.history.records[0]["record_hash"] if self.history.records else self.t.digest_bytes(body_bytes, self.level)
            sponsorship = AuthenticatedGenesisSponsorship(
                born, self.bond, self.bond_context, sponsor_ial=3, sponsor_commitments=())
        return AuthenticatedTrajectorySigning(self.t.canonical(state | self.signing_state),
                                              self.t.canonical(self.history.signing.keys), b"oracle state", sponsorship)

    # The two installed parts.
    def install(self, now):
        from kinetic_trust_library.v3.trajectory import InstalledTrajectoryVerifier
        from kinetic_trust_library.v3.trajectory_issuance import InstalledTrajectoryCoSigner, InstalledTrajectoryProposer
        from tests.unit.core._v3_genesis_bond import genesis_bond
        context, options = dict(self.history.context), dict(evaluation_profile_bytes=self.t.canonical(self.history.profile))
        context.pop("sponsorship_repair_profile_digest", None)
        if self.sponsored:
            born = self.history.records[0] if self.history.records else self.template
            policy, self.bond, self.bond_context, selected = genesis_bond(
                born, now=now, algorithm="sha384" if self.level == 3 else "sha256")
            context["sponsorship_repair_profile_digest"] = selected
            options["sponsorship_repair_verifier"] = policy
        if self.history.floors is not None:
            context["advancement_profile_digest"] = self.t.digest(self.history.floors, self.level)
            options["advancement_profile_bytes"] = self.t.canonical(self.history.floors)
        if self.history.limits is not None:
            options["continuity_profile_bytes"] = self.t.canonical(self.history.limits)
        self.expected = context
        verifier = InstalledTrajectoryVerifier(self.t.canonical(context), self, **options)
        algorithm = self.history.signing.keys["agent"]["alg"]
        return (InstalledTrajectoryProposer(verifier, self, self, algorithm, "agent"),
                InstalledTrajectoryCoSigner(verifier, self, self, algorithm, "oracle", "oracle-test"))

    def resolve(self, **kwargs):
        raise AssertionError("issuance does not ask for a verification context")

    def begin(self):
        """Forget the first record, so that the next one is the first."""
        self.template = self.history.records.pop()
        self.factors = self.template["oracle_attestation"]["risk_factors"]
        return self

    def next(self, *, seconds=1, state=(), **action):
        """Return the transaction that the agent wants recorded next."""
        record = deepcopy(self.history.records[-1] if self.history.records else self.template)
        self.factors = record["oracle_attestation"]["risk_factors"]
        if self.history.records:
            sequence = len(self.history.records)
            record.update(record_id=f"record-{sequence}", migration_checkpoint=None, timestamp=text(BORN + timedelta(seconds=sequence - 1 + seconds)))
            record["action"].update(action_type="write_log", target="log-1", action_risk=5, result="success", details={})
        record["action"].update(action)
        record["current_state"].update(state)
        self.now = int(self.seconds(record["timestamp"]))
        if self.history.records and record["action"]["result"] == "success":
            self.readiness = decided(record, **self.changes)
            record["action"]["details"]["readiness"] = json.loads(self.readiness.decision_bytes)
        else:
            self.readiness = None
        names = ("record_id", "timestamp", "current_state", "action", "velocity", "migration_checkpoint")
        return {name: record[name] for name in names} | self.transaction

    @staticmethod
    def seconds(timestamp):
        from kinetic_trust_library.v3.trajectory import _seconds
        return _seconds(timestamp)

    def propose(self, transaction, *, healthy=True):
        proposer, self.cosigner = self.install(self.now)
        return proposer.propose(self.t.canonical(transaction), now=self.now, clock_healthy=healthy)

    def cosign(self, proposed, *, body=None, signature=None, healthy=True):
        body = proposed.body_bytes if body is None else body
        return self.cosigner.cosign(body, proposed.agent_signature if signature is None else signature,
                                    readiness=self.readiness, now=self.now, clock_healthy=healthy)

    def append(self, **options):
        signed = self.cosign(self.propose(self.next(**options)))
        self.history.records.append(json.loads(signed.record_bytes))
        self.rules = signed.verification_rules
        return signed


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class WholeLifeTests(unittest.TestCase):
    def test_a_chain_written_here_is_verified_as_a_whole(self):
        for level in (1, 2, 3):
            with self.subTest(level=level):
                issuing = Issuing(level=level).begin()
                for step in (dict(), dict(), dict(result="denied", action_risk=90), dict()):
                    signed = issuing.append(**step)
                    record = json.loads(signed.record_bytes)
                    self.assertEqual((signed.reason, signed.assurance), (SIGNED, "classical_signature_only"))
                    self.assertEqual(json.loads(signed.head_bytes), issuing.t.head_binding(record))
                    self.assertEqual((signed.record_hash, signed.commit_intent), (record["record_hash"], issuing.t.commit_intent(record)))
                result = issuing.history.verify()
                self.assertEqual((result.reason, result.transaction_count), ("TRAJECTORY_CHAIN_VERIFIED", 2))
                self.assertEqual(issuing.calls, ["agent", "oracle"] * 4)

    def test_the_library_fills_in_what_it_knows(self):
        issuing = Issuing(3)
        proposed = issuing.propose(issuing.next())
        body = json.loads(proposed.body_bytes)
        self.assertEqual(proposed.reason, PROPOSED)
        self.assertEqual(body["sequence"], 3)
        self.assertEqual(body["previous_hash"], issuing.history.records[-1]["record_hash"])
        self.assertEqual(body["previous_state"], issuing.history.records[-1]["current_state"])
        self.assertEqual((body["friction"], body["agent_id"]), (0.1, AGENT))
        record = json.loads(issuing.cosign(proposed).record_bytes)
        self.assertEqual(issuing.t.body(record), body)
        self.assertEqual(record["oracle_attestation"]["attestation_time"], body["timestamp"])

    def test_friction_is_calculated_and_rounded_up(self):
        issuing = Issuing(2)
        transaction = issuing.next(state=dict(e_trust=1), action_risk=0)
        issuing.factors = dict.fromkeys(issuing.factors, 0.1234567890123)
        body = json.loads(issuing.propose(transaction).body_bytes)
        self.assertEqual(body["friction"], 0.123456789013)

    def test_rounding_up_never_reaches_another_category(self):
        """An act under R just below 0.5 must not count as one under high friction."""
        for factor, wanted in ((0.49999999999999, 0.499999999999), (0.89999999999999, 0.899999999999), (0.30000000000001, 0.300000000001)):
            issuing = Issuing(2)
            transaction = issuing.next(state=dict(e_trust=0), action_risk=0)
            issuing.factors = dict.fromkeys(issuing.factors, factor)
            with self.subTest(factor=factor):
                self.assertEqual(json.loads(issuing.propose(transaction).body_bytes)["friction"], wanted)

    def test_an_approved_migration_can_begin_a_chain(self):
        issuing = Issuing().begin()
        issuing.sponsored = False
        born = issuing.template
        born["agent_id"] = "agent:independent:3gen:worker:a1b2c3d4"
        issuing.history.records.append(born)
        issuing.history.rename(born["agent_id"])
        issuing.history.migrate(generation=3, lineage="independent")
        issuing.history.records.pop()
        activated = issuing.history.migration.pop("activated_at")
        issuing.migration = issuing.history.migration
        signed = issuing.append()
        self.assertEqual(signed.reason, SIGNED)
        issuing.history.migration = dict(issuing.migration, activated_at=activated)
        issuing.migration = issuing.history.migration
        self.assertEqual(issuing.append().reason, SIGNED)
        self.assertEqual(issuing.history.verify().reason, "TRAJECTORY_CHAIN_VERIFIED")
        issuing.history.records.clear()
        issuing.rules = None
        for change, reason in ((dict(activated_at=activated), "active before"), (dict(checkpoint_digest="sha256:" + "0" * 64), "precondition")):
            issuing.migration = {name: value for name, value in issuing.migration.items() if name != "activated_at"} | change
            with self.subTest(change=list(change)), self.assertRaisesRegex(ValidationError, reason):
                issuing.append()

    def test_a_generation_step_needs_its_evidence(self):
        issuing = Issuing(2)
        issuing.history.floors = dict(id="urn:test:advancement", version=1, formula="generation-advancement-v1", minimum_resilience=[1] * 7)
        days = 90 * 86400
        transaction = issuing.next(seconds=days, state=dict(generation=1))
        proposed = issuing.propose(transaction)
        with self.assertRaisesRegex(ValidationError, "precondition"):
            issuing.cosign(proposed)
        issuing.advancement = dict(generation=0, started_at=text(BORN), as_of=transaction["timestamp"],
                                   resilience_score=100, critical_violations=0)
        self.assertEqual(issuing.cosign(proposed).reason, SIGNED)


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class ProposalTests(unittest.TestCase):
    def assertUnsigned(self, issuing, transaction=None, message="precondition"):
        issuing.calls.clear()
        with self.assertRaisesRegex(ValidationError, message):
            issuing.propose(issuing.next() if transaction is None else transaction)
        self.assertEqual(issuing.calls, [])

    def test_an_impossible_transaction_is_never_signed(self):
        for name, changes in {
            "trust": dict(state=dict(e_trust=19)), "tier": dict(state=dict(tier="admin")),
            "demand": dict(action_risk=60), "second birth": dict(action_type="GENESIS"),
            "generation": dict(state=dict(generation=2)), "lineage": dict(state=dict(lineage="independent")),
            "time": dict(seconds=0),
        }.items():
            with self.subTest(name):
                issuing = Issuing(3)
                self.assertUnsigned(issuing, issuing.next(**changes))

    def test_a_birth_starts_at_generation_zero(self):
        issuing = Issuing().begin()
        self.assertUnsigned(issuing, issuing.next(state=dict(generation=1)))

    def test_a_chain_begins_only_once(self):
        issuing = Issuing()
        head = issuing.t.head_binding(issuing.history.records[0])
        proposed = issuing.begin().propose(issuing.next())
        issuing.signing_state = dict(head=head)
        with self.assertRaisesRegex(ValidationError, "already has a head"):
            issuing.cosign(proposed)
        issuing.state = dict(head=head)
        self.assertUnsigned(issuing, message="already has a head")

    def test_which_identifier_fits_which_generation(self):
        from kinetic_trust_library.agent_identity import agent_uri_allows
        for stage, name, fits in (("sponsored", "sponsor-1", range(0, 3)), ("sponsored", "3gen", range(0, 3)),
                                  ("independent", "4gen", (4,)), ("independent", "2gen", ()), ("independent", "7gen", ()),
                                  ("guarantor", "6gen", ()), ("guarantor", "9gen", (9,))):
            agent = f"agent:{stage}:{name}:worker:a1b2c3d4"
            with self.subTest(agent):
                self.assertEqual([g for g in range(11) if agent_uri_allows(agent, lineage=stage, generation=g)], list(fits))
                for generation in (-1, True, 1.0, None):
                    self.assertFalse(agent_uri_allows(agent, lineage=stage, generation=generation))

    def test_the_declared_limits_apply(self):
        issuing = Issuing(2)
        issuing.history.limits = dict(id="urn:test:continuity", version=1, formula="adjacent-record-continuity-v1",
                                      maximum_transaction_rate=0.5, minimum_traversal_seconds=[])
        issuing.transaction = dict(velocity=1)
        self.assertUnsigned(issuing)

    def test_the_identifier_must_carry_the_generation(self):
        """From generation 3 on the Agent URI contains it, while a chain keeps one agent."""
        for agent in ("agent-test", "person:alex", "agent:independent:3gen:worker:a1b2c3d4"):
            with self.subTest(agent):
                self.assertUnsigned(Issuing(2, agent=agent), message="identifier cannot carry")

    def test_the_transaction_is_closed_and_canonical(self):
        for change in (dict(friction=0), dict(sequence=9), dict(record_id=""), dict(timestamp="yesterday"), dict(velocity=-1)):
            with self.subTest(change=change):
                issuing = Issuing(2)
                issuing.transaction = change
                self.assertUnsigned(issuing)
        issuing = Issuing(2)
        transaction = issuing.next()
        del transaction["velocity"]
        self.assertUnsigned(issuing, transaction)
        proposer, _ = issuing.install(issuing.now)
        for raw in ("text", b"{ }", b"[]"):
            with self.assertRaises(ValidationError):
                proposer.propose(raw, now=issuing.now, clock_healthy=True)

    def test_the_agent_state_must_be_current_and_accepted(self):
        for change in (dict(checked_at=1), dict(context={}), dict(extra=1), dict(head=None), dict(predecessor=None),
                       dict(predecessor_context=None), dict(risk_factors={})):
            with self.subTest(change=change):
                issuing = Issuing(3)
                issuing.state = change
                self.assertUnsigned(issuing)
        issuing = Issuing(3)
        issuing.next()
        issuing.state = dict(head=issuing.t.head_binding(issuing.history.records[1]))
        self.assertUnsigned(issuing)

    def test_the_agent_key_must_be_the_right_one(self):
        for change in (dict(revoked=True), dict(subject="agent:sponsored:sponsor-1:other:a1b2c3d4"), dict(zone_id="zone-other"),
                       dict(purpose="ktp-trajectory-oracle-v3"), dict(not_after=1780000001), dict(not_before=1839999999)):
            with self.subTest(change=change):
                issuing = Issuing()
                issuing.begin().next()
                issuing.history.signing.keys["agent"].update(change)
                self.assertUnsigned(issuing)

    def test_time_and_source(self):
        issuing = Issuing(2)
        transaction = issuing.next()
        with self.assertRaisesRegex(ValidationError, "healthy clock"):
            issuing.propose(transaction, healthy=False)
        issuing.now -= 1
        self.assertUnsigned(issuing, transaction)
        from kinetic_trust_library.v3.trajectory import TrajectoryStateUnavailable
        issuing.unavailable = True
        with self.assertRaises(TrajectoryStateUnavailable):
            issuing.propose(transaction)

    def test_a_key_that_ended_since_the_transaction_signs_nothing(self):
        """The time in a transaction is the agent's own word."""
        issuing = Issuing(2)
        transaction = issuing.next()
        issuing.history.signing.keys["agent"]["not_after"] = issuing.now + 60
        issuing.now += 59
        self.assertEqual(issuing.propose(transaction).reason, PROPOSED)
        issuing.now += 1
        self.assertUnsigned(issuing, transaction, "key")

    def test_a_body_that_leaves_no_room_for_the_signatures_is_refused(self):
        for size, room in ((45000, True), (51000, False)):
            issuing = Issuing(2)
            transaction = issuing.next(details=dict(note="x" * size))
            with self.subTest(size=size):
                if room:
                    self.assertLessEqual(len(issuing.cosign(issuing.propose(transaction)).record_bytes), 262144)
                else:
                    self.assertUnsigned(issuing, transaction, "byte limit")

    def test_a_useless_signature_is_never_returned(self):
        for spoil in (lambda s: s[:-1] + bytes([s[-1] ^ 1]), lambda s: s.hex()):
            issuing = Issuing(2)
            issuing.spoil = spoil
            with self.assertRaises(ValidationError):
                issuing.propose(issuing.next())


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class CoSigningTests(unittest.TestCase):
    def proposed(self, length=3, **options):
        issuing = Issuing(length)
        return issuing, issuing.propose(issuing.next(**options))

    def assertUnsigned(self, issuing, proposed, message="precondition", **options):
        issuing.calls.clear()
        with self.assertRaisesRegex(ValidationError, message):
            issuing.cosign(proposed, **options)
        self.assertEqual(issuing.calls, [])

    def test_never_sign_blindly(self):
        """The Oracle repeats every check. The agent's own copy of it proves nothing."""
        def altered(change):
            issuing = Issuing(3)
            proposed = issuing.propose(issuing.next())
            body = json.loads(proposed.body_bytes)
            change(body)
            return issuing, proposed, issuing.t.canonical(body), issuing.history.signing.sign(body, "agent")
        for name, change in {
            "trust": lambda b: b["current_state"].update(e_trust=19),
            "friction": lambda b: b.update(friction=0.05),
            "sequence": lambda b: b.update(sequence=4),
            "previous hash": lambda b: b.update(previous_hash="sha256:" + "0" * 64),
            "previous state": lambda b: b["previous_state"].update(e_trust=1),
            "generation": lambda b: b["current_state"].update(generation=2),
            "agent": lambda b: b.update(agent_id="agent:sponsored:sponsor-1:other:a1b2c3d4"),
            "zone": lambda b: b.update(zone_id="zone-other"), "chain": lambda b: b.update(chain_id="chain-other"),
            "level": lambda b: b.update(conformance_level=1), "version": lambda b: b.update(record_version="ktp-trajectory-v2"),
            "profile": lambda b: b.update(evaluation_profile_digest="sha256:" + "0" * 64),
            "extra": lambda b: b.update(extra=1), "record hash": lambda b: b.update(record_hash="sha256:" + "0" * 64),
        }.items():
            with self.subTest(name):
                issuing, proposed, body, signature = altered(change)
                self.assertUnsigned(issuing, proposed, body=body, signature=signature)

    def test_the_agent_must_have_signed_exactly_this(self):
        issuing, proposed = self.proposed()
        body = json.loads(proposed.body_bytes)
        for signature in ("", "a.b.c", 7, proposed.agent_signature[:-2] + "AA", issuing.history.signing.sign(body, "oracle"),
                          issuing.history.signing.sign(dict(body, velocity=0.5), "agent")):
            with self.subTest(signature=str(signature)[:12]):
                self.assertUnsigned(issuing, proposed, signature=signature)
        for body in ("text", b"{ }", b"[]"):
            with self.subTest(body=body):
                self.assertUnsigned(issuing, proposed, body=body, message="")

    def test_agent_and_oracle_keys_are_checked_first(self):
        for kid in ("agent", "oracle"):
            for change in (dict(revoked=True), dict(subject="other"), dict(zone_id="zone-other"), dict(purpose="ktp-trajectory-migration-v3"),
                           dict(not_after=1788696002), dict(not_before=1839999999)):
                with self.subTest(kid=kid, change=change):
                    issuing, proposed = self.proposed(2)
                    keys = issuing.history.signing.keys
                    # The predecessor stays valid, so only the new record can fail.
                    keys[kid + "-new"] = dict(keys[kid], kid=kid + "-new")
                    issuing.history.signing.signers[kid + "-new"] = issuing.history.signing.signers[kid]
                    if kid == "oracle":
                        issuing.cosigner = replace(issuing.cosigner, kid="oracle-new")
                        signature = None
                    else:
                        signature = issuing.history.signing.sign(json.loads(proposed.body_bytes), "agent-new")
                    issuing.now += 2
                    changed = dict(change)
                    keys[kid + "-new"].update(changed)
                    if kid == "agent" and "not_after" in change:
                        keys["agent-new"]["not_after"] = 1788696001
                    self.assertUnsigned(issuing, proposed, signature=signature)
        issuing = Issuing().begin()
        proposed = issuing.propose(issuing.next())
        issuing.history.signing.keys["oracle"]["not_before"] = 1840000000 - 3 * 366 * 86400
        self.assertUnsigned(issuing, proposed, "two years")

    def test_an_agent_key_that_ended_since_the_event_is_refused(self):
        for seconds, accepted in ((59, True), (60, False)):
            issuing, proposed = self.proposed(2)
            issuing.history.signing.keys["agent"]["not_after"] = issuing.now + 60
            issuing.now += seconds
            with self.subTest(seconds=seconds):
                if accepted:
                    self.assertEqual(issuing.cosign(proposed).reason, SIGNED)
                else:
                    self.assertUnsigned(issuing, proposed, "agent key")

    def test_the_agent_is_not_its_own_oracle(self):
        issuing, proposed = self.proposed()
        with self.assertRaisesRegex(ValidationError, "its own Oracle"):
            replace(issuing.cosigner, oracle_id=AGENT)

    def test_nothing_is_left_to_refuse_once_the_key_is_used(self):
        """A signature that cannot be returned would still take the position."""
        from unittest.mock import patch
        from kinetic_trust_library.v3.sponsorship_repair import InstalledSponsorshipRepairVerifier
        issuing, proposed = self.proposed(2)
        body = json.loads(proposed.body_bytes)
        body["action"]["details"]["note"] = "x" * 60000
        self.assertUnsigned(issuing, proposed, "byte limit", body=issuing.t.canonical(body),
                            signature=issuing.history.signing.sign(body, "agent"))
        issuing = Issuing().begin()
        proposed = issuing.propose(issuing.next())
        issuing.calls.clear()
        original, asked = InstalledSponsorshipRepairVerifier.evaluate, []

        def evaluate(policy, *args, **kwargs):
            asked.append(tuple(issuing.calls))
            return original(policy, *args, **kwargs)
        with patch.object(InstalledSponsorshipRepairVerifier, "evaluate", evaluate):
            self.assertEqual(issuing.cosign(proposed).reason, SIGNED)
        self.assertEqual(asked, [()])

    def test_an_impossible_first_record_cannot_be_continued(self):
        issuing = Issuing(1)
        issuing.history.edit(0, lambda r: r["current_state"].update(e_base=100))
        proposed = issuing.propose(issuing.next(state=dict(e_base=20)))
        self.assertUnsigned(issuing, proposed, "generation ceiling")

    def test_a_clock_in_milliseconds_is_refused(self):
        issuing, proposed = self.proposed()
        with self.assertRaisesRegex(ValidationError, "precondition"):
            issuing.install(issuing.now)[0].propose(issuing.t.canonical(issuing.next()), now=issuing.now * 1000, clock_healthy=True)
        for now in (issuing.now * 1000, 2 ** 53 - 1):
            issuing.now = now
            with self.subTest(now=now):
                self.assertUnsigned(issuing, proposed, "time")

    def test_one_position_one_record(self):
        """Official cases T04 and T05: a second signature would make a competing final hash."""
        issuing, proposed = self.proposed()
        for value in (False, None, 1):
            issuing.signing_state = dict(position_free=value)
            self.assertUnsigned(issuing, proposed, "already signed or committed")

    def test_the_predecessor_must_be_the_accepted_and_checked_head(self):
        issuing, proposed = self.proposed()
        issuing.signing_state = dict(head=issuing.t.head_binding(issuing.history.records[1]))
        self.assertUnsigned(issuing, proposed)
        issuing.signing_state = dict(predecessor_rules="older")
        self.assertUnsigned(issuing, proposed, "whole chain")
        issuing.signing_state, issuing.rules = {}, None
        self.assertUnsigned(issuing, proposed, "whole chain")

    def test_the_oracle_state_must_be_current(self):
        for change in (dict(checked_at=1), dict(context={}), dict(extra=1), dict(risk_factors={}),
                       dict(risk_factors=None)):
            with self.subTest(change=change):
                issuing, proposed = self.proposed()
                issuing.signing_state = change
                self.assertUnsigned(issuing, proposed)

    def test_friction_must_be_what_the_oracle_measured(self):
        issuing, proposed = self.proposed()
        issuing.factors = dict(issuing.factors, trust_trend=0.9)
        self.assertUnsigned(issuing, proposed, "friction")

    def test_a_completed_action_must_have_been_permitted(self):
        issuing, proposed = self.proposed()
        for value in (False, None, 1):
            issuing.signing_state = dict(action_permitted=value)
            self.assertUnsigned(issuing, proposed, "permitted")
        issuing, proposed = self.proposed(result="denied")
        issuing.signing_state = dict(action_permitted=False)
        self.assertEqual(issuing.cosign(proposed).reason, SIGNED)

    def test_a_birth_needs_its_bond(self):
        issuing = Issuing().begin()
        proposed = issuing.propose(issuing.next())
        self.assertEqual(issuing.cosign(proposed).reason, SIGNED)
        installed = issuing.cosigner
        issuing.migration = {}
        self.assertUnsigned(issuing, proposed)
        issuing.migration, issuing.sponsored = None, False
        self.assertUnsigned(issuing, proposed)
        context = dict(issuing.expected)
        del context["sponsorship_repair_profile_digest"]
        issuing.expected = context
        issuing.cosigner = replace(installed, verifier=replace(
            installed.verifier, expected_context_bytes=issuing.t.canonical(context), sponsorship_repair_verifier=None))
        self.assertUnsigned(issuing, proposed, "sponsorship policy")

    def test_a_consensus_deployment_is_refused_at_installation(self):
        """Without commit evidence the Oracle must not sign a shared-state intent."""
        from unittest.mock import patch
        from kinetic_trust_library.v3 import trajectory_issuance as module
        issuing, _ = self.proposed()
        with patch.object(module, "validate_native_capabilities", side_effect=ValidationError("consensus")) as check:
            with self.assertRaisesRegex(ValidationError, "consensus"):
                replace(issuing.cosigner)
        self.assertEqual(check.call_args.args, (issuing.history.profile,))

    def test_the_result_is_checked_once_more(self):
        issuing, proposed = self.proposed()
        issuing.spoil = lambda signature: signature[:-1] + bytes([signature[-1] ^ 1])
        with self.assertRaisesRegex(ValidationError, "local verification"):
            issuing.cosign(proposed)
        issuing.spoil = lambda signature: signature.hex()
        with self.assertRaisesRegex(ValidationError, "raw signature bytes"):
            issuing.cosign(proposed)

    def test_time_source_and_installation(self):
        from kinetic_trust_library.v3.trajectory import TrajectoryStateUnavailable
        from kinetic_trust_library.v3.trajectory_issuance import CoSignedTrajectoryRecord, ProposedTrajectoryRecord
        issuing, proposed = self.proposed()
        with self.assertRaisesRegex(ValidationError, "healthy clock"):
            issuing.cosign(proposed, healthy=False)
        issuing.now -= 1
        self.assertUnsigned(issuing, proposed)
        issuing.now += 1
        issuing.unavailable = True
        with self.assertRaises(TrajectoryStateUnavailable):
            issuing.cosign(proposed)
        proposer, cosigner = issuing.install(issuing.now)
        for part in (proposer, cosigner):
            for change in (dict(verifier=object()), dict(source=object()), dict(signer=object()), dict(algorithm="none"), dict(kid=""),
                           dict(verifier=replace(part.verifier, evaluation_profile_bytes=None))):
                with self.subTest(part=type(part).__name__, change=list(change)), self.assertRaises(ValidationError):
                    replace(part, **change)
            with self.assertRaisesRegex(ValidationError, "source"):
                broken = type("Broken", (), dict(resolve_proposal=lambda self, **k: b"", resolve_signing=lambda self, **k: b""))()
                part = replace(part, source=broken)
                (part.propose(b"{}", now=issuing.now, clock_healthy=True) if part.__class__ is type(proposer) else
                 part.cosign(b"{}", "a.b.c", now=issuing.now, clock_healthy=True))
        with self.assertRaises(ValidationError):
            replace(cosigner, oracle_id="")
        for sealed in (CoSignedTrajectoryRecord, ProposedTrajectoryRecord):
            with self.assertRaises(TypeError):
                sealed()


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class ReadinessBindingTests(unittest.TestCase):
    """The Oracle verifies the complete sidecar before it attests (KTP-ORACLE, Trajectory Co-Signer)."""

    def refused(self, *, sidecar=None, result="success", drop=False, **changes):
        issuing = Issuing(3)
        issuing.changes = changes
        transaction = issuing.next(result=result)
        if sidecar is not None:
            transaction["action"]["details"]["readiness"] = sidecar
        proposed = issuing.propose(transaction)
        if drop:
            issuing.readiness = None
        issuing.calls.clear()
        with self.assertRaisesRegex(ValidationError, "readiness"):
            issuing.cosign(proposed)
        self.assertEqual(issuing.calls, [])

    def test_a_completed_action_carries_its_verified_decision(self):
        self.refused(drop=True)
        self.refused(sidecar={"decision_version": "another"})
        self.refused(reason="READINESS_DECISION_INVALID")

    def test_the_decision_was_for_this_act(self):
        self.refused(actor="agent:sponsored:sponsor-1:other:a1b2c3d4")
        self.refused(demand=4)
        self.refused(deployment_profile_digest="sha256:" + "0" * 64)
        self.refused(evaluated_at=2000000000)
        self.refused(expires_at=1)

    def test_a_decision_is_not_used_for_two_completed_acts(self):
        issuing = Issuing(1)
        first = issuing.append()
        self.assertIn(b"readiness", first.record_bytes)
        transaction = issuing.next()
        issuing.readiness = decided(issuing.history.records[-1])
        transaction["action"]["details"]["readiness"] = json.loads(issuing.readiness.decision_bytes)
        with self.assertRaisesRegex(ValidationError, "readiness decision"):
            issuing.propose(transaction)

    def test_a_refused_action_may_not_carry_an_unverified_decision(self):
        self.refused(result="denied", sidecar={"decision_version": "unverified"})

    def test_a_birth_is_no_operation(self):
        issuing = Issuing().begin()
        proposed = issuing.propose(issuing.next(details=dict(readiness={})))
        with self.assertRaisesRegex(ValidationError, "readiness"):
            issuing.cosign(proposed)
        proposed = issuing.propose(issuing.next(details={}))
        issuing.readiness = decided(dict(issuing.template))
        with self.assertRaisesRegex(ValidationError, "readiness"):
            issuing.cosign(proposed)

    def test_only_a_verifier_result_counts(self):
        issuing = Issuing(3)
        proposed = issuing.propose(issuing.next())
        issuing.readiness = object()
        with self.assertRaisesRegex(ValidationError, "readiness"):
            issuing.cosign(proposed)

    def test_a_real_decision_fits(self):
        """The modeled decisions above have the members that the real verifier returns."""
        from kinetic_trust_library.v3.trajectory_issuance import _check_permission
        from tests.unit.core._v3_native_fixture import NativeDeployment
        decision = NativeDeployment().evaluate().readiness
        sidecar, request = json.loads(decision.decision_bytes), json.loads(decision.association.canonical_request_bytes)
        record = dict(sequence=1, agent_id=request["actor"], timestamp="1970-01-01T00:16:40Z",
                      evaluation_profile_digest=sidecar["deployment_profile_digest"],
                      action=dict(result="success", action_risk=request["demand"]["value"], details=dict(readiness=sidecar)))
        _check_permission(record, dict(action_permitted=True), decision)
        from kinetic_trust_library.v3._trajectory_reference import InvalidRecord
        record["action"]["action_risk"] += 1
        with self.assertRaises(InvalidRecord):
            _check_permission(record, dict(action_permitted=True), decision)


if __name__ == "__main__":
    unittest.main()
