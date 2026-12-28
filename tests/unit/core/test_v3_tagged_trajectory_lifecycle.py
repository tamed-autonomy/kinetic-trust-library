"""Trajectory lifecycle projections through the installed native verifier.

The resolver models externally authenticated registry snapshots. A verified
result carries integrity evidence only. T06, T10, T23–25 and T28 need external
transition, provenance, atomic migration, membership, archive or stronger
assurance evidence. T16 tests replay against a pinned activation, T17 the
installed format floor and T26 a known migration. Durable registry behavior,
restore, fresh enrollment and consensus remain deployment obligations.
"""

from copy import deepcopy
import hashlib
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.trajectory import (
    AuthenticatedGenesisSponsorship, AuthenticatedTrajectoryContext, InstalledTrajectoryVerifier, TrajectoryStateUnavailable,
)
from tests.unit.core._v3_genesis_bond import genesis_bond


_SPEC = Path(__file__).parents[3] / "spec/proposals"
_RAW = (_SPEC / "trajectory-lifecycle-v3.json").read_bytes()
_GIVEN = {case["id"][:3]: case["given"] for case in json.loads(_RAW)["vectors"]}
_RECORDS = json.loads((_SPEC / "trajectory-signatures-v3.json").read_bytes())["cases"]
_NOW = 1800000000


class Chain:
    """Re-sign the tagged record bodies with local test keys for each scenario."""

    def __init__(self, level=2):
        from kinetic_trust_library.v3 import _trajectory_reference as t
        self.t = t
        self.level = level
        self.genesis, self.next = (deepcopy(case["record"]) for case in _RECORDS)
        self.context = dict(
            _RECORDS[0]["trusted_context"], trusted_level=level,
            trusted_profile_digest=t.digest({"test": "installed profile"}, level),
            minimum_record_format=t.VERSION,
        )
        # An ordinary first record needs a sponsor. The tagged cases do not discuss it.
        self.sponsorship, self.bond, self.bond_context, selected = genesis_bond(
            self.genesis, now=_NOW, algorithm="sha384" if level == 3 else "sha256")
        self.context["sponsorship_repair_profile_digest"] = selected
        self.keys = {}
        self.signers = {}
        for role, purpose, subject in (
            ("agent", t.AGENT_TYPE, "agent-test"),
            ("oracle", t.ORACLE_TYPE, "oracle-test"),
            ("migration", t.MIGRATION_TYPE, "incumbent"),
        ):
            self.add_key(role, purpose, subject, "Ed448" if level == 3 else "Ed25519")
        self.state = dict(checked_at=_NOW, context=deepcopy(self.context), head=None,
                          predecessor=None, predecessor_context=None, migration=None)
        self.unavailable = False
        self.verifier = self.install(t.canonical(self.context))
        for record in (self.genesis, self.next):
            record.update(conformance_level=level, evaluation_profile_digest=self.context["trusted_profile_digest"])
        self.seal(self.genesis)
        self.select(self.genesis)

    def install(self, context_bytes):
        return InstalledTrajectoryVerifier(context_bytes, self, sponsorship_repair_verifier=self.sponsorship)

    def add_key(self, kid, purpose, subject, curve):
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        seed = len(self.keys) + 1
        key = dict(kid=kid, subject=subject, purpose=purpose, zone_id="zone-test", crv=curve,
                   revoked=False, not_before=1780000000, not_after=1840000000)
        if curve == "P-256":
            private = ec.derive_private_key(seed, ec.SECP256R1())
            numbers = private.public_key().public_numbers()
            key.update(alg="ES256", kty="EC", x=self.t.b64(numbers.x.to_bytes(32, "big")),
                       y=self.t.b64(numbers.y.to_bytes(32, "big")))
        else:
            cls, size = (ed448.Ed448PrivateKey, 57) if curve == "Ed448" else (ed25519.Ed25519PrivateKey, 32)
            private = cls.from_private_bytes(bytes([seed]) * size)
            key.update(alg="EdDSA", kty="OKP",
                       x=self.t.b64(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
        self.keys[kid], self.signers[kid] = key, private

    def sign(self, body, kid, *, purpose=None, signer=None):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        t, key = self.t, self.keys[kid]
        header = dict(alg=key["alg"], kid=kid, typ=purpose or key["purpose"])
        message = (t.b64(t.canonical(header)) + "." + t.b64(t.canonical(body))).encode()
        private = self.signers[signer or kid]
        if key["alg"] == "ES256":
            r, s = utils.decode_dss_signature(private.sign(message, ec.ECDSA(hashes.SHA256())))
            signature = r.to_bytes(32, "big") + min(s, t.ORDERS["ES256"] - s).to_bytes(32, "big")
        else:
            signature = private.sign(message)
        return message.decode() + "." + t.b64(signature)

    def seal(self, record, *, oracle="oracle", **sign_kwargs):
        record["agent_signature"] = self.sign(self.t.body(record), "agent")
        token = self.sign(self.t.oracle_payload(record), oracle, **sign_kwargs)
        record["oracle_attestation"]["oracle_signature"] = token
        record["record_hash"] = self.t.record_digest(record)

    def select(self, record):
        self.state["head"] = self.t.head_binding(record)

    def continue_chain(self):
        self.next["previous_hash"] = self.genesis["record_hash"]
        self.seal(self.next)
        self.select(self.next)
        self.state.update(predecessor=deepcopy(self.genesis), predecessor_context=deepcopy(self.context))

    def checkpoint(self):
        t, birth = self.t, self.genesis
        return dict(
            checkpoint_version=t.MIGRATION_TYPE, checkpoint_id="transfer-1",
            agent_id=birth["agent_id"], zone_id=birth["zone_id"], issued_at="2026-09-06T11:59:00Z",
            expires_at="2026-09-06T12:01:00Z", legacy_chain_id="legacy", legacy_sequence=9,
            legacy_record_hash=t.digest({"legacy": "head"}, 2),
            legacy_archive_digest=t.digest_bytes(b"original archive", self.level),
            new_chain_id=birth["chain_id"], new_genesis_record_id=birth["record_id"],
            new_genesis_timestamp=birth["timestamp"], conformance_level=self.level,
            evaluation_profile_digest=self.context["trusted_profile_digest"],
            approved_state=deepcopy(birth["current_state"]),
            revalidation_evidence_digest=t.digest_bytes(b"independent revalidation", self.level),
        )

    def migrate(self, checkpoint, *, kid="migration", digest_level=None, purpose=None):
        token = self.sign(checkpoint, kid, purpose=purpose)
        digest = self.t.digest_bytes(token.encode(), digest_level or self.level)
        self.genesis["migration_checkpoint"] = digest
        self.seal(self.genesis)
        self.select(self.genesis)
        self.state["migration"] = dict(
            token=token, checkpoint_digest=digest, approved_state=deepcopy(self.genesis["current_state"]),
            activated_at="2026-09-06T12:00:01Z",
        )

    def resolve(self, *, expected_context_bytes, checked_at):
        if self.unavailable:
            raise TrajectoryStateUnavailable()
        born = self.state["predecessor"] or self.state["head"]
        return AuthenticatedTrajectoryContext(
            self.t.canonical(self.state), self.t.canonical(self.keys), b"modeled registry snapshot",
            None if born is None or self.bond is None else AuthenticatedGenesisSponsorship(
                born.get("record_hash"), self.bond, self.bond_context, sponsor_ial=3, sponsor_commitments=()),
        )

    def verify(self, record=None, *, healthy=True):
        raw = self.t.canonical(self.genesis if record is None else record)
        return self.verifier.verify(raw, now=_NOW, clock_healthy=healthy)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class AdjacentContinuityTests(unittest.TestCase):
    """KTP-IDENTITY continuity rules for an adjacent pair of signed records."""

    LIMITS = dict(id="urn:test:continuity", version=1, formula="adjacent-record-continuity-v1",
                  maximum_transaction_rate=2, minimum_traversal_seconds=[dict({"from": "a", "to": "b"}, seconds=10)])

    def chain(self, *, seconds=20, velocity=1, limits=LIMITS, **state):
        from dataclasses import replace
        from datetime import datetime, timedelta
        chain = Chain()
        birth = chain.genesis["current_state"]
        birth.update(location="a", generation=0, lineage="sponsored")
        chain.seal(chain.genesis)
        chain.next.update(previous_state=deepcopy(birth), current_state={**birth, **state}, velocity=velocity)
        at = (datetime.fromisoformat(chain.genesis["timestamp"].replace("Z", "+00:00"))
              + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")
        chain.next["timestamp"] = at
        chain.next["oracle_attestation"]["attestation_time"] = at
        chain.continue_chain()
        if limits is not None:
            chain.verifier = replace(chain.verifier, continuity_profile_bytes=chain.t.canonical(limits))
        return chain

    def check(self, reason, **options):
        chain = self.chain(**options)
        result = chain.verify(chain.next)
        self.assertEqual(result.reason, reason, options)
        return result

    def test_generation_and_lineage_must_follow_from_the_predecessor(self):
        for limits in (None, self.LIMITS):
            for state in (dict(generation=7, lineage="guarantor"), dict(generation=2),
                          dict(generation=1, lineage="independent")):
                self.check("TRAJECTORY_INVALID", limits=limits, **state)

    def test_configured_rate_and_traversal_limits_are_enforced(self):
        self.assertTrue(self.check("TRAJECTORY_VERIFIED").continuity_checked)
        self.check("TRAJECTORY_VERIFIED", location="b", seconds=10)
        self.check("TRAJECTORY_INVALID", location="b", seconds=9)
        self.check("TRAJECTORY_INVALID", location="undeclared", seconds=5000)
        self.check("TRAJECTORY_INVALID", velocity=2.5)
        self.check("TRAJECTORY_INVALID", seconds=0.25)

    def test_missing_limits_are_reported_and_never_read_as_checked(self):
        result = self.check("TRAJECTORY_VERIFIED", limits=None, location="undeclared", velocity=1000)
        self.assertFalse(result.continuity_checked)
        chain = self.chain()
        chain.unavailable = True
        self.assertFalse(chain.verify(chain.next).continuity_checked)

    def test_limits_profile_is_closed(self):
        for change in (dict(maximum_transaction_rate=0), dict(maximum_transaction_rate=True), dict(formula="other"),
                       dict(extra=1), dict(minimum_traversal_seconds=self.LIMITS["minimum_traversal_seconds"] * 2),
                       dict(minimum_traversal_seconds=[dict({"from": "a", "to": "a"}, seconds=1)])):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                self.chain(limits={**self.LIMITS, **change})


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class TaggedTrajectoryLifecycleTests(unittest.TestCase):
    def assert_invalid(self, result):
        self.assertEqual(result.reason, "TRAJECTORY_INVALID")
        self.assertIsNone(result.record_hash)
        self.assertIsNone(result.canonical_record_bytes)

    def test_T01_T02_T03_independently_selected_head(self):
        self.assertEqual(hashlib.sha256(_RAW).hexdigest(), "123c4956ae910651e1d43ba1f22f69af44593609fb79529bfcc1e45b90314162")
        chain = Chain()
        head = chain.state["head"]
        self.assertEqual(chain.verify().reason, "TRAJECTORY_VERIFIED")
        for partial in (None, {"commit_intent": head["commit_intent"]}):
            chain.state["head"] = partial
            self.assert_invalid(chain.verify())
        changes = {
            "record-version": ("record_version", "legacy"), "agent": ("agent_id", "other-agent"),
            "zone": ("zone_id", "other-zone"), "chain": ("chain_id", "other-chain"),
            "sequence": ("sequence", 1), "predecessor": ("previous_hash", head["record_hash"]),
            "commit-intent": ("commit_intent", head["record_hash"]),
            "final-record-hash": ("record_hash", head["commit_intent"]),
        }
        for mismatch in _GIVEN["T03"]["mismatchCases"]:
            with self.subTest(mismatch=mismatch):
                field, value = changes[mismatch]
                chain.state["head"] = {**head, field: value}
                self.assert_invalid(chain.verify())

    def test_T04_T05_recovery_cannot_replace_an_envelope_for_the_same_intent(self):
        chain = Chain()
        chain.add_key("other", chain.t.ORACLE_TYPE, "oracle-test", "Ed25519")
        replacement = deepcopy(chain.genesis)
        chain.seal(replacement, oracle="other")
        first = chain.verify()
        self.assertEqual(first.reason, "TRAJECTORY_VERIFIED")
        self.assertEqual(chain.t.commit_intent(replacement), first.commit_intent)
        self.assertNotEqual(replacement["record_hash"], first.record_hash)
        self.assert_invalid(chain.verify(replacement))
        # A fresh verifier resolving the original head must reach the same result.
        chain.verifier = chain.install(chain.verifier.expected_context_bytes)
        self.assert_invalid(chain.verify(replacement))
        chain.select(replacement)
        self.assertEqual(chain.verify(replacement).reason, "TRAJECTORY_VERIFIED")

    def test_T07_authenticated_predecessor(self):
        chain = Chain()
        chain.continue_chain()
        self.assertEqual(chain.verify(chain.next).reason, "TRAJECTORY_VERIFIED")
        changes = {
            "wrong-previous-hash": dict(previous_hash=chain.next["record_hash"]),
            "previous-state-mismatch": dict(previous_state={**chain.next["previous_state"], "e_base": 19}),
            "sequence-gap": dict(sequence=3), "nonincreasing-timestamp": dict(timestamp=chain.genesis["timestamp"]),
        }
        for failure in _GIVEN["T07"]["failureCases"]:
            with self.subTest(failure=failure):
                record = {**deepcopy(chain.next), **changes[failure]}
                chain.seal(record)
                chain.select(record)
                self.assert_invalid(chain.verify(record))

    def test_T08_candidate_cannot_install_its_own_trust(self):
        chain = Chain()
        chain.genesis["action"]["details"].update(
            keys=deepcopy(chain.keys), profile=chain.context, head=chain.state["head"],
        )
        chain.seal(chain.genesis)
        chain.select(chain.genesis)
        self.assertEqual(chain.verify().reason, "TRAJECTORY_VERIFIED")
        chain.keys.clear()
        self.assert_invalid(chain.verify())
        chain.unavailable = True
        self.assertEqual(chain.verify().reason, "TRAJECTORY_UNAVAILABLE")

    def test_T09_T17_no_legacy_fallback_or_floor_rollback(self):
        chain = Chain()
        self.assertEqual(chain.context["minimum_record_format"], _GIVEN["T09"]["trustedFormatFloor"])
        for mode in _GIVEN["T09"]["inputCases"]:
            with self.subTest(mode=mode):
                record = deepcopy(chain.genesis)
                if mode == "missing-version":
                    del record["record_version"]
                elif mode == "unknown-version":
                    record["record_version"] = "unknown"
                else:
                    record["record_version"] = "ktp-trajectory-v2"
                    if mode == "caller-requests-archive-mode":
                        record["action"]["details"]["archive_mode"] = True
                chain.seal(record)
                self.assert_invalid(chain.verify(record))
        chain.state["context"]["minimum_record_format"] = "ktp-trajectory-v2"
        self.assertEqual(chain.verify().reason, "TRAJECTORY_UNAVAILABLE")
        with self.assertRaises(ValidationError):
            chain.install(chain.t.canonical(chain.state["context"]))

    def test_T11_T12_approval_and_independent_revalidation(self):
        chain = Chain()
        chain.add_key("candidate", chain.t.MIGRATION_TYPE, "candidate", "Ed25519")
        chain.migrate(chain.checkpoint(), kid="candidate")
        del chain.keys["candidate"]
        self.assert_invalid(chain.verify())
        chain.migrate(chain.checkpoint())
        self.assertEqual(chain.verify().reason, "TRAJECTORY_VERIFIED")
        chain.state["migration"]["approved_state"] = None
        self.assert_invalid(chain.verify())

    def test_T13_exact_migration_target(self):
        chain = Chain()
        changes = {
            "new-agent": dict(agent_id="new-agent"), "new-zone": dict(zone_id="new-zone"),
            "new-chain": dict(new_chain_id="new-chain"), "genesis-record-id": dict(new_genesis_record_id="new"),
            "genesis-timestamp": dict(new_genesis_timestamp="2026-09-06T12:00:00.100Z"),
            "profile": dict(evaluation_profile_digest=chain.t.digest({}, 2)), "level": dict(conformance_level=1),
            "approved-state": dict(approved_state={**chain.genesis["current_state"], "e_base": 19}),
            "checkpoint-digest": {},
        }
        for mismatch in _GIVEN["T13"]["mismatchCases"]:
            with self.subTest(mismatch=mismatch):
                chain.migrate({**chain.checkpoint(), **changes[mismatch]})
                if mismatch == "checkpoint-digest":
                    chain.state["migration"]["checkpoint_digest"] = chain.t.digest({}, 2)
                self.assert_invalid(chain.verify())

    def test_T14_T15_T19_activation_interval_and_historical_verification(self):
        chain = Chain()
        checkpoint = chain.checkpoint()
        chain.migrate(checkpoint)
        activation = chain.state["migration"]
        self.assertLess(chain.t.instant(checkpoint["expires_at"]).timestamp(), _NOW)
        historical = chain.verify()
        self.assertEqual(historical.reason, "TRAJECTORY_VERIFIED")
        self.assertEqual(historical.record_hash, chain.state["head"]["record_hash"])
        self.assertEqual(historical.commit_intent, chain.state["head"]["commit_intent"])
        self.assertEqual(json.loads(historical.authenticated_state_bytes)["migration"], activation)
        times = {
            "before-issued-at": "2026-09-06T11:58:59Z", "at-expiration": checkpoint["expires_at"],
            "after-expiration": "2026-09-06T12:01:01Z", "invalid-time": "2026-09-31T12:00:01Z",
            "clock-rollback": activation["activated_at"],
        }
        for failure in _GIVEN["T14"]["failureCases"]:
            with self.subTest(failure=failure):
                activation["activated_at"] = times[failure]
                if failure == "clock-rollback":
                    self.assertEqual(chain.verify(healthy=False).reason, "TRAJECTORY_UNAVAILABLE")
                else:
                    self.assert_invalid(chain.verify())

    def test_T16_reissued_checkpoint_cannot_replace_pinned_lineage_activation(self):
        chain = Chain()
        chain.add_key("rotated", chain.t.MIGRATION_TYPE, "incumbent", "Ed25519")
        checkpoint = chain.checkpoint()
        chain.migrate(checkpoint)
        pinned = chain.state["migration"]["checkpoint_digest"]
        changes = {
            "new-checkpoint-id": dict(checkpoint_id="replacement"), "resigned-checkpoint": {},
            "different-new-chain": dict(new_chain_id="other-chain"), "older-legacy-head": dict(legacy_sequence=8),
            "process-restart": dict(checkpoint_id="replacement"),
        }
        for replay in _GIVEN["T16"]["replayCases"]:
            with self.subTest(replay=replay):
                if replay == "process-restart":
                    chain.verifier = chain.install(chain.verifier.expected_context_bytes)
                chain.migrate({**checkpoint, **changes[replay]}, kid="rotated" if replay == "resigned-checkpoint" else "migration")
                self.assertNotEqual(chain.genesis["migration_checkpoint"], pinned)
                chain.state["migration"]["checkpoint_digest"] = pinned
                self.assert_invalid(chain.verify())

    def test_T18_migrated_genesis_requires_activation_even_as_predecessor(self):
        chain = Chain()
        chain.migrate(chain.checkpoint())
        chain.unavailable = True
        self.assertEqual(chain.verify().reason, "TRAJECTORY_UNAVAILABLE")
        chain.unavailable = False
        activation = chain.state["migration"]
        for record in (chain.genesis, chain.next):
            if record is chain.next:
                chain.continue_chain()
            chain.state["migration"] = activation
            self.assertEqual(chain.verify(record).reason, "TRAJECTORY_VERIFIED")
            for missing in (None, {**activation, "token": None}, {**activation, "approved_state": None}):
                with self.subTest(sequence=record["sequence"], activation=missing is not None):
                    chain.state["migration"] = missing
                    self.assert_invalid(chain.verify(record))

    def test_T20_T21_preserve_historical_hash_but_enforce_new_level_three_bindings(self):
        chain = Chain(level=_GIVEN["T20"]["targetLevel"])
        checkpoint = chain.checkpoint()
        chain.migrate(checkpoint)
        result = chain.verify()
        self.assertEqual(result.reason, "TRAJECTORY_VERIFIED")
        self.assertTrue(result.record_hash.startswith("sha384:"))
        token = json.loads(result.authenticated_state_bytes)["migration"]["token"]
        preserved = json.loads(chain.t.unb64(token.split(".")[1]))
        self.assertEqual(preserved["legacy_record_hash"], checkpoint["legacy_record_hash"])
        self.assertTrue(preserved["legacy_record_hash"].startswith("sha256:"))
        fields = {
            "new-archive-sha256": "legacy_archive_digest", "evaluation-profile-sha256": "evaluation_profile_digest",
            "revalidation-evidence-sha256": "revalidation_evidence_digest",
        }
        for failure in _GIVEN["T21"]["failureCases"]:
            with self.subTest(failure=failure):
                if failure in fields:
                    chain.migrate({**checkpoint, fields[failure]: chain.t.digest({}, 2)})
                elif failure == "checkpoint-binding-sha256":
                    chain.migrate(checkpoint, digest_level=2)
                else:
                    curve = {"ES256-signature": "P-256", "Ed25519-signature": "Ed25519"}[failure]
                    for level in (2, 3):
                        candidate = Chain(level)
                        candidate.add_key("weak", candidate.t.MIGRATION_TYPE, "incumbent", curve)
                        candidate.migrate(candidate.checkpoint(), kid="weak")
                        if level == 2:
                            self.assertEqual(candidate.verify().reason, "TRAJECTORY_VERIFIED")
                        else:
                            self.assert_invalid(candidate.verify())
                    continue
                self.assert_invalid(chain.verify())

    def test_T22_purpose_separation_with_identical_public_keys(self):
        for role in ("oracle", "migration"):
            with self.subTest(role=role):
                chain = Chain()
                chain.keys[role]["x"] = chain.keys["agent"]["x"]
                chain.signers[role] = chain.signers["agent"]
                chain.migrate(chain.checkpoint())
                self.assertEqual(chain.verify().reason, "TRAJECTORY_VERIFIED")
                if role == "migration":
                    chain.migrate(chain.checkpoint(), purpose=chain.t.AGENT_TYPE)
                else:
                    chain.seal(chain.genesis, purpose=chain.t.AGENT_TYPE)
                    chain.select(chain.genesis)
                self.assert_invalid(chain.verify())

    def test_T26_null_reference_cannot_override_known_migration(self):
        chain = Chain()
        chain.migrate(chain.checkpoint())
        chain.genesis["migration_checkpoint"] = _GIVEN["T26"]["migrationCheckpoint"]
        chain.seal(chain.genesis)
        chain.select(chain.genesis)
        self.assert_invalid(chain.verify())
        chain.continue_chain()
        self.assert_invalid(chain.verify(chain.next))

    def test_T27_head_comparison_cannot_replace_signature_verification(self):
        chain = Chain()
        chain.migrate(chain.checkpoint())
        chain.seal(chain.genesis, signer="agent")
        chain.select(chain.genesis)
        chain.t.verify_head_binding(chain.genesis, chain.state["head"])
        self.assert_invalid(chain.verify())

    def test_first_successor_verifies_activation_under_historical_genesis_profile(self):
        chain = Chain(level=1)
        chain.migrate(chain.checkpoint())
        upgraded = dict(chain.context, trusted_level=2, trusted_profile_digest=chain.t.digest({"upgrade": 2}, 2))
        chain.next.update(conformance_level=2, evaluation_profile_digest=upgraded["trusted_profile_digest"])
        chain.continue_chain()
        chain.state["context"] = upgraded
        chain.verifier = chain.install(chain.t.canonical(upgraded))
        self.assertEqual(chain.verify(chain.next).reason, "TRAJECTORY_VERIFIED")
        chain.state["migration"]["activated_at"] = "2026-09-06T12:00:59Z"
        self.assert_invalid(chain.verify(chain.next))
        chain.state["migration"]["activated_at"] = "2026-09-06T12:00:00Z"
        self.assert_invalid(chain.verify(chain.next))

    def test_new_migration_bindings_use_the_target_levels_exact_digest(self):
        for level in (1, 2):
            chain = Chain(level)
            checkpoint = chain.checkpoint()
            # Historical evidence retains its original algorithm at every level.
            checkpoint["legacy_record_hash"] = chain.t.digest({}, 3)
            chain.migrate(checkpoint)
            self.assertEqual(chain.verify().reason, "TRAJECTORY_VERIFIED")
            for field in ("legacy_archive_digest", "revalidation_evidence_digest"):
                with self.subTest(level=level, field=field):
                    chain.migrate({**checkpoint, field: chain.t.digest({}, 3)})
                    self.assert_invalid(chain.verify())
