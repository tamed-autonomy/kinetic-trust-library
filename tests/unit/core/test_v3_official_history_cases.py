"""Official readiness and trajectory cases that need an agent's own history.

Each check covers the Library's part of the case. Atomic reservation, durable
storage and the archive itself stay with the deployment.
"""
from copy import deepcopy
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError

_SPEC = Path(__file__).parents[3] / "spec/proposals"
INSTALLED = all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography"))


def official(suite, case):
    return next(one for one in json.loads((_SPEC / suite).read_bytes())["vectors"] if one["id"] == case)


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class OfficialReadinessHistoryCases(unittest.TestCase):
    def test_R02_invalid_historical_claim(self):
        self.assertIn("preserve the original record", official("readiness-lifecycle-v1.json", "R02-invalid-historical-claim")["expected"])
        from tests.unit.core._v3_trajectory_history import NOW
        from tests.unit.core.test_v3_resilience_attestation import Attesting
        attesting = Attesting(0.5, 0.9)
        original = attesting.all()
        before = attesting.verify(original)
        attesting.corrections = [dict(attestation_id=json.loads(original[1])["attestation_id"], recorded_at=NOW,
                                      authority="urn:fixture:reviewer", reason="misattributed")]
        after = attesting.verify(original)
        self.assertEqual((before.reason, after.reason), ("RESILIENCE_HISTORY_VERIFIED",) * 2)
        self.assertLess(after.resilience.score, before.resilience.score)
        self.assertEqual(after.corrected, (json.loads(original[1])["attestation_id"],))
        # The correction is added. The attestation and the record it copies stay as they were.
        self.assertEqual(attesting.all(), original)

    def test_R04_no_fictitious_crisis_credit(self):
        self.assertIn("simulation does not manufacture", official("readiness-lifecycle-v1.json", "R04-no-fictitious-crisis-credit")["expected"])
        from tests.unit.core.test_v3_resilience_attestation import Attesting
        attesting = Attesting(0.9)
        self.assertEqual(attesting.issue(1).reason, "RESILIENCE_ATTESTATION_SIGNED")
        for simulated in (dict(friction_measured=False), dict(zone_wide=False)):
            attesting.facts, attesting.calls = simulated, 0
            with self.subTest(simulated=simulated), self.assertRaises(ValidationError):
                attesting.issue(1)
            self.assertEqual(attesting.calls, 0)

    def test_R26_concurrent_budget_and_replay(self):
        self.assertIn("does not replenish", official("readiness-lifecycle-v1.json", "R26-concurrent-budget-and-replay")["expected"])
        from tests.unit.core._v3_native_fixture import NativeDeployment
        installed = NativeDeployment()
        installed.accepted = set()
        self.assertEqual([installed.evaluate().reason for _ in range(2)], ["NATIVE_PREREQUISITES_VALID", "RB_REPLAY"])

    def test_R27_complete_signed_log(self):
        self.assertIn("action.details.readiness", official("readiness-lifecycle-v1.json", "R27-complete-signed-log")["expected"])
        from tests.unit.core.test_v3_trajectory_issuance import Issuing
        issuing = Issuing(3)
        signed = issuing.append()
        record = json.loads(signed.record_bytes)
        self.assertEqual(issuing.t.canonical(record["action"]["details"]["readiness"]), issuing.readiness.decision_bytes)
        self.assertEqual(issuing.t.head_binding(record), json.loads(signed.head_bytes))
        verified = issuing.history.verify()
        self.assertEqual((verified.reason, verified.record_hashes[-1]), ("TRAJECTORY_CHAIN_VERIFIED", signed.record_hash))
        # Both signatures cover the sidecar, so nobody can exchange it afterwards.
        issuing.history.records[-1]["action"]["details"]["readiness"] = {"decision_version": "exchanged"}
        self.assertEqual(issuing.history.verify().reason, "TRAJECTORY_CHAIN_INVALID")


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class OfficialTrajectoryCases(unittest.TestCase):
    def expect(self, case):
        return official("trajectory-lifecycle-v3.json", case)["expect"]

    def test_T10_resign_legacy_unsigned_state(self):
        self.assertIs(self.expect("T10-resign-legacy-unsigned-state")["standingCarryForwardAccepted"], False)
        from tests.unit.core.test_v3_tagged_trajectory_lifecycle import Chain
        chain = Chain()
        chain.genesis["current_state"].update(e_base=19)
        chain.migrate(chain.checkpoint())
        self.assertEqual(chain.verify().reason, "TRAJECTORY_VERIFIED")
        # Fresh signatures and even an approved checkpoint do not replace the independent revalidation.
        activation = chain.state["migration"]
        for unverified in (dict(activation, approved_state=None), None):
            chain.state["migration"] = unverified
            result = chain.verify()
            self.assertEqual((result.reason, result.record_hash), ("TRAJECTORY_INVALID", None))

    def test_T23_concurrent_migration_activation(self):
        from tests.unit.core.test_v3_trajectory_issuance import Issuing
        issuing = Issuing().begin()
        issuing.sponsored = False
        issuing.history.records.append(issuing.template)
        issuing.history.migrate()
        issuing.history.records.pop()
        activation = dict(issuing.history.migration)
        del activation["activated_at"]
        issuing.migration = activation
        proposed = issuing.propose(issuing.next())
        accepted = 0
        for position_free in (True, False):  # The deployment reserves the lineage for one of the two.
            issuing.signing_state = dict(position_free=position_free)
            try:
                issuing.cosign(proposed)
                accepted += 1
            except ValidationError as error:
                self.assertIn("already signed or committed", str(error))
        self.assertEqual(accepted, self.expect("T23-concurrent-migration-activation")["maximumAcceptedSuccessors"])

    def test_T24_membership_changes_during_migration(self):
        self.assertIs(self.expect("T24-membership-changes-during-migration")["migrationActivated"], False)
        from kinetic_trust_library.v3.native_capabilities import validate_native_capabilities
        from tests.unit.core._v3_native_fixture import NativeDeployment
        # No membership transition can be checked here, so a deployment with an Oracle mesh gets no signature.
        deployment = NativeDeployment().deployment
        with self.assertRaisesRegex(ValidationError, "unsupported"):
            validate_native_capabilities(dict(deployment, oracle_consensus={}))

    def test_T25_archive_preservation(self):
        expect = self.expect("T25-archive-preservation")
        from tests.unit.core.test_v3_tagged_trajectory_lifecycle import Chain
        chain = Chain()
        legacy = deepcopy(chain.genesis)
        legacy["record_version"] = "ktp-trajectory-v2"
        chain.seal(legacy)
        result = chain.verify(legacy)
        # New signatures around an old record are no v3 record. Keeping the original bytes is the archive's part.
        self.assertIs(result.reason == "TRAJECTORY_VERIFIED", expect["legacySignatureClaimUpgraded"])
        self.assertEqual((result.canonical_record_bytes, result.record_hash), (None, None))

    def test_T28_invalid_evidence_after_valid_signatures(self):
        expect = self.expect("T28-invalid-evidence-after-valid-signatures")
        from tests.unit.core.test_v3_trajectory_issuance import Issuing
        signed = Issuing(3).append()
        self.assertIs(signed.assurance != "classical_signature_only", expect["fullDeploymentConformanceEstablished"])


if __name__ == "__main__":
    unittest.main()
