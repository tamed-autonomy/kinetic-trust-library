"""An Oracle signing key lives at most two years (KTP-CRYPTO, Oracle Signing Keys)."""
import unittest
from importlib.util import find_spec

from kinetic_trust_library.v3.trust_proof_time import trust_proof_time_valid

DAY = 86400
# The longest two calendar years: 2027-01-01 to 2029-01-01 contains a leap day.
LONGEST = 731 * DAY


class ProofKeyLifeTests(unittest.TestCase):
    def valid(self, life):
        return trust_proof_time_valid(dict(iat=1000, exp=1010), now=1000, clock_healthy=True,
                                      key_not_before=900, key_not_after=900 + life)

    def test_a_proof_key_is_limited_to_two_years(self):
        self.assertTrue(self.valid(LONGEST))
        self.assertFalse(self.valid(LONGEST + 1))
        self.assertFalse(self.valid(100 * 365 * DAY))


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class AttestationKeyLifeTests(unittest.TestCase):
    def verify(self, purpose, life):
        from tests.unit.core.test_v3_tagged_trajectory_lifecycle import Chain
        from kinetic_trust_library.v3.trajectory import _seconds
        chain = Chain()
        born = int(_seconds(chain.genesis["timestamp"]))
        for key in chain.keys.values():
            if key["purpose"] == purpose:
                key.update(not_before=born - 10, not_after=born - 10 + life)
        return chain.verify().reason

    def test_a_trajectory_attestation_key_has_the_same_limit(self):
        from kinetic_trust_library.v3 import _trajectory_reference as reference
        self.assertEqual(self.verify(reference.ORACLE_TYPE, LONGEST), "TRAJECTORY_VERIFIED")
        self.assertEqual(self.verify(reference.ORACLE_TYPE, LONGEST + 1), "TRAJECTORY_INVALID")

    def test_an_agent_key_follows_the_agent_instead(self):
        from kinetic_trust_library.v3 import _trajectory_reference as reference
        self.assertEqual(self.verify(reference.AGENT_TYPE, 10 * LONGEST), "TRAJECTORY_VERIFIED")


if __name__ == "__main__":
    unittest.main()
