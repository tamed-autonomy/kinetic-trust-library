"""An Oracle signing key lives at most two years (KTP-CRYPTO, Oracle Signing Keys)."""
import unittest
from datetime import datetime, timezone
from importlib.util import find_spec

from kinetic_trust_library.v3.trust_proof_time import trust_proof_time_valid

DAY = 86400


def at(text):
    return int(datetime.fromisoformat(text + "+00:00").timestamp())


# Two calendar years from the first date end at the second.
TWO_YEARS = (("2025-01-01T00:00:00", "2027-01-01T00:00:00"),  # KTP-CRYPTO's own example, 730 days
             ("2027-01-01T00:00:00", "2029-01-01T00:00:00"),  # 731 days, because 2028 has a leap day
             ("2026-03-01T12:30:15", "2028-03-01T12:30:15"),
             ("2028-02-29T06:00:00", "2030-02-28T06:00:00"))  # no 29 February to end on


class ProofKeyLifeTests(unittest.TestCase):
    def valid(self, start, end):
        return trust_proof_time_valid(dict(iat=start + 100, exp=start + 110), now=start + 100, clock_healthy=True,
                                      key_not_before=start, key_not_after=end)

    def test_a_proof_key_is_limited_to_two_calendar_years(self):
        for start, end in TWO_YEARS:
            with self.subTest(start=start):
                self.assertTrue(self.valid(at(start), at(end)))
                self.assertFalse(self.valid(at(start), at(end) + 1))
        self.assertFalse(self.valid(900, 900 + 100 * 365 * DAY))

    def test_a_date_that_no_calendar_holds_is_refused(self):
        last = at("9997-12-31T00:00:00")
        self.assertTrue(self.valid(last, last + DAY))
        for start in (at("9998-01-01T00:00:00"), 2**53 - 1 - DAY):
            self.assertFalse(self.valid(start, start + DAY))


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class AttestationKeyLifeTests(unittest.TestCase):
    def verify(self, purpose, *, extra=0, years=2):
        from tests.unit.core.test_v3_tagged_trajectory_lifecycle import Chain
        from kinetic_trust_library.v3.trajectory import _seconds
        chain = Chain()
        born = int(_seconds(chain.genesis["timestamp"]))
        start = datetime.fromtimestamp(born - 10, timezone.utc)
        end = int(start.replace(year=start.year + years).timestamp())
        for key in chain.keys.values():
            if key["purpose"] == purpose:
                key.update(not_before=born - 10, not_after=end + extra)
        return chain.verify().reason

    def test_a_trajectory_attestation_key_has_the_same_limit(self):
        from kinetic_trust_library.v3 import _trajectory_reference as reference
        self.assertEqual(self.verify(reference.ORACLE_TYPE), "TRAJECTORY_VERIFIED")
        self.assertEqual(self.verify(reference.ORACLE_TYPE, extra=1), "TRAJECTORY_INVALID")

    def test_an_agent_key_follows_the_agent_instead(self):
        from kinetic_trust_library.v3 import _trajectory_reference as reference
        self.assertEqual(self.verify(reference.AGENT_TYPE, years=20), "TRAJECTORY_VERIFIED")


if __name__ == "__main__":
    unittest.main()
