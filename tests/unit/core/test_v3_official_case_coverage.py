"""The list of official cases that are not run must match what the tests leave out."""
from pathlib import Path
import re
import unittest

from tests.unit.core import (
    _v3_readiness_lifecycle, test_v3_tagged_hand_back, test_v3_tagged_outage_safety, test_v3_tagged_person_standing,
    test_v3_tagged_privacy, test_v3_tagged_transport,
)

PAGE = Path(__file__).parents[3] / "docs/traceability/ktp-v3-suite-inventory.md"
LEFT_OUT = {
    "outage-safety-v1.json": test_v3_tagged_outage_safety.EMERGENCY_CASES,
    "native-transport-v1.json": test_v3_tagged_transport.DEPLOYMENT_ONLY,
    "readiness-lifecycle-v1.json": set(_v3_readiness_lifecycle.DEPLOYMENT_CASES),
    "hand-back-v1.json": set(test_v3_tagged_hand_back.DEPLOYMENT_ONLY),
    "person-standing-v1.json": set(test_v3_tagged_person_standing.PRODUCT),
    "human-privacy-lifecycle-v1.json": {case[:3] for case in test_v3_tagged_privacy.PRODUCT_ONLY},
}


class OfficialCaseCoverageTests(unittest.TestCase):
    def test_the_inventory_lists_exactly_the_cases_that_are_not_run(self):
        section = PAGE.read_text(encoding="utf-8").split("## Cases that are not run\n")[1].split("\n## ")[0]
        rows = [line.split("|")[1:3] for line in section.splitlines() if line.startswith("| `")]
        listed = {suite.strip(" `"): cases.replace("`", "").strip() for suite, cases in rows}
        self.assertEqual(listed.pop("oracle-consensus-v1.json"), "all 32")
        self.assertEqual({suite: set(re.split(", ", cases)) for suite, cases in listed.items()}, LEFT_OUT)

    def test_every_emergency_and_ordinary_outage_case_is_accounted_for(self):
        """The ordinary cases are the ones that the outage tests run by name."""
        source = Path(test_v3_tagged_outage_safety.__file__).read_text(encoding="utf-8")
        ran = set(re.findall(r'"(O\d\d)"', source))
        self.assertEqual(ran | test_v3_tagged_outage_safety.EMERGENCY_CASES, test_v3_tagged_outage_safety._CASES.keys())
        self.assertFalse(ran & test_v3_tagged_outage_safety.EMERGENCY_CASES)


if __name__ == "__main__":
    unittest.main()
