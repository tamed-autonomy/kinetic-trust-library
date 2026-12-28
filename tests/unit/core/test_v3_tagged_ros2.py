"""Run the seven official ROS2 kinetic-envelope cases on the native envelope.

The suite's profile, not this package, turns speed, force and torque into a
demand and the sensed surroundings into a capacity. ``measure`` below is the
open reference profile of kinetic-envelope.md, "Reference profile (ROS2,
informative)", scaled by 60 so that every value is an exact decimal. The
Library is under test for what follows: the margin, the supervision and the
clamp for an estimated capacity. ``tightenedAtMost`` binds the provider that
proposes the tighter speed, so it is not checked here.
"""

from decimal import Decimal
import hashlib
import json
from pathlib import Path
import unittest

from kinetic_trust_library import NativeEnvelopeThresholds, project_comparable_envelope


SUITE = Path(__file__).parents[3] / "spec/proposals/ros2-reference-v0.1.json"
SUITE_SHA256 = "fbb11fefe441c10154c5bf99bd88b63d79a6885b5b1f3a70852f83d325a8b024"
THRESHOLDS = NativeEnvelopeThresholds("0", "0.15", "0.33", "0.5")
OUTCOMES = {
    "stable": "allow", "metacognitive": "escalate", "assisted": "escalate",
    "regulated": "escalate", "silent_veto": "deny",
}


def measure(context):
    demand = max(
        context.get("currentVelocityMps", 0) * 40,
        context.get("currentForceNewtons", 0) * Decimal("0.4"),
        context.get("currentTorqueNm", 0) * Decimal("1.5"),
    )
    capacity = 60 * min(max(context["nearestObstacleMeters"], Decimal(0)), Decimal(1))
    if context["humanDetected"]:
        capacity *= Decimal("0.5")
    if context["trajectoryNovel"]:
        capacity *= Decimal("0.6")
    return demand, capacity, not context["trajectoryNovel"]


class TaggedROS2Tests(unittest.TestCase):
    def test_the_seven_tagged_cases(self):
        raw = SUITE.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), SUITE_SHA256)
        vectors = json.loads(raw, parse_float=Decimal, parse_int=Decimal)["vectors"]
        self.assertEqual(len(vectors), 7)
        for vector in vectors:
            with self.subTest(case=vector["id"]):
                demand, capacity, known = measure(vector["request"]["physicalContext"])
                result = project_comparable_envelope(
                    demand=demand, decision_capacity=capacity, capacity_known=known,
                    thresholds=THRESHOLDS,
                )
                expected = vector["expect"]
                self.assertEqual(result.supervision, expected["supervision"])
                self.assertEqual(OUTCOMES[result.supervision], expected["decision"])
                self.assertEqual(result.capacity_known, expected["capacityKnown"])
                if demand > capacity:
                    # KTP keeps no margin for an action beyond capacity.
                    self.assertIsNone(result.margin)
                    self.assertEqual(expected["policyCode"], "KINETIC_CAPACITY_EXCEEDED")
                else:
                    self.assertAlmostEqual(result.margin, expected["referenceMargin"], places=3)


if __name__ == "__main__":
    unittest.main()
