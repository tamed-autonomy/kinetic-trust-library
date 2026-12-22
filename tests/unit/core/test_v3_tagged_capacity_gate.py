"""Execute the immutable RFC v3.0.0 capacity cases on the native envelope."""

from decimal import Decimal
import json
from pathlib import Path
import unittest

from kinetic_trust_library import NativeEnvelopeThresholds, ValidationError, project_comparable_envelope


def check_capacity_vectors(test, selected=None, level_expectations=None):
    path = Path(__file__).parents[3] / "spec/proposals/capacity-gate-v1.json"
    ranks = ("stable", "metacognitive", "assisted", "regulated", "silent_veto")
    vectors = {item["id"]: item for item in json.loads(path.read_text(), parse_float=Decimal)["vectors"]}
    for case in vectors if selected is None else (selected,):
        vector = vectors[case]
        given, expected = vector["given"], vector["expect"]
        if level_expectations is not None:
            for name, value in level_expectations.items():
                test.assertEqual(expected[name], value)
        malformed = vector.get("malformedInputs", {})
        trials = [(None, None)] if not malformed else [
            (field, value) for field, values in malformed.items() for value in values
        ]
        for field, value in trials:
            with test.subTest(case=vector["id"], malformed=value):
                inputs = dict(given)
                if field is not None:
                    inputs[field] = Decimal(value)
                pair = inputs.get("envelope_thresholds")

                def evaluate():
                    thresholds = None
                    if pair is not None:
                        veto, allow = pair["m_veto"], pair["m_allow"]
                        # These vectors specify only the outer thresholds.
                        thresholds = NativeEnvelopeThresholds(
                            veto, (2 * veto + allow) / 3, (veto + 2 * allow) / 3, allow,
                        )
                    return project_comparable_envelope(
                        demand=inputs.get("A"), decision_capacity=inputs.get("E"),
                        capacity_known=inputs["capacityKnown"], thresholds=thresholds,
                        prior_supervision=inputs.get("existingSupervision", "stable"),
                    )

                if (expected.get("profileAccepted") is False or field is not None
                        or any(inputs.get(name) is None or inputs[name] < 0 for name in ("A", "E"))):
                    with test.assertRaises(ValidationError):
                        evaluate()
                    continue
                result = evaluate()
                test.assertEqual(result.capacity_known, inputs["capacityKnown"])
                if "supervision" in expected:
                    test.assertEqual(result.supervision, expected["supervision"])
                if "minimumSupervision" in expected:
                    test.assertGreaterEqual(ranks.index(result.supervision), ranks.index(expected["minimumSupervision"]))
                if "marginPresent" in expected:
                    test.assertEqual(result.margin is not None, expected["marginPresent"])


class TaggedCapacityGateTests(unittest.TestCase):
    def test_v3_capacity_vectors(self):
        check_capacity_vectors(self)
