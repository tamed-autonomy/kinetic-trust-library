"""Factor and sensor-configuration checks against RFC PR #203, head ef4785128cab."""

import json
import unittest
from decimal import Decimal
from pathlib import Path

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.evidence_state import (
    FactorEvidenceState,
    UndefinedInputState,
    assess_required_factor,
    canonical_undefined_inputs,
)
from kinetic_trust_library.v3.sensor_config import validate_sensor_factor_config
from kinetic_trust_library.v3.sensor_slots import aggregate_weighted_slots


VECTORS = Path(__file__).parents[3] / "spec/proposals/missing-evidence-v1.json"


class ProposedMissingEvidence(unittest.TestCase):
    def test_current_sensor_configuration_cases(self):
        vectors = json.loads(VECTORS.read_text(), parse_float=Decimal)
        for case in vectors["configuration_cases"]:
            with self.subTest(case=case["id"]):
                self.assertEqual(
                    validate_sensor_factor_config(case["configuration"]),
                    case["schemaAccepted"],
                )

    def test_independence_evidence_requires_an_absolute_uri(self):
        config = {
            "dimension": "adversarial_pressure",
            "aggregation": "weighted_average",
            "feeds": [{
                "id": "node-errors", "source": "https://node.local/api/errors",
                "enabled": True, "weight": 1, "independence_group": "node",
                "independence_evidence": "urn:example:independence",
            }],
        }
        self.assertTrue(validate_sensor_factor_config(config))
        config["feeds"][0]["independence_evidence"] = "relative/path"
        self.assertFalse(validate_sensor_factor_config(config))

    def test_risk_domains_are_not_a_separate_sensor_configuration(self):
        feed = {
            "id": "node-errors",
            "source": "https://node.local/api/errors",
            "enabled": True,
            "weight": 0.3,
        }
        configuration = {
            "dimension": "adversarial_pressure",
            "feeds": [feed],
            "aggregation": "weighted_average",
        }
        self.assertTrue(validate_sensor_factor_config(configuration))
        self.assertFalse(validate_sensor_factor_config({
            **configuration,
            "risk_domains": {"node": {"weight": 1}},
        }))

    def test_independent_backup_preserves_installed_slot_weight(self):
        case=json.loads(VECTORS.read_text())["weighted_average_cases"][0]
        config=case["configuration"]
        readings=case["normalized_values"]
        self.assertTrue(validate_sensor_factor_config(config))
        for evaluation in case["evaluations"]:
            with self.subTest(current=evaluation["current"]):
                actual=aggregate_weighted_slots(config,
                    {name:readings[name] for name in evaluation["current"]},
                    admissible_sources=frozenset(evaluation["current"]),
                    observation_ids={name:name for name in readings})
                self.assertEqual(actual, Decimal(str(evaluation["expected"]["value"])))
        self.assertIsNone(aggregate_weighted_slots(config,{"c":readings["c"]},
            admissible_sources=frozenset({"c"}),
            observation_ids={name:name for name in readings}))

    def test_backup_coverage_and_cross_slot_observation_identity(self):
        from copy import deepcopy
        vectors=json.loads(VECTORS.read_text())
        config=vectors["weighted_average_cases"][0]["configuration"]
        cases={case["id"]:case for case in vectors["backup_admissibility_cases"]}
        for name in ("cooler-subset-is-not-equivalent","unknown-coverage-is-not-continuity",
                     "lower-current-complete-observation-is-admissible"):
            case=cases[name]
            eligible=frozenset({"b","c"}) if case["equivalent_population"] is True else frozenset({"c"})
            result=aggregate_weighted_slots(config,{"b":case["backup_value"],"c":0.4},
                admissible_sources=eligible,observation_ids={"a":"obs-a","b":"obs-b","c":"obs-c"})
            self.assertEqual(result is not None,case["expected"]=="populated")
        reused=deepcopy(config)
        reused["aggregation_slots"][0]["alternatives"].append("c")
        with self.assertRaises(ValidationError):
            aggregate_weighted_slots(reused,{"b":0.1,"c":0.4},
                admissible_sources=frozenset({"b","c"}),observation_ids={"a":"obs-a","b":"obs-b","c":"obs-c"})
        aliased=deepcopy(config)
        aliased["feeds"].append(dict(aliased["feeds"][-1],id="alias-c"))
        aliased["aggregation_slots"][0]["alternatives"].append("alias-c")
        with self.assertRaises(ValidationError):
            aggregate_weighted_slots(aliased,{"b":0.1,"c":0.4},
                admissible_sources=frozenset({"b","c"}),
                observation_ids={"a":"obs-a","b":"obs-b","c":"obs-c","alias-c":"obs-c"})

    def test_all_proposed_factor_boundary_projections(self):
        vectors = json.loads(VECTORS.read_text(), parse_float=Decimal)["vectors"]
        for vector in vectors:
            if not vector["expected"]["factor_evaluated"]:
                continue
            with self.subTest(case=vector["id"]):
                expected = vector["expected"]
                factor = expected["factor_result"]
                feed_failures = tuple(
                    UndefinedInputState(item["input"], item["layer"], item["state"])
                    for item in expected["undefined_inputs"]
                    if item["layer"] == "feed"
                )
                result = assess_required_factor(
                    factor=vector["given"]["factor"],
                    required_signals=tuple(vector["given"]["required_signals"]),
                    populated_signals={
                        name: state.get("value")
                        for name, state in expected["signals"].items()
                    },
                    measured_stress=factor.get("value", 0),
                    feed_undefined=feed_failures,
                )
                self.assertEqual(result.state, factor["state"])
                self.assertEqual(result.record(), factor)
                self.assertEqual(
                    result.value,
                    None if "value" not in factor else Decimal(str(factor["value"])),
                )
                self.assertEqual(
                    result.decision_stress,
                    Decimal(str(factor.get("value", factor.get("decision_stress")))),
                )
                self.assertEqual(
                    [item.record() for item in result.undefined_inputs],
                    expected["undefined_inputs"],
                )

    def test_factor_result_cannot_be_fabricated_by_caller(self):
        with self.assertRaises(TypeError):
            FactorEvidenceState("evidence_density", "observable", Decimal(0), Decimal(0), ())

    def test_redundant_backup_preserves_failed_feed_without_inventing_unknown_signal(self):
        vector = self._case("one-failed-independent-backup")
        feed_failure = UndefinedInputState("feed-a", "feed", "unanswered")
        result = assess_required_factor(
            factor="evidence_density",
            required_signals=tuple(vector["given"]["required_signals"]),
            populated_signals={name: value["value"] for name, value in vector["expected"]["signals"].items()},
            measured_stress=vector["expected"]["factor_result"]["value"],
            feed_undefined=(feed_failure,),
        )
        self.assertEqual(result.state, "observable")
        self.assertEqual(result.value, Decimal("0.4"))
        self.assertEqual(result.decision_stress, Decimal("0.4"))
        self.assertEqual([entry.record() for entry in result.undefined_inputs], vector["expected"]["undefined_inputs"])

    def test_unknown_required_signal_cannot_become_a_zero_measurement(self):
        vector = self._case("all-feeds-for-required-signal-fail")
        result = assess_required_factor(
            factor="evidence_density",
            required_signals=tuple(vector["given"]["required_signals"]),
            populated_signals={
                name: state.get("value")
                for name, state in vector["expected"]["signals"].items()
            },
            measured_stress=Decimal(0),
            feed_undefined=(
                UndefinedInputState("feed-b", "feed", "unanswered"),
                UndefinedInputState("feed-a", "feed", "unanswered"),
            ),
        )
        self.assertEqual(result.state, "unobservable")
        self.assertIsNone(result.value)
        self.assertEqual(result.decision_stress, Decimal(1))
        self.assertEqual([entry.record() for entry in result.undefined_inputs], vector["expected"]["undefined_inputs"])

    def test_empty_required_subset_is_unobservable(self):
        vector = self._case("no-factor-inputs")
        result = assess_required_factor(
            factor="evidence_density",
            required_signals=(),
            populated_signals={},
            measured_stress=Decimal(0),
        )
        self.assertEqual(result.state, "unobservable")
        self.assertIsNone(result.value)
        self.assertEqual([entry.record() for entry in result.undefined_inputs], vector["expected"]["undefined_inputs"])

    def test_genuine_zero_remains_observable(self):
        vector = self._case("genuine-zero-is-observable")
        result = assess_required_factor(
            factor="evidence_density",
            required_signals=tuple(vector["given"]["required_signals"]),
            populated_signals={name: state["value"] for name, state in vector["expected"]["signals"].items()},
            measured_stress=0,
        )
        self.assertEqual(result.state, "observable")
        self.assertEqual(result.value, 0)

    def test_query_undefined_is_distinct_and_canonical(self):
        records = canonical_undefined_inputs((
            UndefinedInputState("framework-b", "query", "unanswered"),
            UndefinedInputState("feed-a", "feed", "stale"),
            UndefinedInputState("feed-a", "feed", "stale"),
        ))
        self.assertEqual([entry.record() for entry in records], [
            {"input": "feed-a", "layer": "feed", "state": "stale"},
            {"input": "framework-b", "layer": "query", "state": "unanswered"},
        ])
        with self.assertRaises(ValidationError):
            canonical_undefined_inputs((
                UndefinedInputState("feed-a", "feed", "stale"),
                UndefinedInputState("feed-a", "feed", "absent"),
            ))

    @staticmethod
    def _case(name):
        return next(
            item for item in json.loads(VECTORS.read_text())["vectors"]
            if item["id"] == name
        )


if __name__ == "__main__":
    unittest.main()
