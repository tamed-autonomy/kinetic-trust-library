"""Tagged v3.0.0 feed, signal, factor and sensor configuration scenarios."""

from copy import deepcopy
from dataclasses import replace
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
from kinetic_trust_library.v3.feed_evidence import FeedObservation, assess_feed, populate_signal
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
        vectors = json.loads(VECTORS.read_bytes(), parse_float=Decimal)
        config = vectors["weighted_average_cases"][0]["configuration"]
        cases = vectors["backup_admissibility_cases"]
        self.assertEqual(len(cases), 6)
        for case in cases:
            with self.subTest(case=case["id"]):
                if "feed_ids" in case:
                    mapping = deepcopy(config)
                    first, second = case["feed_ids"]
                    identities = {"a": "obs-a", "b": "obs-b", "c": "obs-c"}
                    if second not in identities:
                        mapping["feeds"].append(dict(mapping["feeds"][-1], id=second))
                        identities[second] = "obs-c"
                    mapping["aggregation_slots"][0]["alternatives"] = ["a", first]
                    mapping["aggregation_slots"][1]["alternatives"] = [second]
                    try:
                        result = aggregate_weighted_slots(mapping, {first: 0.1, second: 0.4},
                            admissible_sources=frozenset({first, second}), observation_ids=identities)
                    except ValidationError:
                        self.assertEqual(case["expected"], "reject_mapping")
                        self.assertFalse(case["unique_observation_slots"])
                        continue
                    self.assertTrue(case["unique_observation_slots"])
                else:
                    primary = FeedObservation("a", True, True, True, 800, case["last_current_value"],
                                              100, False, "primary", True)
                    backup = FeedObservation("b", True, case["current"], True, 990, case["backup_value"],
                                             100, False, "backup", case["independent"])
                    value = populate_signal((primary, backup), evaluated_at_ms=1000, clock_healthy=True,
                        denominator=1, coverage_complete=True,
                        equivalent_backups=frozenset({"b"} if case["equivalent_population"] is True else ()))
                    current = {"c": 0.4}
                    if value is not None:
                        self.assertEqual(value, case["backup_value"])
                        current["b"] = value
                    result = aggregate_weighted_slots(config, current, admissible_sources=frozenset(current),
                        observation_ids={"a": "obs-a", "b": "obs-b", "c": "obs-c"})
                self.assertEqual("populated" if result is not None else "unknown", case["expected"])

    def test_on_demand_requires_a_fresh_evaluation_response(self):
        feed = FeedObservation("primary", True, True, True, 1000, 0, 0, True, None, False)
        clock = dict(evaluated_at_ms=1000, clock_healthy=True)
        self.assertEqual(assess_feed(feed, **clock)["value"], 0)
        # A new authenticated observation for this evaluation may precede the decision.
        response = replace(feed, observed_at_ms=999)
        self.assertEqual(assess_feed(response, **clock)["observed_at_ms"], 999)
        for cached in (feed, response):
            self.assertEqual(assess_feed(replace(cached, new_response=False), **clock)["reason"], "stale")
        # A new response cannot refresh the age of a positive-threshold reading.
        old = replace(feed, observed_at_ms=900, threshold_ms=99)
        self.assertEqual(assess_feed(old, **clock)["reason"], "stale")
        for invalid in (None, True, -1, 1001):
            self.assertEqual(assess_feed(replace(feed, observed_at_ms=invalid), **clock)["reason"], "undefined")

    def test_invalid_feed_cannot_displace_an_independent_backup(self):
        clock = dict(evaluated_at_ms=1000, clock_healthy=True)
        primary = FeedObservation("a", True, True, True, 1000, 0, 5, True, "alpha", True)
        backup = replace(primary, name="b", value="0.3", independence_group="beta")
        invalid = [replace(primary, value=v) for v in
                   (None, True, [0, [0], 0], -1, 2, float("nan"), "Infinity", "bad")]
        for feed in [replace(primary, authenticated=False), *invalid]:
            with self.subTest(feed=feed):
                self.assertEqual(assess_feed(feed, **clock),
                    dict(input="a", layer="feed", state="unavailable", reason="undefined"))
                args = dict(**clock, denominator=1, coverage_complete=True, equivalent_backups=frozenset({"b"}))
                self.assertEqual(populate_signal((feed, backup), **args), Decimal("0.3"))
                self.assertIsNone(populate_signal((feed, replace(backup, independence_confirmed=False)), **args))

    def test_tagged_outcome_schema(self):
        from hashlib import sha256
        from importlib.resources import files
        from jsonschema import Draft202012Validator

        raw = files("kinetic_trust_library.v3").joinpath("schemas/evidence-state.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), "d8a789f8e3f094a5ea426b1f41a24c76676b13597fede71e2a723f999934cee8")
        validator = Draft202012Validator(json.loads(raw))
        cases = json.loads(VECTORS.read_bytes())["outcome_schema_cases"]
        self.assertEqual(len(cases), 22)
        for case in cases:
            with self.subTest(case=case["id"]):
                self.assertEqual(validator.is_valid(case["value"]), case["schemaAccepted"])

    def test_tagged_feed_to_factor_transitions(self):
        from hashlib import sha256
        from kinetic_trust_library.v3.soul import SoulGateState, SoulQueryState, assess_soul_queries

        self.assertEqual(sha256(VECTORS.read_bytes()).hexdigest(), "6b18ed9c41ffb052ad29e64f5a27e14758a748c8630eb651d9304866d5db6484")
        vectors = json.loads(VECTORS.read_bytes(), parse_float=Decimal)["vectors"]
        self.assertEqual(len(vectors), 27)
        for vector in vectors:
            with self.subTest(case=vector["id"]):
                given, expected = vector["given"], vector["expected"]
                queries = given["soul_queries"]
                if queries:
                    responses = tuple(SoulQueryState(q["id"],
                        "unanswered" if not q["answered"] or q.get("error") or not q.get("current", True)
                        else "veto" if q["veto"] else "clear") for q in queries)
                    gate = assess_soul_queries(required_frameworks=tuple(q["id"] for q in queries),
                                               responses=responses)
                    self.assertEqual(gate.state != SoulGateState.CLEAR, expected["soul"])
                    if gate.state != SoulGateState.CLEAR:
                        self.assertFalse(expected["factor_evaluated"])
                        self.assertEqual([i.record() for i in gate.undefined_inputs], expected["undefined_inputs"])
                        continue
                self.assertTrue(expected["factor_evaluated"])
                clock = {key: given[key] for key in ("evaluated_at_ms", "clock_healthy")}
                feeds = {key: FeedObservation(name=key, **{k: v for k, v in item.items()
                         if k not in ("input", "connected")}) for key, item in given["feeds"].items()}
                readings = {name: assess_feed(feed, **clock) for name, feed in feeds.items()}
                self.assertEqual(readings, expected["feeds"])
                missing = tuple(UndefinedInputState(name, "feed", item["reason"])
                                for name, item in readings.items() if item["state"] == "unavailable")
                signals = {}
                for name, rule in given["signal_rules"].items():
                    ids = rule["alternatives"]
                    value = populate_signal(tuple(feeds[i] for i in ids), **clock,
                        denominator=rule["denominator"], coverage_complete=rule.get("coverage_complete", True),
                        equivalent_backups=frozenset(ids[1:]))
                    signals[name] = value
                    record = (dict(input=name, layer="signal", state="populated", value=value) if value is not None
                              else dict(input=name, layer="signal", state="unknown", reason="undefined"))
                    self.assertEqual(record, expected["signals"][name])
                self.assertEqual(given["factor_rule"], "fixture-max-over-complete-required-subset-v1")
                required = tuple(given["required_signals"])
                values = [signals[name] for name in required]
                stress = max(values) if values and None not in values else None
                result = assess_required_factor(factor=given["factor"], required_signals=required,
                    populated_signals=signals, measured_stress=stress, feed_undefined=missing)
                self.assertEqual(result.record(), expected["factor_result"])
                self.assertEqual(result.value is not None, expected["capacityKnown"])
                self.assertEqual([i.record() for i in result.undefined_inputs], expected["undefined_inputs"])

    def test_factor_result_cannot_be_fabricated_by_caller(self):
        with self.assertRaises(TypeError):
            FactorEvidenceState("evidence_density", "observable", Decimal(0), Decimal(0), ())

    def test_redundant_backup_preserves_failed_feed_without_inventing_unknown_signal(self):
        vector = self._case("one-failed-independent-backup")
        feed_failure = UndefinedInputState("feed-a", "feed", "unanswered")
        result = assess_required_factor(
            factor="evidence_density",
            required_signals=tuple(vector["given"]["required_signals"]),
            populated_signals={"soul.temporal.action_rate": Decimal("0.2"),
                               "relational.trust.outbound_mean": Decimal("0.4")},
            measured_stress=Decimal("0.4"),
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
            populated_signals={"soul.temporal.action_rate": None,
                               "relational.trust.outbound_mean": Decimal("0.4")},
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
            populated_signals={name: 0 for name in vector["given"]["required_signals"]},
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
