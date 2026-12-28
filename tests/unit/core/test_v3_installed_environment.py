"""The installed verifier turns authenticated raw readings into factor states."""
import copy
from decimal import Decimal
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError

FACTOR, OTHER = "evidence_density", "trust_trend"
SPEC = Path(__file__).parents[3] / "spec/proposals"
NOW, NOW_MS = 1030, 1030500


def independence(group):
    return dict(independence_group=group, independence_evidence="urn:fixture:independence:" + group)


@unittest.skipUnless(find_spec("rfc8785") and find_spec("jsonschema"), "install v3-proofs")
class InstalledEnvironmentTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.core._v3_declaration_fixture import declare_sources
        vectors = json.loads((SPEC / "demand-supplier-v1.json").read_text())
        self.operation = vectors["operation"]
        self.profile = declare_sources(copy.deepcopy(vectors["deployment_profile"]))
        self.signals = tuple(self.profile["risk_factors"][FACTOR]["signals"])
        self.feeds = self.profile["feeds"] = {
            f"feed-{index}": {"populates": [signal]}
            for index, signal in enumerate(s for f in self.profile["risk_factors"].values() for s in f["signals"])}

    def add_backup(self, name="backup", *, primary="alpha", group="beta"):
        """Give the first signal a second, separate feed."""
        self.feeds["feed-0"].update(independence(primary))
        self.feeds[name] = dict(populates=[self.signals[0]], **independence(group))

    def verifier(self, *, configure=None, change=None, adapter=None, stress=0):
        import rfc8785
        from kinetic_trust_library.v3.installed_environment import InstalledEnvironmentVerifier
        from tests.unit.core._v3_declaration_fixture import ModeledSensors, sensor_configurations
        return InstalledEnvironmentVerifier(rfc8785.dumps(self.profile), adapter or ModeledSensors(self.profile, stress, change),
                                            "sha256", sensor_configurations(self.profile, configure))

    def assess(self, change=None, *, evaluated_at=NOW, evaluated_at_ms=NOW_MS, clock_healthy=True, **options):
        return self.verifier(change=change, **options).evaluate(
            b"source evidence", actual_operation=self.operation, evaluated_at=evaluated_at,
            evaluated_at_ms=evaluated_at_ms, clock_healthy=clock_healthy)

    def factor(self, change=None, name=FACTOR, **options):
        return next(f for f in self.assess(change, **options).factors if f.factor == name)

    def reading(self, feed="feed-0", signal=0, **members):
        """Change what one feed reported for one of the factor's signals."""
        def change(factors):
            factors[FACTOR]["signals"][self.signals[signal]]["readings"][feed].update(members)
        return change

    def signal(self, index=0, **members):
        return lambda factors: factors[FACTOR]["signals"][self.signals[index]].update(members)

    def silent(self, *feeds, factor=FACTOR):
        def change(factors):
            for signal in factors[factor]["signals"].values():
                for feed in feeds:
                    signal["readings"].pop(feed, None)
        return change

    def assertUnknown(self, factor, signal=0, *, feeds=()):
        self.assertEqual((factor.state, factor.value, factor.decision_stress), ("unobservable", None, 1))
        self.assertEqual([(entry.input, entry.layer, entry.state) for entry in factor.undefined_inputs], [
            *((name, "feed", state) for name, state in feeds), (self.signals[signal], "signal", "undefined"),
            (factor.factor, "term", "undefined")])

    def test_the_two_worked_examples_of_core_follow_from_raw_readings(self):
        """KTP-CORE A.1 and A.2 give the sensor values, the scales, the weights and R."""
        from kinetic_trust_library.v3.core_risk import assess_five_factor_risk
        scales = {}
        for (name, declared), signal, weight, scale in zip(self.profile["risk_factors"].items(), (
                "world.chemical.co2", "information.integrity.throughput_ratio", "world.digital.dependency_failure_rate",
                "time.sequence.dependency_depth", "relational.place.place_dependency_count"),
                (0.29, 0.29, 0.24, 0.12, 0.06), ((400, 2000), (0, 100), (0, 10000), (0, 500), (0, 50))):
            declared.update(signals=[signal], aggregation={"method": "weighted_average"}, weight=weight)
            scales[name] = dict(min=scale[0], max=scale[1])
        self.profile["feeds"] = {name.replace("_", "-"): {"populates": declared["signals"]}
                                 for name, declared in self.profile["risk_factors"].items()}

        def configure(configurations):
            for name, configuration in configurations.items():
                configuration["feeds"][0]["normalization"] = scales[name]
        for raw, normalized, risk in (
                ((1800, 92, 200, 50, 2), ("0.875", "0.92", "0.02", "0.1", "0.04"), "0.53975"),
                ((450, 12, 5, 50, 0), ("0.03125", "0.12", "0.0005", "0.1", "0"), "0.0559825")):
            def change(factors):
                for factor, value in zip(factors.values(), raw):
                    next(iter(next(iter(factor["signals"].values()))["readings"].values()))["raw"] = value
            factors = self.assess(change, configure=configure).factors
            self.assertEqual({f.factor: f.value for f in factors},
                             dict(zip(self.profile["risk_factors"], map(Decimal, normalized))))
            weights = {name: declared["weight"] for name, declared in self.profile["risk_factors"].items()}
            self.assertEqual(assess_five_factor_risk(factors, weights=weights).measured_risk, Decimal(risk))

    def test_a_missing_signal_overrides_a_reported_total(self):
        def change(factors):
            factors[FACTOR]["measured_stress"] = 0
            del factors[FACTOR]["signals"][self.signals[0]]
        complete = self.assess()
        self.assertTrue(all(f.state == "observable" for f in complete.factors))
        self.assertEqual((complete.original_evidence, complete.evaluated_at, complete.evaluated_at_ms),
                         (b"source evidence", NOW, NOW_MS))
        self.assertUnknown(self.factor(change), feeds=[("feed-0", "unanswered")])
        self.assertEqual({f.state for f in self.assess(dict.clear).factors}, {"unobservable"})

    def test_label_dependencies_are_complete_and_installed(self):
        from kinetic_trust_library.v3.installed_environment import AuthenticatedEnvironmentEvidence
        from tests.unit.core._v3_declaration_fixture import ModeledSensors
        body = ModeledSensors(self.profile).verify(b"", evaluated_at_ms=NOW_MS).body_bytes
        reachable = "body.hardware.bmc_reachable"
        self.assertEqual(self.assess().label_set_dependencies, (reachable,))
        for dependencies in ((), (reachable,) * 2, [reachable], (reachable, "soul.temporal.action_rate")):
            class Adapter:
                def verify(self, *args, **kwargs):
                    return AuthenticatedEnvironmentEvidence(body, dependencies)
            with self.subTest(dependencies=dependencies), self.assertRaises(ValidationError):
                self.assess(adapter=Adapter())

    def test_the_source_is_told_what_is_installed_and_when(self):
        from tests.unit.core._v3_declaration_fixture import ModeledSensors
        asked = {}

        class Adapter(ModeledSensors):
            def verify(self, evidence, **kwargs):
                asked.update(kwargs, evidence=evidence)
                return super().verify(evidence, **kwargs)
        verifier = self.verifier(adapter=Adapter(self.profile))
        result = verifier.evaluate(b"source evidence", actual_operation=self.operation, evaluated_at=NOW,
                                   evaluated_at_ms=NOW_MS, clock_healthy=True)
        self.assertEqual(result.sensor_config_bytes, verifier.sensor_config_bytes)
        self.assertEqual({name: asked[name] for name in asked if name != "operation_bytes"}, dict(
            evidence=b"source evidence", deployment_profile_bytes=verifier.deployment_profile_bytes,
            sensor_config_bytes=verifier.sensor_config_bytes, evaluated_at=NOW, evaluated_at_ms=NOW_MS))

    def test_the_two_clock_readings_are_one_time(self):
        for seconds, milliseconds in ((NOW, NOW_MS + 1000), (NOW, NOW * 1000 - 1), (NOW, NOW), (NOW, None), (NOW, True), (NOW, -1)):
            with self.subTest(milliseconds=milliseconds), self.assertRaisesRegex(ValidationError, "time"):
                self.assess(evaluated_at=seconds, evaluated_at_ms=milliseconds)
        for healthy in (None, 1):
            with self.subTest(healthy=healthy), self.assertRaisesRegex(ValidationError, "time"):
                self.assess(clock_healthy=healthy)

    def test_a_reading_is_current_up_to_its_limit(self):
        """missing-evidence 2: stale above the threshold, current at it."""
        self.assertEqual(self.factor(self.reading(observed_at_ms=NOW_MS - 5000)).state, "observable")
        self.assertUnknown(self.factor(self.reading(observed_at_ms=NOW_MS - 5001)), feeds=[("feed-0", "stale")])
        self.assertUnknown(self.factor(self.reading(observed_at_ms=NOW_MS + 1)), feeds=[("feed-0", "undefined")])
        self.assertUnknown(self.factor(self.reading(observed_at_ms=None)), feeds=[("feed-0", "undefined")])

        def configure(configurations):
            configurations[FACTOR]["feeds"][0].update(stale_threshold_ms=60000, stale_threshold_reason="daily survey")
        self.assertEqual(self.factor(self.reading(observed_at_ms=NOW_MS - 60000), configure=configure).state, "observable")

    def test_a_feed_read_on_demand_must_answer_this_evaluation(self):
        def configure(configurations):
            configurations[FACTOR]["feeds"][0].update(refresh_interval_ms=0)
        self.assertEqual(self.factor(configure=configure).state, "observable")
        self.assertUnknown(self.factor(self.reading(new_response=False), configure=configure), feeds=[("feed-0", "stale")])
        # The source calls it new, but nobody observed that just now. Seconds instead of milliseconds look the same.
        self.assertEqual(self.factor(self.reading(observed_at_ms=NOW_MS - 10000), configure=configure).state, "observable")
        for old in (NOW_MS - 10001, NOW_MS // 1000):
            self.assertUnknown(self.factor(self.reading(observed_at_ms=old), configure=configure), feeds=[("feed-0", "stale")])

    def test_an_unhealthy_clock_makes_every_reading_unknown(self):
        result = self.assess(clock_healthy=False)
        self.assertEqual({f.state for f in result.factors}, {"unobservable"})
        self.assertEqual({e.state for f in result.factors for e in f.undefined_inputs if e.layer == "feed"}, {"undefined"})

    def test_an_unusable_reading_is_unknown(self):
        for members in (dict(raw=None), dict(raw="1"), dict(raw=True), dict(raw=[1]), dict(authenticated=False)):
            with self.subTest(**members):
                self.assertUnknown(self.factor(self.reading(**members)), feeds=[("feed-0", "undefined")])

        def configure(configurations):
            configurations[FACTOR]["feeds"][0]["normalization"]["clamp"] = False
        self.assertEqual(self.factor(self.reading(raw=2)).value, Decimal("0.6"))
        self.assertUnknown(self.factor(self.reading(raw=2), configure=configure), feeds=[("feed-0", "undefined")])

    def test_a_disabled_feed_is_absent_whatever_it_reports(self):
        def configure(configurations):
            configurations[FACTOR]["feeds"][0]["enabled"] = False
        self.assertUnknown(self.factor(configure=configure), feeds=[("feed-0", "absent")])
        self.assertUnknown(self.factor(self.silent("feed-0"), configure=configure), feeds=[("feed-0", "absent")])

    def test_a_signal_needs_its_whole_population(self):
        """missing-evidence 3: healthy feeds do not make an empty rate or a partial population known."""
        for members in (dict(coverage_complete=False), dict(coverage_complete=None), dict(denominator=0), dict(denominator=None),
                        dict(denominator=True), dict(denominator=-1)):
            with self.subTest(**members):
                self.assertUnknown(self.factor(self.signal(**members)))

    def test_a_signal_without_a_declared_feed_is_unknown(self):
        """deployment-profile.md, Feeds: it reports unknown, not zero."""
        del self.feeds["feed-1"]
        self.assertUnknown(self.factor(configure=lambda c: c[FACTOR].pop("aggregation_slots")), 1)

    def test_an_aggregated_reading_counts_its_samples(self):
        """KTP-TRANSPORT 9.3.1: an entry without samples is no observation."""
        entry = dict(host="host-001", sample_count=5, value=0.5, min=0, max=1)
        self.assertEqual(self.factor(self.reading(raw=entry)).value, Decimal("0.3"))
        for wrong in (dict(entry, sample_count=0), {k: v for k, v in entry.items() if k != "sample_count"},
                      {k: v for k, v in entry.items() if k != "value"}):
            with self.subTest(wrong=wrong):
                self.assertUnknown(self.factor(self.reading(raw=wrong)), feeds=[("feed-0", "undefined")])

    def test_a_backup_fills_the_same_slot_and_the_failure_stays_visible(self):
        self.add_backup()
        def change(factors):
            self.silent("feed-0")(factors)
            self.reading("backup", raw=0.5)(factors)
        factor = self.factor(change)
        self.assertEqual((factor.state, factor.value), ("observable", Decimal("0.3")))
        self.assertEqual([(e.input, e.state) for e in factor.undefined_inputs], [("feed-0", "unanswered")])
        # The primary counts while it is current, whatever the backup says.
        self.assertEqual(self.factor(self.reading("backup", raw=0.5)).value, 0)

    def test_a_backup_must_be_equivalent_and_independent(self):
        self.add_backup()
        def without(*changes):
            def change(factors):
                self.silent("feed-0")(factors)
                for one in changes:
                    one(factors)
            return change
        feeds = [("feed-0", "unanswered")]
        self.assertEqual(self.factor(without()).state, "observable")
        self.assertUnknown(self.factor(without(self.signal(equivalent_backups=[]))), feeds=feeds)
        self.assertUnknown(self.factor(without(self.reading("backup", independence_confirmed=False))), feeds=feeds)
        # A silent feed confirms nothing, but the deployment says what it depends on.
        self.add_backup(primary="beta")
        self.assertUnknown(self.factor(without()), feeds=feeds)
        self.feeds["feed-0"]["independence_group"] = " beta"
        self.assertUnknown(self.factor(without()), feeds=feeds)
        for member in ("independence_group", "independence_evidence"):
            del self.feeds["feed-0"][member]
        self.assertUnknown(self.factor(without()), feeds=feeds)

    def test_a_failed_feed_that_denies_its_independence_has_no_backup(self):
        self.add_backup()
        self.assertUnknown(self.factor(self.reading(raw=None, independence_confirmed=False)), feeds=[("feed-0", "undefined")])

    def test_a_third_feed_must_differ_from_both_failed_ones(self):
        self.add_backup()
        self.feeds["third"] = dict(populates=[self.signals[0]], **independence("beta"))
        feeds = [("backup", "unanswered"), ("feed-0", "unanswered")]
        self.assertUnknown(self.factor(self.silent("feed-0", "backup")), feeds=feeds)
        self.feeds["third"].update(independence("gamma"))
        self.assertEqual(self.factor(self.silent("feed-0", "backup")).state, "observable")

    def test_one_observation_fills_one_slot(self):
        """missing-evidence 3: reuse is refused before aggregation, also under another feed's name."""
        self.assertEqual(self.factor(self.reading("feed-1", 1, observation_id="another")).state, "observable")
        first = ":".join((FACTOR, self.signals[0], "feed-0"))
        with self.assertRaisesRegex(ValidationError, "one observation"):
            self.assess(self.reading("feed-1", 1, observation_id=first))
        def across(factors):
            next(iter(next(iter(factors[OTHER]["signals"].values()))["readings"].values()))["observation_id"] = first
        with self.assertRaisesRegex(ValidationError, "one observation"):
            self.assess(across)
        # A copy of the primary's observation is not a second observation.
        self.add_backup()
        with self.assertRaisesRegex(ValidationError, "one observation"):
            self.assess(self.reading("backup", observation_id=first))

    def share_first_feed(self):
        """Let the first feed populate another factor's signal, too."""
        signal = self.profile["risk_factors"][OTHER]["signals"][0]
        del self.feeds[next(name for name, feed in self.feeds.items() if feed["populates"] == [signal])]
        self.feeds["feed-0"]["populates"].append(signal)
        return signal

    def test_a_feed_that_failed_once_failed_in_every_factor(self):
        """KTP-SENSORS 6.2: availability is a property of the feed."""
        signal = self.share_first_feed()
        self.assertEqual({f.state for f in self.assess().factors}, {"observable"})
        factor = self.factor(self.reading(observed_at_ms=0), OTHER)
        self.assertEqual([(e.input, e.layer, e.state) for e in factor.undefined_inputs], [
            ("feed-0", "feed", "stale"), (signal, "signal", "undefined"), (OTHER, "term", "undefined")])
        # Two different failures of one feed are one entry, the less informed one.
        def twice(factors):
            self.reading(observed_at_ms=0)(factors)
            self.silent("feed-0", factor=OTHER)(factors)
        def mirrored(factors):
            next(iter(factors[OTHER]["signals"][signal]["readings"].values()))["observed_at_ms"] = 0
            self.silent("feed-0")(factors)
        for change in (twice, mirrored):
            for name in (FACTOR, OTHER):
                self.assertEqual([(e.input, e.state) for e in self.factor(change, name).undefined_inputs if e.layer == "feed"],
                                 [("feed-0", "unanswered")])
        self.assertEqual([e.layer for e in self.factor(twice, "adversarial_pressure").undefined_inputs], [])

    def test_active_feeds_are_counted_for_the_audit(self):
        """KTP-SENSORS 6.2: the actual current count, for feeds_active in the audit record."""
        self.add_backup()
        self.assertEqual({name: counts for name, *counts in self.assess().feeds_active},
                         {FACTOR: [3, 3], **{name: [1, 1] for name in self.profile["risk_factors"] if name != FACTOR}})
        self.assertIn((FACTOR, 2, 3), self.assess(self.silent("backup")).feeds_active)

    def test_only_a_source_normalized_signal_may_arrive_normalized(self):
        stability, reachable = "soul.temporal.pattern_stability", "body.hardware.bmc_reachable"
        self.assertEqual(self.assess().attested_normalizations, (reachable, stability))

        def swap(name, signal, old, new):
            def change(factors):
                reading = next(iter(factors[name]["signals"][signal]["readings"].values()))
                reading[new] = reading.pop(old)
            return change
        for change in (swap(FACTOR, self.signals[0], "raw", "normalized"), swap(OTHER, stability, "normalized", "raw")):
            with self.assertRaisesRegex(ValidationError, "reading"):
                self.assess(change)
        for value in (None, "0.5", True, 1.5, -0.1):
            def change(factors):
                next(iter(factors[OTHER]["signals"][stability]["readings"].values()))["normalized"] = value
            with self.subTest(value=value):
                result = self.assess(change)
                self.assertEqual(next(f for f in result.factors if f.factor == OTHER).state, "unobservable")
                self.assertEqual(result.attested_normalizations, (reachable,))

    def test_a_malformed_body_is_refused(self):
        def drop(member):
            return lambda factors: factors[FACTOR]["signals"][self.signals[0]].pop(member)
        def drop_reading(member):
            return lambda factors: factors[FACTOR]["signals"][self.signals[0]]["readings"]["feed-0"].pop(member)
        def unknown_factor(factors):
            factors["moment_criticality"] = factors[FACTOR]
        def reported_failure(factors):
            factors[FACTOR]["feed_undefined"] = []
        def unknown_signal(factors):
            factors[FACTOR]["signals"]["world.chemical.co2"] = factors[FACTOR]["signals"][self.signals[0]]
        def foreign_feed(factors):
            readings = factors[FACTOR]["signals"][self.signals[0]]["readings"]
            readings["feed-1"] = dict(readings["feed-0"], observation_id="another")
        changes = [drop(name) for name in ("coverage_complete", "denominator", "equivalent_backups", "readings")]
        changes += [drop_reading(name) for name in ("observation_id", "observed_at_ms", "raw", "authenticated", "new_response",
                                                    "independence_confirmed")]
        changes += [unknown_factor, reported_failure, unknown_signal, foreign_feed, self.signal(readings=[]), self.signal(extra=1),
                    self.signal(equivalent_backups=["feed-0"]), self.signal(equivalent_backups=["feed-1"]),
                    self.signal(equivalent_backups="x"), self.signal(equivalent_backups=[[]]), self.reading(normalized=0),
                    self.reading(observation_id=""), self.reading(observation_id=" "), self.reading(observation_id=5),
                    self.reading(authenticated=1), self.reading(new_response=None), self.reading(independence_confirmed="yes"),
                    lambda factors: factors.update({FACTOR: []}), lambda factors: factors[FACTOR].update(signals=[]),
                    lambda factors: factors[FACTOR]["signals"].update({self.signals[0]: 0.5}),
                    lambda factors: factors[FACTOR]["signals"][self.signals[0]]["readings"].update({"feed-0": 0.5})]
        for index, change in enumerate(changes):
            with self.subTest(index=index), self.assertRaises(ValidationError):
                self.assess(change)

    def test_the_official_feed_cases_run_through_the_verifier(self):
        """missing-evidence-v1: every case whose factor is evaluated and has a declared signal."""
        cases = [case for case in json.loads((SPEC / "missing-evidence-v1.json").read_text())["vectors"]
                 if case["expected"]["factor_evaluated"] and case["given"]["required_signals"]]
        self.assertEqual(len(cases), 21)
        for case in cases:
            given, expected = case["given"], case["expected"]
            first = next(iter(given["signal_rules"]))
            order = {name: list(rule["alternatives"]) for name, rule in given["signal_rules"].items()}
            # A feed that no rule names reads the first signal without an established equivalence.
            order[first] += [name for name in given["feeds"] if not any(name in names for names in order.values())]
            self.profile["risk_factors"][given["factor"]] = dict(
                signals=given["required_signals"], aggregation={"method": "max"}, weight=self.profile["risk_factors"][FACTOR]["weight"])
            self.profile["feeds"] = {
                **{name: feed for name, feed in self.feeds.items() if name not in ("feed-0", "feed-1")},
                **{name: dict(populates=[signal], **independence(given["feeds"][name]["independence_group"]))
                   for signal, names in order.items() for name in names}}

            def configure(configurations):
                for feed in configurations[given["factor"]]["feeds"]:
                    state = given["feeds"][feed["id"]]
                    feed.update(enabled=state["enabled"], refresh_interval_ms=state["threshold_ms"],
                                stale_threshold_ms=state["threshold_ms"])

            def change(factors):
                for signal, names in order.items():
                    rule = given["signal_rules"][signal]
                    factors[given["factor"]]["signals"][signal] = dict(
                        coverage_complete=rule.get("coverage_complete", True), denominator=rule["denominator"],
                        equivalent_backups=rule["alternatives"][1:], readings={name: dict(
                            raw=state["value"], observation_id=name, **{member: state[member] for member in (
                                "observed_at_ms", "authenticated", "new_response", "independence_confirmed")})
                            for name in names if (state := given["feeds"][name])["answered"]})
            with self.subTest(case=case["id"]):
                factor = self.factor(change, given["factor"], configure=configure, evaluated_at_ms=given["evaluated_at_ms"],
                                     evaluated_at=given["evaluated_at_ms"] // 1000, clock_healthy=given["clock_healthy"])
                record = {name: float(value) if type(value) is Decimal else value for name, value in factor.record().items()}
                self.assertEqual(record, expected["factor_result"])
                self.assertEqual([entry.record() for entry in factor.undefined_inputs], expected["undefined_inputs"])

    def test_the_official_slot_cases_run_through_the_verifier(self):
        """missing-evidence-v1: a backup keeps its slot's weight, and one observation fills one slot."""
        vectors = json.loads((SPEC / "missing-evidence-v1.json").read_text())
        case, admissibility = vectors["weighted_average_cases"][0], vectors["backup_admissibility_cases"]
        slots = case["configuration"]["aggregation_slots"]
        self.profile["risk_factors"][FACTOR]["aggregation"] = dict(
            method="weighted_average", parameters=dict(weights=[slot["weight"] for slot in slots]))
        others = {name: feed for name, feed in self.feeds.items() if name not in ("feed-0", "feed-1")}

        def install(alternatives):
            self.profile["feeds"] = dict(others)
            for signal, names in zip(self.signals, alternatives):
                for name in names:
                    declared = self.profile["feeds"].setdefault(name, dict(populates=[], **independence(name)))
                    declared["populates"].append(signal)

        def answer(values, *, observations=None, equivalent=True, independent=True):
            def change(factors):
                for signal in factors[FACTOR]["signals"].values():
                    signal["readings"] = {name: dict(reading, raw=values[name], observation_id=(observations or {}).get(name, name),
                                                     independence_confirmed=independent)
                                          for name, reading in signal["readings"].items() if name in values}
                    if equivalent is not True:
                        signal["equivalent_backups"] = []
            return change
        install([slot["alternatives"] for slot in slots])
        for evaluation in case["evaluations"]:
            values = {name: case["normalized_values"][name] for name in evaluation["current"]}
            with self.subTest(current=evaluation["current"]):
                self.assertEqual(self.factor(answer(values)).value, Decimal(str(evaluation["expected"]["value"])))
        self.assertUnknown(self.factor(answer({"c": 0.4})), feeds=[("a", "unanswered"), ("b", "unanswered")])
        self.assertEqual(len(admissibility), 6)
        for item in admissibility:
            with self.subTest(case=item["id"]):
                if "feed_ids" not in item:
                    install((["a", "b"], ["c"]))
                    factor = self.factor(answer({"b": item["backup_value"], "c": 0.4}, equivalent=item["equivalent_population"],
                                                independent=item["independent"]))
                    self.assertEqual("populated" if factor.state == "observable" else "unknown", item["expected"])
                    continue
                first, second = item["feed_ids"]
                install((["a", first], [second]))
                change = answer({first: 0.1, second: 0.4}, observations={"alias-c": "c"})
                if item["unique_observation_slots"]:
                    self.assertEqual(self.factor(change).state, "observable")
                else:
                    self.assertEqual(item["expected"], "reject_mapping")
                    with self.assertRaisesRegex(ValidationError, "twice|one observation"):
                        self.factor(change)



@unittest.skipUnless(all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class SensorBindingTests(unittest.TestCase):
    """Core, the proofs and the geometry use the environment only under the selected sensor configurations."""

    def other_configurations(self, profile):
        from tests.unit.core._v3_declaration_fixture import sensor_configurations

        def slower(configurations):
            configurations[FACTOR]["feeds"][0]["refresh_interval_ms"] = 2000
        return sensor_configurations(profile, slower)

    def test_core_and_software_claims_need_the_selected_configurations(self):
        from dataclasses import replace
        from kinetic_trust_library.v3.core_claims import NativeCoreClaimsSource
        from kinetic_trust_library.v3.core_projection import project_classified_native_core
        from tests.unit.core._v3_native_fixture import NativeDeployment
        installed = NativeDeployment()
        core, standing, context, classified = installed.core()
        claims = installed.claims()[0]

        def project(context):
            return project_classified_native_core(
                core.soul_assessment, standing=standing, environment=core.environment_assessment, context=context,
                demand=classified, boundary=core.boundary_assessment)
        self.assertEqual(project(context).risk, core.risk)
        # Five configurations in another order are the same five.
        reordered = context.sensor_config_bytes[::-1]
        self.assertEqual(project(replace(context, sensor_config_bytes=reordered)).risk, core.risk)
        replace(claims, context=replace(claims.context, sensor_config_bytes=reordered))
        self.assertIs(type(claims), NativeCoreClaimsSource)
        for selected in (None, self.other_configurations(installed.deployment)):
            changed = replace(context, sensor_config_bytes=selected)
            with self.subTest(selected=selected is not None):
                with self.assertRaisesRegex(ValidationError, "sensor configurations"):
                    project(changed)
                with self.assertRaisesRegex(ValidationError, "sensor configurations"):
                    replace(claims, context=replace(claims.context, sensor_config_bytes=selected))

    def test_core_refuses_configurations_that_do_not_fit_the_deployment(self):
        from dataclasses import replace
        from tests.unit.core._v3_native_fixture import NativeDeployment
        context = NativeDeployment().core()[2]
        for wrong in ((), context.sensor_config_bytes[:4], list(context.sensor_config_bytes)):
            with self.subTest(count=len(wrong)), self.assertRaises(ValidationError):
                replace(context, sensor_config_bytes=wrong)

    def test_person_claims_need_the_selected_configurations(self):
        from dataclasses import replace
        from tests.unit.core.test_v3_person_claims import fixture
        installed = fixture()
        source = installed["source"]()
        replace(source, sensor_config_bytes=source.sensor_config_bytes[::-1])
        for selected in (None, self.other_configurations(installed["dp"])):
            with self.subTest(selected=selected is not None), self.assertRaisesRegex(ValidationError, "sensor configurations"):
                replace(source, sensor_config_bytes=selected)

    def test_the_geometry_names_the_configurations_it_was_read_under(self):
        import hashlib
        from tests.unit.core._v3_native_fixture import NativeDeployment
        installed = NativeDeployment()
        claims, classified = installed.claims()
        issued = installed.issue(claims)
        source = installed.geometry(claims, classified, issued.compact, installed.proof_verifier(claims.standing.roots))
        inputs = {entry["name"]: entry for entry in json.loads(source.produce(evaluated_at=installed.now))["inputs"]}
        for raw in claims.context.sensor_config_bytes:
            self.assertIn("sha256:" + hashlib.sha256(raw).hexdigest(), inputs[FACTOR]["evidence_digests"])

    def test_an_unhealthy_clock_stops_the_breach_reading_too(self):
        import rfc8785
        from kinetic_trust_library.v3.installed_environment import InstalledEnvironmentVerifier
        from tests.unit.core._v3_declaration_fixture import ModeledSensors, sensor_configurations
        from tests.unit.core._v3_native_fixture import NativeDeployment
        installed = NativeDeployment()
        verifier = InstalledEnvironmentVerifier(
            rfc8785.dumps(installed.deployment), ModeledSensors(installed.deployment), "sha256",
            sensor_configurations(installed.deployment), ambient_verifier=installed.zone.ambient)
        facts = dict(actual_operation=installed.operation, evaluated_at=installed.now, evaluated_at_ms=installed.now * 1000)
        self.assertIsNotNone(verifier.evaluate(b"evidence", clock_healthy=True, **facts).ambient)
        with self.assertRaisesRegex(ValidationError, "healthy current clock"):
            verifier.evaluate(b"evidence", clock_healthy=False, **facts)


if __name__ == "__main__":
    unittest.main()
