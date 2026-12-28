"""Raw readings, freshness limits, backups and installed slots (KTP-SENSORS 2.2, 6.1; missing-evidence)."""
import copy
from dataclasses import replace
from decimal import Decimal
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import KTPError, ValidationError

FACTOR = "evidence_density"
GROUP = {name: dict(independence_group=name, independence_evidence="urn:fixture:independence:" + name) for name in "ab"}


class ReadingScaleTests(unittest.TestCase):
    def scale(self, low, high, **options):
        from kinetic_trust_library.v3.feed_evidence import ReadingScale
        return ReadingScale(low, high, **options)

    def test_a_raw_reading_becomes_its_position_on_the_scale(self):
        # KTP-CORE A.1 and A.2: CO2 in ppm and the other sensor values.
        for low, high, raw, expected in (
                (400, 2000, 1800, "0.875"), (0, 100, 92, "0.92"), (0, 10000, 200, "0.02"), (0, 500, 50, "0.1"),
                (0, 50, 2, "0.04"), (400, 2000, 450, "0.03125"), (0, 10000, 5, "0.0005"), (0, 50, 0, "0"),
                (-10, 10, 0, "0.5"), (0.1, 0.3, 0.2, "0.5")):
            with self.subTest(low=low, high=high, raw=raw):
                self.assertEqual(self.scale(low, high).normalize(raw), Decimal(expected))

    def test_a_value_outside_the_scale_is_clamped_unless_the_scale_forbids_it(self):
        self.assertEqual([self.scale(0, 10).normalize(raw) for raw in (-1, 11)], [0, 1])
        strict = self.scale(0, 10, clamp=False)
        self.assertEqual([strict.normalize(raw) for raw in (-1, 0, 5, 10, 11)], [None, 0, Decimal("0.5"), 1, None])

    def test_an_inverted_scale_reads_the_top_as_calm(self):
        inverted = self.scale(0, 10, invert=True)
        self.assertEqual([inverted.normalize(raw) for raw in (-5, 0, 4, 10, 99)], [1, 1, Decimal("0.6"), 0, 0])

    def test_an_endless_fraction_rounds_toward_stress(self):
        self.assertEqual(self.scale(0, 3).normalize(1), Decimal("0.333333333334"))
        self.assertEqual(self.scale(0, 3, invert=True).normalize(1), Decimal("0.666666666667"))

    def test_only_a_finite_number_is_a_reading(self):
        for raw in (None, True, "5", [5], {}, float("nan"), float("inf"), 10**40):
            with self.subTest(raw=raw):
                self.assertIsNone(self.scale(0, 10).normalize(raw))

    def test_a_scale_needs_a_lower_and_a_higher_end(self):
        for low, high in ((1, 1), (2, 1), (None, 1), (0, None), (False, 1), (0, float("inf"))):
            with self.subTest(low=low, high=high), self.assertRaises(ValidationError):
                self.scale(low, high)


class BackupTests(unittest.TestCase):
    def feed(self, name, group, *, current=True, confirmed=True, value="0.1"):
        from kinetic_trust_library.v3.feed_evidence import FeedObservation
        return FeedObservation(name, True, current, True, 1000, value, 1000, False, group, confirmed)

    def populate(self, *feeds, **options):
        from kinetic_trust_library.v3.feed_evidence import populate_signal
        return populate_signal(feeds, evaluated_at_ms=1000, clock_healthy=True, coverage_complete=True, denominator=1,
                               equivalent_backups=frozenset(feed.name for feed in feeds[1:]), **options)

    def test_a_backup_must_be_independent_of_every_failed_feed_before_it(self):
        primary, second = self.feed("a", "alpha", current=False), self.feed("b", "beta", current=False)
        self.assertEqual(self.populate(primary, second, self.feed("c", "gamma")), Decimal("0.1"))
        for group in ("beta", "alpha", " beta ", "", None):
            with self.subTest(group=group):
                self.assertIsNone(self.populate(primary, second, self.feed("c", group)))
        # Nothing says what the second feed depended on, so nothing can replace it.
        for unknown in (replace(second, independence_confirmed=False), replace(second, independence_group=None)):
            with self.subTest(unknown=unknown):
                self.assertIsNone(self.populate(primary, unknown, self.feed("c", "gamma")))

    def test_a_later_failure_does_not_matter(self):
        self.assertEqual(self.populate(self.feed("a", "alpha", current=False), self.feed("b", "beta", value="0.2"),
                                       self.feed("c", "beta", current=False)), Decimal("0.2"))
        self.assertEqual(self.populate(self.feed("a", None), self.feed("b", "beta", current=False)), Decimal("0.1"))

    def test_a_feed_that_failed_elsewhere_is_not_used_here(self):
        primary, backup = self.feed("a", "alpha"), self.feed("b", "beta", value="0.2")
        self.assertEqual(self.populate(primary, backup, failed=frozenset({"a"})), Decimal("0.2"))
        self.assertIsNone(self.populate(primary, backup, failed=frozenset({"a", "b"})))


@unittest.skipUnless(find_spec("rfc8785") and find_spec("jsonschema"), "install v3-proofs")
class InstalledSlotTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.core._v3_declaration_fixture import declare_sources
        vectors = json.loads((Path(__file__).parents[3] / "spec/proposals/demand-supplier-v1.json").read_text())
        self.profile = declare_sources(copy.deepcopy(vectors["deployment_profile"]))
        self.signals = tuple(self.profile["risk_factors"][FACTOR]["signals"])
        self.feeds = self.profile["feeds"] = {
            f"feed-{index}": {"populates": [signal]}
            for index, signal in enumerate(s for f in self.profile["risk_factors"].values() for s in f["signals"])}

    def install(self, change=None):
        from kinetic_trust_library.v3.sensor_config import installed_signal_slots
        from tests.unit.core._v3_declaration_fixture import sensor_configurations
        return installed_signal_slots(sensor_configurations(self.profile, change), self.profile)

    def assertRefused(self, message, change=None):
        with self.assertRaisesRegex(ValidationError, message):
            self.install(change)

    def edit(self, **members):
        """Change the first feed of the factor under test. None removes a member."""
        def change(configurations):
            feed = configurations[FACTOR]["feeds"][0]
            feed.update(members)
            for name in [name for name, value in members.items() if value is None]:
                del feed[name]
        return change

    def threshold(self, **members):
        return self.install(self.edit(**members))[FACTOR][self.signals[0]][0].stale_threshold_ms

    def test_an_undeclared_limit_is_five_refresh_intervals(self):
        """KTP-SENSORS 6.1. A default below the schema's one second is the shorter, allowed limit."""
        self.assertEqual([self.threshold(refresh_interval_ms=interval) for interval in (30000, 100, 0)], [150000, 500, 0])

    def test_a_shorter_limit_is_accepted_and_a_longer_one_needs_its_reason(self):
        for limit in (0, 1000, 5000):
            self.assertEqual(self.threshold(stale_threshold_ms=limit), limit)
        for reason in (None, "", "  ", 5):
            with self.subTest(reason=reason):
                extra = {} if reason is None else dict(stale_threshold_reason=reason)
                self.assertRefused("reason", self.edit(stale_threshold_ms=5001, **extra))
        self.assertEqual(self.threshold(stale_threshold_ms=5001, stale_threshold_reason="satellite link"), 5001)

    def test_a_feed_read_on_demand_keeps_no_observation(self):
        self.assertEqual(self.threshold(refresh_interval_ms=0, stale_threshold_ms=0), 0)
        self.assertRefused("on demand", self.edit(refresh_interval_ms=0, stale_threshold_ms=1000, stale_threshold_reason="x"))

    def test_a_feed_without_a_usable_freshness_rule_is_refused(self):
        self.assertRefused("refresh interval", self.edit(refresh_interval_ms=None))
        self.assertRefused("refresh interval", self.edit(refresh_interval_ms=None, stale_threshold_ms=1000))
        self.assertRefused("refresh interval", self.edit(refresh_interval_ms=2**53 - 1))

    def test_every_factor_has_exactly_one_valid_configuration(self):
        from kinetic_trust_library.v3.sensor_config import installed_signal_slots
        from tests.unit.core._v3_declaration_fixture import sensor_configurations
        complete = sensor_configurations(self.profile)
        soul = b'{"dimension":"soul","feeds":[{"enabled":true,"id":"a","source":"https://a.example"}]}'
        self.assertEqual(set(installed_signal_slots(complete, self.profile)), set(self.profile["risk_factors"]))
        for wrong in (complete[:4], complete + complete[:1], complete[:4] + (soul,), complete + (soul,), (), list(complete),
                      None, complete[:4] + (complete[4].decode(),), complete[:4] + (b" " + complete[4],), complete[:4] + (b"{}",)):
            with self.subTest(wrong=wrong), self.assertRaises(KTPError):
                installed_signal_slots(wrong, self.profile)

    def test_configured_feeds_are_the_declared_ones(self):
        def rename(configurations):
            configurations[FACTOR]["feeds"][0]["id"] = "other"
            configurations[FACTOR]["aggregation_slots"][0]["alternatives"] = ["other"]
        self.assertRefused("declared feeds", rename)
        self.assertRefused("declared feeds", lambda c: c[FACTOR]["feeds"].append(dict(c[FACTOR]["feeds"][0], id="extra")))
        self.assertRefused("twice", lambda c: c[FACTOR]["feeds"].append(dict(c[FACTOR]["feeds"][0], enabled=False)))
        self.assertRefused("independence", self.edit(**GROUP["a"]))
        self.feeds["feed-0"].update(GROUP["a"])
        self.assertEqual(self.install()[FACTOR][self.signals[0]][0].independence_group, "a")
        self.assertRefused("independence", self.edit(independence_group="b"))
        self.assertRefused("independence", self.edit(independence_evidence="urn:fixture:other"))

    def test_a_feed_has_one_configuration_across_factors(self):
        other = next(name for name in self.profile["risk_factors"] if name != FACTOR)
        signal = self.profile["risk_factors"][other]["signals"][0]
        self.feeds["feed-0"]["populates"].append(signal)
        del self.feeds[next(name for name, feed in self.feeds.items() if feed["populates"] == [signal])]
        self.assertEqual(self.install()[other][signal][0].name, "feed-0")
        self.assertEqual(self.install(self.edit(weight=3))[other][signal][0].name, "feed-0")
        for members in (dict(enabled=False), dict(source="https://other.example"), dict(refresh_interval_ms=2000)):
            with self.subTest(**members):
                self.assertRefused("contradict", self.edit(**members))

    def test_slots_repeat_the_deployment(self):
        def slot(**members):
            return lambda c: c[FACTOR]["aggregation_slots"][0].update(members)
        self.assertRefused("aggregation", lambda c: c[FACTOR].update(aggregation="max"))
        self.assertRefused("slots", slot(id=self.signals[1]))
        self.assertRefused("slots", slot(id="unknown"))
        self.assertRefused("slots", slot(weight=0.5))
        self.assertRefused("slots", slot(alternatives=["feed-1"]))
        self.assertRefused("slots", slot(alternatives=["feed-0", "feed-1"]))
        self.assertRefused("slots", lambda c: c[FACTOR]["aggregation_slots"].pop())
        def exchange(configurations):
            first, second = configurations[FACTOR]["aggregation_slots"]
            first["alternatives"], second["alternatives"] = second["alternatives"], first["alternatives"]
        self.assertRefused("must repeat", exchange)
        self.assertRefused("slots", lambda c: c[FACTOR]["aggregation_slots"].append(dict(c[FACTOR]["aggregation_slots"][0])))
        # Omitted slots and method take the deployment's signals and the RFC's default method.
        def omit(configurations):
            del configurations[FACTOR]["aggregation_slots"], configurations[FACTOR]["aggregation"]
        self.assertEqual([feed.name for feeds in self.install(omit)[FACTOR].values() for feed in feeds], ["feed-0", "feed-1"])
        self.profile["risk_factors"][FACTOR]["aggregation"] = {"method": "max"}
        self.assertRefused("aggregation", omit)

    def test_several_feeds_for_one_signal_need_a_declared_order(self):
        self.feeds["feed-0"].update(GROUP["a"])
        self.feeds["backup"] = dict(populates=[self.signals[0]], **GROUP["b"])
        def reverse(configurations):
            configurations[FACTOR]["aggregation_slots"][0]["alternatives"].reverse()
        self.assertEqual([[feed.name for feed in self.install(change)[FACTOR][self.signals[0]]] for change in (None, reverse)],
                         [["feed-0", "backup"], ["backup", "feed-0"]])
        self.assertRefused("order", lambda c: c[FACTOR].pop("aggregation_slots"))
        self.assertRefused("must repeat", lambda c: c[FACTOR]["aggregation_slots"][0]["alternatives"].pop())

    def test_one_feed_cannot_fill_two_slots_of_a_factor(self):
        """missing-evidence 3: a mapping that permits reuse is rejected before aggregation."""
        self.feeds["feed-0"]["populates"].append(self.signals[1])
        del self.feeds["feed-1"]
        self.assertRefused("twice")
        def once(configurations):
            del configurations[FACTOR]["feeds"][1]
        self.assertRefused("two slots", once)
        def implied(configurations):
            once(configurations)
            del configurations[FACTOR]["aggregation_slots"]
        self.assertRefused("two slots", implied)

    def test_a_signal_without_a_feed_stays_uninstalled(self):
        del self.feeds["feed-1"]
        slots = self.install(lambda c: c[FACTOR].pop("aggregation_slots"))
        self.assertEqual(slots[FACTOR][self.signals[1]], ())

    def test_a_scale_follows_the_deployment(self):
        rate, mean = self.signals
        scales = {signal: feeds[0].scale for factor in self.install().values() for signal, feeds in factor.items()}
        self.assertEqual((scales["world.security.anomaly_score"].minimum, scales["world.security.anomaly_score"].maximum), (0, 100))
        # The source must normalize a category, and a method this package cannot calculate.
        self.assertEqual({signal for signal, scale in scales.items() if scale is None},
                         {"body.hardware.bmc_reachable", "soul.temporal.pattern_stability"})
        self.assertRefused("scale", self.edit(normalization=None))
        self.assertRefused("scale", self.edit(normalization={}))
        self.assertRefused("scale", self.edit(normalization={"min": 0}))
        self.assertRefused("scale", self.edit(normalization={"min": 1, "max": 0}))
        def second(**normalization):
            return lambda c: c[FACTOR]["feeds"][1].update(normalization=normalization)
        self.assertRefused("source range", second(min=0, max=2))
        self.assertRefused("scale", second())
        for name, wrong in (("a string", "0-1"), ("one end", [0]), ("a word", [0, "1"])):
            self.profile["normalization"][mean]["parameters"]["source_range"] = [0, 1]
            configurations = second(min=0, max=1)
            self.install(configurations)
            self.profile["normalization"][mean]["parameters"]["source_range"] = wrong
            with self.subTest(name), self.assertRaises(ValidationError):
                from kinetic_trust_library.v3.sensor_config import installed_signal_slots
                from tests.unit.core._v3_declaration_fixture import sensor_configurations
                valid = copy.deepcopy(self.profile)
                valid["normalization"][mean]["parameters"]["source_range"] = [0, 1]
                installed_signal_slots(sensor_configurations(valid), self.profile)

    def test_a_declared_mapping_is_the_calculated_one(self):
        """A relying party reproduces the mapping from the declaration alone."""
        mean = self.signals[1]
        rule = self.profile["normalization"][mean]

        def scaled(**normalization):
            return lambda c: c[FACTOR]["feeds"][1].update(normalization=dict(min=0, max=1) | normalization)
        note = dict(edge_value_normalization="declared with the edge value that it averages")
        for declared, configured in (({}, {}), (note, {}), (dict(invert=False, clamp=True), {}), (dict(invert=True), dict(invert=True)),
                                     (dict(clamp=False), dict(clamp=False))):
            rule["parameters"] = dict(source_range=[0, 1], **declared)
            with self.subTest(declared=declared):
                scale = self.install(scaled(**configured))[FACTOR][mean][0].scale
                self.assertEqual((scale.invert, scale.clamp), (configured.get("invert", False), configured.get("clamp", True)))
        for declared, configured in ((dict(invert=True), {}), ({}, dict(invert=True)), (dict(invert=False), dict(invert=True)),
                                     (dict(invert=0), {}), (dict(clamp=False), {}), ({}, dict(clamp=False))):
            rule["parameters"] = dict(source_range=[0, 1], **declared)
            with self.subTest(declared=declared, configured=configured):
                self.assertRefused("differs from the deployment's declared", scaled(**configured))
        for unknown in (dict(target_range=[1, 0]), dict(scale="log")):
            rule["parameters"] = dict(source_range=[0, 1], **unknown)
            with self.subTest(unknown=unknown):
                self.assertRefused(next(iter(unknown)), scaled())
        for missing in ({}, dict(note)):
            rule["parameters"] = missing
            self.assertRefused("source_range", scaled())
        del rule["parameters"]
        self.assertRefused("source_range", scaled())

    def test_a_source_normalized_signal_takes_no_scale(self):
        def scaled(configurations):
            configurations["trust_trend"]["feeds"][0]["normalization"] = {"min": 0, "max": 1}
        self.assertRefused("cannot apply", scaled)

    def test_a_ratio_is_already_on_its_scale(self):
        ratio = "world.optical.saturation_fraction"
        self.profile["risk_factors"][FACTOR]["signals"][0] = ratio
        self.feeds["feed-0"]["populates"] = [ratio]
        scale = self.install(self.edit(normalization=None))[FACTOR][ratio][0].scale
        self.assertEqual((scale.minimum, scale.maximum, scale.invert), (0, 1, False))
        inverted = self.install(self.edit(normalization={"invert": True}))[FACTOR][ratio][0].scale
        self.assertEqual((inverted.minimum, inverted.maximum, inverted.invert), (0, 1, True))
        percent = self.install(self.edit(normalization={"min": 0, "max": 100, "clamp": False}))[FACTOR][ratio][0].scale
        self.assertEqual((percent.maximum, percent.clamp), (100, False))
        self.assertRefused("scale", self.edit(normalization={"max": 100}))


if __name__ == "__main__":
    unittest.main()
