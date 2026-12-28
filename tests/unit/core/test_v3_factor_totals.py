"""Factor totals follow from the declared signals, feeds and method (KTP-CORE 5.2)."""
import copy
import json
import unittest
from decimal import Decimal
from fractions import Fraction
from importlib.util import find_spec
from pathlib import Path

from kinetic_trust_library.errors import ValidationError

FACTOR = "evidence_density"
BACKUP = dict(independence_group="backup", independence_evidence="urn:fixture:independence")


class AggregationTests(unittest.TestCase):
    def total(self, method, values, **parameters):
        from kinetic_trust_library.v3.factor_aggregation import aggregate_factor
        return aggregate_factor(dict(method=method, parameters=parameters) if parameters else dict(method=method), values)

    def test_named_methods(self):
        values = (Decimal("0.2"), Decimal("0.4"))
        for method, parameters, expected in (
                ("weighted_average", {}, Fraction(3, 10)), ("max", {}, Fraction(2, 5)), ("min", {}, Fraction(1, 5)),
                # The tagged missing-evidence case: slot weights 1 and 3 give 0.35.
                ("weighted_average", dict(weights=[1, 3]), Fraction(7, 20))):
            with self.subTest(method=method, **parameters):
                self.assertEqual(self.total(method, values, **parameters), expected)

    def test_undefined_calculations_are_refused(self):
        for method, parameters in (
                ("no-such-method", {}), ("any_veto", {}), ("max", dict(weights=[1, 1])), ("min", dict(floor=0)),
                ("weighted_average", dict(weights=[1])), ("weighted_average", dict(weights=[1, 0])),
                ("weighted_average", dict(weights=[1, -5])), ("weighted_average", dict(weights=[1, True])),
                ("weighted_average", dict(weights={"a": 1, "b": 1})), ("weighted_average", dict(weights=[1, 1], scale=2))):
            with self.subTest(method=method, **parameters), self.assertRaises(ValidationError):
                self.total(method, (0, 0), **parameters)


@unittest.skipUnless(find_spec("rfc8785") and find_spec("jsonschema"), "install v3-proofs")
class InstalledTotalTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.core._v3_declaration_fixture import declare_sources
        vectors = json.loads((Path(__file__).parents[3] / "spec/proposals/demand-supplier-v1.json").read_text())
        self.operation = vectors["operation"]
        self.profile = declare_sources(copy.deepcopy(vectors["deployment_profile"]))
        self.signals = tuple(self.profile["risk_factors"][FACTOR]["signals"])
        self.profile["feeds"] = {
            f"feed-{index}": {"populates": [signal]}
            for index, signal in enumerate(s for f in self.profile["risk_factors"].values() for s in f["signals"])}
        self.body = {name: {"signals": dict.fromkeys(config["signals"], 0)}
                     for name, config in self.profile["risk_factors"].items()}

    def factor(self, name=FACTOR):
        import rfc8785
        from kinetic_trust_library.v3.installed_environment import AuthenticatedEnvironmentEvidence, InstalledEnvironmentVerifier
        body = rfc8785.dumps({"factors": self.body})

        class Adapter:
            def verify(self, *args, **kwargs):
                return AuthenticatedEnvironmentEvidence(body, ("body.hardware.bmc_reachable",))
        result = InstalledEnvironmentVerifier(rfc8785.dumps(self.profile), Adapter(), "sha256").evaluate(
            b"evidence", actual_operation=self.operation, evaluated_at=1030)
        return next(f for f in result.factors if f.factor == name)

    def test_total_is_calculated_from_the_signals(self):
        self.body[FACTOR]["signals"] = dict(zip(self.signals, (0.1, 0.6)))
        # The declared weights are 0.6 and 0.4.
        self.assertEqual(self.factor().value, Decimal("0.3"))
        self.body[FACTOR]["signals"] = dict.fromkeys(self.signals, 1)
        self.assertEqual(self.factor().value, 1)

    def test_reported_total_must_follow_from_the_signals(self):
        self.body[FACTOR].update(signals=dict.fromkeys(self.signals, 1), measured_stress=0)
        with self.assertRaisesRegex(ValidationError, "reported total"):
            self.factor()
        self.body[FACTOR]["measured_stress"] = 1
        self.assertEqual(self.factor().value, 1)

    def test_a_total_without_a_finite_decimal_rounds_toward_stress(self):
        self.profile["risk_factors"][FACTOR]["aggregation"] = dict(method="weighted_average", parameters=dict(weights=[1, 2]))
        self.body[FACTOR].update(signals=dict(zip(self.signals, (1, 0))), measured_stress=1 / 3)
        self.assertEqual(self.factor().value, Decimal("0.333333333334"))

    def test_an_exact_total_beyond_the_decimal_precision_rounds_toward_stress(self):
        # 0.1 / 2**40 terminates only after 41 places.
        self.profile["risk_factors"][FACTOR]["aggregation"] = dict(
            method="weighted_average", parameters=dict(weights=[1, 2**40 - 1]))
        self.body[FACTOR]["signals"] = dict(zip(self.signals, (0.3, 0.1)))
        self.assertEqual(self.factor().value, Decimal("0.100000000001"))

    def test_a_null_total_does_not_confirm_current_signals(self):
        self.body[FACTOR]["measured_stress"] = None
        with self.assertRaisesRegex(ValidationError, "reported total"):
            self.factor()

    def test_an_undefined_method_is_refused_at_installation(self):
        from kinetic_trust_library.v3.deployment_declaration import validate_environment_declaration
        for aggregation in (dict(method="no-such-method"), dict(method="weighted_average", parameters=dict(weights=[-5, 1])),
                            dict(method="weighted_average", parameters=dict(weights=[1]))):
            self.profile["risk_factors"][FACTOR]["aggregation"] = aggregation
            with self.subTest(aggregation=aggregation), self.assertRaisesRegex(ValidationError, "aggregation"):
                validate_environment_declaration(self.profile)

    def assertUnknown(self, signal):
        factor = self.factor()
        self.assertEqual((factor.state, factor.value, factor.decision_stress), ("unobservable", None, 1))
        self.assertIn((signal, "signal"), [(entry.input, entry.layer) for entry in factor.undefined_inputs])

    def test_a_signal_without_a_declared_feed_is_unknown(self):
        """deployment-profile.md, Feeds: it reports unknown, not zero."""
        feeds = self.profile["feeds"]
        del feeds["feed-1"]
        self.assertUnknown(self.signals[1])
        self.profile["feeds"] = {}
        self.assertUnknown(self.signals[0])
        del self.profile["feeds"]
        self.assertUnknown(self.signals[0])

    def test_a_failed_feed_needs_a_declared_independent_backup(self):
        self.assertEqual(self.factor().state, "observable")
        self.body[FACTOR]["feed_undefined"] = [dict(input="feed-0", layer="feed", state="stale")]
        self.assertUnknown(self.signals[0])
        feeds = self.profile["feeds"]
        feeds["feed-b"] = {"populates": [self.signals[0]]}
        self.assertUnknown(self.signals[0])
        feeds["feed-b"].update(BACKUP)
        # Nothing says what the failed feed depended on.
        self.assertUnknown(self.signals[0])
        feeds["feed-0"].update(BACKUP)
        self.assertUnknown(self.signals[0])
        feeds["feed-0"]["independence_group"] = "primary"
        factor = self.factor()
        self.assertEqual((factor.state, factor.value), ("observable", 0))
        self.assertEqual([entry.input for entry in factor.undefined_inputs], ["feed-0"])

    def test_a_failed_feed_counts_in_every_factor_it_populates(self):
        other = "trust_trend"
        signal = self.profile["risk_factors"][other]["signals"][0]
        feeds = {name: feed for name, feed in self.profile["feeds"].items() if signal not in feed["populates"]}
        feeds["feed-0"]["populates"].append(signal)
        self.profile["feeds"] = feeds
        self.assertEqual(self.factor(other).state, "observable")
        self.body[FACTOR]["feed_undefined"] = [dict(input="feed-0", layer="feed", state="stale")]
        factor = self.factor(other)
        self.assertEqual((factor.state, factor.decision_stress), ("unobservable", 1))
        self.assertIn((signal, "signal"), [(entry.input, entry.layer) for entry in factor.undefined_inputs])

    def test_a_failure_must_name_a_declared_feed(self):
        self.body[FACTOR]["feed_undefined"] = [dict(input="feed-typo", layer="feed", state="stale")]
        with self.assertRaisesRegex(ValidationError, "undeclared feed"):
            self.factor()


if __name__ == "__main__":
    unittest.main()
