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
        self.levels = (0, 0)
        self.reported = {}

    def factor(self):
        from tests.unit.core._v3_declaration_fixture import ModeledSensors, read_sensors

        def change(factors):
            for signal, level in zip(factors[FACTOR]["signals"].values(), self.levels):
                next(iter(signal["readings"].values()))["raw"] = level
            factors[FACTOR].update(self.reported)
        result = read_sensors(self.profile, self.operation, 1030, ModeledSensors(self.profile, change=change))
        return next(f for f in result.factors if f.factor == FACTOR)

    def test_total_is_calculated_from_the_signals(self):
        self.levels = (0.1, 0.6)
        # The declared weights are 0.6 and 0.4.
        self.assertEqual(self.factor().value, Decimal("0.3"))
        self.levels = (1, 1)
        self.assertEqual(self.factor().value, 1)

    def test_reported_total_must_follow_from_the_signals(self):
        self.levels, self.reported = (1, 1), dict(measured_stress=0)
        with self.assertRaisesRegex(ValidationError, "reported total"):
            self.factor()
        self.reported = dict(measured_stress=1)
        self.assertEqual(self.factor().value, 1)
        for value, reported in ((0, 1e-12), (0, -1e-13), (1, 1 - 1e-12), (1, 1 + 1e-13), (0, 1)):
            self.levels, self.reported = (value, value), dict(measured_stress=reported)
            with self.subTest(value=value, reported=reported), self.assertRaisesRegex(ValidationError, "reported total"):
                self.factor()

    def test_a_reported_total_may_carry_binary_rounding(self):
        self.levels, self.reported = (0.1, 0.6), dict(measured_stress=0.1 * 0.6 + 0.6 * 0.4)
        self.assertEqual(self.factor().value, Decimal("0.3"))

    def test_a_total_too_small_for_a_decimal_rounds_toward_stress(self):
        from kinetic_trust_library.v3.wire_precision import finite_or_ceiling
        self.assertEqual(finite_or_ceiling(Fraction(1, 10**6143)), Decimal("1e-6143"))
        self.assertEqual(finite_or_ceiling(Fraction(1, 10**6144)), Decimal("1e-12"))
        self.assertEqual(finite_or_ceiling(Fraction(0)), 0)

    def test_a_total_without_a_finite_decimal_rounds_toward_stress(self):
        self.profile["risk_factors"][FACTOR]["aggregation"] = dict(method="weighted_average", parameters=dict(weights=[1, 2]))
        self.levels, self.reported = (1, 0), dict(measured_stress=1 / 3)
        self.assertEqual(self.factor().value, Decimal("0.333333333334"))

    def test_an_exact_total_beyond_the_decimal_precision_rounds_toward_stress(self):
        # 0.1 / 2**40 terminates only after 41 places.
        self.profile["risk_factors"][FACTOR]["aggregation"] = dict(
            method="weighted_average", parameters=dict(weights=[1, 2**40 - 1]))
        self.levels = (0.3, 0.1)
        self.assertEqual(self.factor().value, Decimal("0.100000000001"))

    def test_a_null_total_does_not_confirm_current_signals(self):
        self.reported = dict(measured_stress=None)
        with self.assertRaisesRegex(ValidationError, "reported total"):
            self.factor()

    def test_an_undefined_method_is_refused_at_installation(self):
        from kinetic_trust_library.v3.deployment_declaration import validate_environment_declaration
        for aggregation in (dict(method="no-such-method"), dict(method="weighted_average", parameters=dict(weights=[-5, 1])),
                            dict(method="weighted_average", parameters=dict(weights=[1]))):
            self.profile["risk_factors"][FACTOR]["aggregation"] = aggregation
            with self.subTest(aggregation=aggregation), self.assertRaisesRegex(ValidationError, "aggregation"):
                validate_environment_declaration(self.profile)


if __name__ == "__main__":
    unittest.main()
