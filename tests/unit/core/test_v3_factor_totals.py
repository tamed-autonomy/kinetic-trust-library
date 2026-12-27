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

    def test_an_undefined_method_is_refused_at_installation(self):
        from kinetic_trust_library.v3.deployment_declaration import validate_environment_declaration
        for aggregation in (dict(method="no-such-method"), dict(method="weighted_average", parameters=dict(weights=[-5, 1])),
                            dict(method="weighted_average", parameters=dict(weights=[1]))):
            self.profile["risk_factors"][FACTOR]["aggregation"] = aggregation
            with self.subTest(aggregation=aggregation), self.assertRaisesRegex(ValidationError, "aggregation"):
                validate_environment_declaration(self.profile)


if __name__ == "__main__":
    unittest.main()
