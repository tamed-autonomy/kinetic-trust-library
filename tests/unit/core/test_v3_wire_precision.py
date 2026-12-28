"""Restrictive rounding of numbers a signed or compared record carries."""
from decimal import Decimal, localcontext
from fractions import Fraction
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError

CEILINGS = dict(generation=100, ial=95, trajectory=100, adversity=100)


class WireRoundingTests(unittest.TestCase):
    def test_derived_values_round_toward_restriction_at_twelve_places(self):
        from kinetic_trust_library.v3.wire_precision import wire_ceiling, wire_floor
        third = Fraction(100, 3)
        self.assertEqual(wire_floor(third), Decimal("33.333333333333"))
        self.assertEqual(wire_ceiling(third), Decimal("33.333333333334"))
        for exact in ("0", "30", "52.5", "0.123456789012"):
            self.assertEqual(wire_floor(Decimal(exact)), Decimal(exact))
            self.assertEqual(wire_ceiling(Decimal(exact)), Decimal(exact))
        self.assertEqual(wire_ceiling(Decimal("0.99999999999999999")), 1)
        with localcontext() as context:
            context.prec = 3
            self.assertEqual(wire_floor(third), Decimal("33.333333333333"))

    def test_nonterminating_local_standing_rounds_down_and_keeps_the_exact_base(self):
        from kinetic_trust_library.v3.base_trust import calculate_native_base_trust
        result = calculate_native_base_trust(por_contribution=10, root_score=Fraction(100, 7), peer_share=0,
                                             peer_score=0, ceilings=CEILINGS)
        self.assertEqual(result.raw_base, 10 + Fraction(30, 7))
        self.assertEqual(result.base_trust, Decimal("14.285714285714"))

    def test_a_derived_ceiling_with_too_many_digits_rounds_down(self):
        """It terminates, but as a ceiling it would be refused."""
        from kinetic_trust_library.v3.wire_precision import ceiling_floor
        tiny = Fraction(174, 10 ** 35)
        self.assertEqual(ceiling_floor(27 - tiny), Decimal("26.999999999999"))
        self.assertEqual(ceiling_floor(Fraction(80, 3)), Decimal("26.666666666666"))
        self.assertEqual(ceiling_floor(tiny), Decimal(174).scaleb(-35))

    def test_nonterminating_import_rounds_down(self):
        from kinetic_trust_library.v3.imported_standing import calculate_imported_standing, derive_federation_factor
        factor = derive_federation_factor(signed_factor=Fraction(1, 3), receiver_signed=True)
        result = calculate_imported_standing(exportable_base=80, factor=factor, source_zone="zone:a",
                                             receiving_zone="zone:b", ceilings=CEILINGS, root_available=True)
        self.assertEqual(result.raw_base, Fraction(80, 3))
        self.assertEqual(result.base_trust, Decimal("26.666666666666"))

    def test_nonterminating_person_standing_and_import_round_down(self):
        from kinetic_trust_library.v3.person_standing import (
            calculate_imported_person_standing, calculate_person_standing,
        )
        local = calculate_person_standing(
            subject="person:a", zone="zone:a", signed_acts=(), por_contribution=0,
            terminator_standing=Fraction(100, 9), ceilings={}, zone_risk=Decimal("0.5"), evaluated_at=1000)
        self.assertEqual(local.raw_base, Fraction(10, 3))
        self.assertEqual(local.base_trust, Decimal("3.333333333333"))
        self.assertEqual(local.effective_trust, Decimal("1.6666666666665"))
        imported = calculate_imported_person_standing(
            subject="person:a", source_zone="zone:a", receiving_zone="zone:b", exportable_base=50,
            agreement_exists=True, receiver_signed=True, person_factor=Fraction(1, 3), zone_ceiling=100)
        self.assertEqual(imported.base_trust, Decimal("16.666666666666"))


@unittest.skipUnless(find_spec("rfc8785"), "install v3-proofs")
class WireSpellingTests(unittest.TestCase):
    def test_every_rounded_value_has_one_exact_json_spelling(self):
        import rfc8785
        from kinetic_trust_library.v3.wire_precision import wire_ceiling, wire_floor, wire_number
        for value in (Fraction(1, 3), Fraction(100, 7), Fraction(1, 10**13), Fraction(299999, 3000)):
            for rounded in (wire_floor(value), wire_ceiling(value)):
                with self.subTest(value=value, rounded=rounded):
                    self.assertEqual(Decimal(str(json.loads(rfc8785.dumps(wire_number(rounded))))), rounded)

    def test_declared_values_stay_exact_when_they_can_be_written(self):
        from kinetic_trust_library.v3.wire_precision import wire_bound
        exact = Decimal("0.12345678901234")
        self.assertEqual(wire_bound(exact, up=False), exact)
        self.assertEqual(wire_bound(exact, up=True), exact)
        unwritable = Decimal("52.50000000000000000000001")
        self.assertEqual(wire_bound(unwritable, up=False), Decimal("52.5"))
        self.assertEqual(wire_bound(unwritable, up=True), Decimal("52.500000000001"))

    def test_proof_numbers_never_overstate_what_a_verifier_recomputes(self):
        from random import Random
        from kinetic_trust_library.v3.core_risk import assess_five_factor_risk
        from kinetic_trust_library.v3.evidence_state import assess_required_factor
        from kinetic_trust_library.v3.risk import _FACTORS
        from kinetic_trust_library.v3.wire_precision import project_wire_trust
        random = Random(20261226)
        weights = dict(zip(_FACTORS, ("0.29", "0.18", "0.24", "0.12", "0.17")))
        for _ in range(500):
            stress = {name: Decimal(random.randrange(10**20)) / 10**20 for name in _FACTORS}
            base = Decimal(random.randrange(10**22)) / 10**20
            risk = assess_five_factor_risk(tuple(
                assess_required_factor(factor=name, required_signals=(name,), populated_signals={name: 0},
                                       measured_stress=stress[name]) for name in _FACTORS), weights=weights)
            wire = project_wire_trust(base, risk, weights=weights)
            recomputed = sum(Fraction(weights[name]) * Fraction(wire.stress[name]) for name in _FACTORS)
            self.assertGreaterEqual(wire.risk, max(risk.measured_risk, recomputed))
            self.assertLessEqual(wire.base_trust, base)
            self.assertLessEqual(wire.effective_trust, Fraction(wire.base_trust) * (1 - recomputed))
            exact = Fraction(base) * (1 - Fraction(risk.measured_risk))
            self.assertLess(exact - Fraction(wire.effective_trust), Fraction(1, 10**9))


class TierPrecisionTests(unittest.TestCase):
    def test_long_derived_trust_is_classified_without_crossing_a_boundary(self):
        from kinetic_trust_library.v3.base_trust import calculate_native_base_trust
        from kinetic_trust_library.v3.core_capacity import project_native_capacity
        from tests.unit.core.test_v3_native_capacity_projection import preflight

        def capacity_at(trust):
            root = (Fraction(trust) - 70) * Fraction(10, 3)
            standing = calculate_native_base_trust(por_contribution=70, root_score=root, peer_share=0,
                                                   peer_score=0, ceilings=CEILINGS)
            self.assertEqual(standing.base_trust, trust)
            return project_native_capacity(preflight(), standing=standing, demand=1)

        for trust, tier in (("71.99999999999999999999999999999999999999", "analyst"),
                            ("72.00000000000000000000000000000000000001", "operator")):
            with self.subTest(trust=trust):
                self.assertEqual(capacity_at(Decimal(trust)).measured_tier, tier)
