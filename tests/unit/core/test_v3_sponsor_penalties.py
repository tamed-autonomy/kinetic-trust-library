"""What a subject's violation costs its sponsor (KTP-IDENTITY 6.4)."""
from dataclasses import replace
from decimal import Decimal
from fractions import Fraction
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3 import api

F = Fraction


def bond(**changes):
    return api.BondCapital(**{**dict(bond_id="bond:1", stake_amount="8.7", intrinsic_base=0, depth=1, opened_at=100,
                                     expires_at=900, violated=False), **changes})


def violation(**changes):
    return api.BondViolation(**{**dict(anchor="finding:1", severity="MODERATE", occurred_at=500, after_closure=False), **changes})


def owed(*violations, rate=2, now=1000, **changes):
    changes.setdefault("violated", any(not getattr(item, "after_closure", True) for item in violations))
    return api.project_sponsor_obligations(
        sponsor_base=87, obligations=(api.SponsorObligation(bond(**changes), rate, violations),), now=now)


class PenaltyTests(unittest.TestCase):
    def test_penalty_is_severity_times_stake_times_rate(self):
        for severity, factor in (("MINOR", F(1, 10)), ("MODERATE", F(3, 10)), ("SEVERE", F(7, 10)), ("CRITICAL", F(1))):
            for rate in (1, "2.5", 5):
                with self.subTest(severity=severity, rate=rate):
                    self.assertEqual(api.calculate_bond_penalty(severity=severity, liable_amount="8.7", penalty_rate=rate),
                                     factor * F("8.7") * F(rate))
        result = owed(violation())
        # More than the 4.35 collateral: the penalty comes out of the sponsor's E_base.
        self.assertEqual((result.total_penalty, result.base_after_penalty), (F("5.22"), F("81.78")))

    def test_an_unknown_severity_or_rate_has_no_price(self):
        for change in (dict(severity="minor"), dict(severity=None), dict(severity=["MINOR"]), dict(penalty_rate="0.9"),
                       dict(penalty_rate="5.1"), dict(penalty_rate=None), dict(liable_amount=-1), dict(liable_amount=101)):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                api.calculate_bond_penalty(**{**dict(severity="MINOR", liable_amount=8, penalty_rate=2), **change})

    def test_after_closure_the_residual_is_liable(self):
        late = violation(occurred_at=950, after_closure=True)
        self.assertEqual(owed(late).total_penalty, F("0.522"))
        for closed in (dict(intrinsic_base=80), dict(previously_closed=True)):
            with self.subTest(closed=closed):
                early = violation(occurred_at=500, after_closure=True)
                self.assertEqual(owed(early, now=600, **closed).total_penalty, F("0.522"))
        # An inherited liability is liable at the value it was transferred at.
        self.assertEqual(owed(late, depth=2, transferred_residual="0.5").total_penalty, F("0.3"))

    def test_every_violation_counts_and_standing_stops_at_zero(self):
        first, second = violation(), violation(anchor="finding:2", severity="CRITICAL", occurred_at=600)
        self.assertEqual(owed(first, second).total_penalty, F("5.22") + F("17.4"))
        many = tuple(replace(second, anchor=f"finding:{index}") for index in range(6))
        self.assertEqual(owed(*many).base_after_penalty, 0)

    def test_the_original_stake_stays_liable_while_the_bond_is_open(self):
        """KTP-IDENTITY 8.2 speaks of the remaining stake; the formula of 6.4 names the stake."""
        self.assertEqual(owed(violation(), intrinsic_base=60).total_penalty, F("5.22"))

    def test_facts_that_contradict_the_bond_are_refused(self):
        late = violation(occurred_at=950, after_closure=True)
        for name, violations, changes in (
                ("violated without a finding", (), dict(violated=True)),
                ("finding without violated", (violation(),), dict(violated=False)),
                ("before the bond opened", (violation(occurred_at=99),), {}),
                ("in the future", (violation(occurred_at=1001),), {}),
                ("first one after the bond expired", (violation(occurred_at=900),), {}),
                ("after closure of an open bond", (violation(occurred_at=500, after_closure=True),), dict(now=600)),
                ("after closure, yet before the expiry that closed it", (violation(occurred_at=899, after_closure=True),), {}),
                ("still open after it closed", (replace(late, anchor="finding:2", occurred_at=400), violation()),
                 dict(previously_closed=True)),
                ("inherited, yet of the open bond", (violation(),), dict(transferred_residual="0.87")),
                ("one finding twice", (violation(), violation()), {}),
                ("not a finding", ("finding:1",), dict(violated=True)),
        ):
            with self.subTest(name), self.assertRaises(ValidationError):
                owed(*violations, **changes)
        for change in (dict(anchor=""), dict(anchor=None), dict(occurred_at=1.5), dict(after_closure=0), dict(severity="NONE")):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                owed(violation(**change), violated=True)

    def test_a_refused_claim_costs_the_collateral_half(self):
        for state, expected in (("none", 0), ("pending", 0), ("rejected", F("4.35")), ("misattestation", F("4.35"))):
            with self.subTest(state=state):
                self.assertEqual(owed(for_cause_state=state).total_penalty, expected)
        # A claim that nobody decided before the expiry costs nothing. An heir made no claim.
        self.assertEqual(owed(for_cause_state="pending", now=1000).total_penalty, 0)
        self.assertEqual(owed(for_cause_state="rejected", transferred_residual="0.87").total_penalty, 0)

    def test_a_sustained_claim_ends_the_liability(self):
        released = owed(for_cause_state="sustained", violated=True)
        self.assertEqual((released.total_penalty, released.capital.total_reserved), (0, 0))
        # An earlier violation that the claim did not concern was already owed.
        self.assertEqual(owed(violation(), for_cause_state="sustained").total_penalty, F("5.22"))

    def test_penalties_shrink_what_the_sponsor_can_stake(self):
        result = owed(violation(), now=800)
        self.assertEqual(result.capital.sponsor_base, F("81.78"))
        self.assertEqual(result.capital.available_base, F("81.78") - F("8.7"))
        matured = tuple(api.SponsorObligation(bond(bond_id=f"bond:{index}"), 1) for index in range(100))
        self.assertEqual(api.project_sponsor_obligations(sponsor_base=87, obligations=matured, now=1000).capital.available_base, 0)

    def test_the_inventory_is_complete_and_exact(self):
        one = api.SponsorObligation(bond(), 2)
        for obligations in ([one], (one, one), (bond(),), (replace(one, violations=[]),), (replace(one, penalty_rate=0),),
                            (replace(one, capital=None),)):
            with self.subTest(obligations=str(obligations)[:60]), self.assertRaises(ValidationError):
                api.project_sponsor_obligations(sponsor_base=87, obligations=obligations, now=1000)


class SuccessionTests(unittest.TestCase):
    """KTP-IDENTITY 6.4: decommissioning is not an exit."""

    def test_a_liability_moves_at_its_current_value(self):
        inherited = api.transfer_ancestral_liabilities((bond(), bond(bond_id="bond:2", stake_amount=20)), now=1000)
        self.assertEqual([item.transferred_residual for item in inherited], [F("0.87"), 2])
        self.assertEqual([item.depth for item in inherited], [1, 1])
        again = api.transfer_ancestral_liabilities(inherited, now=2000)
        self.assertEqual([item.transferred_residual for item in again], [F("0.87"), 2])
        capital = api.project_sponsor_capital(sponsor_base=50, bonds=again, now=2000)
        self.assertEqual(capital.total_reserved, F("2.87"))

    def test_an_active_bond_leaves_its_permanent_share(self):
        moved, = api.transfer_ancestral_liabilities((bond(violated=True),), now=500)
        self.assertEqual(moved.transferred_residual, F("0.87"))

    def test_a_released_bond_leaves_nothing_and_an_open_claim_stays_open(self):
        self.assertEqual(api.transfer_ancestral_liabilities((bond(for_cause_state="sustained"),), now=1000), ())
        for before, after in (("pending", "pending"), ("rejected", "none"), ("misattestation", "none"), ("none", "none")):
            with self.subTest(before=before):
                moved, = api.transfer_ancestral_liabilities((bond(for_cause_state=before),), now=1000)
                self.assertEqual(moved.for_cause_state, after)

    def test_an_ancestor_can_hold_its_own_share_and_an_inherited_one(self):
        inherited, = api.transfer_ancestral_liabilities((bond(),), now=1000)
        capital = api.project_sponsor_capital(sponsor_base=50, bonds=(bond(depth=2), inherited), now=1000)
        self.assertEqual(capital.total_reserved, F("0.957"))
        with self.assertRaises(ValidationError):
            api.project_sponsor_capital(sponsor_base=50, bonds=(inherited, inherited), now=1000)

    def test_only_a_complete_valid_inventory_moves(self):
        for bonds in ([bond()], (bond(), bond()), ("bond:1",), (bond(stake_amount=0),)):
            with self.subTest(bonds=str(bonds)[:40]), self.assertRaises(ValidationError):
                api.transfer_ancestral_liabilities(bonds, now=1000)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class InstalledObligationsTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        self.installed = NativeDeployment()

    def owe(self, *violations, **changes):
        from tests.unit.core._v3_sponsor_obligations import obligation
        self.installed.sponsor_obligations = [obligation(violations, **changes)]

    def base(self):
        return self.installed.core()[1].base

    def test_a_penalty_lowers_the_sponsors_own_standing(self):
        before = self.base()
        self.assertNotIn("sponsor_penalty", dict(before.ceilings))
        self.owe({})
        after = self.base()
        self.assertEqual(F(after.base_trust), F(before.base_trust) - F("5.22"))
        self.assertEqual(dict(after.ceilings)["sponsor_penalty"], after.base_trust)
        self.owe({"severity": "CRITICAL"}, stake=50, penalty_rate=5)
        self.assertEqual(self.base().base_trust, 0)

    def test_a_very_distant_ancestor_still_gets_its_proof(self):
        """The liability never ends, and at depth 40 the penalty has 40 decimal places."""
        self.owe(dict(occurred_at=950, severity="MINOR", after_closure=True), expires_at=900, depth=40)
        result = self.installed.evaluate()
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")

    def test_the_penalty_comes_off_the_standing_that_every_ceiling_allows(self):
        self.installed.zone_mass = 20
        self.owe({})
        self.assertEqual(self.base().base_trust, Decimal("14.78"))

    def test_a_penalty_does_not_hide_that_the_zones_ceiling_binds(self):
        self.installed.zone_mass = 20
        self.owe({})
        self.assertTrue(self.installed.core()[1].mass_review_required)

    def test_the_result_says_whether_anyone_asked(self):
        self.owe({}, bond_id="bond:9")
        checked = self.installed.core()[1].sponsor_obligations
        self.assertEqual([(item.bond_id, item.cause, item.amount) for item in checked.penalties], [("bond:9", "finding:0", F("5.22"))])
        self.installed.sponsor_obligations = None
        self.assertIsNone(self.installed.core()[1].sponsor_obligations)

    def test_the_penalty_reaches_the_proof(self):
        self.owe({})
        claims = json.loads(self.installed.issue().payload_bytes)["ktp"]
        self.assertIn("sponsor_penalty", {item["ceiling"] for item in claims["applicable_ceilings"]})

    def test_a_standing_source_cannot_choose_the_penalty(self):
        self.installed.additional_ceilings = {"sponsor_penalty": 100}
        with self.assertRaisesRegex(ValidationError, "built-in"):
            self.installed.core()

    def test_a_penalty_after_issuance_stops_the_action(self):
        self.assertEqual(self.installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        from tests.unit.core._v3_sponsor_obligations import obligation
        self.installed.live_sponsor_obligations = [obligation([dict(severity="CRITICAL")], stake=50, penalty_rate=5)]
        self.assertEqual(self.installed.evaluate().reason, "TRUST_INSUFFICIENT")

    def test_an_agent_that_can_sponsor_needs_the_check(self):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        for generation, expected in ((6, "NATIVE_PREREQUISITES_VALID"), (7, "SPONSOR_OBLIGATIONS_REQUIRED")):
            with self.subTest(generation=generation):
                self.installed = NativeDeployment(generation=generation)
                self.installed.live_sponsor_obligations = None
                self.assertEqual(self.installed.evaluate().reason, expected)
        self.installed.sponsor_obligations = None
        with self.assertRaisesRegex(ValidationError, "SPONSOR_OBLIGATIONS_REQUIRED"):
            self.installed.claims()

    def test_a_result_ends_with_its_inventory(self):
        self.assertEqual(self.installed.evaluate().expires_at, 1006)
        self.installed.obligations_lifetime = 4
        with self.assertRaisesRegex(ValidationError, "outlive"):
            self.installed.claims()
        self.installed.obligations_lifetime, self.installed.live_obligations_lifetime = 100, 4
        self.assertEqual(self.installed.evaluate().expires_at, 1004)

    def test_an_inventory_of_another_zone_is_refused(self):
        self.installed.obligations_zone = "zone:beta"
        with self.assertRaisesRegex(ValidationError, "obligations"):
            self.installed.claims()
        self.installed.obligations_zone, self.installed.live_obligations_zone = "zone:alpha", "zone:beta"
        self.assertEqual(self.installed.evaluate().reason, "SOFTWARE_CORE_BINDING")

    def test_only_the_current_inventory_of_this_agent_counts(self):
        from tests.unit.core._v3_sponsor_obligations import obligation, obligations_policy
        facts = dict(actual_operation=self.installed.operation, evaluated_at=1000)

        def evaluate(change=None, obligations=(), clock_healthy=True):
            return obligations_policy(obligations, deployment=self.installed.deployment, zone="zone:alpha", change=change).evaluate(
                clock_healthy=clock_healthy, **facts)
        self.assertEqual(evaluate().total_penalty, 0)
        wrong = "sha256:" + "0" * 64
        for name, value in (("deployment_digest", wrong), ("profile_digest", wrong), ("operation_digest", wrong),
                            ("sponsor", "agent:guarantor:7gen:other:0001"), ("checked_at", 999), ("expires_at", 1000),
                            ("expires_at", None), ("obligations", {}), ("extra", 1)):
            with self.subTest(name=name, value=value), self.assertRaises(ValidationError):
                evaluate(lambda state: state.update({name: value}))
        whole = obligation()
        for name, broken in (("rate", {k: v for k, v in whole.items() if k != "penalty_rate"}), ("extra", dict(whole, note=1)),
                             ("capital", dict(whole, capital={"bond_id": "bond:1"})), ("violations", dict(whole, violations={})),
                             ("violation", dict(whole, violations=[{"anchor": "finding:1"}])), ("type", "bond:1")):
            with self.subTest(name), self.assertRaises(ValidationError):
                evaluate(obligations=[broken])
        with self.assertRaises(ValidationError):
            evaluate(clock_healthy=False)

    def test_installation_requires_one_exact_policy(self):
        import rfc8785
        from tests.unit.core._v3_sponsor_obligations import obligations_policy
        policy = obligations_policy((), deployment=self.installed.deployment, zone="zone:alpha")
        profile = json.loads(policy.profile_bytes)
        for change in (dict(id=""), dict(version=0), dict(zone=None), dict(formula="cap-at-collateral-v1"), dict(extra=1)):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                replace(policy, profile_bytes=rfc8785.dumps(dict(profile, **change)))
        for change in (dict(context_source=object()), dict(algorithm="md5"), dict(profile_bytes=profile)):
            with self.subTest(change=str(change)[:40]), self.assertRaises(ValidationError):
                replace(policy, **change)
        standing = self.installed.standing_verifier()
        other = obligations_policy((), deployment=dict(self.installed.deployment, id="other"), zone="zone:alpha")
        for wrong in (object(), other):
            with self.subTest(wrong=type(wrong).__name__), self.assertRaisesRegex(ValidationError, "obligations"):
                replace(standing, sponsor_obligations_verifier=wrong)

    def test_a_foreign_sponsor_is_charged_at_home_only(self):
        """KTP-FEDERATION 5.4: the sponsor's own zone assesses the penalty."""
        from tests.unit.core._v3_native_fixture import NativeDeployment
        self.installed = NativeDeployment(federated=True)
        self.assertEqual(self.installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        self.assertIsNone(self.installed.core()[1].sponsor_obligations)
        from tests.unit.core._v3_sponsor_obligations import obligations_policy
        policy = obligations_policy((), deployment=self.installed.deployment, zone="zone:alpha")
        with self.assertRaisesRegex(ValidationError, "home zone"):
            replace(self.installed.standing_verifier(), sponsor_obligations_verifier=policy)


@unittest.skipUnless(find_spec("rfc8785") and find_spec("jsonschema"), "install v3-proofs")
class PersonObligationsTests(unittest.TestCase):
    def evaluate(self, obligations=(), **changes):
        from tests.unit.core._v3_sponsor_obligations import obligations_policy
        from tests.unit.core.test_v3_installed_person_standing import fixture
        installed = fixture()
        policy = None if obligations is None else obligations_policy(
            obligations, deployment=installed["dp"], zone=changes.pop("zone", "zone:blue"), **changes)
        return replace(installed["v"], sponsor_obligations_verifier=policy).evaluate(
            roots=installed["roots"], actual_operation=installed["op"], evaluated_at=installed["now"], clock_healthy=True)

    def test_a_penalty_lowers_a_persons_standing(self):
        from tests.unit.core._v3_sponsor_obligations import obligation
        self.assertEqual(self.evaluate().standing.base_trust, 66)
        result = self.evaluate([obligation([{}])])
        self.assertEqual((result.standing.base_trust, result.standing.effective_trust), (Decimal("60.78"), Decimal("45.585")))
        self.assertEqual(dict(result.standing.ceilings)["sponsor_penalty"], F("60.78"))
        self.assertEqual(result.sponsor_obligations.total_penalty, F("5.22"))
        self.assertIsNone(self.evaluate(None).sponsor_obligations)
        late = dict(occurred_at=950, severity="MINOR", after_closure=True)
        distant = self.evaluate([obligation([late], expires_at=900, depth=40)])
        self.assertEqual(distant.standing.base_trust, Decimal("65.999999999999"))

    def test_a_result_ends_with_its_inventory_and_stays_in_its_zone(self):
        self.assertEqual(self.evaluate(lifetime=1).expires_at, self.evaluate().evaluated_at + 1)
        with self.assertRaisesRegex(ValidationError, "obligations"):
            self.evaluate(zone="zone:other")

    def test_the_ledger_cannot_choose_the_penalty(self):
        from tests.unit.core.test_v3_installed_person_standing import fixture
        installed = fixture(ceilings={"sponsor_penalty": 100})
        with self.assertRaisesRegex(ValidationError, "penalty"):
            installed["v"].evaluate(roots=installed["roots"], actual_operation=installed["op"],
                                    evaluated_at=installed["now"], clock_healthy=True)

    def test_no_proof_without_the_check(self):
        """Any person can sponsor, so nobody can tell that none is owed without asking."""
        from tests.unit.core.test_v3_person_claims import fixture
        source = fixture()["source"]
        self.assertIsNotNone(source())
        standing = source().standing
        object.__setattr__(standing, "sponsor_obligations", None)
        with self.assertRaisesRegex(ValidationError, "SPONSOR_OBLIGATIONS_REQUIRED"):
            source()


if __name__ == "__main__":
    unittest.main()
