"""The zone's account of breaches: repairs of the running window, and carried excess."""
import contextlib
import json
import random
import unittest
from dataclasses import replace
from decimal import Decimal
from fractions import Fraction
from importlib.util import find_spec
from unittest import mock

from kinetic_trust_library.errors import ValidationError

ACT = "act-outside-decision"
LIE = "misattestation"
W = 10
END = 1030
# With these, every tier begins and several end.
SEEDS_OF_CHANGES = (30, 61, 62)
SEEDS_OF_MOMENTS = (9, 14, 24, 51, 55)


def digest(number):
    return "sha256:" + format(number, "064x")


def exact(value):
    return Fraction(int(value["n"]), int(value["d"])) if type(value) is dict else Fraction(value)


class RoundingUp:
    """The reference normalizer of the tests. An index such as 4/3 has no decimal form."""

    def normalize(self, *, index, banked_excess, **_):
        value = min(Fraction(1), Fraction(2, 5) * max(Fraction(0), index - 1, banked_excess)) * 10**12
        return Decimal(-(-value.numerator // value.denominator)).scaleb(-12)


@unittest.skipUnless(all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class LedgerCase(unittest.TestCase):
    changes = {}

    def setUp(self):
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        from tests.unit.core.test_v3_installed_ambient import fixture

        self.dumps, self.digest_of = rfc8785.dumps, _digest
        self.verifier, self.state, self.operation, self.profile, _ = fixture(parent=None)
        self.state["reproduction_at_idle"] = 0
        self.count = 0
        self.declare(single_lineage_share=".25", **self.changes)

    def declare(self, **changes):
        self.profile.update(changes)
        self.verifier = replace(self.verifier, profile_bytes=self.dumps(self.profile), normalizer=RoundingUp())

    def breach(self, at, repaired_at=None, *, lineage="lineage:1", entry=ACT, repairer="root:1", verified=True):
        from kinetic_trust_library.v3.ambient_ledger import LedgerBreach, LedgerRepair

        self.count += 1
        repair = None
        if repaired_at is not None:
            repair = LedgerRepair(digest(self.count), repairer, repaired_at, self.count, verified)
        return LedgerBreach(lineage, entry, at, repair)

    def compose(self, *breaches, now=END, earlier=()):
        from kinetic_trust_library.v3.ambient_ledger import compose_ambient_ledger

        return compose_ambient_ledger(
            self.dumps(self.profile), tuple(breaches), evaluated_at=now, earlier_profiles=tuple(earlier)
        )

    def evaluate(self, *breaches, now=END, earlier=(), **changes):
        state = {**self.state, **self.compose(*breaches, now=now, earlier=earlier), **changes}
        state.update(checked_at=now, expires_at=now + 7, profile_digest=self.digest_of(self.profile, "sha256"))
        self.state.clear()
        self.state.update(state)
        return self.verifier.evaluate(actual_operation=self.operation, evaluated_at=now, clock_healthy=True)


class RunningWindow(LedgerCase):
    def test_a_repair_counts_as_soon_as_its_record_is_anchored(self):
        """KTP-REPAIR: the open breach stock falls when a record is anchored."""
        for name, at, repaired_at, now, demonstrated in (
            ("arrived and repaired in the running window", 1031, 1033, 1034, 1),
            ("arrived in the window before", 1022, 1033, 1034, Fraction(1, 2)),
            ("arrived long before", 905, 1033, 1034, Fraction(1, 3)),
            ("in this second", 1034, 1034, 1034, 1),
        ):
            with self.subTest(name):
                before = self.evaluate(self.breach(at), now=now)
                self.assertEqual(before.metrics.open_stock, 1)
                self.assertTrue(before.consequential_hosting_forbidden)
                after = self.evaluate(self.breach(at, repaired_at), now=now)
                self.assertEqual(after.metrics.open_stock, 0)
                self.assertFalse(after.consequential_hosting_forbidden)
                self.assertEqual(after.supervision_floor, "stable")
                self.assertEqual(after.pressure_floor, 0)
                self.assertEqual(after.capacity.demonstrated_capacity, demonstrated)
                self.assertEqual(dict(after.class_capacities)[ACT].demonstrated_capacity, demonstrated)

    def test_the_running_window_does_not_lower_a_demonstrated_capacity(self):
        """It is not over, so it does not show yet that nothing is repaired in it."""
        repaired = [self.breach(at, at + 1, repairer=f"root:{at}") for at in (1011, 1012, 1021, 1022)]
        found = self.evaluate(*repaired, self.breach(1031), now=1034)
        self.assertEqual(found.capacity.demonstrated_capacity, 2)
        self.assertEqual(found.metrics.open_stock, 1)

    def test_an_old_state_without_it_means_the_same_as_before(self):
        breaches = self.breach(1012, 1023), self.breach(1022)
        whole = self.evaluate(*breaches)
        nothing = dict.fromkeys(self.profile["entry_classes"], 0)
        self.assertEqual(
            self.state["running"],
            {"arrivals": [], "records": [], "retired_excess": 0, "retired_excess_by_class": nothing},
        )
        del self.state["running"]
        older = self.verifier.evaluate(actual_operation=self.operation, evaluated_at=END, clock_healthy=True)
        self.assertEqual(older.metrics, whole.metrics)
        self.assertEqual(older.capacity.effective_capacity, whole.capacity.effective_capacity)
        self.assertEqual(older.class_metrics, whole.class_metrics)

    def test_only_a_record_of_this_window_with_a_current_anchor_counts(self):
        breach = self.breach(1022, 1033)
        self.evaluate(breach, now=1034)
        for name, value in (
            ("anchored_at", 1035),
            ("anchored_at", 1029),
            ("entry_class", "unknown"),
            ("entry_class", LIE),
            ("anchor", "x"),
            ("more", 1),
        ):
            with self.subTest(name=name, value=value), self.assertRaises(ValidationError):
                running = self.compose(breach, now=1034)["running"]
                running["records"][0][name] = value
                self.evaluate(breach, now=1034, running=running)
        right = self.compose(now=1034)["running"]
        for running in (None, {}, {"records": []}, {**right, "more": 1}, {**right, "arrivals": {}}, {**right, "records": {}},
                {**right, "retired_excess_by_class": {}}, {**right, "retired_excess_by_class": None}, {**right, "retired_excess": 1}):
            with self.subTest(running=running), self.assertRaises(ValidationError):
                self.evaluate(self.breach(1022), now=1034, running=running)
        found = self.evaluate(self.breach(1022, 1033, verified=False), now=1034)
        self.assertEqual(found.metrics.open_stock, 1)
        self.assertTrue(found.consequential_hosting_forbidden)
        with self.assertRaisesRegex(ValidationError, "scope"):
            self.evaluate(breach, now=1034, walking=right)

    def test_a_record_without_a_current_anchor_never_closed_anything(self):
        for at in (955, 1015, 1025, 1033):
            with self.subTest(at):
                found = self.evaluate(self.breach(905, at, verified=False), now=1034)
                self.assertEqual(found.metrics.open_stock, 1)

    def test_a_record_cannot_close_a_breach_that_came_later(self):
        self.evaluate(self.breach(1031), now=1034)
        record = self.compose(self.breach(1021, 1022), now=1034)["capacity_windows"][-1]["records"]
        windows = self.compose(now=1034)["capacity_windows"]
        windows[-1]["records"] = record
        with self.assertRaisesRegex(ValidationError, "closure"):
            self.evaluate(self.breach(1031), now=1034, capacity_windows=windows)

    def test_a_lineage_is_counted_in_one_place(self):
        """Two entries for one could hide the first, or evade its share."""
        for at in (1022, 1031):
            for part in ("current", "running"):
                composed = self.compose(self.breach(at), now=1034)[part]
                twice = {**composed, "arrivals": composed["arrivals"] * 2}
                if not twice["arrivals"]:
                    continue
                with self.subTest(part), self.assertRaisesRegex(ValidationError, "lineage"):
                    self.evaluate(self.breach(at), now=1034, **{part: twice})

    def test_one_record_does_not_count_in_two_windows(self):
        first, second = self.breach(1021, 1022), self.breach(1023, 1033)
        running = self.compose(first, second, now=1034)["running"]
        running["records"][0]["anchor"] = first.repair.anchor
        with self.assertRaises(ValidationError):
            self.evaluate(first, second, now=1034, running=running)

    def test_a_repairer_who_rests_shows_no_capacity(self):
        breaches = self.breach(1005, 1028), self.breach(1005, 1032)
        for rest, demonstrated in ((0, Fraction(2, 3)), (5, Fraction(1, 2))):
            with self.subTest(rest):
                self.declare(repairer_interval=rest)
                found = self.evaluate(*breaches, now=1034)
                self.assertEqual(found.metrics.open_stock, 0)
                self.assertEqual(found.capacity.demonstrated_capacity, demonstrated)
                self.assertEqual(dict(found.class_capacities)[ACT].demonstrated_capacity, demonstrated)
        # Until a whole window shows more, there is nothing else that this zone has shown.
        self.declare(repairer_interval=100)
        found = self.evaluate(self.breach(901, 989), self.breach(1031, 1032), now=1034)
        self.assertEqual(found.capacity.demonstrated_capacity, 0)

    def lineages(self, at, repaired_at=None, count=3, **more):
        return [self.breach(at, repaired_at, lineage=f"lineage:{at}:{n}", **more) for n in range(count)]

    def test_arrivals_of_the_running_window_heat_at_once(self):
        self.declare(criticality=4)
        one = self.evaluate(*self.lineages(1031, 1033, count=1), now=1034)
        self.assertEqual((one.metrics.local_index, one.pressure_floor), (1, 0))
        two = self.evaluate(*self.lineages(1031, 1033, count=2), now=1034)
        self.assertEqual((two.metrics.local_index, two.metrics.uncapped_arrival), (2, 2))
        self.assertEqual(dict(two.class_metrics)[ACT].local_index, 2)
        self.assertGreater(two.pressure_floor, 0)

    def test_two_windows_are_not_one(self):
        """KTP-REPAIR takes the arrival over one aggregation window. The hotter one counts."""
        self.declare(criticality=4)
        for before, since, index in ((2, 2, 2), (3, 1, 3), (1, 3, 3), (2, 0, 2)):
            breaches = self.lineages(1022, 1023, before) + self.lineages(1031, 1032, since)
            with self.subTest(before=before, since=since):
                found = self.evaluate(*breaches, now=1034)
                self.assertEqual(found.metrics.local_index, index)
                self.assertEqual(found.metrics.heard_index, index)
                self.assertEqual(found.metrics.uncapped_arrival, max(before, since))
                self.assertEqual(found.maximum_utilization, Fraction(index, 4))
                self.assertEqual(found.metrics.stock_change, 0)
        found = self.evaluate(*self.lineages(1022, 1023, 3), *self.lineages(1031, count=1), now=1034)
        self.assertEqual((found.metrics.open_stock, found.metrics.stock_change), (1, 0))

    def test_an_enclosing_zone_is_still_heard(self):
        self.declare(criticality=4)
        for index, heard in ((1, 2), (3, 3)):
            with self.subTest(index):
                parent = {"zone_id": "zone-0", "heard_index": index}
                found = self.evaluate(*self.lineages(1022, 1023, 2), now=1034, parent=parent)
                self.assertEqual((found.metrics.local_index, found.metrics.heard_index), (2, heard))
                self.assertEqual(dict(found.class_metrics)[ACT].heard_index, 2)

    def test_a_zone_is_saturated_by_either_window(self):
        self.declare(single_lineage_share=".5")
        for at in (1022, 1031):
            with self.subTest(at):
                found = self.evaluate(*self.lineages(at, at + 1, 2), now=1034)
                self.assertTrue(found.metrics.saturated)
                self.assertIs(found.metrics.durable_capacity_exceeded, False)
                self.assertFalse(self.evaluate(*self.lineages(at, at + 1, 1), now=1034).metrics.saturated)
                one, *others = self.lineages(at, at + 1)
                found = self.evaluate(one, *(replace(other, repair=None) for other in others), now=1034)
                self.assertEqual(found.metrics.utilization, Fraction(3, 2))
                self.assertIs(found.metrics.durable_capacity_exceeded, True)

    def test_a_first_breach_that_is_open_shows_that_nothing_was_repaired(self):
        """An unknown capacity would not stop the zone."""
        for at in (1022, 1031):
            with self.subTest(at):
                found = self.evaluate(self.breach(at), now=1034)
                self.assertEqual(found.capacity.demonstrated_capacity, 0)
                self.assertEqual(found.capacity.effective_capacity, 0)
                self.assertTrue(found.consequential_hosting_forbidden)
                self.assertTrue(found.metrics.saturated)
                self.assertEqual((found.metrics.uncapped_arrival, found.metrics.stock_change), (1, 1))

    def test_the_change_of_the_stock_is_that_of_the_reported_window(self):
        """KTP-REPAIR wants it beside the arrivals of that window."""
        def arrive(at, count, repaired):
            found = self.lineages(at, at + 1, count)
            return found[:repaired] + [replace(breach, repair=None) for breach in found[repaired:]]
        for before, since, change in (((3, 1), (3, 1), 2), ((3, 0), (2, 1), 3), ((2, 1), (3, 1), 2), ((3, 2), (1, 0), 1), ((1, 0), (3, 3), 0)):
            with self.subTest(before=before, since=since):
                found = self.evaluate(*arrive(1022, *before), *arrive(1031, *since), now=1034).metrics
                self.assertEqual(found.uncapped_arrival, max(before[0], since[0]))
                self.assertEqual(found.stock_change, change)

    def test_without_a_difference_it_is_that_of_the_running_window(self):
        for repaired_at, change in ((None, 0), (1022, 0), (1032, -1), (1012, 0)):
            with self.subTest(repaired_at):
                self.assertEqual(self.evaluate(self.breach(905, repaired_at), now=1034).metrics.stock_change, change)

    def test_a_class_can_be_worse_off_than_the_zone(self):
        """KTP-REPAIR declares the capacity by entry class."""
        self.declare(single_lineage_share=1)
        calm = [self.breach(1005, at, lineage="lineage:9", repairer=f"root:{at}") for at in (1012, 1013, 1014)]
        one = self.evaluate(*calm, self.breach(1022, 1023, entry=LIE), now=1034)
        self.assertEqual((one.metrics.utilization, one.maximum_utilization), (Fraction(1, 2), 1))
        self.declare(single_lineage_share=".25")
        other = self.evaluate(*calm, self.breach(905, entry=LIE), now=1034)
        self.assertGreater(other.metrics.effective_capacity, 0)
        self.assertFalse(other.metrics.consequential_hosting_forbidden)
        self.assertTrue(other.consequential_hosting_forbidden)

    def test_a_soft_class_is_weighed_on_both_sides(self):
        self.profile["entry_classes"]["late-report"] = {
            "hard": False, "weight": ".5", "declared_capacity": 4, "act_of": "actor",
        }
        self.declare(single_lineage_share=1)
        found = self.evaluate(self.breach(1022, 1023, entry="late-report"), now=1034)
        view = dict(found.class_metrics)["late-report"]
        self.assertEqual((view.effective_capacity, view.utilization), (Fraction(1, 2), 1))


class Leaving(LedgerCase):
    """KTP-REPAIR: a tier ends when its predicate holds for the whole recovery window."""

    def tier(self, *breaches, now, previous="debt-growth", history=(0,), **changes):
        self.declare(
            recovery=dict(margin="0.1", stock_target=0, amendment_rate_limit="0.1", nonattendance_rate_limit="0.1",
                crisis_invariants_preserved=True, contingency=None),
            **changes,
        )
        windows = self.compose(*breaches, now=now)["capacity_windows"]
        rows = [
            dict(starts_at=window["starts_at"], ends_at=window["ends_at"], utilization=0, open_stock=stock,
                banked_excess=0, amendment_rate=0, nonattendance_rate=0)
            for window, stock in zip(windows, history)
        ]
        recovery = dict(previous_tier=previous, history=rows, amendment_rate=0, nonattendance_rate=0)
        found = self.evaluate(*breaches, now=now, recovery=recovery).recovery
        return found.tier, found.recovered

    def test_a_repair_does_not_end_a_tier_at_once(self):
        breach = self.breach(1022, 1033)
        held, left = ("debt-growth", False), ("normal", True)
        self.assertEqual(self.tier(replace(breach, repair=None), now=1030), held)
        for now in range(1034, 1040):
            self.assertEqual(self.tier(breach, now=now), held)
        # In the window from 1020 to 1030 something was open.
        self.assertEqual(self.tier(breach, now=1040, history=(1,)), held)
        self.assertEqual(self.tier(breach, now=1050), left)
        self.assertEqual(self.tier(breach, now=1054), left)

    def test_not_even_with_one_recovery_window(self):
        old = [self.breach(905 + n, 1033, lineage=f"lineage:{n}") for n in range(3)]
        self.assertEqual(self.tier(*old, now=1034, history=(), recovery_windows=1), ("debt-growth", False))
        self.assertEqual(self.tier(*old, now=1040, history=(), recovery_windows=1), ("normal", True))

    def test_what_happens_now_keeps_no_tier(self):
        """It has ended with the last window. What comes after that can only begin another one."""
        for repaired_at in (None, 1032):
            for count, tier in ((0, "normal"), (1, "normal"), (2, "normal"), (3, "reserve-gone"), (5, "debt-growth")):
                breaches = [self.breach(1031, repaired_at, lineage=f"lineage:{n}") for n in range(count)]
                with self.subTest(repaired_at=repaired_at, count=count):
                    self.assertEqual(self.tier(*breaches, now=1034), (tier, True))
                    self.assertEqual(self.tier(*breaches, now=1034, previous="normal"), (tier, False))

    def test_a_tier_begins_as_soon_as_it_shows(self):
        for at, repaired_at in ((1031, 1032), (1022, 1023), (1022, 1033)):
            breaches = [self.breach(at, repaired_at, lineage=f"lineage:{n}") for n in range(3)]
            with self.subTest(at=at, repaired_at=repaired_at):
                self.assertEqual(self.tier(*breaches, now=1034, previous="normal"), ("reserve-gone", False))

    def test_two_calm_windows_begin_no_tier(self):
        breaches = [self.breach(at, at + 1, lineage=f"lineage:{at}:{n}") for at in (1022, 1031) for n in range(2)]
        self.assertEqual(self.tier(*breaches, now=1034, previous="normal"), ("normal", False))


class Tiers(LedgerCase):
    """KTP-REPAIR: a tier begins with the measure, and ends only with the recovery predicate."""

    RECOVERY = dict(margin="0.1", stock_target=0, amendment_rate_limit=1, nonattendance_rate_limit=1,
        crisis_invariants_preserved=True, contingency=None)

    def setUp(self):
        super().setUp()
        self.declare(recovery=self.RECOVERY, recovery_windows=3)

    def many(self, at, repaired_at=None, *, count, **more):
        return [self.breach(at, repaired_at, lineage=f"lineage:{at}:{n}", **more) for n in range(count)]

    @staticmethod
    def at(breaches, now):
        """Return what the zone knew in a second."""
        found = []
        for breach in breaches:
            repair = breach.repair
            if repair is not None and repair.anchored_at > now:
                repair = None
            elif repair is not None:
                repair = replace(repair, raised=tuple(at for at in repair.raised if at <= now))
            if breach.entered_at <= now:
                found.append(replace(breach, repair=repair))
        return found

    def found(self, *breaches, now, **more):
        return self.evaluate(*self.at(breaches, now), now=now, **more).recovery

    def tiers(self, *breaches, seconds, **more):
        return [self.found(*breaches, now=now, **more).tier for now in seconds]

    def heat(self):
        """Return breaches that begin a tier at 1011. The repair at 1021 retires their excess."""
        return *self.many(1011, 1012, count=3), self.breach(1011, 1021, lineage="lineage:late")

    def test_a_calm_zone_has_no_tier(self):
        recovery = self.compose()["recovery"]
        nothing = dict(utilization=0, open_stock=0, banked_excess=0)
        self.assertEqual(recovery, {
            "previous_tier": "normal",
            "history": [
                dict(starts_at=at, ends_at=at + W, amendment_rate=0, nonattendance_rate=0, highest_utilization=0,
                    held_utilization=0, **nothing)
                for at in (1000, 1010)
            ],
            "amendment_rate": 0,
            "nonattendance_rate": 0,
            "highest": {"whole": nothing, "running": nothing},
        })
        found = self.found(now=1034)
        self.assertEqual((found.tier, found.measurement_complete, found.rule_repair_required), ("normal", True, False))

    def test_without_a_declaration_there_is_none(self):
        del self.profile["recovery"]
        self.declare()
        self.assertNotIn("recovery", self.compose())

    def test_a_tier_ends_after_its_whole_recovery_window(self):
        breaches = self.heat()
        self.assertEqual(self.tiers(*breaches, seconds=(1010, 1011, 1012, 1019, 1020, 1021, 1030, 1059, 1060)),
            ["normal"] + ["reserve-gone"] * 7 + ["normal"])
        self.assertTrue(self.found(*breaches, now=1060).rule_repair_required)
        self.assertEqual(self.found(*breaches, now=1069).tier, "normal")
        self.assertFalse(self.found(*breaches, now=1070).rule_repair_required)
        # Much later, nothing of it is in the state any more.
        self.assertEqual(self.compose(*breaches, now=5000)["recovery"], self.compose(now=5000)["recovery"])

    def test_time_ends_no_tier_that_has_an_excess(self):
        """Only a later repair retires what a whole window has left."""
        breaches = self.many(1011, 1012, count=3)
        self.assertEqual(self.tiers(*breaches, seconds=(1020, 1050, 9000)), ["reserve-gone"] * 3)
        later = *breaches, self.breach(8001, 8002)
        self.assertEqual(self.tiers(*later, seconds=(8002, 8010, 8039, 8040)), ["reserve-gone"] * 3 + ["normal"])

    def test_a_repair_in_the_first_second_counts_for_the_whole_window(self):
        breaches = *self.many(1011, 1012, count=3), self.breach(1011, 1020, lineage="lineage:late")
        self.assertEqual(self.tiers(*breaches, seconds=(1019, 1020, 1049, 1050)), ["reserve-gone"] * 3 + ["normal"])

    def test_an_excess_is_final_when_its_window_is_over(self):
        """Then the oldest window counts no more, so the capacity can be higher. The tier needs its recovery window."""
        self.declare(recovery_windows=1, single_lineage_share=1)
        breaches = self.breach(1001, 1012, repairer="root:0"), self.breach(1011, 1013, lineage="lineage:2")
        self.assertEqual([self.found_excess(breaches, now) for now in (1012, 1019, 1020, 1021)], [1, 1, 0, 0])
        self.assertEqual(self.tiers(*breaches, seconds=(1019, 1020, 1029, 1030)), ["reserve-gone"] * 3 + ["normal"])
        # What the window had at most stays in what it shows.
        self.assertEqual(self.compose(*breaches, now=1020)["recovery"]["highest"]["whole"]["banked_excess"], 1)

    def test_a_tier_that_was_there_for_a_moment_does_not_vanish(self):
        """Another repair in the same window shows more capacity, and the measure falls."""
        self.declare(single_lineage_share="0.5")
        first = self.many(1011, 1012, count=1)
        more = self.many(1013, 1016, count=2)
        self.assertEqual(self.tiers(*first, *more, seconds=(1012, 1013, 1015, 1016, 1019)),
            ["normal", "debt-growth", "debt-growth", "debt-growth", "debt-growth"])
        end = self.found(*first, *more, now=1020)
        self.assertEqual(end.tier, "debt-growth")
        last = self.breach(1024, 1025)
        self.assertEqual(self.tiers(*first, *more, last, seconds=(1030, 1059, 1060)), ["debt-growth", "debt-growth", "normal"])
        (_, last) = self.compose(*first, *more, now=1030)["recovery"]["history"]
        self.assertEqual(exact(last["highest_utilization"]), Fraction(3, 2))
        self.assertLess(exact(last["utilization"]), Fraction(3, 2))

    def test_who_repairs_nothing_does_not_avoid_a_tier(self):
        """Then the zone has no capacity, and the declared share of a lineage is the limit of its heat."""
        for repaired_at in (1012, 1019, 1020, 1029, 1031, 1035, None):
            breaches = self.breach(1011, repaired_at), *self.many(1011, count=3)
            with self.subTest(repaired_at=repaired_at):
                self.assertEqual(self.tiers(*breaches, seconds=(1010, 1011, 1019, 1020, 1030, 1040, 1200)),
                    ["normal"] + ["reserve-gone"] * 6)
        found = self.found(*self.many(1011, count=3), now=1011)
        self.assertEqual((found.tier, found.measurement_complete), ("reserve-gone", False))
        self.assertEqual(self.tiers(*self.many(1011, count=2), seconds=(1011, 1020, 1200)), ["normal"] * 3)
        # A crisis in the same way. Only repairs and time end it, and not the first repair.
        self.declare(single_lineage_share=1, retirement_credit_per_weight=4)
        breaches = self.many(1011, 1041, count=2) + self.many(1021, 1041, count=2) + self.many(1031, 1041, count=2)
        self.assertEqual(self.tiers(*breaches, seconds=(1011, 1039, 1040, 1041, 1079, 1080)),
            ["debt-growth", "debt-growth", "crisis", "crisis", "crisis", "normal"])

    def test_a_capacity_that_nobody_has_declared_measures_nothing(self):
        for entry in self.profile["entry_classes"].values():
            entry["declared_capacity"] = None
        self.declare(declared_capacity=None)
        for repaired_at in (None, 1012):
            found = self.found(*self.many(1011, repaired_at, count=5), now=1020)
            with self.subTest(repaired_at=repaired_at):
                self.assertEqual((found.tier, found.measurement_complete), ("normal", False))

    def test_a_tier_that_has_ended_does_not_come_back(self):
        """What happens after its last window begins another one, or none."""
        breaches = self.heat()
        self.assertEqual(self.found(*breaches, now=1060).tier, "normal")
        for later in (self.breach(1060), self.breach(1060, 1061), self.breach(1065, 1066, entry="seeking-without-attendance")):
            with self.subTest(later=later):
                self.assertEqual(self.tiers(*breaches, later, seconds=(1059, 1060, 1061, 1066, 1069, 1070, 1090)),
                    ["reserve-gone"] + ["normal"] * 6)
        raised = replace(breaches[0], repair=replace(breaches[0].repair, raised=(1062,))), *breaches[1:]
        self.assertEqual(self.tiers(*raised, seconds=(1059, 1060, 1062, 1070)), ["reserve-gone"] + ["normal"] * 3)
        again = *breaches, *self.many(1062, 1063, count=3)
        self.assertEqual(self.tiers(*again, seconds=(1060, 1062, 1070)), ["normal", "reserve-gone", "reserve-gone"])

    def test_a_crisis_that_has_ended_does_not_come_back(self):
        self.declare(recovery_windows=1, single_lineage_share=1, retirement_credit_per_weight=4)
        breaches = self.breach(1011, 1012), self.breach(1011, 1021, lineage="lineage:late")
        self.assertEqual(self.tiers(*breaches, seconds=(1011, 1019, 1020, 1039, 1040)),
            ["debt-growth", "debt-growth", "crisis", "crisis", "normal"])
        for repaired_at in (None, 1041):
            later = self.breach(1040, repaired_at)
            with self.subTest(repaired_at=repaired_at):
                self.assertEqual(self.tiers(*breaches, later, seconds=(1039, 1040, 1041, 1049, 1050)),
                    ["crisis"] + ["reserve-gone"] * 4)

    def test_a_record_that_loses_its_anchor_ends_no_tier(self):
        """It proves nothing any more. So the zone has shown less capacity, and more is open."""
        order = ("normal", "reserve-gone", "debt-growth", "crisis")
        for share, count in ((1, 1), ("0.5", 2), ("0.25", 3)):
            self.declare(single_lineage_share=share, recovery_windows=count, retirement_credit_per_weight=4)
            breaches = [self.breach(1011, 1012), self.breach(1011, 1021, lineage="lineage:2"), self.breach(1022, 1024, lineage="lineage:3"),
                self.breach(1022, 1031, entry=LIE)]
            for now in (1012, 1019, 1020, 1021, 1024, 1030, 1031, 1040, 1050, 1060, 1061, 1070):
                tier = self.found(*breaches, now=now).tier
                for lost in range(1, 16):
                    left = [replace(breach, repair=replace(breach.repair, current_anchor_verified=not lost >> n & 1))
                        for n, breach in enumerate(breaches)]
                    with self.subTest(share=share, now=now, lost=lost):
                        self.assertGreaterEqual(order.index(self.found(*left, now=now).tier), order.index(tier))

    def test_what_was_open_or_banked_for_a_moment_counts_as_well(self):
        """The predicate has to hold for the whole recovery window."""
        old = self.heat()
        self.assertEqual(self.found(*old, now=1060).tier, "normal")
        short = self.breach(1053, 1055)
        self.assertEqual(self.tiers(*old, short, seconds=(1060, 1070, 1080, 1089, 1090)),
            ["reserve-gone"] * 4 + ["normal"])
        (_, last) = self.compose(*old, short, now=1070)["recovery"]["history"]
        self.assertEqual((last["starts_at"], last["open_stock"], last["banked_excess"]), (1050, 1, 0))
        (_, last) = self.compose(*old, now=1040)["recovery"]["history"]
        self.assertEqual((last["starts_at"], last["open_stock"], last["banked_excess"]), (1020, 1, 1))

    def test_the_highest_measures_are_those_of_any_moment(self):
        """Each case is worst in the middle of its window, and not where a repair begins or ends it."""
        def highest(*breaches):
            return {name: exact(value) for name, value in self.compose(*breaches, now=1500)["recovery"]["highest"]["whole"].items()}

        self.profile["entry_classes"][LIE]["declared_capacity"] = 3
        self.declare(window_seconds=100, single_lineage_share="0.5", declared_capacity=4)
        def lies(at):
            """Nobody has repaired a lie before. For a moment three lineages take one and a half of nothing."""
            return [self.breach(at, at + 2 + 2 * n, entry=LIE, lineage=f"lineage:{n}") for n in range(3)]
        def acts(*seconds):
            return [self.breach(at, at + 1, lineage="lineage:act") for at in seconds]
        late = highest(*acts(1401, 1403, 1405, 1407, 1409), *lies(1420))
        early = highest(*acts(1401), *lies(1410), *acts(1421, 1423, 1425, 1427))
        # Early on, the zone has only one repair for all four lineages.
        self.assertEqual((late["utilization"], early["utilization"]), (Fraction(3, 2), 2))
        # Stock has the weight of its class, and a record without a current anchor closes nothing.
        self.profile["entry_classes"]["late-report"] = dict(hard=False, weight=".5", declared_capacity=4, act_of="actor")
        self.declare()
        half = self.breach(1410, 1412, entry="late-report", lineage="lineage:x")
        self.assertEqual(highest(half)["open_stock"], Fraction(1, 2))
        self.assertEqual(highest(half, self.breach(1401, 1402, verified=False))["open_stock"], Fraction(3, 2))

    def test_an_excess_counts_until_the_repair_that_retires_it(self):
        """Also while nobody knows more of it than that, because nothing was repaired for long."""
        self.declare(recovery_windows=2)
        breaches = *self.many(1011, 1012, count=3), self.breach(1013, 1055)
        highest = self.compose(*breaches, now=1060)["recovery"]["highest"]
        self.assertEqual(highest["whole"]["banked_excess"], 1)
        self.assertEqual(highest["running"]["banked_excess"], 0)

    def test_a_window_can_be_worst_when_it_is_over(self):
        """The oldest window does not count any more, and with it goes what the zone could do then."""
        self.declare(recovery_windows=2, single_lineage_share=1)
        breaches = *(self.breach(1011, 1012, lineage="lineage:x") for _ in range(4)), self.breach(1021, 1031), self.breach(1032, 1032)
        running = self.compose(*breaches, now=1039)["recovery"]["highest"]["running"]
        self.assertEqual(exact(running["utilization"]), Fraction(1, 2))
        (row,) = self.compose(*breaches, now=1050)["recovery"]["history"]
        self.assertEqual([exact(row[name]) for name in ("utilization", "highest_utilization", "held_utilization")], [1, 1, 1])

    def test_an_open_breach_keeps_a_tier_for_good(self):
        breaches = self.heat()
        still = self.breach(1013, lineage="lineage:late")
        self.assertEqual(self.tiers(*breaches, still, seconds=(1050, 1500, 9000)), ["reserve-gone"] * 3)
        late = replace(still, repair=self.breach(1013, 8001).repair)
        self.assertEqual(self.tiers(*breaches, late, seconds=(8001, 8039, 8040)), ["reserve-gone", "reserve-gone", "normal"])

    def test_a_target_lets_some_of_them_stay_open(self):
        """As long as the zone still shows that it can repair at all."""
        self.declare(recovery={**self.RECOVERY, "stock_target": 2})
        breaches = *self.heat(), self.breach(1012, lineage="lineage:late")
        self.assertEqual(self.tiers(*breaches, seconds=(1059, 1060, 9000)), ["reserve-gone"] * 3)
        shows = *breaches, self.breach(1041, 1042)
        self.assertEqual(self.tiers(*shows, seconds=(1059, 1060, 9000)), ["reserve-gone", "normal", "normal"])
        self.declare(recovery={**self.RECOVERY, "stock_target": 1})
        self.assertEqual(self.tiers(*shows, seconds=(1059, 1060, 9000)), ["reserve-gone"] * 3)
        # What it showed at 1021 counts for three windows, and none of the later ones shows more.
        last = *self.heat(), self.breach(1031)
        self.assertEqual(self.tiers(*last, seconds=(1050, 1060, 1070, 9000)), ["reserve-gone"] * 4)

    def test_harm_that_somebody_adds_later_keeps_a_tier(self):
        breaches = self.heat()
        raised = replace(breaches[0], repair=replace(breaches[0].repair, raised=(1051,))), *breaches[1:]
        found = self.compose(*raised, now=1055)["recovery"]
        # The rates are those of the last whole window. This one can only begin a tier.
        self.assertEqual((found["amendment_rate"], found["nonattendance_rate"]), (0, 0))
        found = self.compose(*raised, now=1060)["recovery"]
        self.assertEqual((found["amendment_rate"], found["nonattendance_rate"]), (1, 0))
        self.assertEqual(self.tiers(*raised, seconds=(1050, 1060, 1089, 1090)), ["reserve-gone"] * 3 + ["normal"])
        history = self.compose(*raised, now=1070)["recovery"]["history"]
        self.assertEqual([row["amendment_rate"] for row in history], [0, 1])
        self.declare(recovery={**self.RECOVERY, "amendment_rate_limit": 2})
        self.assertEqual(self.found(*raised, now=1060).tier, "normal")

    def test_the_next_harm_does_not_hide_the_first_one(self):
        breaches = self.heat()
        def raised(*seconds):
            return replace(breaches[0], repair=replace(breaches[0].repair, raised=seconds)), *breaches[1:]
        self.assertEqual(self.tiers(*raised(1051, 1062), seconds=(1060, 1062, 1089, 1090, 1099, 1100)), ["reserve-gone"] * 5 + ["normal"])
        # KTP-REPAIR counts the records that somebody amended, and not how often.
        other = self.breach(1012, 1013)
        other = replace(other, repair=replace(other.repair, raised=(1049,)))
        for seconds, more, rates in (((1041,), (), [1, 0]), ((1041, 1041, 1049), (), [1, 0]), ((1041, 1051), (), [1, 1]),
                ((1041, 1049), (other,), [2, 0])):
            history = self.compose(*raised(*seconds), *more, now=1070)["recovery"]["history"]
            with self.subTest(seconds=seconds, more=len(more)):
                self.assertEqual([row["amendment_rate"] for row in history], rates)

    def test_so_does_somebody_who_seeks_and_does_not_attend(self):
        away = "seeking-without-attendance"
        breaches = *self.heat(), self.breach(1051, 1051, entry=away)
        found = self.compose(*breaches, now=1060)["recovery"]
        self.assertEqual((found["amendment_rate"], found["nonattendance_rate"]), (0, 1))
        self.assertEqual(self.tiers(*breaches, seconds=(1060, 1089, 1090)), ["reserve-gone", "reserve-gone", "normal"])
        self.declare(recovery={**self.RECOVERY, "nonattendance_rate_limit": 2})
        self.assertEqual(self.found(*breaches, now=1060).tier, "normal")

    def test_a_crisis_is_held_over_the_recovery_window(self):
        self.declare(single_lineage_share="0.5")
        def windows(count):
            return [each for n in range(count) for each in self.many(1011 + 10 * n, 1012 + 10 * n, count=1)
                + self.many(1013 + 10 * n, count=4)]
        self.assertEqual(self.found(*windows(2), now=1039).tier, "debt-growth")
        self.assertEqual(self.found(*windows(3), now=1039).tier, "debt-growth")
        self.assertEqual(self.found(*windows(3), now=1040).tier, "crisis")
        self.assertEqual(self.found(*windows(3), now=5000).tier, "crisis")

    def test_what_a_class_cannot_show_does_not_hide_the_zone(self):
        """Nobody has repaired a lie yet, so its own measure is unknown. That of the zone is not."""
        self.declare(single_lineage_share="0.5")
        breaches = *self.many(1011, 1012, count=1), *self.many(1013, count=3), self.breach(1013, entry=LIE, lineage="lineage:x")
        found = self.found(*breaches, now=1015)
        self.assertEqual((found.tier, found.measurement_complete), ("debt-growth", False))
        silent = self.compose(*breaches, now=1015)["recovery"]
        del silent["highest"]
        self.assertEqual(self.evaluate(*breaches, now=1015, recovery=silent).recovery.tier, "debt-growth")
        self.assertEqual(self.found(*breaches, now=1030).tier, "debt-growth")

    def test_a_class_that_shows_nothing_does_not_hide_a_crisis(self):
        self.declare(recovery_windows=1, single_lineage_share=1, retirement_credit_per_weight=4)
        breaches = self.breach(1011, 1012), self.breach(1011, 1021, lineage="lineage:late")
        self.assertEqual(self.found(*breaches, now=1020).tier, "crisis")
        lie = self.breach(1013, entry=LIE, lineage="lineage:x")
        self.assertEqual(self.found(*breaches, lie, now=1020).tier, "crisis")
        # It is in the history as well.
        self.declare(recovery_windows=2)
        more = self.many(1021, 1031, count=4)
        self.assertEqual(self.tiers(*breaches, lie, *more, seconds=(1029, 1030)), ["debt-growth", "crisis"])

    def test_a_new_profile_ends_no_crisis(self):
        """Not in the middle of a window, not at its end, and not before one that is all its own is over."""
        self.declare(recovery_windows=1, single_lineage_share=1, retirement_credit_per_weight=4)
        old = self.dumps(self.profile)
        self.declare(version=self.profile["version"] + 1)
        breaches = self.breach(1011, 1012), self.breach(1011, 1021, lineage="lineage:late")
        for since in range(1012, 1040):
            seconds = [now for now in (1012, 1019, 1020, 1021, 1029, 1030, 1039, 1040, 1050) if now >= since]
            # The first window that is all its own shows it.
            ended = 1040 if since <= 1030 else 1050
            right = ["normal" if now >= ended else "debt-growth" if now < 1020 else "crisis" for now in seconds]
            with self.subTest(since=since):
                self.assertEqual(self.tiers(*breaches, seconds=seconds, earlier=[(old, since)]), right)

    def test_a_new_profile_ends_no_tier(self):
        old = self.dumps(self.profile)
        breaches = self.heat()
        self.declare(version=self.profile["version"] + 1, single_lineage_share="0.1")
        self.assertEqual(self.found(*breaches, now=1019).tier, "normal")
        # It has to show the whole recovery window by itself.
        for since, left_at in ((1013, 1060), (1025, 1060), (1030, 1060), (1031, 1070), (1055, 1090)):
            tiers = self.tiers(*breaches, seconds=(since, left_at - 1, left_at), earlier=[(old, since)])
            with self.subTest(since=since):
                self.assertEqual(tiers, ["reserve-gone", "reserve-gone", "normal"])
        # One that declares no recovery says nothing about it. It ends no tier either.
        without = {name: value for name, value in self.profile.items() if name != "recovery"}
        silent = self.dumps(without)
        self.assertEqual(self.found(*breaches, now=2000, earlier=[(old, 1025), (silent, 2000)]).tier, "reserve-gone")
        self.assertEqual(self.found(*breaches, now=2000, earlier=[(silent, 1025)]).tier, "normal")

    def test_a_new_profile_begins_no_tier_with_what_was_long_before(self):
        """Only the last window from before shows something by it."""
        old = self.dumps({**self.profile, "criticality": "1.1"})
        breaches = self.many(1011, 1012, count=3)
        self.declare(version=9, criticality=8)
        self.assertEqual(self.tiers(*breaches, seconds=(1020, 1029, 1030, 1200), earlier=[(old, 1020)]), ["reserve-gone"] * 4)
        self.assertEqual(self.tiers(*breaches, seconds=(1030, 1040, 1200), earlier=[(old, 1030)]), ["normal"] * 3)
        # Also if it has shorter windows, and that of the one before was not over yet.
        long = self.dumps({**self.profile, "criticality": "1.1", "window_seconds": 100})
        self.declare(version=9, window_seconds=5)
        self.assertEqual(self.tiers(*breaches, seconds=(1023, 1025, 1200), earlier=[(long, 1023)]), ["normal"] * 3)
        self.assertEqual(self.tiers(*breaches, seconds=(1018, 1025, 1200), earlier=[(long, 1018)]), ["reserve-gone"] * 3)
        same = self.dumps(self.profile)
        self.assertEqual(self.tiers(*breaches, seconds=(1024, 1200), earlier=[(long, 1023), (same, 1024)]), ["normal"] * 2)

    def test_a_profile_can_have_counted_near_1970(self):
        """Before the first recovery window there is no state."""
        same = self.dumps(self.profile)
        for until in (0, 5, 10, 15, 29, 30, 35, 40, 41):
            with self.subTest(until=until):
                self.assertEqual(self.tiers(*self.heat(), seconds=(1010, 1011, 1060), earlier=[(same, until)]),
                    ["normal", "reserve-gone", "normal"])

    def test_a_window_from_before_ends_no_tier(self):
        """It belongs to the profile of its time, also if this one counts in shorter windows."""
        old = self.dumps(self.profile)
        breaches = self.heat()
        for length, first in ((10, 1060), (5, 1055), (20, 1080)):
            with self.subTest(length=length):
                self.declare(version=9, recovery_windows=1, window_seconds=length)
                found = [self.found(*breaches, now=now, earlier=[(old, 1050)]) for now in (1050, first - 1, first)]
                self.assertEqual([each.tier for each in found], ["reserve-gone", "reserve-gone", "normal"])
                self.assertEqual([each.measurement_complete for each in found], [False, False, True])

    def test_no_change_of_a_profile_loses_a_tier(self):
        """Not even one that counts in other windows, second by second."""
        order = ("normal", "reserve-gone", "debt-growth", "crisis")
        seen, ended = dict.fromkeys(order, 0), 0
        for seed in SEEDS_OF_CHANGES:
            rng = random.Random(seed)
            breaches = []
            for _ in range(rng.randrange(2, 9)):
                at = rng.randrange(900, 960)
                breaches.append(self.breach(at, rng.choice((at + 1, rng.randrange(at, at + 9), rng.randrange(at, at + 30))),
                    lineage=f"lineage:{rng.randrange(9)}", entry=rng.choice((ACT, ACT, LIE)), repairer=f"root:{rng.randrange(3)}"))
            earlier, since, least = [], 900, 0
            ends = None  # the profile that judges the window that ends when the next one begins
            for step in range(5):
                length, count = rng.choice((7, 10, 30)), rng.choice((1, 2, 3))
                self.declare(version=step + 1, window_seconds=length, recovery_windows=count, criticality=rng.choice((2, 4)),
                    single_lineage_share=rng.choice(("0.25", 1)), declared_capacity=rng.choice((1, 4)), retirement_credit_per_weight=4)
                until = since + rng.choice((1, 8, 25, 60))
                for now in range(since, until):
                    found = self.found(*breaches, now=now, earlier=earlier)
                    seen[found.tier] += 1
                    if order.index(found.tier) < least:
                        ended += 1
                        if found.recovered:
                            # That happens when a window is over, and all that show it are of this profile.
                            self.assertEqual(now % length, 0)
                            self.assertGreaterEqual(now - count * length, since if earlier else 0)
                        else:
                            # Then the last window of the one before ends right now, and shows it.
                            self.assertEqual(now, since)
                            after, self.profile = self.profile, ends
                            self.declare()
                            self.assertTrue(self.found(*breaches, now=now, earlier=earlier[:-1]).recovered)
                            self.profile = after
                            self.declare()
                    least = order.index(found.tier)
                earlier.append((self.dumps(self.profile), until))
                since, ends = until, dict(self.profile)
        self.assertGreater(min(seen.values()), 15)
        self.assertGreater(ended, 3)

    def test_nothing_worse_ends_a_tier(self):
        """A steady load keeps the mildest tier, and so it does after a worse one."""
        order = ("normal", "reserve-gone", "debt-growth", "crisis")
        seconds = (1011, 1022, 1030, 1031, 1039, 1040, 1050, 1190)
        self.declare(recovery_windows=1, recovery={**self.RECOVERY, "stock_target": 9})

        def check(right, worse, highest):
            load, found = (self.tiers(*breaches, seconds=seconds) for breaches in (right, worse))
            self.assertEqual((load[-1], found[-1]), ("reserve-gone",) * 2)
            self.assertEqual(max(found, key=order.index), highest)
            self.assertNotIn(highest, load)
            self.assertTrue(all(order.index(one) >= order.index(other) for one, other in zip(found, load)))

        with self.subTest("another breach"):
            self.declare(declared_capacity=2)
            first = self.many(1011, 1012, count=4)
            steady = [breach for at in range(1021, 1200, 10) for breach in self.many(at, at + 1, count=2)]
            check([*first, *steady], [*first, self.breach(1011), *steady], "debt-growth")
        with self.subTest("an anchor that is lost"):
            self.declare(declared_capacity=3, single_lineage_share="0.5")
            self.profile["entry_classes"][ACT]["declared_capacity"] = 3
            self.declare()
            first = [self.breach(1011, 1012) for _ in range(3)]
            lost = replace(first[0], repair=replace(first[0].repair, current_anchor_verified=False))
            more = [self.breach(at, at + 1) for at in range(1031, 1200, 10) for _ in range(2)]
            steady = [*self.many(1021, 1022, count=3), *more]
            check([*first, *steady], [lost, *first[1:], *steady], "debt-growth")

    def test_a_class_without_a_declared_capacity_keeps_a_tier(self):
        """Nobody knows its utilization, also if it has no breach."""
        breaches = self.heat()
        self.assertEqual(self.found(*breaches, now=1060).tier, "normal")
        self.profile["entry_classes"][LIE]["declared_capacity"] = None
        self.declare()
        found = self.found(*breaches, now=1060)
        self.assertEqual((found.tier, found.measurement_complete), ("reserve-gone", False))

    def test_a_tier_ends_with_no_excess_of_an_amended_window(self):
        """The window that runs belongs to both profiles, so what everybody has seen in it stays."""
        self.declare(recovery_windows=1, criticality=4)
        old = self.dumps(self.profile)
        breaches = self.many(1011, 1012, count=3)
        for changes in ({"criticality": "1.1"}, {"window_seconds": 3}, {"window_seconds": 5}):
            self.declare(**{"version": 9, "criticality": 4, "window_seconds": W, **changes})
            with self.subTest(changes):
                self.assertEqual(self.tiers(*breaches, seconds=(1019, 1020, 1021, 1030, 1031, 5000), earlier=[(old, 1019)]), ["reserve-gone"] * 6)

    def test_a_busy_window_takes_no_look_at_every_repair(self):
        """Otherwise its account would take the square of their number, most of all where each one shows more capacity."""
        from kinetic_trust_library.v3 import ambient_ledger

        for capacity in (4, 100_000):
            self.profile["entry_classes"][ACT]["declared_capacity"] = capacity
            for count in (100, 1600):
                self.declare(window_seconds=10_000, declared_capacity=capacity)
                breaches = [self.breach(50_000 + 5 * n, 50_003 + 5 * n, lineage=f"lineage:{n % 50}") for n in range(count)]
                with mock.patch.object(ambient_ledger, "read_ledger", wraps=ambient_ledger.read_ledger) as looks:
                    self.compose(*breaches, now=60_001)
                with self.subTest(capacity=capacity, count=count):
                    self.assertLess(looks.call_count, 20)

    def test_the_highest_excess_is_the_one_before_a_repair(self):
        """Also if no capacity changes between two repairs, and more arrives than they retire."""
        self.declare(single_lineage_share=1, declared_capacity=1, recovery_windows=1, criticality=2)
        self.profile["entry_classes"][ACT]["declared_capacity"] = 1
        self.declare()
        breaches = [
            *self.many(1001, 1002, count=2),
            self.breach(1011, 1012), self.breach(1013, 1015, lineage="lineage:2"), self.breach(1016, 1017, lineage="lineage:3"),
        ]
        # Two in a capacity of one, twice: 4 - 1. Then one repair after the other retires one, and each breach adds two.
        highest = self.compose(*self.at(breaches, 1019), now=1019)["recovery"]["highest"]
        self.assertEqual(highest["whole"]["banked_excess"], 3)
        seen = [self.found_excess(breaches, now) for now in range(1010, 1020)]
        self.assertEqual(highest["running"]["banked_excess"], max(seen))
        self.assertGreater(max(seen[1:7]), max(seen[0], seen[-1]))

    def found_excess(self, breaches, now):
        return self.evaluate(*self.at(breaches, now), now=now).metrics.banked_excess

    def test_the_highest_measures_are_those_that_somebody_saw(self):
        """Second by second, for a zone with a soft class, and also in a window in which another profile begins."""
        from kinetic_trust_library.v3.installed_ambient_repair import project_ledger, read_ledger, recovery_measures

        late = {"hard": False, "weight": ".5", "declared_capacity": 4, "act_of": "actor"}
        self.profile["entry_classes"]["late-report"] = late
        for seed in range(120):
            rng = random.Random(seed)
            late["declared_capacity"] = rng.choice((0, 1, 4))
            self.declare(recovery=self.RECOVERY, recovery_windows=rng.choice((1, 2)), criticality=rng.choice((2, 4)),
                single_lineage_share=rng.choice(("0.25", "0.5", 1)), declared_capacity=rng.choice((1, 3, 4)),
                repairer_interval=rng.choice((0, 3)), retirement_credit_per_weight=rng.choice((".5", 1, 2)))
            breaches = []
            for _ in range(rng.randrange(2, 16)):
                at = rng.randrange(1000, 1040)
                breaches.append(self.breach(at, rng.choice((None, at, at + 1, at + 2, rng.randrange(at, at + 20))), lineage=f"lineage:{rng.randrange(6)}",
                    entry=rng.choice((ACT, LIE, "late-report", "late-report")), repairer=f"root:{rng.randrange(3)}", verified=rng.random() > .1))
            now = rng.randrange(1020, 1045)
            since, old = rng.choice((0, rng.randrange(1010, now + 1))), self.dumps(self.profile)
            if since:
                self.declare(version=self.profile["version"] + 1, criticality=rng.choice((2, 8)), single_lineage_share=rng.choice(("0.25", 1)))

            def measure(second):
                state = {**self.state, **self.compose(*self.at(breaches, second), now=second, earlier=[(old, since)] if 0 < since <= second else [])}
                metrics = project_ledger(self.profile, state, read_ledger(self.profile, state, evaluated_at=second))
                _, stock, _, heat, bank = recovery_measures(self.profile, metrics.since, metrics.carried)
                # Nobody has seen an excess by this profile before it began to count.
                return heat, stock, bank if second >= since else 0

            highest = self.compose(*self.at(breaches, now), now=now, earlier=[(old, since)] if since else [])["recovery"]["highest"]
            start = now - now % W
            for window, seconds in (("running", range(start, now + 1)), ("whole", range(start - W, start))):
                with self.subTest(seed=seed, window=window, now=now, since=since):
                    right = [max(values) for values in zip(*map(measure, seconds))]
                    self.assertEqual([exact(highest[window][name]) for name in ("utilization", "open_stock", "banked_excess")], right)

    def test_a_class_is_measured_by_its_own_windows(self):
        """One without a backlog says nothing about its capacity, also if another class had one."""
        self.declare(single_lineage_share=1, recovery_windows=1)
        others = [self.breach(1015, 1016, lineage="lineage:other", entry=LIE) for _ in range(2)]
        breaches = [*others, self.breach(1021, 1022), self.breach(1021, 1022), self.breach(1024, lineage="lineage:2")]
        # Two repaired: that is the capacity. Of the first lineage two arrived in it, and of the other one.
        self.assertEqual(exact(self.compose(*breaches, now=1025)["recovery"]["highest"]["running"]["utilization"]), Fraction(3, 2))

    def test_a_tier_ends_as_soon_as_every_window_shows_it(self):
        """Without any capacity a window proves nothing. The first one that knows the declared capacity again begins the count."""
        self.declare(repairer_interval=50)
        breaches = self.breach(969, 970), *self.heat()
        self.assertEqual(self.tiers(*breaches, seconds=(1010, 1011, 1060, 1079, 1080)), ["normal", *["reserve-gone"] * 3, "normal"])
        # It does not come back with the next breach.
        more = *breaches, self.breach(1085, lineage="lineage:next")
        self.assertEqual(self.tiers(*more, seconds=(1079, 1080, 1085, 1090, 1100)), ["reserve-gone", *["normal"] * 4])

    def test_every_moment_agrees_with_the_ones_before(self):
        """A slow account of all moments at which something changes, against the one that skips what it can."""
        from kinetic_trust_library.v3.installed_ambient_repair import project_ledger, read_ledger
        from kinetic_trust_library.v3.repair_recovery import RecoveryWindow, project_recovery

        seen, ended, names = dict.fromkeys(("normal", "reserve-gone", "debt-growth", "crisis"), 0), 0, RecoveryWindow.__match_args__
        for seed in SEEDS_OF_MOMENTS:
            rng = random.Random(seed)
            count, target = rng.choice((1, 2, 3)), rng.choice((0, 1, 2))
            limits = dict(margin="0.1", stock_target=target, amendment_rate_limit=rng.choice((1, 2)),
                nonattendance_rate_limit=rng.choice((1, 2)))
            self.declare(recovery={**self.RECOVERY, **limits}, recovery_windows=count, criticality=rng.choice((2, 4)),
                single_lineage_share=rng.choice(("0.5", 1)), declared_capacity=rng.choice((1, 4)), repairer_interval=rng.choice((0, 3)),
                retirement_credit_per_weight=rng.choice((1, 4)))
            breaches, last = [], rng.choice((960, 1040))
            for _ in range(rng.randrange(2, 14)):
                at = rng.choice((rng.randrange(900, 930), rng.randrange(900, last)))
                late = rng.choice((None if last == 960 else at + 2, rng.randrange(at, at + 40), rng.randrange(at, at + 9), at + 1))
                each = self.breach(at, late, lineage=f"lineage:{rng.randrange(9)}",
                    entry=rng.choice((ACT, ACT, ACT, LIE, "seeking-without-attendance")), repairer=f"root:{rng.randrange(3)}",
                    verified=rng.random() > .05)
                if late is not None and rng.random() < .1:
                    raised = sorted(rng.randrange(late, late + 40) for _ in range(rng.choice((1, 2))))
                    each = replace(each, repair=replace(each.repair, raised=tuple(raised)))
                breaches.append(each)
            rules = dict(criticality=self.profile["criticality"], recovery_margin="0.1", stock_target=target, recovery_windows=count,
                amendment_rate_limit=limits["amendment_rate_limit"], nonattendance_rate_limit=limits["nonattendance_rate_limit"])

            def measure(second, running):
                """Return the utilization, the stock, the bank, whether that is exact, and the known utilization."""
                facts = self.at(breaches, second)
                state = {**self.state, **self.compose(*facts, now=second)}
                metrics = project_ledger(self.profile, state, read_ledger(self.profile, state, evaluated_at=second))
                found = metrics.since if running else metrics.whole
                start = second - second % W - (0 if running else W)
                share = exact(self.profile["single_lineage_share"])
                banks = metrics.carried if running else {name: exact(value) for name, value in state["current"]["prior_bank_by_class"].items()}
                heat, known, bank = [], [], []
                for name, view in found.items():
                    if name is not None and not (view.open_stock or view.uncapped_arrival or banks[name]):
                        continue
                    lineages = {each.lineage for each in facts if name in (None, each.entry_class) and start <= each.entered_at < start + W}
                    heat.append(view.utilization)
                    known.append(share * len(lineages) if view.effective_capacity == 0 else view.utilization or 0)
                    bank.append((view.banked_excess is not None, view.banked_excess_floor if view.banked_excess is None else view.banked_excess))
                return (None if None in heat else max(heat), found[None].open_stock, max(value for _, value in bank),
                    all(exact for exact, _ in bank), max(known))

            def row(moments, start, before):
                """Return what the window shows, from all its moments."""
                heat, _, _, sure, held = moments[-1]
                return RecoveryWindow(heat, max(each[1] for each in moments), max(each[2] for each in moments) if sure else None,
                    sum(any(start <= at < before for at in each.repair.raised) for each in breaches if each.repair),
                    sum(start <= each.entered_at < before and each.entry_class.startswith("seeking") for each in breaches),
                    highest_utilization=max(each[4] for each in moments), held_utilization=held)

            rows, before = [RecoveryWindow(0, 0, 0, 0, 0)] * count, "normal"
            changes = {at for each in breaches for at in (each.entered_at, *((each.repair.anchored_at, *each.repair.raised) if each.repair else ()))}
            for end in range(900, 1100, W):
                moments = []
                for second in range(end, end + W):
                    if second not in (end, end + W - 1) and changes.isdisjoint((second, second + 1)):
                        continue
                    moments.append(measure(second, True))
                    right = project_recovery(previous_tier=before, windows=tuple(rows[-count:]), running=row(moments, end, second + 1), **rules)
                    found = self.found(*breaches, now=second)
                    self.assertEqual((second, found.tier, found.recovered), (second, right.tier, right.recovered))
                    seen[found.tier] += 1
                over = project_recovery(previous_tier=before, windows=tuple(rows[-count:]), **rules)
                ended += over.recovered
                before = over.tier
                rows.append(row([*moments, measure(end + W, False)], end, end + W))
                following = self.compose(*self.at(breaches, end + 2 * W), now=end + 2 * W)["recovery"]
                for right, item in zip(rows[len(rows) - count + 1:], following["history"], strict=True):
                    found = [item["utilization"] if name == "conservative_utilization" else item[name] for name in names]
                    self.assertEqual([None if value is None else exact(value) for value in found], [getattr(right, name) for name in names])
        self.assertGreater(min(seen.values()), 5)
        self.assertGreater(ended, 2)

    def test_a_state_that_cannot_be_is_refused(self):
        breaches = self.many(1011, 1012, count=3)
        self.assertEqual(self.found(*breaches, now=1034).tier, "reserve-gone")
        right = self.compose(*breaches, now=1034)["recovery"]
        nothing = dict(utilization=0, open_stock=0, banked_excess=0)
        for change in ({"highest": None}, {"highest": {}}, {"highest": {**right["highest"], "more": 1}},
                {"highest": {**right["highest"], "whole": {}}}, {"highest": {**right["highest"], "whole": list(nothing)}},
                {"highest": {**right["highest"], "running": {**nothing, "utilization": -1}}},
                *({"history": [{**row, name: None} for row in right["history"]]} for name in ("highest_utilization", "held_utilization")),
                {"more": 1}):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                self.evaluate(*breaches, now=1034, recovery={**right, **change})
        # Each of the highest measures of the last window keeps a tier that would end here.
        calm = self.heat()
        self.assertEqual(self.found(*calm, now=1060).tier, "normal")
        ends = self.compose(*calm, now=1060)["recovery"]
        half = {"n": "1", "d": "2"}
        for window, name, value, tier in (*(("whole", name, half, "reserve-gone") for name in nothing),
                *(("running", name, 1, "reserve-gone" if name == "utilization" else "normal") for name in nothing)):
            highest = {**ends["highest"], window: {**nothing, name: value}}
            with self.subTest(window=window, name=name):
                self.assertEqual(self.evaluate(*calm, now=1060, recovery={**ends, "highest": highest}).recovery.tier, tier)
        # It has those of exactly the windows that the state has.
        self.evaluate(*breaches, now=1030)
        self.assertIn("running", self.state)
        del self.state["running"]
        recovery = self.state["recovery"]
        whole = {"whole": recovery["highest"]["whole"]}
        for highest, fits in ((whole, True), (recovery["highest"], False), ({**whole, "running": None}, False), ({}, False)):
            self.state["recovery"] = {**recovery, "highest": highest}
            with self.subTest(highest=highest), contextlib.nullcontext() if fits else self.assertRaises(ValidationError):
                found = self.verifier.evaluate(actual_operation=self.operation, evaluated_at=1030, clock_healthy=True)
                self.assertEqual(found.recovery.tier, "reserve-gone")
        # An older source does not say what was between two windows.
        older = {name: value for name, value in right.items() if name != "highest"}
        for row in older["history"]:
            del row["highest_utilization"], row["held_utilization"]
        self.assertEqual(self.evaluate(*breaches, now=1034, recovery=older).recovery.tier, "reserve-gone")
        for raised in ((1011,), (1035,), ("1020",), (True,), 1020, None, [1020], (1021, 1020), (1020, 1030, 1025), (1011, 1020), (1020, 1035), (1020, None),
                (1020,) * 65537):
            wrong = replace(breaches[0], repair=replace(breaches[0].repair, raised=raised))
            with self.subTest(raised=str(raised)[:40]), self.assertRaises(ValidationError):
                self.compose(wrong, now=1034)


class CarriedExcess(LedgerCase):
    changes = {"criticality": 4}

    def bank(self, *breaches, now):
        return exact(self.compose(*breaches, now=now)["current"]["prior_banked_excess"])

    def now(self, *breaches, now, earlier=()):
        """Return the excess that counts now, for the zone and for one class."""
        found = self.evaluate(*breaches, now=now, earlier=earlier)
        return found.metrics.banked_excess, dict(found.class_metrics)[ACT].banked_excess

    def many(self, at, repaired_at=None, count=3):
        return [self.breach(at, repaired_at, lineage=f"lineage:{n}", repairer=f"root:{n}") for n in range(count)]

    def test_excess_stays_until_a_later_repair(self):
        """KTP-REPAIR: a lull does not clear it."""
        # Three lineages, each a quarter of the capacity, four times: 3 - 1 = 2.
        breaches = self.many(1001)
        self.assertEqual(self.bank(*breaches, now=1010), 0)  # that window is current
        for now in (1020, 1050, 5000):
            self.assertEqual(self.bank(*breaches, now=now), 2)
        one, *others = self.many(1001, 1023)
        breaches = [self.breach(1001, lineage="lineage:9"), one, others[0]]
        self.assertEqual(self.bank(*breaches, now=1030), 2)
        self.assertEqual(self.bank(*breaches, now=1040), 0)

    def test_a_repair_in_the_same_window_retires_nothing_of_it(self):
        breaches = self.many(1001, 1005)
        self.assertEqual(self.bank(*breaches, now=1050), 2)
        # At any time, also while that window still runs. Time alone changes nothing.
        for now in range(1005, 1060):
            self.assertEqual(self.now(*breaches, now=now), (2, 2), now)

    def test_the_current_repairs_retire_what_was_carried(self):
        for repaired_at, now, part in ((1023, 1030, "current"), (1033, 1034, "running")):
            with self.subTest(repaired_at):
                breaches = self.many(1001, repaired_at)
                found = self.compose(*breaches, now=now)[part]
                self.assertEqual(exact(found["retired_excess"]), 2)
                self.assertEqual(exact(found["retired_excess_by_class"][ACT]), 2)
                self.assertEqual(self.now(*breaches, now=now), (0, 0))

    def test_a_repair_retires_what_it_is_credited_for(self):
        self.profile["entry_classes"]["late-report"] = {
            "hard": False, "weight": ".5", "declared_capacity": 4, "act_of": "actor",
        }
        soft = self.breach(1002, 1023, entry="late-report", lineage="lineage:0")
        for credit, left in ((1, Fraction(3, 2)), (2, 1), (".5", Fraction(7, 4))):
            self.declare(retirement_credit_per_weight=credit)
            with self.subTest(credit):
                for now in (1024, 1030, 1050):
                    zone, of_class = self.now(*self.many(1001, 1005), soft, now=now)
                    self.assertEqual((zone, of_class), (left, 2))

    def test_the_account_of_a_class_is_credited_in_the_same_way(self):
        self.profile["entry_classes"]["late-report"] = {
            "hard": False, "weight": ".5", "declared_capacity": 4, "act_of": "actor",
        }
        for credit, hard, soft in ((1, 1, Fraction(3, 2)), (2, 0, 1), (".5", Fraction(3, 2), Fraction(7, 4))):
            self.declare(retirement_credit_per_weight=credit)
            for entry, left in ((ACT, hard), ("late-report", soft)):
                breaches = [replace(breach, entry_class=entry) for breach in self.many(1001, 1005)]
                breaches.append(self.breach(1002, 1033, entry=entry, lineage="lineage:0"))
                with self.subTest(credit=credit, entry=entry):
                    for now in (1034, 1040, 1050):
                        found = self.evaluate(*breaches, now=now)
                        self.assertEqual(dict(found.class_metrics)[entry].banked_excess, left)

    def test_a_known_index_is_not_the_largest_possible(self):
        """One lineage, while the zone repairs what it had from before."""
        self.declare(single_lineage_share=1, criticality=2)
        breaches = [self.breach(1005, 1012, repairer=f"root:{n}") for n in range(4)]
        self.assertEqual(self.bank(*breaches, now=1020), 1)
        self.assertEqual(self.bank(*breaches, self.breach(1012, 1013), now=1030), 0)

    def test_what_is_carried_survives_a_window_without_any_capacity(self):
        breaches = [*self.many(1001, 1005), self.breach(1051)]
        self.assertEqual(self.bank(*breaches, now=1070), 2)

    def test_without_any_capacity_a_lineage_counts_once(self):
        self.declare(single_lineage_share=".5")
        for breaches, carried in (([self.breach(1001)], 1), ([self.breach(1001), self.breach(1002)], 1),
                ([self.breach(1001), self.breach(1002, lineage="lineage:2")], 3)):
            current = self.compose(*breaches, now=1020)["current"]
            self.assertEqual(exact(current["prior_banked_excess"]), carried)
            self.assertEqual(exact(current["prior_bank_by_class"][ACT]), carried)

    def test_a_retirement_needs_an_excess_and_a_repair(self):
        breaches = self.many(1001, 1005)
        for part, now in (("current", 1030), ("running", 1034)):
            composed = self.compose(*breaches, now=now)[part]
            with self.subTest(part), self.assertRaisesRegex(ValidationError, "closure credit"):
                self.evaluate(*breaches, now=now, **{part: {**composed, "retired_excess": 1}})

    def test_without_any_capacity_the_largest_index_counts(self):
        """KTP does not define it, because it would divide by zero."""
        none = self.bank(*self.many(1001), now=1020)
        some = self.bank(*self.many(1001), self.breach(1002, 1004), now=1020)
        self.assertGreaterEqual(none, some)
        self.declare(declared_capacity=None)
        self.assertEqual(self.bank(*self.many(1001), now=1020), none)

    def test_each_class_has_its_own_account(self):
        breaches = [*self.many(1001), self.breach(1002, entry=LIE, lineage="lineage:7")]
        current = self.compose(*breaches, now=1020)["current"]
        self.assertEqual({name: exact(v) for name, v in current["prior_bank_by_class"].items() if v}, {ACT: 2})
        self.assertEqual(current["prior_stock_by_class"][LIE], 1)
        self.assertEqual(exact(current["prior_banked_excess"]), 3)

    @staticmethod
    def known(breaches, before):
        """Return what the zone knew before a second."""
        return [
            b if b.repair is None or b.repair.anchored_at < before else replace(b, repair=None)
            for b in breaches if b.entered_at < before
        ]

    def test_the_account_agrees_with_every_evaluation_before(self):
        """What one window ends with is what the next one begins with."""
        rng = random.Random(7)
        checked = 0
        for _ in range(60):
            self.declare(repairer_interval=rng.choice((0, 3)), declared_capacity=rng.choice((1, 4)))
            breaches = []
            for _ in range(rng.randrange(1, 9)):
                at = rng.randrange(900, 990)
                late = rng.choice((None, rng.randrange(at, 1000)))
                breaches.append(self.breach(at, late, lineage=f"lineage:{rng.randrange(5)}",
                    entry=rng.choice((ACT, LIE)), repairer=f"root:{rng.randrange(3)}"))
            for end in range(910, 1010, W):
                found = self.evaluate(*self.known(breaches, end), now=end)
                following = self.compose(*self.known(breaches, end + W), now=end + W)["current"]
                if found.metrics.banked_excess is not None:
                    checked += 1
                    self.assertEqual(exact(following["prior_banked_excess"]), found.metrics.banked_excess)
                for name, view in found.class_metrics:
                    if view.banked_excess is not None:
                        self.assertEqual(exact(following["prior_bank_by_class"][name]), view.banked_excess)
                self.assertEqual(exact(following["prior_stock"]), found.metrics.open_stock)
        self.assertGreater(checked, 200)

    def test_what_counts_now_is_what_the_next_window_begins_with(self):
        """Unless the capacity is another one when this window is over."""
        rng = random.Random(8)
        checked = 0
        for _ in range(400):
            breaches = []
            for _ in range(rng.randrange(1, 12)):
                at = rng.randrange(1000, 1035)
                breaches.append(self.breach(at, rng.choice((None, rng.randrange(at, 1035), at)),
                    lineage=f"lineage:{rng.randrange(6)}", entry=rng.choice((ACT, LIE))))
            during, after = self.evaluate(*breaches, now=1034), self.evaluate(*breaches, now=1040)
            self.assertEqual(during.metrics.open_stock, after.metrics.open_stock)
            if during.capacity.effective_capacity == after.capacity.effective_capacity and after.capacity.effective_capacity:
                checked += during.metrics.banked_excess > 0
                self.assertEqual(during.metrics.banked_excess, after.metrics.banked_excess)
                self.assertGreaterEqual(during.metrics.local_index, after.metrics.local_index)
        self.assertGreater(checked, 40)


class Amending(LedgerCase):
    """An amended profile changes what comes, and not what was."""

    changes = {"criticality": 4}
    now = CarriedExcess.now
    many = CarriedExcess.many

    def amend(self, until, **changes):
        """Return the profile before, as the one that counted until then."""
        before = self.dumps(self.profile)
        self.declare(**changes)
        return before, until

    def test_no_amendment_clears_an_excess(self):
        breaches = self.many(1011, 1012)
        for changes in ({"criticality": "1.1"}, {"single_lineage_share": 1, "criticality": 2, "declared_capacity": 1},
                {"retirement_credit_per_weight": 9}, {"window_seconds": 30}, {"window_seconds": 7}):
            for until in (1020, 1021, 1024, 1030, 1035, 1100):
                self.setUp()
                earlier = [self.amend(until, **changes)]
                for now in (until, until + 1, until + 3, until + 9, until + 30, 5000):
                    with self.subTest(changes, until=until, now=now):
                        zone, of_class = self.now(*breaches, now=now, earlier=earlier)
                        self.assertGreaterEqual(zone, 2)
                        self.assertGreaterEqual(of_class, 2)
                        if changes.keys() <= {"criticality", "retirement_credit_per_weight"}:
                            self.assertEqual((zone, of_class), (2, 2))

    def test_what_an_amendment_shows_of_the_last_window_stays(self):
        """Everybody has seen that excess. Only a later repair retires it."""
        self.declare(criticality="1.5")
        breach = self.breach(1011, 1012)
        self.assertEqual(self.now(breach, now=1020), (0, 0))
        for until in (1013, 1020, 1021, 1029):
            self.declare(criticality="1.5")
            earlier = [self.amend(until, criticality=8)]
            for now in (max(until, 1020), 1029, 1030, 1040, 5000):
                with self.subTest(until=until, now=now):
                    self.assertEqual(self.now(breach, now=now, earlier=earlier), (1, 1))
            self.assertEqual(self.now(breach, self.breach(1011, 1042), now=1042, earlier=earlier), (0, 0))
        # It judges no window that was over before the last one.
        self.declare(criticality="1.5")
        self.assertEqual(self.now(breach, now=1040, earlier=[self.amend(1030, criticality=8)]), (0, 0))

    def test_a_short_time_with_other_windows_counts_nothing_twice(self):
        self.declare(window_seconds=7)
        same = self.dumps(self.profile)
        breaches = self.many(1016, 1017)
        self.assertEqual(self.now(*breaches, now=1024), (2, 2))
        # The window from 1015 to 1022 is over, and the one from 1010 to 1020 ended before it.
        other = self.dumps({**self.profile, "window_seconds": 10, "criticality": 2})
        for now in (1024, 1028, 1029, 5000):
            with self.subTest(now=now):
                self.assertEqual(self.now(*breaches, now=now, earlier=[(same, 1023), (other, 1024)]), (2, 2))

    def test_the_window_that_runs_counts_under_what_is_amended_in_it(self):
        breaches = self.many(1011, 1012)
        self.assertEqual(self.now(*breaches, now=1014), (2, 2))
        earlier = [self.amend(1015, criticality=8)]
        for now in (1015, 1020, 1090):
            self.assertEqual(self.now(*breaches, now=now, earlier=earlier), (5, 5))

    def test_what_was_seen_in_the_window_that_runs_stays(self):
        """It is no less than before the change, whatever the other profile makes of it."""
        old = self.dumps(self.profile)
        breaches = self.many(1011, 1012)
        self.assertEqual(self.now(*breaches, now=1019), (2, 2))
        for changes in ({"criticality": "1.1"}, {"window_seconds": 3}, {"window_seconds": 5}, {"window_seconds": 40, "criticality": 1}):
            self.declare(**{"criticality": 4, "window_seconds": W, **changes})
            for since in (1013, 1019):
                for now in (since, 1020, 1021, 1039, 1040, 1080, 5000):
                    with self.subTest(changes, since=since, now=now):
                        self.assertEqual(self.now(*breaches, now=now, earlier=[(old, since)]), (2, 2))
                # A repair from after the change retires it, once.
                later = self.breach(1012, 1021, lineage="lineage:1")
                for now in (1021, 1039, 1040, 1080, 5000):
                    with self.subTest(changes, since=since, now=now, repaired=1021):
                        self.assertEqual(self.now(*breaches, later, now=now, earlier=[(old, since)]), (1, 1))

    def test_it_stays_over_several_changes(self):
        old = self.dumps(self.profile)
        mild = self.dumps({**self.profile, "criticality": 1})
        breaches = self.many(1011, 1012)
        for earlier in ([(old, 1014), (mild, 1015)], [(old, 1014), (mild, 1016), (mild, 1023)], [(mild, 1013), (old, 1014), (mild, 1015)]):
            for last in (1, 4):
                self.declare(criticality=last)
                for now in (earlier[-1][1], 1023, 1030, 5000):
                    with self.subTest(earlier=[at for _, at in earlier], last=last, now=now):
                        self.assertEqual(self.now(*breaches, now=now, earlier=earlier), (2, 2))

    def test_shorter_windows_judge_nothing_from_long_before(self):
        """Only the last one of them, and what an earlier profile had seen."""
        long = self.dumps({**self.profile, "window_seconds": 100, "criticality": "1.1"})
        breaches = self.many(1002, 1003)
        self.declare(window_seconds=5, criticality=8)
        for now in (1023, 1025, 5000):
            self.assertEqual(self.now(*breaches, now=now, earlier=[(long, 1023)]), (0, 0))
        # A repair in the time between the two retires what was there before that.
        self.declare(window_seconds=W, criticality=4)
        old = self.dumps(self.profile)
        self.assertEqual(self.now(*breaches, now=1014), (2, 2))
        later = self.breach(1004, 1012, lineage="lineage:0")
        long = self.dumps({**self.profile, "window_seconds": 100, "criticality": 1})
        self.declare(window_seconds=5)
        for now in (1031, 1035, 5000):
            self.assertEqual(self.now(*breaches, later, now=now, earlier=[(old, 1011), (long, 1031)]), (1, 1))

    def test_the_larger_excess_counts(self):
        """In the second of a change: that of the profile before, or what the new one shows of the last two windows by itself."""
        names = None, ACT, LIE
        larger = {"before": 0, "itself": 0}
        for seed in range(150):
            rng = random.Random(seed)
            breaches = []
            for _ in range(rng.randrange(3, 16)):
                at = rng.randrange(1000, 1040)
                breaches.append(self.breach(at, rng.choice((at + 1, at + 2, rng.randrange(at, at + 15))), lineage=f"lineage:{rng.randrange(6)}",
                    entry=rng.choice((ACT, ACT, LIE)), repairer=f"root:{rng.randrange(3)}"))
            since = rng.randrange(1025, 1045)
            known = [replace(each, repair=each.repair if each.repair.anchored_at < since else None) for each in breaches if each.entered_at < since]

            def shown(earlier=()):
                found = self.evaluate(*known, now=since, earlier=earlier)
                return [found.metrics if name is None else dict(found.class_metrics)[name] for name in names]

            self.declare(criticality=rng.choice((2, 4, 8)), window_seconds=rng.choice((7, 10, 15)), single_lineage_share=rng.choice(("0.25", 1)))
            old, before = self.dumps(self.profile), shown()
            self.declare(criticality=1, single_lineage_share="0.01")
            nothing = self.dumps(self.profile)
            self.declare(criticality=rng.choice((2, 4, 8)), window_seconds=rng.choice((7, 10, 15)), single_lineage_share=rng.choice(("0.25", 1)))
            itself, after = shown([(nothing, since)]), shown([(old, since)])
            for name, *views in zip(names, before, itself, after):
                if None in (values := [view.banked_excess for view in views]):
                    continue
                with self.subTest(seed=seed, name=name, since=since):
                    self.assertEqual(values[2], max(values[:2]))
                larger["before"] += values[0] > values[1] > 0
                larger["itself"] += values[1] > values[0] > 0
        self.assertGreater(min(larger.values()), 15)

    def test_no_window_from_before_1970_is_asked_for(self):
        """The other profile has seen what this one cannot."""
        old = self.dumps({**self.profile, "window_seconds": 5, "recovery_windows": 1})
        self.declare(recovery_windows=2)
        near = [replace(each, entered_at=6, repair=replace(each.repair, anchored_at=7)) for each in self.many(1011, 1012)]
        for now in (20, 29, 30, 5000):
            self.assertEqual(self.now(*near, now=now, earlier=[(old, 15)]), (2, 2), now)

    def test_a_change_near_1970_loses_no_excess(self):
        """Before the first recovery window there is no state."""
        old = self.dumps({**self.profile, "criticality": "1.5"})
        breaches = self.many(1011, 1012)
        near = [replace(each, entered_at=11, repair=replace(each.repair, anchored_at=12)) for each in breaches]
        self.declare(criticality=8, recovery_windows=2)
        for now in (29, 30, 40, 5000):
            self.assertEqual(self.now(*near, now=now, earlier=[(old, 25)]), (5, 5), now)

    def test_a_repair_retires_once(self):
        """A longer window can begin before the amendment, and see an old repair again."""
        one, two, three = self.many(1001, 1005)
        breaches = [replace(one, repair=replace(one.repair, anchored_at=1015)), two, three]
        self.assertEqual(self.now(*breaches, now=1024), (1, 1))
        earlier = [self.amend(1024, window_seconds=40, retirement_credit_per_weight=2, criticality=1)]
        for now in (1024, 1039, 1040, 1079, 1080, 5000):
            self.assertEqual(self.now(*breaches, now=now, earlier=earlier), (1, 1), now)
        later = self.breach(1002, 1030, lineage="lineage:0")
        for now in (1030, 1039, 1040, 1080, 5000):
            self.assertEqual(self.now(*breaches, later, now=now, earlier=earlier), (0, 0), now)

    def test_a_window_that_was_over_is_not_judged_again(self):
        """A new length has other windows, and one of them can have the same breaches."""
        breaches = self.many(1009, 1009)
        earlier = [self.amend(1030, window_seconds=15)]
        for now in (1030, 1040, 1100):
            self.assertEqual(self.now(*breaches, now=now, earlier=earlier), (2, 2))

    def test_a_class_can_be_new(self):
        self.profile["entry_classes"]["late-report"] = {
            "hard": False, "weight": ".5", "declared_capacity": 4, "act_of": "actor",
        }
        after = json.loads(self.dumps(self.profile))
        del self.profile["entry_classes"]["late-report"]
        before = self.dumps(self.profile), 1025
        self.profile.update(after)
        self.declare()
        breaches = [*self.many(1001, 1005), self.breach(1026, entry="late-report")]
        current = self.compose(*breaches, now=1050, earlier=[before])["current"]
        self.assertEqual(current["prior_banked_excess"], 2)
        self.assertEqual(current["prior_bank_by_class"]["late-report"], 0)
        with self.assertRaisesRegex(ValidationError, "class"):
            self.compose(*breaches, self.breach(1024, entry="late-report"), now=1050, earlier=[before])

    def test_the_same_profile_again_changes_nothing(self):
        rng = random.Random(9)
        for _ in range(60):
            breaches = []
            for _ in range(rng.randrange(1, 10)):
                at = rng.randrange(1000, 1060)
                breaches.append(self.breach(at, rng.choice((None, rng.randrange(at, 1060))), lineage=f"lineage:{rng.randrange(5)}"))
            now = rng.randrange(1060, 1080)
            times = sorted(rng.sample(range(1000, now + 1), 2))
            plain = self.evaluate(*breaches, now=now)
            split = self.evaluate(*breaches, now=now, earlier=[(self.dumps(self.profile), at) for at in times])
            self.assertEqual(plain.metrics, split.metrics)
            self.assertEqual(plain.class_metrics, split.class_metrics)
            self.assertEqual(plain.capacity, split.capacity)

    def test_earlier_profiles_that_cannot_be_are_refused(self):
        raw = self.dumps(self.profile)
        for name, earlier in (
            ("in the wrong order", [(raw, 1020), (raw, 1010)]),
            ("twice at once", [(raw, 1020), (raw, 1020)]),
            ("in the future", [(raw, 1031)]),
            ("no time", [(raw, "1020")]),
            ("no profile", [(b"{}", 1020)]),
            ("no pair", [raw]),
            ("three", [(raw, 1020, 1)]),
        ):
            with self.subTest(name), self.assertRaises(ValidationError):
                self.compose(earlier=earlier)
        from kinetic_trust_library.v3.ambient_ledger import compose_ambient_ledger
        with self.assertRaises(ValidationError):
            compose_ambient_ledger(raw, (), evaluated_at=1030, earlier_profiles=[])


class Composing(LedgerCase):
    def test_what_is_no_profile_is_refused(self):
        from kinetic_trust_library.v3.ambient_ledger import compose_ambient_ledger

        raw = self.dumps(self.profile)
        for wrong in (None, raw.decode(), bytearray(raw), 1):
            with self.subTest(wrong=type(wrong).__name__), self.assertRaisesRegex(ValidationError, "profile"):
                compose_ambient_ledger(wrong, (), evaluated_at=END)
            with self.subTest(earlier=type(wrong).__name__), self.assertRaisesRegex(ValidationError, "profile"):
                self.compose(earlier=[(wrong, 1020)])

    def test_no_number_of_a_profile_is_below_zero(self):
        for name in ("declared_capacity", "criticality", "single_lineage_share", "repairer_interval", "retirement_credit_per_weight"):
            right = self.profile[name]
            with self.subTest(name=name), self.assertRaises(ValidationError):
                self.profile[name] = -1
                self.compose()
            self.profile[name] = right

    def test_a_record_that_cannot_be_is_refused(self):
        for name in ("anchor", "entry_class", "repairer", "anchored_at", "current_anchor_verified"):
            for wrong in ([], {}, None):
                state = self.compose(self.breach(1021, 1022))
                state["capacity_windows"][-1]["records"][0][name] = wrong
                with self.subTest(name=name, wrong=wrong), self.assertRaises(ValidationError):
                    self.evaluate(self.breach(1021, 1022), capacity_windows=state["capacity_windows"])

    def test_an_empty_account_is_calm(self):
        found = self.evaluate()
        self.assertEqual(found.pressure_floor, 0)
        self.assertEqual(found.capacity.effective_capacity, 4)

    def test_the_windows_say_when_something_was_open(self):
        found = self.compose(self.breach(1005, 1012), now=1034)
        flags = [w["backlog_positive"] for w in found["capacity_windows"]]
        self.assertEqual(flags, [True, False])
        self.assertEqual(found["capacity_windows"][0]["backlog_by_class"][ACT], True)
        self.assertEqual([len(w["records"]) for w in found["capacity_windows"]], [1, 0])

        self.assertEqual(found["capacity_windows"][0]["backlog_by_class"][LIE], False)

    def test_everything_belongs_to_one_window(self):
        """A window has its first second, and not that of the next one."""
        found = self.compose(self.breach(1010, 1020), self.breach(1020, 1030), self.breach(1030, 1034), now=1034)
        self.assertEqual([w["ends_at"] for w in found["capacity_windows"]], [1020, 1030])
        self.assertEqual([[r["anchored_at"] for r in w["records"]] for w in found["capacity_windows"]], [[], [1020]])
        self.assertEqual([r["anchored_at"] for r in found["running"]["records"]], [1030, 1034])
        self.assertEqual(found["current"]["prior_stock"], 1)
        self.assertEqual(found["current"]["arrivals"], [{"lineage": "lineage:1", "counts": {ACT: 1}}])
        self.assertEqual(found["running"]["arrivals"], [{"lineage": "lineage:1", "counts": {ACT: 1}}])
        flags = self.compose(self.breach(1020), now=1034)["capacity_windows"]
        self.assertEqual([w["backlog_positive"] for w in flags], [False, True])

    def test_the_windows_end_at_fixed_times(self):
        """Others would count what happened anew in every second."""
        breaches = [self.breach(at, at, lineage=f"lineage:{at}") for at in (1001, 1002, 1008, 1009)]
        for now in range(1030, 1040):
            found = self.compose(*breaches, now=now)
            self.assertEqual([w["ends_at"] for w in found["capacity_windows"]], [1020, 1030])
            self.assertEqual(exact(found["current"]["prior_banked_excess"]), 1)

    def test_the_order_of_the_list_means_nothing(self):
        breaches = [
            self.breach(at, at + 3, lineage=f"lineage:{n}", repairer=f"root:{n}")
            for at in (985, 1011, 1022, 1027, 1031) for n in range(3)
        ]
        first = self.compose(*breaches, now=1034)
        for seed in range(5):
            random.Random(seed).shuffle(breaches)
            self.assertEqual(self.compose(*breaches, now=1034), first)

    def test_the_last_hard_record_of_everybody_is_remembered(self):
        for second in ((902, 903), (900, 907)):
            found = self.compose(self.breach(901, 906), self.breach(*second), self.breach(903, 1015, repairer="root:2"))
            self.assertEqual(found["prior_hard_times"], [{"repairer": "root:1", "at": max(906, second[1])}])
        # Who had worked on a record had worked on it, even if its anchor is not current any more.
        found = self.compose(self.breach(901, 905), self.breach(902, 906, verified=False))
        self.assertEqual(found["prior_hard_times"], [{"repairer": "root:1", "at": 906}])
        # What was closed in the first second of the windows is in them, and not before.
        found = self.compose(self.breach(901, 1009), self.breach(902, 1010))
        self.assertEqual(found["prior_hard_times"], [{"repairer": "root:1", "at": 1009}])
        self.assertEqual([r["anchored_at"] for r in found["capacity_windows"][0]["records"]], [1010])

    def test_a_soft_breach_weighs_less_and_lets_its_repairer_rest(self):
        self.profile["entry_classes"]["late-report"] = {
            "hard": False, "weight": ".5", "declared_capacity": 4, "act_of": "actor",
        }
        self.declare()
        found = self.compose(self.breach(901, 905, entry="late-report"), self.breach(902, entry="late-report"))
        self.assertEqual(found["prior_hard_times"], [])
        self.assertEqual(found["current"]["prior_stock"], {"n": "1", "d": "2"})
        self.assertEqual(found["current"]["prior_stock_by_class"]["late-report"], 1)

    def test_facts_that_cannot_be_are_refused(self):
        # So far apart that no one window has both.
        # The verifier would not see the second one before it is asked.
        first, second = self.breach(801, 802), self.breach(1031, 1032)
        running = {"now": 1034}

        def with_repair(**changes):
            return [replace(second, repair=replace(second.repair, **changes))]

        again, *_ = with_repair(anchor=first.repair.anchor)
        for name, breaches, more in (
            ("a breach of the future", [self.breach(1035)], {"now": 1034}),
            ("a repair of the future", [self.breach(1031, 1035)], {"now": 1034}),
            ("a repair before its breach", [self.breach(1021, 1020)], {}),
            ("an unknown class", [self.breach(1031, entry="annoying")], running),
            ("no lineage", [self.breach(1031, lineage="")], running),
            ("another type", [None], {}),
            ("one record for two breaches", [first, again], running),
            ("no repairer", with_repair(repairer=""), running),
            ("another type of a repair", [replace(second, repair="x")], running),
            ("a class that is no text", [replace(second, entry_class=["x"])], running),
            ("a lineage that is no text", [replace(second, lineage=1)], running),
            ("a breach without a time", [replace(second, entered_at="1")], running),
            ("a record that is no hash", with_repair(anchor="x"), running),
            ("a hash that is no text", with_repair(anchor=1), running),
            ("a repairer that is no text", with_repair(repairer=1), running),
            ("no order", with_repair(order=None), running),
            ("no word on the anchor", with_repair(current_anchor_verified=None), running),
            ("a repair without a time", with_repair(anchored_at="1032"), running),
            ("no time", [], {"now": "1030"}),
            ("too many", [self.breach(1021)] * 65537, {}),
        ):
            with self.subTest(name), self.assertRaises(ValidationError):
                self.compose(*breaches, **more)
        for breaches, now in (((), 19), ((self.breach(5),), 1034)):
            with self.assertRaisesRegex(ValidationError, "1970"):
                self.compose(*breaches, now=now)
        from kinetic_trust_library.v3.ambient_ledger import compose_ambient_ledger
        with self.assertRaisesRegex(ValidationError, "tuple"):
            compose_ambient_ledger(self.dumps(self.profile), [second], evaluated_at=1034)

    def test_two_records_of_one_second_need_their_order_if_somebody_has_to_rest(self):
        one, two = self.breach(1031, 1032), self.breach(1031, 1032)
        same = one, replace(two, repair=replace(two.repair, order=one.repair.order))
        self.compose(*same, now=1034)
        self.declare(repairer_interval=5)
        self.compose(one, two, now=1034)
        for now in (1034, 1040, 5000):
            with self.assertRaisesRegex(ValidationError, "order"):
                self.compose(*same, now=now)

    def test_a_state_that_cannot_be_is_refused(self):
        breaches = self.breach(1012, 1023), self.breach(1021)
        composed = self.compose(*breaches, now=1034)
        first, last = composed["capacity_windows"]
        current, facts = composed["current"], {**self.state, "parent": {"zone_id": "zone-0", "heard_index": 0}}

        def windows(**changes):
            return {"capacity_windows": [first, {**last, **changes}]}

        def arrivals(value):
            return {"current": {**current, "arrivals": value}}

        def judge(now, changes):
            state = {name: part for name, part in {**facts, **composed, **changes}.items() if part is not None}
            self.state.clear()
            self.state.update(state, checked_at=now, expires_at=now + 7, profile_digest=self.digest_of(self.profile, "sha256"))
            self.verifier.evaluate(actual_operation=self.operation, evaluated_at=now, clock_healthy=True)

        shifted = [{**w, "starts_at": w["starts_at"] - W, "ends_at": w["ends_at"] - W} for w in (first, last)]
        shorter = [{**w, "starts_at": at, "ends_at": at + 5, "records": []} for w, at in ((first, 1020), (last, 1025))]
        for name, now, changes in (
            ("stale windows", 1040, {}),
            ("windows of the future", 1029, {}),
            ("windows of another time", 1034, {"capacity_windows": shifted}),
            ("a longer window", 1034, windows(ends_at=1031)),
            ("shorter windows", 1034, {"capacity_windows": shorter, "running": None}),
            ("half a breach", 1034, {"current": {**current, "prior_stock_by_class": {**current["prior_stock_by_class"], ACT: ".5"}, "prior_stock": ".5"}}),
            ("no backlog but one of a class", 1034, windows(backlog_positive=False)),
            ("a backlog without a class", 1034, windows(backlog_by_class=dict.fromkeys(last["backlog_by_class"], False))),
            ("arrivals that are no list", 1034, arrivals({})),
            ("no lineage", 1034, arrivals([{"lineage": "", "counts": {ACT: 1}}])),
            ("half an arrival", 1034, arrivals([{"lineage": "lineage:1", "counts": {ACT: ".5"}}])),
            ("an unknown class", 1034, arrivals([{"lineage": "lineage:1", "counts": {"annoying": 1}}])),
            ("records that are no list", 1034, windows(records={})),
        ):
            with self.subTest(name), self.assertRaises(ValidationError):
                judge(now, changes)
        judge(1034, {})
        judge(1034, {"running": None})


if __name__ == "__main__":
    unittest.main()
