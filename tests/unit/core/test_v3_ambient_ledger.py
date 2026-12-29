"""The zone's account of breaches: repairs of the running window, and carried excess."""
import random
import unittest
from dataclasses import replace
from fractions import Fraction
from importlib.util import find_spec

from kinetic_trust_library.errors import ValidationError

ACT = "act-outside-decision"
LIE = "misattestation"
W = 10
END = 1030


def digest(number):
    return "sha256:" + format(number, "064x")


def exact(value):
    return Fraction(int(value["n"]), int(value["d"])) if type(value) is dict else Fraction(value)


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
        self.verifier = replace(self.verifier, profile_bytes=self.dumps(self.profile))

    def breach(self, at, repaired_at=None, *, lineage="lineage:1", entry=ACT, repairer="root:1", verified=True):
        from kinetic_trust_library.v3.ambient_ledger import LedgerBreach, LedgerRepair

        self.count += 1
        repair = None
        if repaired_at is not None:
            repair = LedgerRepair(digest(self.count), repairer, repaired_at, self.count, verified)
        return LedgerBreach(lineage, entry, at, repair)

    def compose(self, *breaches, now=END, ends_at=None):
        from kinetic_trust_library.v3.ambient_ledger import compose_ambient_ledger

        ends_at = now - now % W if ends_at is None else ends_at
        return compose_ambient_ledger(
            self.dumps(self.profile), tuple(breaches), window_ends_at=ends_at, evaluated_at=now
        )

    def evaluate(self, *breaches, now=END, **changes):
        state = {**self.state, **self.compose(*breaches, now=now), **changes}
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
        self.assertEqual(self.state["running"], {"arrivals": [], "records": []})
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
        for running in (None, {}, {"records": []}, {"arrivals": [], "records": [], "more": 1}, {"arrivals": {}, "records": []}):
            with self.subTest(running=running), self.assertRaises(ValidationError):
                self.evaluate(breach, now=1034, running=running)
        found = self.evaluate(self.breach(1022, 1033, verified=False), now=1034)
        self.assertEqual(found.metrics.open_stock, 1)
        self.assertTrue(found.consequential_hosting_forbidden)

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

    def test_arrivals_of_the_running_window_heat_at_once(self):
        """One lineage counts once, in whichever of the two windows."""
        self.declare(criticality=4)
        breaches = [self.breach(at, 1033, lineage=f"lineage:{at}") for at in (1022, 1031)]
        calm = self.evaluate(self.breach(1022, 1033), self.breach(1031, 1033), now=1034)
        self.assertEqual(calm.metrics.local_index, 1)
        hot = self.evaluate(*breaches, now=1034)
        self.assertEqual(hot.metrics.local_index, 2)
        self.assertGreater(hot.pressure_floor, 0)


class CarriedExcess(LedgerCase):
    changes = {"criticality": 4}

    def bank(self, *breaches, now):
        return exact(self.compose(*breaches, now=now)["current"]["prior_banked_excess"])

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
        self.assertEqual(self.bank(*self.many(1001, 1005), now=1050), 2)

    def test_the_current_repairs_retire_what_was_carried(self):
        for repaired_at, now in ((1023, 1030), (1033, 1034)):
            with self.subTest(repaired_at):
                breaches = self.many(1001, repaired_at)
                current = self.compose(*breaches, now=now)["current"]
                self.assertEqual(exact(current["retired_excess"]), 2)
                self.assertEqual(self.evaluate(*breaches, now=now).metrics.banked_excess, 0)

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


class Composing(LedgerCase):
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

    def test_the_last_hard_record_of_everybody_is_remembered(self):
        found = self.compose(self.breach(901, 905), self.breach(902, 906), self.breach(903, 1015, repairer="root:2"))
        self.assertEqual(found["prior_hard_times"], [{"repairer": "root:1", "at": 906}])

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
        first, second = self.breach(801, 802), self.breach(1021, 1022)
        again = replace(second, repair=replace(second.repair, anchor=first.repair.anchor))
        for name, breaches, more in (
            ("a breach of the future", [self.breach(1035)], {"now": 1034}),
            ("a repair of the future", [self.breach(1031, 1035)], {"now": 1034}),
            ("a repair before its breach", [self.breach(1021, 1020)], {}),
            ("an unknown class", [self.breach(1021, entry="annoying")], {}),
            ("no lineage", [self.breach(1021, lineage="")], {}),
            ("another type", [None], {}),
            ("one record for two breaches", [first, again], {}),
            ("no repairer", [replace(first, repair=replace(first.repair, repairer=""))], {}),
            ("another type of a repair", [replace(first, repair="x")], {}),
            ("another window", [], {"now": 1034, "ends_at": 1020}),
            ("a window of the future", [], {"now": 1034, "ends_at": 1040}),
        ):
            with self.subTest(name), self.assertRaises(ValidationError):
                self.compose(*breaches, **more)


if __name__ == "__main__":
    unittest.main()
