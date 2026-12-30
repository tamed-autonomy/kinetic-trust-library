"""Compose the ambient repair state of a zone from its breaches and its anchored repairs.

A zone knows when each breach entered its audit chain, and when a reconciliation record
was anchored for it. ``InstalledAmbientRepairVerifier`` wants that as windows, stock and
banked excess. This does the bookkeeping between the two, so that no product has to
repeat it. It authenticates nothing: the caller answers for the facts.

KTP-REPAIR 5.4 says that a lull does not clear the banked excess, and leaves the form to
the deployment. The policy here is that of ``project_ambient_window``: the excess of each
window is carried, and every anchored repair of a later window retires as much of it as
the profile credits. So that nothing else changes it:

- The windows end at multiples of their length since 1970. If they ended whenever somebody
  asks, the same breaches would fall into other windows from second to second.
- A window counts under the profile that was in force when it ended. An amendment changes
  what comes, and not what was. Until the next window ends, everybody measures the last
  one by the amended profile as well. If that shows a larger excess, it stays too.

In a window with a breach the zone had an accountable root, because a lineage has one that
answers for it.

If the profile declares ``recovery``, the account also says in which tier of KTP-REPAIR 5.5
the zone was. A tier begins with the measure and ends only with the recovery predicate, and
that has to hold for the whole recovery window. So this follows every tier from its begin:

- A tier ends only when a window is over and those before it hold too. What happens after
  that can begin another one.
- What counts is the worst moment of each window, and not only its end. An undeclared
  capacity measures nothing. For one of zero, see ``recovery_measures``.
- The rates of the predicate are the number of records in one window. The RFC does not say
  what they are counted over.
- Another profile ends no tier. It has to show a whole recovery window of its own. What the
  last window from before shows by the new one can begin a tier.
"""
import re
from bisect import bisect_left
from dataclasses import dataclass
from fractions import Fraction

from kinetic_trust_library.errors import ValidationError

from .installed_ambient_repair import _profile, _rational, project_ledger, read_ledger, recovery_measures
from .installed_repair_recovery import _parameters
from .repair_recovery import RecoveryWindow, project_recovery
from .root_lifecycle import _time

__all__ = ("LedgerBreach", "LedgerRepair", "compose_ambient_ledger")

_ANCHOR = re.compile(r"sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}")
_MOST = 65536
_AWAY = "seeking-without-attendance"
_UNKNOWN = RecoveryWindow(None, None, None, None, None)
_NOTHING = (Fraction(0),) * 3


@dataclass(frozen=True, slots=True)
class LedgerRepair:
    """A reconciliation record. ``order`` is its place among those of the same second.

    One without a current anchor proves nothing, so its breach counts as open. ``raised``
    has the second of each amendment by somebody whom the breach affected, because harm
    remains. The oldest one is the first.
    """

    anchor: str
    repairer: str
    anchored_at: int
    order: int
    current_anchor_verified: bool
    raised: tuple = ()


@dataclass(frozen=True, slots=True)
class LedgerBreach:
    """A breach since the second in which it entered the audit chain."""

    lineage: str
    entry_class: str
    entered_at: int
    repair: LedgerRepair | None = None

    def closed_before(self, second):
        """Whether a record that counts was anchored before ``second``."""
        repair = self.repair
        return repair is not None and repair.current_anchor_verified and repair.anchored_at < second


def _check(breaches, now):
    if type(breaches) is not tuple or len(breaches) > _MOST or any(type(breach) is not LedgerBreach for breach in breaches):
        raise ValidationError("an ambient ledger needs a bounded tuple of exact breaches")
    anchors = set()
    for breach in breaches:
        repair = breach.repair
        if (type(breach.lineage) is not str or not breach.lineage
                or not _time(breach.entered_at) or breach.entered_at > now):
            raise ValidationError("invalid or future breach in the ambient ledger")
        if repair is None:
            continue
        if (type(repair) is not LedgerRepair or type(repair.anchor) is not str or _ANCHOR.fullmatch(repair.anchor) is None
                or repair.anchor in anchors or type(repair.repairer) is not str or not repair.repairer
                or not _time(repair.order) or type(repair.current_anchor_verified) is not bool
                or not _time(repair.anchored_at) or not breach.entered_at <= repair.anchored_at <= now
                or type(repair.raised) is not tuple or not all(map(_time, repair.raised))
                or list(repair.raised) != sorted(repair.raised) or repair.raised and not repair.anchored_at <= repair.raised[0] <= repair.raised[-1] <= now):
            raise ValidationError("invalid, duplicate or future repair in the ambient ledger")
        anchors.add(repair.anchor)
    if sum(len(breach.repair.raised) for breach in breaches if breach.repair is not None) > _MOST:
        raise ValidationError("an ambient ledger needs a bounded number of amendments")


def _check_orders(breaches):
    """An interval between the records of a repairer needs to know which one was first."""
    repairs = [breach.repair for breach in breaches if breach.repair is not None]
    if len({(repair.repairer, repair.anchored_at, repair.order) for repair in repairs}) != len(repairs):
        raise ValidationError("two records of one repairer in one second need their own order")


def _exact(value):
    if value is None:
        return None
    value = Fraction(value)
    return value.numerator if value.denominator == 1 else {"n": str(value.numerator), "d": str(value.denominator)}


def _records(breaches, start, end):
    found = [
        (breach.repair, breach.entry_class) for breach in breaches
        if breach.repair is not None and start <= breach.repair.anchored_at < end
    ]
    return [
        {
            "anchor": repair.anchor,
            "repairer": repair.repairer,
            "anchored_at": repair.anchored_at,
            "entry_class": entry_class,
            "current_anchor_verified": repair.current_anchor_verified,
            "anchor_order": repair.order,
        }
        for repair, entry_class in sorted(found, key=lambda each: (each[0].anchored_at, each[0].order, each[0].anchor))
    ]


def _arrivals(breaches, start, end):
    found = {}
    for breach in breaches:
        if start <= breach.entered_at < end:
            counts = found.setdefault(breach.lineage, {})
            counts[breach.entry_class] = counts.get(breach.entry_class, 0) + 1
    return [{"lineage": lineage, "counts": counts} for lineage, counts in sorted(found.items())]


class _Tiers:
    """In which tier a zone is, from what its windows show.

    ``runs`` has that as the end of the first window, the end of the last one, and the row
    of each window in this run. Mostly nothing happens, and then many show the same.
    """

    def __init__(self, profile, *, tier, before):
        length, count = profile["window_seconds"], profile["recovery_windows"]
        self.rules = _parameters(profile["recovery"], profile["criticality"], count, _rational)
        del self.rules["recovery_windows"]
        self.span = count * length
        self.tier = tier
        # The windows up to ``before`` belong to an earlier profile, and one before 1970 shows nothing at all.
        self.runs = [(0, max(before, self.span - length), _UNKNOWN)]

    @property
    def shown(self):
        """The end of the last window that is known."""
        return self.runs[-1][1]

    def _judge(self, end, running=None):
        """Return the tier when the window that ends at ``end`` is over."""
        rows = tuple(row for _, last, row in self.runs if last > end - self.span)
        # The rules ask all windows for the same. So those that show the same count once here.
        return project_recovery(previous_tier=self.tier, windows=rows, recovery_windows=len(rows), running=running, **self.rules).tier

    def add(self, first, last, row):
        """Take in the windows that end from ``first`` to ``last``. Nothing happened in them if they are more than one."""
        self.runs = [run for run in self.runs if run[1] > first - self.span]
        self.runs.append((first, last, row))
        self.tier = self._judge(last)

    def begin(self, row):
        """Take in what a window shows that is not over yet."""
        self.tier = self._judge(self.shown, row)

    def at(self, end):
        return next(row for first, last, row in self.runs if first <= end <= last)


class _Ledger:
    """The windows of one profile, oldest first.

    A bank has the excess of each class by its name, and that of the whole zone by None.
    ``begun_at`` is the end of the last window that ``bank`` has in it already, and
    ``tier`` the one in which the zone was at ``since``, when this profile began to count.
    """

    def __init__(self, raw, breaches, *, bank, begun_at, tier, since):
        self.profile = _profile(raw)
        self.classes = tuple(self.profile["entry_classes"])
        if any(breach.entry_class not in self.classes for breach in breaches):
            raise ValidationError("a breach has a class that its ambient profile does not declare")
        if _rational(self.profile["repairer_interval"]):
            _check_orders(breaches)
        self.length = self.profile["window_seconds"]
        self.span = self.profile["recovery_windows"] * self.length
        self.credit = _rational(self.profile["retirement_credit_per_weight"])
        self.bank = {name: bank.get(name, Fraction(0)) for name in (None, *self.classes)}
        self.begun_at = begun_at
        self.tier = tier
        self.since = since
        self.new_since = begun_at
        # Everybody has seen the last window from before by this profile too. One near 1970 does not have a state.
        self.first = since - since % self.length
        self.sees_first = self.first >= self.span + self.length
        self.tiers = None
        if "recovery" in self.profile:
            self.tiers = _Tiers(self.profile, tier=tier, before=self.first - self.length * self.sees_first)
        self.busy = []  # the ends of the windows with a breach or a repair that can still count
        self.over = None  # the last window that was looked at, and what it shows
        # A record that somebody amends twice in one window is one record.
        self.raised = sorted(second for breach in breaches if breach.repair is not None
            for second in {at // self.length: at for at in reversed(breach.repair.raised)}.values())
        self.absent = sorted(breach.entered_at for breach in breaches if breach.entry_class == _AWAY)
        self.waiting = sorted(breaches, key=lambda breach: breach.entered_at, reverse=True)
        self.breaches = []  # those that a window can still need
        self.rested = {}  # when each repairer last closed a hard one of the others
        self.windows = {}

    def _advance(self, first, before):
        """Take in what has entered before ``before``, and let go what closed before ``first``."""
        while self.waiting and self.waiting[-1].entered_at < before:
            self.breaches.append(self.waiting.pop())
        for breach in self.breaches:
            repair = breach.repair
            if repair is not None and repair.anchored_at < first and self.profile["entry_classes"][breach.entry_class]["hard"]:
                self.rested[repair.repairer] = max(self.rested.get(repair.repairer, 0), repair.anchored_at)
        self.breaches = [breach for breach in self.breaches if not breach.closed_before(first)]
        self.windows = {start: window for start, window in self.windows.items() if start >= first}

    def _window(self, start):
        end = start + self.length
        during = {
            breach.entry_class for breach in self.breaches
            if breach.entered_at < end and not breach.closed_before(start)
        }
        return {
            "starts_at": start,
            "ends_at": end,
            "backlog_positive": bool(during),
            "backlog_by_class": {name: name in during for name in self.classes},
            "records": _records(self.breaches, start, end),
        }

    def _weigh(self, counts):
        entries = self.profile["entry_classes"]
        return sum((count * _rational(entries[name]["weight"]) for name, count in counts.items()), Fraction(0))

    def _retired(self, bank, start, before):
        """Return what the repairs since ``start`` retire of ``bank``. None of them does it twice."""
        start = max(start, self.new_since)
        closed = dict.fromkeys(self.classes, 0)
        for breach in self.breaches:
            closed[breach.entry_class] += breach.closed_before(before) and not breach.closed_before(start)
        return {
            "retired_excess": _exact(min(bank[None], self._weigh(closed) * self.credit)),
            "retired_excess_by_class": {
                name: _exact(min(bank[name], self._weigh({name: closed[name]}) * self.credit)) for name in self.classes
            },
        }

    def _whole(self, end, bank):
        """Return the state when the window that ends at ``end`` is over, if it began with ``bank``."""
        first, last = end - self.span, end - self.length
        if first < 0:
            raise ValidationError("the recovery windows of an ambient ledger would begin before 1970")
        for start in range(first, end, self.length):
            if start not in self.windows:
                self.windows[start] = self._window(start)
        stock = dict.fromkeys(self.classes, 0)
        for breach in self.breaches:
            stock[breach.entry_class] += breach.entered_at < last and not breach.closed_before(last)
        return {
            "prior_hard_times": [{"repairer": name, "at": at} for name, at in sorted(self.rested.items())],
            "capacity_windows": [self.windows[start] for start in range(first, end, self.length)],
            "current": {
                "prior_stock": _exact(self._weigh(stock)),
                "prior_stock_by_class": stock,
                "arrivals": _arrivals(self.breaches, last, end),
                "prior_banked_excess": _exact(bank[None]),
                "prior_bank_by_class": {name: _exact(bank[name]) for name in self.classes},
                **self._retired(bank, last, end),
            },
        }

    def _metrics(self, state, at):
        state = {**state, "accountable_roots": 1}
        return project_ledger(self.profile, state, read_ledger(self.profile, state, evaluated_at=at))

    def _ended(self, end):
        """Return the state and the metrics of the window that ended at ``end``.

        After ``self.bank`` has gone on, only those of the last one are still there.
        """
        if self.over is None or self.over[0] != end:
            whole = self._whole(end, self._opening(end))
            self.over = end, whole, self._metrics(whole, end)
        return self.over[1:]

    def _opening(self, end):
        """Return the bank with which the window that ends at ``end`` began."""
        if self.new_since < end:
            return self.bank
        # The profile is newer than this window. What that left is known, and stays.
        again = self._metrics(self._whole(end, dict.fromkeys(self.bank, Fraction(0))), end).carried
        return {name: max(Fraction(0), left - again[name]) for name, left in self.bank.items()}

    def _running(self, whole, bank, start, before):
        """Return the state ``whole`` of the window that ended at ``start``, with what has happened since."""
        return {
            **whole,
            "running": {
                "arrivals": _arrivals(self.breaches, start, before),
                "records": _records(self.breaches, start, before),
                **self._retired(bank, start, before),
            },
        }

    def _rates(self, start, before):
        """Return how many records were amended to raise a harm, and how many did not attend what they had sought.

        A window that an earlier profile judges has none here. So it can begin a tier, and it ends none.
        """
        if before <= self.since:
            return None, None
        return tuple(bisect_left(times, before) - bisect_left(times, start) for times in (self.raised, self.absent))

    def _worst(self, whole, bank, start, before):
        """Return the highest utilization, stock and bank of a window, right before each repair and in its last second.

        When it is over, the oldest window does not count any more. So that can show less than its last second did.
        As long as no capacity changes, the utilization only grows. So this looks at the moments between two of the
        same capacities only for the stock. The bank can have been larger there, if it has been there at all.
        """
        repaired = {breach.repair.anchored_at for breach in self.breaches if breach.repair is not None}
        moments = sorted({before, *(second for second in repaired if start < second < before)})
        found = []

        def look(second):
            state = self._running(whole, bank, start, second)
            since = self._metrics(state, second - 1).since
            _, _, _, highest, banked = recovery_measures(self.profile, since, bank)
            found.append((highest, banked))
            # Without a backlog the declared capacity counts. It can fall only when that begins.
            return [(view.effective_capacity, view.uncapped_arrival > 0) for view in since.values()]

        first = look(moments[0])
        parts = [(0, first, len(moments) - 1, look(before) if len(moments) > 1 else first)]
        while parts:
            low, one, high, other = parts.pop()
            if high - low > 1 and one != other:
                middle = (low + high) // 2
                shown = look(moments[middle])
                parts += (low, one, middle, shown), (middle, shown, high, other)
        return max(highest for highest, _ in found), self._most_open(moments), max(banked for _, banked in found)

    def _most_open(self, moments):
        """Return the highest weight of the open breaches right before one of these seconds."""
        changes = {}
        for breach in self.breaches:
            weight = _rational(self.profile["entry_classes"][breach.entry_class]["weight"])
            changes[breach.entered_at] = changes.get(breach.entered_at, 0) + weight
            if breach.repair is not None and breach.repair.current_anchor_verified:
                changes[breach.repair.anchored_at] = changes.get(breach.repair.anchored_at, 0) - weight
        seconds, most, stock = sorted(changes, reverse=True), Fraction(0), Fraction(0)
        for moment in moments:
            while seconds and seconds[-1] < moment:
                stock += changes[seconds.pop()]
            most = max(most, stock)
        return most

    def _row(self, measures, worst, start, before):
        utilization, stock, banked, highest, _ = measures
        return RecoveryWindow(utilization, max(stock, worst[1]), None if banked is None else max(banked, worst[2]),
            *self._rates(start, before), highest_utilization=max(highest, worst[0]), held_utilization=highest)

    def _before(self, end):
        """Return the worst moments of the window that ends at ``end``, before anything older is let go."""
        start = end - self.length
        self._advance(start - self.span, end)
        whole, metrics = self._ended(start)
        return self._worst(whole, metrics.carried, start, end)

    def _calm(self, last):
        """Show the windows without any breach or repair, up to the one that ends at ``last``."""
        while (first := self.tiers.shown + self.length) <= last:
            # They show the same until a window with one of these does not count any more.
            until = min([last, *(end + self.span - self.length for end in self.busy if end + self.span > first)])
            self._advance(first - self.span, first)
            measures = recovery_measures(self.profile, self._ended(first)[1].whole, self.bank)
            row = self._row(measures, _NOTHING, first - self.length, first)
            self.tiers.add(first, until, row)

    def account(self, end):
        """Go through the windows that ended up to ``end``. That happens once, and ``self.first`` is one of them."""
        moments = {breach.entered_at for breach in self.waiting}
        moments |= {breach.repair.anchored_at for breach in self.waiting if breach.repair is not None}
        if self.tiers is not None:
            moments.update(self.raised)
        # A window in which nothing happened changes no bank.
        ends = {at - at % self.length + self.length for at in moments}
        ends = {until for until in ends if self.begun_at < until}
        if self.sees_first:
            ends.add(self.first)
        for until in sorted(until for until in ends if until <= end):
            # An earlier profile has judged the ones before this.
            shows = self.tiers is not None and until > self.tiers.shown
            if shows:
                self._calm(until - self.length)
                worst = self._before(until)
            self._advance(until - self.span, until)
            _, metrics = self._ended(until)
            if shows:
                measures = recovery_measures(self.profile, metrics.whole, self.bank)
                self.tiers.add(until, until, self._row(measures, worst, until - self.length, until))
            self.busy = [*(at for at in self.busy if at + self.span > until), until]
            if until > self.begun_at or until == self.first:
                self.bank, self.begun_at = metrics.carried, max(self.begun_at, until)
        self.begun_at = max(self.begun_at, end)
        if self.tiers is not None:
            self._calm(end)

    def leave(self, until):
        """Go on until the second from which another profile counts."""
        end = until - until % self.length
        self.account(end)
        if self.tiers is None:
            return
        self.tier = self.tiers.tier
        if until == end or end < self.span + self.length:
            return
        # That profile judges this window. But a tier that has begun in it is there.
        self._advance(end - self.span, until)
        whole, metrics = self._ended(end)
        bank = metrics.carried
        since = self._metrics(self._running(whole, bank, end, until), until - 1).since
        measures = recovery_measures(self.profile, since, bank)
        self.tiers.begin(self._row(measures, self._worst(whole, bank, end, until), end, until))
        self.tier = self.tiers.tier

    def state(self, now):
        """Return the state of now, with the last whole window and the one that runs."""
        end = now - now % self.length
        self.account(end - self.length)
        if self.tiers is not None:
            worst = self._before(end)
        self._advance(end - self.span, now + 1)
        whole, metrics = self._ended(end)
        bank = metrics.carried
        state = self._running(whole, bank, end, now + 1)
        if self.tiers is not None:
            state["recovery"] = self._recovery(end, now, worst, self._worst(whole, bank, end, now + 1))
        return state

    def _recovery(self, end, now, *worst):
        """Return in which tier the zone was before the last whole window, and what the ones before that show."""
        history = []
        for at in range(end - self.span + self.length, end, self.length):
            row = self.tiers.at(at)
            history.append({
                "starts_at": at - self.length,
                "ends_at": at,
                "utilization": _exact(row.conservative_utilization),
                "open_stock": _exact(row.open_stock),
                "banked_excess": _exact(row.banked_excess),
                "amendment_rate": row.amendment_rate,
                "nonattendance_rate": row.nonattendance_rate,
                "highest_utilization": _exact(row.highest_utilization),
                "held_utilization": _exact(row.held_utilization),
            })
        rates = self._rates(end - self.length, end)
        names = "utilization", "open_stock", "banked_excess"
        return {
            "previous_tier": self.tiers.tier,
            "history": history,
            **dict(zip(("amendment_rate", "nonattendance_rate"), rates)),
            "highest": {
                window: {name: _exact(value) for name, value in zip(names, found)}
                for window, found in zip(("whole", "running"), worst)
            },
        }


def compose_ambient_ledger(profile_bytes, breaches, *, evaluated_at, earlier_profiles=()):
    """Return ``prior_hard_times``, ``capacity_windows``, ``current`` and ``running`` of an ambient state.

    If the profile declares ``recovery``, it is there too, apart from the ``rule_repair`` in it.
    ``breaches`` are all that the zone ever had, with those that are repaired.
    ``earlier_profiles`` are those from before ``profile_bytes``, oldest first. Each is a pair
    of its bytes and the second from which the next one counted.
    """
    if not _time(evaluated_at):
        raise ValidationError("an ambient ledger needs an exact time")
    _check(breaches, evaluated_at)
    if (type(earlier_profiles) is not tuple or any(type(pair) is not tuple or len(pair) != 2 or not _time(pair[1])
            for pair in earlier_profiles)):
        raise ValidationError("an earlier ambient profile needs the second from which the next one counted")
    bank, begun_at, tier, before = {}, 0, "normal", -1
    for raw, until in earlier_profiles:
        if not before < until <= evaluated_at:
            raise ValidationError("earlier ambient profiles follow each other, and end before now")
        ledger = _Ledger(raw, tuple(breach for breach in breaches if breach.entered_at < until), bank=bank, begun_at=begun_at, tier=tier,
            since=before)
        ledger.leave(until)
        bank, begun_at, tier, before = ledger.bank, ledger.begun_at, ledger.tier, until
    return _Ledger(profile_bytes, breaches, bank=bank, begun_at=begun_at, tier=tier, since=before).state(evaluated_at)
