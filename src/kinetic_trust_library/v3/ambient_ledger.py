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
  what comes, and not what was.

In a window with a breach the zone had an accountable root, because a lineage has one that
answers for it.
"""
import re
from dataclasses import dataclass
from fractions import Fraction

from kinetic_trust_library.errors import ValidationError

from .installed_ambient_repair import _profile, _rational, project_ledger, read_ledger
from .root_lifecycle import _time

__all__ = ("LedgerBreach", "LedgerRepair", "compose_ambient_ledger")

_ANCHOR = re.compile(r"sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}")
_MOST = 65536


@dataclass(frozen=True, slots=True)
class LedgerRepair:
    """A reconciliation record. ``order`` is its place among those of the same second.

    One without a current anchor proves nothing, so its breach counts as open.
    """

    anchor: str
    repairer: str
    anchored_at: int
    order: int
    current_anchor_verified: bool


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
                or not _time(repair.anchored_at) or not breach.entered_at <= repair.anchored_at <= now):
            raise ValidationError("invalid, duplicate or future repair in the ambient ledger")
        anchors.add(repair.anchor)


def _check_orders(breaches):
    """An interval between the records of a repairer needs to know which one was first."""
    repairs = [breach.repair for breach in breaches if breach.repair is not None]
    if len({(repair.repairer, repair.anchored_at, repair.order) for repair in repairs}) != len(repairs):
        raise ValidationError("two records of one repairer in one second need their own order")


def _exact(value):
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


class _Ledger:
    """The windows of one profile, oldest first.

    A bank has the excess of each class by its name, and that of the whole zone by None.
    ``begun_at`` is the end of the last window that ``bank`` has in it already.
    """

    def __init__(self, raw, breaches, *, bank, begun_at):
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
        start = max(start, self.begun_at)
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

    def _carried(self, state, end):
        """Return the bank that this state leaves to the next window."""
        state = {**state, "accountable_roots": 1}
        return project_ledger(self.profile, state, read_ledger(self.profile, state, evaluated_at=end)).carried

    def account(self, end):
        """Go through the windows that ended up to ``end``."""
        moments = {breach.entered_at for breach in self.waiting}
        moments |= {breach.repair.anchored_at for breach in self.waiting if breach.repair is not None}
        # A window in which nothing happened changes nothing.
        for until in sorted({at - at % self.length + self.length for at in moments}):
            if self.begun_at < until <= end:
                self._advance(until - self.span, until)
                self.bank, self.begun_at = self._carried(self._whole(until, self.bank), until), until
        self.begun_at = max(self.begun_at, end)

    def state(self, now):
        """Return the state of now, with the last whole window and the one that runs."""
        end = now - now % self.length
        self.account(end - self.length)
        self._advance(end - self.span, now + 1)
        if self.begun_at >= end:
            # The profile is newer than this window. What that left is known, and stays.
            again = self._carried(self._whole(end, dict.fromkeys(self.bank, Fraction(0))), end)
            self.bank = {name: max(Fraction(0), left - again[name]) for name, left in self.bank.items()}
        state = self._whole(end, self.bank)
        return {
            **state,
            "running": {
                "arrivals": _arrivals(self.breaches, end, now + 1),
                "records": _records(self.breaches, end, now + 1),
                **self._retired(self._carried(state, end), end, now + 1),
            },
        }


def compose_ambient_ledger(profile_bytes, breaches, *, evaluated_at, earlier_profiles=()):
    """Return ``prior_hard_times``, ``capacity_windows``, ``current`` and ``running`` of an ambient state.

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
    bank, begun_at, before = {}, 0, -1
    for raw, until in earlier_profiles:
        if not before < until <= evaluated_at:
            raise ValidationError("earlier ambient profiles follow each other, and end before now")
        ledger = _Ledger(raw, tuple(breach for breach in breaches if breach.entered_at < until), bank=bank, begun_at=begun_at)
        ledger.account(until - until % ledger.length)
        bank, begun_at, before = ledger.bank, ledger.begun_at, until
    return _Ledger(profile_bytes, breaches, bank=bank, begun_at=begun_at).state(evaluated_at)
