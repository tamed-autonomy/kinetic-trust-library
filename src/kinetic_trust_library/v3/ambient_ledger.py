"""Compose the ambient repair state of a zone from its breaches and its anchored repairs.

A zone knows when each breach entered its audit chain, and when a reconciliation record
was anchored for it. ``InstalledAmbientRepairVerifier`` wants that as windows, stock and
banked excess. This does the bookkeeping between the two, so that no product has to
repeat it. It authenticates nothing: the caller answers for the facts.

KTP-REPAIR 5.4 says that a lull does not clear the banked excess, and leaves the form to
the deployment. The policy here is that of ``project_ambient_window``: the excess of each
window is carried, and every anchored repair of a later window retires as much of it as
the profile credits. While a zone has shown no capacity, or has an unknown one, the
utilization would divide by zero. Its excess is then the largest that the declared share
of a lineage permits, which no capacity would exceed.
"""
from dataclasses import dataclass
from fractions import Fraction

from kinetic_trust_library.errors import ValidationError

from .installed_ambient_repair import _profile, _rational, project_ledger, read_ledger
from .root_lifecycle import _time

__all__ = ("LedgerBreach", "LedgerRepair", "compose_ambient_ledger")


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


def _check(breaches, classes, now):
    if type(breaches) is not tuple or any(type(breach) is not LedgerBreach for breach in breaches):
        raise ValidationError("an ambient ledger needs a tuple of exact breaches")
    anchors = set()
    for breach in breaches:
        repair = breach.repair
        if (type(breach.lineage) is not str or not breach.lineage or breach.entry_class not in classes
                or not _time(breach.entered_at) or breach.entered_at > now):
            raise ValidationError("invalid or future breach in the ambient ledger")
        if repair is None:
            continue
        if (type(repair) is not LedgerRepair or type(repair.anchor) is not str or repair.anchor in anchors
                or type(repair.repairer) is not str or not repair.repairer or not _time(repair.order)
                or type(repair.current_anchor_verified) is not bool or not _time(repair.anchored_at)
                or not breach.entered_at <= repair.anchored_at <= now):
            raise ValidationError("invalid, duplicate or future repair in the ambient ledger")
        anchors.add(repair.anchor)


def _exact(value):
    return value.numerator if value.denominator == 1 else {"n": str(value.numerator), "d": str(value.denominator)}


def _records(breaches, start, end):
    return [
        {
            "anchor": breach.repair.anchor,
            "repairer": breach.repair.repairer,
            "anchored_at": breach.repair.anchored_at,
            "entry_class": breach.entry_class,
            "current_anchor_verified": breach.repair.current_anchor_verified,
            "anchor_order": breach.repair.order,
        }
        for breach in breaches
        if breach.repair is not None and start <= breach.repair.anchored_at < end
    ]


def _arrivals(breaches, start, end):
    found = {}
    for breach in breaches:
        if start <= breach.entered_at < end:
            counts = found.setdefault(breach.lineage, {})
            counts[breach.entry_class] = counts.get(breach.entry_class, 0) + 1
    return [{"lineage": lineage, "counts": counts} for lineage, counts in sorted(found.items())]


class _Ledger:
    """A bank has the excess of each class by its name, and that of the whole zone by None."""

    def __init__(self, profile, breaches):
        self.profile = profile
        self.classes = tuple(profile["entry_classes"])
        self.breaches = breaches
        self.length = profile["window_seconds"]

    def _entry(self, name):
        return self.profile["entry_classes"][name]

    def _weigh(self, counts):
        return sum((count * _rational(self._entry(name)["weight"]) for name, count in counts.items()), Fraction(0))

    def _window(self, breaches, start):
        end = start + self.length
        during = {
            breach.entry_class for breach in breaches
            if breach.entered_at < end and not breach.closed_before(start)
        }
        return {
            "starts_at": start,
            "ends_at": end,
            "backlog_positive": bool(during),
            "backlog_by_class": {name: name in during for name in self.classes},
            "records": _records(breaches, start, end),
        }

    def _hard_times(self, breaches):
        """Return when each repairer last closed a hard breach."""
        found = {}
        for breach in breaches:
            if self._entry(breach.entry_class)["hard"]:
                name, at = breach.repair.repairer, breach.repair.anchored_at
                found[name] = max(found.get(name, at), at)
        return [{"repairer": name, "at": at} for name, at in sorted(found.items())]

    def state(self, end, before, bank):
        """Return the state of what has happened before the second ``before``.

        The last whole window ended at ``end``, and began with ``bank``.
        """
        count = self.profile["recovery_windows"]
        first, last = end - count * self.length, end - self.length
        old, breaches = [], []
        for breach in self.breaches:
            (old if breach.closed_before(first) else breaches).append(breach)
        stock, closed = dict.fromkeys(self.classes, 0), dict.fromkeys(self.classes, 0)
        for breach in breaches:
            stock[breach.entry_class] += breach.entered_at < last and not breach.closed_before(last)
            closed[breach.entry_class] += breach.closed_before(before) and not breach.closed_before(last)
        credit = _rational(self.profile["retirement_credit_per_weight"])

        def retired(name, counts):
            return _exact(min(bank[name], self._weigh(counts) * credit))

        return {
            "prior_hard_times": self._hard_times(old),
            "capacity_windows": [self._window(breaches, first + n * self.length) for n in range(count)],
            "current": {
                "prior_stock": _exact(self._weigh(stock)),
                "prior_stock_by_class": stock,
                "arrivals": _arrivals(breaches, last, end),
                "prior_banked_excess": _exact(bank[None]),
                "prior_bank_by_class": {name: _exact(bank[name]) for name in self.classes},
                "retired_excess": retired(None, closed),
                "retired_excess_by_class": {name: retired(name, {name: closed[name]}) for name in self.classes},
            },
            "running": {
                "arrivals": _arrivals(breaches, end, before),
                "records": _records(breaches, end, before),
            },
        }

    def _excess(self, view, lineages):
        """Return what a window leaves to the next one, after arrivals from ``lineages``."""
        if view.banked_excess is not None:
            return view.banked_excess
        share, criticality = (_rational(self.profile[name]) for name in ("single_lineage_share", "criticality"))
        return view.banked_excess_floor + max(Fraction(0), criticality * share * lineages - 1)

    def bank(self, end):
        """Return what the window that ends at ``end`` began with."""
        bank = dict.fromkeys((None, *self.classes), Fraction(0))
        moments = {breach.entered_at for breach in self.breaches}
        moments |= {breach.repair.anchored_at for breach in self.breaches if breach.repair is not None}
        # A window in which nothing happened changes nothing.
        ends = {end - (end - 1 - at) // self.length * self.length for at in moments if at < end - self.length}
        for until in sorted(ends):
            state = {**self.state(until, until, bank), "accountable_roots": 1}
            zone, by_class = project_ledger(self.profile, state, read_ledger(self.profile, state, evaluated_at=until))
            arrivals = [item["counts"] for item in state["current"]["arrivals"]]
            bank = {None: self._excess(zone, len(arrivals))}
            bank |= {name: self._excess(view, sum(name in counts for counts in arrivals)) for name, view in by_class}
        return bank


def compose_ambient_ledger(profile_bytes, breaches, *, window_ends_at, evaluated_at):
    """Return ``prior_hard_times``, ``capacity_windows``, ``current`` and ``running`` of an ambient state.

    ``breaches`` are all that the zone ever had, with those that are repaired. The last whole
    window ends at ``window_ends_at``.
    """
    profile = _profile(profile_bytes)
    if (not _time(window_ends_at) or not _time(evaluated_at)
            or not window_ends_at <= evaluated_at < window_ends_at + profile["window_seconds"]):
        raise ValidationError("an ambient ledger needs its last whole window")
    _check(breaches, profile["entry_classes"], evaluated_at)
    ledger = _Ledger(profile, breaches)
    return ledger.state(window_ends_at, evaluated_at + 1, ledger.bank(window_ends_at))
