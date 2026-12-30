"""Pure tier projection, not emergency authority or an anchored audit writer.

The Service authenticates complete consecutive windows and persists the prior
tier. Unknown evidence cannot prove recovery or a measured crisis.
"""
from dataclasses import dataclass
from fractions import Fraction
from kinetic_trust_library.errors import ValidationError
from .ambient_repair import ratio

_TIERS=("normal","reserve-gone","debt-growth","crisis")


@dataclass(frozen=True,slots=True)
class RecoveryWindow:
    """What one window shows when it is over. The predicate has to hold for all of it.

    So ``open_stock`` and ``banked_excess`` are the largest that it had at any moment.
    ``highest_utilization`` is the largest that anybody could measure in it, for example
    before a repair showed more capacity. It can begin a tier, also while
    ``conservative_utilization`` is unknown, and it can keep one. It makes no crisis,
    because that has to be held. ``held_utilization`` is what the utilization was at least
    when the window ended, for example that of the zone while one class is unknown.
    """
    conservative_utilization: object
    open_stock: object
    banked_excess: object
    amendment_rate: object
    nonattendance_rate: object
    highest_utilization: object = 0
    held_utilization: object = 0


@dataclass(frozen=True,slots=True)
class RecoveryProjection:
    tier: str
    recovered: bool
    measurement_complete: bool
    rule_repair_required: bool
    consequential_hosting_forbidden: bool
    emergency_authorized: bool = False


def project_recovery(*,previous_tier,windows,criticality,recovery_windows,
                     recovery_margin,stock_target,amendment_rate_limit,
                     nonattendance_rate_limit,crisis_invariants_preserved=True,running=None):
    """Return exact tier and obligations, without executing contingency measures.

    ``normal`` denotes the reserve-held state outside the three recovery tiers.
    The caller owns continuity, conservative estimates and prior-tier authority.
    The prior tier is the persisted state immediately before the latest window;
    earlier windows supply trailing evidence, not an alternate replay history.
    No per-person values are accepted or produced.

    Whoever leaves a tier is then in the highest milder one that would not end either, or in
    none. ``recovered`` says that the prior tier has ended.

    ``running`` is what the window that is not over yet shows so far. It can begin a tier.
    It is no whole window, so it neither ends a tier, nor keeps one, nor makes a crisis.
    """
    if (type(previous_tier) is not str or previous_tier not in _TIERS
            or type(windows) is not tuple or not windows or len(windows)>65536
            or type(recovery_windows) is not int or not 1<=recovery_windows<=65536
            or type(crisis_invariants_preserved) is not bool):
        raise ValidationError("repair recovery requires a tier and bounded complete windows")
    k=ratio(criticality,name="recovery criticality",minimum=1)
    margin=ratio(recovery_margin,name="recovery margin")
    target=ratio(stock_target,name="recovery stock target")
    amend=ratio(amendment_rate_limit,name="amendment rate limit")
    absent=ratio(nonattendance_rate_limit,name="nonattendance rate limit")
    if k<=1 or margin<=0:
        raise ValidationError("recovery requires criticality above one and a positive margin")
    parsed=[]
    for item in windows if running is None else (*windows,running):
        if type(item) is not RecoveryWindow:
            raise ValidationError("recovery windows require exact aggregate records")
        parsed.append(tuple(None if value is None else ratio(value,name="recovery measure")
            for value in (item.conservative_utilization,item.open_stock,item.banked_excess,
                          item.amendment_rate,item.nonattendance_rate,item.highest_utilization,item.held_utilization)))
        if None in parsed[-1][5:]:raise ValidationError("a highest utilization is a measured one")
    since=[] if running is None else [parsed.pop()]
    tail=parsed[-recovery_windows:]
    full=len(tail)==recovery_windows
    def held(row):return max(row[0] or 0,row[6])
    def begun(row):
        current=max(held(row),row[5])
        return 2 if current>1 else 1 if current>1/k else 0
    measured=3 if full and all(held(row)>=2 for row in tail) else begun(parsed[-1])
    threshold={"reserve-gone":1/k,"debt-growth":Fraction(1),"crisis":Fraction(2)}
    def ended(tier):
        return full and all(all(value is not None for value in row) and max(held(row),row[5])<threshold[tier]-margin
            and row[1]<=target and row[2]==0 and row[3]<amend and row[4]<absent for row in tail)
    left=_TIERS.index(previous_tier)
    recovered=left>0 and ended(previous_tier)
    while left and ended(_TIERS[left]):left-=1
    tier=_TIERS[max(measured,left,*map(begun,since))]
    return RecoveryProjection(tier,recovered,all(all(v is not None for v in row) for row in (*tail,*since)),
        tier!="normal" or previous_tier!="normal",not crisis_invariants_preserved)


__all__=("RecoveryWindow","RecoveryProjection","project_recovery")
