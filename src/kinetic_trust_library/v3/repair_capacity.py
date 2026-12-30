"""Exact reference demonstrated repair capacity from authenticated audit facts.

The source owns complete windows, sustained-backlog classification, accountable
roots, current anchors and repairer history. Excluding a record from durable
throughput never unanchors it or removes its effect on stock/re-entry.

KTP-REPAIR 5.3 takes the lesser of the declared capacity and the records anchored
while the breach stock was above zero. It does not say what a zone may use when
its complete recovery window held no backlog, as in a zone that never had a
breach. This Library then uses the declared capacity, but only while the caller
states that no breach is open now: an open one would be the first test of the
declaration. ``demonstrated_capacity`` stays None, so the result shows that
nothing has borne the declaration out yet. Without a declaration, without any
window, or with open or unstated stock, the capacity is unknown.

The last window can be ``running``: it is not over yet. The RFC counts records per
window, and one that runs cannot show how many there will be. So it can only raise the
rate that the whole ones demonstrate. If none of those held a backlog and it does, what
it shows so far is all there is.
"""
from dataclasses import dataclass
from fractions import Fraction
import re
from kinetic_trust_library.errors import ValidationError
from .ambient_repair import ratio
from .root_lifecycle import _time


@dataclass(frozen=True,slots=True)
class RepairCapacityRecord:
    anchor: str
    repairer: str
    anchored_at: object
    hard: bool
    current_anchor_verified: bool
    anchor_order: int | None = None


@dataclass(frozen=True,slots=True)
class RepairCapacityWindow:
    starts_at: object
    ends_at: object
    backlog_positive: bool
    records: tuple[RepairCapacityRecord,...]


@dataclass(frozen=True,slots=True)
class RepairCapacityProjection:
    effective_capacity: Fraction | None
    demonstrated_capacity: Fraction | None
    declared_capacity: Fraction | None
    eligible_record_counts: tuple[int,...]
    anchored_record_counts: tuple[int,...]
    latest_hard_times: tuple[tuple[str,Fraction],...]
    eligible_record_anchors: tuple[tuple[str,...],...]


def _effective(declared,demonstrated,*,roots,windows,open_stock):
    if roots==0 or declared==0:return Fraction(0)
    if declared is None or not windows:return None
    if demonstrated is None:return declared if open_stock==0 else None
    return min(declared,demonstrated)


def _demonstrated(samples,running):
    """Return the mean of the backlogged whole windows, or a higher one that includes the running window."""
    if running is None:return None if not samples else Fraction(sum(samples),len(samples))
    so_far=Fraction(sum(samples)+running,len(samples)+1)
    return so_far if not samples else max(so_far,Fraction(sum(samples),len(samples)))


def project_repair_capacity(*,declared_capacity,windows,repairer_interval=0,prior_hard_times=(),accountable_roots=1,open_stock=None,running=False):
    """Project the zone's capacity. ``open_stock`` is the authenticated weight of open breaches; None means not stated.

    With ``running`` the last of ``windows`` is not over yet.
    """
    declared=None if declared_capacity is None else ratio(declared_capacity,name="declared repair capacity")
    interval=ratio(repairer_interval,name="declared repairer interval")
    stock=None if open_stock is None else ratio(open_stock,name="open breach stock")
    if (type(windows) is not tuple or len(windows)>4096+(running is True) or any(type(window) is not RepairCapacityWindow for window in windows)
            or type(prior_hard_times) is not tuple or not _time(accountable_roots)
            or type(running) is not bool or running and len(windows)<2):
        raise ValidationError("repair capacity requires bounded exact windows and authenticated root history")
    hard_times={}
    for entry in prior_hard_times:
        if (type(entry) is not tuple or len(entry)!=2 or type(entry[0]) is not str or not entry[0] or entry[0] in hard_times):
            raise ValidationError("invalid prior repairer history")
        hard_times[entry[0]]=ratio(entry[1],name="prior hard record time")
    previous_end=duration=None;seen=set();eligible_counts=[];anchored_counts=[];backlogged=[];eligible_anchors=[]
    for window in windows:
        start=ratio(window.starts_at,name="capacity window start");end=ratio(window.ends_at,name="capacity window end")
        if (end<=start or previous_end is not None and start!=previous_end or duration is not None and end-start!=duration
                or type(window.backlog_positive) is not bool or type(window.records) is not tuple or len(window.records)>65536
                or any(type(record) is not RepairCapacityRecord for record in window.records)):
            raise ValidationError("capacity windows must be complete, contiguous and equal length")
        if previous_end is None and any(at>start for at in hard_times.values()):
            raise ValidationError("prior repairer history is from the future")
        previous_end=end;duration=end-start
        ordered=[];same_instant={}
        for record in window.records:
            at=ratio(record.anchored_at,name="repair record anchor time")
            if (type(record.anchor) is not str or re.fullmatch(r"(?:sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96})",record.anchor) is None
                    or record.anchor in seen or type(record.repairer) is not str or not record.repairer
                    or type(record.hard) is not bool or type(record.current_anchor_verified) is not bool or not start<=at<end
                    or record.anchor_order is not None and not _time(record.anchor_order)):
                raise ValidationError("invalid, duplicate or out-of-window repair anchor")
            group=same_instant.setdefault((record.repairer,at),[])
            group.append(record.anchor_order)
            seen.add(record.anchor);ordered.append((at,0 if record.anchor_order is None else record.anchor_order,record.anchor,record))
        if interval and any(len(group)>1 and (None in group or len(set(group))!=len(group)) for group in same_instant.values()):
            raise ValidationError("same-instant repairer records require authenticated anchor order")
        eligible=anchored=0;qualified=[]
        for at,_,_,record in sorted(ordered):
            prior=hard_times.get(record.repairer)
            # Who loses the anchor of a record had still worked on it, and has not rested since.
            if record.hard:hard_times[record.repairer]=at
            if not record.current_anchor_verified:continue
            anchored+=1
            if prior is None or at-prior>=interval:eligible+=1;qualified.append(record.anchor)
        eligible_counts.append(eligible);anchored_counts.append(anchored)
        eligible_anchors.append(tuple(qualified))
        # A repair needs an open breach, so a record shows a backlog that the flag denies.
        backlogged.append(eligible if window.backlog_positive or window.records else None)
    demonstrated=_demonstrated([count for count in backlogged[:len(windows)-running] if count is not None],backlogged[-1] if running else None)
    effective=_effective(declared,demonstrated,roots=accountable_roots,windows=windows,open_stock=stock)
    return RepairCapacityProjection(effective,demonstrated,declared,tuple(eligible_counts),tuple(anchored_counts),tuple(sorted(hard_times.items())),tuple(eligible_anchors))


@dataclass(frozen=True,slots=True)
class ClassRepairCapacityProjection:
    declared_capacity: Fraction | None
    demonstrated_capacity: Fraction | None
    effective_capacity: Fraction | None
    eligible_record_counts: tuple[int,...]


def project_capacity_by_class(pooled,*,declared_by_class,classes_by_window,backlog_by_window,accountable_roots=1,open_stock_by_class=None,running=False):
    """Partition globally qualified anchors; never reset cooldown per class.

    ``open_stock_by_class`` states the open breaches of every class, as
    ``open_stock`` does for the zone. ``running`` is that of the pooled projection.
    """
    if (type(pooled) is not RepairCapacityProjection or type(declared_by_class) is not dict or not declared_by_class
            or any(type(name) is not str or not name for name in declared_by_class) or type(classes_by_window) is not tuple
            or type(backlog_by_window) is not tuple or len(classes_by_window)!=len(pooled.eligible_record_anchors)
            or len(backlog_by_window)!=len(classes_by_window) or not _time(accountable_roots)
            or type(running) is not bool or running and len(classes_by_window)<2):
        raise ValidationError("class capacity requires complete declarations and common qualified windows")
    if (open_stock_by_class is not None and (type(open_stock_by_class) is not dict or open_stock_by_class.keys()!=declared_by_class.keys()
            or any(not _time(count) for count in open_stock_by_class.values()))):
        raise ValidationError("class capacity requires an exact breach count for every class")
    counts={name:[] for name in declared_by_class}
    for eligible,mapping,backlog in zip(pooled.eligible_record_anchors,classes_by_window,backlog_by_window):
        if (type(mapping) is not dict or not set(eligible)<=mapping.keys() or any(name not in counts for name in mapping.values())
                or type(backlog) is not dict or backlog.keys()!=counts.keys() or any(type(value) is not bool for value in backlog.values())):
            raise ValidationError("class capacity omitted a qualified record or backlog declaration")
        for name in counts:counts[name].append(sum(mapping[anchor]==name for anchor in eligible))
    results=[]
    for name,raw in sorted(declared_by_class.items()):
        declared=None if raw is None else ratio(raw,name="declared class capacity")
        samples=[count if backlog[name] or name in mapping.values() else None
            for count,mapping,backlog in zip(counts[name],classes_by_window,backlog_by_window)]
        demonstrated=_demonstrated([count for count in samples[:len(samples)-running] if count is not None],samples[-1] if running else None)
        effective=_effective(declared,demonstrated,roots=accountable_roots,windows=backlog_by_window,
            open_stock=None if open_stock_by_class is None else open_stock_by_class[name])
        results.append((name,ClassRepairCapacityProjection(declared,demonstrated,effective,tuple(counts[name]))))
    return tuple(results)


__all__=("RepairCapacityRecord","RepairCapacityWindow","RepairCapacityProjection","ClassRepairCapacityProjection","project_repair_capacity","project_capacity_by_class")
