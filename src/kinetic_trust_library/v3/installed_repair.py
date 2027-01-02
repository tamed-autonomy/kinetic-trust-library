"""Current complete lineage-breach inventory from an installed authority source.

The source verifies current anchors (including lawful disposal), actual lineage
and descendants, terminators, verifier independence at the record date, harm
declarations and voluntary attendance. Its record is a semantic adapter
projection, not a new Flight Recorder or RFC wire format.
"""
from dataclasses import dataclass,fields
from decimal import Decimal
from fractions import Fraction
from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library.errors import ValidationError
from .canonical_json import canonical_json
from .repair import ReconciliationFacts,ReentryProjection,project_reentry,project_breach_ceiling
from .trust_proof_json import _parse_jcs_object, digest_jcs
from .root_lifecycle import _time
from .demand_supplier import _digest
from .demand_operation import canonical_demand_operation_bytes,digest_demand_operation
from .earned_repair import EarnedRepairAct,project_earned_ceiling
from .software_por import SoftwareResilienceTotal
from ._exact import finite_decimal
from .wire_precision import wire_floor


HARD_ENTRIES=frozenset(("act-outside-decision","withdrawal-for-cause","misattestation","seeking-without-attendance"))


# A declared lift by which an act adds as many points to the ceiling as to the standing.
RESILIENCE_GAIN="resilience-gain-v1"


def _peer_share(raw):
    deployment=_parse_jcs_object(raw)
    if "peer_share" not in deployment:raise ValidationError("a lift by resilience requires the declared peer share")
    return Fraction(as_decimal(deployment["peer_share"],name="peer share",minimum=0,maximum=100))


def _totals(since):
    """Return the total of all acts up to the reconciliation record, and that of all acts now."""
    if type(since) is not dict or set(since)!={"before","now"}:
        raise ValidationError("a lift by resilience requires its totals before and now")
    before,now=(SoftwareResilienceTotal.read(since[name]) for name in ("before","now"))
    if not now.continues(before):
        raise ValidationError("no acts after the reconciliation lead from one resilience total to the other")
    return before,now


def _gained_ceiling(ceiling,before,now,peer_share):
    """Lift a ceiling by the resilience that was earned after the reconciliation record."""
    gain=Fraction(now.resilience().contribution)-Fraction(before.resilience().contribution)
    return finite_decimal(min(Fraction(100),Fraction(ceiling)+Fraction(wire_floor(gain*(100-peer_share)/100))))


def lift_repaired_ceiling(ceiling,since,*,deployment_profile_bytes):
    """Return the ceiling of one repaired breach after later acts, as ``resilience-gain-v1`` lifts it.

    ``since`` has the totals ``before`` and ``now``, as the state of a breach has them.
    """
    ceiling=as_decimal(ceiling,name="repaired ceiling",minimum=0,maximum=100)
    return _gained_ceiling(ceiling,*_totals(since),_peer_share(deployment_profile_bytes))


def _profile(raw):
    profile=_parse_jcs_object(raw)
    if (not {"id","version","formula","route","entry_classes"}<=set(profile)
            or set(profile)-{"id","version","formula","route","entry_classes","ceiling_lift"}
            or type(profile["id"]) is not str or not profile["id"] or not _time(profile["version"]) or profile["version"]==0
            or profile["formula"]!="fractional-reentry-with-additive-unrepaired-raise-v1"
            or type(profile["route"]) is not str or not profile["route"] or type(profile["entry_classes"]) is not dict
            or not HARD_ENTRIES<=profile["entry_classes"].keys()):
        raise ValidationError("invalid declared re-entry policy")
    for name,value in profile["entry_classes"].items():
        if (not name or type(value) is not dict or set(value)!={"hard","delta","unrepaired_raise","act_of"}
                or value["act_of"]!="actor" or type(value["hard"]) is not bool
                or name in HARD_ENTRIES and not value["hard"]):
            raise ValidationError("repair entry classes must apply without actor-specific exceptions")
        delta=as_decimal(value["delta"],name="declared delta",minimum=0,maximum=1)
        increase=as_decimal(value["unrepaired_raise"],name="declared unrepaired raise",minimum=0,maximum=1)
        if value["hard"] and delta<Decimal(".1") or increase==0:
            raise ValidationError("repair policy cannot waive the floor or harm declaration")
    return profile


@dataclass(frozen=True,slots=True)
class AuthenticatedRepairContext:
    state_bytes: bytes
    evidence_bytes: bytes


@dataclass(frozen=True,slots=True,init=False)
class RepairAssessment:
    reentry_eligible: bool
    reason: str
    standing_ceiling: Decimal | None
    readiness_after: int | None
    deployment_digest: str
    operation_digest: str
    profile_bytes: bytes
    evaluated_at: int
    expires_at: int
    actor: str
    lineage: str
    zone_id: str
    breaches: tuple[tuple[str,ReentryProjection | None], ...]
    authenticated_state_bytes: bytes
    source_evidence_bytes: bytes
    ceiling_lift_profile_bytes: bytes | None
    lifted_ceilings: tuple[tuple[str,Decimal], ...]
    # What the lift by resilience took for the total of all acts now.
    resilience_now: SoftwareResilienceTotal | None

    def __init__(self,*args,**kwargs):raise TypeError("repair assessments require installed verification")


@dataclass(frozen=True,slots=True)
class InstalledRepairVerifier:
    deployment_profile_bytes: bytes
    profile_bytes: bytes
    context_source: object
    algorithm: str
    ceiling_lift_profile_bytes: bytes | None = None
    ceiling_lift_adapter: object | None = None

    def __post_init__(self):
        if (type(self.deployment_profile_bytes) is not bytes or type(self.profile_bytes) is not bytes
                or self.algorithm not in ("sha256","sha384") or not callable(getattr(self.context_source,"resolve",None))):
            raise ValidationError("invalid installed repair verifier")
        _parse_jcs_object(self.deployment_profile_bytes);profile=_profile(self.profile_bytes)
        if "ceiling_lift" in profile:
            if type(self.ceiling_lift_profile_bytes) is not bytes:
                raise ValidationError("declared ceiling lift requires an installed ordinary policy")
            policy=_parse_jcs_object(self.ceiling_lift_profile_bytes);binding=profile["ceiling_lift"]
            if (type(binding) is not dict or set(binding)!={"id","version","digest"}
                    or binding["id"]!=policy.get("id") or binding["version"]!=policy.get("version")
                    or not _time(policy.get("version")) or policy["version"]==0
                    or type(policy.get("id")) is not str or not policy["id"] or policy.get("unit")!="ktp-standing-points"
                    or type(policy.get("formula")) is not str or not policy["formula"]
                    or binding["digest"]!=_digest(policy,self.algorithm)):
                raise ValidationError("earned ceiling policy binding differs")
            if policy["formula"]==RESILIENCE_GAIN:
                if self.ceiling_lift_adapter is not None:raise ValidationError("the Library itself computes a lift by resilience")
                _peer_share(self.deployment_profile_bytes)
            elif not callable(getattr(self.ceiling_lift_adapter,"project",None)):
                raise ValidationError("declared ceiling lift requires an installed ordinary policy")
        elif self.ceiling_lift_profile_bytes is not None or self.ceiling_lift_adapter is not None:
            raise ValidationError("earned ceiling policy requires explicit declaration")

    @property
    def lifts_by_resilience(self):
        """Tell whether the Library's own formula lifts a ceiling after the record."""
        return (self.ceiling_lift_profile_bytes is not None
            and _parse_jcs_object(self.ceiling_lift_profile_bytes)["formula"]==RESILIENCE_GAIN)

    def evaluate(self,*,actual_operation,evaluated_at,clock_healthy):
        if not _time(evaluated_at) or clock_healthy is not True:raise ValidationError("repair requires a healthy current clock")
        op_bytes=canonical_demand_operation_bytes(actual_operation);op=_parse_jcs_object(op_bytes)
        profile=_profile(self.profile_bytes)
        source=self.context_source.resolve(deployment_profile_bytes=self.deployment_profile_bytes,profile_bytes=self.profile_bytes,
            operation_bytes=op_bytes,evaluated_at=evaluated_at)
        if (type(source) is not AuthenticatedRepairContext or type(source.state_bytes) is not bytes
                or type(source.evidence_bytes) is not bytes or not source.evidence_bytes):
            raise ValidationError("repair source must authenticate the complete current inventory")
        state=_parse_jcs_object(source.state_bytes)
        deployment=digest_jcs(self.deployment_profile_bytes,self.algorithm)
        invocation=digest_demand_operation(op,algorithm=self.algorithm)
        if (set(state)!={"deployment_digest","profile_digest","operation_digest","checked_at","expires_at","actor","lineage","zone_id","breaches"}
                or state["deployment_digest"]!=deployment or state["profile_digest"]!=digest_jcs(self.profile_bytes,self.algorithm)
                or state["operation_digest"]!=invocation or not _time(state["checked_at"]) or state["checked_at"]!=evaluated_at
                or not _time(state["expires_at"]) or state["expires_at"]<=evaluated_at or state["actor"]!=op["actor"]
                or any(type(state[name]) is not str or not state[name] for name in ("lineage","zone_id"))
                or type(state["breaches"]) is not list or len(state["breaches"])>4096):
            raise ValidationError("repair state differs from current actor/invocation/profile/time")
        by_resilience=self.lifts_by_resilience;resilience_now=None
        projections=[];anchors=set();ceiling=None;after=None;lifted=[];reductions=[]
        for entry in state["breaches"]:
            expected={"breach_anchor","entry_class","standing_at_breach","previous_delta",
                    "breached_at","breaching_terminator","required_parties","record_facts"}
            if by_resilience:expected.add("resilience_since_record")
            elif "ceiling_lift" in profile:expected.add("post_record_acts")
            if (type(entry) is not dict or set(entry)!=expected
                    or type(entry["breach_anchor"]) is not str or entry["breach_anchor"] in anchors
                    or entry["entry_class"] not in profile["entry_classes"]):
                raise ValidationError("invalid or duplicate applicable breach")
            anchors.add(entry["breach_anchor"])
            declared=profile["entry_classes"][entry["entry_class"]]
            if not _time(entry["breached_at"]) or entry["breached_at"]>evaluated_at:
                raise ValidationError("breach must precede this evaluation")
            initial=project_breach_ceiling(entry["standing_at_breach"],declared_delta=declared["delta"],
                previous_delta=entry["previous_delta"],hard_entry=declared["hard"])
            previous=Fraction(as_decimal(entry["previous_delta"],name="previous breach delta"))
            applied=max(Fraction(as_decimal(declared["delta"],name="declared delta")),previous)
            # Each entry: breach time, claimed earlier reduction, own reduction,
            # the larger reduction a later record applied from its anchor, standing.
            standing=Fraction(as_decimal(entry["standing_at_breach"],name="standing at breach"))
            reductions.append([entry["breached_at"],previous,applied,None,applied,standing])
            record=entry["record_facts"]
            if record is None:
                if by_resilience and entry["resilience_since_record"] is not None:
                    raise ValidationError("nothing lifts the ceiling of an open breach")
                ceiling=initial if ceiling is None else min(ceiling,initial)
                projections.append((entry["breach_anchor"],None));continue
            if by_resilience:
                before,now=_totals(entry["resilience_since_record"])
                if resilience_now not in (None,now):
                    raise ValidationError("the breaches of one lineage differ in its resilience now")
                resilience_now=now
            if type(record) is not dict or set(record)!={field.name for field in fields(ReconciliationFacts)}:
                raise ValidationError("incomplete reconciliation semantic record")
            if (any(record[name]!=entry[name] for name in ("breach_anchor","standing_at_breach","previous_delta","breached_at",
                    "breaching_terminator","required_parties")) or record["hard_entry"] is not declared["hard"]
                    or as_decimal(record["declared_delta"],name="record delta")!=as_decimal(declared["delta"],name="declared delta")
                    or as_decimal(record["declared_unrepaired_raise"],name="record raise")!=as_decimal(declared["unrepaired_raise"],name="declared raise")
                    or record["route_published"] is not True):
                raise ValidationError("reconciliation record substitutes its breach or declared cost")
            converted=dict(record)
            for name in ("required_parties","record_parties","independent_of","declined_parties","open_to"):
                if type(record[name]) is not list:raise ValidationError("repair parties require exact immutable projection")
                converted[name]=tuple(record[name])
            projection=project_reentry(ReconciliationFacts(**converted))
            if projection.record_valid:
                if projection.anchored_at>evaluated_at:raise ValidationError("future reconciliation anchor")
                reductions[-1][3:5]=[projection.anchored_at,Fraction(projection.delta)]
                current=projection.ceiling
                if by_resilience:
                    current=_gained_ceiling(current,before,now,_peer_share(self.deployment_profile_bytes))
                    lifted.append((entry["breach_anchor"],current))
                elif "ceiling_lift" in profile:
                    raw_acts=entry["post_record_acts"]
                    if type(raw_acts) is not list or len(raw_acts)>4096:raise ValidationError("bounded ordinary repair acts required")
                    acts=[]
                    for act in raw_acts:
                        if type(act) is not dict or set(act)!={"anchor","recorded_at","lineage","ordinary_profile_digest","record","current_anchor_verified","ordinary_admissible"}:
                            raise ValidationError("invalid authenticated ordinary repair act")
                        acts.append(EarnedRepairAct(**{name:value for name,value in act.items() if name!="record"},record_bytes=canonical_json(act["record"])))
                    current=project_earned_ceiling(projection,tuple(acts),lineage=state["lineage"],evaluated_at=evaluated_at,
                        profile_bytes=self.ceiling_lift_profile_bytes,adapter=self.ceiling_lift_adapter)
                    lifted.append((entry["breach_anchor"],current))
                ceiling=current if ceiling is None else min(ceiling,current)
                after=projection.anchored_at if after is None else max(after,projection.anchored_at)
            else:
                ceiling=initial if ceiling is None else min(ceiling,initial)
            projections.append((entry["breach_anchor"],projection))
        # KTP-REPAIR: a repeated breach on one lineage is reduced by no less than
        # the reduction applied to the one before it. A breach lowers standing at
        # once, so within one second the lower standing belongs to the later breach.
        reductions.sort(key=lambda item:(item[0],-item[5],item[2],item[1]))
        for index,(at,previous,*_) in enumerate(reductions):
            earlier=[final if anchored is not None and anchored<=at else own
                     for _,_,own,anchored,final,_ in reductions[:index]]
            if earlier and previous<max(earlier):
                raise ValidationError("repeat breach understates the reduction applied to an earlier breach")
        eligible=all(value is not None and value.record_valid for _,value in projections)
        result=object.__new__(RepairAssessment)
        for name,value in dict(reentry_eligible=eligible,reason="REPAIR_ELIGIBLE" if eligible else "REPAIR_UNRECONCILED",
            standing_ceiling=ceiling,readiness_after=after if eligible else None,deployment_digest=deployment,
            operation_digest=invocation,profile_bytes=self.profile_bytes,evaluated_at=evaluated_at,expires_at=state["expires_at"],
            actor=state["actor"],lineage=state["lineage"],zone_id=state["zone_id"],breaches=tuple(projections),
            authenticated_state_bytes=source.state_bytes,source_evidence_bytes=source.evidence_bytes,
            ceiling_lift_profile_bytes=self.ceiling_lift_profile_bytes,lifted_ceilings=tuple(lifted),
            resilience_now=resilience_now).items():object.__setattr__(result,name,value)
        return result


__all__=("InstalledRepairVerifier","RepairAssessment","AuthenticatedRepairContext")
