"""Pure home-zone sponsorship capital, penalties and permanent residuals.

The installed source must authenticate the complete current owned inventory,
actual intrinsic standing, prior closure, current adjudication and transfer
provenance. These facts do not establish a bond, current External Root credit,
genesis, a reservation or permission. The taper is accounting only.
"""
from dataclasses import dataclass,field,replace
from fractions import Fraction
from types import MappingProxyType
from kinetic_trust_library.errors import ValidationError
from .ambient_repair import ratio
from .root_lifecycle import _time


def calculate_sponsor_stake(*, sponsor_base, stake_percentage, sponsor_ial):
    """Return the exact stake any sponsor posts under KTP-IDENTITY §§6–7.

    The limits apply to E_base bonds whoever posts them. Proofing bounds the
    stake. It supplies neither standing nor a grant. The source authenticates
    the opening inputs and the full inventory for project_sponsor_capital,
    which accounts for other bonds and residuals. The E_base that sets the stake
    cannot be above the ceiling of the same Identity Assurance Level.
    """
    if type(sponsor_ial) is not int or sponsor_ial not in (2, 3):
        raise ValidationError("sponsorship requires authenticated IAL2 or IAL3")
    base = ratio(sponsor_base, name="sponsor standing", maximum=80 if sponsor_ial == 2 else 95)
    percentage = ratio(stake_percentage, name="stake percentage", minimum=1, maximum=50)
    amount = base * percentage / 100
    if amount > (20 if sponsor_ial == 2 else 50):
        raise ValidationError("stake exceeds the sponsor IAL limit")
    return amount


def calculate_person_stake(*, sponsor_base, stake_percentage, sponsor_ial):
    """Return the exact, necessarily positive stake posted by a person."""
    amount = calculate_sponsor_stake(sponsor_base=sponsor_base, stake_percentage=stake_percentage,
                                     sponsor_ial=sponsor_ial)
    if amount == 0:
        raise ValidationError("person stake must be positive")
    return amount


@dataclass(frozen=True,slots=True)
class BondCapital:
    bond_id: str
    stake_amount: object
    intrinsic_base: object
    depth: int
    opened_at: int
    expires_at: int
    # Whether the subject committed a violation while this bond was open. No default:
    # a bond closes at its expiry only if the inventory says that none occurred.
    violated: bool = field(kw_only=True)
    without_cause_terminated: bool = False
    for_cause_state: str = "none"
    transferred_residual: object | None = None
    previously_closed: bool = False


@dataclass(frozen=True,slots=True)
class BondCapitalProjection:
    effective_reserve: Fraction
    retained_liability: Fraction
    phase: str
    nonrenewable: bool
    unresolved_lapse: bool


def project_bond_capital(facts,*,now):
    """Return exact reserve; expiry/closure retains the ancestral floor.

    KTP-IDENTITY 6.4 closes a bond when its duration expires without violations.
    After a violation the reserve therefore stays until intrinsic standing 80, a
    sustained for-cause claim, or a closure that the source authenticates.

    A transferred residual keeps its authenticated current value rather than
    being recalculated at its receiving ancestor's depth. Only a sustained
    for-cause finding discharges it. Resource bounds are not protocol depth caps.
    """
    if (type(facts) is not BondCapital or type(facts.bond_id) is not str or not facts.bond_id
            or type(facts.depth) is not int or not 1<=facts.depth<=4096
            or any(not _time(value) for value in (facts.opened_at,facts.expires_at,now))
            or not facts.opened_at<facts.expires_at or now<facts.opened_at
            or type(facts.violated) is not bool
            or type(facts.without_cause_terminated) is not bool or type(facts.previously_closed) is not bool
            or type(facts.for_cause_state) is not str or facts.for_cause_state not in ("none","pending","sustained","rejected","misattestation")):
        raise ValidationError("invalid current sponsorship capital facts")
    stake=ratio(facts.stake_amount,name="original sponsorship stake",maximum=100)
    intrinsic=ratio(facts.intrinsic_base,name="intrinsic standing",maximum=100)
    if stake==0:raise ValidationError("an established bond must have positive original stake")
    transferred=None if facts.transferred_residual is None else ratio(facts.transferred_residual,name="transferred current residual",maximum=stake)
    if transferred==0 and facts.for_cause_state!="sustained":
        raise ValidationError("an unreleased transferred residual cannot disappear")
    liability=stake/Fraction(10)**facts.depth if transferred is None else transferred
    if facts.for_cause_state=="sustained":
        reserve=liability=Fraction(0);phase="released"
    elif facts.previously_closed or transferred is not None or intrinsic>=80 or now>=facts.expires_at and not facts.violated:
        reserve=liability;phase="residual"
    else:
        reserve=max(liability,stake*(1-intrinsic/80));phase="active"
    return BondCapitalProjection(reserve,liability,phase,facts.without_cause_terminated,
        facts.for_cause_state=="pending" and now>=facts.expires_at)


@dataclass(frozen=True,slots=True)
class SponsorCapitalProjection:
    sponsor_base: Fraction
    total_reserved: Fraction
    available_base: Fraction
    overcommitted: bool
    bonds: tuple[tuple[str,BondCapitalProjection],...]


def project_sponsor_capital(*,sponsor_base,bonds,now):
    """Subtract every owned active/residual liability from unencumbered base.

    The caller authenticates completeness across all zones, including inherited
    residuals. A visible overcommitment cannot become negative staking capacity.
    An ancestor can hold its own share of a bond and one it inherited from a
    nearer sponsor. Their depths differ.
    """
    base=ratio(sponsor_base,name="unencumbered sponsor base standing",maximum=100)
    if (type(bonds) is not tuple or len(bonds)>65536 or not _time(now)
            or any(type(item) is not BondCapital for item in bonds)):
        raise ValidationError("complete bounded sponsorship capital inventory required")
    seen=set();projected=[]
    for item in bonds:
        result=project_bond_capital(item,now=now)
        if (item.bond_id,item.depth) in seen:raise ValidationError("duplicate owned sponsorship liability")
        seen.add((item.bond_id,item.depth));projected.append((item.bond_id,result))
    reserved=sum((item.effective_reserve for _,item in projected),Fraction(0))
    return SponsorCapitalProjection(base,reserved,max(Fraction(0),base-reserved),reserved>base,tuple(projected))


def transfer_ancestral_liabilities(bonds,*,now):
    """Return what passes to the sponsor of a sponsor that ceased to exist.

    KTP-IDENTITY 6.4 moves each liability at its current value, so the depth stays
    that of the sponsor that left. An active bond leaves only its permanent share:
    the RFC assigns the rest of the stake to nobody. If no ancestor survives, the
    product records these liabilities as attached to the lineage's External Root.
    """
    held=project_sponsor_capital(sponsor_base=0,bonds=bonds,now=now).bonds
    return tuple(replace(bond,transferred_residual=value.retained_liability,
            for_cause_state="pending" if bond.for_cause_state=="pending" else "none")
        for bond,(_,value) in zip(bonds,held) if value.phase!="released")


# KTP-IDENTITY 6.4, "Violation severities".
VIOLATION_SEVERITIES=MappingProxyType(dict(MINOR=Fraction(1,10),MODERATE=Fraction(3,10),SEVERE=Fraction(7,10),CRITICAL=Fraction(1)))


def calculate_bond_penalty(*,severity,liable_amount,penalty_rate):
    """Return severity * liable amount * rate, not capped at the bond's collateral.

    KTP-IDENTITY assesses a penalty against the collateral and deducts it from the
    sponsor's E_base. KTP-CORE L18 leaves that open. This is the stricter reading.
    """
    if type(severity) is not str or severity not in VIOLATION_SEVERITIES:
        raise ValidationError("a violation has one of the four declared severities")
    return (VIOLATION_SEVERITIES[severity]*ratio(liable_amount,name="liable amount",maximum=100)
        *ratio(penalty_rate,name="penalty rate",minimum=1,maximum=5))


@dataclass(frozen=True,slots=True)
class BondViolation:
    """One adjudicated violation by the sponsored subject.

    A foreign zone's attestation can be the ``anchor``. ``after_closure`` says that
    the bond had closed when it happened, so only the residual was still liable.
    """
    anchor: str
    severity: str
    occurred_at: int
    after_closure: bool


@dataclass(frozen=True,slots=True)
class SponsorObligation:
    """One bond that a sponsor answers for, with every violation it still owes for."""
    capital: BondCapital
    penalty_rate: object
    violations: tuple[BondViolation,...] = ()


@dataclass(frozen=True,slots=True)
class BondPenalty:
    bond_id: str
    depth: int
    cause: str
    amount: Fraction


@dataclass(frozen=True,slots=True)
class SponsorObligationProjection:
    penalties: tuple[BondPenalty,...]
    total_penalty: Fraction
    base_after_penalty: Fraction
    capital: SponsorCapitalProjection


REFUSED_CLAIM="for_cause_claim_refused"


def project_bond_penalties(obligation,*,now):
    """Return each penalty that one bond has cost its sponsor.

    The original stake is liable until the bond closes, and the residual after
    that. The RFC does not end a penalty, so it lasts until the source corrects
    its record. A for-cause claim that was refused costs the collateral half.
    """
    if (type(obligation) is not SponsorObligation or type(obligation.violations) is not tuple
            or len(obligation.violations)>4096):
        raise ValidationError("a sponsor's obligation requires its bond and every violation")
    facts=obligation.capital;held=project_bond_capital(facts,now=now)
    for item in obligation.violations:
        if (type(item) is not BondViolation or type(item.anchor) is not str or not item.anchor
                or not _time(item.occurred_at) or not facts.opened_at<=item.occurred_at<=now
                or type(item.after_closure) is not bool):
            raise ValidationError("a violation requires its finding and time under this bond")
    if len({item.anchor for item in obligation.violations})!=len(obligation.violations):
        raise ValidationError("one finding cannot be charged twice")
    while_open=[item.occurred_at for item in obligation.violations if not item.after_closure]
    closed=[item.occurred_at for item in obligation.violations if item.after_closure]
    inherited=facts.transferred_residual is not None
    # Only its expiry closed this bond, so the closing time is known.
    expired=held.phase=="residual" and not inherited and not facts.previously_closed and ratio(facts.intrinsic_base,name="intrinsic standing")<80
    if (while_open and (inherited or min(while_open)>=facts.expires_at)
            or closed and (held.phase=="active" or expired and min(closed)<facts.expires_at)
            or while_open and closed and min(closed)<max(while_open)
            or not inherited and held.phase!="released" and facts.violated!=bool(while_open)):
        raise ValidationError("the violations contradict the state of their bond")
    penalties=[BondPenalty(facts.bond_id,facts.depth,item.anchor,calculate_bond_penalty(severity=item.severity,
        liable_amount=held.retained_liability if item.after_closure else facts.stake_amount,penalty_rate=obligation.penalty_rate))
        for item in obligation.violations]
    ratio(obligation.penalty_rate,name="penalty rate",minimum=1,maximum=5)
    if facts.for_cause_state in ("rejected","misattestation") and not inherited:
        penalties.append(BondPenalty(facts.bond_id,facts.depth,REFUSED_CLAIM,ratio(facts.stake_amount,name="original sponsorship stake")/2))
    return tuple(penalties)


def project_sponsor_obligations(*,sponsor_base,obligations,now):
    """Deduct every penalty from E_base, then every reserve from what can be staked."""
    if type(obligations) is not tuple or len(obligations)>4096:
        raise ValidationError("complete bounded sponsor obligations required")
    penalties=tuple(penalty for item in obligations for penalty in project_bond_penalties(item,now=now))
    total=sum((item.amount for item in penalties),Fraction(0))
    base=max(Fraction(0),ratio(sponsor_base,name="sponsor base standing",maximum=100)-total)
    return SponsorObligationProjection(penalties,total,base,
        project_sponsor_capital(sponsor_base=base,bonds=tuple(item.capital for item in obligations),now=now))


__all__=("BondPenalty","BondViolation","SponsorObligation","SponsorObligationProjection","VIOLATION_SEVERITIES",
    "calculate_bond_penalty","project_bond_penalties","project_sponsor_obligations","transfer_ancestral_liabilities",
    "calculate_person_stake","calculate_sponsor_stake","BondCapital","BondCapitalProjection","SponsorCapitalProjection","project_bond_capital","project_sponsor_capital")
