"""Installed person signed-act and institutional standing evidence boundary.

Source authenticates signed-act evidence and its full ledger count, the declared
contribution assessment and current standing of the exact Root instrument.
This is a provisional zero-peer profile, not a human-capacity evaluation.
"""
from dataclasses import dataclass
from fractions import Fraction
from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library._decimal import as_decimal
from .assessed_root_selection import AssessedRootSelection
from .person_standing import calculate_person_standing
from .trust_proof_json import _parse_jcs_object
from .demand_operation import canonical_demand_operation_bytes,digest_demand_operation
from .demand_supplier import _digest
from .root_lifecycle import _time
from .execution_observation import _name
from .installed_sponsor_obligations import (
    InstalledSponsorObligationsVerifier,SponsorObligationsAssessment,SPONSOR_PENALTY_CEILING)


@dataclass(frozen=True,slots=True)
class AuthenticatedPersonStandingContext:
    state_bytes: bytes
    evidence_bytes: bytes


@dataclass(frozen=True,slots=True,init=False)
class PersonStandingAssessment:
    standing: object
    roots: AssessedRootSelection
    operation_bytes: bytes
    profile_bytes: bytes
    authenticated_state_bytes: bytes
    source_evidence_bytes: bytes
    evaluated_at: int
    expires_at: int
    action_permitted: bool
    # None when nobody asked what this person owes as a sponsor.
    sponsor_obligations: SponsorObligationsAssessment | None

    def __init__(self,*args,**kwargs):raise TypeError("installed person standing requires current authenticated evidence")

    @property
    def identity_ceiling_applied(self) -> bool:
        """False means the source gave no assurance level, so none capped this score.

        KTP-IDENTITY gives a person the same assurance ceilings as any subject,
        but published person vectors omit one, so its absence is reported and not
        refused.
        """
        return "ial" in _parse_jcs_object(self.authenticated_state_bytes)["ceilings"]


@dataclass(frozen=True,slots=True)
class InstalledPersonStandingVerifier:
    deployment_profile_bytes: bytes
    profile_bytes: bytes
    context_source: object
    algorithm: str
    sponsor_obligations_verifier: InstalledSponsorObligationsVerifier | None = None

    def __post_init__(self):
        if (type(self.deployment_profile_bytes) is not bytes or type(self.profile_bytes) is not bytes
                or self.algorithm not in ("sha256","sha384") or not callable(getattr(self.context_source,"resolve",None))):
            raise ValidationError("invalid installed person standing verifier")
        dp=_parse_jcs_object(self.deployment_profile_bytes);p=_parse_jcs_object(self.profile_bytes)
        if (set(p)!={"id","version","zone","formula","contribution_policy","trajectory_ceiling_policy"}
                or any(not _name(p[k]) for k in ("id","zone","contribution_policy","trajectory_ceiling_policy"))
                or not _time(p["version"]) or p["version"]==0 or p["formula"]!="signed-act-strongest-root-person-standing-v1"
                or type(dp.get("peer_share")) is not int or dp["peer_share"]!=0
                or type(dp.get("external_root")) is not dict or type(dp["external_root"].get("hop_bound")) is not int
                or not 1<=dp["external_root"]["hop_bound"]<=12):
            raise ValidationError("person standing requires explicit zero-peer and provisional trajectory policies")
        owed=self.sponsor_obligations_verifier
        if owed is not None and (type(owed) is not InstalledSponsorObligationsVerifier or owed.zone!=p["zone"]
                or owed.deployment_profile_bytes!=self.deployment_profile_bytes or owed.algorithm!=self.algorithm):
            raise ValidationError("sponsor obligations and person standing must share a zone, deployment and digest algorithm")

    def evaluate(self,*,roots,actual_operation,evaluated_at,clock_healthy):
        if type(roots) is not AssessedRootSelection or not _time(evaluated_at) or clock_healthy is not True:
            raise ValidationError("person standing requires current root selection and healthy time")
        dp=_parse_jcs_object(self.deployment_profile_bytes);p=_parse_jcs_object(self.profile_bytes)
        op_bytes=canonical_demand_operation_bytes(actual_operation);op=_parse_jcs_object(op_bytes)
        context=_parse_jcs_object(roots.context_bytes)
        if (roots.evaluated_at!=evaluated_at or roots.algorithm!=self.algorithm
                or context.get("deployment_digest")!=_digest(dp,self.algorithm) or context.get("subject")!=op["actor"]
                or context.get("subject_profile")!="person" or context.get("receiving_zone")!=p["zone"]
                or context.get("hop_bound")!=dp["external_root"]["hop_bound"]
                or set(context)&{"generation","lineage","mass_ceiling","mitosis"}):
            raise ValidationError("person Root context differs from installed subject/zone/deployment")
        if roots.selected is not None:roots.selected.require_breach_check()
        source=self.context_source.resolve(deployment_profile_bytes=self.deployment_profile_bytes,profile_bytes=self.profile_bytes,
            operation_bytes=op_bytes,root_selection=roots,evaluated_at=evaluated_at)
        if (type(source) is not AuthenticatedPersonStandingContext or type(source.state_bytes) is not bytes
                or len(source.state_bytes)>262144 or type(source.evidence_bytes) is not bytes or not source.evidence_bytes):
            raise ValidationError("person standing Source must authenticate bounded complete ledger and institution facts")
        s=_parse_jcs_object(source.state_bytes)
        if (set(s)!={"deployment_digest","profile_digest","operation_digest","subject","zone","checked_at","expires_at",
                "signed_acts","trajectory_length","por_contribution","zone_risk","ceilings","contribution_policy","trajectory_ceiling_policy",
                "ledger_head","root_digest","terminator"}
                or s["deployment_digest"]!=_digest(dp,self.algorithm) or s["profile_digest"]!=_digest(p,self.algorithm)
                or s["operation_digest"]!=digest_demand_operation(op,algorithm=self.algorithm) or s["subject"]!=op["actor"]
                or s["zone"]!=p["zone"] or not _time(s["checked_at"]) or s["checked_at"]!=evaluated_at
                or not _time(s["expires_at"]) or s["expires_at"]<=evaluated_at or not _name(s["ledger_head"])
                or s["contribution_policy"]!=p["contribution_policy"] or s["trajectory_ceiling_policy"]!=p["trajectory_ceiling_policy"]
                or type(s["signed_acts"]) is not list or type(s["ceilings"]) is not dict or "trajectory_length" not in s["ceilings"]):
            raise ValidationError("person standing evidence differs from actual current request and declared policies")
        expiry=s["expires_at"];institutional_standing=0
        for candidate in roots.candidates:
            if candidate.person_standing_bytes is not None:
                facts=_parse_jcs_object(candidate.person_standing_bytes)
                expiry=min(expiry,facts["expires_at"],_parse_jcs_object(candidate.projection_bytes)["end_time"])

        ceilings = s["ceilings"].copy()
        if SPONSOR_PENALTY_CEILING in ceilings:raise ValidationError("the ledger cannot supply a sponsor's penalty")
        if roots.selected is None:
            # Carry Core's no-credit ceiling even when the ledger omits it.
            cap = as_decimal(ceilings.get("external_root_missing", 70),
                             name="missing root ceiling", minimum=0, maximum=100)
            ceilings["external_root_missing"] = min(cap, 70)
            if s["root_digest"] is not None or s["terminator"] is not None:
                raise ValidationError("missing current person Root cannot retain institutional credit")
        else:
            root=_parse_jcs_object(roots.selected.projection_bytes);institution=s["terminator"]
            if root["kind"]=="sponsorship_bond":
                if (root["bond_digest"]!=s["root_digest"] or root["sponsor_id"]!=root["root_person"]
                        or institution is not None):
                    raise ValidationError("person sponsorship differs from authenticated Root")
                institutional_standing=roots.selected.score
                expiry=min(expiry,root["end_time"])
            elif (root["kind"]!="external_attestation" or root["root_person"]!=op["actor"]
                    or root["attestation_digest"]!=s["root_digest"] or type(institution) is not dict
                    or set(institution)!={"identity","standing","anchor","as_of","expires_at"}
                    or institution["identity"]!=root["terminator"] or not _name(institution["anchor"])
                    or not _time(institution["as_of"]) or institution["as_of"]!=evaluated_at
                    or not _time(institution["expires_at"]) or institution["expires_at"]<=evaluated_at
                    or root["end_time"]<=evaluated_at):
                raise ValidationError("person institutional standing differs from actual current accountable Root")
            else:
                measured=as_decimal(institution["standing"],name="selected person institution",minimum=0,maximum=100)
                if Fraction(measured)!=Fraction(roots.selected.score_numerator,roots.selected.score_denominator):
                    raise ValidationError("selected person institution differs from authenticated Root ranking standing")
                institutional_standing=institution["standing"]
                expiry=min(expiry,institution["expires_at"],root["end_time"])
        def compose():
            return calculate_person_standing(subject=op["actor"],zone=p["zone"],signed_acts=tuple(s["signed_acts"]),
                por_contribution=s["por_contribution"],terminator_standing=institutional_standing,ceilings=ceilings,
                zone_risk=s["zone_risk"],evaluated_at=evaluated_at,trajectory_length=s["trajectory_length"])
        standing=compose();obligations=None
        if self.sponsor_obligations_verifier is not None:
            obligations=self.sponsor_obligations_verifier.evaluate(actual_operation=op,evaluated_at=evaluated_at,clock_healthy=clock_healthy)
            expiry=min(expiry,obligations.expires_at)
            if obligations.total_penalty:
                ceilings[SPONSOR_PENALTY_CEILING]=obligations.standing_left(standing.base_trust)
                standing=compose()
        result=object.__new__(PersonStandingAssessment)
        for k,v in dict(standing=standing,roots=roots,operation_bytes=op_bytes,profile_bytes=self.profile_bytes,
                authenticated_state_bytes=source.state_bytes,source_evidence_bytes=source.evidence_bytes,
                evaluated_at=evaluated_at,expires_at=expiry,action_permitted=False,sponsor_obligations=obligations).items():object.__setattr__(result,k,v)
        return result
