"""Bounded native-duration software consumption; no target release occurs.

This installed adapter requires current native conditional Clear, management and
authority audits. Vendor grant/intent original signatures and semantic projection
truth are authenticated by Source under the independently installed contract.
Readiness is independently verified by the native graph. Service must atomically
recheck the returned complete conditions and enforce every native/software limit.
"""
from dataclasses import dataclass
from kinetic_trust_library.errors import ValidationError
from .canonical_json import canonical_json
from .clearance import InstalledClearanceVerifier
from .software_decision_use import assess_software_decision,check_software_declarations,unsigned_shape
from .software_evidence import InstalledSoftwareEvidenceVerifier,software_thresholds
from .software_restrictions import project_software_restrictions
from .trust_proof_json import _parse_jcs_object, digest_jcs
from .demand_supplier import _digest
from .demand_operation import canonical_demand_operation_bytes
from .root_lifecycle import _time
from .supervision_rails import LEVELS


def _current_conditions_withhold(e,native_supervision="stable"):
    """Derive actual local condition loss independently of a stale candidate."""
    if not e.valid:return True
    s=_parse_jcs_object(e.source_state_bytes);a=_parse_jcs_object(e.assessment_bytes);p=_parse_jcs_object(e.profile_bytes)
    floor=max((s["existing_supervision"],native_supervision),key=LEVELS.index)
    projection=project_software_restrictions(requested=s["requested_magnitudes"],candidate_ceilings=s["existing_ceilings"],
        prior_ceilings=s["existing_ceilings"],candidate_supervision=floor,prior_supervision=floor,
        demand=a["autonomyDemand"],capacity=a["environmentalCapacity"],capacity_known=a["capacityKnown"],
        repair_path_verified=e.repair_path_verified,supervision_available=e.supervision_available,
            repair_dependent=e.repair_dependent,available_supervision_levels=e.available_supervision_levels,
        thresholds=software_thresholds(p["envelope_thresholds"]))
    return not projection.conditional_candidate or any(s["requested_magnitudes"][k]>limit for k,limit in projection.ceilings)


@dataclass(frozen=True,slots=True,init=False)
class SoftwareConsumptionAssessment:
    verifier: object
    verified: bool
    issuance_prepared: bool
    reason: str
    conditional_consumption: bool
    action_permitted: bool
    hand_back_required: bool
    checked_at: int
    expires_at: int | None
    operation_bytes: bytes
    decision_bytes: bytes | None
    observed_decision_bytes: bytes | None
    clearance: object
    management_checkpoint: object
    native_checkpoint: object
    evidence: object
    signature: object
    restriction_projection: object
    supervision: str
    ceilings: tuple
    native_constraints_bytes: bytes | None
    commit_conditions_bytes: bytes | None

    def __init__(self,*args,**kwargs):raise TypeError("software consumption requires the complete installed current graph")


@dataclass(frozen=True,slots=True)
class InstalledSoftwareConsumptionVerifier:
    clearance_verifier: InstalledClearanceVerifier
    evidence_verifier: InstalledSoftwareEvidenceVerifier
    signature_profile_bytes: bytes
    profile_bytes: bytes

    def __post_init__(self):
        cv=self.clearance_verifier;ev=self.evidence_verifier
        if (type(cv) is not InstalledClearanceVerifier or type(ev) is not InstalledSoftwareEvidenceVerifier
                or type(self.signature_profile_bytes) is not bytes or type(self.profile_bytes) is not bytes):
            raise ValidationError("installed native clearance/evidence/signing declarations required")
        p=_parse_jcs_object(self.profile_bytes);cp=_parse_jcs_object(cv.profile_bytes)
        check_software_declarations(p,formula="native-duration-software-consumption-v1",
            members={"clearance_profile_digest","original_artifact_contract"},prerequisites=("lease","intent"),
            native_verifier=cv.native_verifier,evidence_verifier=ev,signature_profile_bytes=self.signature_profile_bytes)
        if (p["original_artifact_contract"]!="authenticated-vendor-grant-intent-v1" or p["zone"]!=cp["zone"]
                or p["clearance_profile_digest"]!=_digest(cp,ev.algorithm)
                or cv.management_verifier is None or cv.authority_verifier is None):
            raise ValidationError("software consumption requires exact current native management/authority")
        if cv.relational_commit_verifier is not None or cv.reissue_verifier is not None:
            raise ValidationError("this software adapter does not bind the complete artifacts of supplemental native prerequisite families")

    @property
    def signing_algorithms(self):
        return tuple(_parse_jcs_object(self.signature_profile_bytes)["algorithms"])

    def evaluate(self,decision_bytes,native_result,*,actual_operation,evaluated_at,clock_healthy,previous_assessment=None):
        return self._assess(decision_bytes,native_result,actual_operation=actual_operation,evaluated_at=evaluated_at,
            clock_healthy=clock_healthy,previous_assessment=previous_assessment,issuance_selection=None)

    def prepare_issuance(self,payload_bytes,native_result,*,actual_operation,evaluated_at,clock_healthy,algorithm,kid,previous_assessment=None):
        """Validate unsigned installed-source input without making it consumable."""
        shape_only=unsigned_shape(payload_bytes,evaluated_at=evaluated_at,algorithms=self.signing_algorithms,algorithm=algorithm,kid=kid)
        return self._assess(shape_only,native_result,actual_operation=actual_operation,evaluated_at=evaluated_at,
            clock_healthy=clock_healthy,previous_assessment=previous_assessment,issuance_selection=(algorithm,kid))

    def _assess(self,decision_bytes,native_result,*,actual_operation,evaluated_at,clock_healthy,previous_assessment,issuance_selection):
        if not _time(evaluated_at) or clock_healthy is not True:
            raise ValidationError("software use requires healthy current trusted time")
        op_bytes=canonical_demand_operation_bytes(actual_operation);old=None
        if previous_assessment is not None:
            if (type(previous_assessment) is not SoftwareConsumptionAssessment or previous_assessment.verifier is not self
                    or previous_assessment.operation_bytes!=op_bytes or previous_assessment.checked_at>evaluated_at):
                raise ValidationError("retained software consumption belongs to another installed operation or clock")
            old=previous_assessment
        c=self.clearance_verifier.evaluate(native_result,actual_operation=actual_operation,evaluated_at=evaluated_at,
            clock_healthy=clock_healthy,previous_management=None if old is None else old.management_checkpoint)
        # A denial in another prerequisite must not erase retained software
        # history. The prior evidence is continuity-only until rechecked below;
        # it cannot make this denied result valid or authorize consumption.
        e=None if old is None else old.evidence
        sig=projection=None;level="silent_veto";ceilings=();expiry=None;conditions=None
        def result(reason,verified=False,conditional=False):
            r=object.__new__(SoftwareConsumptionAssessment)
            signed=issuance_selection is None
            permit_lost=(c.conditional_clear and e is not None and e.checked_at==evaluated_at
                and (_current_conditions_withhold(e,c.supervision)
                    or reason in ("SOFTWARE_RESTRICTED","SOFTWARE_REVISED_OPERATION_REQUIRED")))
            for k,v in dict(verifier=self,verified=verified and signed,issuance_prepared=verified and not signed,
                    reason=reason,conditional_consumption=conditional and signed,action_permitted=False,
                    hand_back_required=c.hand_back_required or permit_lost,
                    checked_at=evaluated_at,expires_at=expiry,operation_bytes=op_bytes,decision_bytes=decision_bytes if verified and signed else None,
                    observed_decision_bytes=decision_bytes if signed and type(decision_bytes) is bytes and len(decision_bytes)<=262144 else None,
                    clearance=c,management_checkpoint=c.management if c.management is not None else None if old is None else old.management_checkpoint,
                    native_checkpoint=native_result if native_result.verifier is self.clearance_verifier.native_verifier
                        and native_result.reason=="NATIVE_PREREQUISITES_VALID" else None if old is None else old.native_checkpoint,
                    evidence=e,signature=sig,restriction_projection=projection,supervision=level,ceilings=ceilings,
                    native_constraints_bytes=c.tightened_constraints_bytes if verified else None,commit_conditions_bytes=conditions).items():object.__setattr__(r,k,v)
            return r
        if not c.conditional_clear:return result(c.reason)
        state=_parse_jcs_object(c.authenticated_state_bytes)
        if c.lease.single_use_required or state["mutates_relation"]:return result("SOFTWARE_NATIVE_PREREQUISITES_UNSUPPORTED")
        e=self.evidence_verifier.evaluate(actual_operation=actual_operation,evaluated_at=evaluated_at,clock_healthy=clock_healthy,
            previous_assessment=None if old is None else old.evidence)
        if not e.valid:return result(e.reason)
        # A principal's intent is a historical mint-time prerequisite under the
        # native lease contract, not a second currently-live permission token.
        # Its complete signed original remains bound; current grant status and
        # expiration are independently established by the native graph.
        use=assess_software_decision(decision_bytes,native_result,e,native_verifier=self.clearance_verifier.native_verifier,
            signature_profile_bytes=self.signature_profile_bytes,issuance_selection=issuance_selection,
            evaluated_at=evaluated_at,clock_healthy=clock_healthy,
            contract_prerequisites=(("lease",state["lease"]),("intent",state["intent"])),consequence_class=state["consequence_class"],
            issued_after=(state["lease"]["issued_at"],),not_after=(c.lease.expires_at,))
        sig,projection,level,ceilings=use.signature,use.projection,use.supervision,use.ceilings
        if use.expires_at is not None:expiry=min(use.expires_at,c.expires_at)
        if use.conditions is not None:
            conditions=canonical_json(dict(use.conditions,expires_at=expiry,
                consumer_profile_digest=digest_jcs(self.profile_bytes,self.evidence_verifier.algorithm),
                clearance_state=_parse_jcs_object(c.authenticated_state_bytes),
                management_state=_parse_jcs_object(c.management.authenticated_state_bytes),
                authority_state=_parse_jcs_object(c.authority_separation.authenticated_state_bytes)))
        return result(use.reason,verified=use.verified,conditional=use.conditional)
