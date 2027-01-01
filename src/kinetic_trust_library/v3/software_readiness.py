"""Check a signed software decision where readiness is the only prerequisite a zone requires.

The software execution profile asks for the separately signed readiness decision
and lets others be omitted "only when installed policy requires none". Leases,
signed intent and the two audits belong to hand-back, which a zone may decline.
So a zone that declares hand-back cannot install this check: it needs
``InstalledSoftwareConsumptionVerifier``. An authority class that the installed
evidence profile maps to ``Relational`` needs its own single-use grant and is refused
here. This check sees only that label: whoever installs the profile has to map every
class that changes a relation to ``Relational``. No result permits an effect.
"""
from dataclasses import dataclass
from kinetic_trust_library.errors import ValidationError
from .clearance import _requested_operation
from .demand_operation import canonical_demand_operation_bytes
from .demand_supplier import _digest
from .native_evaluation import InstalledNativeEvaluationVerifier,NativeEvaluationResult
from .root_lifecycle import _time
from .software_decision_use import SoftwareDecisionUse,assess_software_decision,check_software_declarations,unsigned_shape
from .software_evidence import InstalledSoftwareEvidenceVerifier
from .trust_proof_json import _parse_jcs_object


@dataclass(frozen=True,slots=True,init=False)
class SoftwareReadinessAssessment:
    verifier: object
    verified: bool
    issuance_prepared: bool
    reason: str
    conditional_consumption: bool
    action_permitted: bool
    checked_at: int
    expires_at: int | None
    operation_bytes: bytes
    decision_bytes: bytes | None
    native_result: NativeEvaluationResult
    evidence: object
    signature: object
    restriction_projection: object
    supervision: str
    ceilings: tuple
    native_constraints_bytes: bytes | None
    commit_conditions_bytes: bytes | None

    def __init__(self,*args,**kwargs):raise TypeError("software readiness use requires the complete installed current graph")


@dataclass(frozen=True,slots=True)
class InstalledSoftwareReadinessVerifier:
    native_verifier: InstalledNativeEvaluationVerifier
    evidence_verifier: InstalledSoftwareEvidenceVerifier
    signature_profile_bytes: bytes
    profile_bytes: bytes

    def __post_init__(self):
        nv=self.native_verifier;ev=self.evidence_verifier
        if (type(nv) is not InstalledNativeEvaluationVerifier or type(ev) is not InstalledSoftwareEvidenceVerifier
                or type(self.signature_profile_bytes) is not bytes or type(self.profile_bytes) is not bytes):
            raise ValidationError("installed native evaluation/evidence/signing declarations required")
        if "hand_back" in _parse_jcs_object(nv.readiness_verifier.readiness_verifier.deployment_profile_bytes):
            raise ValidationError("a zone that declares hand-back requires the software check with lease, intent and both audits")
        check_software_declarations(_parse_jcs_object(self.profile_bytes),formula="native-readiness-software-consumption-v1",
            members=set(),prerequisites=(),native_verifier=nv,evidence_verifier=ev,signature_profile_bytes=self.signature_profile_bytes)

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
        if type(native_result) is not NativeEvaluationResult:raise ValidationError("software use requires an actual native evaluation")
        import rfc8785
        op_bytes=canonical_demand_operation_bytes(actual_operation);old=previous_assessment
        if old is not None and (type(old) is not SoftwareReadinessAssessment or old.verifier is not self
                or old.operation_bytes!=op_bytes or old.checked_at>evaluated_at):
            raise ValidationError("retained software use belongs to another installed operation or clock")
        # A denial in another prerequisite must not erase the retained history of holds.
        # Until it is rechecked below, earlier evidence only carries that history on.
        e=None if old is None else old.evidence
        signed=issuance_selection is None
        def result(use):
            r=object.__new__(SoftwareReadinessAssessment)
            conditions=None if use.conditions is None else rfc8785.dumps(dict(use.conditions,
                consumer_profile_digest=_digest(_parse_jcs_object(self.profile_bytes),self.evidence_verifier.algorithm)))
            for k,v in dict(verifier=self,verified=use.verified and signed,issuance_prepared=use.verified and not signed,reason=use.reason,
                    conditional_consumption=use.conditional,action_permitted=False,checked_at=evaluated_at,expires_at=use.expires_at,
                    operation_bytes=op_bytes,decision_bytes=decision_bytes if use.verified and signed else None,native_result=native_result,
                    evidence=e,signature=use.signature,restriction_projection=use.projection,supervision=use.supervision,ceilings=use.ceilings,
                    native_constraints_bytes=native_result.tightened_constraints_bytes if use.verified else None,
                    commit_conditions_bytes=conditions).items():object.__setattr__(r,k,v)
            return r
        if (native_result.verifier is not self.native_verifier or native_result.checked_at!=evaluated_at
                or native_result.reason!="NATIVE_PREREQUISITES_VALID" or _requested_operation(native_result)!=op_bytes):
            return result(SoftwareDecisionUse("SOFTWARE_NATIVE_NOT_CLEAR"))
        e=self.evidence_verifier.evaluate(actual_operation=actual_operation,evaluated_at=evaluated_at,clock_healthy=clock_healthy,
            previous_assessment=e)
        if not e.valid:return result(SoftwareDecisionUse(e.reason))
        authority_class=_parse_jcs_object(e.request_binding_bytes)["authority_class"]
        if _parse_jcs_object(e.profile_bytes)["authority_classes"][authority_class]=="Relational":
            return result(SoftwareDecisionUse("SOFTWARE_NATIVE_PREREQUISITES_UNSUPPORTED"))
        return result(assess_software_decision(decision_bytes,native_result,e,native_verifier=self.native_verifier,
            signature_profile_bytes=self.signature_profile_bytes,issuance_selection=issuance_selection,
            evaluated_at=evaluated_at,clock_healthy=clock_healthy))
