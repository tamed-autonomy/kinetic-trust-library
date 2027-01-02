"""Compose native request, geometry and current readiness prerequisites.

A valid result is an immutable conditional evaluation, never execution
permission. Products still establish remaining ordinary authorization and fence
all current source state with protected effects. No legacy format is selected.
"""
from dataclasses import dataclass, replace
from typing import Callable, Protocol
from decimal import Decimal
from kinetic_trust_library.errors import ValidationError
from .canonical_json import canonical_json
from .request_association import InstalledRequestAssociationVerifier,RequestAssociationResult
from .readiness_decision import InstalledReadinessDecisionVerifier,ReadinessDecisionResult
from .geometry_verifier import InstalledGeometryVerifier
from .trust_proof_json import _parse_jcs_object, digest_jcs
from kinetic_trust_library._jws_encoding import _decode_segment
from .root_lifecycle import _time
from .adjudication import InstalledAdjudicationVerifier, AdjudicationAssessment
from .boundary import InstalledBoundaryVerifier, BoundaryAssessment
from .installed_repair import InstalledRepairVerifier,RepairAssessment
from .installed_ambient_repair import InstalledAmbientRepairVerifier,AmbientRepairAssessment
from .federation import InstalledFederationVerifier,FederationAssessment,FEDERATION_CEILING_PREFIX
from fractions import Fraction
from .risk import _FACTORS
from .normative_demand import InstalledNormativeDemandVerifier,NormativeDemandAssessment
from .demand_supplier import _digest
from .native_capabilities import validate_native_capabilities,ORDINARY_NATIVE_EXECUTION_PROFILE

from .core_projection import NativeCoreProjection
from .installed_standing import NativeStandingAssessment
from .installed_soul import NativeSoulAssessment
from .soul import SoulGateState
from .demand_operation import canonical_demand_operation_bytes, digest_demand_operation
from .human_eligibility import InstalledHumanEligibilityVerifier, HumanEligibilityResult
from .hibernation import AuthenticatedHibernationState, HibernationState, advance_hibernation
from .trust_velocity import AuthenticatedTrustMeasurement, calculate_trust_velocity
from .zone_mass import InstalledZoneMassCeiling, ZONE_MASS_CEILING
from .trust_tier import software_trust_tier, tier_allows_action
from .wire_precision import project_wire_trust, wire_bound, wire_number
from .native_envelope import declared_supervision_floor
from .supervision_evidence import InstalledSupervisionVerifier, SupervisionAssessment, SUPERVISION_KINDS, check_presented
from ._source_outage import consult
from .passed import one_decision
from .execution_observation import _name

_LEVELS=("stable","metacognitive","assisted","regulated","silent_veto")
_SOUL_STOPS=("SOVEREIGNTY_CONSTRAINT","SOVEREIGNTY_UNDETERMINED")


class SoftwareEvaluationSource(Protocol):
    """Resolve installed Core assessments and the trusted class of this operation.

    The evaluator asks once, before every other substantive gate. Query Soul even
    when other evidence is missing: ``project_classified_native_core`` returns a
    Soul stop without needing standing, demand or environment evidence.
    """

    def assess(self, operation_bytes: bytes, *, evaluated_at: int) -> tuple[NativeCoreProjection, str]:
        ...


@dataclass(frozen=True, slots=True, init=False)
class NativeEvaluationResult:
    verifier: object
    reason: str
    checked_at: int
    supervision: str
    tightened_constraints_bytes: bytes | None
    canonical_geometry_bytes: bytes | None
    association: RequestAssociationResult
    readiness: ReadinessDecisionResult | None
    expires_at: int | None
    adjudication: AdjudicationAssessment | None
    adjudications: tuple[AdjudicationAssessment, ...]
    boundary: BoundaryAssessment | None
    repair: RepairAssessment | None
    ambient: AmbientRepairAssessment | None
    federation: FederationAssessment | None
    normative_demand: NormativeDemandAssessment | None
    human: HumanEligibilityResult | None
    readiness_input_digests: tuple[str,str] | None
    # The software reading at checked_at, which may be newer than the geometry. Its
    # capacity is an estimate, not a measurement, when it says ``capacityKnown: false``.
    live_reading_bytes: bytes | None
    # Who answered a live Soul veto. Empty when no veto named its authority.
    soul_authorities: tuple[str, ...]
    # The state after this reading, for the product to store. None when nothing was read.
    hibernation: HibernationState | None
    # Who agreed to a middle level. None at stable, or when nobody could be asked.
    supervision_evidence: SupervisionAssessment | None

    def __init__(self,*args,**kwargs):
        raise TypeError("native evaluation results are derived by an installed verifier")

    @property
    def trust_velocity(self) -> Decimal | None:
        """Return the agent's dE/dt, which KTP-CORE 8.3 puts in a refusal.

        It runs from the signed score to the live one when both exist at
        different times. Otherwise it is what the proof says. None means that
        nobody measured it, or that the acting party is a person.
        """
        proof = self.association.proof_verification
        if proof is None or proof.stage != 8:
            return None
        claims = _parse_jcs_object(proof.authenticated_payload_bytes)
        signed = claims["ktp"]
        if signed.get("subject_kind") != "software_agent":
            return None
        live = {} if self.live_reading_bytes is None else _parse_jcs_object(self.live_reading_bytes)
        if (signed["e_trust"] is not None and live.get("capacity", {}).get("capacityKnown") is True
                and self.checked_at > claims["iat"]):
            deployment = self.verifier.readiness_verifier.readiness_verifier.deployment_profile_bytes
            previous = AuthenticatedTrustMeasurement(
                claims["sub"], signed["zone"], digest_jcs(deployment,self.verifier.association_verifier.algorithm),
                Decimal(str(signed["e_trust"])), claims["iat"])
            return calculate_trust_velocity(previous, replace(
                previous, effective_trust=Decimal(str(live["capacity"]["E"])), measured_at=self.checked_at))
        return None if signed.get("de_dt") is None else Decimal(str(signed["de_dt"]))

    @property
    def settings_missing(self) -> tuple[str, ...]:
        """Name the settings that the RFC requires of every zone and that are absent.

        Without its Mass Ceiling a zone cannot show that E_base respects it, and
        no software may act as Admin.
        """
        return () if self.verifier.zone_mass is not None else ("zone_mass_ceiling",)

    @property
    def checks_not_installed(self) -> tuple[str, ...]:
        """Name the checks this deployment left out, whatever the result.

        Leaving out ``repair``, ``ambient``, ``proof_revocation`` or
        ``hibernation`` refuses every action. Leaving out ``supervision`` refuses
        every action at a middle level. Each other check is needed only by a
        deployment that declares or claims it. An absent check says nothing about
        whether it would pass.
        """
        policy = self.verifier
        installed = dict(
            adjudication=policy.adjudication_verifier or policy.adjudication_verifiers,
            ambient=policy.ambient_verifier, boundary=policy.boundary_verifier,
            federation=policy.federation_verifier, hibernation=policy.hibernation_source, human_eligibility=policy.human_verifier,
            normative_demand=policy.normative_demand_verifier,
            proof_revocation=policy.association_verifier.proof_verifier.revocation_source,
            readiness_threshold=policy.readiness_verifier.threshold_policy, repair=policy.repair_verifier,
            supervision=policy.supervision_verifier)
        return tuple(name for name, value in installed.items() if not value)


@dataclass(frozen=True, slots=True)
class InstalledNativeEvaluationVerifier:
    association_verifier: InstalledRequestAssociationVerifier
    readiness_verifier: InstalledReadinessDecisionVerifier
    local_geometry_verifier: InstalledGeometryVerifier | None = None
    local_evaluated_at: int | None = None
    local_profile_expires_at: int | None = None
    adjudication_verifier: InstalledAdjudicationVerifier | None = None
    adjudication_verifiers: tuple[InstalledAdjudicationVerifier, ...] = ()
    boundary_verifier: InstalledBoundaryVerifier | None = None
    repair_verifier: InstalledRepairVerifier | None = None
    ambient_verifier: InstalledAmbientRepairVerifier | None = None
    federation_verifier: InstalledFederationVerifier | None = None
    normative_demand_verifier: InstalledNormativeDemandVerifier | None = None
    normative_classifier_profile_bytes: bytes | None = None
    execution_profile: str = ORDINARY_NATIVE_EXECUTION_PROFILE
    software_source: SoftwareEvaluationSource | None = None
    # A person's request needs this policy. Without it the request is refused.
    human_verifier: InstalledHumanEligibilityVerifier | None = None
    # Exact authenticated requesters, other than the acting agent, that are software.
    software_requesters: tuple[str, ...] = ()
    # Called with actor, zone and evaluated_at. Without it no software may act.
    hibernation_source: Callable[..., AuthenticatedHibernationState | None] | None = None
    # KTP-ENFORCE requires one of every zone. ``settings_missing`` reports its absence.
    zone_mass: InstalledZoneMassCeiling | None = None
    # Checks that a middle level was satisfied. Without it such an action is refused.
    supervision_verifier: InstalledSupervisionVerifier | None = None

    def __post_init__(self):
        if (type(self.association_verifier) is not InstalledRequestAssociationVerifier
                or type(self.readiness_verifier) is not InstalledReadinessDecisionVerifier
                or self.association_verifier.proof_verifier is not self.readiness_verifier.proof_verifier):
            raise ValidationError("native evaluation requires one installed ordinary proof policy")
        if self.association_verifier.proof_verifier.fixture_software_default:
            raise ValidationError("native evaluation cannot select fixture semantics")
        if not self.association_verifier.crosses_trust_boundary:
            if (type(self.local_geometry_verifier) is not InstalledGeometryVerifier
                    or self.local_geometry_verifier.proof_verifier is not self.association_verifier.proof_verifier
                    or not _time(self.local_evaluated_at) or not _time(self.local_profile_expires_at)
                    or self.local_evaluated_at>=self.local_profile_expires_at):
                raise ValidationError("local native geometry requires an installed verifier, evaluation time and profile expiry")
        elif any(v is not None for v in (self.local_geometry_verifier,self.local_evaluated_at,self.local_profile_expires_at)):
            raise ValidationError("protected carriage cannot select a local unsigned geometry alternative")

        if (type(self.adjudication_verifiers) is not tuple or len(self.adjudication_verifiers)>256
                or self.adjudication_verifier is not None and self.adjudication_verifiers):
            raise ValidationError("select one explicit adjudication policy form")
        policies=self.adjudication_verifiers if self.adjudication_verifier is None else (self.adjudication_verifier,)
        ids=[]
        for policy in policies:
            if (type(policy) is not InstalledAdjudicationVerifier
                    or policy.deployment_profile_bytes != self.readiness_verifier.readiness_verifier.deployment_profile_bytes
                    or _parse_jcs_object(policy.profile_bytes)["zone_id"] != self.readiness_verifier.readiness_verifier.receiving_zone):
                raise ValidationError("adjudication policy differs from native deployment/receiving zone")
            ids.append(_parse_jcs_object(policy.profile_bytes)["gate_id"])
        if len(set(ids))!=len(ids):raise ValidationError("duplicate declared adjudication gate")
        deployment=self.readiness_verifier.readiness_verifier.deployment_profile_bytes
        from .deployment_declaration import validate_deployment_declaration
        validate_native_capabilities(_parse_jcs_object(deployment),execution_profile=self.execution_profile)
        validate_deployment_declaration(deployment)
        normative=self.normative_demand_verifier
        if (normative is not None)!=(self.normative_classifier_profile_bytes is not None):
            raise ValidationError("native normative demand requires its selected classifier profile")
        if normative is not None:
            if (type(normative) is not InstalledNormativeDemandVerifier or normative.deployment_profile_bytes!=deployment
                    or normative.algorithm!=self.association_verifier.algorithm
                    or _parse_jcs_object(normative.profile_bytes)["zone"]!=self.readiness_verifier.readiness_verifier.receiving_zone
                    or type(self.normative_classifier_profile_bytes) is not bytes):
                raise ValidationError("native normative policy differs from installed deployment/zone")
            classifier=_parse_jcs_object(self.normative_classifier_profile_bytes)
            if classifier.get("normative_input_profile_digest")!=digest_jcs(normative.profile_bytes,normative.algorithm):
                raise ValidationError("native normative classifier profile differs from installed policy")
        if "boundary" in _parse_jcs_object(deployment):
            if (type(self.boundary_verifier) is not InstalledBoundaryVerifier
                    or self.boundary_verifier.deployment_profile_bytes!=deployment):
                raise ValidationError("declared boundary requires the same installed deployment policy")
            proof_context=_parse_jcs_object(self.association_verifier.proof_verifier.expected_context_bytes)
            if proof_context["ring_depth"]>0 and self.boundary_verifier.enclosing_deployment_profile_bytes is None:
                raise ValidationError("nested receiving boundary requires enclosing resources")
        elif self.boundary_verifier is not None:raise ValidationError("boundary policy requires a declared boundary")
        # KTP-ZONES 3.7: a ring at depth 1 or more declares its enclosure, and the
        # domain takes part in every evaluation. A top-level ring has none.
        depth=_parse_jcs_object(self.association_verifier.proof_verifier.expected_context_bytes)["ring_depth"]
        if ("enclosure" in _parse_jcs_object(deployment))!=(depth>0):
            raise ValidationError("a nested proof policy and a declared enclosure require each other")
        if self.repair_verifier is not None and (type(self.repair_verifier) is not InstalledRepairVerifier
                or self.repair_verifier.deployment_profile_bytes!=deployment):
            raise ValidationError("repair policy differs from native deployment")
        if self.ambient_verifier is not None and (type(self.ambient_verifier) is not InstalledAmbientRepairVerifier
                or self.ambient_verifier.deployment_profile_bytes!=deployment or self.ambient_verifier.algorithm!=self.association_verifier.algorithm
                or _parse_jcs_object(self.ambient_verifier.profile_bytes)["zone_id"]!=self.readiness_verifier.readiness_verifier.receiving_zone):
            raise ValidationError("ambient policy differs from native deployment/receiving zone")
        if self.federation_verifier is not None and (type(self.federation_verifier) is not InstalledFederationVerifier
                or self.federation_verifier.deployment_profile_bytes!=deployment or self.federation_verifier.algorithm!=self.association_verifier.algorithm
                or _parse_jcs_object(self.federation_verifier.profile_bytes)["receiving_zone"]!=self.readiness_verifier.readiness_verifier.receiving_zone
                or _parse_jcs_object(self.federation_verifier.profile_bytes).get("standing_binding")!="admission-digest-ceiling-v1"):
            raise ValidationError("federation policy differs from native deployment/receiving zone or admission binding")
        if (type(self.software_requesters) is not tuple or len(set(self.software_requesters))!=len(self.software_requesters)
                or any(type(name) is not str or not name or name.lower().startswith("person:") for name in self.software_requesters)):
            raise ValidationError("software requesters must be distinct identities and never a person")
        if self.hibernation_source is not None and not callable(self.hibernation_source):
            raise ValidationError("hibernation requires an installed source")
        if self.zone_mass is not None:
            zone=self.readiness_verifier.readiness_verifier.receiving_zone
            if type(self.zone_mass) is not InstalledZoneMassCeiling or self.zone_mass.zone_id!=zone:
                raise ValidationError("the zone's Mass Ceiling must be installed for the receiving zone")
            # A proof measured in another zone declares that zone's ceiling instead.
            context=_parse_jcs_object(self.association_verifier.proof_verifier.expected_context_bytes)
            required=context["required_ceilings"].get(ZONE_MASS_CEILING)
            if (context["zone"]==zone and context["subject_kind"]=="software_agent"
                    and (required is None or Decimal(str(required))!=self.zone_mass.ceiling)):
                raise ValidationError("the proof policy must require the zone's Mass Ceiling")
        human=self.human_verifier
        if human is not None and (type(human) is not InstalledHumanEligibilityVerifier
                or human.deployment_profile_bytes!=deployment
                or human.receiving_zone!=self.readiness_verifier.readiness_verifier.receiving_zone
                or human.conformance_level!=self.readiness_verifier.readiness_verifier.conformance_level):
            raise ValidationError("human eligibility policy differs from native deployment/receiving zone/level")
        supervision=self.supervision_verifier
        if supervision is not None and (type(supervision) is not InstalledSupervisionVerifier
                or supervision.deployment_profile_bytes!=deployment or supervision.algorithm!=self.association_verifier.algorithm
                or _parse_jcs_object(supervision.profile_bytes)["zone_id"]!=self.readiness_verifier.readiness_verifier.receiving_zone
                or supervision.human_verifier is not None
                and supervision.human_verifier.conformance_level!=self.readiness_verifier.readiness_verifier.conformance_level):
            raise ValidationError("supervision policy differs from native deployment/receiving zone/level")

    def verify(self, request_bytes: bytes, association_bytes: bytes, compact_proof: str, *,
               decision_bytes: bytes, attestation_bytes: bytes, invocation_evidence: bytes,
               now: int, clock_healthy: bool, geometry_body_bytes: bytes | None = None,
               adjudication_token: bytes | None = None,
               adjudication_tokens: tuple[tuple[str,bytes], ...] = (),
               human_claims_bytes: bytes | None = None,
               supervision_statements: tuple[tuple[str,bytes], ...] = (),
               supervision_human_claims: tuple[tuple[str,bytes], ...] = (),
               minimum_supervision: str = "stable") -> NativeEvaluationResult:
        """Evaluate one request. ``minimum_supervision`` can raise the level, never lower it."""
        return self._evaluate(request_bytes,association_bytes,compact_proof,decision_bytes=decision_bytes,
            attestation_bytes=attestation_bytes,invocation_evidence=invocation_evidence,now=now,clock_healthy=clock_healthy,
            geometry_body_bytes=geometry_body_bytes,adjudication_token=adjudication_token,adjudication_tokens=adjudication_tokens,
            human_claims_bytes=human_claims_bytes,existing_association=None,supervision_statements=supervision_statements,
            supervision_human_claims=supervision_human_claims,minimum_supervision=minimum_supervision)

    def revalidate_existing(self,previous,*,reservation_verifier,invocation_evidence,now,clock_healthy,
            decision_bytes=None,attestation_bytes=None,adjudication_token=None,adjudication_tokens=(),human_claims_bytes=None,
            supervision_statements=None,supervision_human_claims=None,minimum_supervision="stable"):
        """Recheck current gates for the original reserved invocation only.

        No ordinary acceptance/reserve, new grant, request ID or effect occurs.
        Supporting original deadlines remain binding. The supervision level never
        falls below the earlier one, and its statements are checked again.
        """
        from .existing_association import InstalledExistingAssociationVerifier
        if (type(previous) is not NativeEvaluationResult or previous.verifier is not self
                or previous.reason!="NATIVE_PREREQUISITES_VALID" or not _time(now) or previous.checked_at>now
                or type(reservation_verifier) is not InstalledExistingAssociationVerifier
                or reservation_verifier.association_verifier is not self.association_verifier):
            raise ValidationError("native current use requires the original installed evaluation and reservation policy")
        evidence=previous.supervision_evidence
        if supervision_statements is None:supervision_statements=() if evidence is None else evidence.presented_statements
        if supervision_human_claims is None:supervision_human_claims=() if evidence is None else evidence.presented_human_claims
        association=reservation_verifier.verify(previous.association,invocation_evidence=invocation_evidence,now=now,clock_healthy=clock_healthy)
        return self._evaluate(previous.association.canonical_request_bytes,previous.association.canonical_association_bytes,
            previous.association.compact_proof,decision_bytes=previous.readiness.decision_bytes if decision_bytes is None else decision_bytes,
            attestation_bytes=previous.readiness.readiness.attestation_bytes if attestation_bytes is None else attestation_bytes,
            invocation_evidence=invocation_evidence,now=now,clock_healthy=clock_healthy,
            geometry_body_bytes=None if self.association_verifier.crosses_trust_boundary else previous.canonical_geometry_bytes,
            adjudication_token=adjudication_token,adjudication_tokens=adjudication_tokens,
            human_claims_bytes=previous.human.claims_bytes if human_claims_bytes is None and previous.human is not None else human_claims_bytes,
            existing_association=association,supervision_statements=supervision_statements,
            supervision_human_claims=supervision_human_claims,minimum_supervision=_stricter(previous.supervision,minimum_supervision))

    @one_decision()
    def _evaluate(self,request_bytes,association_bytes,compact_proof,*,decision_bytes,attestation_bytes,invocation_evidence,
            now,clock_healthy,geometry_body_bytes,adjudication_token,adjudication_tokens,human_claims_bytes,existing_association,
            supervision_statements,supervision_human_claims,minimum_supervision):
        if not _time(now):raise ValidationError("native evaluation requires trusted current time")
        if (type(adjudication_tokens) is not tuple or len(adjudication_tokens)>256
                or any(type(item) is not tuple or len(item)!=2 or type(item[0]) is not str
                       or type(item[1]) is not bytes for item in adjudication_tokens)):
            raise ValidationError("adjudication candidates require immutable gate/token pairs")
        _stricter("stable",minimum_supervision)
        check_presented(supervision_statements,"supervision statements")
        check_presented(supervision_human_claims,"human supervision claims")
        candidates=dict(adjudication_tokens)
        declared={_parse_jcs_object(policy.profile_bytes)["gate_id"] for policy in self.adjudication_verifiers}
        if (len(candidates)!=len(adjudication_tokens) or not candidates.keys()<=declared
                or adjudication_token is not None and self.adjudication_verifier is None
                or adjudication_tokens and self.adjudication_verifier is not None):
            raise ValidationError("adjudication candidates differ from declared gates")
        association=existing_association if existing_association is not None else self.association_verifier.verify(
            request_bytes,association_bytes,compact_proof,invocation_evidence=invocation_evidence,now=now,clock_healthy=clock_healthy)
        raw=constraints=None
        readiness=None
        adjudication=None
        adjudications=()
        boundary=None
        repair=None
        ambient=None
        federation=None
        normative_demand=None
        human=None
        live_reading=None
        soul_authorities=()
        hibernation=None
        supervised=None
        def result(reason,supervision="silent_veto",expiry=None):
            readiness_input_digests=None
            if readiness is not None:
                import hashlib
                algorithm=self.association_verifier.algorithm
                readiness_input_digests=tuple(algorithm+":"+hashlib.new(algorithm,b).hexdigest()
                    for b in (decision_bytes,attestation_bytes))
            value=object.__new__(NativeEvaluationResult)
            for name,member in (("verifier",self),("reason",reason),("checked_at",now),("supervision",supervision),
                ("tightened_constraints_bytes",constraints),("canonical_geometry_bytes",raw),
                ("association",association),("readiness",readiness),("expires_at",expiry),("adjudication",adjudication),
                ("adjudications",adjudications),("boundary",boundary),("repair",repair),("ambient",ambient),("federation",federation),
                ("normative_demand",normative_demand),("human",human),("readiness_input_digests",readiness_input_digests),
                ("live_reading_bytes",live_reading),("soul_authorities",soul_authorities),("hibernation",hibernation),
                ("supervision_evidence",supervised)):
                object.__setattr__(value,name,member)
            return value
        if association.reason!=("RB_BOUND" if existing_association is None else "RB_CURRENT"):return result(association.reason)
        # Trust Proof section 4: missing current revocation state MUST prevent use.
        if self.association_verifier.proof_verifier.revocation_source is None:return result("PROOF_REVOCATION_REQUIRED")
        actual=_parse_jcs_object(association.canonical_request_bytes)
        # KTP-CORE 6.7: Soul is the first substantive gate once the request is bound.
        # Only an established stop returns here. A reading that could not be used
        # may have failed because of a gate below, which must name its own reason.
        software=software_failure=None
        if _parse_jcs_object(association.proof_verification.authenticated_payload_bytes)["ktp"].get("subject_kind")=="software_agent":
            software,software_failure=self._read_software(actual,now)
            if software_failure in _SOUL_STOPS:
                soul_authorities=_vetoing_authorities(software)
                hibernation,_=self._read_hibernation(actual,now,None,soul_clear=False)
                return result(software_failure)
        # The score is known from here on. A refusal further down must not hide a low one,
        # or an agent could stay awake by asking for something that is refused anyway.
        measured=stored=None
        if software is not None and software_failure is None:
            measured=self._measure(software,actual,now)
            if measured is not None:
                written=measured[1]
                stored=self._read_hibernation(actual,now,written.effective_trust if written.measured else None,soul_clear=True)
                if stored[0]==HibernationState(True,None,now):hibernation=stored[0]
        if self.boundary_verifier is not None:
            operation={name:value for name,value in actual.items() if name not in ("version","demand","classification_profile")}
            boundary=consult("boundary",self.boundary_verifier.evaluate,actual_operation=operation,evaluated_at=now,clock_healthy=clock_healthy)
            if boundary is None:return result("BOUNDARY_UNAVAILABLE")
            if boundary.zone_id!=self.readiness_verifier.readiness_verifier.receiving_zone:return result("BOUNDARY_ZONE")
            ingress=association.proof_verification.ingress_verification
            if ingress is not None:
                topology=_parse_jcs_object(ingress.authenticated_state_bytes)["topology"]
                rings=topology["rings"]
                parent=None if len(rings)==1 else rings[-2]["zone_id"]
                if (boundary.topology_epoch!=topology["epoch"] or boundary.zone_id!=rings[-1]["zone_id"]
                        or boundary.enclosure_zone!=parent):return result("BOUNDARY_TOPOLOGY")
            elif _parse_jcs_object(self.association_verifier.proof_verifier.expected_context_bytes)["ring_depth"]>0:
                return result("BOUNDARY_TOPOLOGY")
            if not boundary.allowed:return result(boundary.reason)
        # KTP-ENFORCE, Enforcement Flow: no human policy, no human request.
        executor=_parse_jcs_object(association.proof_verification.authenticated_payload_bytes)["ktp"].get("subject_kind")
        if executor!="software_agent" or not self._software_requested(actual):
            if self.human_verifier is None:return result("HUMAN_POLICY_REQUIRED")
            if type(human_claims_bytes) is not bytes:return result("HUMAN_CLAIMS_REQUIRED")
            operation={name:value for name,value in actual.items() if name not in ("version","demand","classification_profile")}
            human=consult("human eligibility",self.human_verifier.evaluate,human_claims_bytes,actual_operation=operation,
                evaluated_at=now,clock_healthy=clock_healthy)
            if human is None:return result("HUMAN_UNAVAILABLE")
            if human.reason!="HUMAN_ELIGIBLE":return result(human.reason)
            # Direct human execution needs its own reviewed adapter.
            if executor!="software_agent" or _parse_jcs_object(human.decision_body_bytes)["actor_type"]!="agent":
                return result("HUMAN_EXECUTOR_ADAPTER_REQUIRED")
        # KTP-REPAIR (Standing) bars an actor with an unreconciled breach. Without both
        # policies nobody asked, and KTP-CORE 6.8 keeps an unanswered input from permitting.
        if self.repair_verifier is None or self.ambient_verifier is None:return result("REPAIR_POLICY_REQUIRED")
        operation={name:value for name,value in actual.items() if name not in ("version","demand","classification_profile")}
        repair=consult("repair",self.repair_verifier.evaluate,actual_operation=operation,evaluated_at=now,clock_healthy=clock_healthy)
        if repair is None:return result("REPAIR_UNAVAILABLE")
        if repair.zone_id!=self.readiness_verifier.readiness_verifier.receiving_zone:return result("REPAIR_ZONE")
        if not repair.reentry_eligible:return result(repair.reason)
        current_claims=_parse_jcs_object(association.proof_verification.authenticated_payload_bytes)
        if repair.standing_ceiling is not None and Decimal(str(current_claims["ktp"]["e_base"]))>repair.standing_ceiling:
            return result("REPAIR_STANDING")
        if repair.standing_ceiling is not None:
            declared=[item for item in current_claims["ktp"]["applicable_ceilings"] if item["ceiling"]=="repair_reentry"]
            if len(declared)!=1 or Decimal(str(declared[0]["value"]))>repair.standing_ceiling:
                return result("REPAIR_CEILING")
        current_claims=_parse_jcs_object(association.proof_verification.authenticated_payload_bytes)
        admission_markers=[item for item in current_claims["ktp"]["applicable_ceilings"] if item["ceiling"].startswith(FEDERATION_CEILING_PREFIX)]
        if self.federation_verifier is None:
            if admission_markers:return result("FEDERATION_POLICY_REQUIRED")
        else:
            if len(admission_markers)!=1:return result("FEDERATION_BINDING")
            operation={name:value for name,value in actual.items() if name not in ("version","demand","classification_profile")}
            federation=consult("federation",self.federation_verifier.evaluate,actual_operation=operation,evaluated_at=now,clock_healthy=clock_healthy)
            if federation is None:return result("FEDERATION_UNAVAILABLE")
            if not federation.admitted:return result(federation.reason)
            if admission_markers[0]["ceiling"]!=federation.standing_ceiling_name:return result("FEDERATION_BINDING")
            if current_claims["iat"]<federation.ingress_at:return result("FEDERATION_ADMISSION")
            try:
                bound=Fraction(str(admission_markers[0]["value"]))
                if (bound>federation.exportable_base*federation.factor.applied_factor
                        or Fraction(str(current_claims["ktp"]["e_base"]))>bound):return result("FEDERATION_STANDING")
            except (ValueError,TypeError,ZeroDivisionError):return result("FEDERATION_STANDING")
        operation={name:value for name,value in actual.items() if name not in ("version","demand","classification_profile")}
        ambient=consult("ambient",self.ambient_verifier.evaluate,actual_operation=operation,evaluated_at=now,clock_healthy=clock_healthy)
        if ambient is None:return result("AMBIENT_UNAVAILABLE")
        if boundary is not None and (ambient.zone_id!=boundary.zone_id or ambient.parent_zone!=boundary.enclosure_zone
                or ambient.topology_epoch!=boundary.topology_epoch):return result("AMBIENT_TOPOLOGY")
        ingress=association.proof_verification.ingress_verification
        if ingress is not None:
            topology=_parse_jcs_object(ingress.authenticated_state_bytes)["topology"];rings=topology["rings"]
            if (ambient.topology_epoch!=topology["epoch"] or ambient.zone_id!=rings[-1]["zone_id"]
                    or ambient.parent_zone!=(None if len(rings)==1 else rings[-2]["zone_id"])):return result("AMBIENT_TOPOLOGY")
        elif ambient.parent_zone is not None or _parse_jcs_object(self.association_verifier.proof_verifier.expected_context_bytes)["ring_depth"]>0:
            return result("AMBIENT_TOPOLOGY")
        if ambient.criticality_valid is False:return result("AMBIENT_PROFILE_INVALID")
        if ambient.consequential_hosting_forbidden:return result("AMBIENT_HOSTING_FORBIDDEN")
        if ambient.pressure_floor is None:return result("AMBIENT_INPUT_UNAVAILABLE")
        current_claims=_parse_jcs_object(association.proof_verification.authenticated_payload_bytes)["ktp"]
        deployment=_parse_jcs_object(self.ambient_verifier.deployment_profile_bytes)
        try:
            stresses={name:Fraction(str(current_claims["context"][name])) for name in _FACTORS}
            local_r=sum((stresses[name]*Fraction(str(deployment["risk_factors"][name]["weight"])) for name in _FACTORS),Fraction(0))
            if (any(not 0<=value<=1 for value in stresses.values()) or stresses["adversarial_pressure"]<Fraction(ambient.pressure_floor)
                    or Fraction(str(current_claims["r"]))<local_r
                    or Fraction(str(current_claims["e_trust"]))>Fraction(str(current_claims["e_base"]))*(1-local_r)):
                return result("AMBIENT_PRESSURE")
        except (ValueError,KeyError,TypeError,ZeroDivisionError):return result("AMBIENT_PRESSURE")
        if self.association_verifier.crosses_trust_boundary:
            binding=association.carrier_binding
            if binding is None or binding.verified_at!=now or geometry_body_bytes is not None:
                return result("DG_BINDING")
            raw=binding.canonical_geometry_bytes
            carrier=_parse_jcs_object(_decode_segment(binding.compact_carrier.split(".")[1],name="verified geometry payload"))
            expiry=carrier["expires_at"]
        else:
            if not self.local_evaluated_at<=now<self.local_profile_expires_at:
                return result("DG_CONTEXT")
            if type(geometry_body_bytes) is not bytes:return result("DG_BINDING")
            verified=self.local_geometry_verifier.verify(geometry_body_bytes,evaluated_at=self.local_evaluated_at)
            if verified.reason!="DG_VALID":return result(verified.reason)
            raw=verified.canonical_body_bytes
            expiry=self.local_profile_expires_at
        body=_parse_jcs_object(raw)
        normative_entries=[item for item in body["inputs"] if item["name"]=="normative_demand" and item["layer"]=="term"]
        if self.normative_demand_verifier is None:
            if normative_entries:return result("NORMATIVE_DEMAND_POLICY_REQUIRED")
        else:
            classifier=_parse_jcs_object(self.normative_classifier_profile_bytes)
            expected_classifier=dict(id=classifier.get("id"),digest=_digest(classifier,self.association_verifier.algorithm))
            if actual["classification_profile"]!=expected_classifier:return result("NORMATIVE_DEMAND_CLASSIFIER")
            operation={name:value for name,value in actual.items() if name not in ("version","demand","classification_profile")}
            normative_demand=consult("normative demand",self.normative_demand_verifier.evaluate,actual_operation=operation,
                baseline_demand=actual["demand"]["value"],evaluated_at=now,clock_healthy=clock_healthy)
            if normative_demand is None:return result("NORMATIVE_DEMAND_UNAVAILABLE")
            if normative_demand.demand>Decimal(str(actual["demand"]["value"])):return result("NORMATIVE_DEMAND_INCREASED")
            if boundary is not None and (normative_demand.zone!=boundary.zone_id or normative_demand.topology_epoch!=boundary.topology_epoch):
                return result("NORMATIVE_DEMAND_TOPOLOGY")
            ingress=association.proof_verification.ingress_verification
            if ingress is not None:
                topology=_parse_jcs_object(ingress.authenticated_state_bytes)["topology"]
                if normative_demand.topology_epoch!=topology["epoch"] or normative_demand.zone!=topology["rings"][-1]["zone_id"]:
                    return result("NORMATIVE_DEMAND_TOPOLOGY")
            if (len(normative_entries)!=1 or normative_entries[0].get("state")!="modeled" or normative_entries[0].get("value")!=normative_demand.geometry_value()
                    or not {normative_demand.profile_digest,normative_demand.frame_digest}<=set(normative_entries[0]["evidence_digests"])):
                return result("NORMATIVE_DEMAND_BINDING")
            expiry=min(expiry,normative_demand.expires_at)
        if federation is not None:
            entries=[item for item in body["inputs"] if item["name"]=="federation" and item["layer"]=="term"]
            if (len(entries)!=1 or entries[0].get("value")!=federation.geometry_value()
                    or not {federation.profile_digest,federation.frame_digest}<=set(entries[0]["evidence_digests"])):
                return result("FEDERATION_BINDING")
        # A geometry that already stops ends before its later inputs. Let it name its own stop.
        if body["result"]["supervision"]!="silent_veto":
            entries=[item for item in body["inputs"] if item["name"]=="ambient_repair" and item["layer"]=="term"]
            if (len(entries)!=1 or entries[0].get("value")!=ambient.geometry_value()
                    or not {ambient.profile_digest,ambient.frame_digest}<=set(entries[0]["evidence_digests"])):
                return result("AMBIENT_BINDING")
            pressure=[item for item in body["inputs"] if item["name"]=="adversarial_pressure" and item["layer"]=="term"]
            try:
                if len(pressure)!=1 or Fraction(str(pressure[0].get("value")))<Fraction(ambient.pressure_floor):return result("AMBIENT_PRESSURE")
            except (ValueError,TypeError):return result("AMBIENT_PRESSURE")
        actual=_parse_jcs_object(association.canonical_request_bytes)
        if (canonical_json(body["association"])!=association.canonical_association_bytes
                or any(body[name]!=actual[name] for name in ("subject","actor","audience"))):
            return result("DG_BINDING")
        projected=body.get("consumer_result",body["result"])
        levels=_LEVELS
        for term in body["inputs"]:
            if term["name"] == "prior_supervision" and term["layer"] == "term" and term["state"] == "observed":
                prior = term.get("value")
                if prior not in levels or levels.index(body["result"]["supervision"]) < levels.index(prior):
                    return result("DG_CONSTRAINTS")
        capacity=body.get("capacity")
        if capacity is not None:
            claims=_parse_jcs_object(association.proof_verification.authenticated_payload_bytes)
            a,e=Decimal(str(capacity["A"])),Decimal(str(capacity["E"]))
            if a!=Decimal(str(actual["demand"]["value"])) or e>Decimal(str(claims["ktp"]["e_trust"])):
                return result("DG_INPUTS")
            relation="zero" if e==0 else "over" if a>e else "within"
            deployment=_parse_jcs_object(self.readiness_verifier.readiness_verifier.deployment_profile_bytes)
            floor=declared_supervision_floor(deployment,demand=a,decision_capacity=e,capacity_known=capacity["capacityKnown"])
            if capacity["relation"]!=relation or floor=="silent_veto" and body["result"]["supervision"]!="silent_veto":
                return result("DG_ORDER")
            if levels.index(body["result"]["supervision"])<levels.index(floor):
                return result("DG_CONSTRAINTS")
        if not _preserves_core_constraints(body["result"], projected, body["evaluation_profile"]["id"]):
            return result("DG_CONSTRAINTS")
        constraints=canonical_json(projected["tightenedConstraints"])
        if projected["supervision"]=="silent_veto":return result("NATIVE_EVALUATION_RESTRICTED")
        readiness=self.readiness_verifier.verify(decision_bytes,attestation_bytes,association,
            evaluated_at=now,clock_healthy=clock_healthy)
        if not readiness.valid:return result(readiness.reason)
        if repair.readiness_after is not None:
            attestation=_parse_jcs_object(readiness.readiness.attestation_bytes)
            if attestation["assessed_at"]<=repair.readiness_after:return result("REPAIR_READINESS_STALE")
        claims=_parse_jcs_object(readiness.proof_verification.authenticated_payload_bytes)
        expiry=min(expiry,readiness.expires_at,claims["exp"])
        if boundary is not None:expiry=min(expiry,boundary.expires_at)
        expiry=min(expiry,repair.expires_at,ambient.expires_at)
        if federation is not None:expiry=min(expiry,federation.expires_at)
        if human is not None:expiry=min(expiry,human.expires_at)
        if now>=expiry:return result("NATIVE_EVALUATION_EXPIRED")
        # The rest of the live reading depends on the gates above.
        if claims["ktp"].get("subject_kind") == "software_agent":
            if software_failure is None:
                software_failure, live_reading, state = self._software_gate(
                    software, measured, stored, actual, claims["ktp"], now, projected["supervision"], federation)
                hibernation = hibernation if state is None else state
            failure = software_failure
            if failure is not None:
                return result(failure)
            owed = software[0].standing_assessment.sponsor_obligations
            if owed is not None:
                expiry = min(expiry, owed.expires_at)
        # Supervision is a floor: the caller's own tier may raise it, never lower it.
        level=_stricter(projected["supervision"],minimum_supervision)
        # While an input is unknown nobody may sign a proof that permits, so asking for a
        # newer geometry would lead nowhere. The level rises here instead.
        if measured is not None and not measured[1].measured:level=_stricter(level,measured[3])
        policies=self.adjudication_verifiers if self.adjudication_verifier is None else (self.adjudication_verifier,)
        if policies:
            operation = {name:value for name,value in actual.items() if name not in ("version", "demand", "classification_profile")}
            current=tuple(consult("adjudication",policy.evaluate,adjudication_token if self.adjudication_verifier is not None
                else candidates.get(_parse_jcs_object(policy.profile_bytes)["gate_id"]),actual_operation=operation,
                evaluated_at=now,clock_healthy=clock_healthy) for policy in policies)
            if None in current:return result("ADJ_UNAVAILABLE")
            # As the ambient, boundary and normative checks: one evaluation, one topology.
            if any(value.authenticated_state_bytes is not None and _parse_jcs_object(value.authenticated_state_bytes)["topology_epoch"]
                    !=ambient.topology_epoch for value in current):return result("ADJ_UNAVAILABLE")
            adjudications=current
            if self.adjudication_verifier is not None:adjudication=adjudications[0]
            if any(value.gate_required and not value.gate_satisfied for value in adjudications):
                return result("ADJ_GATE_UNSATISFIED", level)
            expiry=min((expiry,*(value.expires_at for value in adjudications if value.gate_required)))
        # KTP-ENFORCE, Enforcement Flow: a middle level permits only after its supervision took place.
        if level in SUPERVISION_KINDS:
            if self.supervision_verifier is None:return result("SUPERVISION_POLICY_REQUIRED",level)
            operation={name:value for name,value in actual.items() if name not in ("version","demand","classification_profile")}
            supervised=consult("supervision",self.supervision_verifier.evaluate,supervision_statements,level=level,
                actual_operation=operation,evaluated_at=now,clock_healthy=clock_healthy,human_claims=supervision_human_claims)
            if (supervised is None or supervised.authenticated_state_bytes is not None
                    and _parse_jcs_object(supervised.authenticated_state_bytes)["topology_epoch"]!=ambient.topology_epoch):
                supervised=None
                return result("SUPERVISION_UNAVAILABLE",level)
            if not supervised.satisfied:return result(supervised.reason,level)
            expiry=min(expiry,supervised.expires_at)
        if association.expires_at is not None:expiry=min(expiry,association.expires_at)
        return result("NATIVE_PREREQUISITES_VALID",level,expiry)


    def _software_requested(self, actual):
        """Tell whether software made this request. An unidentified requester did not.

        KTP-CORE asks for an authenticated principal type, "not a request label",
        so an Agent URI alone does not make its holder software. The acting agent
        is software because its own proof says so.
        """
        return actual["subject"] == actual["actor"] or actual["subject"] in self.software_requesters

    def _software_scope(self, actual):
        """Return the operation bytes with the digests that live evidence must carry."""
        operation = {key: value for key, value in actual.items()
                     if key not in ("version", "demand", "classification_profile")}
        algorithm = self.association_verifier.algorithm
        deployment = self.readiness_verifier.readiness_verifier.deployment_profile_bytes
        return (canonical_demand_operation_bytes(operation), digest_demand_operation(operation, algorithm=algorithm),
                digest_jcs(deployment,algorithm))

    def _read_software(self, actual, now):
        """Consult the live source once and check its Soul reading.

        Return ``(reading, None)`` when Soul is clear, ``(Soul assessment, reason)``
        when Soul stops the action, else ``(None, reason)``.
        """
        if self.software_source is None:
            return None, "SOFTWARE_HISTORY_REQUIRED"
        try:
            operation_bytes, operation_digest, deployment_digest = self._software_scope(actual)
            reading = consult("software", self.software_source.assess, operation_bytes, evaluated_at=now)
            if reading is None:
                return None, "SOFTWARE_SOURCE_UNAVAILABLE"
            core, _ = reading
            if type(core) is not NativeCoreProjection:
                return None, "SOFTWARE_HISTORY_REQUIRED"
            if core.soul.state is SoulGateState.CLEAR:
                return reading, None
            soul = core.soul_assessment
            if (type(soul) is not NativeSoulAssessment
                    or soul.operation_digest != operation_digest
                    or soul.deployment_digest != deployment_digest
                    or soul.evaluated_at != now):
                return None, "SOFTWARE_CORE_BINDING"
            return soul, ("SOVEREIGNTY_CONSTRAINT" if core.soul.state is SoulGateState.VETO
                          else "SOVEREIGNTY_UNDETERMINED")
        except (ValidationError, TypeError, ValueError, KeyError):
            return None, "SOFTWARE_CORE_BINDING"

    def _measure(self, reading, actual, now):
        """Return the numbers of a reading whose Soul gate is clear, or None if they are not of this operation."""
        try:
            core, _ = reading
            standing = core.standing_assessment
            if (type(standing) is not NativeStandingAssessment or standing.zone_mass != self.zone_mass
                    or (standing.evaluated_at, standing.operation_digest, standing.deployment_digest)
                    != (now, *self._software_scope(actual)[1:])):
                return None
            return _live_reading(
                core, _parse_jcs_object(self.readiness_verifier.readiness_verifier.deployment_profile_bytes), now)
        except (ValidationError, TypeError, ValueError, KeyError):
            return None

    def _software_gate(self, reading, measured, stored, actual, proof, now, supervision, federation):
        """Check the rest of a reading whose Soul gate is clear.

        ``measured`` holds its numbers and ``stored`` the answer of the
        hibernation source, or both are None if the reading is not of this operation.
        Return ``(reason, reading bytes, hibernation state)``. The last two are
        given once the whole reading is accepted, so a refusal can show its
        numbers and the product can store the state.
        """
        live = hibernation = None
        try:
            core, action_class = reading
            standing = core.standing_assessment
            if type(standing) is not NativeStandingAssessment or not standing.resilience_history_verified:
                return "SOFTWARE_HISTORY_REQUIRED", live, hibernation
            if _admission(standing.federation) != _admission(federation):
                return "SOFTWARE_ADMISSION_REQUIRED", live, hibernation
            if standing.obligations_unknown:
                return "SPONSOR_OBLIGATIONS_REQUIRED", live, hibernation
            demand, owed = core.classified_demand, standing.sponsor_obligations
            zone = self.readiness_verifier.readiness_verifier.receiving_zone
            if (measured is None
                    or owed is not None and owed.zone != zone
                    or standing.agent_history is not None and standing.agent_history.zone_id != zone
                    or demand is None
                    or demand.operation_digest != standing.operation_digest
                    or demand.deployment_digest != standing.deployment_digest
                    or demand.evaluated_at != now
                    or demand.classification_profile_id != actual["classification_profile"]["id"]
                    or demand.classification_profile_digest != actual["classification_profile"]["digest"]
                    or wire_bound(demand.demand, up=True) != Decimal(str(actual["demand"]["value"]))):
                return "SOFTWARE_CORE_BINDING", live, hibernation
            # KTP-CORE 6.7 checks capacity, then the margin, before the tier.
            live, written, relation, floor = measured
            hibernation, unread = stored
            if relation != "within" or floor == "silent_veto" or proof["e_trust"] is None:
                return "TRUST_INSUFFICIENT", live, hibernation
            if unread is not None:
                return unread, live, hibernation
            if hibernation.hibernating and not tier_allows_action("hibernation", action_class):
                return "SOFTWARE_HIBERNATING", live, hibernation
            # The signed proof and the live reading must each open the tier. Admin needs
            # stable conditions (KTP-ENFORCE 5.1.1), and an estimate does not show them.
            ceilings = {item["ceiling"]: item["value"] for item in proof["applicable_ceilings"]}
            tiers = (
                software_trust_tier(proof["e_trust"], risk=proof["r"], generation=proof["generation"],
                                    zone_ceiling=ceilings.get(ZONE_MASS_CEILING)),
                software_trust_tier(written.effective_trust, risk=written.risk if written.measured else None,
                                    generation=_parse_jcs_object(standing.authenticated_body_bytes)["generation"],
                                    zone_ceiling=dict(standing.base.ceilings).get(ZONE_MASS_CEILING)))
            if not all(tier_allows_action(tier, action_class) for tier in tiers):
                return "SOFTWARE_TIER_RESTRICTED", live, hibernation
            # Conditions may have worsened since this geometry was evaluated. An unknown
            # input raises the level itself, in ``verify``.
            if written.measured and _LEVELS.index(floor) > _LEVELS.index(supervision):
                return "SOFTWARE_SUPERVISION_RAISED", live, hibernation
        except (ValidationError, TypeError, ValueError, KeyError):
            return "SOFTWARE_CORE_BINDING", live, hibernation
        return None, live, hibernation

    def _read_hibernation(self, actual, now, effective_trust, *, soul_clear):
        """Advance the stored state by this reading. Return it, or the reason why it is not known.

        A score below 22 enters Hibernation from any state, so that one is known anyway.
        """
        entered = advance_hibernation(HibernationState(False, None, now), effective_trust=effective_trust,
                                      soul_clear=soul_clear, now=now)
        entered = entered if entered.hibernating else None
        if self.hibernation_source is None:
            return entered, "HIBERNATION_POLICY_REQUIRED"
        agent = dict(actor=actual["actor"], zone=self.readiness_verifier.readiness_verifier.receiving_zone)
        try:
            stored = consult("hibernation", self.hibernation_source, **agent, evaluated_at=now)
        except ValidationError:
            stored = None
        if (type(stored) is not AuthenticatedHibernationState or type(stored.previous) is not HibernationState
                or type(stored.checked_at) is not int or stored.checked_at != now or stored.previous.read_at > now
                or any(getattr(stored, name) != value for name, value in agent.items())):
            return entered, "HIBERNATION_UNAVAILABLE"
        return advance_hibernation(stored.previous, effective_trust=effective_trust, soul_clear=soul_clear, now=now), None


def _stricter(level, minimum):
    """Return the stricter of two levels. No caller can ask for a veto."""
    if type(minimum) is not str or minimum not in _LEVELS[:-1]:
        raise ValidationError("the minimum supervision must be a level that can be satisfied")
    return max(level, minimum, key=_LEVELS.index)


def _live_reading(core, deployment, now):
    """Return the reading for the record, its written numbers, capacity relation and supervision floor.

    ``capacity`` has the members of the geometry's own ``capacity``. Risk and E
    are written as a proof writes them, so equal inputs give equal numbers.
    An unknown input counts as the highest stress (KTP-CORE 5.2). Risk and E are
    then a conservative estimate, which ``capacityKnown`` tells.
    """
    if core.risk is None or core.capacity is None:
        raise ValidationError("a clear software reading requires risk and capacity")
    capacity = core.capacity
    written = project_wire_trust(core.standing.base_trust, core.risk, weights={
        name: factor["weight"] for name, factor in deployment["risk_factors"].items()})
    demand, trust = wire_bound(capacity.demand, up=True), written.effective_trust
    reading = dict(
        evaluated_at=now, risk=wire_number(written.risk),
        undefined_inputs=[dict(name=item.input, layer=item.layer, state=item.state) for item in core.risk.undefined_inputs],
        capacity=dict(A=wire_number(demand), E=wire_number(trust), unit="urn:ktp:unit:action-risk-points",
                      capacityKnown=written.measured,
                      relation="zero" if trust == 0 else "over" if demand > trust else "within"))
    floor = declared_supervision_floor(deployment, demand=demand, decision_capacity=trust, capacity_known=True)
    if not written.measured and floor != "silent_veto":
        # The kinetic envelope asks for at least ``assisted``. Between the declared margins
        # only the geometry's own profile knows the level, so require the strictest one.
        floor = "assisted" if floor == "stable" else "regulated"
    return canonical_json(reading), written, reading["capacity"]["relation"], floor


def _vetoing_authorities(soul):
    """Name each authority whose signed answer was a veto."""
    named = (_parse_jcs_object(response.proof_claim_bytes).get("authority") for response in soul.responses
             if response.state == "veto" and response.proof_claim_bytes is not None)
    return tuple(sorted({name for name in named if _name(name)}))


def _admission(federation):
    """Identify one admitted crossing; absence matches only absence."""
    if federation is None or not federation.admitted:
        return None
    return (federation.profile_digest, federation.frame_digest, federation.admission_id,
            federation.standing_ceiling_name, federation.evaluated_at)


def _preserves_core_constraints(producer, consumer, profile):
    """Check the receiving constraint floor without mutating either result."""
    levels = ("stable", "metacognitive", "assisted", "regulated", "silent_veto")

    def ceilings(value):
        items = value["tightenedConstraints"]["ceilings"]
        values = {item["magnitude"]: Decimal(str(item["max"])) for item in items}
        return values if len(values) == len(items) else None

    producer_caps, consumer_caps = ceilings(producer), ceilings(consumer)
    return (
        producer_caps is not None and consumer_caps is not None
        and producer["tightenedConstraints"]["profile"] == consumer["tightenedConstraints"]["profile"] == profile
        and levels.index(consumer["supervision"]) >= levels.index(producer["supervision"])
        and all(name in consumer_caps and consumer_caps[name] <= limit for name, limit in producer_caps.items())
    )


__all__=["InstalledNativeEvaluationVerifier","NativeEvaluationResult","SoftwareEvaluationSource"]
