"""Context-bound native software standing from an installed evidence provider.

The provider authenticates applicable history, identity, trajectory, peer
evidence, ceilings and root candidates. With require_resilience_history set,
Library calculates PoR and adversity from the authenticated history. Existing
staged callers can still supply the earlier provider-computed projection.
"""
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library.errors import ValidationError
from .assessed_root_selection import AssessedRootSelection
from .base_trust import NativeBaseTrust, calculate_native_base_trust, generation_ceiling
from .demand_operation import canonical_demand_operation_bytes, digest_demand_operation
from .demand_supplier import _digest
from .root_lifecycle import _time
from .trust_proof_json import _parse_jcs_object
from .passed import Calculated
from .installed_repair import InstalledRepairVerifier,RepairAssessment
from .federation import InstalledFederationVerifier,FederationAssessment,FEDERATION_CEILING_PREFIX
from .imported_standing import BoundedStanding
from .wire_precision import ceiling_floor
from .resilience_attestation import VerifiedResilienceHistory
from .software_por import SoftwareResilienceTotal, score_software_resilience
from .federated_sponsorship import SPONSOR_CREDIT_PREFIX
from .installed_sponsor_obligations import (
    InstalledSponsorObligationsVerifier, SponsorObligationsAssessment, SPONSOR_PENALTY_CEILING)
from .zone_mass import InstalledZoneMassCeiling, ZONE_MASS_CEILING


# The scores of whole histories. One decision needs that of its agent several times.
_SCORES = Calculated()


@dataclass(frozen=True, slots=True)
class AuthenticatedStandingEvidence:
    body_bytes: bytes


@dataclass(frozen=True, slots=True, init=False)
class NativeStandingAssessment:
    """Bounded standing derived from authenticated current evidence.

    ``resilience_history_verified`` means resilience was scored here from act
    records, or from their total where the policy accepts one. For an admitted foreign agent those
    records set only the adversity ceiling; ``federation`` supplies the base.
    """
    resilience_history_verified: bool
    base: BoundedStanding
    roots: AssessedRootSelection
    original_evidence: bytes
    authenticated_body_bytes: bytes
    deployment_digest: str
    operation_digest: str
    evaluated_at: int
    repair: RepairAssessment | None
    federation: FederationAssessment | None
    zone_mass: InstalledZoneMassCeiling | None
    sponsor_obligations: SponsorObligationsAssessment | None
    # Set when resilience, exposure and length came from the agent's own verified records.
    agent_history: VerifiedResilienceHistory | None
    # Set when the provider gave the total of the acts, and not the acts.
    resilience_total: SoftwareResilienceTotal | None

    def __init__(self, *args, **kwargs):
        raise TypeError("NativeStandingAssessment is derived by an installed standing verifier")

    @property
    def mass_review_required(self) -> bool:
        """Tell whether only the zone's Mass Ceiling holds this agent down.

        KTP-ENFORCE flags such an agent for mass review. The review is the product's.
        """
        if self.zone_mass is None:
            return False
        others = [Fraction(value) for name, value in self.base.ceilings
                  if name not in (ZONE_MASS_CEILING, SPONSOR_PENALTY_CEILING)]
        return min(self.base.raw_base, *others) > Fraction(self.zone_mass.ceiling)

    @property
    def obligations_unknown(self) -> bool:
        """Tell whether nobody asked what an agent that can sponsor owes.

        KTP-IDENTITY 8.3 lets an agent sponsor from generation 7. The home zone of a
        foreign agent assesses its penalties, so its exported standing includes them.
        """
        return (self.sponsor_obligations is None and self.federation is None
                and _parse_jcs_object(self.authenticated_body_bytes)["generation"] >= 7)


@dataclass(frozen=True, slots=True)
class InstalledStandingVerifier:
    deployment_profile_bytes: bytes
    adapter: object
    algorithm: str
    repair_verifier: InstalledRepairVerifier | None = None
    federation_verifier: InstalledFederationVerifier | None = None
    require_resilience_history: bool = False
    zone_mass: InstalledZoneMassCeiling | None = None
    sponsor_obligations_verifier: InstalledSponsorObligationsVerifier | None = None
    # Take ``resilience_total`` from the source of the evidence in the place of the acts.
    # The source then answers for each act in it, and that none counts twice.
    accept_resilience_total: bool = False

    def __post_init__(self):
        if (type(self.deployment_profile_bytes) is not bytes or self.algorithm not in ("sha256", "sha384")
                or not callable(getattr(self.adapter, "verify", None))):
            raise ValidationError("installed standing verifier is invalid")
        if type(self.require_resilience_history) is not bool:
            raise ValidationError("standing history policy must be explicit")
        if type(self.accept_resilience_total) is not bool or self.accept_resilience_total and not self.require_resilience_history:
            raise ValidationError("a total of a history is part of an explicit history policy")
        if self.zone_mass is not None and type(self.zone_mass) is not InstalledZoneMassCeiling:
            raise ValidationError("standing requires the zone's installed Mass Ceiling")
        _parse_jcs_object(self.deployment_profile_bytes)
        if self.repair_verifier is not None and (type(self.repair_verifier) is not InstalledRepairVerifier
                or self.repair_verifier.deployment_profile_bytes!=self.deployment_profile_bytes
                or self.repair_verifier.algorithm!=self.algorithm):
            raise ValidationError("repair and standing policies must share a deployment/digest algorithm")
        # Only here are the acts known that lift the ceiling. Those of a foreign agent
        # add to its standing in its home zone, and another part of that comes here.
        if (self.repair_verifier is not None and self.repair_verifier.lifts_by_resilience
                and (not self.require_resilience_history or self.federation_verifier is not None)):
            raise ValidationError("a lift by resilience requires a standing that scores the acts of a local agent")
        if self.federation_verifier is not None and (type(self.federation_verifier) is not InstalledFederationVerifier
                or self.federation_verifier.deployment_profile_bytes!=self.deployment_profile_bytes or self.federation_verifier.algorithm!=self.algorithm
                or _parse_jcs_object(self.federation_verifier.profile_bytes).get("standing_binding")!="admission-digest-ceiling-v1"):
            raise ValidationError("federation standing requires the same deployment and declared admission binding")
        if self.sponsor_obligations_verifier is not None:
            if (type(self.sponsor_obligations_verifier) is not InstalledSponsorObligationsVerifier
                    or self.sponsor_obligations_verifier.deployment_profile_bytes != self.deployment_profile_bytes
                    or self.sponsor_obligations_verifier.algorithm != self.algorithm):
                raise ValidationError("sponsor obligations and standing policies must share a deployment/digest algorithm")
            if self.federation_verifier is not None:
                raise ValidationError("the home zone of a foreign sponsor assesses its penalties")

    def _check_history(self, history, body, deployment_digest, evaluated_at):
        """Require this agent's current history, and no numbers of the provider beside it."""
        if type(history) is not VerifiedResilienceHistory or history.reason != "RESILIENCE_HISTORY_VERIFIED":
            raise ValidationError("standing requires a verified resilience history")
        if not self.require_resilience_history or {"resilience_history", "resilience_total", "trajectory_length"} & body.keys():
            raise ValidationError("a verified history replaces the numbers of the provider")
        if self.federation_verifier is not None:
            raise ValidationError("the home zone of a foreign agent keeps its records and its resilience history")
        obligations = self.sponsor_obligations_verifier
        zones = {one for one in (self.zone_mass and self.zone_mass.zone_id, obligations and obligations.zone) if one is not None}
        if zones - {history.zone_id}:
            raise ValidationError("the resilience history belongs to another zone")
        if ((history.agent_id, history.generation, history.deployment_digest, history.checked_at,
             _parse_jcs_object(history.head_bytes)["record_hash"])
                != (body["subject"], body["generation"], deployment_digest, evaluated_at, body["trajectory_head"])):
            raise ValidationError("the resilience history is not the current one of this agent")

    def evaluate(self, evidence: bytes, *, roots: AssessedRootSelection,
                 actual_operation: dict, evaluated_at: int,
                 history: VerifiedResilienceHistory | None = None) -> NativeStandingAssessment:
        if type(evidence) is not bytes or type(roots) is not AssessedRootSelection or not _time(evaluated_at):
            raise ValidationError("installed standing inputs are invalid")
        operation_bytes = canonical_demand_operation_bytes(actual_operation)
        operation = _parse_jcs_object(operation_bytes)
        profile = _parse_jcs_object(self.deployment_profile_bytes)
        deployment_digest = _digest(profile, self.algorithm)
        repair=None
        federation=None
        if self.repair_verifier is not None:
            repair=self.repair_verifier.evaluate(actual_operation=operation,evaluated_at=evaluated_at,clock_healthy=True)
            if not repair.reentry_eligible:raise ValidationError(repair.reason)
        if self.federation_verifier is not None:
            federation=self.federation_verifier.evaluate(actual_operation=operation,evaluated_at=evaluated_at,clock_healthy=True)
            if not federation.admitted:raise ValidationError(federation.reason)
        obligations = None if self.sponsor_obligations_verifier is None else self.sponsor_obligations_verifier.evaluate(
            actual_operation=operation, evaluated_at=evaluated_at, clock_healthy=True)
        root_context = _parse_jcs_object(roots.context_bytes)
        if (roots.evaluated_at != evaluated_at or roots.algorithm != self.algorithm
                or root_context.get("deployment_digest") != deployment_digest
                or root_context.get("subject") != operation["actor"]
                or root_context.get("subject_profile") != "software"
                or root_context.get("hop_bound") != profile.get("external_root", {}).get("hop_bound")):
            raise ValidationError("root selection belongs to another standing context")
        if roots.selected is not None:
            roots.selected.require_breach_check()
        authenticated = self.adapter.verify(evidence, deployment_profile_bytes=self.deployment_profile_bytes,
                                            operation_bytes=operation_bytes, evaluated_at=evaluated_at,
                                            root_selection=roots)
        if type(authenticated) is not AuthenticatedStandingEvidence:
            raise ValidationError("standing adapter returned invalid evidence")
        # Read once: what is scored, remembered and returned are the same bytes.
        body_bytes = authenticated.body_bytes
        if type(body_bytes) is not bytes:
            raise ValidationError("standing adapter returned invalid evidence")
        body = _parse_jcs_object(body_bytes)
        try:
            generation, ial = body["generation"], body["identity_assurance_level"]
            if history is None:
                trajectory = body["trajectory_length"]
            else:
                self._check_history(history, body, deployment_digest, evaluated_at)
                trajectory = history.transaction_count
            if (type(generation) is not int or generation < 0 or type(ial) is not int or ial not in (1, 2, 3)
                    or type(trajectory) is not int or trajectory < 0 or trajectory > 2**53 - 1
                    or body["subject"] != operation["actor"]):
                raise ValidationError("standing identity or trajectory is invalid")
            total = None
            if "resilience_total" in body:
                if not self.accept_resilience_total or "resilience_history" in body:
                    raise ValidationError("standing takes the total of a history only by policy, and not beside its acts")
                total = SoftwareResilienceTotal.read(body["resilience_total"])
            lineage = "sponsored" if generation < 3 else "independent" if generation < 7 else "guarantor"
            if root_context.get("generation") != generation or root_context.get("lineage") != lineage:
                raise ValidationError("standing identity differs from root evaluation")
            if self.require_resilience_history:
                if {"por_contribution", "maximum_adversity_friction", "crisis_exposure"} & body.keys():
                    raise ValidationError("history policy does not accept provider-computed resilience")
                if total is not None:
                    resilience, count = total.resilience(), total.acts
                elif history is None:
                    acts = body["resilience_history"]
                    # The body is what these bytes say, so they always have the same score.
                    resilience, count = _SCORES.of(body_bytes, lambda: score_software_resilience(acts)), len(acts)
                else:
                    resilience, count = history.resilience, history.acts
                lifted = None if repair is None else repair.resilience_now
                if lifted is not None and (count, resilience) != (lifted.acts, lifted.resilience()):
                    raise ValidationError("the ceiling was lifted by other acts than those of the standing")
                friction = resilience.maximum_friction
                crisis = friction >= Decimal("0.9")
                por_contribution = resilience.contribution
            else:
                friction = as_decimal(body["maximum_adversity_friction"], name="adversity friction", minimum=0, maximum=1)
                crisis = body["crisis_exposure"]
                if type(crisis) is not bool or (crisis and friction < Decimal("0.9")):
                    raise ValidationError("standing adversity evidence is inconsistent")
                por_contribution = body.get("por_contribution")
            extra = body["additional_ceilings"]
            if (type(extra) is not dict or set(extra) & {"generation", "ial", "trajectory", "adversity", "external_root_missing","repair_reentry",ZONE_MASS_CEILING,SPONSOR_PENALTY_CEILING}
                    or "federated_sponsor" in extra
                    or any(type(name) is not str or name.startswith((FEDERATION_CEILING_PREFIX,SPONSOR_CREDIT_PREFIX)) for name in extra)):
                raise ValidationError("additional ceilings cannot replace built-in ceilings")
            ceilings = {**extra, "generation": generation_ceiling(generation),
                        "ial": {1:40,2:80,3:95}[ial],
                        "trajectory": 50 if trajectory < 1000 else 70 if trajectory < 10000 else 100,
                        "adversity": 100 if crisis else 90 if friction >= Decimal("0.7") else 80 if friction >= Decimal("0.5") else 60}
            if repair is not None and repair.standing_ceiling is not None:ceilings["repair_reentry"]=repair.standing_ceiling
            if self.zone_mass is not None:ceilings[ZONE_MASS_CEILING]=self.zone_mass.ceiling
            cross=None if roots.selected is None else roots.selected.federated_sponsorship
            if cross is not None:
                if (not cross.active or cross.checked_at!=evaluated_at or cross.subject!=operation["actor"]
                        or cross.expires_at<=evaluated_at):raise ValidationError("current cross-zone sponsor support is unavailable")
                ceilings["federated_sponsor"]=ceiling_floor(cross.sponsor_measure)
                if cross.credit_ceiling_name is None:raise ValidationError("current cross-zone root credit lacks its declared binding")
                ceilings[cross.credit_ceiling_name]=ceilings["federated_sponsor"]
            def compose():
                return calculate_native_base_trust(
                    por_contribution=por_contribution, root_score=0 if roots.selected is None else
                        Fraction(roots.selected.score_numerator,roots.selected.score_denominator),
                    peer_share=profile["peer_share"], peer_score=body["peer_score"], ceilings=ceilings)
            if federation is not None:
                base = federation.derive_standing(ceilings=ceilings,root_available=roots.selected is not None)
            else:
                base = compose()
                if obligations is not None and obligations.total_penalty:
                    ceilings[SPONSOR_PENALTY_CEILING] = obligations.standing_left(base.base_trust)
                    base = compose()
        except (KeyError, TypeError) as exc:
            raise ValidationError("standing evidence is incomplete") from exc
        result = object.__new__(NativeStandingAssessment)
        for name, value in (("resilience_history_verified", self.require_resilience_history), ("base", base), ("roots", roots), ("original_evidence", evidence),
                            ("authenticated_body_bytes", body_bytes),
                            ("deployment_digest", deployment_digest),
                            ("operation_digest", digest_demand_operation(operation, algorithm=self.algorithm)),
                            ("evaluated_at", evaluated_at),("repair",repair),("federation",federation),("zone_mass",self.zone_mass),
                            ("sponsor_obligations",obligations),("agent_history",history),
                            ("resilience_total",total)):
            object.__setattr__(result, name, value)
        return result


__all__ = ["AuthenticatedStandingEvidence", "NativeStandingAssessment", "InstalledStandingVerifier"]
