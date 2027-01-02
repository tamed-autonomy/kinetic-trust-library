"""Derive native software proof claims from an installed-input Core snapshot.

Issuer metadata is installed trusted state, not requester-selected claims. Core
keeps exact arithmetic; the proof carries restrictively rounded numbers under
the library rule in wire_precision.
Person standing uses a separate source contract and is not synthesized here.
"""
from dataclasses import dataclass, replace
from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library._decimal import as_decimal
from .canonical_json import canonical_json
from .core_projection import NativeCoreContext, NativeCoreProjection
from .installed_standing import NativeStandingAssessment
from .native_proof_profile import RootProofBinding, native_schema_bundle
from .sensor_config import same_configurations
from .trust_proof_json import _parse_jcs_object
from .demand_supplier import _digest
from .demand_operation import digest_demand_operation
from .trust_velocity import AuthenticatedTrustMeasurement, calculate_trust_velocity
from .wire_precision import WireTrust, project_wire_trust, wire_bound, wire_floor, wire_number


@dataclass(frozen=True, slots=True)
class NativeCoreClaimsSource:
    core: NativeCoreProjection
    standing: NativeStandingAssessment
    context: NativeCoreContext
    assertion_metadata_bytes: bytes
    no_credit_reason: str = "missing"
    # The agent's last earlier score. Without it the proof carries no velocity.
    previous_measurement: AuthenticatedTrustMeasurement | None = None

    def __post_init__(self):
        if (type(self.core) is not NativeCoreProjection or type(self.standing) is not NativeStandingAssessment
                or type(self.context) is not NativeCoreContext or type(self.assertion_metadata_bytes) is not bytes):
            raise ValidationError("native Core claims require installed immutable assessments")
        metadata = _parse_jcs_object(self.assertion_metadata_bytes)
        required = {"iss", "aud", "jti", "exp", "zone", "advancement_floor"}
        if not required <= set(metadata) or set(metadata) - required - {"sponsor", "ingress_path"}:
            raise ValidationError("installed assertion metadata is invalid")
        profile = _parse_jcs_object(self.context.deployment_profile_bytes)
        operation = _parse_jcs_object(self.context.operation_bytes)
        if metadata["aud"] != operation["audience"]:
            raise ValidationError("proof audience differs from the actual operation")
        deployment = _digest(profile, self.context.algorithm)
        invocation = digest_demand_operation(operation, algorithm=self.context.algorithm)
        normative=None if self.core.classified_demand is None else self.core.classified_demand.normative
        if self.core.risk is not None:
            if (self.context.normative_demand_profile_bytes is not None)!=(normative is not None):
                raise ValidationError("Core claims disagree on normative demand selection")
            if normative is not None and (normative.profile_bytes!=self.context.normative_demand_profile_bytes
                    or normative.deployment_digest!=deployment or normative.operation_digest!=invocation
                    or normative.evaluated_at!=self.context.evaluated_at or normative.zone!=metadata["zone"]
                    or type(metadata["exp"]) is not int or metadata["exp"]>normative.expires_at):
                raise ValidationError("Core claims cannot contradict or outlive normative demand evidence")
        federation=self.standing.federation
        if (self.context.federation_profile_bytes is not None)!=(federation is not None):
            raise ValidationError("Core claims disagree on federation selection")
        if federation is not None and (federation.profile_bytes!=self.context.federation_profile_bytes or not federation.admitted
                or federation.deployment_digest!=deployment or federation.operation_digest!=invocation
                or federation.evaluated_at!=self.context.evaluated_at or federation.receiving_zone!=metadata["zone"]
                or type(metadata["exp"]) is not int or metadata["exp"]>federation.expires_at):
            raise ValidationError("Core proof cannot omit, contradict or outlive federation admission evidence")
        ambient=None if self.core.environment_assessment is None else self.core.environment_assessment.ambient
        if self.core.risk is not None:
            environment=self.core.environment_assessment
            if environment is None or not same_configurations(environment.sensor_config_bytes,self.context.sensor_config_bytes):
                raise ValidationError("Core claims disagree on the selected sensor configurations")
            if (self.context.ambient_profile_bytes is not None)!=(ambient is not None):
                raise ValidationError("Core claims disagree on ambient profile selection")
            if ambient is not None and (ambient.profile_bytes!=self.context.ambient_profile_bytes
                    or ambient.deployment_digest!=deployment or ambient.operation_digest!=invocation
                    or ambient.evaluated_at!=self.context.evaluated_at or ambient.zone_id!=metadata["zone"]
                    or type(metadata["exp"]) is not int or metadata["exp"]>ambient.expires_at):
                raise ValidationError("Core proof cannot omit, contradict or outlive ambient evidence")
        repair=self.standing.repair
        if (self.context.repair_profile_bytes is not None)!=(repair is not None):
            raise ValidationError("Core claims disagree on repair policy selection")
        if repair is not None:
            if (repair.profile_bytes!=self.context.repair_profile_bytes or not repair.reentry_eligible
                    or repair.deployment_digest!=deployment or repair.operation_digest!=invocation
                    or repair.evaluated_at!=self.context.evaluated_at or repair.zone_id!=metadata["zone"]
                    or type(metadata["exp"]) is not int or metadata["exp"]>repair.expires_at):
                raise ValidationError("Core proof cannot omit, contradict or outlive repair evidence")
        if self.standing.zone_mass is not None and self.standing.zone_mass.zone_id!=metadata["zone"]:
            raise ValidationError("the Mass Ceiling belongs to another zone than the proof")
        boundary=self.core.boundary_assessment
        if ("boundary" in profile)!=(boundary is not None):
            raise ValidationError("Core claims disagree on boundary selection")
        if boundary is not None:
            if (not boundary.allowed or boundary.deployment_digest!=deployment or boundary.operation_digest!=invocation
                    or boundary.evaluated_at!=self.context.evaluated_at or boundary.zone_id!=metadata["zone"]
                    or type(metadata["exp"]) is not int or metadata["exp"]>boundary.expires_at):
                raise ValidationError("Core proof cannot omit, contradict or outlive its boundary")
        previous = self.previous_measurement
        if previous is not None and (
                type(previous) is not AuthenticatedTrustMeasurement or previous.deployment_digest != deployment
                or previous.subject != _parse_jcs_object(self.standing.authenticated_body_bytes)["subject"]
                or previous.zone != metadata["zone"] or previous.measured_at > self.context.evaluated_at):
            raise ValidationError("the previous trust measurement belongs to another agent, zone, deployment or later time")
        soul = self.core.soul_assessment
        if (soul is None or soul.deployment_digest != deployment or soul.operation_digest != invocation
                or soul.evaluated_at != self.context.evaluated_at
                or self.standing.deployment_digest != deployment or self.standing.operation_digest != invocation
                or self.standing.evaluated_at != self.context.evaluated_at
                or self.core.standing_assessment is not None and self.core.standing_assessment is not self.standing):
            raise ValidationError("Core claim assessments belong to another invocation")
        binding = RootProofBinding(self.standing.roots, metadata["zone"], self.no_credit_reason)
        # KTP-IDENTITY, Sponsorship binding: the claim equals the validated bond's sponsor.
        if "sponsor" in metadata and metadata["sponsor"] not in binding.bonded_sponsors():
            raise ValidationError("a sponsor claim requires an authenticated bond that names the sponsor")
        if self.core.risk is not None:
            selected = self.context.enclosure_profile_bytes is not None
            assessed = self.core.enclosure_assessment is not None
            adjusted = self.core.risk.enclosure_projection is not None
            if selected != assessed or adjusted != assessed:
                raise ValidationError("Core evidence and claims context disagree on enclosure selection")
        if self.context.enclosure_profile_bytes is not None:
            enclosure_profile = _parse_jcs_object(self.context.enclosure_profile_bytes)
            if metadata["zone"] != enclosure_profile["zone_id"]:
                raise ValidationError("proof zone differs from selected enclosure profile")
            if self.core.risk is not None:
                enclosure = self.core.enclosure_assessment
                if (enclosure is None or enclosure.profile_bytes != self.context.enclosure_profile_bytes
                        or type(metadata["exp"]) is not int or metadata["exp"] > enclosure.expires_at):
                    raise ValidationError("proof cannot outlive or omit its enclosure assessment")
        history = self.standing.agent_history
        if history is not None and history.zone_id != metadata["zone"]:
            raise ValidationError("a resilience history of another zone does not support this proof")
        obligations = self.standing.sponsor_obligations
        if self.standing.obligations_unknown:
            raise ValidationError("SPONSOR_OBLIGATIONS_REQUIRED")
        if obligations is not None and (obligations.zone != metadata["zone"] or type(metadata["exp"]) is not int
                                        or metadata["exp"] > obligations.expires_at):
            raise ValidationError("Core proof cannot outlive its sponsor obligations or take them from another zone")

    def wire_trust(self) -> WireTrust | None:
        """Return the numbers this proof carries for a Core that reached risk."""
        if self.core.risk is None:
            return None
        factors = _parse_jcs_object(self.context.deployment_profile_bytes)["risk_factors"]
        return project_wire_trust(self.core.standing.base_trust, self.core.risk,
                                  weights={name: factor["weight"] for name, factor in factors.items()})

    def produce(self, *, evaluated_at: int) -> bytes:
        if type(evaluated_at) is not int or evaluated_at != self.context.evaluated_at:
            raise ValidationError("Core claim snapshot belongs to another evaluation time")
        metadata = _parse_jcs_object(self.assertion_metadata_bytes)
        standing = _parse_jcs_object(self.standing.authenticated_body_bytes)
        roots = self.standing.roots
        root = (_parse_jcs_object(roots.selected.projection_bytes) if roots.selected is not None else
                {"kind": "none", "status": "none", "reason": self.no_credit_reason})
        state = self.core.soul.state.value
        measured = self.core.risk is not None and self.core.risk.has_complete_measurement
        if state == "clear" and not measured:
            state = "undetermined"
        soul_claim = None if self.core.soul.state.value == "undetermined" else {"soul": 0}
        if state == "veto":
            responses = {r.framework: r for r in self.core.soul_assessment.responses}
            # Preserve the first veto in installed framework order; the full
            # assessment retains every applicable response and its evidence.
            response = next(responses[f] for f in self.core.soul_assessment.required_frameworks
                            if f in responses and responses[f].state == "veto")
            if response.proof_claim_bytes is None:
                raise ValidationError("veto proof requires authenticated constraint details")
            soul_claim = _parse_jcs_object(response.proof_claim_bytes)
        generation = standing["generation"]
        wire = self.wire_trust()
        ktp = dict(version="ktp-trust-proof-v3", subject_kind="software_agent", gate_state=state,
            e_base=wire_number(wire_floor(self.core.standing.base_trust)) if self.core.standing is not None else None,
            e_trust=wire_number(wire.effective_trust) if measured else None,
            r=wire_number(wire.risk) if measured else None,
            context={name: wire_number(value) for name, value in wire.stress.items()} if measured else None,
            soul=soul_claim,
            generation=generation,lineage="sponsored" if generation < 3 else "independent" if generation < 7 else "guarantor",
            zone=metadata["zone"],peer_share=wire_number(as_decimal(_parse_jcs_object(self.context.deployment_profile_bytes)["peer_share"],name="declared peer share",minimum=0,maximum=20)),
            applicable_ceilings=[{"ceiling": name,"value": wire_number(wire_bound(value, up=False))} for name,value in self.standing.base.ceilings],
            advancement_floor=metadata["advancement_floor"],root_instrument=root)
        if measured and self.previous_measurement is not None:
            velocity = calculate_trust_velocity(self.previous_measurement, replace(
                self.previous_measurement, effective_trust=wire.effective_trust, measured_at=evaluated_at))
            if velocity is not None:
                ktp["de_dt"] = wire_number(velocity)
        for name in ("sponsor", "ingress_path"):
            if name in metadata:
                ktp[name] = metadata[name]
        payload = canonical_json(dict(iss=metadata["iss"],sub=standing["subject"],aud=metadata["aud"],
            iat=evaluated_at,exp=metadata["exp"],jti=metadata["jti"],ktp=ktp))
        if (not native_schema_bundle().valid(payload)
                or not RootProofBinding(roots, metadata["zone"], self.no_credit_reason)(payload, evaluated_at)):
            raise ValidationError("derived Core claims violate the native proof contract")
        return payload


__all__ = ["NativeCoreClaimsSource"]
