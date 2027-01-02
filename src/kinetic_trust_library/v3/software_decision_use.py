"""What every installed check of a signed software decision has in common.

A check first establishes the native result and the current evidence. Here the
decision is held to both: its key, its exact bindings and prerequisites, its
lifetime, and restrictions that it may tighten but never widen. Each installed
check adds the prerequisites of its own contract. Nothing here permits an effect.
"""
from dataclasses import dataclass
from fractions import Fraction
import hashlib
from kinetic_trust_library.errors import ValidationError
from .canonical_json import canonical_json
from .demand_supplier import _digest
from .execution_observation import _name
from .root_lifecycle import _time
from .software_decision_shape import parse_software_decision
from .software_decision_signature import InstalledSoftwareDecisionSignatureVerifier,STRONG_FORMULA,_software_key_authorized
from .software_evidence import software_thresholds
from .software_restrictions import project_software_restrictions
from .supervision_evidence import SUPERVISION_KINDS
from .supervision_rails import LEVELS
from .trust_proof_json import _parse_jcs_object, digest_jcs


def _number(value):return Fraction(str(value))


def _parse_array(raw):
    # This is already canonical Source-derived JSON, not candidate ingestion.
    import json
    return json.loads(raw)


def _gate_profiles(native,algorithm):
    policies=(native.adjudication_verifier,) if native.adjudication_verifier is not None else native.adjudication_verifiers
    return [dict(gate_id=_parse_jcs_object(v.profile_bytes)["gate_id"],profile_digest=digest_jcs(v.profile_bytes,algorithm),
        required=_parse_jcs_object(v.profile_bytes)["gate_required"]) for v in policies]


def check_software_declarations(p,*,formula,members,prerequisites,native_verifier,evidence_verifier,signature_profile_bytes):
    """Check what an installed consumer profile declares against the graph it is installed with.

    ``members`` are the profile's own members, which its check answers for.
    ``prerequisites`` are the kinds of original artifacts that its contract adds.
    """
    nv=native_verifier;ev=evidence_verifier;rv=nv.readiness_verifier.readiness_verifier
    ep=_parse_jcs_object(ev.profile_bytes);sp=_parse_jcs_object(signature_profile_bytes)
    gates=_gate_profiles(nv,ev.algorithm)
    expected_order=["readiness",*(["geometry_carrier"] if nv.association_verifier.crosses_trust_boundary else []),*prerequisites]
    expected_order.extend("adjudication:"+g["gate_id"] for g in gates if g["required"])
    # Validate the independent signing declaration without selecting a key
    # from the untrusted candidate. The current inventory is resolved at use.
    InstalledSoftwareDecisionSignatureVerifier(b"{}",signature_profile_bytes)
    if ev.algorithm=="sha384" and sp["formula"]!=STRONG_FORMULA:
        raise ValidationError("a SHA-384 deployment requires the ES384/Ed448 software signing formula")
    if (set(p)-{"adjudication_profiles"}!={"id","version","zone","formula","evidence_profile_digest","signature_profile_digest",
            "prerequisite_order"}|members
            or not _name(p["id"]) or not _time(p["version"]) or p["version"]==0 or p["formula"]!=formula
            or p["prerequisite_order"]!=expected_order
            or ("adjudication_profiles" in p)!=bool(gates)
            or gates and (p["adjudication_profiles"]!=gates or any(type(g["required"]) is not bool for g in p["adjudication_profiles"]))
            or p["evidence_profile_digest"]!=_digest(ep,ev.algorithm)
            or p["signature_profile_digest"]!=_digest(sp,ev.algorithm)
            or any(zone!=p["zone"] for zone in (ep["zone"],sp["zone"],rv.receiving_zone))
            or ev.deployment_profile_bytes!=rv.deployment_profile_bytes or ev.algorithm!=nv.association_verifier.algorithm
            or sp["execution_profile_digest"]!=ep["execution_profile_digest"] or sp["policy_digest"]!=ep["policy_digest"]):
        raise ValidationError("software consumption requires exact current installed declaration bindings")
    if any(getattr(nv,n) is not None for n in ("federation_verifier","normative_demand_verifier")):
        raise ValidationError("this software adapter does not bind the complete artifacts of supplemental native prerequisite families")
    supervision=nv.supervision_verifier
    if supervision is not None and _parse_jcs_object(supervision.profile_bytes)["participants"]!=ep["supervision_participants"]:
        raise ValidationError("software evidence and supervision evidence must name the same supervisors")


def unsigned_shape(payload_bytes,*,evaluated_at,algorithms,algorithm,kid):
    """Return an unsigned payload in the closed wire shape, to be checked before it is signed.

    A local placeholder is used solely to apply the unchanged closed wire
    schema to an unsigned payload. It is never signature-verified, returned
    as a decision, or given conditional-consumption/commit status.
    """
    if type(payload_bytes) is not bytes or len(payload_bytes)>262144:
        raise ValidationError("bounded canonical software issuance payload required")
    body=_parse_jcs_object(payload_bytes)
    if "signature" in body or body.get("evaluated_at")!=evaluated_at or algorithm not in algorithms or not _name(kid):
        raise ValidationError("software issuer requires fresh unsigned payload and installed signing identity")
    return canonical_json(dict(body,signature="e30.e30.AA"))


@dataclass(frozen=True,slots=True)
class SoftwareDecisionUse:
    """What one decision comes to under the current evidence. ``conditions`` is set only if it may be used."""
    reason: str
    verified: bool = False
    conditional: bool = False
    signature: object = None
    projection: object = None
    supervision: str = "silent_veto"
    ceilings: tuple = ()
    expires_at: int | None = None
    conditions: dict | None = None


def assess_software_decision(decision_bytes,native_result,evidence,*,native_verifier,signature_profile_bytes,issuance_selection,
        evaluated_at,clock_healthy,contract_prerequisites=(),consequence_class=None,issued_after=(),not_after=()):
    """Hold one decision to a native result that permits and to valid current evidence.

    ``contract_prerequisites`` are the kinds and projections of the original
    artifacts that the consumer's contract adds, ``issued_after`` and
    ``not_after`` the times that these set for the decision. With an
    ``issuance_selection`` the decision is unsigned input of the issuer.
    """
    e=evidence;nv=native_verifier;ep=_parse_jcs_object(e.profile_bytes);algorithm=e.verifier.algorithm
    sig=projection=None;level="silent_veto";ceilings=();expiry=None
    def result(reason,verified=False,conditions=None):
        return SoftwareDecisionUse(reason,verified,conditions is not None,sig,projection,level,ceilings,expiry,conditions)
    body=parse_software_decision(decision_bytes)
    if issuance_selection is None:
        sig=InstalledSoftwareDecisionSignatureVerifier(e.signing_keys_bytes,signature_profile_bytes).verify(
            decision_bytes,now=evaluated_at,clock_healthy=clock_healthy)
        if not sig.verified:return result(sig.reason)
        key_expiry=sig.signing_key_expires_at
    else:
        signing_algorithm,kid=issuance_selection
        key=_parse_jcs_object(e.signing_keys_bytes).get(kid);sp=_parse_jcs_object(signature_profile_bytes)
        if not _software_key_authorized(key,sp,body,evaluated_at) or key["kid"]!=kid or key["alg"]!=signing_algorithm:
            return result("SOFTWARE_ISSUANCE_KEY_INVALID")
        key_expiry=key["not_after"]
    s=_parse_jcs_object(e.source_state_bytes)
    binding=_parse_jcs_object(e.request_binding_bytes)
    a=_parse_jcs_object(e.assessment_bytes);out=body["result"]
    def raw_digest(raw):return algorithm+":"+hashlib.new(algorithm,raw).hexdigest()
    prerequisites=e.prerequisites
    if (tuple(p.kind for p in prerequisites)!=tuple(kind for kind,_ in contract_prerequisites)
            or any(p.representation!="source-contract-original-bytes" for p in prerequisites)
            or any(_parse_jcs_object(p.projection_bytes)!=projected for p,(_,projected) in zip(prerequisites,contract_prerequisites))):
        return result("SOFTWARE_PREREQUISITES_INVALID")
    carrier_originals=()
    if nv.association_verifier.crosses_trust_boundary:
        carrier=native_result.association.carrier_binding
        if carrier is None:return result("SOFTWARE_PREREQUISITES_INVALID")
        carrier_originals=(carrier.compact_carrier.encode("ascii"),)
    gates=_gate_profiles(nv,algorithm)
    if len(native_result.adjudications)!=len(gates):return result("SOFTWARE_PREREQUISITES_INVALID")
    gate_tokens=[];gate_payloads=[];gate_conditions=[]
    for declared,actual in zip(gates,native_result.adjudications):
        if (actual.checked_at!=evaluated_at or actual.gate_required!=declared["required"]
                or digest_jcs(actual.profile_bytes,algorithm)!=declared["profile_digest"]):
            return result("SOFTWARE_PREREQUISITES_INVALID")
        token_digest=None
        if actual.gate_required:
            if not actual.gate_satisfied or actual.token_bytes is None or actual.authenticated_payload_bytes is None:
                return result("SOFTWARE_PREREQUISITES_INVALID")
            gate_tokens.append(actual.token_bytes);gate_payloads.append(_parse_jcs_object(actual.authenticated_payload_bytes))
            token_digest=raw_digest(actual.token_bytes)
        gate_conditions.append(dict(**declared,satisfied=actual.gate_satisfied,token_digest=token_digest,
            current_state=None if actual.authenticated_state_bytes is None else _parse_jcs_object(actual.authenticated_state_bytes)))
    originals=(native_result.readiness.decision_bytes,*carrier_originals,*(p.artifact_bytes for p in prerequisites),*gate_tokens)
    expected_prerequisites=[raw_digest(raw) for raw in originals]
    if (body["request_binding"]!=binding or body["request_digest"]!=_digest(binding,algorithm)
            or body["proof_digest"]!=raw_digest(native_result.association.compact_proof.encode("ascii"))
            or body["evidence_digest"]!=_digest(_parse_array(e.observations_bytes),algorithm)
            or body["prerequisite_digests"]!=expected_prerequisites or body["consumption_epoch"]!=e.consumption_epoch
            or consequence_class not in (None,ep["authority_classes"][binding["authority_class"]])):
        return result("SOFTWARE_CURRENT_BINDING_INVALID")
    observations=_parse_array(e.observations_bytes)
    readiness_body=_parse_jcs_object(native_result.readiness.decision_bytes)
    if body["evaluated_at"]<max(*(r["observed_at"] for r in observations),*issued_after,readiness_body["evaluated_at"],
            *(g["iat"] for g in gate_payloads)):
        return result("SOFTWARE_EVALUATION_PRECEDES_INPUTS")
    # Signed artifact lifetime and the next live-state recheck are separate.
    # Current reservation/status cache deadlines shorten this use below;
    # they do not require re-signing an otherwise unchanged live sidecar.
    if nv.association_verifier.crosses_trust_boundary:
        from kinetic_trust_library._jws_encoding import _decode_segment
        carrier=_parse_jcs_object(_decode_segment(native_result.association.carrier_binding.compact_carrier.split(".")[1],name="current geometry carrier"))
        geometry_expiry=carrier["expires_at"]
    else:geometry_expiry=nv.local_profile_expires_at
    proof_claims=_parse_jcs_object(native_result.readiness.proof_verification.authenticated_payload_bytes)
    attestation=_parse_jcs_object(native_result.readiness.readiness.attestation_bytes)
    max_expiry=min(e.inputs_expires_at,*not_after,geometry_expiry,proof_claims["exp"],
        readiness_body["expires_at"],attestation["expires_at"],key_expiry,*(g["exp"] for g in gate_payloads))
    if body["expires_at"]>max_expiry:return result("SOFTWARE_VALIDITY_WIDENED")
    geometry=_parse_jcs_object(native_result.canonical_geometry_bytes).get("capacity")
    if type(geometry) is not dict:return result("SOFTWARE_NATIVE_CAPACITY_UNAVAILABLE")
    # Trust can fall or become unknown after the geometry, so the reading of this moment binds too.
    live=_parse_jcs_object(native_result.live_reading_bytes)["capacity"]
    if (geometry["unit"]!=ep["scale"] or any(_number(out[n])!=_number(a[n]) for n in ("autonomyDemand","environmentalCapacity"))
            or out["capacityKnown"]!=a["capacityKnown"]
            or out["capacityKnown"] and not (geometry["capacityKnown"] and live["capacityKnown"])
            or _number(out["autonomyDemand"])<_number(geometry["A"])
            or _number(out["environmentalCapacity"])>min(_number(geometry["E"]),_number(live["E"]))
            or out["repairPathVerified"]!=e.repair_path_verified or out["supervisionAvailable"]!=e.supervision_available):
        return result("SOFTWARE_ASSESSMENT_WIDENED_OR_SUBSTITUTED")
    from .native_envelope import project_comparable_envelope
    envelope=project_comparable_envelope(demand=out["autonomyDemand"],decision_capacity=out["environmentalCapacity"],
        capacity_known=out["capacityKnown"],thresholds=software_thresholds(ep["envelope_thresholds"]))
    if envelope.supervision=="silent_veto" and out.get("policyCode")!="KINETIC_CAPACITY_EXCEEDED":
        return result("SOFTWARE_CAPACITY_POLICY_CODE_REQUIRED")
    maxima={v["magnitude"]:v["max"] for v in out["tightenedConstraints"]["ceilings"]}
    if any(maxima[k]>min(s["requested_magnitudes"][k],s["existing_ceilings"][k]) for k in maxima):
        return result("SOFTWARE_CEILINGS_WIDENED")
    floor=max((native_result.supervision,s["existing_supervision"]),key=LEVELS.index)
    projection=project_software_restrictions(requested=s["requested_magnitudes"],candidate_ceilings=maxima,
        prior_ceilings=s["existing_ceilings"],candidate_supervision=out["supervision"],prior_supervision=floor,
        demand=out["autonomyDemand"],capacity=out["environmentalCapacity"],capacity_known=out["capacityKnown"],
        repair_path_verified=e.repair_path_verified,supervision_available=e.supervision_available,
        repair_dependent=e.repair_dependent,available_supervision_levels=e.available_supervision_levels,
        thresholds=software_thresholds(ep["envelope_thresholds"]))
    if LEVELS.index(out["supervision"])<LEVELS.index(projection.supervision):return result("SOFTWARE_SUPERVISION_LOWERED")
    if "margin" in out:
        A=_number(out["autonomyDemand"]);E=_number(out["environmentalCapacity"])
        if E==0 or A>E or _number(out["margin"])!=1-A/E:return result("SOFTWARE_MARGIN_INVALID")
    level=projection.supervision;ceilings=projection.ceilings
    expiry=min(body["expires_at"],native_result.expires_at,e.expires_at)
    if not projection.conditional_candidate:return result("SOFTWARE_RESTRICTED",verified=True)
    if any(s["requested_magnitudes"][k]>limit for k,limit in ceilings):
        return result("SOFTWARE_REVISED_OPERATION_REQUIRED",verified=True)
    if issuance_selection is not None:return result("SOFTWARE_ISSUANCE_PREPARED",verified=True)
    # This decision may have raised the level after somebody agreed to a lower one.
    supervised=native_result.supervision_evidence
    if level in SUPERVISION_KINDS and (supervised is None or supervised.level!=level):
        return result("SOFTWARE_SUPERVISION_REQUIRED",verified=True)
    # These are conditions for the actual Service transaction, never proof
    # of atomicity, dispatch, target effects, reservations or reconciliation.
    conditions=dict(operation_digest=raw_digest(e.operation_bytes),decision_digest=raw_digest(decision_bytes),proof_digest=body["proof_digest"],
        prerequisite_digests=expected_prerequisites,native_geometry_digest=raw_digest(native_result.canonical_geometry_bytes),
        # Only this reading names an input that went silent after the geometry.
        live_reading=_parse_jcs_object(native_result.live_reading_bytes),
        native_constraints=_parse_jcs_object(native_result.tightened_constraints_bytes),software_ceilings=dict(ceilings),supervision=level,
        readiness_state=_parse_jcs_object(native_result.readiness.readiness.authenticated_state_bytes),
        readiness_keys_digest=raw_digest(native_result.readiness.readiness.trusted_keys_bytes),
        boundary_state=None if native_result.boundary is None else _parse_jcs_object(native_result.boundary.authenticated_state_bytes),
        repair_state=_parse_jcs_object(native_result.repair.authenticated_state_bytes),
        ambient_state=_parse_jcs_object(native_result.ambient.authenticated_state_bytes),
        # The original audit evidence behind both states, which only the host can read.
        repair_evidence_digest=raw_digest(native_result.repair.source_evidence_bytes),
        ambient_evidence_digest=raw_digest(native_result.ambient.source_evidence_bytes),
        # Digests only: eligibility records are personal information.
        human_eligibility=None if native_result.human is None else dict(
            decision_digest=raw_digest(native_result.human.decision_body_bytes),
            current_context_digest=raw_digest(native_result.human.authenticated_context_bytes)),
        adjudication_gates=gate_conditions,
        # Digests only: a statement can name a person.
        supervision_evidence=None if supervised is None else dict(
            level=supervised.level,statement_digests=[raw_digest(one.payload_bytes) for one in supervised.statements],
            current_state_digest=raw_digest(supervised.authenticated_state_bytes)),
        native_graph_revalidation_required=True,
        evidence_frame=_parse_jcs_object(e.frame_bytes),evidence_digest=body["evidence_digest"],expires_at=expiry)
    return result("SOFTWARE_CONDITIONAL_CONSUMPTION",verified=True,conditions=conditions)
