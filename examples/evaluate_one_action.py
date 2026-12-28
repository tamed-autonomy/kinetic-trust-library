"""Evaluate one software action, from raw evidence to one result.

Run it from a source checkout:

    python -m pip install '.[v3-proofs]'
    python examples/evaluate_one_action.py

The program has three parts:

1. Policy: what a zone declares once, before any request.
2. Sources: what your product must supply. They are modeled here, in memory. Real
   ones read registries, sensors and key stores, and check where each fact came from.
3. Evaluation: how the checkers are installed and asked.

It uses only names that `kinetic_trust_library` exports. A result never carries out
an action: even a valid one says only that these checks passed.
"""
import base64
from dataclasses import dataclass, field
from decimal import Decimal
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from rfc8785 import dumps as canonical

import kinetic_trust_library as ktp

ZONE = "zone:example"
ORACLE = "https://oracle.example.com"
EVALUATOR = "urn:example:evaluator"
OFFICER = "urn:example:officer"
# One sensor for each of the five Risk Factors. Each reports strain: 0 is calm, 100 is the worst.
SIGNALS = dict(
    evidence_density="soul.temporal.action_rate", trust_trend="soul.lineage.origin_drift",
    adversarial_pressure="world.security.anomaly_score", update_resistance="soul.consistency.behavioral_drift_rate",
    attestation_coverage="body.entropy.config_drift_items")


def digest(value):
    return ktp.digest_canonical_value(value, algorithm="sha256")


def raw_digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def segment(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# --- 1. Policy -------------------------------------------------------------------

ACTION = dict(
    subject="urn:example:scheduler", actor="agent:independent:4gen:reporter:a1b2c3d4", audience="urn:example:reports",
    operation="urn:example:append", resource="urn:example:report", parameters={"path": "/reports/today"},
    request_id="request-1", replay_domain="urn:example:replay:1")

READINESS = dict(
    profile_version="ktp-readiness-profile-v1", profile_id="example-readiness", version=1, conformance_level=1,
    assessor_registry_digest=digest("the approved assessors"),
    operations=[dict(
        operation_id=ACTION["operation"], assessment_spec_digest=digest("how the agent is assessed"),
        scope=dict(zone_id=ZONE, resource_id=ACTION["resource"], environment_digest=digest("the test environment"),
                   parameters_digest=digest(ACTION["parameters"])),
        max_age_seconds=300, required_checks=["rollback"], assessor_ids=["assessor-1"])])

SUPPLIER = dict(id="urn:example:calendar-v1", unit="urn:ktp:unit:criticality-0-1", range=[0, 1], contract="how busy the moment is")
SUPPLIER_CHECK = dict(id="urn:example:calendar-check-v1", issuer_role="demand-supplier", trusted_kid="calendar-key",
                      purpose="ktp-demand-input-v1", source="urn:example:calendar", provenance_required=True)

DECLARATION = dict(
    profile_id="example-zone", version=1,
    risk_factors={name: dict(signals=[signal], aggregation=dict(method="max"), weight=weight)
                  for (name, signal), weight in zip(SIGNALS.items(), (0.29, 0.18, 0.24, 0.12, 0.17))},
    normalization={signal: dict(method="min-max", parameters=dict(source_range=[0, 100])) for signal in SIGNALS.values()},
    feeds={"sensor-" + name.replace("_", "-"): dict(populates=[signal]) for name, signal in SIGNALS.items()},
    soul_veto=dict(frameworks=["example-sovereignty-registry"]),
    demand_inputs=dict(moment_criticality=dict(
        supplier="urn:example:calendar-service", supplier_profile=dict(id=SUPPLIER["id"], digest=digest(SUPPLIER)),
        unit=SUPPLIER["unit"], range=SUPPLIER["range"], source=SUPPLIER_CHECK["source"],
        freshness=dict(clock="authenticated-utc", basis="observed_at", max_age_seconds=60),
        verification_profile=dict(id=SUPPLIER_CHECK["id"], digest=digest(SUPPLIER_CHECK)),
        authoritative_location="demand-input-value-v1")),
    peer_share=0, external_root=dict(hop_bound=3, adjudicator="urn:example:adjudicator"),
    boundary=dict(resources=[ACTION["resource"]], entitled_subjects=["independent"], affected_outside=[],
                  jurisdictions=["example"], authority_limits=["only this report"]),
    standing_policy=dict(mode="history-with-scoped-readiness-v1", profile_id=READINESS["profile_id"],
                         version=READINESS["version"], digest=digest(READINESS)),
    envelope_thresholds=dict(m_veto=0.0, m_allow=0.2))

CLASSIFIER = dict(id="urn:example:demand-v1", version="1", unit="urn:ktp:unit:action-risk-points",
                  formula="a fixed number for each kind of action")
REPAIR = dict(id="urn:example:repair", version=1, formula="fractional-reentry-with-additive-unrepaired-raise-v1",
              route="urn:example:repair-desk",
              entry_classes={name: dict(hard=True, delta="0.25", unrepaired_raise="0.15", act_of="actor")
                             for name in ktp.HARD_ENTRIES})
PRESSURE = dict(id="urn:example:pressure", version=1, unit="normalized-adversarial-pressure",
                formula="how far the breach index is above one, at most one")
AMBIENT = dict(
    id="urn:example:ambient", version=1, zone_id=ZONE, formula="pooled-and-class-pressure-with-anchored-retirement-v1",
    criticality_model="idle-reproduction-reference-v1", window_seconds=10, recovery_windows=2, declared_capacity=4,
    criticality=2, single_lineage_share=1, repairer_interval=0, retirement_credit_per_weight=1,
    source_signals=["relational.obligation.breach_count"],
    entry_classes={name: dict(hard=True, weight=1, declared_capacity=4, act_of="actor") for name in ktp.HARD_ENTRIES},
    normalizer=dict(id=PRESSURE["id"], version=PRESSURE["version"], digest=digest(PRESSURE)))
SUPERVISION = dict(
    id="urn:example:supervision", version=1, zone_id=ZONE, deployment_digest=digest(DECLARATION), human_operation=None,
    participants=dict(assisted=[], regulated=[dict(id=OFFICER, kind="automated", capability="approval")]),
    maximum_statement_seconds=600, monitoring_scope="urn:example:reports", response_authority="urn:example:on-call",
    conflict_policy_id="urn:example:no-shared-control")
GEOMETRY = dict(
    id="urn:example:geometry", release="v3.0.0", evaluator=EVALUATOR, core_deployment_digest=digest(DECLARATION),
    numeric_convention="exact-decimal-boundaries-binary64-margin-v1", constraint_policy="retain-grant-and-prior-v1",
    input_order="layer-then-name-v1",
    sources={name: "urn:example:source:" + name for name in ("soul", "core", "environment", "demand", "authority")},
    magnitudes=dict(max_calls=dict(unit="calls", direction="maximum")),
    thresholds=dict(veto=0, assisted_floor=0.05, metacognitive_floor=0.1, allow=0.2),
    ambient_repair_profile_digest=digest(AMBIENT))
SENSORS = tuple(canonical(dict(
    dimension=name, aggregation="max",
    feeds=[dict(id="sensor-" + name.replace("_", "-"), source="https://sensors.example/" + name, enabled=True,
                refresh_interval_ms=1000, normalization=dict(min=0, max=100))],
    aggregation_slots=[dict(id=signal, weight=1, alternatives=["sensor-" + name.replace("_", "-")])]))
    for name, signal in SIGNALS.items())
POLICY = canonical(DECLARATION)
ZONE_MASS = ktp.InstalledZoneMassCeiling(ZONE, 90)


# --- 2. Sources: your product replaces everything in this part -----------------------

@dataclass
class Product:
    """Everything the checkers ask for, answered from memory."""
    action: dict
    demand: int  # How much this kind of action asks, from 0 to 100.
    readings: dict = field(default_factory=dict)  # Sensor values that differ from 0.
    now: int = 1800000000
    accepted: set = field(default_factory=set)

    def __post_init__(self):
        self.keys = {name: Ed25519PrivateKey.generate() for name in ("oracle", "assessor", "decision", OFFICER)}
        self.operation_digest = ktp.digest_demand_operation(self.action, algorithm="sha256")

    def public(self, name, **members):
        raw = self.keys[name].public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return dict(kid=name, alg="EdDSA", kty="OKP", crv="Ed25519", x=segment(raw), revoked=False,
                    not_before=self.now - 1000, not_after=self.now + 1000, **members)

    def signed(self, record, name, purpose):
        head = segment(canonical(dict(alg="EdDSA", kid=name, typ=purpose)))
        message = head + "." + segment(canonical(record))
        return dict(record, signature=message + "." + segment(self.keys[name].sign(message.encode("ascii"))))

    def bound(self, profile, **members):
        """Members that tie a source's answer to this policy, action and second."""
        return dict(deployment_digest=digest(DECLARATION), profile_digest=digest(profile), operation_digest=self.operation_digest,
                    expires_at=self.now + 8, **members)

    # Sovereignty registries.
    def query(self, *, required_frameworks, **facts):
        return tuple(ktp.AuthenticatedSoulResponse(name, "clear", b"registry answer", None) for name in required_frameworks)

    # How much an action of this kind asks.
    def classify(self, *args, **facts):
        return self.demand

    def is_revoked(self, *, issuer, zone, jti, evaluated_at):
        return ktp.AuthenticatedProofStatus(issuer, zone, jti, evaluated_at, False)

    def hibernation(self, *, actor, zone, evaluated_at):
        never = ktp.HibernationState(False, None, evaluated_at - 5)
        return ktp.AuthenticatedHibernationState(actor, zone, evaluated_at, never)

    def reserve(self, **scope):
        """Accept a request once. A real store does this atomically and keeps it."""
        name = repr(sorted(scope.items()))
        if name in self.accepted:
            return "RB_REPLAY"
        self.accepted.add(name)
        return "RB_BOUND"

    def sign(self, message, **facts):
        return self.keys["oracle"].sign(message)


class Calendar:
    """How critical the moment is. It is down here, so the Library assumes the most critical moment."""

    def verify(self, *args, **facts):
        raise ktp.DemandVerificationFailure("the calendar does not answer")


@dataclass
class History:
    """The agent's own record: acts it completed under friction."""
    product: Product

    def verify(self, *args, **facts):
        acts = [dict(attestation_id=f"act-{number}", friction=0.9 if number < 37 else 0.75,
                     friction_category="CRISIS" if number < 37 else "SEVERE",
                     action_risk=0.8 if number < 37 else 0.5, outcome="success") for number in range(157)]
        return ktp.AuthenticatedStandingEvidence(canonical(dict(
            subject=self.product.action["actor"], generation=4, identity_assurance_level=3, trajectory_length=20000,
            resilience_history=acts, additional_ceilings={}, peer_score=0)))


@dataclass
class SensorNetwork:
    product: Product

    def verify(self, evidence, *, evaluated_at_ms, **facts):
        factors = {name: dict(signals={signal: dict(
            coverage_complete=True, denominator=1, equivalent_backups=[], readings={"sensor-" + name.replace("_", "-"): dict(
                raw=self.product.readings.get(name, 0), observation_id=f"{name}:{evaluated_at_ms}", observed_at_ms=evaluated_at_ms,
                authenticated=True, new_response=True, independence_confirmed=True)})}) for name, signal in SIGNALS.items()}
        return ktp.AuthenticatedEnvironmentEvidence(canonical(dict(factors=factors)), ())


@dataclass
class BoundaryRegistry:
    product: Product

    def resolve(self, *, evaluated_at, **facts):
        action = self.product.action
        return ktp.AuthenticatedBoundaryContext(canonical(dict(
            deployment_digest=digest(DECLARATION), operation_digest=self.product.operation_digest, enclosing_deployment_digest=None,
            checked_at=evaluated_at, expires_at=evaluated_at + 10, zone_id=ZONE, enclosure_zone=None, topology_epoch=1,
            subject=action["actor"], subject_class="independent", resource=action["resource"], affected_outside_classes=[],
            authority_within_limits=True, resolved_resources={action["resource"]: [action["resource"]]},
            enclosing_resolved_resources=None)), b"registry answer")


@dataclass
class BreachLedger:
    """The agent has no open breach."""
    product: Product

    def resolve(self, *, evaluated_at, **facts):
        return ktp.AuthenticatedRepairContext(canonical(self.product.bound(
            REPAIR, checked_at=evaluated_at, actor=self.product.action["actor"], lineage="urn:example:lineage", zone_id=ZONE,
            breaches=[])), b"ledger answer")


@dataclass
class ZoneLedger:
    """The zone has no open breach either."""
    product: Product

    def resolve(self, *, evaluated_at, **facts):
        none, head = dict.fromkeys(ktp.HARD_ENTRIES, 0), digest("the ledger's last entry")
        windows = [dict(starts_at=start, ends_at=start + 10, backlog_positive=False,
                        backlog_by_class=dict.fromkeys(ktp.HARD_ENTRIES, False), records=[])
                   for start in (evaluated_at - 20, evaluated_at - 10)]
        return ktp.AuthenticatedAmbientContext(canonical(self.product.bound(
            AMBIENT, checked_at=evaluated_at, zone_id=ZONE, topology_epoch=1, parent=None, ledger_head=head,
            window_ledger_head=head, accountable_roots=2, consequential=True, reproduction_at_idle=".1", prior_hard_times=[],
            capacity_windows=windows,
            current=dict(prior_stock=0, prior_banked_excess=0, retired_excess=0, prior_stock_by_class=none,
                         prior_bank_by_class=none, retired_excess_by_class=none, arrivals=[]))), b"ledger answer")

    def normalize(self, *, index, banked_excess, **facts):
        return Decimal(1) if index > 1 or banked_excess > 0 else Decimal(0)


@dataclass
class ReadinessRegistry:
    """The agent passed an approved assessment for exactly this operation."""
    product: Product

    def __post_init__(self):
        now, operation = self.product.now, READINESS["operations"][0]
        self.common = dict(deployment_profile_digest=digest(DECLARATION), readiness_profile_digest=digest(READINESS))
        self.request = dict(
            request_id=self.product.action["request_id"], operation_id=operation["operation_id"], scope=operation["scope"],
            subject=dict(agent_id=self.product.action["actor"], lineage_id="urn:example:lineage", **{
                name + "_digest": digest(name) for name in ("software", "model", "configuration", "toolchain", "permissions")}),
            **self.common)
        challenge = dict(challenge_id="challenge-1", nonce=segment(bytes(range(32))), issued_at=now - 100)
        self.attestation = self.product.signed(dict(
            attestation_version="ktp-readiness-attestation-v1", attestation_id="assessment-1", subject=self.request["subject"],
            readiness_epoch=1, operation_id=operation["operation_id"], scope=operation["scope"], challenge=challenge,
            assessment_spec_digest=operation["assessment_spec_digest"],
            assessed_at=now - 60, issued_at=now - 55, expires_at=now + 200,
            checks=[dict(check_id="rollback", observed_at=now - 80, evidence_digest=digest("the rollback worked"))],
            assessor_id="assessor-1", outcome="passed", **self.common), "assessor", "ktp-readiness-attestation-v1")
        self.challenge = challenge

    def resolve(self, **facts):
        keys = [self.product.public("assessor", subject="assessor-1", zone_id=ZONE, purpose="ktp-readiness-attestation-v1"),
                self.product.public("decision", subject="oracle-1", zone_id=ZONE, purpose="ktp-readiness-decision-v1")]
        state = dict(profile_id=READINESS["profile_id"], profile_digest=digest(READINESS),
                     deployment_profile_digest=digest(DECLARATION), assessor_registry_digest=READINESS["assessor_registry_digest"],
                     minimum_profile_version=1, readiness_epoch=1, active_attestation_digest=digest(self.attestation),
                     challenge=self.challenge, checked_at=self.product.now, status="active")
        return ktp.AuthenticatedReadinessContext(
            canonical(self.request), canonical(state), canonical({key["kid"]: key for key in keys}))

    def decide(self, proof):
        """The Oracle's signed decision that this assessment covers this request and proof."""
        return canonical(self.product.signed(dict(
            decision_version="ktp-readiness-decision-v1", request_digest=digest(self.request),
            proof_digest=raw_digest(proof.encode("ascii")), attestation_digest=digest(self.attestation), readiness_epoch=1,
            evaluated_at=self.product.now, expires_at=self.product.now + 7, issuer_id="oracle-1", **self.common),
            "decision", "ktp-readiness-decision-v1"))


@dataclass
class Grants:
    """What the agent was allowed before: ten calls, of which this session may use eight."""

    def verify(self, **facts):
        return ktp.AuthenticatedGeometryAuthority(canonical(dict(
            prior=dict(state="observed", supervision="stable", ceilings=dict(max_calls=8)),
            grant=dict(state="observed", ceilings=dict(max_calls=10)))), b"grant registry")


@dataclass
class SupervisionDesk:
    """Knows who may supervise, collects an approval and checks its signature."""
    product: Product

    def __post_init__(self):
        self.binding = dict(operation_digest=self.product.operation_digest, actor=self.product.action["actor"],
                            cnf_jkt="agent-proof-key", grant_digest=digest("the agent's grant"), topology_epoch=1)

    def approve(self):
        now = self.product.now
        payload = canonical(dict(self.binding, kind="approval", level="regulated", participant_id=OFFICER, favorable=True,
                                 zone_id=ZONE, iat=now - 1, exp=now + 60, jti="approval-1"))
        return ((OFFICER, payload + b"\n" + self.product.keys[OFFICER].sign(payload).hex().encode()),)

    def resolve(self, *, level, evaluated_at, **facts):
        return ktp.AuthenticatedSupervisionContext(canonical(dict(
            self.binding, deployment_digest=digest(DECLARATION), profile_digest=digest(SUPERVISION), level=level,
            checked_at=evaluated_at, expires_at=evaluated_at + 10,
            participants={one["id"]: dict(authorized=True, independent=True)
                          for one in SUPERVISION["participants"].get(level, [])})), b"roster")

    def verify(self, statement, *, participant_id, **facts):
        try:
            payload, signature = statement.rsplit(b"\n", 1)
            self.product.keys[participant_id].public_key().verify(bytes.fromhex(signature.decode()), payload)
        except (KeyError, ValueError, InvalidSignature) as error:
            raise ktp.SupervisionInvalid() from error
        return ktp.AuthenticatedSupervisionStatement(
            payload, b"key registry", "key:" + participant_id, participant_id, digest(SUPERVISION))


# --- 3. Evaluation ---------------------------------------------------------------

class Evaluator:
    """Install every checker once, then evaluate one action."""

    def __init__(self, product):
        self.product, action = product, product.action
        ledger, breaches = ZoneLedger(product), BreachLedger(product)
        self.repair = ktp.InstalledRepairVerifier(POLICY, canonical(REPAIR), breaches, "sha256")
        self.ambient = ktp.InstalledAmbientRepairVerifier(POLICY, canonical(AMBIENT), canonical(PRESSURE), ledger, ledger, "sha256")
        self.boundary = ktp.InstalledBoundaryVerifier(POLICY, BoundaryRegistry(product), "sha256")
        self.soul = ktp.InstalledSoulVerifier(POLICY, product, "sha256")
        self.environment = ktp.InstalledEnvironmentVerifier(
            POLICY, SensorNetwork(product), "sha256", SENSORS, ambient_verifier=self.ambient)
        self.standing = ktp.InstalledStandingVerifier(
            POLICY, History(product), "sha256", require_resilience_history=True, repair_verifier=self.repair, zone_mass=ZONE_MASS)
        self.demand = ktp.InstalledDemandVerifier(POLICY, canonical(SUPPLIER), canonical(SUPPLIER_CHECK), Calendar(), "sha256")
        self.classifier = ktp.InstalledDemandClassifier(POLICY, product, "sha256", canonical(CLASSIFIER))
        self.readiness = ReadinessRegistry(product)
        self.supervision = SupervisionDesk(product)
        # No identity root is presented, so the agent gets no credit for one.
        self.roots = ktp.select_assessed_roots((), algorithm="sha256", evaluated_at=product.now, context_bytes=canonical(dict(
            subject=action["actor"], subject_profile="software", generation=4, lineage="independent",
            hop_bound=DECLARATION["external_root"]["hop_bound"], deployment_digest=digest(DECLARATION))))
        key = product.public("oracle", issuer=ORACLE, zone=ZONE, role="trust-proof-oracle")
        self.proofs = ktp.InstalledProofVerifier(
            ktp.native_schema_bundle(), canonical({"oracle": key}), canonical(dict(
                issuer=ORACLE, audience=action["audience"], zone=ZONE, subject=action["actor"], subject_kind="software_agent",
                ring_depth=0, required_ceilings=dict(zone_mass=ktp.wire_number(ZONE_MASS.ceiling)))),
            ("EdDSA",), ktp.RootProofBinding(self.roots, ZONE, "missing"), revocation_source=product.is_revoked)

    def core(self):
        """Calculate what the agent can do now, and what the action asks."""
        action, now = self.product.action, self.product.now
        facts = dict(actual_operation=action, evaluated_at=now)
        demand = self.classifier.classify(self.demand.evaluate(b"no answer", clock_healthy=True, **facts), **facts)
        standing = self.standing.evaluate(b"history", roots=self.roots, **facts)
        context = ktp.NativeCoreContext(
            POLICY, canonical(action), now, "sha256", repair_profile_bytes=self.repair.profile_bytes,
            ambient_profile_bytes=self.ambient.profile_bytes, sensor_config_bytes=SENSORS)
        core = ktp.project_classified_native_core(
            self.soul.evaluate(**facts), standing=standing, context=context, demand=demand,
            environment=self.environment.evaluate(b"readings", evaluated_at_ms=now * 1000, clock_healthy=True, **facts),
            boundary=self.boundary.evaluate(clock_healthy=True, **facts))
        return core, standing, context, demand

    def assess(self, operation_bytes, *, evaluated_at):
        """The evaluator asks again at the moment of the decision."""
        return self.core()[0], "Write (logs)"

    def evaluate(self, *, approvals=()):
        product, now = self.product, self.product.now
        core, standing, context, demand = self.core()
        # The Oracle signs what the agent can do. The proof lives for seconds.
        claims = ktp.NativeCoreClaimsSource(core, standing, context, canonical(dict(
            iss=ORACLE, aud=product.action["audience"], jti="proof-1", exp=now + 8, zone=ZONE, advancement_floor=0)),
            "missing", None)
        proof = ktp.InstalledProofIssuer(claims, product, self.proofs, "EdDSA", "oracle").issue(now=now, clock_healthy=True).compact
        # The geometry compares that with the action: how much room is left, and who must watch.
        source = ktp.NativeGeometrySource(claims, demand, proof, self.proofs, canonical(GEOMETRY), Grants(), "decision-1", True)
        geometry, request = source.produce(evaluated_at=now), source.request_bytes

        class Invocation:
            """What your entry point really received."""
            def reconstruct(self, evidence, *, evaluated_at):
                return request

        evaluator = ktp.InstalledNativeEvaluationVerifier(
            ktp.InstalledRequestAssociationVerifier(Invocation(), self.proofs, product, "sha256"),
            ktp.InstalledReadinessDecisionVerifier(
                ktp.InstalledReadinessVerifier(POLICY, canonical(READINESS), self.readiness, 1, ZONE), self.proofs, None),
            ktp.InstalledGeometryVerifier(source, self.proofs, "sha256"), now, now + 6,
            boundary_verifier=self.boundary, repair_verifier=self.repair, ambient_verifier=self.ambient, software_source=self,
            zone_mass=ZONE_MASS, software_requesters=(product.action["subject"],), hibernation_source=product.hibernation,
            supervision_verifier=ktp.InstalledSupervisionVerifier(
                POLICY, canonical(SUPERVISION), self.supervision, self.supervision, "sha256"))
        association = canonical(dict(
            version="request-proof-association-v1", proof_jti="proof-1",
            request_digest=ktp.digest_canonical_request(json.loads(request), algorithm="sha256"),
            proof_digest=ktp.digest_complete_proof(proof, algorithm="sha256")))
        return evaluator.verify(
            request, association, proof, decision_bytes=self.readiness.decide(proof),
            attestation_bytes=canonical(self.readiness.attestation), invocation_evidence=b"the received call", now=now,
            clock_healthy=True, geometry_body_bytes=geometry, supervision_statements=approvals)


def decide(title, *, demand, readings=None, approved=False):
    evaluator = Evaluator(Product(ACTION, demand, readings or {}))
    result = evaluator.evaluate(approvals=evaluator.supervision.approve() if approved else ())
    print(f"{title}: {result.reason} ({result.supervision})")
    return result


def main():
    first = decide("A small action", demand=20)
    decide("The same action while the zone is under attack", demand=20, readings=dict(adversarial_pressure=95, trust_trend=80))
    decide("A larger action", demand=27)
    decide("The larger action with an approval", demand=27, approved=True)
    print("Not installed here:", ", ".join(first.checks_not_installed))


if __name__ == "__main__":
    main()
