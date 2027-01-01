"""One small installed deployment, from raw evidence to a native evaluation.

Every arithmetic, signature and binding step is production code. Only the
external sources (history, sensors, Soul registry, authority, keys) are modeled,
and each is an attribute a test can change before calling evaluate().
"""
import base64
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path


NOW = 1000
EVALUATOR = "urn:ktp:evaluator:test"
ZONE = "zone:alpha"
CLASSIFIER = dict(id="urn:ktp:classifier:native-fixture", version="test-v1",
                  unit="urn:ktp:unit:action-risk-points", formula="declared fixture demand")
SAME = object()  # The live reading finds what the issuer found.
ORDINARY_HISTORY = ((37, 0.9, "CRISIS", 0.8), (120, 0.75, "SEVERE", 0.5))


def digest(value):
    import rfc8785
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def segment(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def history(*groups):
    return [dict(attestation_id=f"act-{group}-{index}", friction=friction, friction_category=category,
                 action_risk=risk, outcome="success")
            for group, (count, friction, category, risk) in enumerate(groups) for index in range(count)]


def never_revoked(*, issuer, zone, jti, evaluated_at):
    """Model a current revocation list that holds no proof."""
    from kinetic_trust_library import AuthenticatedProofStatus
    return AuthenticatedProofStatus(issuer, zone, jti, evaluated_at, False)


def never_hibernated(*, actor, zone, evaluated_at):
    """Model the stored state of an agent whose score was never below 22."""
    from kinetic_trust_library import AuthenticatedHibernationState, HibernationState
    return AuthenticatedHibernationState(actor, zone, evaluated_at, HibernationState(False, None, evaluated_at - 5))


class NativeDeployment:
    def __init__(self, *, edit=None, thresholds=dict(veto=0, assisted_floor=.05, metacognitive_floor=.1, allow=.2),
                 federated=False, level=2, generation=7, requester=None, human_level=None):
        import rfc8785
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from tests.unit.core._v3_declaration_fixture import complete_core_declaration

        self.now = NOW
        self.delay = 0  # Seconds between issuing a proof and evaluating it.
        self.previous_measurement = None
        self.vectors = json.loads((Path(__file__).parents[3] / "spec/proposals/demand-supplier-v1.json").read_text())
        self.generation = generation
        self.lineage = "sponsored" if generation < 3 else "independent" if generation < 7 else "guarantor"
        family = "acme" if generation < 3 else f"{generation}gen"
        self.operation = dict(self.vectors["operation"], actor=f"agent:{self.lineage}:{family}:optimized:a1b2c3d4")
        self.software_requesters = () if requester is not None else (self.operation["subject"],)
        if requester is not None:
            self.operation["subject"] = requester
        self.private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.key = dict(kid="fixture-key", alg="EdDSA", kty="OKP", crv="Ed25519", revoked=False,
                        not_before=800, not_after=2000,
                        x=segment(self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)))
        self.level = level
        self.deployment = complete_core_declaration(deepcopy(self.vectors["deployment_profile"]), self.operation)
        self._declare_readiness()
        from tests.unit.core._v3_human_fixture import human_fixture
        self.human_level = level if human_level is None else human_level
        self.human_evidence = human_fixture(self.operation, ZONE, self.human_level)
        profile = self.human_evidence["profile"]
        self.deployment["human_policy"] = dict(
            mode="operation-eligibility-v1", profile_id=profile["profile_id"], version=profile["version"], digest=digest(profile))
        if edit is not None:
            edit(self.deployment)
        self.raw = rfc8785.dumps(self.deployment)
        self.thresholds = thresholds
        # Modeled current evidence.
        self.history = history(*ORDINARY_HISTORY)
        self.stress = {}
        self.demand = 20
        self.readiness_expires_at, self.readiness_evaluated_at = 1007, None  # None: when it is used
        self.soul = "clear"
        self.live_soul = None
        self.live_demand = None
        self.live_history = None
        self.live_stress = None
        self.action_class = "Write (logs)"
        self.zone_mass = 95  # The zone's Mass Ceiling; None when the zone defines none.
        self.additional_ceilings = {}
        self.live_additional_ceilings = None
        self.live_generation = None
        # What this agent owes as a sponsor; None when nobody asks. A foreign agent owes it at home.
        self.sponsor_obligations = None if federated else ()
        self.obligations_lifetime, self.obligations_zone = 100, ZONE
        self.live_sponsor_obligations = self.live_obligations_lifetime = self.live_obligations_zone = SAME
        self.prior = "stable"
        self.federation = None
        self.federation_state = None
        if federated:
            from tests.unit.core.test_v3_federation import fixture as federation_fixture
            policy, state, _, profile, _ = federation_fixture(self.operation, self.deployment, NOW, ZONE)
            profile["standing_binding"] = "admission-digest-ceiling-v1"
            state["profile_digest"] = digest(profile)
            self.federation_state = state
            self.federation = replace(policy, profile_bytes=rfc8785.dumps(profile))
        from tests.unit.core._v3_breach_fixture import breach_free_zone
        self.zone = breach_free_zone(self.operation, self.deployment, now=NOW, zone=ZONE)
        self.live_breach = None
        self.hibernation = None  # The stored state; an agent that never hibernated by default.
        self.revoked = False
        self.live_revoked = False  # Whether the proof is revoked once it is issued.
        self.instrument = None
        self.instrument_bytes = None  # Replaces the encoded instrument when set.
        self.instrument_events = ()
        self.posting = {}  # What the registry established when the bond was posted.
        self.sponsor = None
        self.breach_policy = True  # Whether the breach rule is checked for a bond's root.
        self.human = None
        self.human_claims = None
        self.accepted = None  # Requests accepted so far; None when the test does not care.
        self.supervision = None  # Who supervises a middle level; nobody by default.
        self.supervision_evidence = {}  # What the caller of the evaluation adds about supervision.

    def attest(self):
        """Model a current external attestation at full strength."""
        self.instrument = dict(
            id="attestation-1", kind="external_attestation", subject=self.operation["actor"], issuer="urn:fixture:attestor",
            start_time=900, end_time=2000, chain_length=1, root_person="person:root",
            terminator=dict(kind="employer", reference="urn:fixture:employer"),
            inputs=dict(exposure_class="fixture liability", declared_exposure=100, anchored_capacity=100))

    def bond(self, sponsor):
        """Model a signed bond that names this agent's sponsor."""
        self.sponsor = sponsor
        self.instrument = dict(
            id="bond-1", kind="sponsorship_bond", subject=self.operation["actor"], issuer=sponsor,
            start_time=900, end_time=2000, chain_length=1, root_person="person:root",
            terminator=dict(kind="employer", reference="urn:fixture:employer"),
            inputs=dict(sponsor_e_base=80, stake_percentage=20))

    def expire_delegation(self, expires_at):
        """Shorten the modeled delegation and record it as the current one."""
        import rfc8785
        delegation = self.human_evidence["claims"]["delegations"][0]
        delegation.update(expires_at=expires_at, version=2)
        self.human_evidence["context"]["active_delegations"][delegation["delegation_id"]] = digest(delegation)
        self.human_claims = rfc8785.dumps(self.human_evidence["claims"])

    def require_human_eligibility(self):
        """Install the eligibility check with modeled, currently qualifying evidence."""
        import rfc8785
        from kinetic_trust_library.v3.human_eligibility import AuthenticatedHumanContext, InstalledHumanEligibilityVerifier
        modeled = self.human_evidence

        class Source:
            def resolve(self, **kwargs):
                return AuthenticatedHumanContext(*(rfc8785.dumps(modeled[n]) for n in ("request", "context")), b"fixture-human")

        self.human = InstalledHumanEligibilityVerifier(
            self.raw, rfc8785.dumps(modeled["profile"]), Source(), self.human_level, ZONE, "service-recovery")
        self.human_claims = rfc8785.dumps(modeled["claims"])

    # Installed readiness policy and evidence.
    def _declare_readiness(self):
        operation = self.operation
        label = lambda name: digest({"fixture": name})
        scope = dict(zone_id=ZONE, resource_id=operation["resource"], environment_digest=label("environment"),
                     parameters_digest=digest(operation["parameters"]))
        self.readiness_profile = dict(
            profile_version="ktp-readiness-profile-v1", profile_id="fixture-readiness", version=2, conformance_level=self.level,
            assessor_registry_digest=label("registry"),
            operations=[dict(operation_id=operation["operation"], scope=scope, assessment_spec_digest=label("spec"),
                             max_age_seconds=300, required_checks=["rollback"], assessor_ids=["assessor-1"])])
        self.deployment["standing_policy"] = dict(
            mode="history-with-scoped-readiness-v1", profile_id="fixture-readiness", version=2,
            digest=digest(self.readiness_profile))
        self.readiness_subject = dict(
            agent_id=operation["actor"], lineage_id="fixture-lineage",
            **{name + "_digest": label(name) for name in
               ("software", "model", "configuration", "toolchain", "permissions")})
        self.scope = scope

    def _signed_record(self, record, kid, purpose):
        import rfc8785
        head = segment(rfc8785.dumps(dict(alg="EdDSA", kid=kid, typ=purpose)))
        message = f"{head}.{segment(rfc8785.dumps(record))}".encode("ascii")
        return dict(record, signature=message.decode("ascii") + "." + segment(self.private.sign(message)))

    def _readiness(self):
        import rfc8785
        from kinetic_trust_library.v3.installed_readiness import AuthenticatedReadinessContext, InstalledReadinessVerifier
        label = lambda name: digest({"fixture": name})
        operation = self.operation
        common = dict(deployment_profile_digest=digest(self.deployment),
                      readiness_profile_digest=digest(self.readiness_profile))
        request = dict(request_id=operation["request_id"], subject=self.readiness_subject,
                       operation_id=operation["operation"], scope=self.scope, **common)
        challenge = dict(challenge_id="challenge-1", nonce=segment(bytes(range(32))), issued_at=900)
        attestation = self._signed_record(dict(
            attestation_version="ktp-readiness-attestation-v1", attestation_id="attestation-1",
            subject=self.readiness_subject, readiness_epoch=3, operation_id=operation["operation"], scope=self.scope,
            challenge=challenge, assessment_spec_digest=label("spec"),
            checks=[dict(check_id="rollback", observed_at=920, evidence_digest=label("rollback"))],
            assessed_at=940, issued_at=945, expires_at=1220, assessor_id="assessor-1", outcome="passed", **common),
            "assessor-key", "ktp-readiness-attestation-v1")
        keys = {kid: dict(self.key, kid=kid, subject=subject, zone_id=ZONE, purpose=purpose)
                for kid, subject, purpose in (
                    ("assessor-key", "assessor-1", "ktp-readiness-attestation-v1"),
                    ("decision-key", "oracle-1", "ktp-readiness-decision-v1"))}
        state = dict(profile_id="fixture-readiness", profile_digest=digest(self.readiness_profile),
                     deployment_profile_digest=digest(self.deployment), assessor_registry_digest=label("registry"),
                     minimum_profile_version=2, readiness_epoch=3, active_attestation_digest=digest(attestation),
                     challenge=challenge, checked_at=self.now, status="active")

        class Source:
            def resolve(self, **kwargs):
                return AuthenticatedReadinessContext(*(rfc8785.dumps(v) for v in (request, state, keys)))

        def decide(compact):
            return self._signed_record(dict(
                decision_version="ktp-readiness-decision-v1", request_digest=digest(request),
                proof_digest="sha256:" + hashlib.sha256(compact.encode("ascii")).hexdigest(),
                attestation_digest=digest(attestation), readiness_epoch=3, evaluated_at=self.readiness_evaluated_at or self.now,
                expires_at=self.readiness_expires_at, issuer_id="oracle-1", **common), "decision-key", "ktp-readiness-decision-v1")

        return (InstalledReadinessVerifier(self.raw, rfc8785.dumps(self.readiness_profile), Source(), self.level, ZONE),
                rfc8785.dumps(attestation), decide)

    # Production Core over the modeled evidence.
    def zone_mass_policy(self):
        from kinetic_trust_library import InstalledZoneMassCeiling
        return None if self.zone_mass is None else InstalledZoneMassCeiling(ZONE, self.zone_mass)

    def standing_verifier(self, adapter=None, *, live=False):
        """Return the installed standing policy; without an adapter it can only be inspected."""
        from unittest.mock import Mock
        from kinetic_trust_library.v3.installed_standing import InstalledStandingVerifier
        from tests.unit.core._v3_sponsor_obligations import obligations_policy

        def current(name):
            changed = getattr(self, "live_" + name)
            return changed if live and changed is not SAME else getattr(self, name)
        owed = current("sponsor_obligations")
        return InstalledStandingVerifier(
            self.raw, Mock() if adapter is None else adapter, "sha256", require_resilience_history=True,
            federation_verifier=self.federation, repair_verifier=self.zone.repair, zone_mass=self.zone_mass_policy(),
            sponsor_obligations_verifier=None if owed is None else obligations_policy(
                owed, deployment=self.deployment, zone=current("obligations_zone"), lifetime=current("obligations_lifetime")))

    def roots(self, at=None):
        import rfc8785
        from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
        from kinetic_trust_library.v3.installed_root import AuthenticatedRootInstrument, InstalledRootVerifier
        events, bonded = self.instrument_events, self.instrument is not None and self.instrument["kind"] == "sponsorship_bond"
        posting = dict(dict(issuer_zone=ZONE, sponsor_ial=3, sponsor_commitments=()), **self.posting) if bonded else {}

        class Registry:
            def verify(self, evidence, **kwargs):
                return AuthenticatedRootInstrument(evidence, events, **posting)

        context, policy = dict(
            subject=self.operation["actor"], subject_profile="software", generation=self.generation, lineage=self.lineage,
            hop_bound=self.deployment["external_root"]["hop_bound"], deployment_digest=digest(self.deployment)), None
        if bonded and self.breach_policy:
            from tests.unit.core._v3_breach_policy import breach_policy
            policy, context["sponsorship_repair_profile_digest"] = breach_policy(
                self.instrument, deployment=self.deployment, zone=ZONE)
        facts = dict(context_bytes=rfc8785.dumps(context), evaluated_at=self.now if at is None else at)
        candidates = () if self.instrument is None else (
            InstalledRootVerifier(Registry(), "sha256", sponsorship_repair_verifier=policy).evaluate(
                self.instrument_bytes or rfc8785.dumps(self.instrument), **facts),)
        return select_assessed_roots(candidates, algorithm="sha256", **facts)

    def core(self, *, live=False):
        import rfc8785
        from kinetic_trust_library.v3.core_projection import NativeCoreContext, project_classified_native_core
        from kinetic_trust_library.v3.demand_classification import InstalledDemandClassifier
        from kinetic_trust_library.v3.installed_demand import DemandVerificationFailure, InstalledDemandVerifier
        from kinetic_trust_library.v3.installed_soul import AuthenticatedSoulResponse, InstalledSoulVerifier
        from kinetic_trust_library.v3.installed_standing import AuthenticatedStandingEvidence
        from tests.unit.core._v3_declaration_fixture import fixture_boundary, read_sensors, sensor_configurations

        def current(name):
            changed = getattr(self, "live_" + name)
            return changed if live and changed is not None else getattr(self, name)

        soul_state, stress, demand, acts = (current(n) for n in ("soul", "stress", "demand", "history"))
        operation, deployment = self.operation, self.deployment
        veto = rfc8785.dumps(dict(soul=1, constraint_type="ocap", authority="urn:ktp:authority:fixture"))
        additional, generation = (current(n) for n in ("additional_ceilings", "generation"))

        class Soul:
            def query(self, *, required_frameworks, **kwargs):
                return tuple(AuthenticatedSoulResponse(name, soul_state, b"fixture-soul",
                                                       veto if soul_state == "veto" else None)
                             for name in required_frameworks)

        class Standing:
            def verify(self, *args, **kwargs):
                body = dict(subject=operation["actor"], generation=generation, identity_assurance_level=3,
                            trajectory_length=20000, resilience_history=acts, additional_ceilings=additional)
                return AuthenticatedStandingEvidence(rfc8785.dumps(dict(body, peer_score=0)))

        class Demand:
            def verify(self, *args, **kwargs):
                raise DemandVerificationFailure("the fixture selects the conservative reading")

            def classify(self, *args, **kwargs):
                return demand

        facts = dict(actual_operation=operation, evaluated_at=self.now)
        assessed = InstalledDemandVerifier(
            self.raw, rfc8785.dumps(self.vectors["supplier_profile_payload"]),
            rfc8785.dumps(self.vectors["verification_profile_payload"]), Demand(), "sha256",
        ).evaluate(b"unavailable", clock_healthy=True, **facts)
        classified = InstalledDemandClassifier(self.raw, Demand(), "sha256", rfc8785.dumps(CLASSIFIER)).classify(
            assessed, **facts)
        standing = self.standing_verifier(Standing(), live=live).evaluate(
            b"fixture-standing", roots=self.roots(), **facts)
        context = NativeCoreContext(
            self.raw, rfc8785.dumps(operation), self.now, "sha256",
            repair_profile_bytes=self.zone.repair.profile_bytes, ambient_profile_bytes=self.zone.ambient.profile_bytes,
            sensor_config_bytes=sensor_configurations(deployment),
            federation_profile_bytes=None if self.federation is None else self.federation.profile_bytes)
        core = project_classified_native_core(
            InstalledSoulVerifier(self.raw, Soul(), "sha256").evaluate(**facts), standing=standing,
            environment=read_sensors(deployment, operation, self.now, stress, ambient_verifier=self.zone.ambient),
            context=context, demand=classified, boundary=fixture_boundary(deployment, operation, self.now))
        return core, standing, context, classified

    def proof_verifier(self, roots):
        import rfc8785
        from kinetic_trust_library.v3.complete_proof_verifier import InstalledProofVerifier
        from kinetic_trust_library.v3.native_proof_profile import RootProofBinding, native_schema_bundle
        from kinetic_trust_library.v3.wire_precision import wire_number

        def revocations(**question):
            return replace(never_revoked(**question), revoked=self.revoked)

        def rooted(payload, now):
            """Answer from the given roots, and from the registry for any other second."""
            current = roots if now == issued_at else self.roots(now)
            return RootProofBinding(current, ZONE, self.no_credit_reason(current))(payload, now)
        issued_at = self.now
        key = dict(self.key, issuer="https://oracle.example.com", zone=ZONE, role="trust-proof-oracle")
        return InstalledProofVerifier(
            native_schema_bundle(), rfc8785.dumps({key["kid"]: key}), rfc8785.dumps(dict(
                issuer=key["issuer"], audience=self.operation["audience"], zone=ZONE, subject=self.operation["actor"],
                subject_kind="software_agent", ring_depth=0,
                required_ceilings={} if self.zone_mass is None else {"zone_mass": wire_number(self.zone_mass)})),
            ("EdDSA",), rooted if self.delay else RootProofBinding(roots, ZONE, self.no_credit_reason(roots)),
            revocation_source=revocations)

    @staticmethod
    def no_credit_reason(roots):
        """Name why the modeled registry gives no root credit."""
        if roots.selected is not None or not roots.candidates:
            return "missing"
        return json.loads(roots.candidates[0].projection_bytes)["reason"]

    def claims(self):
        import rfc8785
        from kinetic_trust_library.v3.core_claims import NativeCoreClaimsSource
        core, standing, context, classified = self.core()
        metadata = dict(iss="https://oracle.example.com", aud=self.operation["audience"], jti="native-fixture-proof",
                        exp=1007 if self.federation else 1008, zone=ZONE, advancement_floor=0)
        if self.sponsor is not None:
            metadata["sponsor"] = self.sponsor
        return NativeCoreClaimsSource(core, standing, context, rfc8785.dumps(metadata),
                                      self.no_credit_reason(standing.roots), self.previous_measurement), classified

    def issue(self, claims=None):
        from kinetic_trust_library.v3.native_issuance import InstalledProofIssuer
        claims = self.claims()[0] if claims is None else claims
        return InstalledProofIssuer(claims, self, self.proof_verifier(claims.standing.roots), "EdDSA",
                                    self.key["kid"]).issue(now=self.now, clock_healthy=True)

    def sign(self, signing_input, **kwargs):
        return self.private.sign(signing_input)

    def geometry_profile(self):
        profile = dict(
            id="urn:ktp:profile:native-fixture", release="unreleased-v3.0.0", evaluator=EVALUATOR,
            core_deployment_digest=digest(self.deployment), numeric_convention="exact-decimal-boundaries-binary64-margin-v1",
            constraint_policy="retain-grant-and-prior-v1", input_order="layer-then-name-v1",
            sources={name: "urn:ktp:source:" + name for name in ("soul", "core", "environment", "demand", "authority")},
            magnitudes={"max_calls": {"unit": "calls", "direction": "maximum"}}, thresholds=self.thresholds,
            ambient_repair_profile_digest=digest(self.zone.ambient_profile))
        if self.federation is not None:
            profile["federation_profile_digest"] = digest(json.loads(self.federation.profile_bytes))
        return profile

    def geometry(self, claims, classified, compact, verifier):
        import rfc8785
        from kinetic_trust_library.v3.native_geometry import AuthenticatedGeometryAuthority, NativeGeometrySource
        prior = self.prior

        class Authority:
            def verify(self, **kwargs):
                return AuthenticatedGeometryAuthority(rfc8785.dumps(dict(
                    prior=dict(state="observed", supervision=prior, ceilings={"max_calls": 8}),
                    grant=dict(state="observed", ceilings={"max_calls": 10}))), b"fixture-grant")

        return NativeGeometrySource(claims, classified, compact, verifier, rfc8785.dumps(self.geometry_profile()),
                                    Authority(), "native-decision", True)

    @staticmethod
    def core_trust(result):
        """Read the effective trust that the signed proof carries."""
        raw = result.association.proof_verification.authenticated_payload_bytes
        return json.loads(raw)["ktp"]["e_trust"]

    def threshold_policy(self):
        """Model two of three Oracles signing exactly what is asked of them."""
        from kinetic_trust_library.v3.threshold_assurance import (
            AuthenticatedThresholdParticipation, InstalledThresholdPolicy)

        fixture = self

        class Participation:
            def verify(self, binding):
                return AuthenticatedThresholdParticipation(binding, ("oracle-1", "oracle-2"), fixture.now + 8)

        return InstalledThresholdPolicy(
            "urn:fixture:standard-threshold", ("oracle-1", "oracle-2", "oracle-3"), 2, Participation())

    def evaluate(self, *, change_geometry=None, change_policy=None):
        """Issue, bind and evaluate; change_geometry edits the unsigned local body."""
        import rfc8785
        from kinetic_trust_library.v3.boundary import AuthenticatedBoundaryContext, InstalledBoundaryVerifier
        from kinetic_trust_library.v3.geometry_verifier import AuthenticatedGeometryReproduction, InstalledGeometryVerifier
        from kinetic_trust_library.v3.native_evaluation import InstalledNativeEvaluationVerifier
        from kinetic_trust_library.v3.readiness_decision import InstalledReadinessDecisionVerifier
        from kinetic_trust_library.v3.request_association import InstalledRequestAssociationVerifier
        from kinetic_trust_library.v3.request_binding import digest_canonical_request, digest_complete_proof
        from tests.unit.core._v3_declaration_fixture import fixture_boundary

        self.now = NOW
        claims, classified = self.claims()
        self.revoked = False
        self.issued = self.issue(claims)
        self.revoked = self.live_revoked
        if self.live_breach is not None:
            self.zone.repair_state["breaches"].append(self.live_breach)
        compact = self.issued.compact
        verifier = self.proof_verifier(claims.standing.roots)
        source = self.geometry(claims, classified, compact, verifier)
        body = source.produce(evaluated_at=self.now)
        if change_geometry is not None:
            edited = json.loads(body)
            change_geometry(edited)
            body = rfc8785.dumps(edited)
        self.body = json.loads(body)
        issued_at, self.now = self.now, self.now + self.delay
        request_bytes = source.request_bytes

        class Reproduction:
            def reproduce(self, *, evaluated_at):
                return AuthenticatedGeometryReproduction(body, request_bytes, compact, True)

        class Invocation:
            def reconstruct(self, *args, **kwargs):
                return request_bytes

        class Replay:
            def reserve(replay, **kwargs):
                scope = json.dumps(kwargs, sort_keys=True, default=repr)
                if self.accepted is None:
                    return "RB_BOUND"
                if scope in self.accepted:
                    return "RB_REPLAY"
                self.accepted.add(scope)
                return "RB_BOUND"

        fixture = self

        class Software:
            def assess(self, operation_bytes, *, evaluated_at):
                return fixture.core(live=True)[0], fixture.action_class

        def hibernation(**question):
            fixture.asked_hibernation = question
            stored = never_hibernated(**question)
            return stored if fixture.hibernation is None else replace(stored, previous=fixture.hibernation)

        boundary_state = fixture_boundary(self.deployment, self.operation, self.now).authenticated_state_bytes

        class Boundary:
            def resolve(self, **kwargs):
                return AuthenticatedBoundaryContext(boundary_state, b"fixture-boundary")

        readiness, attestation, decide = self._readiness()
        policy = InstalledNativeEvaluationVerifier(
            InstalledRequestAssociationVerifier(Invocation(), verifier, Replay(), "sha256"),
            InstalledReadinessDecisionVerifier(
                readiness, verifier, self.threshold_policy() if self.level == 2 else None),
            InstalledGeometryVerifier(Reproduction(), verifier, "sha256"), issued_at, 1006,
            boundary_verifier=InstalledBoundaryVerifier(self.raw, Boundary(), "sha256"),
            repair_verifier=self.zone.repair, ambient_verifier=self.zone.ambient,
            federation_verifier=self.federation, software_source=Software(), zone_mass=self.zone_mass_policy(),
            human_verifier=self.human, software_requesters=self.software_requesters, hibernation_source=hibernation,
            supervision_verifier=None if self.supervision is None else self.supervision.verifier)
        if change_policy is not None:
            policy = change_policy(policy)
        association = rfc8785.dumps(dict(
            version="request-proof-association-v1",
            request_digest=digest_canonical_request(json.loads(request_bytes), algorithm="sha256"),
            proof_digest=digest_complete_proof(compact, algorithm="sha256"), proof_jti="native-fixture-proof"))
        self.policy = policy
        decision = rfc8785.dumps(decide(compact))
        # The same evaluator can be asked again, after a test has changed what it finds.
        self.again = lambda: policy.verify(
            request_bytes, association, compact, decision_bytes=decision,
            attestation_bytes=attestation, invocation_evidence=b"fixture-invocation", now=self.now, clock_healthy=True,
            geometry_body_bytes=body, human_claims_bytes=self.human_claims, **self.supervision_evidence)
        return self.again()
