"""Modeled supervisors with real test signatures. Their identity and authority are modeled."""
import base64
import hashlib

SELF, PEER, OTHER_PEER, OFFICER = "self", "urn:peer:one", "urn:peer:two", "urn:officer:one"
KINDS = dict(metacognitive="self_check", assisted="consensus", regulated="approval")


def participant(name, level="assisted", kind="automated"):
    return dict(id=name, kind=kind, capability=KINDS[level])


class Supervising:
    """One deployment's supervision policy, its source and its signing supervisors."""

    def __init__(self, operation, deployment, *, now=1000, zone="zone:alpha", assisted=(PEER, OTHER_PEER), regulated=(OFFICER,),
                 human=None, algorithm="sha256"):
        from kinetic_trust_library.v3.demand_operation import digest_demand_operation
        from kinetic_trust_library.v3.demand_supplier import _digest
        self.operation, self.deployment, self.now, self.human, self.algorithm = operation, deployment, now, human, algorithm
        kinds = {} if human is None else {human["request"]["actor_id"]: "human"}
        self.profile = dict(
            id="urn:fixture:supervision", version=1, zone_id=zone, deployment_digest=_digest(deployment, algorithm),
            participants=dict(assisted=[participant(name, "assisted", kinds.get(name, "automated")) for name in assisted],
                              regulated=[participant(name, "regulated", kinds.get(name, "automated")) for name in regulated]),
            maximum_statement_seconds=600, human_operation=None if human is None else human["request"]["operation_id"],
            monitoring_scope="urn:fixture:scope:report-writes", response_authority="urn:fixture:on-call",
            conflict_policy_id="urn:fixture:no-shared-control")
        self.binding = dict(operation_digest=digest_demand_operation(operation, algorithm=algorithm), actor=operation["actor"],
                            cnf_jkt="proof-key", grant_digest=_digest({"grant": "current"}, algorithm), topology_epoch=5)
        self.state, self.changes, self.standing, self.asked = {}, {}, {}, []
        self.unavailable, self.signers = False, {}

    def key(self, name):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(name.encode()).digest())

    def required(self, level):
        return () if level == "metacognitive" else tuple(item["id"] for item in self.profile["participants"][level])

    # The product's source.
    def resolve(self, *, deployment_profile_bytes, profile_bytes, operation_bytes, level, evaluated_at):
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        from kinetic_trust_library.v3.supervision_evidence import AuthenticatedSupervisionContext, SupervisionUnavailable
        self.asked.append(level)
        if self.unavailable:
            raise SupervisionUnavailable()
        state = dict(self.binding, deployment_digest=self.profile["deployment_digest"], profile_digest=_digest(self.profile, self.algorithm),
                     level=level, checked_at=evaluated_at, expires_at=evaluated_at + 100,
                     participants={name: self.standing.get(name, dict(authorized=True, independent=True))
                                   for name in self.required(level)}) | self.state
        return AuthenticatedSupervisionContext(rfc8785.dumps(state), b"fixture grants and roster")

    # The product's signature check.
    def verify(self, statement_bytes, *, participant_id, **facts):
        from cryptography.exceptions import InvalidSignature
        from kinetic_trust_library.v3.demand_supplier import _digest
        from kinetic_trust_library.v3.supervision_evidence import AuthenticatedSupervisionStatement, SupervisionInvalid
        try:
            signer, payload, signature = (base64.b64decode(part) for part in statement_bytes.split(b"."))
            self.key(signer.decode()).public_key().verify(signature, payload)
        except (ValueError, InvalidSignature) as error:
            raise SupervisionInvalid() from error
        name = signer.decode()
        return AuthenticatedSupervisionStatement(**dict(dict(
            payload_bytes=payload, evidence_bytes=b"fixture key registry", key_id="proof-key" if name == SELF else "key:" + name,
            participant_id=self.operation["actor"] if name == SELF else name,
            profile_digest=_digest(self.profile, self.algorithm)), **self.signers.get(name, {})))

    def payload(self, name, level, /, **changes):
        return dict(dict(self.binding, kind=KINDS[level], level=level, favorable=True, zone_id=self.profile["zone_id"],
                         participant_id=self.operation["actor"] if name == SELF else name,
                         iat=self.now - 60, exp=self.now + 60, jti="statement:" + name), **changes)

    def sign(self, name, level, /, **changes):
        import rfc8785
        payload = rfc8785.dumps(self.payload(name, level, **changes))
        return b".".join(base64.b64encode(part) for part in (name.encode(), payload, self.key(name).sign(payload)))

    def statements(self, level, /, **changes):
        """Return the statement of everyone whom this level asks."""
        if level == "metacognitive":
            return ((self.operation["actor"], self.sign(SELF, level, **changes)),)
        return tuple((name, self.sign(name, level, **changes)) for name in self.required(level))

    def eligibility(self):
        """Return the installed check of a person's eligibility to supervise."""
        import rfc8785
        from kinetic_trust_library.v3.human_eligibility import AuthenticatedHumanContext, InstalledHumanEligibilityVerifier
        modeled = self.human
        if modeled is None:
            return None

        class Source:
            def resolve(self, **facts):
                modeled["asked"] = facts["operation_bytes"]
                return AuthenticatedHumanContext(*(rfc8785.dumps(modeled[name]) for name in ("request", "context")), b"fixture-human")
        return InstalledHumanEligibilityVerifier(rfc8785.dumps(self.deployment), rfc8785.dumps(modeled["profile"]), Source(), 2,
                                                 self.profile["zone_id"], "service-recovery")

    def claims(self):
        import rfc8785
        return () if self.human is None else ((self.human["request"]["actor_id"], rfc8785.dumps(self.human["claims"])),)

    @property
    def verifier(self):
        import rfc8785
        from kinetic_trust_library.v3.supervision_evidence import InstalledSupervisionVerifier
        return InstalledSupervisionVerifier(rfc8785.dumps(self.deployment), rfc8785.dumps(self.profile), self, self, self.algorithm,
                                            self.eligibility())

    def evaluate(self, level, /, statements=None, *, claims=None, healthy=True, **changes):
        return self.verifier.evaluate(
            self.statements(level, **changes) if statements is None else statements, level=level, actual_operation=self.operation,
            evaluated_at=self.now, clock_healthy=healthy, human_claims=self.claims() if claims is None else claims)


def person_who_supervises(operation, level="regulated", name="urn:person:supervisor", zone="zone:alpha"):
    """Model evidence that one person may supervise exactly this kind of action."""
    from tests.unit.core._v3_human_fixture import human_fixture
    return human_fixture(dict(operation, subject=name, actor=name, operation="urn:operation:supervise", parameters=dict(
        level=level, operation=operation["operation"], parameters=operation["parameters"])), zone)
