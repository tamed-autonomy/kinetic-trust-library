"""Evidence that a middle supervision level was satisfied for one exact action.

KTP-ENFORCE lets an action proceed only "after the returned supervision
requirements are satisfied". The Kinetic Envelope names what each level asks:
the agent's own check, a human or peer consensus, or an external authorization.
The RFC defines no form for this evidence, so the statement is this package's.

The installed source authenticates the current roster, grants, conflicts of
interest and proof key. The statement adapter authenticates each signature.
Evidence never lowers a level, adds capacity or answers another gate.
"""
from dataclasses import dataclass

from kinetic_trust_library.errors import ProofFormatError, ValidationError

from .demand_operation import canonical_demand_operation_bytes, digest_demand_operation
from .demand_supplier import _digest
from .execution_observation import _digest as is_digest, _name
from .human_eligibility import HumanEligibilityResult, InstalledHumanEligibilityVerifier
from .root_lifecycle import _time
from .trust_proof_json import _parse_jcs_object


# What each level asks for. Stable asks for nothing, and nothing satisfies a veto.
SUPERVISION_KINDS = {"metacognitive": "self_check", "assisted": "consensus", "regulated": "approval"}
_REFUSALS = (ValueError, ValidationError, ProofFormatError, KeyError, TypeError, UnicodeError, RecursionError)
_BOUND = ("operation_digest", "actor", "cnf_jkt", "grant_digest", "topology_epoch")


class SupervisionUnavailable(Exception):
    pass


class SupervisionInvalid(Exception):
    pass


@dataclass(frozen=True, slots=True)
class AuthenticatedSupervisionContext:
    state_bytes: bytes
    evidence_bytes: bytes


@dataclass(frozen=True, slots=True)
class AuthenticatedSupervisionStatement:
    payload_bytes: bytes
    evidence_bytes: bytes
    key_id: str
    participant_id: str
    profile_digest: str


@dataclass(frozen=True, slots=True, init=False)
class SupervisionAssessment:
    reason: str
    level: str
    satisfied: bool
    checked_at: int
    deployment_digest: str
    operation_bytes: bytes
    profile_bytes: bytes
    # What the caller presented, kept so that a later check can ask again.
    presented_statements: tuple[tuple[str, bytes], ...]
    presented_human_claims: tuple[tuple[str, bytes], ...]
    # The valid statements of those whom this level asks, including a refusal.
    statements: tuple[AuthenticatedSupervisionStatement, ...]
    human: tuple[HumanEligibilityResult, ...]
    authenticated_state_bytes: bytes | None
    source_evidence_bytes: bytes | None
    expires_at: int | None

    def __init__(self, *args, **kwargs):
        raise TypeError("supervision assessments are derived by an installed verifier")


def check_supervision_participants(participants):
    """Require the closed declaration of who supervises each level that asks somebody else."""
    if type(participants) is not dict or set(participants) != {"assisted", "regulated"}:
        raise ValidationError("supervision participants must be declared for assisted and regulated")
    for level, required in participants.items():
        if type(required) is not list or len(required) > 64:
            raise ValidationError("bounded required supervision participants must be declared")
        for participant in required:
            if (type(participant) is not dict or set(participant) != {"id", "kind", "capability"} or not _name(participant["id"])
                    or participant["kind"] not in ("human", "automated") or participant["capability"] != SUPERVISION_KINDS[level]):
                raise ValidationError("each supervisor requires its eligible identity, kind and level capability")
            # KTP-IDENTITY names people with this prefix. Another kind would skip their eligibility check.
            if participant["id"].lower().startswith("person:") and participant["kind"] != "human":
                raise ValidationError("a person supervises as a human")
        if len({participant["id"] for participant in required}) != len(required):
            raise ValidationError("required supervision participants must be distinct")


def check_presented(pairs, name):
    """Require distinct, immutable pairs of a participant and its bytes."""
    if (type(pairs) is not tuple or len(pairs) > 256
            or any(type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not str or type(pair[1]) is not bytes for pair in pairs)
            or len({pair[0] for pair in pairs}) != len(pairs)):
        raise ValidationError(name + " require distinct immutable participant/bytes pairs")


def _supervisory_operation(operation, participant, level, name):
    """Return the operation for which a person must be eligible: to supervise this one."""
    return dict(operation, subject=participant, actor=participant, operation=name, parameters=dict(
        level=level, operation=operation["operation"], parameters=operation["parameters"]))


@dataclass(frozen=True, slots=True)
class InstalledSupervisionVerifier:
    deployment_profile_bytes: bytes
    profile_bytes: bytes
    context_source: object
    statement_adapter: object
    algorithm: str
    # Needed exactly when a person is among the participants.
    human_verifier: InstalledHumanEligibilityVerifier | None = None

    def __post_init__(self):
        if (any(type(raw) is not bytes for raw in (self.deployment_profile_bytes, self.profile_bytes))
                or not callable(getattr(self.context_source, "resolve", None))
                or not callable(getattr(self.statement_adapter, "verify", None))):
            raise ValidationError("installed supervision verifier is invalid")
        profile = _parse_jcs_object(self.profile_bytes)
        if (set(profile) != {"id", "version", "zone_id", "deployment_digest", "participants", "maximum_statement_seconds", "human_operation",
                             "monitoring_scope", "response_authority", "conflict_policy_id"}
                or any(not _name(profile[name]) for name in ("id", "zone_id", "monitoring_scope", "response_authority", "conflict_policy_id"))
                or any(not _time(profile[name]) or profile[name] == 0 for name in ("version", "maximum_statement_seconds"))
                or profile["deployment_digest"] != _digest(_parse_jcs_object(self.deployment_profile_bytes), self.algorithm)):
            raise ValidationError("supervision requires a complete profile of the installed deployment")
        check_supervision_participants(profile["participants"])
        people = [participant["id"] for required in profile["participants"].values() for participant in required
                  if participant["kind"] == "human"]
        human = self.human_verifier
        if (profile["human_operation"] is not None) != bool(people) or (human is not None) != bool(people):
            raise ValidationError("human supervisors, their operation and their eligibility policy require each other")
        if human is not None and (type(human) is not InstalledHumanEligibilityVerifier
                                  or human.deployment_profile_bytes != self.deployment_profile_bytes
                                  or human.receiving_zone != profile["zone_id"]):
            raise ValidationError("human supervisors require the eligibility policy of the same deployment and zone")
        for person in people:
            # Identifiers that no operation can name would refuse every approval later.
            canonical_demand_operation_bytes(_supervisory_operation(dict(
                audience="urn:ktp:supervision", operation="urn:ktp:supervision", resource="urn:ktp:supervision", parameters={},
                request_id="installation", replay_domain="urn:ktp:supervision"), person, "regulated", profile["human_operation"]))

    def evaluate(self, statements: tuple[tuple[str, bytes], ...], *, level: str, actual_operation: dict, evaluated_at: int,
                 clock_healthy: bool, human_claims: tuple[tuple[str, bytes], ...] = ()) -> SupervisionAssessment:
        """Check that everyone whom this level asks has agreed to exactly this action."""
        if type(level) is not str or level not in SUPERVISION_KINDS or not _time(evaluated_at):
            raise ValidationError("supervision evidence requires a middle level and trusted time")
        check_presented(statements, "supervision statements")
        check_presented(human_claims, "human supervision claims")
        profile = _parse_jcs_object(self.profile_bytes)
        operation_bytes = canonical_demand_operation_bytes(actual_operation)
        operation = _parse_jcs_object(operation_bytes)

        def result(reason, **values):
            value = object.__new__(SupervisionAssessment)
            for name, member in (dict(
                    reason=reason, level=level, satisfied=False, checked_at=evaluated_at, deployment_digest=profile["deployment_digest"],
                    operation_bytes=operation_bytes, profile_bytes=self.profile_bytes, presented_statements=statements,
                    presented_human_claims=human_claims, statements=(), human=(), authenticated_state_bytes=None,
                    source_evidence_bytes=None, expires_at=None) | values).items():
                object.__setattr__(value, name, member)
            return value

        if level == "metacognitive":
            required = [dict(id=operation["actor"], kind="automated")]
        else:
            required = profile["participants"][level]
            # The agent cannot supervise itself. Without an independent supervisor the level stays closed.
            if not required or operation["actor"] in {participant["id"] for participant in required}:
                return result("SUPERVISION_UNAVAILABLE")
        if clock_healthy is not True:
            return result("SUPERVISION_UNAVAILABLE")
        try:
            source = self.context_source.resolve(
                deployment_profile_bytes=self.deployment_profile_bytes, profile_bytes=self.profile_bytes,
                operation_bytes=operation_bytes, level=level, evaluated_at=evaluated_at)
        except SupervisionUnavailable:
            return result("SUPERVISION_UNAVAILABLE")
        if (type(source) is not AuthenticatedSupervisionContext or type(source.state_bytes) is not bytes
                or type(source.evidence_bytes) is not bytes or not source.evidence_bytes):
            raise ValidationError("supervision source returned invalid authenticated state")
        try:
            state = _parse_jcs_object(source.state_bytes)
            roster = {} if level == "metacognitive" else {
                participant["id"]: dict(authorized=True, independent=True) for participant in required}
            if (set(state) != {"deployment_digest", "profile_digest", "level", "checked_at", "expires_at", "participants", *_BOUND}
                    or state["deployment_digest"] != profile["deployment_digest"]
                    or state["profile_digest"] != _digest(profile, self.algorithm) or state["level"] != level
                    or state["operation_digest"] != digest_demand_operation(operation, algorithm=self.algorithm)
                    or state["actor"] != operation["actor"] or not _name(state["cnf_jkt"]) or not is_digest(state["grant_digest"])
                    or not _time(state["topology_epoch"]) or not _time(state["checked_at"]) or state["checked_at"] != evaluated_at
                    or not _time(state["expires_at"]) or state["expires_at"] <= evaluated_at
                    # Compared as JSON, so that 1 is not true.
                    or _digest(state["participants"], self.algorithm) != _digest(roster, self.algorithm)):
                return result("SUPERVISION_UNAVAILABLE")
        except _REFUSALS:
            return result("SUPERVISION_UNAVAILABLE")
        given, claims = dict(statements), dict(human_claims)
        valid, bodies, human, keys, missing = [], [], [], set(), False
        for participant in required:
            try:
                statement, body = self._check_statement(given[participant["id"]], participant, level, profile, state, source, evaluated_at)
                if statement.key_id in keys:
                    raise SupervisionInvalid("two supervisors share one key")
            except (SupervisionInvalid, SupervisionUnavailable, *_REFUSALS):
                missing = True
                continue
            keys.add(statement.key_id)
            valid.append(statement)
            bodies.append(body)
            if participant["kind"] == "human" and body["favorable"]:
                eligibility = self.human_verifier.evaluate(
                    claims.get(participant["id"], b"{}"), evaluated_at=evaluated_at, clock_healthy=clock_healthy,
                    actual_operation=_supervisory_operation(operation, participant["id"], level, profile["human_operation"]))
                human.append(eligibility)
        checked = dict(statements=tuple(valid), human=tuple(human), authenticated_state_bytes=source.state_bytes,
                       source_evidence_bytes=source.evidence_bytes)
        if not all(body["favorable"] for body in bodies):
            return result("SUPERVISION_REFUSED", **checked)
        if any(one.reason == "HUMAN_UNAVAILABLE" for one in human):
            return result("SUPERVISION_UNAVAILABLE", **checked)
        if missing or any(one.reason != "HUMAN_ELIGIBLE" for one in human):
            return result("SUPERVISION_REQUIRED", **checked)
        return result("SUPERVISION_SATISFIED", satisfied=True, **checked, expires_at=min(
            state["expires_at"], *(body["exp"] for body in bodies), *(one.expires_at for one in human)))

    def _check_statement(self, raw, participant, level, profile, state, source, now):
        """Return one participant's authentic statement about this action, or refuse."""
        if not 0 < len(raw) <= 262144:
            raise SupervisionInvalid("statement size is out of bounds")
        statement = self.statement_adapter.verify(
            raw, participant_id=participant["id"], deployment_profile_bytes=self.deployment_profile_bytes,
            profile_bytes=self.profile_bytes, authenticated_context_bytes=source.state_bytes, evaluated_at=now)
        if (type(statement) is not AuthenticatedSupervisionStatement or type(statement.payload_bytes) is not bytes
                or len(statement.payload_bytes) > 65536 or type(statement.evidence_bytes) is not bytes or not statement.evidence_bytes
                or not _name(statement.key_id) or statement.participant_id != participant["id"]
                or statement.profile_digest != _digest(profile, self.algorithm)
                # The agent's proof key makes a self-check, and nothing else.
                or (statement.key_id == state["cnf_jkt"]) != (level == "metacognitive")):
            raise SupervisionInvalid("the signer is not the one who was asked")
        body = _parse_jcs_object(statement.payload_bytes)
        if (set(body) != {"kind", "participant_id", "favorable", "level", "zone_id", "iat", "exp", "jti", *_BOUND}
                or body["kind"] != SUPERVISION_KINDS[level] or body["level"] != level or body["participant_id"] != participant["id"]
                or type(body["favorable"]) is not bool or body["zone_id"] != profile["zone_id"] or not _name(body["jti"])
                or any(body[name] != state[name] for name in _BOUND) or not _time(body["topology_epoch"])
                or not _time(body["iat"]) or not _time(body["exp"]) or not body["iat"] <= now < body["exp"]
                or body["exp"] - body["iat"] > profile["maximum_statement_seconds"]):
            raise SupervisionInvalid("the statement does not cover this action, level and time")
        return statement, body


__all__ = ("SUPERVISION_KINDS", "AuthenticatedSupervisionContext", "AuthenticatedSupervisionStatement", "InstalledSupervisionVerifier",
           "SupervisionAssessment", "SupervisionInvalid", "SupervisionUnavailable")
