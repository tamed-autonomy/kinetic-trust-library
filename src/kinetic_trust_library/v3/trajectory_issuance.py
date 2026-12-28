"""Build a trajectory record for the agent and co-sign it for the Oracle.

Each side checks the whole transition before its key is used. The Oracle never
relies on the agent's checks (KTP-ORACLE, Trajectory Co-Signer). A signed record
is not yet authoritative: the product must anchor its exact final hash as the
only record at its position. Commit evidence of an Oracle mesh, threshold or
hybrid signatures and key custody are not covered.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from kinetic_trust_library.agent_identity import agent_uri_allows
from kinetic_trust_library.errors import ValidationError

from .native_capabilities import validate_native_capabilities
from .readiness_decision import ReadinessDecisionResult
from .risk import calculate_five_factor_risk
from .root_lifecycle import _time
from .trajectory import (
    TRAJECTORY_STATE_RULES, AuthenticatedGenesisSponsorship, InstalledTrajectoryVerifier, _REFUSALS, _SourceFailed,
    _HistoryRequired, _SponsorshipRequired, _accepted_predecessor, _check_birth, _check_continuity, _check_state,
    _check_transition, _continuity_profile, _evaluation_weights, _expected, _integrity, _seconds,
)
from .trust_proof_json import _parse_jcs_object
from .software_por import friction_category
from .trust_proof_time import oracle_key_life_allowed
from .wire_precision import wire_ceiling, wire_floor, wire_number


_TRANSACTION = {"record_id", "timestamp", "current_state", "action", "velocity", "migration_checkpoint"}
_AGENT_STATE = {"checked_at", "context", "head", "predecessor", "predecessor_context", "risk_factors"}
_ORACLE_STATE = _AGENT_STATE | {"migration", "position_free", "action_permitted"}
_LIMIT = 262144
_SIGNATURE_BYTES = {"ES256": 64, "ES384": 96, "EdDSA": 114}


@dataclass(frozen=True, slots=True)
class AuthenticatedTrajectoryProposal:
    state_bytes: bytes
    trusted_keys_bytes: bytes
    evidence_bytes: bytes


@dataclass(frozen=True, slots=True)
class AuthenticatedTrajectorySigning:
    state_bytes: bytes
    trusted_keys_bytes: bytes
    evidence_bytes: bytes
    # For the first two records. A first record has no hash yet: use the digest of its body.
    genesis_sponsorship: AuthenticatedGenesisSponsorship | None = None


@dataclass(frozen=True, slots=True, init=False)
class ProposedTrajectoryRecord:
    reason: str
    checked_at: int
    body_bytes: bytes
    agent_signature: str
    source_state_bytes: bytes
    trusted_keys_bytes: bytes
    source_evidence_bytes: bytes

    def __init__(self, *args, **kwargs):
        raise TypeError("trajectory proposals are derived by an installed proposer")


@dataclass(frozen=True, slots=True, init=False)
class CoSignedTrajectoryRecord:
    reason: str
    checked_at: int
    record_bytes: bytes
    record_hash: str
    commit_intent: str
    # Anchor exactly this as the only head at its position before any use.
    head_bytes: bytes
    # Keep this with the accepted head. A later record needs it back.
    verification_rules: str
    # No threshold, hybrid or consensus evidence was checked.
    assurance: str
    source_state_bytes: bytes
    trusted_keys_bytes: bytes
    source_evidence_bytes: bytes

    def __init__(self, *args, **kwargs):
        raise TypeError("co-signed trajectory records are derived by an installed co-signer")


def _sealed(kind, **values):
    result = object.__new__(kind)
    for name, value in values.items():
        object.__setattr__(result, name, value)
    return result


def _install(part, source_method):
    if (type(part.verifier) is not InstalledTrajectoryVerifier or part.verifier.evaluation_profile_bytes is None
            or not callable(getattr(part.source, source_method, None)) or not callable(getattr(part.signer, "sign", None))
            or part.algorithm not in ("ES256", "ES384", "EdDSA") or type(part.kid) is not str or not part.kid):
        raise ValidationError("installed trajectory issuance policy is invalid")


def _source(source, kind):
    if (type(source) is not kind or not source.evidence_bytes
            or any(type(raw) is not bytes for raw in (source.state_bytes, source.trusted_keys_bytes, source.evidence_bytes))):
        raise ValidationError("trajectory issuance source returned invalid authenticated evidence")


def _current(source, verifier, now, members, optional=frozenset()):
    """Return the parsed state, expectations and keys of a source that answered for now."""
    from . import _trajectory_reference as t
    state = _parse_jcs_object(source.state_bytes)
    if (set(state) - optional != members or not _time(state["checked_at"]) or state["checked_at"] != now
            or t.canonical(state["context"]) != verifier.expected_context_bytes):
        raise t.InvalidRecord("the state is not current for this installed context")
    return state, _parse_jcs_object(verifier.expected_context_bytes), _parse_jcs_object(source.trusted_keys_bytes)


def _utc(now):
    """Write a trusted time in seconds. One in milliseconds names no year that a record can hold."""
    from . import _trajectory_reference as t
    try:
        return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=now)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except OverflowError as error:
        raise t.InvalidRecord("the trusted time is not in seconds") from error


def _signing_key(keys, part, purpose, subject, expected, *moments):
    """Return the binding of our own key, or refuse before that key is used."""
    from . import _trajectory_reference as t
    from ._jws_keys import load_key_binding
    header = dict(alg=part.algorithm, kid=part.kid, typ=purpose)
    binding, key = load_key_binding(keys, t.b64(t.canonical(header)) + "." + t.b64(b"{}") + ".AA")
    if ((binding.algorithm, binding.purpose, binding.subject, binding.zone_id)
            != (part.algorithm, purpose, subject, expected["expected_zone"])
            or not all(key["not_before"] <= at < key["not_after"] for at in moments)):
        raise t.InvalidRecord("signing key is not authorized for this role, identity, zone and time")
    t.check_key(binding.public_key, part.algorithm, expected["trusted_level"])
    return binding, key


def _message(part, payload, purpose):
    from . import _trajectory_reference as t
    header = dict(alg=part.algorithm, kid=part.kid, typ=purpose)
    return t.b64(t.canonical(header)) + "." + t.b64(t.canonical(payload))


def _check_size(draft, part, **signed):
    """Refuse a record that would be too long once it is signed. A signature that nobody can use still takes the position."""
    from . import _trajectory_reference as t
    room = "." + t.b64(bytes(_SIGNATURE_BYTES[part.algorithm]))
    draft = dict(draft, **{name: _message(part, body, t.AGENT_TYPE) + room for name, body in signed.items()})
    attestation = dict(draft["oracle_attestation"], oracle_signature=_message(part, t.oracle_payload(draft), t.ORACLE_TYPE) + room)
    if len(t.canonical(dict(draft, oracle_attestation=attestation))) > _LIMIT:
        raise t.InvalidRecord("the signed record would exceed the installed byte limit")


def _sign(part, payload, purpose):
    from . import _trajectory_reference as t
    message = _message(part, payload, purpose)
    signature = part.signer.sign(message.encode("ascii"), algorithm=part.algorithm, kid=part.kid)
    if type(signature) is not bytes:
        raise ValidationError("trajectory signer must return raw signature bytes")
    return message + "." + t.b64(signature)


def _draft(body, *, agent_signature, oracle_id, attested, risk_factors, record_hash):
    """Complete a body with placeholders, so that every rule for records can run before signing."""
    return dict(body, agent_signature=agent_signature, record_hash=record_hash, oracle_attestation=dict(
        oracle_id=oracle_id, attestation_time=attested, risk_factors=risk_factors, oracle_signature="e30.e30.AA"))


def _friction(exact):
    """Write R rounded up, unless that would put it into a category that it does not reach."""
    rounded = wire_ceiling(exact)
    return wire_number(rounded if friction_category(rounded) == friction_category(exact) else wire_floor(exact))


def _check_identity(record, expected):
    from . import _trajectory_reference as t
    names = dict(agent_id="expected_agent", zone_id="expected_zone", chain_id="expected_chain",
                 conformance_level="trusted_level", evaluation_profile_digest="trusted_profile_digest")
    if any(record[name] != expected[member] for name, member in names.items()):
        raise t.InvalidRecord("record does not match the trusted deployment or chain")
    state = record["current_state"]
    try:
        allowed = agent_uri_allows(record["agent_id"], lineage=state["lineage"], generation=state["generation"])
    except ValidationError:
        allowed = False
    if not allowed:
        # The RFC does not say how a chain goes on under the new URI that generation 3 needs.
        raise t.InvalidRecord("the agent's identifier cannot carry this generation")


def _check_permission(record, state, readiness):
    """Require the permission and the complete readiness decision that a completed action rests on."""
    from . import _trajectory_reference as t
    action = record["action"]
    sidecar = action["details"].get("readiness")
    if record["sequence"] == 0:
        if readiness is not None or sidecar is not None:
            raise t.InvalidRecord("a first record is no operation and has no readiness decision")
        return
    completed = action["result"] == "success"
    if completed and state["action_permitted"] is not True:
        raise t.InvalidRecord("nothing shows that the completed action was permitted")
    if readiness is None:
        if completed or sidecar is not None:
            raise t.InvalidRecord("the readiness decision of this action is not verified")
        return
    if type(readiness) is not ReadinessDecisionResult or not readiness.valid or t.canonical(sidecar) != readiness.decision_bytes:
        raise t.InvalidRecord("the readiness decision in the record is not the verified one")
    decision = _parse_jcs_object(readiness.decision_bytes)
    request = _parse_jcs_object(readiness.association.canonical_request_bytes)
    if (request["actor"] != record["agent_id"] or request["demand"]["value"] != action["action_risk"]
            or decision["deployment_profile_digest"] != record["evaluation_profile_digest"]
            or not decision["evaluated_at"] <= _seconds(record["timestamp"]) < readiness.expires_at):
        raise t.InvalidRecord("the readiness decision belongs to another agent, demand, deployment or time")


def _refused(error):
    return ValidationError("trajectory issuance precondition failed: " + str(error))


@dataclass(frozen=True, slots=True)
class InstalledTrajectoryProposer:
    """The agent's side."""
    # Supplies the expected context, evaluation profile and declared limits.
    verifier: InstalledTrajectoryVerifier
    source: object
    signer: object
    algorithm: str
    kid: str

    def __post_init__(self):
        _install(self, "resolve_proposal")

    def propose(self, transaction_bytes: bytes, *, now: int, clock_healthy: bool) -> ProposedTrajectoryRecord:
        """Complete, check and sign the body of the next record."""
        from . import _trajectory_reference as t
        if type(transaction_bytes) is not bytes or not _time(now) or clock_healthy is not True:
            raise ValidationError("a trajectory proposal requires immutable bytes and a healthy clock")
        installed = self.verifier
        source = self.source.resolve_proposal(expected_context_bytes=installed.expected_context_bytes, checked_at=now)
        _source(source, AuthenticatedTrajectoryProposal)
        try:
            state, expected, keys = _current(source, installed, now, _AGENT_STATE)
            transaction = _parse_jcs_object(transaction_bytes)
            if set(transaction) != _TRANSACTION:
                raise t.InvalidRecord("a transaction has exactly six members")
            previous = state["predecessor"]
            weights = _evaluation_weights(installed.evaluation_profile_bytes, expected["trusted_profile_digest"])
            body = dict(
                transaction, record_version=t.VERSION, agent_id=expected["expected_agent"], zone_id=expected["expected_zone"],
                chain_id=expected["expected_chain"], conformance_level=expected["trusted_level"],
                evaluation_profile_digest=expected["trusted_profile_digest"],
                sequence=0 if previous is None else previous["sequence"] + 1,
                previous_hash=None if previous is None else previous["record_hash"],
                previous_state=None if previous is None else previous["current_state"],
                friction=_friction(calculate_five_factor_risk(state["risk_factors"], weights)))
            record = _draft(body, agent_signature="e30.e30.AA", oracle_id="pending", attested=transaction["timestamp"],
                            risk_factors=state["risk_factors"], record_hash=t.digest(body, expected["trusted_level"]))
            t.validate_record(record)
            event = _seconds(record["timestamp"])
            if event > now:
                raise t.InvalidRecord("the transaction is in the future")
            _check_identity(record, expected)
            if _accepted_predecessor(record, state, expected, keys, now) is None:
                if state["head"] is not None:
                    raise t.InvalidRecord("this chain already has a head")
                _check_birth(record)
            else:
                t.verify_head_binding(previous, state["head"])
            limits = installed.continuity_profile_bytes
            _check_continuity(record, previous, None if limits is None else _continuity_profile(limits))
            _check_state(record, previous, weights)
            binding, _ = _signing_key(keys, self, t.AGENT_TYPE, expected["expected_agent"], expected, event, now)
            body_bytes = t.canonical(body)
            # The Oracle's own name and key may still make it longer. The Oracle checks that.
            _check_size(record, self, agent_signature=body)
        except _REFUSALS as error:
            raise _refused(error) from error
        signature = _sign(self, body, t.AGENT_TYPE)
        try:
            t.verify_jws(signature, body, binding, level=expected["trusted_level"])
        except ValueError as error:
            raise ValidationError("proposed trajectory body failed complete local verification") from error
        return _sealed(ProposedTrajectoryRecord, reason="TRAJECTORY_PROPOSED", checked_at=now, body_bytes=body_bytes,
                       agent_signature=signature, source_state_bytes=source.state_bytes,
                       trusted_keys_bytes=source.trusted_keys_bytes, source_evidence_bytes=source.evidence_bytes)


@dataclass(frozen=True, slots=True)
class InstalledTrajectoryCoSigner:
    """The Oracle's side."""
    # Supplies the expected context and every policy that a finished record must meet.
    verifier: InstalledTrajectoryVerifier
    source: object
    signer: object
    algorithm: str
    kid: str
    oracle_id: str

    def __post_init__(self):
        _install(self, "resolve_signing")
        if type(self.oracle_id) is not str or not self.oracle_id:
            raise ValidationError("installed trajectory issuance policy is invalid")
        if self.oracle_id == _expected(_parse_jcs_object(self.verifier.expected_context_bytes))["expected_agent"]:
            raise ValidationError("an agent cannot be its own Oracle")
        # An Oracle mesh must not sign an intent without commit evidence, which this Library cannot check.
        validate_native_capabilities(_parse_jcs_object(self.verifier.evaluation_profile_bytes))

    def cosign(self, body_bytes: bytes, agent_signature: str, *, readiness: ReadinessDecisionResult | None = None,
               now: int, clock_healthy: bool) -> CoSignedTrajectoryRecord:
        """Check a proposed body completely, attest it and return the record to anchor."""
        from . import _trajectory_reference as t
        from ._jws_keys import load_key_binding
        if type(body_bytes) is not bytes or not _time(now) or clock_healthy is not True:
            raise ValidationError("trajectory co-signing requires immutable bytes and a healthy clock")
        installed = self.verifier
        source = self.source.resolve_signing(expected_context_bytes=installed.expected_context_bytes, body_bytes=body_bytes,
                                             agent_signature=agent_signature, checked_at=now)
        _source(source, AuthenticatedTrajectorySigning)
        try:
            state, expected, keys = _current(source, installed, now, _ORACLE_STATE, {"advancement", "predecessor_rules"})
            if state["position_free"] is not True:
                raise t.InvalidRecord("this position is already signed or committed")
            if len(body_bytes) > _LIMIT:
                raise t.InvalidRecord("trajectory exceeds installed byte limit")
            body = _parse_jcs_object(body_bytes)
            if t.DERIVED & set(body):
                raise t.InvalidRecord("a proposed body has no signatures or final hash")
            level = expected["trusted_level"]
            attested = _utc(now)
            record = _draft(body, agent_signature=agent_signature, oracle_id=self.oracle_id, attested=attested,
                            risk_factors=state["risk_factors"], record_hash=t.digest_bytes(body_bytes, level))
            t.validate_record(record)
            _check_identity(record, expected)
            agent, agent_key = load_key_binding(keys, agent_signature)
            if ((agent.subject, agent.zone_id, agent.purpose) != (record["agent_id"], record["zone_id"], t.AGENT_TYPE)
                    # The event time is the agent's own word, so the key must also hold now.
                    or not all(agent_key["not_before"] <= at < agent_key["not_after"] for at in (_seconds(record["timestamp"]), now))):
                raise t.InvalidRecord("agent key is not authorized for this record")
            t.verify_jws(agent_signature, body, agent, level=level)
            previous = _accepted_predecessor(record, state, expected, keys, now)
            if previous is not None:
                t.verify_head_binding(previous, state["head"])
            elif state["head"] is not None:
                raise t.InvalidRecord("this chain already has a head")
            if previous is None and state["migration"] is not None:
                # The activation follows the signature. Until then the approval must still be valid.
                if "activated_at" in state["migration"]:
                    raise t.InvalidRecord("a migration cannot be active before its first record is signed")
                state["migration"] = dict(state["migration"], activated_at=attested)
            _check_transition(installed, record, previous, state, expected, keys, source.genesis_sponsorship, now)
            _check_permission(record, state, readiness)
            _, oracle_key = _signing_key(keys, self, t.ORACLE_TYPE, self.oracle_id, expected, now)
            if not oracle_key_life_allowed(oracle_key["not_before"], oracle_key["not_after"]):
                raise t.InvalidRecord("an Oracle signing key is limited to two years")
            _check_size(record, self)
        except _SourceFailed as failure:
            raise failure.error
        except _HistoryRequired as error:
            raise _refused("the predecessor was not checked under these rules; verify the whole chain first") from error
        except _SponsorshipRequired as error:
            raise _refused("a first record requires an installed sponsorship policy") from error
        except _REFUSALS as error:
            raise _refused(error) from error
        record["oracle_attestation"]["oracle_signature"] = _sign(self, t.oracle_payload(record), t.ORACLE_TYPE)
        record["record_hash"] = t.record_digest(record)
        try:
            # Everything else was checked before the key was used. Asking a source again could only lose the record.
            evidence = _integrity(record, expected, keys, now)
        except _REFUSALS as error:
            raise ValidationError("co-signed trajectory record failed complete local verification") from error
        return _sealed(CoSignedTrajectoryRecord, reason="TRAJECTORY_SIGNED_UNANCHORED", checked_at=now, record_bytes=t.canonical(record),
                       record_hash=evidence["record_hash"], commit_intent=evidence["commit_intent"],
                       head_bytes=t.canonical(t.head_binding(record)),
                       verification_rules=TRAJECTORY_STATE_RULES, assurance="classical_signature_only",
                       source_state_bytes=source.state_bytes, trusted_keys_bytes=source.trusted_keys_bytes,
                       source_evidence_bytes=source.evidence_bytes)


__all__ = ["AuthenticatedTrajectoryProposal", "AuthenticatedTrajectorySigning", "CoSignedTrajectoryRecord",
           "InstalledTrajectoryCoSigner", "InstalledTrajectoryProposer", "ProposedTrajectoryRecord"]
