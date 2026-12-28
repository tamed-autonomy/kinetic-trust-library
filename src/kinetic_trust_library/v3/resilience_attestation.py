"""Resilience attestations, tied to the act that earned them.

KTP-IDENTITY 5 names the fields of an attestation but no signing format. This
Library signs all fields but the signature as compact JWS, under its own type.
Agent, friction and risk come from a verified trajectory record, never from the
product. The product keeps the ledger and the corrections to it.
"""
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction

from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library.errors import ValidationError

from .native_capabilities import validate_native_capabilities
from .root_lifecycle import _time
from .software_por import SoftwareResilience, friction_category, score_software_resilience
from .trajectory import _REFUSALS, TrajectoryStateUnavailable, _evaluation_weights, _expected, _seconds
from .trajectory_chain import TrajectoryChainResult
from .trajectory_issuance import _sealed, _sign, _signing_key, _source, _utc
from .trust_proof_json import _parse_jcs_object
from .trust_proof_time import oracle_key_life_allowed
from .wire_precision import wire_floor, wire_number


_FACTS = {"checked_at", "context", "record_hash", "attestation_id", "friction_measured", "zone_wide", "dormancy_verified",
          "already_attested"}
_STATE = {"checked_at", "context", "head", "corrections"}
_CORRECTION = {"attestation_id", "authority", "reason", "recorded_at"}


@dataclass(frozen=True, slots=True)
class AuthenticatedResilienceFacts:
    state_bytes: bytes
    trusted_keys_bytes: bytes
    evidence_bytes: bytes


@dataclass(frozen=True, slots=True)
class AuthenticatedResilienceState:
    state_bytes: bytes
    trusted_keys_bytes: bytes
    evidence_bytes: bytes


@dataclass(frozen=True, slots=True, init=False)
class IssuedResilienceAttestation:
    reason: str
    checked_at: int
    attestation_id: str
    attestation_bytes: bytes
    # No threshold or hybrid evidence was checked.
    assurance: str
    source_state_bytes: bytes
    trusted_keys_bytes: bytes
    source_evidence_bytes: bytes

    def __init__(self, *args, **kwargs):
        raise TypeError("resilience attestations are derived by an installed issuer")


@dataclass(frozen=True, slots=True, init=False)
class VerifiedResilienceHistory:
    reason: str
    checked_at: int
    # The attestation at which checking stopped, or None if no single one is at fault.
    failed_index: int | None
    agent_id: str | None
    zone_id: str | None
    generation: int | None
    # Digest of the deployment declaration that the current records name.
    deployment_digest: str | None
    head_bytes: bytes | None
    transaction_count: int | None
    resilience: SoftwareResilience | None
    # Attestations that a correction took out of the score.
    corrected: tuple[str, ...] | None
    # False means rate and location limits were not installed for every chain result, not that they held.
    continuity_checked: bool
    authenticated_state_bytes: bytes | None
    trusted_keys_bytes: bytes | None
    source_evidence_bytes: bytes | None

    def __init__(self, *args, **kwargs):
        raise TypeError("resilience histories are derived by an installed verifier")


class _Incomplete(Exception):
    """The verified chains do not reach from the first record to the current head."""


def _context(raw):
    if type(raw) is not bytes:
        raise ValidationError("expected resilience context must be immutable installed bytes")
    try:
        expected = _parse_jcs_object(raw)
        _expected(expected)
    except _REFUSALS as error:
        raise ValidationError("installed resilience context is invalid") from error
    return expected


def _check_chain(chain, expected, now):
    """Require a verified chain of the expected agent. Return the state it was verified under."""
    from . import _trajectory_reference as t
    if chain.scope is None:
        raise t.InvalidRecord("the trajectory chain was not verified")
    state = _parse_jcs_object(chain.authenticated_state_bytes)
    context = state["context"]
    if chain.checked_at > now or any(context[name] != expected[name] for name in ("expected_agent", "expected_zone", "expected_chain")):
        raise t.InvalidRecord("the trajectory chain belongs to another agent, zone, chain or time")
    return state


def _earned(record, *, dormancy=True):
    """Return what a record can be attested for, or refuse."""
    from . import _trajectory_reference as t
    friction, action = as_decimal(record["friction"], name="friction"), record["action"]
    category, _ = friction_category(friction)
    if record["sequence"] == 0:
        raise t.InvalidRecord("a first record is no act")
    if category == "CALM":
        raise t.InvalidRecord("routine work under normal conditions earns no attestation")
    outcome = "success" if action["result"] == "success" else "graceful_degrade"
    if outcome == "graceful_degrade" and (friction < Decimal("0.5") or dormancy is not True):
        raise t.InvalidRecord("a refused act counts only as verified dormancy under high friction")
    # A record counts risk from 0 to 100, an attestation from 0 to 1.
    risk = wire_floor(Fraction(as_decimal(action["action_risk"], name="action risk")) / 100)
    return dict(agent_id=record["agent_id"], transaction_ref=record["record_hash"], friction=record["friction"],
                friction_category=category, action_risk=wire_number(risk), outcome=outcome)


@dataclass(frozen=True, slots=True)
class InstalledResilienceAttestationIssuer:
    """The Oracle's side."""
    expected_context_bytes: bytes
    # The deployment declaration that the current records name.
    evaluation_profile_bytes: bytes
    source: object
    signer: object
    algorithm: str
    kid: str
    oracle_id: str

    def __post_init__(self):
        expected = _context(self.expected_context_bytes)
        if (not callable(getattr(self.source, "resolve_facts", None)) or not callable(getattr(self.signer, "sign", None))
                or self.algorithm not in ("ES256", "ES384", "EdDSA")
                or any(type(name) is not str or not name for name in (self.kid, self.oracle_id))):
            raise ValidationError("installed resilience attestation issuer is invalid")
        if self.oracle_id == expected["expected_agent"]:
            raise ValidationError("an agent cannot be its own Oracle")
        _evaluation_weights(self.evaluation_profile_bytes, expected["trusted_profile_digest"])
        # One Oracle of a mesh cannot vouch for the shared ledger, and this Library checks no commit evidence.
        validate_native_capabilities(_parse_jcs_object(self.evaluation_profile_bytes))

    def issue(self, chain: TrajectoryChainResult, record_hash: str, *, now: int,
              clock_healthy: bool) -> IssuedResilienceAttestation:
        """Attest one act of a verified chain."""
        from . import _trajectory_reference as t
        if type(chain) is not TrajectoryChainResult:
            raise ValidationError("a resilience attestation requires a trajectory chain result")
        if not _time(now) or clock_healthy is not True:
            raise ValidationError("a resilience attestation requires a healthy clock")
        source = self.source.resolve_facts(expected_context_bytes=self.expected_context_bytes, record_hash=record_hash, checked_at=now)
        _source(source, AuthenticatedResilienceFacts)
        try:
            expected = _parse_jcs_object(self.expected_context_bytes)
            facts = _parse_jcs_object(source.state_bytes)
            if (set(facts) != _FACTS or not _time(facts["checked_at"]) or facts["checked_at"] != now
                    or t.canonical(facts["context"]) != self.expected_context_bytes or facts["record_hash"] != record_hash):
                raise t.InvalidRecord("the facts are not current for this installed context and record")
            if facts["friction_measured"] is not True or facts["already_attested"] is not False:
                raise t.InvalidRecord("friction was not fully measured, or the act may be attested already")
            context = _check_chain(chain, expected, now)["context"]
            record = _parse_jcs_object(chain.canonical_records[chain.record_hashes.index(record_hash)])
            earned = _earned(record, dormancy=facts["dormancy_verified"])
            if earned["friction_category"] == "CRISIS" and facts["zone_wide"] is not True:
                raise t.InvalidRecord("a crisis counts only if the whole zone was in it")
            identifier = facts["attestation_id"]
            if type(identifier) is not str or not identifier:
                raise t.InvalidRecord("attestation ID is missing")
            body = dict(earned, attestation_id=identifier, timestamp=_utc(now))
            binding, key = _signing_key(
                _parse_jcs_object(source.trusted_keys_bytes), self, t.RESILIENCE_TYPE, self.oracle_id, expected, now)
            if not oracle_key_life_allowed(key["not_before"], key["not_after"]):
                raise t.InvalidRecord("an Oracle signing key is limited to two years")
        except _REFUSALS as error:
            raise ValidationError("resilience attestation precondition failed: " + str(error)) from error
        signature = _sign(self, body, t.RESILIENCE_TYPE)
        try:
            t.verify_jws(signature, body, binding, level=context["trusted_level"])
        except ValueError as error:
            raise ValidationError("issued resilience attestation failed complete local verification") from error
        return _sealed(
            IssuedResilienceAttestation, reason="RESILIENCE_ATTESTATION_SIGNED", checked_at=now, attestation_id=identifier,
            attestation_bytes=t.canonical(dict(body, oracle_signature=signature)), assurance="classical_signature_only",
            source_state_bytes=source.state_bytes, trusted_keys_bytes=source.trusted_keys_bytes,
            source_evidence_bytes=source.evidence_bytes)


def _whole_chain(chains, expected, head, now):
    """Return every verified record by its hash, and the last result."""
    from . import _trajectory_reference as t
    records, names, decisions = {}, [], []
    for index, chain in enumerate(chains):
        state = _check_chain(chain, expected, now)
        # A continued check begins with the record that the result before it ended with.
        if not (chain.scope == "full" if index == 0 else chain.record_hashes[0] == chains[index - 1].record_hashes[-1]):
            raise _Incomplete()
        if index and t.canonical(state["checkpoint"]) != chains[index - 1].checkpoint_bytes:
            raise t.InvalidRecord("a continued check began with other numbers than the result before it ended with")
        records.update(zip(chain.record_hashes, chain.canonical_records))
        # Both results hold the record between them.
        names += chain.record_ids[index > 0:]
        decisions += [one for one in chain.readiness_digests[index > 0:] if one is not None]
    if len(set(names)) != len(names) or len(set(decisions)) != len(decisions):
        raise t.InvalidRecord("a record ID or a readiness decision is used twice")
    if state["context"] != expected:
        raise t.InvalidRecord("the chain was not verified for the current deployment")
    if chain.head_bytes != t.canonical(head):
        raise _Incomplete()
    return records, chain


def _corrected(corrections, now):
    from . import _trajectory_reference as t
    if type(corrections) is not list:
        raise t.InvalidRecord("corrections must be a list")
    for one in corrections:
        if (type(one) is not dict or set(one) != _CORRECTION or not _time(one["recorded_at"]) or one["recorded_at"] > now
                or any(type(one[name]) is not str or not one[name] for name in ("attestation_id", "authority", "reason"))):
            raise t.InvalidRecord("a correction needs its attestation, authority, reason and time")
    return {one["attestation_id"] for one in corrections}


def _check_attestation(raw, records, expected, keys, now):
    """Return one attestation that is signed and that its record really earned."""
    from . import _trajectory_reference as t
    from ._jws_keys import load_key_binding
    attestation = _parse_jcs_object(raw)
    body = {name: value for name, value in attestation.items() if name != "oracle_signature"}
    oracle, key = load_key_binding(keys, attestation["oracle_signature"])
    issued = _seconds(attestation["timestamp"])
    if (oracle.purpose != t.RESILIENCE_TYPE or oracle.subject == expected["expected_agent"] or oracle.zone_id != expected["expected_zone"]
            or not key["not_before"] <= issued < key["not_after"]
            or not oracle_key_life_allowed(key["not_before"], key["not_after"])):
        raise t.InvalidRecord("Oracle key is not authorized for this attestation")
    t.verify_jws(attestation["oracle_signature"], body, oracle, level=expected["trusted_level"])
    record = _parse_jcs_object(records[attestation["transaction_ref"]])
    if not _seconds(record["oracle_attestation"]["attestation_time"]) <= issued <= now:
        raise t.InvalidRecord("the attestation predates its signed record or is in the future")
    # This also refuses a missing or an additional field.
    if {name: body[name] for name in body if name not in ("attestation_id", "timestamp")} != _earned(record):
        raise t.InvalidRecord("the attestation differs from what its record earned")
    return attestation


@dataclass(frozen=True, slots=True)
class InstalledResilienceHistoryVerifier:
    expected_context_bytes: bytes
    source: object

    def __post_init__(self):
        _context(self.expected_context_bytes)
        if not callable(getattr(self.source, "resolve_history", None)):
            raise ValidationError("installed resilience history verifier is invalid")

    def verify(self, attestations: tuple[bytes, ...], *, chains: tuple[TrajectoryChainResult, ...], now: int,
               clock_healthy: bool) -> VerifiedResilienceHistory:
        """Score the attestations of an agent whose chain is verified up to its current head.

        ``chains`` is one full result, followed by any results that continued it.
        """
        from . import _trajectory_reference as t
        if (type(attestations) is not tuple or any(type(raw) is not bytes for raw in attestations) or not _time(now)
                or type(chains) is not tuple or not chains or any(type(chain) is not TrajectoryChainResult for chain in chains)):
            raise ValidationError("resilience verification requires immutable attestations, chain results and trusted time")

        def result(reason, **values):
            return _sealed(VerifiedResilienceHistory, **dict.fromkeys(VerifiedResilienceHistory.__slots__) | dict(
                reason=reason, checked_at=now, continuity_checked=False) | values)
        if clock_healthy is not True:
            return result("RESILIENCE_HISTORY_UNAVAILABLE")
        try:
            source = self.source.resolve_history(expected_context_bytes=self.expected_context_bytes, checked_at=now)
        except TrajectoryStateUnavailable:
            return result("RESILIENCE_HISTORY_UNAVAILABLE")
        _source(source, AuthenticatedResilienceState)
        index = None
        try:
            expected, state = _parse_jcs_object(self.expected_context_bytes), _parse_jcs_object(source.state_bytes)
            if (set(state) != _STATE or not _time(state["checked_at"]) or state["checked_at"] != now
                    or t.canonical(state["context"]) != self.expected_context_bytes):
                return result("RESILIENCE_HISTORY_UNAVAILABLE")
            keys = _parse_jcs_object(source.trusted_keys_bytes)
            records, last = _whole_chain(chains, expected, state["head"], now)
            withdrawn = _corrected(state["corrections"], now)
            acts, credited, corrected = [], set(), []
            for index, raw in enumerate(attestations):
                one = _check_attestation(raw, records, expected, keys, now)
                if {one["attestation_id"], one["transaction_ref"]} & credited:
                    raise t.InvalidRecord("one act earns credit once")
                credited |= {one["attestation_id"], one["transaction_ref"]}
                if one["attestation_id"] in withdrawn:
                    corrected.append(one["attestation_id"])
                else:
                    acts.append({name: one[name] for name in (
                        "attestation_id", "friction", "friction_category", "action_risk", "outcome")})
            resilience = score_software_resilience(acts)
        except _Incomplete:
            return result("RESILIENCE_HISTORY_INCOMPLETE")
        except _REFUSALS:
            return result("RESILIENCE_HISTORY_INVALID", failed_index=index)
        head = _parse_jcs_object(last.canonical_records[-1])
        return result(
            "RESILIENCE_HISTORY_VERIFIED", agent_id=expected["expected_agent"], zone_id=expected["expected_zone"],
            generation=head["current_state"]["generation"], deployment_digest=expected["trusted_profile_digest"],
            head_bytes=last.head_bytes, transaction_count=last.transaction_count, resilience=resilience, corrected=tuple(corrected),
            continuity_checked=all(chain.continuity_checked for chain in chains),
            authenticated_state_bytes=source.state_bytes, trusted_keys_bytes=source.trusted_keys_bytes,
            source_evidence_bytes=source.evidence_bytes)


__all__ = ["AuthenticatedResilienceFacts", "AuthenticatedResilienceState", "InstalledResilienceAttestationIssuer",
           "InstalledResilienceHistoryVerifier", "IssuedResilienceAttestation", "VerifiedResilienceHistory"]
