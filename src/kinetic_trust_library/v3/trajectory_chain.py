"""Verification of a whole trajectory chain, or of its continuation.

The single-record verifier takes the resolver's word for everything before the
last two records. This one reads the records themselves: every signature and
hash, every link, each generation step, the birth and whether each state was
possible (KTP-IDENTITY, Chain Verification). The source still authenticates the
final head, the keys, the profiles that applied over time and a migration.
"""
from dataclasses import dataclass

from kinetic_trust_library.errors import ValidationError

from .federated_sponsorship import FederatedSponsorshipAssessment
from .root_lifecycle import _time
from .sponsorship_repair import SponsorshipRepairAssessment
from .trajectory import (
    TRAJECTORY_STATE_RULES, AuthenticatedGenesisSponsorship, InstalledTrajectoryVerifier, TrajectoryStateUnavailable, _REFUSALS,
    _HistoryRequired, _SourceFailed, _SponsorshipRequired, _advancement_profile, _check_advancement, _check_birth, _check_continuity,
    _check_link, _check_migration, _check_sponsorship, _check_state, _continuity_profile, _decision_used, _evaluation_weights,
    _expected, _integrity, _seconds,
)
from .trust_proof_json import _parse_jcs_object


# Names what a checkpoint's records were checked against. Change it when a later
# Library checks more, so that older checkpoints need the whole history again.
TRAJECTORY_CHAIN_RULES = "trajectory-chain-v2"
_STATE = {"checked_at", "context", "head", "contexts", "advancements", "migration", "checkpoint"}


@dataclass(frozen=True, slots=True)
class AuthenticatedTrajectoryHistory:
    state_bytes: bytes
    trusted_keys_bytes: bytes
    evidence_bytes: bytes
    # Every evaluation profile that applied. Their digests in the state vouch for them.
    evaluation_profiles: tuple[bytes, ...]
    genesis_sponsorship: AuthenticatedGenesisSponsorship | None = None


@dataclass(frozen=True, slots=True, init=False)
class TrajectoryChainResult:
    reason: str
    checked_at: int
    # "full" from the first record, or "continued" from an earlier result.
    scope: str | None
    # The record at which checking stopped, or None if no single record is at fault.
    failed_index: int | None
    canonical_records: tuple[bytes, ...] | None
    # The final hash of each of these records, in the same order.
    record_hashes: tuple[str, ...] | None
    # Also in this order. Neither an ID nor a decision may appear twice in one chain.
    record_ids: tuple[str, ...] | None
    # Digest of the readiness decision that a completed action used, else None.
    readiness_digests: tuple[str | None, ...] | None
    head_bytes: bytes | None
    # Keep this with the accepted head to continue from here later.
    checkpoint_bytes: bytes | None
    # What the single-record verifier needs as predecessor_rules.
    verification_rules: str | None
    # Completed actions after the first record, refused ones not included.
    transaction_count: int | None
    # None after a migration, until a step's evidence dates the generation.
    generation_started_at: str | None
    # False means rate and location limits were not installed, not that they held.
    continuity_checked: bool
    genesis_sponsorship: SponsorshipRepairAssessment | None
    genesis_federated_sponsorship: FederatedSponsorshipAssessment | None
    authenticated_state_bytes: bytes | None
    trusted_keys_bytes: bytes | None
    source_evidence_bytes: bytes | None

    def __init__(self, *args, **kwargs):
        raise TypeError("trajectory chain results are derived by an installed verifier")


def _contexts(declared, expected):
    """Return (first sequence, expectations) for each period, the current one last."""
    from . import _trajectory_reference as t
    if type(declared) is not list or not declared:
        raise t.InvalidRecord("the contexts of this history are unavailable")
    periods = []
    for one in declared:
        if type(one) is not dict or set(one) != {"from_sequence", "trusted_level", "trusted_profile_digest"}:
            raise t.InvalidRecord("invalid historical context")
        if not _time(one["from_sequence"]) or periods and one["from_sequence"] <= periods[-1][0]:
            raise t.InvalidRecord("historical contexts must follow each other")
        context = {**expected, "trusted_level": one["trusted_level"], "trusted_profile_digest": one["trusted_profile_digest"]}
        _expected(context)
        periods.append((one["from_sequence"], context))
    if periods[-1][1] != expected:
        raise t.InvalidRecord("the last historical context is not the installed one")
    return periods


def _weights(profiles, periods):
    """Return the Risk Factor weights for each profile digest that a period names."""
    from . import _trajectory_reference as t
    available = {}
    for raw in profiles:
        profile = _parse_jcs_object(raw)
        available.update({t.digest(profile, level): raw for level in (2, 3)})
    return {context["trusted_profile_digest"]: _evaluation_weights(
        available[context["trusted_profile_digest"]], context["trusted_profile_digest"]) for _, context in periods}


def _advancements(declared):
    from . import _trajectory_reference as t
    if type(declared) is not list or any(type(one) is not dict for one in declared):
        raise t.InvalidRecord("generation evidence must be a list")
    # An agent leaves each generation once.
    steps = {one["generation"]: one for one in declared}
    if len(steps) != len(declared):
        raise t.InvalidRecord("two pieces of evidence for one generation step")
    return steps


def _resume(checkpoint, record):
    """Return the count and generation start that an earlier result showed for its last record."""
    from . import _trajectory_reference as t
    if checkpoint is None:
        raise _HistoryRequired()
    if type(checkpoint) is not dict or set(checkpoint) != {"rules", "head", "transaction_count", "generation_started_at"}:
        raise t.InvalidRecord("invalid trajectory checkpoint")
    if checkpoint["rules"] != TRAJECTORY_CHAIN_RULES:
        raise _HistoryRequired()
    t.verify_head_binding(record, checkpoint["head"])
    if record["migration_checkpoint"] is not None:
        # Its successor must not predate the activation, and a checkpoint does not say when that was.
        raise _HistoryRequired()
    count, started = checkpoint["transaction_count"], checkpoint["generation_started_at"]
    if not _time(count) or count > record["sequence"] or started is not None and _seconds(started) > _seconds(record["timestamp"]):
        raise t.InvalidRecord("trajectory checkpoint contradicts its own record")
    return count, started


@dataclass(frozen=True, slots=True)
class InstalledTrajectoryChainVerifier:
    # Supplies the expected context and the sponsorship, limit and floor policies.
    verifier: InstalledTrajectoryVerifier
    source: object

    def __post_init__(self):
        if type(self.verifier) is not InstalledTrajectoryVerifier or not callable(getattr(self.source, "resolve_history", None)):
            raise ValidationError("installed trajectory chain verifier is invalid")

    def verify(self, records: tuple[bytes, ...], *, now: int, clock_healthy: bool) -> TrajectoryChainResult:
        """Check records in order, from the first one or from a checkpoint's record on."""
        from . import _trajectory_reference as t
        if (type(records) is not tuple or not records or any(type(raw) is not bytes for raw in records) or not _time(now)):
            raise ValidationError("trajectory chain verification requires immutable records and trusted time")
        values = dict.fromkeys(TrajectoryChainResult.__slots__) | dict(
            reason="TRAJECTORY_CHAIN_UNAVAILABLE", checked_at=now, continuity_checked=False)

        def result(**changes):
            value = object.__new__(TrajectoryChainResult)
            for name, member in (values | changes).items():
                object.__setattr__(value, name, member)
            return value
        if clock_healthy is not True:
            return result()
        installed = self.verifier
        try:
            source = self.source.resolve_history(expected_context_bytes=installed.expected_context_bytes, checked_at=now)
        except TrajectoryStateUnavailable:
            return result()
        if (type(source) is not AuthenticatedTrajectoryHistory or type(source.evaluation_profiles) is not tuple
                or any(type(raw) is not bytes for raw in (
                    source.state_bytes, source.trusted_keys_bytes, source.evidence_bytes, *source.evaluation_profiles))
                or not source.evidence_bytes):
            raise ValidationError("trajectory history source returned invalid authenticated evidence")
        index = None
        try:
            state = _parse_jcs_object(source.state_bytes)
            if (set(state) != _STATE or not _time(state["checked_at"]) or state["checked_at"] != now
                    or t.canonical(state["context"]) != installed.expected_context_bytes):
                return result()
            keys = _parse_jcs_object(source.trusted_keys_bytes)
            periods = _contexts(state["contexts"], _parse_jcs_object(installed.expected_context_bytes))
            weights = _weights(source.evaluation_profiles, periods)
            steps = _advancements(state["advancements"])
            limits = None if installed.continuity_profile_bytes is None else _continuity_profile(installed.continuity_profile_bytes)
            floors = None if installed.advancement_profile_bytes is None else _advancement_profile(installed.advancement_profile_bytes)
            previous, names, hashes, decisions, used = None, {}, [], [], set()
            count, started, sponsorship = 0, None, (None, None)
            for index, raw in enumerate(records):
                if len(raw) > 262144:
                    raise t.InvalidRecord("trajectory exceeds installed byte limit")
                record = _parse_jcs_object(raw)
                # Not yet verified, but a wrong one finds a context that it does not match.
                context = [context for first, context in periods if first <= record["sequence"]][-1]
                _integrity(record, context, keys, now)
                if record["record_id"] in names:
                    raise t.InvalidRecord("record ID is used twice")
                names[record["record_id"]] = None
                decision = _decision_used(record)
                if decision is not None:
                    if decision in used:
                        raise t.InvalidRecord("a readiness decision is used for two completed actions")
                    used.add(decision)
                decisions.append(decision)
                hashes.append(record["record_hash"])
                if previous is None and record["sequence"] != 0 or previous is None and state["checkpoint"] is not None:
                    count, started = _resume(state["checkpoint"], record)
                    if state["migration"] is not None or source.genesis_sponsorship is not None:
                        raise t.InvalidRecord("a continued check cannot also check a birth")
                    previous = record
                    continue
                if previous is None:
                    _check_birth(record)
                    sponsorship = _check_sponsorship(installed, record, source.genesis_sponsorship, now)
                    _check_migration(state["migration"], record, context["trusted_level"], keys, now)
                    started = record["timestamp"] if record["migration_checkpoint"] is None else None
                else:
                    _check_link(record, previous)
                    if index == 1 and state["migration"] is not None:
                        _check_migration(state["migration"], previous, first_level, keys, now, following=record)
                _check_continuity(record, previous, limits)
                _check_state(record, previous, weights[context["trusted_profile_digest"]])
                if previous is not None:
                    leaving = previous["current_state"]["generation"]
                    if record["current_state"]["generation"] != leaving:
                        _check_advancement(record, previous, steps.get(leaving), floors, known_start=started)
                        started = record["timestamp"]
                    count += record["action"]["result"] == "success"
                else:
                    first_level = context["trusted_level"]
                previous = record
            index = None
            t.verify_head_binding(previous, state["head"])
        except _SourceFailed as failure:
            raise failure.error
        except _SponsorshipRequired:
            return result(reason="TRAJECTORY_CHAIN_SPONSORSHIP_REQUIRED", failed_index=index)
        except _HistoryRequired:
            return result(reason="TRAJECTORY_CHAIN_HISTORY_REQUIRED", failed_index=index)
        except _REFUSALS:
            return result(reason="TRAJECTORY_CHAIN_INVALID", failed_index=index)
        head = t.head_binding(previous)
        full = state["checkpoint"] is None
        return result(
            reason="TRAJECTORY_CHAIN_VERIFIED" if full else "TRAJECTORY_CHAIN_CONTINUED", scope="full" if full else "continued",
            canonical_records=records, record_hashes=tuple(hashes), record_ids=tuple(names), readiness_digests=tuple(decisions),
            head_bytes=t.canonical(head), checkpoint_bytes=t.canonical(dict(
                rules=TRAJECTORY_CHAIN_RULES, head=head, transaction_count=count, generation_started_at=started)),
            verification_rules=TRAJECTORY_STATE_RULES, transaction_count=count, generation_started_at=started,
            continuity_checked=limits is not None, genesis_sponsorship=sponsorship[0], genesis_federated_sponsorship=sponsorship[1],
            authenticated_state_bytes=source.state_bytes, trusted_keys_bytes=source.trusted_keys_bytes,
            source_evidence_bytes=source.evidence_bytes)


__all__ = ["TRAJECTORY_CHAIN_RULES", "AuthenticatedTrajectoryHistory", "InstalledTrajectoryChainVerifier", "TrajectoryChainResult"]
