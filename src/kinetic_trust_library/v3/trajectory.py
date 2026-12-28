"""Native trajectory signatures, pairwise continuity and authenticated heads.

The resolver authenticates the accepted format/profile floor, current registry,
committed intent, unique selected head, accepted predecessor and any durable
migration activation. These checks compare that external evidence; they do not
implement consensus, persistence, migration consumption or transition authority.
"""
from dataclasses import dataclass
from datetime import datetime,timezone
from fractions import Fraction
import re
from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library.errors import ValidationError,ProofFormatError
from .trust_proof_json import _parse_jcs_object
from .root_lifecycle import _time
from .installed_root import RootVerificationFailure,_check_bond_parties,_posted_stake
from .sponsorship_capital import BondCapital
from .sponsorship_repair import InstalledSponsorshipRepairVerifier,SponsorshipRepairAssessment
from .federated_sponsorship import InstalledFederatedSponsorshipVerifier,FederatedSponsorshipAssessment
from .demand_supplier import _digest
from .trust_proof_time import oracle_key_life_allowed


# Names what a verified record was checked against: its birth, sponsor, generation
# steps and lineage. Change it when a later Library checks more.
TRAJECTORY_RULES="trajectory-birth-and-advancement-v1"
_POLICY_DIGESTS=frozenset({"sponsorship_repair_profile_digest","federated_sponsorship_profile_digest","advancement_profile_digest"})


class TrajectoryStateUnavailable(Exception):
    pass


@dataclass(frozen=True, slots=True)
class AuthenticatedGenesisSponsorship:
    record_hash: str
    bond_bytes: bytes
    context_bytes: bytes
    # The sponsor as it stood when it posted the bond, with the meaning that
    # AuthenticatedRootInstrument gives them. None means unestablished.
    sponsor_ial: int | None = None
    sponsor_commitments: tuple[BondCapital, ...] | None = None


def _check_genesis_bond(bond,binding,*,check_inventory):
    """Refuse a genesis from a bond that its sponsor could not have posted."""
    from . import _trajectory_reference as t
    try:
        _check_bond_parties(bond,_parse_jcs_object(binding.context_bytes))
        _posted_stake(bond,binding,check_inventory=check_inventory)
    except (RootVerificationFailure,KeyError,TypeError,ValueError) as exc:
        raise t.InvalidRecord("genesis bond was not valid as posted") from exc


@dataclass(frozen=True, slots=True)
class AuthenticatedTrajectoryContext:
    state_bytes: bytes
    trusted_keys_bytes: bytes
    evidence_bytes: bytes
    genesis_sponsorship: AuthenticatedGenesisSponsorship | None = None


@dataclass(frozen=True, slots=True, init=False)
class TrajectoryVerificationResult:
    reason: str
    checked_at: int
    canonical_record_bytes: bytes | None
    record_hash: str | None
    commit_intent: str | None
    authenticated_state_bytes: bytes | None
    trusted_keys_bytes: bytes | None
    source_evidence_bytes: bytes | None
    genesis_sponsorship: SponsorshipRepairAssessment | None
    genesis_federated_sponsorship: FederatedSponsorshipAssessment | None
    # False means rate and location limits were not installed, not that they held.
    continuity_checked: bool
    # Keep this with the accepted head. A later record needs it back.
    verification_rules: str | None

    def __init__(self,*args,**kwargs):
        raise TypeError("trajectory results are derived by an installed verifier")


def _expected(value):
    from . import _trajectory_reference as t
    required={"trusted_level","trusted_profile_digest","expected_agent","expected_zone","expected_chain","minimum_record_format"}
    if (type(value) is not dict or not required<=set(value) or set(value)-required-_POLICY_DIGESTS
            or type(value["trusted_level"]) is not int or value["trusted_level"] not in (1,2,3)
            or value["minimum_record_format"]!=t.VERSION):
        raise ValidationError("installed native trajectory expectations are invalid")
    algorithm,count=("sha384",96) if value["trusted_level"]==3 else ("sha256",64)
    if type(value["trusted_profile_digest"]) is not str or not re.fullmatch(algorithm+r":[0-9a-f]{"+str(count)+"}",value["trusted_profile_digest"]):
        raise ValidationError("installed trajectory profile digest does not meet the trusted level")
    for field in ("expected_agent","expected_zone","expected_chain"):
        t.literal(value[field])
    return {k:v for k,v in value.items() if k!="minimum_record_format" and k not in _POLICY_DIGESTS}


def _seconds(text):
    from . import _trajectory_reference as t
    elapsed=t.instant(text)-datetime(1970,1,1,tzinfo=timezone.utc)
    return Fraction(elapsed.days*86400+elapsed.seconds)+Fraction(elapsed.microseconds,1000000)


def _integrity(record,expected,keys,now):
    from . import _trajectory_reference as t
    # Shared key loading contains no artifact-specific policy; the trajectory
    # reference separately verifies the exact signing purposes and strength.
    from ._jws_keys import load_key_binding as _binding
    agent,agent_key=_binding(keys,record["agent_signature"])
    oracle,oracle_key=_binding(keys,record["oracle_attestation"]["oracle_signature"])
    evidence=t.verify_record(record,agent,oracle,**_expected(expected))
    event,attested=_seconds(record["timestamp"]),_seconds(record["oracle_attestation"]["attestation_time"])
    if not event<=attested<=now:
        raise t.InvalidRecord("record or Oracle attestation is in the future")
    for key,instant in ((agent_key,event),(oracle_key,attested)):
        if not key["not_before"]<=instant<key["not_after"]:
            raise t.InvalidRecord("signature is outside its trusted key/role interval")
    if not oracle_key_life_allowed(oracle_key["not_before"],oracle_key["not_after"]):
        raise t.InvalidRecord("an Oracle signing key is limited to two years")
    return evidence


def _continuity_profile(raw):
    """Parse the deployment's configured limits; the RFC sets no default value."""
    if type(raw) is not bytes:raise ValidationError("continuity limits must be immutable installed bytes")
    p=_parse_jcs_object(raw)
    if (set(p)!={"id","version","formula","maximum_transaction_rate","minimum_traversal_seconds"}
            or type(p["id"]) is not str or not p["id"] or not _time(p["version"]) or p["version"]==0
            or p["formula"]!="adjacent-record-continuity-v1" or type(p["minimum_traversal_seconds"]) is not list
            or len(p["minimum_traversal_seconds"])>65536):
        raise ValidationError("invalid installed continuity limits")
    rate=Fraction(as_decimal(p["maximum_transaction_rate"],name="maximum transaction rate",minimum=0))
    if rate==0:raise ValidationError("maximum transaction rate must be positive")
    routes={}
    for route in p["minimum_traversal_seconds"]:
        if (type(route) is not dict or set(route)!={"from","to","seconds"}
                or any(type(route[name]) is not str or not route[name] for name in ("from","to"))
                or route["from"]==route["to"] or (route["from"],route["to"]) in routes):
            raise ValidationError("invalid or duplicate declared traversal")
        routes[route["from"],route["to"]]=Fraction(as_decimal(route["seconds"],name="minimum traversal seconds",minimum=0))
    return rate,routes


def _lineage(generation):
    return "sponsored" if generation<3 else "independent" if generation<7 else "guarantor"


# KTP-IDENTITY 8.6: minimum days in each generation before the next step. The RFC
# publishes no minimum beyond generation 7, so no later step can be shown to hold.
_MINIMUM_DAYS=(90,90,365,180,180,180,2555)


def _advancement_profile(raw):
    """Parse the resilience floors that a deployment MUST declare."""
    if type(raw) is not bytes:raise ValidationError("advancement floors must be immutable installed bytes")
    p=_parse_jcs_object(raw)
    floors=p.get("minimum_resilience")
    if (set(p)!={"id","version","formula","minimum_resilience"} or type(p["id"]) is not str or not p["id"]
            or not _time(p["version"]) or p["version"]==0 or p["formula"]!="generation-advancement-v1"
            or type(floors) is not list or len(floors)!=len(_MINIMUM_DAYS)):
        raise ValidationError("invalid installed advancement floors")
    return tuple(as_decimal(floor,name="minimum resilience",minimum=0) for floor in floors)


def _check_advancement(record,previous,evidence,floors):
    """Require the time, resilience and survival conditions; all three MUST hold."""
    from . import _trajectory_reference as t
    leaving=previous["current_state"]["generation"]
    if leaving>=len(_MINIMUM_DAYS):
        raise t.InvalidRecord("the RFC publishes no minimum time for this generation step")
    if (floors is None or type(evidence) is not dict
            or set(evidence)!={"generation","started_at","as_of","resilience_score","critical_violations"}
            or type(evidence["generation"]) is not int or evidence["generation"]!=leaving
            # What was true at the step, not at this check.
            or evidence["as_of"]!=record["timestamp"]):
        raise t.InvalidRecord("authenticated evidence for this generation step is unavailable")
    started=_seconds(evidence["started_at"])
    before=_seconds(previous["timestamp"])
    # The predecessor is already in this generation. It begins it as an ordinary first
    # record, or when its own signed step led into it.
    begins=(previous["migration_checkpoint"] is None if previous["sequence"]==0
        else previous["previous_state"]["generation"]!=leaving)
    if started>before or begins and started!=before:
        raise t.InvalidRecord("generation start contradicts the predecessor")
    if _seconds(record["timestamp"])-started<_MINIMUM_DAYS[leaving]*86400:
        raise t.InvalidRecord("generation step precedes its minimum time")
    if as_decimal(evidence["resilience_score"],name="resilience score",minimum=0)<floors[leaving]:
        raise t.InvalidRecord("generation step is below the declared resilience floor")
    if type(evidence["critical_violations"]) is not int or evidence["critical_violations"]!=0:
        raise t.InvalidRecord("a CRITICAL violation in this generation bars the step")


def _check_continuity(record,previous,limits):
    """Apply KTP-IDENTITY continuity to one adjacent pair of signed records."""
    from . import _trajectory_reference as t
    after=record["current_state"]
    if after["lineage"]!=_lineage(after["generation"]):
        raise t.InvalidRecord("lineage stage does not derive from generation")
    if limits is not None and Fraction(str(record["velocity"]))>limits[0]:
        raise t.InvalidRecord("transaction rate exceeds the configured limit")
    if previous is None:return
    before=previous["current_state"]
    if before["lineage"]!=_lineage(before["generation"]):
        raise t.InvalidRecord("lineage stage of the predecessor does not derive from generation")
    # Each generation has its own advancement conditions and minimum time.
    if not 0<=after["generation"]-before["generation"]<=1:
        raise t.InvalidRecord("generation cannot regress or skip between adjacent records")
    if limits is None:return
    rate,routes=limits
    elapsed=_seconds(record["timestamp"])-_seconds(previous["timestamp"])
    if elapsed*rate<1:raise t.InvalidRecord("adjacent records exceed the configured transaction rate")
    route=(before["location"],after["location"])
    if route[0]!=route[1] and (route not in routes or elapsed<routes[route]):
        raise t.InvalidRecord("location transition is undeclared or faster than its minimum traversal")


@dataclass(frozen=True, slots=True)
class InstalledTrajectoryVerifier:
    expected_context_bytes: bytes
    adapter: object
    sponsorship_repair_verifier: InstalledSponsorshipRepairVerifier | None = None
    federated_sponsorship_verifier: InstalledFederatedSponsorshipVerifier | None = None
    continuity_profile_bytes: bytes | None = None
    # Without the declared floors no record may move an agent up a generation.
    advancement_profile_bytes: bytes | None = None

    def __post_init__(self):
        if type(self.expected_context_bytes) is not bytes or not callable(getattr(self.adapter,"resolve",None)):
            raise ValidationError("installed trajectory verifier is invalid")
        if self.continuity_profile_bytes is not None:_continuity_profile(self.continuity_profile_bytes)
        if self.advancement_profile_bytes is not None:_advancement_profile(self.advancement_profile_bytes)
        expected=_parse_jcs_object(self.expected_context_bytes);_expected(expected)
        if "sponsorship_repair_profile_digest" in expected:
            verifier=self.sponsorship_repair_verifier
            algorithm="sha384" if expected["trusted_level"]==3 else "sha256"
            if (type(verifier) is not InstalledSponsorshipRepairVerifier or verifier.algorithm!=algorithm
                    or verifier.expected_zone!=expected["expected_zone"]
                    or _digest(_parse_jcs_object(verifier.profile_bytes),algorithm)!=expected["sponsorship_repair_profile_digest"]):
                raise ValidationError("selected trajectory sponsorship policy differs from installed profile/zone")
        elif self.sponsorship_repair_verifier is not None:
            raise ValidationError("trajectory sponsorship checks require an explicit profile binding")
        if "federated_sponsorship_profile_digest" in expected:
            policy=self.federated_sponsorship_verifier;algorithm="sha384" if expected["trusted_level"]==3 else "sha256"
            if (type(policy) is not InstalledFederatedSponsorshipVerifier or policy.algorithm!=algorithm
                    or _parse_jcs_object(policy.profile_bytes)["receiving_zone"]!=expected["expected_zone"]
                    or _digest(_parse_jcs_object(policy.profile_bytes),algorithm)!=expected["federated_sponsorship_profile_digest"]):
                raise ValidationError("selected trajectory cross-zone sponsorship differs from installed profile/zone")
        elif self.federated_sponsorship_verifier is not None:
            raise ValidationError("trajectory cross-zone sponsorship requires an explicit profile binding")
        if ("advancement_profile_digest" in expected)!=(self.advancement_profile_bytes is not None):
            raise ValidationError("trajectory advancement floors require an explicit profile binding")
        if self.advancement_profile_bytes is not None and expected["advancement_profile_digest"]!=_digest(
                _parse_jcs_object(self.advancement_profile_bytes),"sha384" if expected["trusted_level"]==3 else "sha256"):
            raise ValidationError("selected trajectory advancement floors differ from the installed profile")

    def verify(self, record_bytes: bytes, *, now: int, clock_healthy: bool) -> TrajectoryVerificationResult:
        from . import _trajectory_reference as t
        from ._jws_keys import load_key_binding as _binding
        if type(record_bytes) is not bytes or not _time(now):
            raise ValidationError("trajectory verification requires immutable bytes and trusted time")
        values=dict(reason="TRAJECTORY_UNAVAILABLE",checked_at=now,canonical_record_bytes=None,record_hash=None,
            commit_intent=None,authenticated_state_bytes=None,trusted_keys_bytes=None,source_evidence_bytes=None,genesis_sponsorship=None,genesis_federated_sponsorship=None,verification_rules=None,continuity_checked=False)
        def result():
            value=object.__new__(TrajectoryVerificationResult)
            for name,member in values.items():object.__setattr__(value,name,member)
            return value
        if clock_healthy is not True:return result()
        try:
            source=self.adapter.resolve(expected_context_bytes=self.expected_context_bytes,checked_at=now)
        except TrajectoryStateUnavailable:
            return result()
        if (type(source) is not AuthenticatedTrajectoryContext
                or any(type(raw) is not bytes for raw in (source.state_bytes,source.trusted_keys_bytes,source.evidence_bytes))
                or not source.evidence_bytes):
            raise ValidationError("trajectory resolver returned invalid authenticated context")
        in_sponsorship_provider=False
        try:
            state=_parse_jcs_object(source.state_bytes)
            expected=_parse_jcs_object(self.expected_context_bytes)
            if (set(state)-{"advancement","predecessor_rules"}!={"checked_at","context","head","predecessor","predecessor_context","migration"}
                    or not _time(state["checked_at"]) or state["checked_at"]!=now
                    or t.canonical(state["context"])!=self.expected_context_bytes):
                return result()
            if len(record_bytes)>262144:raise t.InvalidRecord("trajectory exceeds installed byte limit")
            record=_parse_jcs_object(record_bytes)
            keys=_parse_jcs_object(source.trusted_keys_bytes)
            evidence=_integrity(record,expected,keys,now)
            t.verify_head_binding(record,state["head"])
            previous=state["predecessor"]
            if record["sequence"]==0:
                if (previous is not None or state["predecessor_context"] is not None
                        or record["previous_hash"] is not None or record["previous_state"] is not None):
                    raise t.InvalidRecord("genesis has a predecessor")
            else:
                if type(previous) is not dict or type(state["predecessor_context"]) is not dict:
                    raise t.InvalidRecord("accepted predecessor is unavailable")
                prior_context=state["predecessor_context"]
                if any(prior_context[k]!=expected[k] for k in ("expected_agent","expected_zone","expected_chain")):
                    raise t.InvalidRecord("predecessor belongs to another identity or chain")
                _integrity(previous,prior_context,keys,now)
                if (record["sequence"]!=previous["sequence"]+1 or record["previous_hash"]!=previous["record_hash"]
                        or t.canonical(record["previous_state"])!=t.canonical(previous["current_state"])
                        or t.instant(record["timestamp"])<=t.instant(previous["timestamp"])):
                    raise t.InvalidRecord("trajectory continuity failed")
                # This pair shows its own birth and steps, not those of earlier records.
                if previous["sequence"]>0 and state.get("predecessor_rules")!=TRAJECTORY_RULES:
                    values["reason"]="TRAJECTORY_HISTORY_REQUIRED"
                    return result()
            limits=None if self.continuity_profile_bytes is None else _continuity_profile(self.continuity_profile_bytes)
            _check_continuity(record,previous,limits)
            if previous is not None and record["current_state"]["generation"]!=previous["current_state"]["generation"]:
                floors=None if self.advancement_profile_bytes is None else _advancement_profile(self.advancement_profile_bytes)
                _check_advancement(record,previous,state.get("advancement"),floors)
            birth=record if record["sequence"]==0 else previous if previous["sequence"]==0 else None
            # KTP-IDENTITY A.1. Only an approved migration carries a history over.
            if birth is not None and (birth["action"]["action_type"]!="GENESIS"
                    or birth["migration_checkpoint"] is None and birth["current_state"]["generation"]!=0):
                raise t.InvalidRecord("genesis must declare GENESIS and start at generation 0")
            sponsorship_selected=self.sponsorship_repair_verifier is not None or self.federated_sponsorship_verifier is not None
            if not sponsorship_selected and birth is not None and birth["migration_checkpoint"] is None:
                # KTP-IDENTITY: a genesis transaction requires a Sponsorship Bond.
                values["reason"]="TRAJECTORY_SPONSORSHIP_REQUIRED"
                return result()
            if sponsorship_selected and birth is not None and birth["migration_checkpoint"] is None:
                binding=source.genesis_sponsorship
                if (type(binding) is not AuthenticatedGenesisSponsorship or binding.record_hash!=birth["record_hash"]
                        or type(binding.bond_bytes) is not bytes or type(binding.context_bytes) is not bytes):
                    raise t.InvalidRecord("authenticated genesis sponsorship binding is unavailable")
                birth_time=_seconds(birth["timestamp"])
                if self.sponsorship_repair_verifier is not None:
                    in_sponsorship_provider=True
                    sponsorship=self.sponsorship_repair_verifier.evaluate(binding.bond_bytes,context_bytes=binding.context_bytes,
                        evaluated_at=now,clock_healthy=clock_healthy)
                    in_sponsorship_provider=False
                    bond=_parse_jcs_object(sponsorship.authenticated_bond_body_bytes)
                    if (not sponsorship.eligible or sponsorship.subject!=birth["agent_id"] or sponsorship.zone_id!=birth["zone_id"]
                            or sponsorship.opened_at>birth_time or not bond["start_time"]<=birth_time<bond["end_time"]):
                        raise t.InvalidRecord("genesis bond was not eligible at the actor's birth")
                    _check_genesis_bond(bond,binding,check_inventory=True)
                    values["genesis_sponsorship"]=sponsorship
                if self.federated_sponsorship_verifier is not None:
                    in_sponsorship_provider=True
                    cross=self.federated_sponsorship_verifier.evaluate(binding.bond_bytes,context_bytes=binding.context_bytes,
                        evaluated_at=now,clock_healthy=clock_healthy)
                    in_sponsorship_provider=False
                    bond=_parse_jcs_object(cross.authenticated_bond_body_bytes)
                    if (not cross.opening_valid or cross.subject!=birth["agent_id"] or cross.receiving_zone!=birth["zone_id"]
                            or cross.opened_at>birth_time or not bond["start_time"]<=birth_time<min(bond["end_time"],cross.ends_at)):
                        raise t.InvalidRecord("cross-zone genesis bond was not eligible at the actor's birth")
                    # The cross-zone policy checks its own inventory.
                    _check_genesis_bond(bond,binding,check_inventory=False)
                    values["genesis_federated_sponsorship"]=cross
            elif not sponsorship_selected and source.genesis_sponsorship is not None:
                raise t.InvalidRecord("genesis sponsorship source cannot select an uninstalled policy")
            migration=state["migration"]
            # The first continuation still supplies the complete genesis.
            # Verify its activation under its own historical profile, just
            # as for a direct genesis check. Older history is resolver-owned.
            if birth is not None and (birth["migration_checkpoint"] is not None or migration is not None):
                birth_context=expected if birth is record else state["predecessor_context"]
                if (type(migration) is not dict or set(migration)!={"token","checkpoint_digest","approved_state","activated_at"}):
                    raise t.InvalidRecord("authenticated migration activation is unavailable")
                token=migration["token"]
                authority,key=_binding(keys,token)
                checkpoint=_parse_jcs_object(t.unb64(token.split(".")[1]))
                t.verify_migration(checkpoint,token,authority,birth,trusted_level=birth_context["trusted_level"],
                    trusted_checkpoint_digest=migration["checkpoint_digest"],trusted_revalidated_state=migration["approved_state"],
                    trusted_now=migration["activated_at"])
                activation=_seconds(migration["activated_at"])
                if not key["not_before"]<=_seconds(checkpoint["issued_at"])<=activation<key["not_after"] or activation>now:
                    raise t.InvalidRecord("migration activation key/time binding failed")
                if birth is not record and t.instant(record["timestamp"]) < t.instant(migration["activated_at"]):
                    raise t.InvalidRecord("trajectory continuation predates migration activation")
                if not (_seconds(checkpoint["issued_at"])<=_seconds(birth["timestamp"])
                        <=_seconds(birth["oracle_attestation"]["attestation_time"])<=activation):
                    raise t.InvalidRecord("migration activation predates its complete signed genesis")
        except (ValueError,ValidationError,ProofFormatError,KeyError,TypeError,IndexError,UnicodeError,RecursionError):
            if in_sponsorship_provider:raise
            values["reason"]="TRAJECTORY_INVALID"
            return result()
        values.update(reason="TRAJECTORY_VERIFIED",verification_rules=TRAJECTORY_RULES,continuity_checked=limits is not None,canonical_record_bytes=record_bytes,record_hash=evidence["record_hash"],
            commit_intent=evidence["commit_intent"],authenticated_state_bytes=source.state_bytes,trusted_keys_bytes=source.trusted_keys_bytes,
            source_evidence_bytes=source.evidence_bytes)
        return result()


__all__=["TRAJECTORY_RULES","InstalledTrajectoryVerifier","AuthenticatedTrajectoryContext","AuthenticatedGenesisSponsorship","TrajectoryVerificationResult","TrajectoryStateUnavailable"]
