"""Native External Root projection behind an installed authentication adapter.

The adapter must authenticate complete signed instrument bytes and witnesses,
current source inputs, exposure semantics, a finite noncyclic person/institution
chain outside the agent graph, and complete authoritative event history with
authorized issuer/adjudicator roles. No production envelope is invented here.
"""
from dataclasses import dataclass
from decimal import Decimal, Context, localcontext
import hashlib
from fractions import Fraction
from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library.agent_identity import validate_agent_uri
from kinetic_trust_library.errors import ValidationError, ProofFormatError
from .canonical_json import canonical_json
from .root_lifecycle import RootLifecycleEvent, project_root_lifecycle, _time
from .root_projection import validate_root_projection
from .trust_proof_json import _parse_jcs_object, digest_jcs
from .sponsorship_repair import InstalledSponsorshipRepairVerifier,SponsorshipRepairAssessment
from .federated_sponsorship import InstalledFederatedSponsorshipVerifier,FederatedSponsorshipAssessment
from .demand_supplier import _digest
from .execution_observation import _name
from .person_standing import _person
from .sponsorship_capital import BondCapital, calculate_person_stake, calculate_sponsor_stake, project_sponsor_capital


class RootVerificationFailure(Exception):
    pass


@dataclass(frozen=True, slots=True)
class AuthenticatedRootInstrument:
    body_bytes: bytes
    events: tuple[RootLifecycleEvent, ...]
    issuer_zone: str | None = None
    person_standing_bytes: bytes | None = None
    # Authenticated at posting for the exact issuer and bond. Never a wire claim.
    sponsor_ial: int | None = None
    # Every other bond and residual the sponsor held at posting, across all
    # zones. An empty tuple asserts there were none; None means unestablished.
    sponsor_commitments: tuple[BondCapital, ...] | None = None


@dataclass(frozen=True, slots=True, init=False)
class RootAssessment:
    projection_bytes: bytes
    complete_instrument_bytes: bytes
    authenticated_body_bytes: bytes | None
    events: tuple[RootLifecycleEvent, ...]
    score: Decimal
    context_bytes: bytes
    evaluated_at: int
    score_numerator: int
    score_denominator: int
    sponsorship_repair: SponsorshipRepairAssessment | None
    federated_sponsorship: FederatedSponsorshipAssessment | None
    issuer_zone: str | None
    person_standing_bytes: bytes | None
    # This deployment could accept the bond when it was posted, whether or not it
    # gives credit now.
    bond_terms_verified: bool

    def __init__(self, *args, **kwargs):
        raise TypeError("RootAssessment is derived by an installed root verifier")

    def require_breach_check(self) -> None:
        """Refuse credit from a bond whose root's breaches nobody counted.

        KTP-REPAIR 5.2 makes a bond void that a root opens over its breach limit.
        """
        if (_parse_jcs_object(self.projection_bytes)["kind"] == "sponsorship_bond"
                and self.sponsorship_repair is None and self.federated_sponsorship is None):
            raise ValidationError("SPONSORSHIP_BREACH_POLICY_REQUIRED")


def _posted_stake(body, authenticated, *, check_inventory):
    """Return the stake percentage and the exact amount that a bond posted."""
    inputs = body["inputs"]
    sponsor = as_decimal(inputs["sponsor_e_base"], name="sponsor standing", minimum=0, maximum=100)
    stake = as_decimal(inputs["stake_percentage"], name="stake", minimum=1, maximum=50)
    posted = calculate_person_stake if body["issuer"].startswith("person:") else calculate_sponsor_stake
    amount = posted(sponsor_base=sponsor, stake_percentage=stake, sponsor_ial=authenticated.sponsor_ial)
    if check_inventory:
        # KTP-IDENTITY 6.3: a bond stakes only what remains after every other bond.
        held = authenticated.sponsor_commitments
        if type(held) is not tuple:
            raise RootVerificationFailure("unverifiable")
        capital = project_sponsor_capital(sponsor_base=sponsor, bonds=held, now=body["start_time"])
        if capital.overcommitted or amount > capital.available_base:
            raise RootVerificationFailure("invalid_instrument")
    return stake, amount


def _may_sponsor(issuer) -> bool:
    """Tell whether an identifier names a person or an agent at the Guarantor stage.

    KTP-IDENTITY 8.3 starts that stage at generation 7 and lets no other agent
    sponsor. The adapter authenticates that the sponsor really is at it.
    """
    if _person(issuer):
        return True
    try:
        _, stage, generation, _, _ = validate_agent_uri(issuer).split(":")
    except ValidationError:
        return False
    return stage == "guarantor" and int(generation[:-3]) >= 7


def _check_bond_parties(body, context):
    """Refuse a bond that this sponsor cannot post or this subject cannot use."""
    issuer, generation = body["issuer"], context.get("generation")
    if not _may_sponsor(issuer) or issuer == body["subject"]:
        raise RootVerificationFailure("invalid_instrument")
    person_sponsor, root = issuer.startswith("person:"), body.get("root_person")
    undeclared = body.get("chain_length") is None or body.get("terminator") is None
    if person_sponsor and root != issuer and not (undeclared and root is None):
        raise RootVerificationFailure("invalid_instrument")
    if context.get("subject_profile") == "person":
        usable = person_sponsor and not set(context) & {"generation", "lineage", "mass_ceiling", "mitosis"}
    else:
        usable = context.get("lineage") == "sponsored" and type(generation) is int and 0 <= generation <= 2
    if not usable or context.get("proof_sponsor", issuer) != issuer:
        raise RootVerificationFailure("invalid_instrument")


@dataclass(frozen=True, slots=True)
class InstalledRootVerifier:
    adapter: object
    algorithm: str
    sponsorship_repair_verifier: InstalledSponsorshipRepairVerifier | None = None
    federated_sponsorship_verifier: InstalledFederatedSponsorshipVerifier | None = None

    def __post_init__(self):
        if self.algorithm not in ("sha256", "sha384") or not callable(getattr(self.adapter, "verify", None)):
            raise ValidationError("installed root verifier is invalid")
        if self.sponsorship_repair_verifier is not None and (type(self.sponsorship_repair_verifier) is not InstalledSponsorshipRepairVerifier
                or self.sponsorship_repair_verifier.algorithm!=self.algorithm):
            raise ValidationError("root and sponsorship repair policies differ")
        if self.federated_sponsorship_verifier is not None and (type(self.federated_sponsorship_verifier) is not InstalledFederatedSponsorshipVerifier
                or self.federated_sponsorship_verifier.algorithm!=self.algorithm
                or _parse_jcs_object(self.federated_sponsorship_verifier.profile_bytes).get("root_binding")!="credit-digest-ceiling-v1"):
            raise ValidationError("root and cross-zone sponsorship policies differ")

    def _bond_policies(self, authenticated, context):
        """Return the receiving zone, the cross-zone policy and the opening policy of a bond."""
        home, cross_zone = authenticated.issuer_zone, None
        if type(home) is not str or not home:
            raise RootVerificationFailure("unverifiable")
        receiver = context.get("receiving_zone")
        if receiver is None and self.federated_sponsorship_verifier is not None:
            receiver = _parse_jcs_object(self.federated_sponsorship_verifier.profile_bytes)["receiving_zone"]
        if receiver is None:
            receiver = home
        if type(receiver) is not str or not receiver:
            raise RootVerificationFailure("invalid_instrument")
        if receiver != home:
            cross_zone = self.federated_sponsorship_verifier
            if (cross_zone is None or context.get("federated_sponsorship_profile_digest")
                    != digest_jcs(cross_zone.profile_bytes,self.algorithm)):
                raise RootVerificationFailure("invalid_instrument")
        if self.sponsorship_repair_verifier is None and "sponsorship_repair_profile_digest" in context:
            raise RootVerificationFailure("invalid_instrument")
        return receiver, cross_zone, self.sponsorship_repair_verifier

    def _bond_was_valid(self, authenticated, context, evidence, federated, repair, **facts) -> bool:
        """Tell whether a bond without credit now was valid as posted.

        A lapse is reported before anything else about the bond is checked, so its
        reason alone does not show that the bond ever bound its sponsor. What a
        policy cannot confirm about the opening is not shown.
        """
        try:
            body = _parse_jcs_object(authenticated.body_bytes)
            if (body["kind"] != "sponsorship_bond" or not _time(body["start_time"]) or not _time(body["end_time"])
                    or body["start_time"] >= body["end_time"]):
                return False
            _check_bond_parties(body, context)
            _, cross_zone, opening = self._bond_policies(authenticated, context)
            with localcontext(Context(prec=34)):
                _posted_stake(body, authenticated, check_inventory=cross_zone is None)
            if cross_zone is not None:
                federated = federated or cross_zone.evaluate(evidence, clock_healthy=True, **facts)
                if (not federated.opening_valid or federated.home_zone != authenticated.issuer_zone
                        or federated.authenticated_bond_body_bytes != authenticated.body_bytes):
                    return False
            if opening is None:
                # Only the cross-zone policy counts the root's breaches itself.
                return cross_zone is not None
            repair = repair or opening.evaluate(evidence, clock_healthy=True, **facts)
            return repair.eligible and repair.authenticated_bond_body_bytes == authenticated.body_bytes
        except (RootVerificationFailure, ValidationError, ProofFormatError, KeyError, TypeError, ValueError):
            return False

    def evaluate(self, evidence: bytes, *, context_bytes: bytes, evaluated_at: int) -> RootAssessment:
        if type(evidence) is not bytes or type(context_bytes) is not bytes or not _time(evaluated_at):
            raise ValidationError("root evidence/context must be immutable with a valid evaluation time")
        context = _parse_jcs_object(context_bytes)
        projection = {"kind": "none", "status": "none", "reason": "unverifiable"}
        score = Decimal(0)
        exact_score = Fraction(0)
        authenticated = None
        person_standing_bytes=None
        sponsorship_repair=None
        federated_sponsorship=None
        in_adapter = False
        try:
            if not evidence:
                raise RootVerificationFailure("missing")
            hop = context.get("hop_bound")
            if type(hop) is not int or not 1 <= hop <= 12:
                raise RootVerificationFailure("invalid_instrument")
            in_adapter = True
            authenticated = self.adapter.verify(evidence, context_bytes=context_bytes, evaluated_at=evaluated_at)
            in_adapter = False
            if (type(authenticated) is not AuthenticatedRootInstrument
                    or type(authenticated.body_bytes) is not bytes or type(authenticated.events) is not tuple
                    or any(type(e) is not RootLifecycleEvent for e in authenticated.events)):
                authenticated = None
                raise RootVerificationFailure("unverifiable")
            body = _parse_jcs_object(authenticated.body_bytes)
            digest = f"{self.algorithm}:{hashlib.new(self.algorithm, evidence).hexdigest()}"
            if body.get("subject") != context.get("subject"):
                raise RootVerificationFailure("invalid_instrument")
            chain = body.get("chain_length")
            if chain is None or body.get("terminator") is None:
                # external-root §1: an undeclared chain lapses with wire reason missing.
                raise RootVerificationFailure("missing")
            if type(chain) is not int or not 1 <= chain <= 12:
                raise RootVerificationFailure("invalid_instrument")
            if chain > hop:
                raise RootVerificationFailure("over_hop_bound")
            state = project_root_lifecycle(
                instrument_digest=digest, subject=body["subject"], start_time=body["start_time"],
                end_time=body["end_time"], now=evaluated_at, events=authenticated.events)
            if state not in ("current", "non_renewable"):
                raise RootVerificationFailure(state)
            if "proof_exp" in context and (not _time(context["proof_exp"]) or context["proof_exp"] > body["end_time"]):
                raise RootVerificationFailure("invalid_instrument")
            kind = body["kind"]
            subject_kind = context.get("subject_profile")
            if subject_kind not in ("software", "person"):
                raise RootVerificationFailure("invalid_instrument")
            if subject_kind == "person" and not _name(context.get("receiving_zone")):
                raise RootVerificationFailure("invalid_instrument")
            projection = {"kind": kind, "status": state, "end_time": body["end_time"],
                          "terminator": body["terminator"], "root_person": body["root_person"], "chain_length": chain}
            inputs = body["inputs"]
            with localcontext(Context(prec=34)):
                if kind == "sponsorship_bond":
                    _check_bond_parties(body, context)
                    receiver, cross_zone, opening = self._bond_policies(authenticated, context)
                    if cross_zone is not None:
                        in_adapter=True
                        federated_sponsorship=cross_zone.evaluate(evidence,context_bytes=context_bytes,evaluated_at=evaluated_at,clock_healthy=True)
                        in_adapter=False
                        if (not federated_sponsorship.active or federated_sponsorship.receiving_zone!=receiver
                                or federated_sponsorship.home_zone!=authenticated.issuer_zone
                                or federated_sponsorship.authenticated_bond_body_bytes!=authenticated.body_bytes
                                or "proof_exp" in context and context["proof_exp"]>federated_sponsorship.expires_at):
                            raise RootVerificationFailure("invalid_instrument")
                        projection["end_time"]=min(body["end_time"],federated_sponsorship.ends_at)
                    if opening is not None:
                        in_adapter=True
                        sponsorship_repair=opening.evaluate(evidence,context_bytes=context_bytes,
                            evaluated_at=evaluated_at,clock_healthy=True)
                        in_adapter=False
                        if (not sponsorship_repair.eligible or sponsorship_repair.authenticated_bond_body_bytes!=authenticated.body_bytes
                                or "proof_exp" in context and context["proof_exp"]>sponsorship_repair.expires_at):
                            raise RootVerificationFailure("invalid_instrument")
                    # The cross-zone policy checks its own inventory.
                    stake, amount = _posted_stake(body, authenticated, check_inventory=federated_sponsorship is None)
                    if federated_sponsorship is not None:
                        # The original stake is checked. Now apply the receiver's measure.
                        amount = federated_sponsorship.root_sponsor_basis * Fraction(stake) / 100
                    exact_score = amount * 2
                    score = Decimal(exact_score.numerator) / Decimal(exact_score.denominator)
                    projection.update(bond_id=body["id"], bond_digest=digest, sponsor_id=body["issuer"], bond_inputs=inputs)
                elif kind == "external_attestation":
                    if subject_kind == "person" and body.get("root_person") != body["subject"]:
                        raise RootVerificationFailure("invalid_instrument")
                    if subject_kind == "software":
                        generation = context.get("generation")
                        if (type(generation) is not int or generation < 3
                                or context.get("lineage") != ("independent" if generation < 7 else "guarantor")):
                            raise RootVerificationFailure("invalid_instrument")
                    exposure = as_decimal(inputs["declared_exposure"], name="exposure", minimum=0)
                    capacity = as_decimal(inputs["anchored_capacity"], name="anchored capacity", minimum=0)
                    if capacity <= 0:
                        raise RootVerificationFailure("invalid_instrument")
                    if exposure == 0:
                        raise RootVerificationFailure("no_exposure")
                    if subject_kind == "person":
                        facts_raw=authenticated.person_standing_bytes
                        if type(facts_raw) is not bytes or len(facts_raw)>65536:
                            raise RootVerificationFailure("unverifiable")
                        facts=_parse_jcs_object(facts_raw)
                        if (set(facts)!={"instrument_digest","context_digest","subject","terminator","standing","as_of","expires_at","anchor"}
                                or facts["instrument_digest"]!=digest or facts["context_digest"]!=_digest(context,self.algorithm) or facts["subject"]!=body["subject"]
                                or facts["terminator"]!=body["terminator"] or not _name(facts["anchor"])
                                or not _time(facts["as_of"]) or facts["as_of"]!=evaluated_at
                                or not _time(facts["expires_at"]) or facts["expires_at"]<=evaluated_at):
                            raise RootVerificationFailure("invalid_instrument")
                        exact_score=Fraction(as_decimal(facts["standing"],name="person terminator standing",minimum=0,maximum=100))
                        person_standing_bytes=facts_raw
                    else:
                        exact_score = min(Fraction(100), 100 * Fraction(exposure) / Fraction(capacity))
                    score = Decimal(exact_score.numerator) / Decimal(exact_score.denominator)
                    projection.update(attestation_id=body["id"], attestation_digest=digest, attestor_id=body["issuer"], **inputs)
                else:
                    raise RootVerificationFailure("invalid_instrument")
            if not validate_root_projection(projection):
                raise RootVerificationFailure("invalid_instrument")
            if "candidate_projection" in context and context["candidate_projection"] != projection:
                raise RootVerificationFailure("invalid_instrument")
        except RootVerificationFailure as exc:
            person_standing_bytes=None
            reason = "missing" if str(exc) == "undeclared" else str(exc)
            projection = {"kind": "none", "status": "none", "reason": reason}
            if not validate_root_projection(projection):
                projection["reason"] = "unverifiable"
            score = Decimal(0)
            exact_score = Fraction(0)
        except (ValidationError, ProofFormatError, KeyError, TypeError, ValueError):
            person_standing_bytes=None
            if in_adapter:
                raise
            projection = {"kind": "none", "status": "none", "reason": "invalid_instrument"}
            score = Decimal(0)
            exact_score = Fraction(0)
        result = object.__new__(RootAssessment)
        for name, value in (("projection_bytes", canonical_json(projection)), ("score", score),
                            ("complete_instrument_bytes", evidence), ("context_bytes", context_bytes),
                            ("evaluated_at", evaluated_at),
                            ("score_numerator", exact_score.numerator), ("score_denominator", exact_score.denominator),
                            ("authenticated_body_bytes", None if authenticated is None else authenticated.body_bytes),
                            ("events", () if authenticated is None else authenticated.events),("sponsorship_repair",sponsorship_repair),
                            ("federated_sponsorship",federated_sponsorship),("issuer_zone",None if authenticated is None else authenticated.issuer_zone),("person_standing_bytes",person_standing_bytes),
                            ("bond_terms_verified", projection["kind"] == "sponsorship_bond"
                             or authenticated is not None and self._bond_was_valid(
                                 authenticated, context, evidence, federated_sponsorship, sponsorship_repair,
                                 context_bytes=context_bytes, evaluated_at=evaluated_at))):
            object.__setattr__(result, name, value)
        return result
