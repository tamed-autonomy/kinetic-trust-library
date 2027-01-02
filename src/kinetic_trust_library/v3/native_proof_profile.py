"""Coalesced development schemas from the refreshed one-Core proposal.

The refreshed source schemas reference the native five-factor v3 ID directly.
The source now supplies the exact closed root/person composition. Prior snapshots are archived;
the released v2 registry is unchanged and is not selected as a fallback.
"""
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
import json
from kinetic_trust_library.errors import ProofFormatError, ValidationError
from .canonical_json import canonical_json
from .complete_proof_verifier import InstalledSchemaBundle
from .assessed_root_selection import AssessedRootSelection
from .root_lifecycle import _time
from .trust_proof_json import _parse_jcs_object
from .trust_proof_invariants import _number, _no_credit_ceiling_valid
from .federated_sponsorship import SPONSOR_CREDIT_PREFIX


@lru_cache(maxsize=1)
def native_schema_bundle() -> InstalledSchemaBundle:
    base = files("kinetic_trust_library.v3").joinpath("schemas")
    schemas = tuple(json.loads(base.joinpath(name).read_text("utf-8")) for name in (
        "trust-proof-composed-v3.json", "risk-factors-native-v3.json",
        "soul-constraint-v2.json", "root-instrument-v3.json"))
    context = schemas[0]["$defs"]["ktpClaims"]["properties"]["context"]["anyOf"][0]
    if context["$ref"] != schemas[1]["$id"]:
        raise ValidationError("proof composition source reference changed; reconcile the RFC snapshots")
    return InstalledSchemaBundle(tuple(canonical_json(s) for s in schemas), schemas[0]["$id"])


# A verified instrument that gives no credit. "missing" with an authenticated body
# means its accountable chain was not declared.
_ENDED_BOND_REASONS = frozenset({
    "expired", "for_cause_pending", "for_cause_rejected", "for_cause_sustained",
    "unresolved_lapse", "misattestation", "over_hop_bound", "missing"})


@dataclass(frozen=True, slots=True)
class RootProofBinding:
    selection: AssessedRootSelection
    expected_zone: str
    no_credit_reason: str = "missing"

    def __post_init__(self):
        if type(self.selection) is not AssessedRootSelection or type(self.expected_zone) is not str or not self.expected_zone:
            raise ValidationError("installed proof root binding is invalid")
        if _parse_jcs_object(self.selection.context_bytes).get("subject_profile") not in ("software", "person"):
            raise ValidationError("root source subject class must be independently declared")
        if self.selection.selected is None:
            reasons = set()
            for candidate in self.selection.candidates:
                projection = _parse_jcs_object(candidate.projection_bytes)
                if projection["kind"] == "none":
                    reasons.add(projection["reason"])
                elif candidate.score_numerator == 0:
                    reasons.add("no_exposure")
            if not reasons:
                reasons.add("missing")
            if self.no_credit_reason not in reasons:
                raise ValidationError("no-credit reason is not established by the root source")

    def __call__(self, payload_bytes: bytes, now: int) -> bool:
        payload = _parse_jcs_object(payload_bytes)
        source = _parse_jcs_object(self.selection.context_bytes)
        ktp = payload["ktp"]
        person = source.get("subject_profile") == "person"
        if (type(now) is not int or now != self.selection.evaluated_at
                or payload["sub"] != source.get("subject") or ktp["zone"] != self.expected_zone
                or ktp.get("subject_kind") != ("person" if person else "software_agent")):
            return False
        if any(name in source and ktp.get(name) != source[name] for name in ("generation", "lineage")):
            return False
        selected = self.selection.selected
        if person:
            if source.get("receiving_zone")!=self.expected_zone:return False
            if (selected is not None and selected.person_standing_bytes is None
                    and _parse_jcs_object(selected.projection_bytes)["kind"]!="sponsorship_bond"):return False
            if any(candidate.person_standing_bytes is not None and payload["exp"]>_parse_jcs_object(candidate.person_standing_bytes)["expires_at"]
                   for candidate in self.selection.candidates):return False
        cross=None if selected is None else selected.federated_sponsorship
        credits=[item for item in ktp.get("applicable_ceilings",[]) if item["ceiling"].startswith(SPONSOR_CREDIT_PREFIX)]
        caps=[item for item in ktp.get("applicable_ceilings",[]) if item["ceiling"]=="federated_sponsor"]
        if cross is None and (credits or caps):return False
        if selected is not None:
            expected = _parse_jcs_object(selected.projection_bytes)
            if expected["kind"]=="sponsorship_bond":
                if selected.issuer_zone is None or selected.issuer_zone!=self.expected_zone and cross is None:return False
            if cross is not None:
                if (not cross.active or cross.receiving_zone!=self.expected_zone or cross.checked_at!=now or payload["exp"]>cross.expires_at
                        or len(caps)!=1 or not 0<=_number(caps[0]["value"])<=cross.sponsor_measure
                        or len(credits)!=1 or credits[0]["ceiling"]!=cross.credit_ceiling_name or not 0<=_number(credits[0]["value"])<=cross.sponsor_measure
                        or ktp.get("e_base") is not None and _number(ktp["e_base"])>_number(credits[0]["value"])
                        or ktp.get("e_base") is not None and _number(ktp["e_base"])>_number(caps[0]["value"])):
                    return False
            sponsorship=selected.sponsorship_repair
            if sponsorship is not None and (not sponsorship.eligible or sponsorship.zone_id!=self.expected_zone
                    or sponsorship.checked_at!=now or payload["exp"]>sponsorship.expires_at):
                return False
            if person:
                if expected["kind"]=="external_attestation" and expected["root_person"]!=payload["sub"]:return False
                if expected["kind"]=="sponsorship_bond" and (expected["sponsor_id"]!=expected["root_person"]
                        or not expected["sponsor_id"].startswith("person:") or expected["sponsor_id"]==payload["sub"]):return False
                if expected["kind"] not in ("external_attestation","sponsorship_bond"):return False
            return (ktp["root_instrument"] == expected and payload["exp"] <= expected["end_time"]
                    and (person or expected["kind"] != "sponsorship_bond" or ktp.get("sponsor") == expected["sponsor_id"]))
        # The tagged "sponsored" case accepts a named sponsor when the receiver holds
        # no bond. A bond it does hold must not contradict the claim, even one that
        # is invalid or has not begun and so could not establish a sponsor.
        sponsors = self.bonded_sponsors() or frozenset(body["issuer"] for body, _ in self._bonds())
        if not person and ktp.get("lineage") == "sponsored" and sponsors and ktp.get("sponsor") not in sponsors:
            return False
        expected = {"kind":"none", "status":"none", "reason":self.no_credit_reason}
        actual = ktp["root_instrument"]
        if {k:v for k,v in actual.items() if k != "diagnostic_ref"} != expected:
            return False
        return _no_credit_ceiling_valid(ktp)

    def bonded_sponsors(self) -> frozenset[str]:
        """Return the sponsors that validated bonds for this subject establish.

        A bond that ended gives no credit but still answers who is accountable.
        A bond that failed validation, or has not begun, answers nothing.
        """
        return frozenset(
            body["issuer"] for body, candidate in self._bonds()
            if candidate.bond_terms_verified and body["start_time"] <= self.selection.evaluated_at
            and _parse_jcs_object(candidate.projection_bytes).get("reason") in _ENDED_BOND_REASONS | {None})

    def _bonds(self):
        """Yield each authentic, readable bond for this subject with its assessment."""
        subject = _parse_jcs_object(self.selection.context_bytes)["subject"]
        for candidate in self.selection.candidates:
            if candidate.authenticated_body_bytes is None:
                continue
            try:
                body = _parse_jcs_object(candidate.authenticated_body_bytes)
            except (ProofFormatError, ValidationError):
                continue  # It can neither establish nor contradict a sponsor.
            if (body.get("kind") == "sponsorship_bond" and body.get("subject") == subject
                    and type(body.get("issuer")) is str and body["issuer"] != subject):
                yield body, candidate


__all__ = ["native_schema_bundle", "RootProofBinding"]
