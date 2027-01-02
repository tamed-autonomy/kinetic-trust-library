"""Purpose-separated Decision Geometry carrier verification at current use time.

DG_CARRIER_VALID authenticates a record, not permission or replay consumption.
Expected identities, profile, supporting proof and validity ceilings are installed
trusted context. Product adapters still own live source/profile/key state.

DG_ARCHIVE_AUTHENTIC says much less: that this evaluator signed this record in the
past. It never restores authority, so it is a result of another type.
"""
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
import json
from kinetic_trust_library.errors import ValidationError, ProofFormatError
from kinetic_trust_library._jws_encoding import _decode_segment
from .canonical_json import canonical_json
from .trust_proof_json import _parse_jcs_object
from .trust_proof_framing import parse_compact_framing
from .trust_proof_signature import trust_proof_signature_valid
from .complete_proof_verifier import InstalledSchemaBundle
from .decision_geometry import digest_geometry_body
from .geometry_verifier import InstalledGeometryVerifier
from .record_algorithms import record_algorithms, record_curves, record_key_valid
from .request_binding import digest_canonical_request, digest_complete_proof
from .root_lifecycle import _time


@lru_cache(maxsize=1)
def _bundle():
    base=files("kinetic_trust_library.v3").joinpath("schemas")
    schemas=[json.loads(base.joinpath(n).read_text("utf-8")) for n in (
        "decision-geometry-carrier-v1.json","decision-geometry-v1.json",
        "request-binding-v1.json","request-proof-association-v1.json")]
    return InstalledSchemaBundle(tuple(canonical_json(s) for s in schemas),schemas[0]["$id"])


def carrier_jwk(key):
    """Spell a carrier registry entry, which names its `curve`, as a JWK."""
    return {**key,"kty":"OKP" if key.get("alg")=="EdDSA" else "EC","crv":key.get("curve")}


def _decode(compact,algorithms):
    """Return the header, the payload and its exact bytes. Raise if the form is wrong."""
    if type(compact) is not str or len(compact.encode("ascii"))>524288:
        raise ValueError("carrier size")
    parts=compact.split(".")
    if len(parts)!=3 or any(not p for p in parts): raise ValueError("carrier framing")
    header_bytes=_decode_segment(parts[0],name="carrier header")
    raw=_decode_segment(parts[1],name="carrier payload")
    _decode_segment(parts[2],name="carrier signature")
    if len(header_bytes)>1024 or len(raw)>393216: raise ValueError("carrier size")
    header=_parse_jcs_object(header_bytes)
    payload=_parse_jcs_object(raw)
    if (set(header)!={"alg","kid","typ"} or any(type(v) is not str or not v for v in header.values())
            or header["typ"]!="ktp-decision-geometry-v1" or header["alg"] not in algorithms):
        raise ValueError("carrier header")
    return header,payload,raw


def _signature_failure(compact,header,keys,curves,*,evaluator,audience):
    """Return why this is no signature of the evaluator, or None if it is one."""
    key=keys.get(header["kid"])
    if (type(key) is not dict or key.get("revoked") is not False
            or key.get("role")!="decision-geometry-evaluator" or key.get("alg")!=header["alg"]
            or key.get("issuer")!=evaluator or key.get("audience")!=audience
            or not _time(key.get("not_before")) or not _time(key.get("not_after"))):
        return "DG_CARRIER_KEY"
    signature_key=carrier_jwk(key)
    if not record_key_valid(signature_key,curves):
        return "DG_CARRIER_KEY"
    if not trust_proof_signature_valid(compact,algorithm=header["alg"],trusted_key=signature_key):
        return "DG_CARRIER_SIGNATURE"
    return None


@dataclass(frozen=True,slots=True,init=False)
class GeometryCarrierResult:
    reason: str
    compact: str
    canonical_payload_bytes: bytes | None

    def __init__(self,*args,**kwargs):
        raise TypeError("GeometryCarrierResult is derived by an installed verifier")


@dataclass(frozen=True,slots=True)
class InstalledGeometryCarrierVerifier:
    trusted_keys_bytes: bytes
    expected_context_bytes: bytes
    geometry_verifier: InstalledGeometryVerifier
    installed_algorithms: tuple[str,...] = ("ES256",)

    def __post_init__(self):
        if (type(self.trusted_keys_bytes) is not bytes or type(self.expected_context_bytes) is not bytes
                or type(self.geometry_verifier) is not InstalledGeometryVerifier
                or type(self.installed_algorithms) is not tuple):
            raise ValidationError("installed geometry carrier policy is invalid")
        if not set(self.installed_algorithms)<=record_algorithms(self.curves):
            raise ValidationError("installed geometry carrier algorithms do not fit the deployment's strength")
        _parse_jcs_object(self.trusted_keys_bytes)
        _parse_jcs_object(self.expected_context_bytes)

    @property
    def curves(self) -> tuple[str,...]:
        return record_curves(self.geometry_verifier.algorithm)

    def verify(self,compact: str,*,now: int,clock_healthy: bool) -> GeometryCarrierResult:
        import rfc8785  # noqa: F401  A missing package is no wrong form.
        raw=None
        def result(reason):
            value=object.__new__(GeometryCarrierResult)
            for name,member in (("reason",reason),("compact",compact),("canonical_payload_bytes",raw)):
                object.__setattr__(value,name,member)
            return value
        try:
            header,payload,raw=_decode(compact,self.installed_algorithms)
        except (ValueError,TypeError,UnicodeError,ProofFormatError):
            return result("DG_CARRIER_FORMAT")
        context=_parse_jcs_object(self.expected_context_bytes)
        keys=_parse_jcs_object(self.trusted_keys_bytes)
        identity=context["identity"]
        failure=_signature_failure(compact,header,keys,self.curves,
            evaluator=identity["evaluator"],audience=identity["audience"])
        if failure is not None: return result(failure)
        key=keys[header["kid"]]
        if not _bundle().valid(raw): return result("DG_CARRIER_BINDING")
        body=payload["geometry"]
        try:
            algorithm=self.geometry_verifier.algorithm
            if payload["geometry_digest"]!=digest_geometry_body(body,algorithm=algorithm) or body["association"] is None:
                return result("DG_CARRIER_BINDING")
            framing=parse_compact_framing(context["proof"])
            proof=_parse_jcs_object(framing.payload_bytes)
            association=body["association"]
            actual=context["request"]
            if (association["proof_digest"]!=digest_complete_proof(context["proof"],algorithm=algorithm)
                    or association["request_digest"]!=digest_canonical_request(actual,algorithm=algorithm)
                    or association["proof_jti"]!=proof["jti"] or proof["sub"]!=actual["actor"] or proof["aud"]!=actual["audience"]):
                return result("DG_CARRIER_BINDING")
            verified=self.geometry_verifier.proof_verifier.verify(context["proof"],now=now,clock_healthy=clock_healthy)
            if verified.stage!=8 and verified.reason!="TP_TIME": return result("DG_CARRIER_BINDING")
        except (ValidationError,ProofFormatError,KeyError,TypeError,ValueError):
            return result("DG_CARRIER_BINDING")
        expiry=payload["expires_at"]
        limits=[proof.get("exp"),key["not_after"],context.get("profile_expires_at")]
        limits.extend(context.get("supporting_expiries",[]))
        if (type(clock_healthy) is not bool or not clock_healthy or not _time(now)
                or not _time(expiry) or not _time(body["evaluated_at"])
                or any(not _time(t) for t in limits) or expiry>min(limits)
                or not body["evaluated_at"]<=now<expiry
                or not key["not_before"]<=body["evaluated_at"]<key["not_after"]
                or verified.reason=="TP_TIME"):
            return result("DG_CARRIER_TIME")
        accepted=self.geometry_verifier.verify(canonical_json(body),evaluated_at=context["identity"]["evaluated_at"])
        return result("DG_CARRIER_VALID" if accepted.reason=="DG_VALID" else accepted.reason)


@dataclass(frozen=True,slots=True,init=False)
class ArchivedGeometryResult:
    """The payload is None unless the reason is DG_ARCHIVE_AUTHENTIC."""

    reason: str
    compact: str
    canonical_payload_bytes: bytes | None

    def __init__(self,*args,**kwargs):
        raise TypeError("ArchivedGeometryResult is derived by verify_archived_carrier")


def verify_archived_carrier(compact: str,*,trusted_keys_bytes: bytes,algorithm: str="sha256",
        installed_algorithms: tuple[str,...]=("ES256",)) -> ArchivedGeometryResult:
    """Say whether an evaluator signed this record in the past.

    ``trusted_keys_bytes`` holds the evaluators' keys as they were at that time. The
    caller has to know them, and that time, from a source that the record cannot
    change. The present clock plays no part, and neither the proof nor the request is
    checked: the caller compares their digests in the body with what it stored. So
    this permits nothing, and does not show that an action was carried out.
    """
    def result(reason,raw=None):
        value=object.__new__(ArchivedGeometryResult)
        for name,member in (("reason",reason),("compact",compact),("canonical_payload_bytes",raw)):
            object.__setattr__(value,name,member)
        return value
    curves=record_curves(algorithm)
    if type(installed_algorithms) is not tuple or not set(installed_algorithms)<=record_algorithms(curves):
        raise ValidationError("installed geometry carrier algorithms do not fit the deployment's strength")
    try:
        keys=_parse_jcs_object(trusted_keys_bytes)
    except (ValueError,TypeError,ProofFormatError) as error:
        raise ValidationError("installed geometry carrier keys are invalid") from error
    try:
        header,payload,raw=_decode(compact,installed_algorithms)
    except (ValueError,TypeError,UnicodeError,ProofFormatError):
        return result("DG_CARRIER_FORMAT")
    body=payload.get("geometry")
    if type(body) is not dict: return result("DG_CARRIER_BINDING")
    failure=_signature_failure(compact,header,keys,curves,
        evaluator=body.get("evaluator"),audience=body.get("audience"))
    if failure is not None: return result(failure)
    if (not _bundle().valid(raw) or body["association"] is None
            or payload["geometry_digest"]!=digest_geometry_body(body,algorithm=algorithm)):
        return result("DG_CARRIER_BINDING")
    key,start,end=keys[header["kid"]],body["evaluated_at"],payload["expires_at"]
    if not _time(start) or not _time(end) or not key["not_before"]<=start<end<=key["not_after"]:
        return result("DG_CARRIER_TIME")
    return result("DG_ARCHIVE_AUTHENTIC",raw)


__all__=["ArchivedGeometryResult","GeometryCarrierResult","InstalledGeometryCarrierVerifier","verify_archived_carrier"]
