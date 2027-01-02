"""Ordered native proof verification with an independently installed profile.

Schema bundles are immutable local policy, never candidate-selected. The root
verifier must establish exact authenticated instrument/lifecycle/proof binding;
ingress verification must establish the installed topology's receipt contract.
TP_CLEAR permits attempting remaining authorization; it never grants execution.
"""
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable
from kinetic_trust_library.errors import ValidationError, ProofFormatError
from .canonical_json import canonical_json
from ._source_outage import consult
from ._trust_proof_preconditions import first_precondition_failure
from .hybrid_proof import hybrid_proof_valid
from .passed import Passed
from .trust_proof_framing import parse_compact_framing
from .trust_proof_json import parse_proof_json_objects, _parse_jcs_object
from .trust_proof_invariants import _invariants_hold, trust_proof_stage7_reason
from .schema_formats import installed_format_checker
from .live_root import RootProofVerificationResult
from .ingress import InstalledIngressVerifier, IngressVerificationResult

NATIVE_PROOF_SCHEMA_ID = "https://kinetic-trust-protocol.net/specs/schemas/v3/trust-proof.json"


@lru_cache(maxsize=16)
def _installed_validator(schemas, root_id):
    """Return the validator for these exact schema bytes, and what passed it."""
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    parsed = [_parse_jcs_object(s) for s in schemas]
    def no_network(uri):
        raise LookupError("schema reference is not installed")
    registry = Registry(retrieve=no_network).with_resources((s["$id"], Resource.from_contents(s)) for s in parsed)
    root = next(s for s in parsed if s["$id"] == root_id)
    validator = Draft202012Validator(root, registry=registry, format_checker=installed_format_checker())
    return validator, Passed()


@dataclass(frozen=True, slots=True)
class InstalledSchemaBundle:
    schemas: tuple[bytes, ...]
    root_id: str

    def __post_init__(self):
        if type(self.schemas) is not tuple or not self.schemas or any(type(s) is not bytes for s in self.schemas):
            raise ValidationError("installed schemas must be immutable canonical bytes")
        parsed = [_parse_jcs_object(s) for s in self.schemas]
        ids = [s.get("$id") for s in parsed]
        if any(type(i) is not str or not i for i in ids) or len(set(ids)) != len(ids) or self.root_id not in ids:
            raise ValidationError("installed schema identities are invalid")
        from jsonschema import Draft202012Validator
        for schema in parsed:
            Draft202012Validator.check_schema(schema)

    def valid(self, payload_bytes: bytes) -> bool:
        validator, passed = _installed_validator(self.schemas, self.root_id)
        try:
            payload = _parse_jcs_object(payload_bytes)
            if payload_bytes not in passed:
                if not validator.is_valid(payload):
                    return False
                passed.add(payload_bytes)
            return True
        except Exception:
            return False


@dataclass(frozen=True, slots=True, init=False)
class ProofVerificationResult:
    compact: str
    reason: str
    stage: int
    authenticated_payload_bytes: bytes | None
    root_verification: RootProofVerificationResult | None
    ingress_verification: IngressVerificationResult | None

    def __init__(self, *args, **kwargs):
        raise TypeError("ProofVerificationResult is derived by an installed verifier")


@dataclass(frozen=True, slots=True)
class AuthenticatedProofKeys:
    """Current issuer/zone key inventory from an installed trusted source."""

    issuer: str
    zone: str
    checked_at: int
    keys_bytes: bytes
    signing_kid: str | None


@dataclass(frozen=True, slots=True)
class AuthenticatedProofStatus:
    """Whether one proof is revoked now, from an installed trusted source.

    A proof that the source never revoked is not revoked, even when the source
    has not seen it before. A source that cannot tell must not answer.
    """

    issuer: str
    zone: str
    jti: str
    checked_at: int
    revoked: bool


@dataclass(frozen=True, slots=True)
class InstalledProofVerifier:
    schema_bundle: InstalledSchemaBundle
    trusted_keys_bytes: bytes
    expected_context_bytes: bytes
    installed_algorithms: tuple[str, ...]
    root_verifier: Callable[[bytes, int], bool | RootProofVerificationResult]
    ingress_verifier: Callable[[tuple[object, ...]], bool] | None = None
    extension_handlers: tuple[tuple[str, Callable[[bytes], bool]], ...] = ()
    fixture_software_default: bool = False
    ingress_policy: InstalledIngressVerifier | None = None
    key_source: Callable[..., AuthenticatedProofKeys | None] | None = None
    eddsa_curve: str = "Ed25519"
    hybrid_signature_source: Callable[..., bytes | None] | None = None
    # Called with issuer, zone, jti and evaluated_at. Native evaluation requires it.
    revocation_source: Callable[..., AuthenticatedProofStatus | None] | None = None

    def __post_init__(self):
        if (type(self.schema_bundle) is not InstalledSchemaBundle
                or type(self.trusted_keys_bytes) is not bytes or type(self.expected_context_bytes) is not bytes
                or type(self.installed_algorithms) is not tuple or not callable(self.root_verifier)
                or type(self.extension_handlers) is not tuple
                or self.eddsa_curve not in ("Ed25519", "Ed448")):
            raise ValidationError("installed proof verifier policy is invalid")
        if self.schema_bundle.root_id != NATIVE_PROOF_SCHEMA_ID:
            raise ValidationError("installed proof verifier requires the native v3 schema identity")
        static_keys = _parse_jcs_object(self.trusted_keys_bytes)
        if self.key_source is not None and (not callable(self.key_source) or static_keys):
            raise ValidationError("live proof keys require an installed source and no static fallback")
        if self.hybrid_signature_source is not None and (
            not callable(self.hybrid_signature_source) or self.key_source is None
            or not self.installed_algorithms
            or any(alg not in ("ES384", "EdDSA") for alg in self.installed_algorithms)
            or ("EdDSA" in self.installed_algorithms and self.eddsa_curve != "Ed448")
        ):
            raise ValidationError("hybrid proof policy requires live ES384 or Ed448 keys")
        if self.revocation_source is not None and not callable(self.revocation_source):
            raise ValidationError("proof revocation requires an installed source")
        context = _parse_jcs_object(self.expected_context_bytes)
        if self.ingress_policy is not None:
            if type(self.ingress_policy) is not InstalledIngressVerifier:
                raise ValidationError("installed ingress policy is invalid")
            ingress_context = _parse_jcs_object(self.ingress_policy.context_bytes)
            if (ingress_context["subject"] != context["subject"] or ingress_context["issuing_zone"] != context["zone"]
                    or ingress_context["receiving_zone"] != context.get("receiving_zone")):
                raise ValidationError("ingress policy differs from proof subject/issuing zone/receiving ring")
        if (type(self.fixture_software_default) is not bool
                or context.get("subject_kind") not in ("software_agent", "person")
                and not (self.fixture_software_default and "subject_kind" not in context)):
            raise ValidationError("installed subject kind must be independently declared")
        names = []
        for entry in self.extension_handlers:
            if type(entry) is not tuple or len(entry) != 2 or type(entry[0]) is not str or not callable(entry[1]):
                raise ValidationError("installed extension handler is invalid")
            names.append(entry[0])
        if len(set(names)) != len(names):
            raise ValidationError("duplicate installed extension handler")

    def _resolve_keys(self, context, now, *, signing_kid=None):
        if self.key_source is None:
            return _parse_jcs_object(self.trusted_keys_bytes)
        if type(now) is not int or not 0 <= now <= 2**53 - 1:
            raise ValidationError("invalid proof key lookup time")
        snapshot = consult("proof key", self.key_source, issuer=context["issuer"], zone=context["zone"], evaluated_at=now)
        if (
            type(snapshot) is not AuthenticatedProofKeys
            or snapshot.issuer != context["issuer"]
            or snapshot.zone != context["zone"]
            or type(snapshot.checked_at) is not int
            or snapshot.checked_at != now
            or type(snapshot.keys_bytes) is not bytes
            or (signing_kid is not None and snapshot.signing_kid != signing_kid)
        ):
            raise ValidationError("current proof key inventory or signing key is unavailable")
        return _parse_jcs_object(snapshot.keys_bytes)

    def _revocation_reason(self, payload, now):
        """Return why current revocation state prevents use of this proof.

        Trust Proof section 4 requires that state but publishes no reason for a
        revoked proof. These two reasons are this package's own, and they come
        after every published check of stages 1 to 7.
        """
        if self.revocation_source is None:
            return None
        proof = dict(issuer=payload["iss"], zone=payload["ktp"]["zone"], jti=payload["jti"])
        try:
            status = consult("proof revocation", self.revocation_source, **proof, evaluated_at=now)
        except ValidationError:
            status = None
        if (type(status) is not AuthenticatedProofStatus or type(status.revoked) is not bool
                or type(status.checked_at) is not int or status.checked_at != now
                or any(getattr(status, name) != value for name, value in proof.items())):
            return "TP_REVOCATION_STATE"
        return "TP_PROOF_REVOKED" if status.revoked else None

    def verify(self, compact: str, *, now: int, clock_healthy: bool) -> ProofVerificationResult:
        context = _parse_jcs_object(self.expected_context_bytes)
        try:
            keys = self._resolve_keys(context, now)
        except (ValidationError, ProofFormatError):
            keys = {}
        reason = first_precondition_failure(compact, expected_issuer=context["issuer"],
            expected_audience=context["audience"], expected_zone=context["zone"], now=now,
            clock_healthy=clock_healthy, installed_algorithms=self.installed_algorithms, trusted_keys=keys, eddsa_curve=self.eddsa_curve)
        stages = {"TP_FORMAT":1, "TP_TYPE":2, "TP_ALGORITHM":2, "TP_HEADER":2,
                  "TP_KEY_UNTRUSTED":3, "TP_KEY_REVOKED":3, "TP_KEY_ROLE":3, "TP_KEY_ALGORITHM":3,
                  "TP_SIGNATURE":4, "TP_ISSUER":5, "TP_AUDIENCE":5, "TP_TIME":5}
        if reason is not None:
            return _result(compact, reason, stages[reason], None)
        framing = parse_compact_framing(compact)
        header, payload = parse_proof_json_objects(framing)
        if self.hybrid_signature_source is not None and not hybrid_proof_valid(
            compact, keys[header["kid"]], self.hybrid_signature_source, now=now,
        ):
            return _result(compact, "TP_HYBRID_SIGNATURE", 4, None)
        return self._claims_result(compact, payload, framing.payload_bytes, context, now=now, clock_healthy=clock_healthy)

    def _claims_result(self, compact, payload, raw, context, *, now, clock_healthy):
        """Run stages 6 to 8. The caller has established who asserts the payload."""
        import rfc8785  # noqa: F401  A missing package is no wrong extension.
        if not self.schema_bundle.valid(raw):
            return _result(compact, "TP_SCHEMA", 6, raw)
        handlers = dict(self.extension_handlers)
        for namespace, extension in payload.get("extensions", {}).items():
            handler = handlers.get(namespace)
            if handler is None:
                if extension["critical"]:
                    return _result(compact, "TP_EXTENSION_CRITICAL", 6, raw)
            else:
                try:
                    accepted = handler(canonical_json(extension["value"])) is True
                except Exception:
                    accepted = False
                if not accepted:
                    return _result(compact, "TP_EXTENSION_CRITICAL", 6, raw)
        root_evidence = None
        try:
            invariant = _invariants_hold(payload, expected_subject=context["subject"], expected_zone=context["zone"],
                                         required_ceilings=context["required_ceilings"], expected_subject_kind=context.get("subject_kind", "software_agent"))
            root_check = self.root_verifier(raw, now) if invariant else False
            if type(root_check) is RootProofVerificationResult:
                root_evidence = root_check
                root_valid = root_check.valid and root_check.checked_at == now and root_check.payload_bytes == raw
            else:
                root_valid = root_check is True
        except Exception:
            root_valid = False
        if not root_valid:
            return _result(compact, "TP_INVARIANT", 7, raw, root_evidence)
        ingress_evidence = None
        ingress_callback = self.ingress_verifier if self.fixture_software_default else None
        if self.ingress_policy is not None:
            try:
                ingress_evidence = consult("ingress", self.ingress_policy.verify, raw, now=now, clock_healthy=clock_healthy)
                if (type(ingress_evidence) is not IngressVerificationResult
                        or ingress_evidence.reason != "INGRESS_VERIFIED" or ingress_evidence.payload_bytes != raw
                        or ingress_evidence.checked_at != now or ingress_evidence.depth != context["ring_depth"]):
                    return _result(compact, "TP_INGRESS", 7, raw, root_evidence, ingress_evidence)
            except Exception:
                return _result(compact, "TP_INGRESS", 7, raw, root_evidence)
            # All receipt bindings have already passed under the installed
            # current topology/session policy for these exact payload bytes.
            ingress_callback = lambda path: True
        reason = trust_proof_stage7_reason(payload, expected_subject=context["subject"], expected_zone=context["zone"],
            required_ceilings=context["required_ceilings"], ring_depth=context["ring_depth"], ingress_verifier=ingress_callback, expected_subject_kind=context.get("subject_kind", "software_agent"))
        if reason is None:
            reason = self._revocation_reason(payload, now)
        if reason is not None:
            return _result(compact, reason, 7, raw, root_evidence, ingress_evidence)
        gate = payload["ktp"]["gate_state"]
        return _result(compact, {"clear":"TP_CLEAR", "veto":"TP_VETO", "undetermined":"TP_UNDETERMINED"}[gate], 8, raw, root_evidence, ingress_evidence)


def _result(compact, reason, stage, payload, root_evidence=None, ingress_evidence=None):
    result = object.__new__(ProofVerificationResult)
    for name, value in (("compact",compact), ("reason",reason), ("stage",stage), ("authenticated_payload_bytes",payload), ("root_verification",root_evidence), ("ingress_verification",ingress_evidence)):
        object.__setattr__(result,name,value)
    return result
