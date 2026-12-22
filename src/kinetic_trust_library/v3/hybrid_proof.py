"""Detached ML-DSA-65 companion for an installed hybrid proof policy."""

from kinetic_trust_library._jws_encoding import _decode_segment
from kinetic_trust_library.errors import ProofFormatError, ValidationError


def hybrid_proof_valid(compact, key, signature_source, *, now):
    """Verify the companion against the live classical key's paired PQ key."""
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except ImportError:
        return False
    try:
        raw = compact.encode("ascii")
        public = _decode_segment(key["mldsa65_public_key"], name="ML-DSA-65 public key")
        signature = signature_source(raw, evaluated_at=now)
        if type(signature) is not bytes or len(signature) != 3309:
            return False
        MLDSA65PublicKey.from_public_bytes(public).verify(
            signature, raw, context=b"KTP-NATIVE-PROOF-HYBRID-MLDSA65-V1",
        )
    except (InvalidSignature, UnsupportedAlgorithm, KeyError, ProofFormatError, ValidationError, TypeError, ValueError):
        return False
    return True
