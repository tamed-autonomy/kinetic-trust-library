"""Signature choices for native records that travel beside the Trust Proof.

KTP-CRYPTO allows ES256, ES384 and EdDSA. Level 3 requires ES384 and Ed448, and
the trajectory companion, which the evidence contracts follow, refuses weaker
choices there. These interfaces do not know the deployment's level, and the RFC
also allows SHA-384 digests below Level 3. As a Library restriction, SHA-384
digests always need P-384 or Ed448 keys. Hybrid signatures on these records are
not settled by the RFC and are not supplied.
"""
from kinetic_trust_library.errors import ProofFormatError
from ._jws_keys import public_key


_ALGORITHMS = {"P-256": "ES256", "Ed25519": "EdDSA", "P-384": "ES384", "Ed448": "EdDSA"}
BASE_CURVES = ("P-256", "Ed25519")
STRONG_CURVES = ("P-384", "Ed448")


def record_curves(digest_algorithm):
    """Return the curves that a deployment with this digest algorithm accepts."""
    return STRONG_CURVES if digest_algorithm == "sha384" else BASE_CURVES + STRONG_CURVES


def record_algorithms(curves):
    """Return the JOSE algorithm names that belong to these curves."""
    return frozenset(_ALGORITHMS[curve] for curve in curves)


def record_key_valid(key, curves):
    """Say whether a trusted JWK holds a sound public key on an accepted curve."""
    if type(key) is not dict or key.get("crv") not in curves:
        return False
    try:
        public_key(key)
    except (ProofFormatError, ValueError, TypeError):
        return False
    return True
