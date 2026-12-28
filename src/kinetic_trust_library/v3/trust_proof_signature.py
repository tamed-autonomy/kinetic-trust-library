"""Provisional RFC PR #195 raw Trust Proof signature check (stage 4).

Requires the original compact bytes and a locally trusted, stage-3 bound key.
This is one stage of verification, never complete proof acceptance.
"""

from __future__ import annotations

from collections.abc import Mapping

from kinetic_trust_library.errors import ProofFormatError
from kinetic_trust_library._signature_shapes import (
    _PublicKeyShapeError,
    _SignatureShapeError,
    validate_ed25519_public_key,
    validate_ed25519_signature,
    validate_ed448_public_key,
    validate_es256_public_key,
    validate_es256_signature,
)
from kinetic_trust_library._jws_encoding import _decode_segment


def trust_proof_signature_valid(
    compact: str, *, algorithm: str, trusted_key: Mapping[str, object] | None
) -> bool:
    """Verify raw ES256, ES384, or EdDSA JWS bytes under an already authorized key."""
    if type(compact) is not str or not isinstance(trusted_key, Mapping):
        return False
    if algorithm not in ("ES256", "ES384", "EdDSA") or trusted_key.get("alg") != algorithm:
        return False
    segments = compact.split(".")
    if len(segments) != 3 or any(not segment for segment in segments):
        return False
    try:
        signature = _decode_segment(segments[2], name="signature")
        signed_bytes = (segments[0] + "." + segments[1]).encode("ascii")
    except (ProofFormatError, UnicodeEncodeError):
        return False

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, utils
    except ImportError:
        return False

    try:
        if algorithm in ("ES256", "ES384"):
            stronger = algorithm == "ES384"
            curve = ec.SECP384R1() if stronger else ec.SECP256R1()
            size = 48 if stronger else 32
            if trusted_key.get("kty") != "EC" or trusted_key.get("crv") != ("P-384" if stronger else "P-256"):
                return False
            x = _decode_segment(trusted_key["x"], name="key x")
            y = _decode_segment(trusted_key["y"], name="key y")
            if len(x) != size or len(y) != size or len(signature) != 2 * size:
                return False
            r = int.from_bytes(signature[:size], "big")
            s = int.from_bytes(signature[size:], "big")
            if stronger:
                from ._readiness_crypto import ORDERS

                order = ORDERS["ES384"]
                if not (0 < r < order and 0 < s <= order // 2):
                    return False
            else:
                validate_es256_public_key(b"\x04" + x + y)
                validate_es256_signature(signature)
            public_key = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), curve,
            ).public_key()
            public_key.verify(
                utils.encode_dss_signature(r, s), signed_bytes,
                ec.ECDSA(hashes.SHA384() if stronger else hashes.SHA256()),
            )
        else:
            curve = trusted_key.get("crv")
            if trusted_key.get("kty") != "OKP" or curve not in ("Ed25519", "Ed448"):
                return False
            public_bytes = _decode_segment(trusted_key["x"], name="key x")
            if curve == "Ed448":
                validate_ed448_public_key(public_bytes)
                if len(signature) != 114:
                    return False
                public_key = ed448.Ed448PublicKey.from_public_bytes(public_bytes)
            else:
                validate_ed25519_public_key(public_bytes)
                validate_ed25519_signature(signature)
                public_key = ed25519.Ed25519PublicKey.from_public_bytes(public_bytes)
            public_key.verify(signature, signed_bytes)
    except (
        InvalidSignature, ProofFormatError, _PublicKeyShapeError,
        _SignatureShapeError, KeyError, TypeError, ValueError,
    ):
        return False
    return True


__all__ = ["trust_proof_signature_valid"]
