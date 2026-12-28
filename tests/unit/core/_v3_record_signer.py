"""Test keys for each signature choice a KTP record may use."""
import base64

CHOICES = {"P-256": "ES256", "Ed25519": "EdDSA", "P-384": "ES384", "Ed448": "EdDSA"}
STRONG = ("P-384", "Ed448")


def segment(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def record_signer(curve):
    """Return the JWK members and a raw JWS signing function for one curve."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, utils
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from kinetic_trust_library.v3._readiness_crypto import ORDERS
    algorithm = CHOICES[curve]
    if algorithm == "EdDSA":
        kind, size = (ed448.Ed448PrivateKey, 57) if curve == "Ed448" else (ed25519.Ed25519PrivateKey, 32)
        private = kind.from_private_bytes(bytes(range(size)))
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return dict(alg=algorithm, kty="OKP", crv=curve, x=segment(public)), private.sign
    size, group, hashing = (48, ec.SECP384R1(), hashes.SHA384()) if curve == "P-384" else (32, ec.SECP256R1(), hashes.SHA256())
    private = ec.derive_private_key(7, group)
    numbers = private.public_key().public_numbers()

    def sign(message):
        r, s = utils.decode_dss_signature(private.sign(message, ec.ECDSA(hashing)))
        return r.to_bytes(size, "big") + min(s, ORDERS[algorithm] - s).to_bytes(size, "big")
    return dict(alg=algorithm, kty="EC", crv=curve, x=segment(numbers.x.to_bytes(size, "big")),
                y=segment(numbers.y.to_bytes(size, "big"))), sign
