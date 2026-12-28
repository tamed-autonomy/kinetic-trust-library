"""A key that lets anyone sign is refused wherever a record is checked (KTP-CRYPTO, EdDSA)."""
import base64
import unittest
from importlib.util import find_spec

P25519 = 2**255 - 19
P448 = 2**448 - 2**224 - 1
TYPE = "ktp-readiness-attestation-v1"


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def point(y, *, sign=0, size):
    raw = bytearray(y.to_bytes(size, "little"))
    raw[-1] |= sign << 7
    return bytes(raw)


WEAK = {
    "Ed25519 identity": ("Ed25519", point(1, size=32)),
    "Ed25519 order 2": ("Ed25519", point(P25519 - 1, size=32)),
    "Ed25519 order 4": ("Ed25519", point(0, size=32)),
    "Ed25519 order 8": ("Ed25519", bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")),
    "Ed25519 second spelling of the identity": ("Ed25519", point(P25519 + 1, size=32)),
    "Ed25519 identity with a sign": ("Ed25519", point(1, sign=1, size=32)),
    "Ed448 identity": ("Ed448", point(1, size=57)),
    "Ed448 order 2": ("Ed448", point(P448 - 1, size=57)),
    "Ed448 order 4": ("Ed448", point(0, size=57)),
    "Ed448 order 4 with a sign": ("Ed448", point(0, sign=1, size=57)),
    "Ed448 second spelling of the identity": ("Ed448", point(P448 + 1, size=57)),
    "Ed448 second spelling of a real point": ("Ed448", point(P448 + 5, size=57)),
    "Ed448 unused bits": ("Ed448", point(5 + 2**449, size=57)),
}


def anyones_signature(curve):
    """Return (R, S) with S·B = R. A weak key can accept it for any message."""
    import hashlib
    from cryptography.hazmat.primitives.asymmetric import ed25519, ed448
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    if curve == "Ed25519":
        seed, size, order = bytes(32), 32, 2**252 + 27742317777372353535851937790883648493
        public = ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key()
        scalar = bytearray(hashlib.sha512(seed).digest()[:32])
        scalar[0] &= 248
        scalar[31] = scalar[31] & 127 | 64
    else:
        seed, size = bytes(57), 57
        order = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
        public = ed448.Ed448PrivateKey.from_private_bytes(seed).public_key()
        scalar = bytearray(hashlib.shake_256(seed).digest(57))
        scalar[0] &= 252
        scalar[55] |= 128
        scalar[56] = 0
    return public.public_bytes(Encoding.Raw, PublicFormat.Raw) + (int.from_bytes(scalar, "little") % order).to_bytes(size, "little")


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "cryptography")), "install v3-proofs")
class WeakKeyTests(unittest.TestCase):
    def key(self, curve, public):
        return dict(kid="weak", subject="agent:a", alg="EdDSA", kty="OKP", crv=curve, x=b64(public), purpose=TYPE,
                    zone_id="zone:a", revoked=False, not_before=0, not_after=2000)

    def token(self, signature):
        import rfc8785
        header = dict(alg="EdDSA", kid="weak", typ=TYPE)
        return ".".join((b64(rfc8785.dumps(header)), b64(rfc8785.dumps(dict(any="payload"))), b64(signature)))

    def test_the_shared_loader_refuses_every_weak_encoding(self):
        from kinetic_trust_library.v3._jws_keys import load_key_binding
        for name, (curve, public) in WEAK.items():
            with self.subTest(name), self.assertRaises(ValueError):
                load_key_binding({"weak": self.key(curve, public)}, self.token(b"signature"))

    def test_an_encoding_that_is_no_point_on_the_curve_is_refused(self):
        """Half of all values of y belong to no point. Such a key can never verify anything."""
        from kinetic_trust_library.v3._jws_keys import load_key_binding
        from kinetic_trust_library.v3.trust_proof_signature import trust_proof_signature_valid
        # Known good: the base point's y, from RFC 8032 (5.1 and 5.2).
        base25519 = 46316835694926478169428394003475163141307993866256225615783033603165251855960
        base448 = 298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660
        for curve, size, prime, good, no_point in (("Ed25519", 32, P25519, base25519, (2, 7, 8)), ("Ed448", 57, P448, base448, (2, 6, 10))):
            for y in (good, prime - good):
                load_key_binding({"weak": self.key(curve, point(y, size=size))}, self.token(b"signature"))
            for y in no_point:
                for sign in (0, 1):
                    raw = point(y, sign=sign, size=size)
                    with self.subTest(curve=curve, y=y, sign=sign):
                        with self.assertRaises(ValueError):
                            load_key_binding({"weak": self.key(curve, raw)}, self.token(b"signature"))
                        self.assertFalse(trust_proof_signature_valid(
                            self.token(anyones_signature(curve)), algorithm="EdDSA", trusted_key=self.key(curve, raw)))

    def test_a_signature_made_without_a_private_key_is_refused(self):
        from kinetic_trust_library.v3._jws_keys import load_key_binding
        from kinetic_trust_library.v3._readiness_crypto import verify_jws
        from kinetic_trust_library.v3.trust_proof_signature import trust_proof_signature_valid
        for name in ("Ed25519 identity", "Ed448 order 4"):
            curve, public = WEAK[name]
            token, key = self.token(anyones_signature(curve)), self.key(curve, public)
            with self.subTest(name):
                self.assertFalse(trust_proof_signature_valid(token, algorithm="EdDSA", trusted_key=key))
                with self.assertRaises(ValueError):
                    verify_jws(token, dict(any="payload"), load_key_binding({"weak": key}, token)[0], level=2)

    def test_ordinary_keys_still_load(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519, ed448
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from kinetic_trust_library.v3._jws_keys import load_key_binding
        for curve, private in (("Ed25519", ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))),
                               ("Ed448", ed448.Ed448PrivateKey.from_private_bytes(bytes(range(57))))):
            public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            with self.subTest(curve=curve):
                binding, _ = load_key_binding({"weak": self.key(curve, public)}, self.token(b"signature"))
                self.assertEqual(binding.public_key.public_bytes(Encoding.Raw, PublicFormat.Raw), public)


if __name__ == "__main__":
    unittest.main()
