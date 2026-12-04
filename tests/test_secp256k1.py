import unittest

from shield import secp256k1 as ec
from shield.encoding import base58check_encode

# Documented throwaway key: private key = 1. Its public key is
# the secp256k1 generator point and its compressed P2PKH address
# is one of the best-known test values in Bitcoin.
G_COMPRESSED = ("0279be667ef9dcbbac55a06295ce870b07029bfcdb2d"
                "ce28d959f2815b16f81798")
ADDR_PRIV1 = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"


class TestKeys(unittest.TestCase):
    def test_privkey_1_is_generator(self):
        self.assertEqual(ec.privkey_to_pubkey(1).hex(), G_COMPRESSED)

    def test_privkey_1_address(self):
        h = ec.pubkey_to_hash160(ec.privkey_to_pubkey(1))
        self.assertEqual(base58check_encode(0x00, h), ADDR_PRIV1)

    def test_hash160_of_generator(self):
        # published HASH160 of the compressed generator point
        h = ec.pubkey_to_hash160(bytes.fromhex(G_COMPRESSED))
        self.assertEqual(
            h.hex(), "751e76e8199196d454941c45d1b3a323f1433bd6")

    def test_out_of_range_privkey_rejected(self):
        with self.assertRaises(ValueError):
            ec.privkey_to_pubkey(0)
        with self.assertRaises(ValueError):
            ec.privkey_to_pubkey(ec.N)


class TestSignedMessage(unittest.TestCase):
    def setUp(self):
        self.h160 = ec.pubkey_to_hash160(ec.privkey_to_pubkey(1))

    def test_sign_verify_roundtrip(self):
        sig = ec.sign_message(1, b"attestation anchor")
        self.assertTrue(
            ec.verify_message(self.h160, b"attestation anchor", sig))

    def test_rfc6979_deterministic(self):
        self.assertEqual(ec.sign_message(1, b"same message"),
                         ec.sign_message(1, b"same message"))

    def test_different_message_different_signature(self):
        self.assertNotEqual(ec.sign_message(1, b"one"),
                            ec.sign_message(1, b"two"))

    def test_wrong_message_fails(self):
        sig = ec.sign_message(1, b"original")
        self.assertFalse(ec.verify_message(self.h160, b"origina1",
                                           sig))

    def test_wrong_key_fails(self):
        sig = ec.sign_message(2, b"message")
        self.assertFalse(ec.verify_message(self.h160, b"message",
                                           sig))

    def test_tampered_signature_fails(self):
        import base64
        raw = bytearray(base64.b64decode(ec.sign_message(1, b"m")))
        raw[20] ^= 0x01
        bad = base64.b64encode(bytes(raw)).decode()
        self.assertFalse(ec.verify_message(self.h160, b"m", bad))

    def test_uncompressed_key_variant(self):
        pub = ec.privkey_to_pubkey(1, compressed=False)
        h = ec.pubkey_to_hash160(pub)
        sig = ec.sign_message(1, b"m", compressed=False)
        self.assertTrue(ec.verify_message(h, b"m", sig))

    def test_recovery_matches_signer(self):
        digest = ec.message_hash(b"recover me")
        r, s, recid = ec.ecdsa_sign_digest(1, digest)
        pub = ec.recover_pubkey(digest, r, s, recid)
        self.assertEqual(pub, ec.privkey_to_pubkey(1))
        self.assertTrue(ec.ecdsa_verify_digest(pub, digest, r, s))


if __name__ == "__main__":
    unittest.main()
