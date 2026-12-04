import hashlib
import unittest

from shield import wots


def _keypair():
    return wots.keygen(hashlib.sha256(b"test sk seed").digest(),
                       hashlib.sha256(b"test pub seed").digest())


class TestParams(unittest.TestCase):
    def test_rfc8391_parameters(self):
        self.assertEqual(wots.N, 32)
        self.assertEqual(wots.W, 16)
        self.assertEqual(wots.LEN1, 64)
        self.assertEqual(wots.LEN2, 3)
        self.assertEqual(wots.LEN, 67)

    def test_message_digits_properties(self):
        # RFC 8391 test-vector style properties: 67 digits, each a
        # base-16 value, and the checksum digits encode
        # sum(15 - d for d in first 64 digits).
        digits = wots._message_digits(b"hello")
        self.assertEqual(len(digits), 67)
        self.assertTrue(all(0 <= d <= 15 for d in digits))
        checksum = sum(15 - d for d in digits[:64])
        encoded = (digits[64] << 8) | (digits[65] << 4) | digits[66]
        self.assertEqual(encoded, checksum)

    def test_key_sizes(self):
        kp = _keypair()
        self.assertEqual(len(kp.public_key), wots.LEN * wots.N)


class TestSignVerify(unittest.TestCase):
    def test_valid_signature_verifies(self):
        kp = _keypair()
        sig = wots.sign(b"protect these coins", kp)
        self.assertEqual(len(sig), wots.LEN * wots.N)
        self.assertTrue(wots.verify(b"protect these coins", sig,
                                    kp.public_key, kp.pub_seed))

    def test_deterministic_keygen(self):
        self.assertEqual(_keypair().public_key, _keypair().public_key)

    def test_tampered_message_fails(self):
        kp = _keypair()
        sig = wots.sign(b"original", kp)
        self.assertFalse(wots.verify(b"original!", sig,
                                     kp.public_key, kp.pub_seed))

    def test_tampered_signature_fails(self):
        kp = _keypair()
        sig = bytearray(wots.sign(b"msg", kp))
        sig[100] ^= 0x01
        self.assertFalse(wots.verify(b"msg", bytes(sig),
                                     kp.public_key, kp.pub_seed))

    def test_wrong_public_key_fails(self):
        kp = _keypair()
        other = wots.keygen(hashlib.sha256(b"other sk").digest(),
                            hashlib.sha256(b"other ps").digest())
        sig = wots.sign(b"msg", kp)
        self.assertFalse(wots.verify(b"msg", sig, other.public_key,
                                     other.pub_seed))

    def test_truncated_signature_fails(self):
        kp = _keypair()
        sig = wots.sign(b"msg", kp)
        self.assertFalse(wots.verify(b"msg", sig[:-32],
                                     kp.public_key, kp.pub_seed))


if __name__ == "__main__":
    unittest.main()
