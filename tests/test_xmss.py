import os
import tempfile
import unittest

from shield import xmss

SEED = b"\x07" * 32

# One shared keypair for the whole module: building the
# height-10 tree costs 1,024 WOTS+ key generations.
_KP = None


def shared_keypair():
    global _KP
    if _KP is None:
        _KP = xmss.keygen(SEED)
        _ = _KP.root
    return _KP


class TestXMSS(unittest.TestCase):
    def test_parameters(self):
        self.assertEqual(xmss.HEIGHT, 10)
        self.assertEqual(xmss.LEAVES, 1024)
        # body: idx(4) || H_msg randomiser r(32) || WOTS+ sig
        # || auth path; the wire format prepends the
        # parameter-set header (length byte + ASCII id).
        self.assertEqual(xmss.SIG_BODY_SIZE,
                         4 + 32 + 67 * 32 + 10 * 32)
        self.assertEqual(xmss.PARAMETER_SET_ID,
                         "XMSS-SHA2_10_256")
        self.assertEqual(
            xmss.SIG_SIZE,
            1 + len("XMSS-SHA2_10_256") + xmss.SIG_BODY_SIZE)

    def test_public_key_is_root_plus_seed(self):
        kp = shared_keypair()
        self.assertEqual(len(kp.public_key), 64)
        self.assertEqual(kp.public_key[:32], kp.root)

    def test_sign_verify_roundtrip(self):
        kp = shared_keypair()
        sig = xmss.sign(b"anchor bytes", kp, 5)
        self.assertEqual(len(sig), xmss.SIG_SIZE)
        self.assertTrue(xmss.verify(b"anchor bytes", sig,
                                    kp.public_key))

    def test_multiple_leaves_verify(self):
        kp = shared_keypair()
        for leaf in (0, 1, 511, 1023):
            sig = xmss.sign(b"msg %d" % leaf, kp, leaf)
            self.assertTrue(xmss.verify(b"msg %d" % leaf, sig,
                                        kp.public_key))

    def test_wrong_message_fails(self):
        kp = shared_keypair()
        sig = xmss.sign(b"right", kp, 3)
        self.assertFalse(xmss.verify(b"wrong", sig, kp.public_key))

    def test_tampered_auth_path_fails(self):
        kp = shared_keypair()
        sig = bytearray(xmss.sign(b"m", kp, 3))
        sig[-1] ^= 0x01
        self.assertFalse(xmss.verify(b"m", bytes(sig),
                                     kp.public_key))

    def test_tampered_wots_part_fails(self):
        kp = shared_keypair()
        sig = bytearray(xmss.sign(b"m", kp, 3))
        sig[100] ^= 0x01
        self.assertFalse(xmss.verify(b"m", bytes(sig),
                                     kp.public_key))

    def test_wrong_root_fails(self):
        kp = shared_keypair()
        other = xmss.XMSSKeyPair(b"\x08" * 32)
        sig = xmss.sign(b"m", kp, 3)
        fake_pk = other.root + kp.pub_seed
        self.assertFalse(xmss.verify(b"m", sig, fake_pk))

    def test_deterministic_root(self):
        kp = shared_keypair()
        self.assertEqual(xmss.XMSSKeyPair(SEED).root, kp.root)


class TestXMSSSigner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "xmss.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_signer_uses_each_leaf_once(self):
        signer = xmss.XMSSSigner(self.path, SEED,
                                 keypair=shared_keypair())
        sig1 = signer.sign(b"one")
        sig2 = signer.sign(b"two")
        self.assertEqual(xmss.signature_leaf_index(sig1), 0)
        self.assertEqual(xmss.signature_leaf_index(sig2), 1)
        self.assertTrue(xmss.verify(b"one", sig1,
                                    signer.public_key))
        self.assertTrue(xmss.verify(b"two", sig2,
                                    signer.public_key))
        self.assertEqual(signer.used_leaves(), [0, 1])

    def test_signer_state_survives_restart(self):
        signer = xmss.XMSSSigner(self.path, SEED,
                                 keypair=shared_keypair())
        signer.sign(b"one")
        signer2 = xmss.XMSSSigner(self.path, SEED,
                                  keypair=shared_keypair())
        sig = signer2.sign(b"two")
        self.assertEqual(xmss.signature_leaf_index(sig), 1)


if __name__ == "__main__":
    unittest.main()
