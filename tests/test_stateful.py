import os
import tempfile
import unittest

from shield import wots
from shield.stateful import OneTimeKeyRing, KeyReuseError

SEED = b"\x42" * 32


class TestKeyRing(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "ring-state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_sign_and_verify(self):
        ring = OneTimeKeyRing(self.path, SEED)
        sig, pk, ps = ring.sign(0, b"commitment")
        self.assertTrue(wots.verify(b"commitment", sig, pk, ps))
        self.assertEqual(ring.used_indices(), [0])

    def test_reuse_same_session_refused(self):
        ring = OneTimeKeyRing(self.path, SEED)
        ring.sign(0, b"first")
        with self.assertRaises(KeyReuseError):
            ring.sign(0, b"second")

    def test_reuse_after_restart_refused(self):
        ring = OneTimeKeyRing(self.path, SEED)
        ring.sign(5, b"first")
        ring2 = OneTimeKeyRing(self.path, SEED)
        self.assertEqual(ring2.used_indices(), [5])
        with self.assertRaises(KeyReuseError):
            ring2.sign(5, b"second")

    def test_other_index_still_signs(self):
        ring = OneTimeKeyRing(self.path, SEED)
        ring.sign(0, b"a")
        sig, pk, ps = ring.sign(1, b"b")
        self.assertTrue(wots.verify(b"b", sig, pk, ps))

    def test_state_file_created(self):
        OneTimeKeyRing(self.path, SEED)
        self.assertTrue(os.path.exists(self.path))

    def test_wrong_seed_rejected_for_existing_state(self):
        OneTimeKeyRing(self.path, SEED)
        with self.assertRaises(ValueError):
            OneTimeKeyRing(self.path, b"\x43" * 32)

    def test_public_key_derivation_does_not_burn_index(self):
        ring = OneTimeKeyRing(self.path, SEED)
        ring.public_key(2)
        ring.sign(2, b"still usable")  # must not raise


if __name__ == "__main__":
    unittest.main()
