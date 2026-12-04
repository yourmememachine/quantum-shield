import hashlib
import os
import tempfile
import unittest

from shield import succession as sx
from shield import wots
from shield.stateful import OneTimeKeyRing

ADDR = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
NONCE = b"\x05" * 16


def _kh(ring, index):
    return wots.public_key_hash(ring.keypair(index).public_key)


class TestSuccession(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ring = OneTimeKeyRing(
            os.path.join(self.tmp.name, "s.json"), b"\x11" * 32)

    def tearDown(self):
        self.tmp.cleanup()

    def _chain(self):
        first = sx.build_link(_kh(self.ring, 0), _kh(self.ring, 1),
                              ADDR, 1000, NONCE)
        second = sx.build_link(_kh(self.ring, 1), _kh(self.ring, 2),
                               ADDR, 2000, NONCE,
                               prev_link_hash=sx.link_hash(first))
        return first, second

    def test_roundtrip(self):
        first, _ = self._chain()
        parsed = sx.parse_link(first)
        self.assertEqual(parsed["address"], ADDR)
        self.assertEqual(parsed["prev_link_hash"], sx.ZERO32)
        self.assertEqual(parsed["current_pq_hash"], _kh(self.ring, 0))
        self.assertEqual(parsed["next_pq_hash"], _kh(self.ring, 1))

    def test_valid_chain_verifies(self):
        first, second = self._chain()
        self.assertTrue(sx.verify_chain([first, second]))
        self.assertTrue(sx.verify_chain([first]))

    def test_broken_prev_pointer_fails(self):
        first, _ = self._chain()
        bad = sx.build_link(_kh(self.ring, 1), _kh(self.ring, 2),
                            ADDR, 2000, NONCE,
                            prev_link_hash=b"\x01" * 32)
        self.assertFalse(sx.verify_chain([first, bad]))

    def test_uncommitted_key_substitution_fails(self):
        first, _ = self._chain()
        # key 7 was never pre-committed as "next" by the first link
        bad = sx.build_link(_kh(self.ring, 7), _kh(self.ring, 8),
                            ADDR, 2000, NONCE,
                            prev_link_hash=sx.link_hash(first))
        self.assertFalse(sx.verify_chain([first, bad]))

    def test_rotation_proof_verifies(self):
        _first, second = self._chain()
        sig, pk, ps = self.ring.sign(1, sx.link_hash(second))
        self.assertTrue(sx.verify_rotation(second, sig, pk, ps))

    def test_rotation_proof_wrong_key_fails(self):
        _first, second = self._chain()
        sig, pk, ps = self.ring.sign(2, sx.link_hash(second))
        self.assertFalse(sx.verify_rotation(second, sig, pk, ps))

    def test_empty_chain_fails(self):
        self.assertFalse(sx.verify_chain([]))


if __name__ == "__main__":
    unittest.main()
