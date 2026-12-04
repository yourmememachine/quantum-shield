import hashlib
import os
import tempfile
import unittest

from shield import commitment as cm
from shield import wots
from shield.encoding import base58check_encode
from shield.stateful import OneTimeKeyRing

# Documented throwaway test key: the integer 1, the most widely
# published test private key in Bitcoin. Its public key is the
# secp256k1 generator point. It is used here ONLY to derive a
# testnet address for exercising the transaction builder locally.
# It controls no funds in these tests, nothing is signed for the
# network, and nothing is broadcast. Never send funds to any key
# whose private key appears in source code or documentation.
THROWAWAY_PUBKEY = bytes.fromhex(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
ADDR = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
NONCE = bytes(range(16))
TS = 1764806400


def _hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def _throwaway_testnet_address() -> str:
    return base58check_encode(0x6F, _hash160(THROWAWAY_PUBKEY))


def _payload(ring, index=3):
    kp = ring.keypair(index)
    return cm.build_payload(wots.public_key_hash(kp.public_key),
                            ADDR, TS, NONCE)


class TestPayload(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ring = OneTimeKeyRing(
            os.path.join(self.tmp.name, "s.json"), b"\x07" * 32)

    def tearDown(self):
        self.tmp.cleanup()

    def test_roundtrip(self):
        payload = _payload(self.ring)
        parsed = cm.parse_payload(payload)
        self.assertEqual(parsed["address"], ADDR)
        self.assertEqual(parsed["timestamp"], TS)
        self.assertEqual(parsed["nonce"], NONCE)
        self.assertEqual(parsed["version"], 1)

    def test_bad_magic_rejected(self):
        payload = bytearray(_payload(self.ring))
        payload[0] ^= 1
        with self.assertRaises(ValueError):
            cm.parse_payload(bytes(payload))

    def test_commitment_hash_is_sha256d(self):
        payload = _payload(self.ring)
        expect = hashlib.sha256(
            hashlib.sha256(payload).digest()).digest()
        self.assertEqual(cm.commitment_hash(payload), expect)

    def test_op_return_roundtrip(self):
        payload = _payload(self.ring)
        h = cm.commitment_hash(payload)
        script = cm.op_return_script(h)
        self.assertEqual(cm.parse_op_return_script(script), h)
        self.assertIsNone(cm.parse_op_return_script(b"\x00\x14" + h[:20]))


class TestUnsignedTx(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ring = OneTimeKeyRing(
            os.path.join(self.tmp.name, "s.json"), b"\x09" * 32)

    def tearDown(self):
        self.tmp.cleanup()

    def test_template_builds_and_parses_back(self):
        payload = _payload(self.ring)
        h = cm.commitment_hash(payload)
        change_addr = _throwaway_testnet_address()
        tx_hex = cm.build_unsigned_tx(
            [{"txid": "ab" * 32, "vout": 1}], h,
            change_address=change_addr, change_value=12345)
        parsed = cm.parse_tx(tx_hex)
        self.assertEqual(parsed["version"], 2)
        self.assertEqual(parsed["inputs"][0]["txid"], "ab" * 32)
        self.assertEqual(parsed["inputs"][0]["vout"], 1)
        self.assertEqual(parsed["inputs"][0]["script_sig"], "")
        self.assertEqual(len(parsed["outputs"]), 2)
        self.assertEqual(parsed["outputs"][0]["value"], 0)
        self.assertEqual(parsed["outputs"][0]["commitment_hash"],
                         h.hex())
        self.assertEqual(parsed["outputs"][1]["value"], 12345)
        self.assertEqual(
            parsed["outputs"][1]["script_pubkey"],
            cm.address_to_scriptpubkey(change_addr).hex())
        self.assertEqual(parsed["locktime"], 0)

    def test_template_without_change(self):
        payload = _payload(self.ring)
        tx_hex = cm.build_unsigned_tx(
            [{"txid": "00" * 32, "vout": 0}],
            cm.commitment_hash(payload))
        parsed = cm.parse_tx(tx_hex)
        self.assertEqual(len(parsed["outputs"]), 1)

    def test_no_inputs_rejected(self):
        with self.assertRaises(ValueError):
            cm.build_unsigned_tx([], b"\x00" * 32)


class TestOwnershipProof(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ring = OneTimeKeyRing(
            os.path.join(self.tmp.name, "s.json"), b"\x0b" * 32)

    def tearDown(self):
        self.tmp.cleanup()

    def test_proof_verifies(self):
        payload = _payload(self.ring, index=3)
        sig, pk, ps = cm.sign_commitment(payload, self.ring, 3)
        self.assertTrue(cm.verify_commitment_proof(payload, sig, pk, ps))

    def test_proof_fails_for_other_address_payload(self):
        payload = _payload(self.ring, index=3)
        sig, pk, ps = cm.sign_commitment(payload, self.ring, 3)
        kp = self.ring.keypair(3)
        other = cm.build_payload(wots.public_key_hash(kp.public_key),
                                 "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
                                 TS, NONCE)
        self.assertFalse(cm.verify_commitment_proof(other, sig, pk, ps))

    def test_proof_fails_with_wrong_key(self):
        payload = _payload(self.ring, index=3)
        sig, pk, ps = cm.sign_commitment(payload, self.ring, 3)
        other = self.ring.keypair(4)
        self.assertFalse(cm.verify_commitment_proof(
            payload, sig, other.public_key, other.pub_seed))


if __name__ == "__main__":
    unittest.main()
