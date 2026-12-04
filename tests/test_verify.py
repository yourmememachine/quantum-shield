import copy
import json
import os
import tempfile
import unittest

from shield import attestation as att
from shield import commitment, succession as sx, verify, wots
from shield.stateful import OneTimeKeyRing

LEGACY_PRIV = 1
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
SEED = b"\x21" * 32


class TestStandaloneVerifier(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ring = OneTimeKeyRing(
            os.path.join(self.tmp.name, "ring.json"), SEED)
        record = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_WOTS,
            pq_public_key=self.ring.public_key(0),
            succession_ref=wots.public_key_hash(
                self.ring.public_key(1)),
            signer_state_digest=bytes.fromhex(
                self.ring.preview_state_anchor(0)["digest"]),
            min_confirmations=6, created_height=100,
            created_at=1700000000)
        self.bundle = att.attest_with_ring(record, LEGACY_PRIV,
                                           self.ring, 0)
        self.anchor = bytes.fromhex(self.bundle["anchor"])

    def tearDown(self):
        self.tmp.cleanup()

    def test_valid_bundle_verifies(self):
        ok, reasons = verify.verify_bundle(self.bundle)
        self.assertTrue(ok, reasons)

    def test_valid_with_chain_anchor(self):
        ok, reasons = verify.verify_bundle(
            self.bundle, anchor_hex=self.anchor.hex())
        self.assertTrue(ok, reasons)

    def test_valid_with_op_return_script(self):
        script = commitment.op_return_script(self.anchor)
        ok, reasons = verify.verify_bundle(
            self.bundle, op_return_script_hex=script.hex())
        self.assertTrue(ok, reasons)

    def test_wrong_chain_anchor_fails(self):
        ok, reasons = verify.verify_bundle(
            self.bundle, anchor_hex="00" * 32)
        self.assertFalse(ok)
        self.assertTrue(any("chain anchor" in r for r in reasons))

    def test_tampered_record_fails(self):
        bad = copy.deepcopy(self.bundle)
        bad["record"]["min_confirmations"] = 1
        ok, _ = verify.verify_bundle(bad)
        self.assertFalse(ok)

    def test_tampered_legacy_signature_fails(self):
        bad = copy.deepcopy(self.bundle)
        bad["legacy_signature"] = \
            att.secp256k1.sign_message(2, b"whatever")
        ok, _ = verify.verify_bundle(bad)
        self.assertFalse(ok)

    def test_tampered_pq_signature_fails(self):
        bad = copy.deepcopy(self.bundle)
        raw = bytearray(bytes.fromhex(bad["pq_signature"]))
        raw[10] ^= 0x01
        bad["pq_signature"] = bytes(raw).hex()
        ok, _ = verify.verify_bundle(bad)
        self.assertFalse(ok)

    def test_tampered_pq_key_fails(self):
        bad = copy.deepcopy(self.bundle)
        bad["record"]["pq_public_key"] = \
            self.ring.public_key(5).hex()
        ok, _ = verify.verify_bundle(bad)
        self.assertFalse(ok)

    def test_succession_link_binding(self):
        link = sx.build_link(
            wots.public_key_hash(self.ring.public_key(0)),
            wots.public_key_hash(self.ring.public_key(1)),
            ADDR, 1700000000, b"\x05" * 16)
        good = copy.deepcopy(self.bundle)
        good["succession"] = {
            "link_payload": link.hex(),
            "link_anchor": sx.link_hash(link).hex(),
        }
        ok, reasons = verify.verify_bundle(good)
        self.assertTrue(ok, reasons)
        # a link for a different key does not bind this claim
        bad_link = sx.build_link(
            wots.public_key_hash(self.ring.public_key(7)),
            wots.public_key_hash(self.ring.public_key(8)),
            ADDR, 1700000000, b"\x05" * 16)
        bad = copy.deepcopy(self.bundle)
        bad["succession"] = {"link_payload": bad_link.hex()}
        ok, _ = verify.verify_bundle(bad)
        self.assertFalse(ok)

    def test_verifier_needs_no_signer_state(self):
        """The bundle verifies from a bare JSON copy in an
        empty directory - no ring, no state files involved."""
        path = os.path.join(self.tmp.name, "bundle.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.bundle, fh)
        ok, reasons = verify.verify_bundle_file(
            path, anchor_hex=self.anchor.hex())
        self.assertTrue(ok, reasons)

    def test_cli_exit_codes(self):
        path = os.path.join(self.tmp.name, "bundle.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.bundle, fh)
        self.assertEqual(
            verify.main([path, self.anchor.hex()]), 0)
        self.assertEqual(verify.main([path, "00" * 32]), 1)


if __name__ == "__main__":
    unittest.main()
