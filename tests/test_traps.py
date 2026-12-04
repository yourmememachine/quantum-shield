"""The review seat's trap list, as tests: field-mutation
replay, canonical-encoding tampering, proof-of-possession
circularity, wrong-suite verification, verifier exceptions,
ECDSA malleability, and the rejected script types."""
import base64
import copy
import os
import tempfile
import unittest

from shield import attestation as att
from shield import secp256k1 as ec
from shield import wots
from shield.encoding import bech32_encode
from shield.stateful import OneTimeKeyRing

LEGACY_PRIV = 1
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
WPKH_ADDR = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
SEED = b"\x21" * 32


def _bundle(tmp, address=ADDR, seed=SEED, ring_name="ring.json"):
    ring = OneTimeKeyRing(os.path.join(tmp, ring_name), seed)
    record = att.create_record(
        network="mainnet", address=address,
        pq_algorithm=att.ALG_WOTS,
        pq_public_key=ring.public_key(0),
        succession_ref=wots.public_key_hash(ring.public_key(1)),
        signer_state_checkpoint=ring.preview_state_checkpoint(
            0),
        min_confirmations=6, created_height=100,
        created_at=1700000000)
    return att.attest_with_ring(record, LEGACY_PRIV, ring, 0)


class TestFieldMutationReplay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bundle = _bundle(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_every_record_field_is_bound(self):
        self.assertTrue(att.verify_attestation(self.bundle))
        mutations = {
            "version": 3,
            "network": "testnet",
            "claim_id": "ff" * 16,
            "script_pubkey": "76a914" + "00" * 20 + "88ac",
            "script_hash": "00" * 32,
            "address": "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
            "pq_algorithm": att.ALG_XMSS,
            "pq_public_key": "00" * 64,
            "pq_key_hash": "00" * 32,
            "succession_ref": "11" * 32,
            "signer_state_checkpoint": {
                "journal_entry_count": 1,
                "journal_head_hash": "22" * 32,
                "state_anchor_digest": "33" * 32,
                "xmss_public_root": "00" * 32,
                "xmss_leaf_index": -1,
            },
            "salt": "33" * 32,
            "created_height": 101,
            "min_confirmations": 1,
            "created_at": 1700000001,
        }
        for field, value in mutations.items():
            bad = copy.deepcopy(self.bundle)
            bad["record"][field] = value
            self.assertFalse(
                att.verify_attestation(bad),
                "mutation of %s was not caught" % field)

    def test_canonical_encoding_ignores_dict_order(self):
        record = self.bundle["record"]
        reordered = {k: record[k] for k in reversed(list(record))}
        self.assertEqual(att.canonical_encode(record),
                         att.canonical_encode(reordered))
        self.assertEqual(att.attestation_anchor(record),
                         att.attestation_anchor(reordered))

    def test_pop_is_not_circular(self):
        """The PQ proof signs the anchor, which is computed from
        the record ONLY: neither signature is an input to the
        value the other signs. Mutating signature fields cannot
        change the anchor or the PoP message."""
        record = self.bundle["record"]
        anchor = att.attestation_anchor(record)
        bad = copy.deepcopy(self.bundle)
        bad["pq_signature"] = "00" * 32
        bad["legacy_signature"] = "AAAA"
        self.assertEqual(
            att.attestation_anchor(bad["record"]), anchor)
        self.assertEqual(bad["anchor"], anchor.hex())


class TestSuitePinning(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bundle = _bundle(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_pinned_wrong_suite_fails(self):
        self.assertFalse(att.verify_attestation(
            self.bundle, expected_pq_algorithm=att.ALG_XMSS))

    def test_pinned_right_suite_passes(self):
        self.assertTrue(att.verify_attestation(
            self.bundle, expected_pq_algorithm=att.ALG_WOTS))

    def test_verifier_exception_returns_false_not_crash(self):
        original = att.wots.verify

        def boom(*a, **k):
            raise RuntimeError("verifier exploded")

        att.wots.verify = boom
        try:
            self.assertFalse(att.verify_attestation(self.bundle))
        finally:
            att.wots.verify = original


class TestECDSATraps(unittest.TestCase):
    def setUp(self):
        self.h160 = ec.pubkey_to_hash160(ec.privkey_to_pubkey(1))

    def test_high_s_signature_rejected(self):
        raw = bytearray(base64.b64decode(
            ec.sign_message(1, b"malleability")))
        header = raw[0]
        recid = (header - 27) & 3
        compressed = (header - 27) & 4
        s = int.from_bytes(raw[33:], "big")
        raw[33:] = (ec.N - s).to_bytes(32, "big")
        raw[0] = 27 + (recid ^ 1) + compressed
        malleated = base64.b64encode(bytes(raw)).decode()
        # The (r, N-s) twin is a mathematically valid ECDSA
        # signature - and is rejected, per the seat's rule.
        self.assertFalse(ec.verify_message(
            self.h160, b"malleability", malleated))

    def test_zero_r_rejected(self):
        raw = bytearray(base64.b64decode(
            ec.sign_message(1, b"ranges")))
        raw[1:33] = b"\x00" * 32
        bad = base64.b64encode(bytes(raw)).decode()
        self.assertFalse(ec.verify_message(self.h160, b"ranges",
                                           bad))

    def test_out_of_range_s_rejected(self):
        raw = bytearray(base64.b64decode(
            ec.sign_message(1, b"ranges")))
        raw[33:] = (ec.N - 1).to_bytes(32, "big")
        bad = base64.b64encode(bytes(raw)).decode()
        self.assertFalse(ec.verify_message(self.h160, b"ranges",
                                           bad))


class TestRejectedScriptTypes(unittest.TestCase):
    """The verifier's boundary: P2PKH/P2WPKH only. Every other
    reference type must fail validation - never approximate a
    spending policy a compact message signature cannot prove."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def _check_rejected(self, address, name):
        bundle = _bundle(self.tmp.name, address=address,
                         ring_name=name + ".json")
        self.assertFalse(att.verify_attestation(bundle),
                         "%s reference was not rejected" % name)

    def test_p2sh_rejected(self):
        self._check_rejected("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
                             "p2sh")

    def test_p2wsh_rejected(self):
        addr = bech32_encode("bc", 0, bytes(32))
        self._check_rejected(addr, "p2wsh")

    def test_p2tr_rejected(self):
        addr = bech32_encode("bc", 1, bytes(32))
        self._check_rejected(addr, "p2tr")

    def test_p2wpkh_accepted_as_control(self):
        bundle = _bundle(self.tmp.name, address=WPKH_ADDR,
                         ring_name="wpkh.json")
        self.assertTrue(att.verify_attestation(bundle))


if __name__ == "__main__":
    unittest.main()
