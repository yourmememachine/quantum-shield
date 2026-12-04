import hashlib
import os
import tempfile
import unittest

from shield import attestation as att
from shield import wots
from shield.stateful import OneTimeKeyRing

# Legacy key: the documented throwaway private key = 1, whose
# P2PKH address is the well-known generator-point address.
LEGACY_PRIV = 1
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
SEED = b"\x21" * 32


def _record(ring, index=0, **kw):
    args = dict(
        network="mainnet",
        address=ADDR,
        pq_algorithm=att.ALG_WOTS,
        pq_public_key=ring.public_key(index),
        succession_ref=wots.public_key_hash(
            ring.public_key(index + 1)),
        signer_state_digest=bytes.fromhex(
            ring.preview_state_anchor(index)["digest"]),
        min_confirmations=6,
        created_height=100,
        created_at=1700000000,
    )
    args.update(kw)
    return att.create_record(**args)


class TestAttestation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ring = OneTimeKeyRing(
            os.path.join(self.tmp.name, "ring.json"), SEED)

    def tearDown(self):
        self.tmp.cleanup()

    def _bundle(self, **kw):
        record = _record(self.ring, **kw)
        return att.attest_with_ring(record, LEGACY_PRIV,
                                    self.ring, 0)

    def test_valid_bundle_verifies(self):
        bundle = self._bundle()
        self.assertTrue(att.verify_attestation(bundle))

    def test_both_authorisations_required(self):
        bundle = self._bundle()
        import copy
        # strip the PQ signature
        bad = copy.deepcopy(bundle)
        bad["pq_signature"] = "00" * 10
        self.assertFalse(att.verify_attestation(bad))
        # strip the legacy signature
        bad2 = copy.deepcopy(bundle)
        bad2["legacy_signature"] = "AAAA"
        self.assertFalse(att.verify_attestation(bad2))

    def test_false_registration_attack_fails(self):
        """The round-1 attack: someone who does NOT hold the
        legacy key builds a claim on this address with their own
        PQ key. The PQ half verifies; the legacy half cannot.
        The claim must fail validation."""
        record = _record(self.ring)
        # attacker signs with legacy key 2 (not the address key)
        bundle = att.attest_with_ring(record, 2, self.ring, 0)
        self.assertFalse(att.verify_attestation(bundle))

    def test_tampered_record_field_fails(self):
        import copy
        bundle = self._bundle()
        bad = copy.deepcopy(bundle)
        bad["record"]["address"] = \
            "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
        self.assertFalse(att.verify_attestation(bad))

    def test_tampered_anchor_fails(self):
        import copy
        bundle = self._bundle()
        bad = copy.deepcopy(bundle)
        bad["anchor"] = "00" * 32
        self.assertFalse(att.verify_attestation(bad))

    def test_salt_makes_anchor_hiding(self):
        """Same claim, different random salt -> different anchor;
        and the anchor is not a bare hash of guessable data."""
        ring2 = OneTimeKeyRing(
            os.path.join(self.tmp.name, "r2.json"), SEED)
        rec_a = _record(self.ring, salt=b"\x01" * 32,
                        claim_id=b"\x0a" * 16)
        rec_b = _record(ring2, salt=b"\x02" * 32,
                        claim_id=b"\x0a" * 16)
        self.assertNotEqual(att.attestation_anchor(rec_a),
                            att.attestation_anchor(rec_b))
        bare = hashlib.sha256(
            rec_a["pq_public_key"].encode()
            + ADDR.encode()).digest()
        self.assertNotEqual(att.attestation_anchor(rec_a), bare)

    def test_random_salt_by_default(self):
        rec_a = _record(self.ring)
        rec_b = _record(self.ring)
        self.assertNotEqual(rec_a["salt"], rec_b["salt"])
        self.assertEqual(len(bytes.fromhex(rec_a["salt"])), 32)

    def test_state_digest_is_post_reservation(self):
        bundle = self._bundle()
        self.assertEqual(
            bundle["record"]["signer_state_digest"],
            self.ring.state_anchor()["digest"])

    def test_canonical_encoding_deterministic(self):
        rec = _record(self.ring, salt=b"\x09" * 32,
                      claim_id=b"\x08" * 16)
        self.assertEqual(att.canonical_encode(rec),
                         att.canonical_encode(dict(rec)))
        self.assertEqual(att.attestation_anchor(rec),
                         att.attestation_anchor(dict(rec)))

    def test_wrong_network_script_rejected(self):
        # address is mainnet P2PKH; claiming a different script
        # for it breaks the address/script consistency check
        import copy
        bundle = self._bundle()
        bad = copy.deepcopy(bundle)
        bad["record"]["script_pubkey"] = "00" * 25
        self.assertFalse(att.verify_attestation(bad))


if __name__ == "__main__":
    unittest.main()
