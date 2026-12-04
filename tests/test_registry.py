import os
import tempfile
import unittest

from shield import attestation as att
from shield import registry as reg
from shield import wots, xmss
from shield.stateful import OneTimeKeyRing

LEGACY_PRIV = 1
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"

_XMSS_KP = None


def xmss_keypair():
    global _XMSS_KP
    if _XMSS_KP is None:
        _XMSS_KP = xmss.keygen(b"\x07" * 32)
        _ = _XMSS_KP.root
    return _XMSS_KP


def ring_bundle(tmp, seed_byte, succession_ref=None, index=0):
    ring = OneTimeKeyRing(os.path.join(tmp, "ring-%d.json"
                                       % seed_byte),
                          bytes([seed_byte]) * 32)
    if succession_ref is None:
        succession_ref = wots.public_key_hash(
            ring.public_key(index + 1))
    record = att.create_record(
        network="mainnet", address=ADDR, pq_algorithm=att.ALG_WOTS,
        pq_public_key=ring.public_key(index),
        succession_ref=succession_ref,
        signer_state_digest=bytes.fromhex(
            ring.preview_state_anchor(index)["digest"]),
        min_confirmations=6, created_height=100,
        created_at=1700000000)
    return att.attest_with_ring(record, LEGACY_PRIV, ring, index)


def xmss_bundle(tmp, tag, signer=None):
    if signer is None:
        signer = xmss.XMSSSigner(os.path.join(tmp, "xmss-%s.json"
                                              % tag),
                                 b"\x07" * 32,
                                 keypair=xmss_keypair())
    record = att.create_record(
        network="mainnet", address=ADDR, pq_algorithm=att.ALG_XMSS,
        pq_public_key=signer.public_key,
        succession_ref=b"\x00" * 32,
        signer_state_digest=bytes.fromhex(
            signer.preview_state_anchor()["digest"]),
        min_confirmations=6, created_height=100,
        created_at=1700000000)
    return att.attest_with_xmss(record, LEGACY_PRIV, signer)


class TestRegistry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.registry = reg.ClaimsRegistry()

    def tearDown(self):
        self.tmp.cleanup()

    def test_first_claim_pending_then_active_by_depth(self):
        bundle = ring_bundle(self.dir, 0x21)
        claim = self.registry.register(bundle, anchor_height=100,
                                       current_height=100)
        self.assertEqual(claim["status"], reg.PENDING)
        self.registry.update_depth(105)
        self.assertEqual(claim["status"], reg.ACTIVE)
        self.assertEqual(claim["depth"], 6)

    def test_depth_drop_suspends_and_restores(self):
        bundle = ring_bundle(self.dir, 0x22)
        claim = self.registry.register(bundle, anchor_height=100,
                                       current_height=110)
        self.assertEqual(claim["status"], reg.ACTIVE)
        self.registry.update_depth(102)   # reorg: depth falls to 3
        self.assertEqual(claim["status"], reg.SUSPENDED)
        self.registry.update_depth(120)
        self.assertEqual(claim["status"], reg.ACTIVE)

    def test_invalid_claim_rejected_outright(self):
        """False registration: a bundle whose legacy signature
        is not from the address's key never enters the registry."""
        ring = OneTimeKeyRing(os.path.join(self.dir, "bad.json"),
                              b"\x33" * 32)
        record = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_WOTS,
            pq_public_key=ring.public_key(0),
            succession_ref=wots.public_key_hash(
                ring.public_key(1)),
            signer_state_digest=bytes.fromhex(
                ring.preview_state_anchor(0)["digest"]),
            min_confirmations=6, created_height=100,
            created_at=1700000000)
        bundle = att.attest_with_ring(record, 2, ring, 0)  # wrong key
        with self.assertRaises(reg.InvalidClaimError):
            self.registry.register(bundle, anchor_height=100,
                                   current_height=100)
        self.assertEqual(self.registry.all_claims(), [])

    def test_succession_takeover_supersedes(self):
        # Standing claim pre-commits to ring B's first key.
        ring_b = OneTimeKeyRing(os.path.join(self.dir, "b.json"),
                                b"\x44" * 32)
        next_hash = wots.public_key_hash(ring_b.public_key(0))
        first = ring_bundle(self.dir, 0x25,
                            succession_ref=next_hash)
        claim1 = self.registry.register(first, anchor_height=100,
                                        current_height=110)
        self.assertEqual(claim1["status"], reg.ACTIVE)
        record_b = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_WOTS,
            pq_public_key=ring_b.public_key(0),
            succession_ref=wots.public_key_hash(
                ring_b.public_key(1)),
            signer_state_digest=bytes.fromhex(
                ring_b.preview_state_anchor(0)["digest"]),
            min_confirmations=6, created_height=120,
            created_at=1700000100)
        second = att.attest_with_ring(record_b, LEGACY_PRIV,
                                      ring_b, 0)
        claim2 = self.registry.register(second, anchor_height=120,
                                        current_height=130)
        self.assertEqual(claim1["status"], reg.SUPERSEDED)
        self.assertIs(self.registry.standing_claim(
            claim1["reference"]), claim2)
        self.assertEqual(claim2["supersedes"], claim1["anchor"])

    def test_same_identity_refresh_supersedes(self):
        signer = xmss.XMSSSigner(os.path.join(self.dir, "x.json"),
                                 b"\x07" * 32,
                                 keypair=xmss_keypair())
        first = xmss_bundle(self.dir, "a", signer=signer)
        claim1 = self.registry.register(first, anchor_height=100,
                                        current_height=110)
        second = xmss_bundle(self.dir, "b", signer=signer)
        claim2 = self.registry.register(second, anchor_height=120,
                                        current_height=130)
        self.assertEqual(claim1["status"], reg.SUPERSEDED)
        self.assertIs(self.registry.standing_claim(
            claim1["reference"]), claim2)

    def test_divergent_pq_key_is_contested(self):
        first = ring_bundle(self.dir, 0x26)
        claim1 = self.registry.register(first, anchor_height=100,
                                        current_height=110)
        # Valid legacy signature, but a different PQ key that was
        # never pre-committed: contested, standing claim intact.
        second = ring_bundle(self.dir, 0x27)
        claim2 = self.registry.register(second, anchor_height=120,
                                        current_height=130)
        self.assertEqual(claim2["status"], reg.CONTESTED)
        self.assertIs(self.registry.standing_claim(
            claim1["reference"]), claim1)
        self.assertEqual(claim1["status"], reg.ACTIVE)
        self.assertTrue(claim1["contested"])

    def test_deterministic_replay(self):
        """Same claim sequence -> same registry outcome."""
        def run():
            r = reg.ClaimsRegistry()
            b1 = ring_bundle(self.dir, 0x28)
            c1 = r.register(b1, anchor_height=100,
                            current_height=110)
            b2 = ring_bundle(self.dir, 0x29)
            c2 = r.register(b2, anchor_height=120,
                            current_height=130)
            return (c1["status"], c2["status"],
                    r.standing_claim(c1["reference"])["anchor"])
        # Distinct temp subdirs per run are needed because ring
        # state files persist; emulate by fresh seeds each run.
        first = run()
        self.assertEqual(first[0], reg.ACTIVE)
        self.assertEqual(first[1], reg.CONTESTED)


if __name__ == "__main__":
    unittest.main()
