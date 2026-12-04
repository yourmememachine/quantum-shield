"""Round-3 security closure regression tests (WAR_ROOM.md
round 2 findings): staged succession (P0-1), policy-owned
confirmation depth + chain observer (P0-2), complete
signer-state checkpoint + prefix-strict anchor checks
(P0-4), verifier levels (P1-5), network scoping (P1-6),
UTXO-level attestation (P1-7), registry suite pinning
(P1-8), strict format validation (P1-9), XMSS wire format
(P1-10). Evidence-object tests live in test_policy_states.
"""
import copy
import hashlib
import json
import os
import shutil
import tempfile
import unittest

from shield import attestation as att
from shield import chain, registry as reg, verify, wots, xmss
from shield.encoding import base58check_decode, base58check_encode
from shield.stateful import (
    OneTimeKeyRing, ReservationJournal, StateIntegrityError,
    RollbackDetectedError)

LEGACY_PRIV = 1
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
SEED = b"\x21" * 32

_XMSS_KP = None


def xmss_keypair():
    global _XMSS_KP
    if _XMSS_KP is None:
        _XMSS_KP = xmss.keygen(b"\x07" * 32)
        _ = _XMSS_KP.root
    return _XMSS_KP


def wots_bundle(tmp, seed_byte, succession_ref=None, index=0,
                min_confirmations=6, network="mainnet",
                address=ADDR, outpoint=None, ring=None,
                created_height=100):
    if ring is None:
        ring = OneTimeKeyRing(
            os.path.join(tmp, "ring-%d.json" % seed_byte),
            bytes([seed_byte]) * 32)
    if succession_ref is None:
        succession_ref = wots.public_key_hash(
            ring.public_key(index + 1))
    record = att.create_record(
        network=network, address=address,
        pq_algorithm=att.ALG_WOTS,
        pq_public_key=ring.public_key(index),
        succession_ref=succession_ref,
        signer_state_checkpoint=ring.preview_state_checkpoint(
            index),
        min_confirmations=min_confirmations,
        created_height=created_height,
        created_at=1700000000, outpoint=outpoint)
    return att.attest_with_ring(record, LEGACY_PRIV, ring, index)


def succession_pair(tmp):
    """(first_bundle, successor_bundle, ring_b): the first
    claim pre-commits to ring B's key 0; the successor is
    ring B's claim."""
    ring_b = OneTimeKeyRing(os.path.join(tmp, "b.json"),
                            b"\x44" * 32)
    next_hash = wots.public_key_hash(ring_b.public_key(0))
    first = wots_bundle(tmp, 0x25, succession_ref=next_hash)
    record_b = att.create_record(
        network="mainnet", address=ADDR,
        pq_algorithm=att.ALG_WOTS,
        pq_public_key=ring_b.public_key(0),
        succession_ref=wots.public_key_hash(ring_b.public_key(1)),
        signer_state_checkpoint=ring_b.preview_state_checkpoint(0),
        min_confirmations=6, created_height=120,
        created_at=1700000100)
    second = att.attest_with_ring(record_b, LEGACY_PRIV, ring_b, 0)
    return first, second


class TestStagedSuccession(unittest.TestCase):
    """P0-1: a successor must not supersede the standing
    claim before its OWN depth confirms; a reorg must never
    leave the reference with no standing claim."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_successor_pending_until_its_own_depth(self):
        first, second = succession_pair(self.dir)
        r = reg.ClaimsRegistry()
        c1 = r.register(first, anchor_height=100,
                        current_height=110)
        self.assertEqual(c1["status"], reg.ACTIVE)
        # Successor anchored at 120; at height 124 its depth
        # is 5 < 6: it must NOT supersede yet.
        c2 = r.register(second, anchor_height=120,
                        current_height=124)
        self.assertEqual(c2["status"], reg.PENDING)
        self.assertEqual(c1["status"], reg.ACTIVE)
        self.assertIs(r.standing_claim(c1["reference"]), c1)
        # Its own depth arrives: atomic promotion.
        r.update_depth(125)
        self.assertEqual(c2["status"], reg.ACTIVE)
        self.assertEqual(c1["status"], reg.SUPERSEDED)
        self.assertIs(r.standing_claim(c1["reference"]), c2)
        self.assertEqual(c2["supersedes"], c1["anchor"])

    def test_reorg_before_promotion_keeps_old_claim(self):
        first, second = succession_pair(self.dir)
        obs = chain.StaticChainObserver(height=110)
        obs.add_anchor("tx1", bytes.fromhex(first["anchor"]),
                       100, "aa" * 32)
        r = reg.ClaimsRegistry(observer=obs)
        c1 = r.register(first, anchor_txid="tx1")
        self.assertEqual(c1["status"], reg.ACTIVE)
        obs.add_anchor("tx2", bytes.fromhex(second["anchor"]),
                       108, "bb" * 32)
        c2 = r.register(second, anchor_txid="tx2")
        self.assertEqual(c2["status"], reg.PENDING)   # depth 3
        # Reorg un-includes the successor's anchor entirely.
        obs.remove_anchor("tx2")
        r.update_depth()
        self.assertEqual(c2["status"], reg.PENDING)
        self.assertEqual(c2["depth"], 0)
        # The old claim never stopped standing.
        self.assertEqual(c1["status"], reg.ACTIVE)
        self.assertIs(r.standing_claim(c1["reference"]), c1)

    def test_reorg_after_promotion_restores_predecessor(self):
        first, second = succession_pair(self.dir)
        obs = chain.StaticChainObserver(height=110)
        obs.add_anchor("tx1", bytes.fromhex(first["anchor"]),
                       100, "aa" * 32)
        r = reg.ClaimsRegistry(observer=obs)
        c1 = r.register(first, anchor_txid="tx1")
        obs.add_anchor("tx2", bytes.fromhex(second["anchor"]),
                       108, "bb" * 32)
        c2 = r.register(second, anchor_txid="tx2")
        obs.set_height(113)                 # successor depth 6
        r.update_depth()
        self.assertEqual(c1["status"], reg.SUPERSEDED)
        self.assertEqual(c2["status"], reg.ACTIVE)
        # Reorg: the successor's anchor vanishes; its depth
        # collapses. The predecessor (depth 14) is restored.
        obs.remove_anchor("tx2")
        r.update_depth()
        self.assertEqual(c2["status"], reg.PENDING)
        self.assertEqual(c1["status"], reg.ACTIVE)
        self.assertIs(r.standing_claim(c1["reference"]), c1)


class TestPolicyOwnedDepth(unittest.TestCase):
    """P0-2: depth is registry/verifier policy; heights come
    from the observer in the security path."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_registry_rejects_zero_policy_depth(self):
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry(min_confirmations=0)
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry(min_confirmations=-3)

    def test_create_record_rejects_zero_min_confirmations(self):
        ring = OneTimeKeyRing(os.path.join(self.dir, "r.json"),
                              SEED)
        with self.assertRaises(ValueError):
            att.create_record(
                network="mainnet", address=ADDR,
                pq_algorithm=att.ALG_WOTS,
                pq_public_key=ring.public_key(0),
                succession_ref=b"\x00" * 32,
                signer_state_checkpoint=
                ring.preview_state_checkpoint(0),
                min_confirmations=0)

    def test_record_cannot_undercut_policy_floor(self):
        # Record asks for 1 confirmation; policy floor is 6.
        bundle = wots_bundle(self.dir, 0x31, min_confirmations=1)
        r = reg.ClaimsRegistry(min_confirmations=6)
        claim = r.register(bundle, anchor_height=100,
                           current_height=103)   # depth 4
        self.assertEqual(claim["status"], reg.PENDING)
        r.update_depth(105)                      # depth 6
        self.assertEqual(claim["status"], reg.ACTIVE)

    def test_record_may_request_more_than_policy(self):
        bundle = wots_bundle(self.dir, 0x32,
                             min_confirmations=10)
        r = reg.ClaimsRegistry(min_confirmations=6)
        claim = r.register(bundle, anchor_height=100,
                           current_height=107)   # depth 8
        self.assertEqual(claim["status"], reg.PENDING)
        r.update_depth(109)                      # depth 10
        self.assertEqual(claim["status"], reg.ACTIVE)

    def test_observer_anchor_mismatch_rejected(self):
        bundle = wots_bundle(self.dir, 0x33)
        obs = chain.StaticChainObserver(height=110)
        obs.add_anchor("txX", b"\x00" * 32, 100, "aa" * 32)
        r = reg.ClaimsRegistry(observer=obs)
        with self.assertRaises(reg.InvalidClaimError):
            r.register(bundle, anchor_txid="txX")

    def test_observer_depth_drop_suspends(self):
        bundle = wots_bundle(self.dir, 0x34)
        obs = chain.StaticChainObserver(height=110)
        obs.add_anchor("tx1", bytes.fromhex(bundle["anchor"]),
                       100, "aa" * 32)
        r = reg.ClaimsRegistry(observer=obs)
        claim = r.register(bundle, anchor_txid="tx1")
        self.assertEqual(claim["status"], reg.ACTIVE)
        self.assertEqual(claim["anchor_block_hash"], "aa" * 32)
        obs.remove_anchor("tx1")
        r.update_depth()
        self.assertEqual(claim["status"], reg.SUSPENDED)
        self.assertEqual(claim["depth"], 0)


class TestCheckpointPrefix(unittest.TestCase):
    """P0-4: check_anchor compares the historical prefix; a
    rewritten, longer, internally-consistent journal must be
    rejected. Journal creation fails closed on fsync error."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "ring.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_rewritten_longer_journal_rejected(self):
        ring = OneTimeKeyRing(self.path, SEED)
        ring.sign(0, b"a")
        ring.sign(1, b"b")
        anchor = ring.state_anchor()
        self.assertEqual(anchor["entries"], 2)
        # Attacker rewrites history: different reservations,
        # a fully recomputed (internally consistent) chain,
        # and MORE entries than the anchor - the old
        # check_anchor waved this through.
        other = os.path.join(self.tmp.name, "fake.journal")
        fake = ReservationJournal(other)
        for idx in (0, 5, 9):
            fake.reserve(idx)
        shutil.copy(other, self.path + ".journal")
        # The state cache is rebuilt from the journal (it is
        # derived data); the journal alone must now convict
        # itself against the external anchor.
        os.unlink(self.path)
        ring2 = OneTimeKeyRing(self.path, SEED)
        with self.assertRaises(StateIntegrityError):
            ring2.check_anchor(anchor)
        with self.assertRaises(StateIntegrityError):
            OneTimeKeyRing(self.path, SEED, anchor=anchor)

    def test_longer_journal_with_same_prefix_accepted(self):
        ring = OneTimeKeyRing(self.path, SEED)
        ring.sign(0, b"a")
        ring.sign(1, b"b")
        anchor = ring.state_anchor()
        ring.sign(2, b"c")
        ring.sign(3, b"d")
        ring.check_anchor(anchor)   # must not raise
        OneTimeKeyRing(self.path, SEED, anchor=anchor)

    def test_journal_creation_fails_closed_on_fsync_error(self):
        target = os.path.join(self.tmp.name, "new.journal")
        real_fsync = os.fsync

        def broken_fsync(fd):
            raise OSError("simulated fsync failure")

        os.fsync = broken_fsync
        try:
            with self.assertRaises(StateIntegrityError):
                ReservationJournal(target)
        finally:
            os.fsync = real_fsync

    def test_checkpoint_binds_all_fields(self):
        ring = OneTimeKeyRing(self.path, SEED)
        preview = ring.preview_state_checkpoint(0)
        ring.sign(0, b"x")
        actual = ring.state_checkpoint()
        self.assertEqual(preview, actual)
        self.assertEqual(actual["journal_entry_count"], 1)
        self.assertEqual(len(bytes.fromhex(
            actual["journal_head_hash"])), 32)
        self.assertEqual(actual["xmss_leaf_index"], -1)


class TestVerifierLevels(unittest.TestCase):
    """P1-5: no unqualified VALID for a never-anchored
    bundle; each level names what it established."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bundle = wots_bundle(self.tmp.name, 0x41)

    def tearDown(self):
        self.tmp.cleanup()

    def test_cryptographic_level_names_itself(self):
        result = verify.verify_cryptographic_bundle(self.bundle)
        self.assertTrue(result.ok)
        self.assertEqual(result.level, verify.LEVEL_CRYPTOGRAPHIC)
        self.assertTrue(any("NO chain anchor" in r
                            for r in result.reasons))

    def test_anchored_level_requires_an_anchor(self):
        result = verify.verify_anchored_claim(self.bundle)
        self.assertFalse(result.ok)
        self.assertEqual(result.level, verify.LEVEL_ANCHORED)

    def test_anchored_level_with_matching_anchor(self):
        result = verify.verify_anchored_claim(
            self.bundle, anchor_hex=self.bundle["anchor"])
        self.assertTrue(result.ok, result.reasons)
        self.assertEqual(result.level, verify.LEVEL_ANCHORED)

    def test_confirmed_level_depth_enforced(self):
        obs = chain.StaticChainObserver(height=103)
        obs.add_anchor("tx1", bytes.fromhex(self.bundle["anchor"]),
                       100, "cc" * 32)
        shallow = verify.verify_confirmed_claim(
            self.bundle, obs, "tx1", min_confirmations=6)
        self.assertFalse(shallow.ok)          # depth 4 < 6
        obs.set_height(105)
        deep = verify.verify_confirmed_claim(
            self.bundle, obs, "tx1", min_confirmations=6)
        self.assertTrue(deep.ok, deep.reasons)
        self.assertEqual(deep.level, verify.LEVEL_CONFIRMED)

    def test_confirmed_level_rejects_zero_verifier_minimum(self):
        obs = chain.StaticChainObserver(height=200)
        with self.assertRaises(ValueError):
            verify.verify_confirmed_claim(
                self.bundle, obs, "tx1", min_confirmations=0)

    def test_confirmed_level_unobserved_anchor_fails(self):
        obs = chain.StaticChainObserver(height=200)
        result = verify.verify_confirmed_claim(
            self.bundle, obs, "missing-tx")
        self.assertFalse(result.ok)

    def test_cli_cryptographic_only_exit_and_label(self):
        path = os.path.join(self.tmp.name, "bundle.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.bundle, fh)
        self.assertEqual(verify.main([path]), 0)
        self.assertEqual(
            verify.main([path, self.bundle["anchor"]]), 0)
        self.assertEqual(verify.main([path, "00" * 32]), 1)


class TestNetworkScoping(unittest.TestCase):
    """P1-6: claim references are genesis-scoped; registries
    and verifiers pin their network."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def _testnet_address(self):
        _version, payload = base58check_decode(ADDR)
        return base58check_encode(0x6F, payload)

    def test_same_script_different_networks_no_collision(self):
        script = bytes.fromhex(
            wots_bundle(self.dir, 0x51)["record"]["script_pubkey"])
        ref_main = chain.claim_reference("mainnet", script)
        ref_test = chain.claim_reference("testnet", script)
        self.assertNotEqual(ref_main, ref_test)
        self.assertEqual(
            ref_main,
            hashlib.sha256(chain.genesis_hash("mainnet")
                           + script).digest())

    def test_cross_network_bundle_rejected_by_registry(self):
        bundle = wots_bundle(self.dir, 0x52, network="testnet",
                             address=self._testnet_address())
        self.assertTrue(att.verify_attestation(bundle))
        r = reg.ClaimsRegistry(network="mainnet")
        with self.assertRaises(reg.InvalidClaimError):
            r.register(bundle, anchor_height=100,
                       current_height=110)
        r_test = reg.ClaimsRegistry(network="testnet")
        claim = r_test.register(bundle, anchor_height=100,
                                current_height=110)
        self.assertEqual(claim["status"], reg.ACTIVE)

    def test_verifier_network_pin(self):
        bundle = wots_bundle(self.dir, 0x53, network="testnet",
                             address=self._testnet_address())
        self.assertFalse(att.verify_attestation(
            bundle, expected_network="mainnet"))
        result = verify.verify_cryptographic_bundle(
            bundle, expected_network="mainnet")
        self.assertFalse(result.ok)
        result = verify.verify_cryptographic_bundle(
            bundle, expected_network="testnet")
        self.assertTrue(result.ok, result.reasons)


class TestUTXOLevel(unittest.TestCase):
    """P1-7: outpoint binding, explicitly typed."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_utxo_level_bundle_verifies(self):
        bundle = wots_bundle(
            self.dir, 0x61,
            outpoint={"txid": b"\x11" * 32, "vout": 3})
        record = bundle["record"]
        self.assertEqual(record["claim_type"], att.UTXO_LEVEL)
        self.assertEqual(record["outpoint"]["vout"], 3)
        self.assertTrue(att.verify_attestation(bundle))

    def test_address_level_is_the_default(self):
        bundle = wots_bundle(self.dir, 0x62)
        self.assertEqual(bundle["record"]["claim_type"],
                         att.ADDRESS_LEVEL)
        self.assertIsNone(bundle["record"]["outpoint"])

    def test_outpoint_tampering_fails(self):
        bundle = wots_bundle(
            self.dir, 0x63,
            outpoint={"txid": b"\x11" * 32, "vout": 3})
        bad = copy.deepcopy(bundle)
        bad["record"]["outpoint"]["vout"] = 4
        self.assertFalse(att.verify_attestation(bad))
        bad2 = copy.deepcopy(bundle)
        bad2["record"]["claim_type"] = att.ADDRESS_LEVEL
        bad2["record"]["outpoint"] = None
        self.assertFalse(att.verify_attestation(bad2))


class TestRegistrySuitePinning(unittest.TestCase):
    """P1-8: the registry's accepted set is configuration;
    bundles cannot choose their suite."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_wots_bundle_into_xmss_only_registry_fails(self):
        bundle = wots_bundle(self.dir, 0x71)
        r = reg.ClaimsRegistry(
            accepted_algorithms=(att.ALG_XMSS,))
        with self.assertRaises(reg.InvalidClaimError):
            r.register(bundle, anchor_height=100,
                       current_height=110)

    def test_xmss_bundle_into_xmss_only_registry_passes(self):
        signer = xmss.XMSSSigner(
            os.path.join(self.dir, "x.json"), b"\x07" * 32,
            keypair=xmss_keypair())
        record = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_XMSS,
            pq_public_key=signer.public_key,
            succession_ref=b"\x00" * 32,
            signer_state_checkpoint=
            signer.preview_state_checkpoint(),
            min_confirmations=6, created_height=100,
            created_at=1700000000)
        bundle = att.attest_with_xmss(record, LEGACY_PRIV, signer)
        r = reg.ClaimsRegistry(
            accepted_algorithms=(att.ALG_XMSS,))
        claim = r.register(bundle, anchor_height=100,
                           current_height=110)
        self.assertEqual(claim["status"], reg.ACTIVE)


class TestStrictFormatValidation(unittest.TestCase):
    """P1-9: correctly-signed but invariant-violating
    records FAIL verification. The violations below are
    introduced BEFORE signing, so both signatures are
    genuine over the violating record - only the format
    checks can catch them."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.ring = OneTimeKeyRing(os.path.join(self.dir,
                                                "r.json"), SEED)

    def tearDown(self):
        self.tmp.cleanup()

    def _record(self, **overrides):
        record = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_WOTS,
            pq_public_key=self.ring.public_key(0),
            succession_ref=wots.public_key_hash(
                self.ring.public_key(1)),
            signer_state_checkpoint=
            self.ring.preview_state_checkpoint(0),
            min_confirmations=6, created_height=100,
            created_at=1700000000)
        record.update(overrides)
        return record

    def test_zero_min_confirmations_signed_bundle_fails(self):
        record = self._record(min_confirmations=0)
        bundle = att.attest_with_ring(record, LEGACY_PRIV,
                                      self.ring, 0)
        self.assertTrue(att.validate_record_format(record))
        self.assertFalse(att.verify_attestation(bundle))

    def test_short_salt_signed_bundle_fails(self):
        ring2 = OneTimeKeyRing(os.path.join(self.dir, "r2.json"),
                               SEED)
        record = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_WOTS,
            pq_public_key=ring2.public_key(0),
            succession_ref=wots.public_key_hash(
                ring2.public_key(1)),
            signer_state_checkpoint=
            ring2.preview_state_checkpoint(0),
            min_confirmations=6, created_height=100,
            created_at=1700000000, salt=b"\x01" * 32)
        record["salt"] = (b"\x01" * 16).hex()   # 16 bytes
        bundle = att.attest_with_ring(record, LEGACY_PRIV,
                                      ring2, 0)
        self.assertFalse(att.verify_attestation(bundle))

    def test_short_claim_id_signed_bundle_fails(self):
        record = self._record(claim_id=(b"\x0a" * 8).hex())
        bundle = att.attest_with_ring(record, LEGACY_PRIV,
                                      self.ring, 0)
        self.assertFalse(att.verify_attestation(bundle))

    def test_oversized_height_and_time_fail_format(self):
        record = self._record(created_height=10 ** 12)
        self.assertTrue(any("created_height" in r for r in
                            att.validate_record_format(record)))
        record = self._record(created_at=10 ** 12)
        self.assertTrue(any("created_at" in r for r in
                            att.validate_record_format(record)))


class TestXMSSWireFormat(unittest.TestCase):
    """P1-10: deterministic seed injection, parameter-set
    pinning in the wire format, malformed-signature and
    auth-path-position mutation tests."""

    def test_deterministic_from_injected_seed(self):
        kp = xmss_keypair()
        again = xmss.XMSSKeyPair(b"\x07" * 32)
        self.assertEqual(again.root, kp.root)
        self.assertEqual(again.public_key, kp.public_key)
        sig_a = kp.sign_at_index(b"msg", 7)
        sig_b = again.sign_at_index(b"msg", 7)
        self.assertEqual(sig_a, sig_b)   # fully deterministic
        other = xmss.XMSSKeyPair(b"\x08" * 32)
        self.assertNotEqual(other.root, kp.root)

    def test_parameter_set_header_pinned(self):
        kp = xmss_keypair()
        sig = kp.sign_at_index(b"msg", 7)
        self.assertEqual(sig[0], len(xmss.PARAMETER_SET_ID))
        self.assertEqual(sig[1:17],
                         xmss.PARAMETER_SET_ID.encode("ascii"))
        self.assertTrue(xmss.verify(b"msg", sig, kp.public_key))

    def test_wrong_parameter_set_header_rejected(self):
        kp = xmss_keypair()
        sig = bytearray(kp.sign_at_index(b"msg", 7))
        sig[1:17] = b"XMSS-SHA2_10_512"   # same length, other set
        self.assertFalse(xmss.verify(b"msg", bytes(sig),
                                     kp.public_key))

    def test_missing_header_rejected(self):
        kp = xmss_keypair()
        sig = kp.sign_at_index(b"msg", 7)
        body_only = sig[17:]
        self.assertFalse(xmss.verify(b"msg", body_only,
                                     kp.public_key))
        self.assertEqual(xmss.signature_leaf_index(body_only),
                         -1)

    def test_truncated_signature_rejected(self):
        kp = xmss_keypair()
        sig = kp.sign_at_index(b"msg", 7)
        self.assertFalse(xmss.verify(b"msg", sig[:-1],
                                     kp.public_key))
        self.assertFalse(xmss.verify(b"msg", sig[:100],
                                     kp.public_key))

    def test_auth_path_position_mutation_rejected(self):
        kp = xmss_keypair()
        sig = kp.sign_at_index(b"msg", 3)
        header, body = sig[:17], bytearray(sig[17:])
        path_off = 4 + 32 + 67 * 32
        node0 = bytes(body[path_off:path_off + 32])
        node1 = bytes(body[path_off + 32:path_off + 64])
        self.assertNotEqual(node0, node1)
        body[path_off:path_off + 32] = node1     # swap positions
        body[path_off + 32:path_off + 64] = node0
        self.assertFalse(xmss.verify(
            b"msg", header + bytes(body), kp.public_key))

    def test_leaf_index_mutation_rejected(self):
        kp = xmss_keypair()
        sig = bytearray(kp.sign_at_index(b"msg", 3))
        sig[17:21] = (4).to_bytes(4, "big")
        self.assertFalse(xmss.verify(b"msg", bytes(sig),
                                     kp.public_key))


if __name__ == "__main__":
    unittest.main()
