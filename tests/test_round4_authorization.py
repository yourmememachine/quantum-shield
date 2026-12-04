"""Authorization-integrity regressions.

Three failure shapes, each pinned by tests:

* Evidence objects used to be forgeable by any caller
  (an inherited construction classmethod on every evidence
  class), and policy trusted the object. Now construction
  happens only inside shield.evidence's issuer functions,
  which re-verify the primary artefacts, and policy
  re-checks content hashes and binding fields against its
  own primary sources (the activation table is the
  authority on PQ-SPENDABLE, not the object).
* Succession proofs used to verify only hash links - no
  rotation signatures, no genesis binding, no anchoring -
  and PQREADY compared only the next-key hash. Now every
  rotation is signed, the genesis link is bound to the
  original attestation, every link is anchored, and the
  full claim identity is compared.
* An XMSS signer-state checkpoint used to be checked only
  as journal fields. Now it is verified as a unit against
  the signer: journal prefix, XMSS root, and leaf index
  consistent with the reservation history.
"""
import copy
import os
import tempfile
import unittest

from shield import attestation as att
from shield import chain
from shield import commitment
from shield import encoding
from shield import evidence as ev
from shield import registry as reg
from shield import secp256k1
from shield import succession as sx
from shield import verify
from shield import wots
from shield import xmss
from shield.policy import (MigrationTracker, TransitionError,
                           capability_status)
from shield.stateful import OneTimeKeyRing, StateIntegrityError

LEGACY_PRIV = 1
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
BLOCK = "ab" * 32

_KP_CACHE = {}


def shared_keypair(seed):
    if seed not in _KP_CACHE:
        _KP_CACHE[seed] = xmss.XMSSKeyPair(seed)
    return _KP_CACHE[seed]


def _forge(cls, fields, content_hash="00" * 32):
    """A hand-constructed object: __init__ bypassed, fields
    stuffed. This is what ordinary application code can do
    to a class with an inherited construction path."""
    obj = object.__new__(cls)
    object.__setattr__(obj, "_sealed", False)
    for name, value in fields.items():
        object.__setattr__(obj, name, value)
    object.__setattr__(obj, "content_hash", content_hash)
    object.__setattr__(obj, "_sealed", True)
    return obj


def _wots_bundle(tmp, seed_byte, ring_index=0, succession_ref=None,
                 outpoint=None, address=ADDR, legacy=LEGACY_PRIV,
                 min_confirmations=6):
    ring = OneTimeKeyRing(os.path.join(tmp, "r-%02x.json" % seed_byte),
                          bytes([seed_byte]) * 32)
    if succession_ref is None:
        succession_ref = wots.public_key_hash(
            ring.public_key(ring_index + 1))
    record = att.create_record(
        network="mainnet", address=address,
        pq_algorithm=att.ALG_WOTS,
        pq_public_key=ring.public_key(ring_index),
        succession_ref=succession_ref,
        signer_state_checkpoint=ring.preview_state_checkpoint(
            ring_index),
        min_confirmations=min_confirmations, created_height=100,
        created_at=1700000000, outpoint=outpoint)
    bundle = att.attest_with_ring(record, legacy, ring, ring_index)
    return ring, bundle


# ---- P0-1: evidence forgery ----

class TestEvidenceForgery(unittest.TestCase):
    CLASSES = (ev.VerifiedAttestation, ev.ConfirmedRegistryClaim,
               ev.VerifiedSuccessionProof,
               ev.ConsensusCapabilityProof,
               ev.ConfirmedMigrationTransaction)

    def test_no_mint_classmethod_remains(self):
        for cls in self.CLASSES:
            self.assertFalse(
                hasattr(cls, "_mint"),
                "%s still exposes _mint" % cls.__name__)
            with self.assertRaises(AttributeError):
                cls._mint()

    def test_genuine_evidence_carries_valid_content_hash(self):
        obs = chain.StaticChainObserver(
            height=110, network="mainnet",
            anchors={"tx": {"anchor": "11" * 32, "height": 100,
                            "block_hash": BLOCK}})
        proof = obs.confirm_migration("tx", 6)
        self.assertIsNotNone(proof)
        self.assertTrue(ev.content_hash_valid(proof))

    def test_forged_mainnet_capability_proof_not_spendable(self):
        forged = _forge(ev.ConsensusCapabilityProof, {
            "network": "mainnet", "output_type": "P2QRH",
            "activation_height": 900000})
        status = capability_status(forged)
        self.assertFalse(status["pq_spendable"])
        self.assertEqual(status["capability"], "PQ-COMMITTED")

    def test_capability_forgery_with_recomputed_hash_still_fails(self):
        """Even a forgery whose content hash is recomputed
        correctly establishes nothing: the activation table,
        not the object, is the authority, and it has no
        mainnet entry."""
        fields = {"network": "mainnet", "output_type": "P2QRH",
                  "activation_height": 900000}
        good_hash = ev._compute_content_hash(
            "ConsensusCapabilityProof",
            ev.ConsensusCapabilityProof._fields, fields)
        forged = _forge(ev.ConsensusCapabilityProof, fields,
                        content_hash=good_hash)
        self.assertTrue(ev.content_hash_valid(forged))
        status = capability_status(forged)
        self.assertFalse(status["pq_spendable"])
        self.assertEqual(status["capability"], "PQ-COMMITTED")

    def test_forged_evidence_rejected_by_tracker(self):
        try:
            from test_policy_states import _EvidenceWorld
        except ImportError:
            from tests.test_policy_states import _EvidenceWorld
        tmp = tempfile.mkdtemp()
        world = _EvidenceWorld(tmp)
        tracker = MigrationTracker(world.reference)
        tracker.assess({"class": "P2PKH", "rating": "LOW"})
        forged_att = _forge(ev.VerifiedAttestation, {
            "claim_reference": world.reference,
            "anchor": world.attestation_evidence.anchor,
            "network": "mainnet", "pq_algorithm": "XMSS",
            "pq_key_hash": world.record["pq_key_hash"],
            "address": ADDR,
            "script_pubkey": world.record["script_pubkey"],
            "succession_ref": world.record["succession_ref"],
            "claim_type": "ADDRESS_LEVEL"})
        with self.assertRaises(TransitionError):
            tracker.attest(forged_att)
        self.assertEqual(tracker.state, "ASSESSED")
        tracker.attest(world.attestation_evidence)
        forged_claim = _forge(ev.ConfirmedRegistryClaim, {
            "claim_reference": world.reference,
            "anchor": world.attestation_evidence.anchor,
            "network": "mainnet", "pq_algorithm": "XMSS",
            "depth": 10, "required_depth": 6,
            "anchor_txid": None, "anchor_block_hash": None})
        with self.assertRaises(TransitionError):
            tracker.pq_ready(forged_claim,
                             world.succession_evidence)
        forged_succession = _forge(ev.VerifiedSuccessionProof, {
            "network_genesis_hash": chain.genesis_hash(
                "mainnet").hex(),
            "claim_reference": world.reference,
            "original_attestation_anchor":
                world.attestation_evidence.anchor,
            "head_link_hash": "22" * 32,
            "current_pq_key_hash": world.record["pq_key_hash"],
            "next_pq_hash": world.record["succession_ref"],
            "address": ADDR,
            "script_pubkey": world.record["script_pubkey"]})
        with self.assertRaises(TransitionError):
            tracker.pq_ready(world.claim_evidence,
                             forged_succession)
        self.assertEqual(tracker.state, "ATTESTED")
        # The genuine pair still works.
        tracker.pq_ready(world.claim_evidence,
                         world.succession_evidence)
        self.assertEqual(tracker.state, "PQREADY")
        # And begin_migration rejects the recomputed-hash
        # capability forgery even from PQREADY.
        fields = {"network": "mainnet", "output_type": "P2QRH",
                  "activation_height": 900000}
        good_hash = ev._compute_content_hash(
            "ConsensusCapabilityProof",
            ev.ConsensusCapabilityProof._fields, fields)
        forged_cap = _forge(ev.ConsensusCapabilityProof, fields,
                            content_hash=good_hash)
        with self.assertRaises(TransitionError):
            tracker.begin_migration(forged_cap)
        self.assertEqual(tracker.state, "PQREADY")


# ---- P0-2: succession authentication ----

class _SuccessionWorld:
    """An XMSS attestation plus a two-link succession chain:
    genesis link signed by the attestation's XMSS signer,
    second link signed by the pre-committed WOTS+ successor
    key, both links anchored in a static observer."""

    def __init__(self, tmp):
        self.ring = OneTimeKeyRing(os.path.join(tmp, "ring.json"),
                                   b"\x31" * 32)
        self.signer = xmss.XMSSSigner(
            os.path.join(tmp, "xmss.json"), b"\x07" * 32,
            keypair=shared_keypair(b"\x07" * 32))
        self.succession_ref = wots.public_key_hash(
            self.ring.public_key(5))
        self.record = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_XMSS,
            pq_public_key=self.signer.public_key,
            succession_ref=self.succession_ref,
            signer_state_checkpoint=self.signer
            .preview_state_checkpoint(),
            min_confirmations=6, created_height=100,
            created_at=1700000000)
        self.bundle = att.attest_with_xmss(
            self.record, LEGACY_PRIV, self.signer)
        cur = bytes.fromhex(self.record["pq_key_hash"])
        self.link1 = sx.build_link(
            cur, self.succession_ref, ADDR, 1700000000,
            b"\x05" * 16)
        self.link2 = sx.build_link(
            self.succession_ref,
            wots.public_key_hash(self.ring.public_key(6)),
            ADDR, 1700001000, b"\x06" * 16,
            prev_link_hash=sx.link_hash(self.link1))
        self.rot1 = {
            "signature": self.signer.sign(sx.link_hash(self.link1)),
            "public_key": self.signer.public_key,
            "pub_seed": self.signer.keypair.pub_seed}
        sig2, pk2, ps2 = self.ring.sign(5, sx.link_hash(self.link2))
        self.rot2 = {"signature": sig2, "public_key": pk2,
                     "pub_seed": ps2}
        self.observer = chain.StaticChainObserver(
            height=110, network="mainnet", anchors={
                "tx1": {"anchor": sx.link_hash(self.link1).hex(),
                        "height": 100, "block_hash": BLOCK},
                "tx2": {"anchor": sx.link_hash(self.link2).hex(),
                        "height": 101, "block_hash": BLOCK}})

    def prove(self, payloads=None, rotations=None, bundle=None,
              observer=None, txids=None, network=None):
        return sx.verify_succession_proof(
            payloads if payloads is not None
            else [self.link1, self.link2],
            rotations if rotations is not None
            else [self.rot1, self.rot2],
            bundle if bundle is not None else self.bundle,
            observer if observer is not None else self.observer,
            txids if txids is not None else ["tx1", "tx2"],
            network=network)


class TestSuccessionAuthentication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.world = _SuccessionWorld(cls.tmp)

    def test_valid_chain_passes_with_full_identity(self):
        proof = self.world.prove()
        self.assertIsNotNone(proof)
        self.assertTrue(ev.content_hash_valid(proof))
        self.assertEqual(proof.claim_reference,
                         att.claim_reference(self.world.record)
                         .hex())
        self.assertEqual(proof.original_attestation_anchor,
                         self.world.bundle["anchor"])
        self.assertEqual(proof.network_genesis_hash,
                         chain.genesis_hash("mainnet").hex())
        self.assertEqual(proof.current_pq_key_hash,
                         sx.parse_link(self.world.link2)
                         ["current_pq_hash"].hex())
        self.assertEqual(proof.next_pq_hash,
                         sx.parse_link(self.world.link2)
                         ["next_pq_hash"].hex())
        self.assertEqual(proof.address, ADDR)
        self.assertEqual(proof.script_pubkey,
                         self.world.record["script_pubkey"])
        self.assertEqual(proof.head_link_hash,
                         sx.link_hash(self.world.link2).hex())

    def test_fabricated_genesis_link_fails(self):
        w = self.world
        fake1 = sx.build_link(
            wots.public_key_hash(w.ring.public_key(9)),
            w.succession_ref, ADDR, 1700000000, b"\x05" * 16)
        fake2 = sx.build_link(
            w.succession_ref,
            wots.public_key_hash(w.ring.public_key(6)),
            ADDR, 1700001000, b"\x06" * 16,
            prev_link_hash=sx.link_hash(fake1))
        sig, pk, ps = w.ring.sign(9, sx.link_hash(fake1))
        rot_fake = {"signature": sig, "public_key": pk,
                    "pub_seed": ps}
        obs = chain.StaticChainObserver(
            height=110, network="mainnet", anchors={
                "tx1": {"anchor": sx.link_hash(fake1).hex(),
                        "height": 100, "block_hash": BLOCK},
                "tx2": {"anchor": sx.link_hash(fake2).hex(),
                        "height": 101, "block_hash": BLOCK}})
        self.assertIsNone(w.prove(payloads=[fake1, fake2],
                                  rotations=[rot_fake, w.rot2],
                                  observer=obs))

    def test_invalid_rotation_signature_fails(self):
        w = self.world
        sig, pk, ps = w.ring.sign(6, sx.link_hash(w.link2))
        bad_rot = {"signature": sig, "public_key": pk,
                   "pub_seed": ps}
        self.assertIsNone(w.prove(rotations=[w.rot1, bad_rot]))
        corrupted = dict(w.rot2)
        corrupted["signature"] = bytes(
            [w.rot2["signature"][0] ^ 1]) + w.rot2["signature"][1:]
        self.assertIsNone(w.prove(rotations=[w.rot1, corrupted]))

    def test_wrong_address_chain_fails(self):
        w = self.world
        other = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
        cur = bytes.fromhex(w.record["pq_key_hash"])
        # A fully self-consistent chain - valid hash links,
        # valid rotation signatures, anchored - but built for
        # a DIFFERENT address than the attestation's.
        ring2 = OneTimeKeyRing(os.path.join(self.tmp, "r2.json"),
                               b"\x32" * 32)
        link1b = sx.build_link(cur, wots.public_key_hash(
            ring2.public_key(5)), other, 1700000000, b"\x05" * 16)
        link2b = sx.build_link(
            wots.public_key_hash(ring2.public_key(5)),
            wots.public_key_hash(ring2.public_key(6)), other,
            1700001000, b"\x06" * 16,
            prev_link_hash=sx.link_hash(link1b))
        rot1b = {"signature": w.signer.sign(sx.link_hash(link1b)),
                 "public_key": w.signer.public_key,
                 "pub_seed": w.signer.keypair.pub_seed}
        sigb, pkb, psb = ring2.sign(5, sx.link_hash(link2b))
        rot2b = {"signature": sigb, "public_key": pkb,
                 "pub_seed": psb}
        obs = chain.StaticChainObserver(
            height=110, network="mainnet", anchors={
                "tx1": {"anchor": sx.link_hash(link1b).hex(),
                        "height": 100, "block_hash": BLOCK},
                "tx2": {"anchor": sx.link_hash(link2b).hex(),
                        "height": 101, "block_hash": BLOCK}})
        self.assertIsNone(w.prove(payloads=[link1b, link2b],
                                  rotations=[rot1b, rot2b],
                                  observer=obs))

    def test_unanchored_link_fails(self):
        w = self.world
        obs = chain.StaticChainObserver(
            height=110, network="mainnet", anchors={
                "tx1": {"anchor": sx.link_hash(w.link1).hex(),
                        "height": 100, "block_hash": BLOCK}})
        self.assertIsNone(w.prove(observer=obs))
        wrong = chain.StaticChainObserver(
            height=110, network="mainnet", anchors={
                "tx1": {"anchor": "ff" * 32, "height": 100,
                        "block_hash": BLOCK},
                "tx2": {"anchor": sx.link_hash(w.link2).hex(),
                        "height": 101, "block_hash": BLOCK}})
        self.assertIsNone(w.prove(observer=wrong))

    def test_wrong_network_anchor_fails(self):
        w = self.world
        obs = chain.StaticChainObserver(
            height=110, network="testnet", anchors={
                "tx1": {"anchor": sx.link_hash(w.link1).hex(),
                        "height": 100, "block_hash": BLOCK},
                "tx2": {"anchor": sx.link_hash(w.link2).hex(),
                        "height": 101, "block_hash": BLOCK}})
        self.assertIsNone(w.prove(observer=obs))
        self.assertIsNone(w.prove(network="testnet"))

    def test_chain_from_different_attestation_fails(self):
        w = self.world
        record2 = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_XMSS,
            pq_public_key=w.signer.public_key,
            succession_ref=wots.public_key_hash(
                w.ring.public_key(7)),
            signer_state_checkpoint=w.signer
            .preview_state_checkpoint(),
            min_confirmations=6, created_height=100,
            created_at=1700000000)
        bundle2 = att.attest_with_xmss(record2, LEGACY_PRIV,
                                       w.signer)
        self.assertIsNone(w.prove(bundle=bundle2))

    def test_pq_ready_wrong_claim_reference_fails(self):
        """The exact earlier defect: a genuine proof whose
        head next-key hash EQUALS the tracker's attested
        succession reference - the only field the old
        pq_ready compared - but which was issued for a
        DIFFERENT claim (different script, different claim
        reference, different anchor). Full-identity
        comparison rejects it."""
        w = self.world
        # Claim B: a different legacy key and address (hence
        # a different script and claim reference), the SAME
        # XMSS credential, and the SAME succession_ref.
        priv2 = 2
        addr2 = encoding.base58check_encode(
            0, secp256k1.pubkey_to_hash160(
                secp256k1.privkey_to_pubkey(priv2)))
        record_b = att.create_record(
            network="mainnet", address=addr2,
            pq_algorithm=att.ALG_XMSS,
            pq_public_key=w.signer.public_key,
            succession_ref=w.succession_ref,
            signer_state_checkpoint=w.signer
            .preview_state_checkpoint(),
            min_confirmations=6, created_height=100,
            created_at=1700000200)
        bundle_b = att.attest_with_xmss(record_b, priv2,
                                        w.signer)
        ref_b = att.claim_reference(record_b).hex()
        self.assertNotEqual(ref_b,
                            att.claim_reference(w.record).hex())
        registry_b = reg.ClaimsRegistry()
        registry_b.register(bundle_b, anchor_height=100,
                            current_height=110)
        claim_b = registry_b.evidence_for(ref_b)
        att_b = att.verify_attestation_evidence(bundle_b)
        # The proof issued for claim A: its next_pq_hash is
        # exactly claim B's succession_ref.
        proof_a = w.prove(payloads=[w.link1],
                          rotations=[w.rot1], txids=["tx1"])
        self.assertIsNotNone(proof_a)
        self.assertEqual(proof_a.next_pq_hash,
                         record_b["succession_ref"])
        self.assertNotEqual(proof_a.claim_reference, ref_b)
        tracker = MigrationTracker(ref_b)
        tracker.assess({"class": "P2PKH", "rating": "LOW"})
        tracker.attest(att_b)
        with self.assertRaises(TransitionError):
            tracker.pq_ready(claim_b, proof_a)
        self.assertEqual(tracker.state, "ATTESTED")


# ---- P0-3: XMSS checkpoint as a unit ----

class TestXMSSCheckpointUnit(unittest.TestCase):
    SEED_A = b"\x07" * 32
    SEED_B = b"\x0b" * 32

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "xmss.json")
        self.kp_a = shared_keypair(self.SEED_A)
        self.kp_b = shared_keypair(self.SEED_B)

    def tearDown(self):
        self.tmp.cleanup()

    def _anchored_signer(self):
        signer = xmss.XMSSSigner(self.path, self.SEED_A,
                                 keypair=self.kp_a)
        signer.sign(b"one")
        checkpoint = signer.state_checkpoint()
        signer.note_anchored_checkpoint(checkpoint)
        return signer, checkpoint

    def test_verify_signer_checkpoint_accepts_genuine(self):
        signer, checkpoint = self._anchored_signer()
        xmss.verify_signer_checkpoint(checkpoint, signer)

    def test_reopen_with_checkpoint_passes(self):
        _signer, checkpoint = self._anchored_signer()
        signer2 = xmss.XMSSSigner(self.path, self.SEED_A,
                                  keypair=self.kp_a,
                                  checkpoint=checkpoint)
        sig = signer2.sign(b"two")
        self.assertEqual(xmss.signature_leaf_index(sig), 1)

    def test_reopen_without_checkpoint_fails_closed(self):
        self._anchored_signer()
        with self.assertRaises(StateIntegrityError):
            xmss.XMSSSigner(self.path, self.SEED_A,
                            keypair=self.kp_a)

    def test_reopen_with_different_identity_fails(self):
        _signer, checkpoint = self._anchored_signer()
        with self.assertRaises(StateIntegrityError):
            xmss.XMSSSigner(self.path, self.SEED_B,
                            keypair=self.kp_b,
                            checkpoint=checkpoint)

    def test_same_head_count_different_root_fails(self):
        signer, checkpoint = self._anchored_signer()
        bad = dict(checkpoint)
        bad["xmss_public_root"] = self.kp_b.root.hex()
        with self.assertRaises(StateIntegrityError):
            xmss.verify_signer_checkpoint(bad, signer)
        bad2 = dict(checkpoint)
        bad2["xmss_leaf_index"] = checkpoint["xmss_leaf_index"] + 3
        with self.assertRaises(StateIntegrityError):
            xmss.verify_signer_checkpoint(bad2, signer)
        bad3 = dict(checkpoint)
        bad3["state_anchor_digest"] = "00" * 32
        with self.assertRaises(StateIntegrityError):
            xmss.verify_signer_checkpoint(bad3, signer)

    def test_checkpoint_against_fresh_journal_fails(self):
        _signer, checkpoint = self._anchored_signer()
        fresh = xmss.XMSSSigner(
            os.path.join(self.tmp.name, "fresh.json"),
            self.SEED_A, keypair=self.kp_a)
        with self.assertRaises(StateIntegrityError):
            xmss.verify_signer_checkpoint(checkpoint, fresh)


# ---- P1-1: UTXO verification levels ----

class TestUTXOLevels(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outpoint = {"txid": b"\x11" * 32, "vout": 3}
        _ring, self.bundle = _wots_bundle(
            self.tmp.name, 0x41, outpoint=self.outpoint)

    def tearDown(self):
        self.tmp.cleanup()

    def _observer(self, spent=None):
        obs = chain.StaticChainObserver(height=110,
                                        network="mainnet")
        if spent is not None:
            obs.add_outpoint(
                self.outpoint["txid"].hex(), 3,
                spent=spent, height=100, block_hash=BLOCK,
                script_pubkey=self.bundle["record"]
                ["script_pubkey"])
        return obs

    def test_signed_claim_alone_is_not_existence(self):
        result = verify.verify_utxo_claim(self.bundle)
        self.assertTrue(result.ok)
        self.assertEqual(result.level, verify.UTXO_CLAIM_SIGNED)
        result = verify.verify_utxo_claim(
            self.bundle, require=verify.UTXO_EXISTENCE_CONFIRMED)
        self.assertFalse(result.ok)
        self.assertEqual(result.level, verify.UTXO_CLAIM_SIGNED)

    def test_existence_and_unspent_levels(self):
        result = verify.verify_utxo_claim(
            self.bundle, observer=self._observer(spent=False),
            require=verify.UTXO_UNSPENT_CONFIRMED)
        self.assertTrue(result.ok)
        self.assertEqual(result.level,
                         verify.UTXO_UNSPENT_CONFIRMED)
        result = verify.verify_utxo_claim(
            self.bundle, observer=self._observer(spent=True),
            require=verify.UTXO_UNSPENT_CONFIRMED)
        self.assertFalse(result.ok)
        self.assertEqual(result.level,
                         verify.UTXO_EXISTENCE_CONFIRMED)
        result = verify.verify_utxo_claim(
            self.bundle, observer=self._observer(spent=None),
            require=verify.UTXO_EXISTENCE_CONFIRMED)
        self.assertFalse(result.ok)
        self.assertEqual(result.level, verify.UTXO_CLAIM_SIGNED)

    def test_address_level_bundle_has_no_utxo_levels(self):
        _ring, bundle = _wots_bundle(self.tmp.name, 0x42)
        result = verify.verify_utxo_claim(
            bundle, observer=self._observer(spent=False))
        self.assertFalse(result.ok)


# ---- P1-2: migration transaction binding ----

class TestMigrationBinding(unittest.TestCase):
    DEST_SCRIPT = "0014" + "22" * 20
    BINDING = {"source_outpoint": "%s:1" % ("33" * 32),
               "destination_script_pubkey": DEST_SCRIPT,
               "destination_output_index": 0}

    def _observer(self):
        obs = chain.StaticChainObserver(
            height=110, network="mainnet", anchors={
                "mtx": {"anchor": "44" * 32, "height": 100,
                        "block_hash": BLOCK, **self.BINDING}})
        return obs

    def test_evidence_carries_observed_binding(self):
        proof = self._observer().confirm_migration("mtx", 6)
        self.assertIsNotNone(proof)
        self.assertEqual(proof.source_outpoint,
                         self.BINDING["source_outpoint"])
        self.assertEqual(proof.destination_script_pubkey,
                         self.DEST_SCRIPT)
        self.assertEqual(proof.destination_output_index, 0)
        self.assertEqual(proof.network_genesis_hash,
                         chain.genesis_hash("mainnet").hex())
        self.assertTrue(ev.content_hash_valid(proof))

    def test_expected_binding_mismatch_rejected(self):
        obs = self._observer()
        proof = obs.confirm_migration(
            "mtx", 6, expected=dict(self.BINDING))
        self.assertIsNotNone(proof)
        bad = dict(self.BINDING)
        bad["destination_output_index"] = 1
        self.assertIsNone(obs.confirm_migration("mtx", 6,
                                                expected=bad))
        bad2 = dict(self.BINDING)
        bad2["source_outpoint"] = "%s:0" % ("33" * 32)
        self.assertIsNone(obs.confirm_migration("mtx", 6,
                                                 expected=bad2))


# ---- P1-3: Core-backed observer ----

class _FakeTransport:
    """Recorded Core responses, mutable so tests can move
    the chain (new tip, reorg) between calls."""

    def __init__(self, network="mainnet", height=110):
        self.height = height
        self.genesis = chain.GENESIS_HASHES[network]
        self.txs = {}
        self.unspent = {}

    def add_tx(self, txid, anchor_hash, height, block_hash,
               src_txid="33" * 32, src_vout=1,
               dest_script="0014" + "22" * 20):
        script = commitment.op_return_script(anchor_hash)
        self.txs[txid] = {
            "blockhash": block_hash,
            "confirmations": self.height - height + 1,
            "vin": [{"txid": src_txid, "vout": src_vout}],
            "vout": [
                {"scriptPubKey": {"hex": dest_script}},
                {"scriptPubKey": {"hex": script.hex()}}]}

    def __call__(self, method, params):
        if method == "getblockhash":
            return self.genesis
        if method == "getblockcount":
            return self.height
        if method == "getindexinfo":
            return {"txindex": {"synced": True,
                                "best_block_height": self.height}}
        if method == "getrawtransaction":
            return self.txs.get(params[0])
        if method == "gettxout":
            key = (params[0], params[1])
            return {"confirmations": 5} if self.unspent.get(key) \
                else None
        raise ValueError("unknown method %s" % method)


class TestCoreObserver(unittest.TestCase):
    ANCHOR = bytes.fromhex("55" * 32)

    def setUp(self):
        self.transport = _FakeTransport()
        self.transport.add_tx("mtx", self.ANCHOR, 100, BLOCK)
        self.observer = chain.CoreObserver(self.transport,
                                           network="mainnet")

    def test_genesis_mismatch_rejected(self):
        bad = _FakeTransport(network="testnet")
        with self.assertRaises(ValueError):
            chain.CoreObserver(bad, network="mainnet")

    def test_anchor_extraction_and_depth(self):
        obs = self.observer.anchor_observation("mtx")
        self.assertIsNotNone(obs)
        self.assertEqual(obs.anchor, self.ANCHOR)
        self.assertEqual(obs.block_height, 100)
        self.assertEqual(obs.source_outpoint, "%s:1" % ("33" * 32))
        self.assertEqual(obs.destination_output_index, 0)
        self.assertEqual(self.observer.current_height(), 110)

    def test_unincluded_and_unknown_tx(self):
        self.assertIsNone(self.observer.anchor_observation("nope"))
        self.transport.txs["mtx"] = {"vin": [], "vout": []}
        self.assertIsNone(self.observer.anchor_observation("mtx"))

    def test_reorg_moves_and_removes_observation(self):
        new_block = "cd" * 32
        self.transport.add_tx("mtx", self.ANCHOR, 105, new_block)
        obs = self.observer.anchor_observation("mtx")
        self.assertEqual(obs.block_height, 105)
        self.assertEqual(obs.block_hash, new_block)
        self.transport.txs["mtx"]["blockhash"] = new_block
        del self.transport.txs["mtx"]["blockhash"]
        self.assertIsNone(self.observer.anchor_observation("mtx"))

    def test_outpoint_existence_and_spent(self):
        self.transport.unspent[("mtx", 0)] = True
        fact = self.observer.outpoint_observation("mtx", 0)
        self.assertTrue(fact["exists"])
        self.assertFalse(fact["spent"])
        fact = self.observer.outpoint_observation("mtx", 1)
        self.assertTrue(fact["spent"])
        self.assertIsNone(
            self.observer.outpoint_observation("nope", 0))

    def test_confirm_migration_through_core(self):
        proof = self.observer.confirm_migration(
            "mtx", 6,
            expected={"source_outpoint": "%s:1" % ("33" * 32),
                      "destination_output_index": 0})
        self.assertIsNotNone(proof)
        self.assertEqual(proof.depth, 11)
        self.assertEqual(proof.destination_script_pubkey,
                         "0014" + "22" * 20)
        self.assertIsNone(self.observer.confirm_migration(
            "mtx", 6, expected={"destination_output_index": 1}))


# ---- P1-4: deterministic registry rebuild ----

class TestRegistryRebuild(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def _scenario(self):
        ring2 = OneTimeKeyRing(os.path.join(self.dir, "s2.json"),
                               b"\x52" * 32)
        _r1, bundle1 = _wots_bundle(
            self.dir, 0x51,
            succession_ref=wots.public_key_hash(
                ring2.public_key(0)))
        record2 = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_WOTS,
            pq_public_key=ring2.public_key(0),
            succession_ref=wots.public_key_hash(
                ring2.public_key(1)),
            signer_state_checkpoint=ring2
            .preview_state_checkpoint(0),
            min_confirmations=6, created_height=101,
            created_at=1700000100)
        bundle2 = att.attest_with_ring(record2, LEGACY_PRIV,
                                       ring2, 0)
        _r3, bundle3 = _wots_bundle(self.dir, 0x53)
        registry = reg.ClaimsRegistry(min_confirmations=6)
        registry.register(bundle1, anchor_height=100,
                          current_height=110)
        registry.register(bundle2, anchor_height=101,
                          current_height=110)
        registry.register(bundle3, anchor_height=102,
                          current_height=110)
        registry.update_depth(120)      # successor promotes
        registry.update_depth(103)      # reorg: depths fall
        return registry

    def test_rebuild_reproduces_state_digest(self):
        registry = self._scenario()
        digest = registry.state_digest()
        exported = registry.export_state()
        rebuilt = reg.ClaimsRegistry.rebuild(exported)
        self.assertEqual(rebuilt.state_digest(), digest)
        ref = att.claim_reference(
            registry.all_claims()[0]["bundle"]["record"]).hex()
        self.assertEqual(
            rebuilt.standing_claim(ref)["anchor"],
            registry.standing_claim(ref)["anchor"])
        statuses = sorted(c["status"]
                          for c in rebuilt.all_claims())
        self.assertEqual(statuses,
                         sorted(c["status"]
                                for c in registry.all_claims()))

    def test_observer_backed_rebuild(self):
        _ring, bundle = _wots_bundle(self.dir, 0x54)
        anchor = bytes.fromhex(bundle["anchor"])
        observer = chain.StaticChainObserver(
            height=110, network="mainnet", anchors={
                "atx": {"anchor": anchor.hex(), "height": 100,
                        "block_hash": BLOCK}})
        registry = reg.ClaimsRegistry(min_confirmations=6,
                                      observer=observer)
        registry.register(bundle, anchor_txid="atx")
        digest = registry.state_digest()
        rebuilt = reg.ClaimsRegistry.rebuild(
            registry.export_state())
        self.assertEqual(rebuilt.state_digest(), digest)


if __name__ == "__main__":
    unittest.main()
