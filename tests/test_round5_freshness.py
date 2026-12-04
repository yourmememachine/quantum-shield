"""Freshness and binding closure.

Four failure shapes, each pinned by tests:

* Evidence was verified at issuance and then trusted
  forever. A reorg between issuance and a migration
  decision left the decision standing on facts that no
  longer held. Now a tracker configured with the registry
  and a chain observer re-validates at decision time:
  the claim must still stand ACTIVE at depth, and every
  anchor must still be present in the active chain at its
  required depth, or the transition is refused and the
  state does not move.
* A UTXO claim could reach existence-confirmed for an
  outpoint whose actual output script was something else
  entirely - the observation never reported the script.
  Now the observed script must equal the attested script
  byte-for-byte before any level above SIGNED is granted.
* Succession anchors needed only to be present in a
  block, at any depth. Now issuance enforces a positive
  depth floor - the max of the verifier's own minimum and
  the claim record's requested depth - records the floor
  and the observed depths in the proof, and decision-time
  re-validation re-checks them.
* The registry's exported event history was ordinary
  mutable data: an edited export replayed a different
  history undetected. Now the log is hash-chained and
  rebuild verifies the chain before replaying.
"""
import copy
import os
import tempfile
import unittest

from shield import attestation as att
from shield import chain
from shield import commitment
from shield import registry as reg
from shield import succession as sx
from shield import verify
from shield import wots
from shield import xmss
from shield.policy import (MigrationTracker, TransitionError,
                           ATTESTED, PQREADY)
from shield.stateful import OneTimeKeyRing

LEGACY_PRIV = 1
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
BLOCK = "ab" * 32


def _wots_bundle(tmp, name, seed_byte, outpoint=None):
    ring = OneTimeKeyRing(os.path.join(tmp, name),
                          bytes([seed_byte]) * 32)
    record = att.create_record(
        network="mainnet", address=ADDR,
        pq_algorithm=att.ALG_WOTS,
        pq_public_key=ring.public_key(0),
        succession_ref=wots.public_key_hash(ring.public_key(1)),
        signer_state_checkpoint=ring.preview_state_checkpoint(0),
        min_confirmations=6, created_height=100,
        created_at=1700000000, outpoint=outpoint)
    return att.attest_with_ring(record, LEGACY_PRIV, ring, 0)


class _FreshWorld:
    """One XMSS attestation, one genesis succession link,
    and the bundle/link anchors placed in a single static
    observer. Per-scenario registries, evidence and
    trackers are built fresh from these artefacts so a
    test can move the chain (reorg, depth loss) after
    issuance without disturbing other tests."""

    def __init__(self, tmp):
        self.signer = xmss.XMSSSigner(
            os.path.join(tmp, "xmss.json"), b"\x07" * 32)
        successor = xmss.XMSSKeyPair(b"\x09" * 32)
        succession_ref = att.pq_key_hash(
            att.ALG_XMSS, successor.public_key)
        self.record = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_XMSS,
            pq_public_key=self.signer.public_key,
            succession_ref=succession_ref,
            signer_state_checkpoint=self.signer
            .preview_state_checkpoint(),
            min_confirmations=6, created_height=100,
            created_at=1700000000)
        self.bundle = att.attest_with_xmss(
            self.record, LEGACY_PRIV, self.signer)
        self.reference = att.claim_reference(self.record).hex()
        self.attestation_evidence = \
            att.verify_attestation_evidence(self.bundle)
        self.link = sx.build_link(
            bytes.fromhex(self.record["pq_key_hash"]),
            bytes.fromhex(self.record["succession_ref"]),
            ADDR, 1700000000, b"\x05" * 16)
        self.rotation = {
            "signature": self.signer.sign(
                sx.link_hash(self.link)),
            "public_key": self.signer.public_key,
            "pub_seed": self.signer.keypair.pub_seed}

    def setup(self, att_height=100, link_height=100, tip=110):
        observer = chain.StaticChainObserver(
            height=tip, network="mainnet", anchors={
                "atx": {"anchor": self.bundle["anchor"],
                        "height": att_height,
                        "block_hash": BLOCK},
                "linktx": {"anchor": sx.link_hash(self.link)
                           .hex(),
                           "height": link_height,
                           "block_hash": BLOCK}})
        registry = reg.ClaimsRegistry(observer=observer)
        registry.register(self.bundle, anchor_txid="atx")
        claim_evidence = registry.evidence_for(self.reference)
        succession_evidence = sx.verify_succession_proof(
            [self.link], [self.rotation], self.bundle,
            observer, ["linktx"])
        tracker = MigrationTracker(self.reference,
                                   registry=registry,
                                   observer=observer)
        tracker.assess({"class": "P2PKH", "rating": "LOW"})
        tracker.attest(self.attestation_evidence)
        return observer, registry, claim_evidence, \
            succession_evidence, tracker


class TestFreshnessAtDecisionTime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.world = _FreshWorld(cls.tmp)

    def test_fresh_evidence_still_transitions(self):
        _obs, _reg, claim_ev, succ_ev, tracker = \
            self.world.setup()
        self.assertIsNotNone(claim_ev)
        self.assertIsNotNone(succ_ev)
        tracker.pq_ready(claim_ev, succ_ev)
        self.assertEqual(tracker.state, PQREADY)

    def test_reorg_removing_attestation_anchor_blocks(self):
        """The stale-evidence attack, end to end: valid
        registry and succession evidence is issued, then a
        reorg removes the attestation anchor. pq_ready must
        refuse and the tracker must not reach PQREADY."""
        observer, _reg, claim_ev, succ_ev, tracker = \
            self.world.setup()
        observer.remove_anchor("atx")
        with self.assertRaises(TransitionError):
            tracker.pq_ready(claim_ev, succ_ev)
        self.assertEqual(tracker.state, ATTESTED)

    def test_reorg_removing_succession_anchor_blocks(self):
        observer, _reg, claim_ev, succ_ev, tracker = \
            self.world.setup()
        observer.remove_anchor("linktx")
        with self.assertRaises(TransitionError):
            tracker.pq_ready(claim_ev, succ_ev)
        self.assertEqual(tracker.state, ATTESTED)

    def test_claim_depth_loss_blocks(self):
        observer, _reg, claim_ev, succ_ev, tracker = \
            self.world.setup()
        observer.set_height(104)    # anchor depth 11 -> 5
        with self.assertRaises(TransitionError):
            tracker.pq_ready(claim_ev, succ_ev)
        self.assertEqual(tracker.state, ATTESTED)

    def test_succession_depth_loss_alone_blocks(self):
        """The claim anchor stays deep and the claim stays
        ACTIVE; only a succession link loses its floor to a
        chain-tip move. Decision-time re-validation of the
        link must still refuse."""
        observer, _reg, claim_ev, succ_ev, tracker = \
            self.world.setup(att_height=90, link_height=105)
        self.assertIsNotNone(succ_ev)
        observer.set_height(109)    # link depth 6 -> 5
        with self.assertRaises(TransitionError):
            tracker.pq_ready(claim_ev, succ_ev)
        self.assertEqual(tracker.state, ATTESTED)


class TestSuccessionAnchorDepth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.world = _FreshWorld(cls.tmp)

    def _observer(self, tip, link_height=100):
        return chain.StaticChainObserver(
            height=tip, network="mainnet", anchors={
                "linktx": {"anchor": sx.link_hash(
                    self.world.link).hex(),
                    "height": link_height,
                    "block_hash": BLOCK}})

    def test_shallow_link_anchor_rejected_at_issuance(self):
        w = self.world
        observer = self._observer(tip=103)   # link depth 4
        self.assertIsNone(sx.verify_succession_proof(
            [w.link], [w.rotation], w.bundle, observer,
            ["linktx"]))

    def test_proof_records_floor_and_observed_depths(self):
        w = self.world
        observer = self._observer(tip=110)   # link depth 11
        proof = sx.verify_succession_proof(
            [w.link], [w.rotation], w.bundle, observer,
            ["linktx"])
        self.assertIsNotNone(proof)
        self.assertEqual(proof.required_depth, 6)
        self.assertEqual(proof.link_depths, (11,))
        self.assertEqual(proof.anchor_txids, ("linktx",))
        self.assertEqual(proof.link_anchor_hashes,
                         (sx.link_hash(w.link).hex(),))

    def test_verifier_floor_raises_the_requirement(self):
        w = self.world
        observer = self._observer(tip=110)
        proof = sx.verify_succession_proof(
            [w.link], [w.rotation], w.bundle, observer,
            ["linktx"], min_confirmations=12)
        self.assertIsNone(proof)             # depth 11 < 12
        proof = sx.verify_succession_proof(
            [w.link], [w.rotation], w.bundle, observer,
            ["linktx"], min_confirmations=8)
        self.assertIsNotNone(proof)
        self.assertEqual(proof.required_depth, 8)

    def test_zero_floor_is_a_configuration_error(self):
        w = self.world
        observer = self._observer(tip=110)
        with self.assertRaises(ValueError):
            sx.verify_succession_proof(
                [w.link], [w.rotation], w.bundle, observer,
                ["linktx"], min_confirmations=0)


class TestUTXOScriptBinding(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.outpoint = {"txid": b"\x11" * 32, "vout": 3}
        self.bundle = _wots_bundle(self.tmp.name, "u.json",
                                   0x61, outpoint=self.outpoint)
        self.script = self.bundle["record"]["script_pubkey"]

    def tearDown(self):
        self.tmp.cleanup()

    def _observer(self, script, spent=False):
        obs = chain.StaticChainObserver(height=110,
                                        network="mainnet")
        obs.add_outpoint(self.outpoint["txid"].hex(), 3,
                         spent=spent, height=100,
                         block_hash=BLOCK,
                         script_pubkey=script)
        return obs

    def test_matching_script_elevates(self):
        result = verify.verify_utxo_claim(
            self.bundle, observer=self._observer(self.script),
            require=verify.UTXO_UNSPENT_CONFIRMED)
        self.assertTrue(result.ok)
        self.assertEqual(result.level,
                         verify.UTXO_UNSPENT_CONFIRMED)

    def test_mismatched_script_stays_signed(self):
        """The outpoint exists and is unspent, but the
        output actually observed carries a different
        script than the claim attests: no elevation."""
        other = "0014" + "99" * 20
        result = verify.verify_utxo_claim(
            self.bundle, observer=self._observer(other),
            require=verify.UTXO_EXISTENCE_CONFIRMED)
        self.assertFalse(result.ok)
        self.assertEqual(result.level, verify.UTXO_CLAIM_SIGNED)

    def test_unreported_script_stays_signed(self):
        result = verify.verify_utxo_claim(
            self.bundle, observer=self._observer(None),
            require=verify.UTXO_EXISTENCE_CONFIRMED)
        self.assertFalse(result.ok)
        self.assertEqual(result.level, verify.UTXO_CLAIM_SIGNED)

    def test_spent_with_matching_script_is_existence_only(self):
        result = verify.verify_utxo_claim(
            self.bundle,
            observer=self._observer(self.script, spent=True),
            require=verify.UTXO_UNSPENT_CONFIRMED)
        self.assertFalse(result.ok)
        self.assertEqual(result.level,
                         verify.UTXO_EXISTENCE_CONFIRMED)


class _ScriptTransport:
    """Recorded Core responses for one transaction with two
    ordinary outputs; gettxout answers only for vout 0."""

    SCRIPT0 = "76a914" + "11" * 20 + "88ac"
    SCRIPT1 = "0014" + "22" * 20

    def __init__(self):
        anchor_script = commitment.op_return_script(
            bytes.fromhex("55" * 32))
        self.tx = {
            "blockhash": BLOCK, "confirmations": 11,
            "vin": [{"txid": "33" * 32, "vout": 1}],
            "vout": [
                {"scriptPubKey": {"hex": self.SCRIPT0}},
                {"scriptPubKey": {"hex": self.SCRIPT1}},
                {"scriptPubKey": {"hex": anchor_script.hex()}}]}

    def __call__(self, method, params):
        if method == "getblockhash":
            return chain.GENESIS_HASHES["mainnet"]
        if method == "getblockcount":
            return 110
        if method == "getindexinfo":
            return {"txindex": {"synced": True,
                                "best_block_height": 110}}
        if method == "getrawtransaction":
            return self.tx if params[0] == "ctx" else None
        if method == "gettxout":
            if params[0] == "ctx" and params[1] == 0:
                return {"confirmations": 11,
                        "scriptPubKey": {"hex": self.SCRIPT0}}
            return None
        raise ValueError("unknown method %s" % method)


class TestCoreObserverScript(unittest.TestCase):
    def test_outpoint_observation_reports_actual_script(self):
        observer = chain.CoreObserver(_ScriptTransport(),
                                      network="mainnet")
        fact = observer.outpoint_observation("ctx", 0)
        self.assertEqual(fact["script_pubkey"],
                         _ScriptTransport.SCRIPT0)
        self.assertFalse(fact["spent"])
        # A spent output reports no gettxout result, but
        # its script is still read from the creating
        # transaction - binding does not depend on the
        # output still being unspent.
        fact = observer.outpoint_observation("ctx", 1)
        self.assertEqual(fact["script_pubkey"],
                         _ScriptTransport.SCRIPT1)
        self.assertTrue(fact["spent"])


class TestEventLogAuthentication(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        bundle = _wots_bundle(self.tmp.name, "e.json", 0x71)
        self.registry = reg.ClaimsRegistry(min_confirmations=6)
        self.registry.register(bundle, anchor_height=100,
                               current_height=110)
        self.registry.update_depth(120)
        self.registry.update_depth(105)

    def tearDown(self):
        self.tmp.cleanup()

    def test_round_trip_digest_and_chain_metadata(self):
        exported = self.registry.export_state()
        self.assertEqual(exported["event_count"], 3)
        self.assertEqual(len(exported["events"]), 3)
        self.assertEqual(exported["event_head"],
                         exported["events"][-1]["event_hash"])
        self.assertEqual(exported["events"][0]["seq"], 0)
        self.assertEqual(exported["events"][0]["prev_hash"],
                         "00" * 32)
        rebuilt = reg.ClaimsRegistry.rebuild(exported)
        self.assertEqual(rebuilt.state_digest(),
                         self.registry.state_digest())

    def test_flipped_event_field_rejected(self):
        exported = copy.deepcopy(self.registry.export_state())
        exported["events"][0]["current_height"] = 999
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry.rebuild(exported)

    def test_swapped_events_rejected(self):
        exported = copy.deepcopy(self.registry.export_state())
        events = exported["events"]
        events[0], events[1] = events[1], events[0]
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry.rebuild(exported)

    def test_truncated_log_rejected(self):
        exported = copy.deepcopy(self.registry.export_state())
        exported["events"] = exported["events"][:-1]
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry.rebuild(exported)

    def test_extended_log_rejected(self):
        exported = copy.deepcopy(self.registry.export_state())
        exported["events"].append(
            copy.deepcopy(exported["events"][-1]))
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry.rebuild(exported)

    def test_stripped_chain_fields_rejected(self):
        exported = copy.deepcopy(self.registry.export_state())
        del exported["events"][1]["event_hash"]
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry.rebuild(exported)


if __name__ == "__main__":
    unittest.main()
