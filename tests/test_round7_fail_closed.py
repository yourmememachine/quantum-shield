"""Fail-closed observer errors, and explicit rebuild modes.

Two failure shapes, each pinned by tests:

* The Core observer's shared transport helper swallowed
  every exception into None, and ``current_height`` turned
  None into 0. A transient ``getblockcount`` failure then
  fabricated a tip, and ``anchor_observation`` derived an
  inclusion height from it (tip - confirmations + 1) - a
  historical, possibly negative, height from which depth
  math could overstate a claim's confirmations. Now every
  chain-fact call is strict: transport exceptions and
  malformed results raise CoreRPCError, the tip is never
  defaulted, and None survives only where the node itself
  reports absence that way (an unknown transaction, a
  spent outpoint). A gettxout EXCEPTION is not a spent
  verdict either.
* Registry rebuild silently accepted a live observer:
  events whose recorded snapshots the observer could not
  load were judged against today's chain facts instead,
  which can change history-dependent outcomes. Rebuild is
  now historical replay only - a supplied observer must
  be able to load the recorded snapshots, and anything
  else raises an error naming the two modes.
"""
import os
import tempfile
import unittest

from shield import attestation as att
from shield import chain
from shield import commitment
from shield import registry as reg
from shield import wots
from shield.stateful import OneTimeKeyRing

LEGACY_PRIV = 1
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
BLOCK = "ab" * 32
DEST_SCRIPT = "0014" + "22" * 20


def _wots_bundle(tmp, name, seed_byte):
    ring = OneTimeKeyRing(os.path.join(tmp, name),
                          bytes([seed_byte]) * 32)
    record = att.create_record(
        network="mainnet", address=ADDR,
        pq_algorithm=att.ALG_WOTS,
        pq_public_key=ring.public_key(0),
        succession_ref=wots.public_key_hash(ring.public_key(1)),
        signer_state_checkpoint=ring.preview_state_checkpoint(0),
        min_confirmations=6, created_height=100,
        created_at=1700000000)
    return att.attest_with_ring(record, LEGACY_PRIV, ring, 0)


class _FlakyTransport:
    """A txindex node serving one anchor transaction.
    ``getblockcount`` and ``gettxout`` can each be switched
    to raise, modelling a transient node failure."""

    def __init__(self, anchor, confirmations=11):
        opret = commitment.op_return_script(anchor).hex()
        self.tx = {"blockhash": BLOCK,
                   "confirmations": confirmations,
                   "vin": [{"txid": "44" * 32, "vout": 1}],
                   "vout": [
                       {"value": 1.5,
                        "scriptPubKey": {"hex": DEST_SCRIPT}},
                       {"value": 0,
                        "scriptPubKey": {"hex": opret}}]}
        self.fail_tip = False
        self.fail_txout = False
        self.txout_result = None

    def __call__(self, method, params):
        if method == "getblockhash":
            return chain.GENESIS_HASHES["mainnet"]
        if method == "getblockcount":
            if self.fail_tip:
                raise Exception("node unreachable")
            return 110
        if method == "getindexinfo":
            return {"txindex": {"synced": True,
                                "best_block_height": 110}}
        if method == "getrawtransaction":
            return self.tx if params[0] == "atx" else None
        if method == "gettxout":
            if self.fail_txout:
                raise Exception("RPC error -5: simulated")
            return self.txout_result
        raise ValueError("unknown method %s" % method)


class _HeightTransport(_FlakyTransport):
    """The anchor transaction lookup is fine; only the tip
    answer varies - a value, a malformed value, or None."""

    def __init__(self, anchor, height_result):
        super().__init__(anchor)
        self.height_result = height_result

    def __call__(self, method, params):
        if method == "getblockcount":
            return self.height_result
        return super().__call__(method, params)


class _GenesisFailTransport(_FlakyTransport):
    def __call__(self, method, params):
        if method == "getblockhash":
            raise Exception("connection refused")
        return super().__call__(method, params)


class TestFailClosedHeights(unittest.TestCase):
    ANCHOR = bytes.fromhex("77" * 32)

    def test_tip_failure_during_anchor_observation_raises(self):
        # The transaction itself reports 6 confirmations -
        # exactly a common depth threshold - but the tip
        # lookup fails. The observer must raise, and must
        # NOT hand back an observation whose height was
        # derived from a fabricated tip.
        transport = _FlakyTransport(self.ANCHOR,
                                    confirmations=6)
        transport.fail_tip = True
        observer = chain.CoreObserver(transport,
                                      network="mainnet")
        with self.assertRaises(chain.CoreRPCError):
            observer.anchor_observation("atx")

    def test_tip_failure_raises_from_current_height(self):
        transport = _FlakyTransport(self.ANCHOR)
        transport.fail_tip = True
        observer = chain.CoreObserver(transport,
                                      network="mainnet")
        with self.assertRaises(chain.CoreRPCError):
            observer.current_height()

    def test_malformed_heights_raise(self):
        for bad in ("110", None, -5, 110.5, True):
            observer = chain.CoreObserver(
                _HeightTransport(self.ANCHOR, bad),
                network="mainnet")
            with self.assertRaises(chain.CoreRPCError,
                                   msg="height %r" % (bad,)):
                observer.current_height()

    def test_genuine_height_still_returned(self):
        observer = chain.CoreObserver(
            _HeightTransport(self.ANCHOR, 110),
            network="mainnet")
        self.assertEqual(observer.current_height(), 110)

    def test_genesis_lookup_failure_raises_at_construction(self):
        with self.assertRaises(chain.CoreRPCError):
            chain.CoreObserver(
                _GenesisFailTransport(self.ANCHOR),
                network="mainnet")

    def test_height_derived_from_real_tip(self):
        # Sanity: with a working tip, the inclusion height
        # is tip - confirmations + 1 as before.
        observer = chain.CoreObserver(
            _FlakyTransport(self.ANCHOR, confirmations=11),
            network="mainnet")
        obs = observer.anchor_observation("atx")
        self.assertIsNotNone(obs)
        self.assertEqual(obs.block_height, 100)


class TestFailClosedTxOut(unittest.TestCase):
    ANCHOR = bytes.fromhex("78" * 32)

    def test_txout_exception_is_not_a_spent_verdict(self):
        transport = _FlakyTransport(self.ANCHOR)
        transport.fail_txout = True
        observer = chain.CoreObserver(transport,
                                      network="mainnet")
        with self.assertRaises(chain.CoreRPCError):
            observer.outpoint_observation("atx", 0)

    def test_txout_genuine_null_still_means_spent(self):
        # The node's own null answer is a real chain fact:
        # the outpoint is spent (or unknown), as before.
        transport = _FlakyTransport(self.ANCHOR)
        transport.txout_result = None
        observer = chain.CoreObserver(transport,
                                      network="mainnet")
        fact = observer.outpoint_observation("atx", 0)
        self.assertIsNotNone(fact)
        self.assertTrue(fact["exists"])
        self.assertTrue(fact["spent"])

    def test_txout_unspent_dict_still_means_unspent(self):
        transport = _FlakyTransport(self.ANCHOR)
        transport.txout_result = {
            "confirmations": 11,
            "scriptPubKey": {"hex": DEST_SCRIPT}}
        observer = chain.CoreObserver(transport,
                                      network="mainnet")
        fact = observer.outpoint_observation("atx", 0)
        self.assertIsNotNone(fact)
        self.assertFalse(fact["spent"])
        self.assertEqual(fact["script_pubkey"], DEST_SCRIPT)


class TestRegistryCannotActivateOnObserverFailure(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bundle = _wots_bundle(self.tmp.name, "f.json",
                                   0x79)
        self.anchor = bytes.fromhex(self.bundle["anchor"])

    def tearDown(self):
        self.tmp.cleanup()

    def test_registration_propagates_tip_failure(self):
        # The anchor transaction reports 11 confirmations -
        # more than the policy floor of 6 - so a fabricated
        # tip could have made this claim ACTIVE. Instead
        # the failure propagates and nothing is registered.
        transport = _FlakyTransport(self.anchor,
                                    confirmations=11)
        transport.fail_tip = True
        observer = chain.CoreObserver(transport,
                                      network="mainnet")
        registry = reg.ClaimsRegistry(min_confirmations=6,
                                      observer=observer)
        with self.assertRaises(chain.CoreRPCError):
            registry.register(self.bundle, anchor_txid="atx")
        self.assertEqual(registry.all_claims(), [])
        reference = att.claim_reference(
            self.bundle["record"]).hex()
        self.assertIsNone(registry.standing_claim(reference))

    def test_depth_update_propagates_tip_failure(self):
        # Registered while the node is healthy, below the
        # depth floor; when the tip lookup starts failing,
        # the depth update raises and the claim's recorded
        # state is exactly what it was - still PENDING,
        # never promoted on a fabricated height.
        transport = _FlakyTransport(self.anchor,
                                    confirmations=3)
        observer = chain.CoreObserver(transport,
                                      network="mainnet")
        registry = reg.ClaimsRegistry(min_confirmations=6,
                                      observer=observer)
        claim = registry.register(self.bundle,
                                  anchor_txid="atx")
        self.assertEqual(claim["status"], reg.PENDING)
        self.assertEqual(claim["depth"], 3)
        transport.fail_tip = True
        with self.assertRaises(chain.CoreRPCError):
            registry.update_depth()
        self.assertEqual(claim["status"], reg.PENDING)
        self.assertEqual(claim["depth"], 3)


class _LiveObserver:
    """A live observer: answers from its own current facts
    and has no ``load_facts`` - it cannot receive recorded
    snapshots, so it cannot take part in a historical
    replay."""

    network = "mainnet"

    def current_height(self):
        return 999

    def anchor_observation(self, txid, block_hash=None):
        return None


class TestRebuildModes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        bundle = _wots_bundle(self.tmp.name, "r.json", 0x7a)
        anchor = bytes.fromhex(bundle["anchor"])
        observer = chain.StaticChainObserver(
            height=110, network="mainnet", anchors={
                "atx": {"anchor": anchor.hex(), "height": 100,
                        "block_hash": BLOCK}})
        self.registry = reg.ClaimsRegistry(
            min_confirmations=6, observer=observer)
        self.registry.register(bundle, anchor_txid="atx")
        self.exported = self.registry.export_state()

    def tearDown(self):
        self.tmp.cleanup()

    def test_live_observer_is_rejected_with_named_modes(self):
        with self.assertRaises(ValueError) as caught:
            reg.ClaimsRegistry.rebuild(
                self.exported, observer=_LiveObserver())
        message = str(caught.exception)
        self.assertIn("load_facts", message)
        self.assertIn("historical replay", message)

    def test_core_observer_is_rejected_too(self):
        core = chain.CoreObserver(
            _FlakyTransport(bytes.fromhex("77" * 32)),
            network="mainnet")
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry.rebuild(
                self.exported, observer=core)

    def test_snapshot_rebuild_unchanged(self):
        rebuilt = reg.ClaimsRegistry.rebuild(self.exported)
        self.assertEqual(rebuilt.state_digest(),
                         self.registry.state_digest())

    def test_snapshot_capable_observer_is_accepted(self):
        observer = chain.StaticChainObserver(
            network="mainnet")
        rebuilt = reg.ClaimsRegistry.rebuild(
            self.exported, observer=observer)
        self.assertEqual(rebuilt.state_digest(),
                         self.registry.state_digest())


if __name__ == "__main__":
    unittest.main()
