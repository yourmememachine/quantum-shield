"""Observer correctness, complete-shape binding, and the
external event-log checkpoint.

Three failure shapes, each pinned by tests:

* The Core observer assumed a transaction index. On a
  default node (no -txindex), getrawtransaction without a
  block hash searches only the mempool, so a confirmed
  anchor could be reported absent for a purely
  configurational reason. Now the observer probes
  getindexinfo, uses a block hash when no index exists,
  and raises ObserverConfigurationError - never a silent
  "absent" - when neither is available. RPC errors raise
  CoreRPCError instead of becoming chain facts.
* Migration binding assumed position: source = first
  input, destination = first non-OP_RETURN output. Now
  the observation exposes the complete input and output
  sets and the expectation is matched among them - the
  tracked outpoint may be any input and the destination
  may sit behind change.
* The registry event log's hash chain is tamper-evident
  but was described as more than that. An editor who
  recomputes the whole chain passes internal verification;
  only an externally retained checkpoint (head + count +
  state digest, kept outside the export) catches that
  editor, and rebuild fails closed against it.
"""
import copy
import os
import tempfile
import unittest

from shield import attestation as att
from shield import chain
from shield import commitment
from shield import evidence as ev
from shield import registry as reg
from shield import wots
from shield.stateful import OneTimeKeyRing

LEGACY_PRIV = 1
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
BLOCK = "ab" * 32
ANCHOR = bytes.fromhex("55" * 32)
DEST_SCRIPT = "0014" + "22" * 20
CHANGE_SCRIPT = "0014" + "33" * 20
TRACKED = "%s:1" % ("44" * 32)
OTHER_IN = "%s:0" % ("45" * 32)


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


def _anchor_tx(height=100, block_hash=BLOCK, tip=110,
               dest_first=True):
    """A verbose getrawtransaction result carrying an
    OP_RETURN anchor, one input, and one ordinary output."""
    opret = commitment.op_return_script(ANCHOR).hex()
    dest = {"value": 1.5,
            "scriptPubKey": {"hex": DEST_SCRIPT}}
    ret = {"value": 0, "scriptPubKey": {"hex": opret}}
    vout = [dest, ret] if dest_first else [ret, dest]
    return {"blockhash": block_hash,
            "confirmations": tip - height + 1,
            "vin": [{"txid": "44" * 32, "vout": 1}],
            "vout": vout}


class _IndexTransport:
    """A node WITH a transaction index: any known
    transaction is returned with or without a block hash."""

    def __init__(self, tx=None):
        self.tx = tx if tx is not None else _anchor_tx()
        self.calls = []

    def __call__(self, method, params):
        self.calls.append((method, list(params)))
        if method == "getblockhash":
            return chain.GENESIS_HASHES["mainnet"]
        if method == "getblockcount":
            return 110
        if method == "getindexinfo":
            return {"txindex": {"synced": True,
                                "best_block_height": 110}}
        if method == "getrawtransaction":
            return self.tx if params[0] == "mtx" else None
        if method == "gettxout":
            return None
        raise ValueError("unknown method %s" % method)


class _NoIndexTransport:
    """A default node WITHOUT a transaction index: a
    confirmed transaction is found only when the caller
    supplies its block hash; a plain lookup searches the
    mempool (where this transaction is not) and reports an
    RPC error, exactly as Core does."""

    def __init__(self, tx=None):
        self.tx = tx if tx is not None else _anchor_tx()
        self.raw_calls = []

    def __call__(self, method, params):
        if method == "getblockhash":
            return chain.GENESIS_HASHES["mainnet"]
        if method == "getblockcount":
            return 110
        if method == "getindexinfo":
            return {}
        if method == "getrawtransaction":
            self.raw_calls.append(list(params))
            if len(params) >= 3 and params[2] == BLOCK \
                    and params[0] == "mtx":
                return self.tx
            raise Exception(
                "No such mempool or blockchain transaction. "
                "Use gettransaction for wallet transactions "
                "or provide a block hash (code -5)")
        if method == "gettxout":
            return None
        raise ValueError("unknown method %s" % method)


class _ErrorTransport(_IndexTransport):
    """A node whose transaction lookups report RPC errors."""

    def __call__(self, method, params):
        if method == "getrawtransaction":
            raise Exception("RPC error -5: simulated failure")
        return super().__call__(method, params)


class _ProbeFailTransport(_IndexTransport):
    """A node whose getindexinfo probe itself fails."""

    def __call__(self, method, params):
        if method == "getindexinfo":
            raise Exception("connection refused")
        return super().__call__(method, params)


class TestCoreObserverTxindex(unittest.TestCase):
    def test_txindex_present_plain_lookup_works(self):
        transport = _IndexTransport()
        observer = chain.CoreObserver(transport,
                                      network="mainnet")
        self.assertTrue(observer.txindex_available())
        obs = observer.anchor_observation("mtx")
        self.assertIsNotNone(obs)
        self.assertEqual(obs.anchor, ANCHOR)
        self.assertEqual(obs.block_height, 100)
        raw = [p for m, p in transport.calls
               if m == "getrawtransaction"]
        self.assertEqual(raw[0][:2], ["mtx", True])

    def test_no_txindex_with_block_hash_hint_succeeds(self):
        transport = _NoIndexTransport()
        observer = chain.CoreObserver(transport,
                                      network="mainnet")
        self.assertFalse(observer.txindex_available())
        obs = observer.anchor_observation("mtx",
                                          block_hash=BLOCK)
        self.assertIsNotNone(obs)
        self.assertEqual(obs.anchor, ANCHOR)
        self.assertEqual(obs.block_hash, BLOCK)
        # The block hash actually reached the node.
        self.assertTrue(any(len(p) >= 3 and p[2] == BLOCK
                            for p in transport.raw_calls))

    def test_no_txindex_with_registered_hint_succeeds(self):
        observer = chain.CoreObserver(
            _NoIndexTransport(), network="mainnet",
            block_hash_hints={"mtx": BLOCK})
        self.assertIsNotNone(observer.anchor_observation("mtx"))
        observer2 = chain.CoreObserver(
            _NoIndexTransport(), network="mainnet")
        observer2.set_block_hash_hint("mtx", BLOCK)
        fact = observer2.outpoint_observation("mtx", 0)
        self.assertIsNotNone(fact)
        self.assertTrue(fact["exists"])

    def test_no_txindex_no_block_hash_is_configuration_error(self):
        observer = chain.CoreObserver(
            _NoIndexTransport(), network="mainnet")
        with self.assertRaises(chain.ObserverConfigurationError):
            observer.anchor_observation("mtx")
        with self.assertRaises(chain.ObserverConfigurationError):
            observer.outpoint_observation("mtx", 0)
        with self.assertRaises(chain.ObserverConfigurationError):
            observer.confirm_migration("mtx", 6)

    def test_rpc_error_raises_never_becomes_absent(self):
        observer = chain.CoreObserver(_ErrorTransport(),
                                      network="mainnet")
        with self.assertRaises(chain.CoreRPCError):
            observer.anchor_observation("mtx")
        with self.assertRaises(chain.CoreRPCError):
            observer.outpoint_observation("mtx", 0)

    def test_failed_index_probe_is_configuration_error(self):
        observer = chain.CoreObserver(_ProbeFailTransport(),
                                      network="mainnet")
        with self.assertRaises(chain.ObserverConfigurationError):
            observer.anchor_observation("mtx")

    def test_genuinely_absent_tx_still_reports_none(self):
        # With a txindex, an unknown txid is a genuine
        # absence: None, not an error.
        observer = chain.CoreObserver(_IndexTransport(),
                                      network="mainnet")
        self.assertIsNone(observer.anchor_observation("nope"))


class _EntryTransport(_IndexTransport):
    """A node whose getindexinfo reply carries a
    caller-chosen txindex entry value, so the probe's
    shape validation can be exercised directly."""

    def __init__(self, entry):
        super().__init__()
        self.entry = entry

    def __call__(self, method, params):
        if method == "getindexinfo":
            return {"txindex": self.entry}
        return super().__call__(method, params)


class TestTxindexProbeShape(unittest.TestCase):
    """The txindex entry of a getindexinfo reply has one
    exact shape in Core - an object with a boolean
    'synced' and an integer 'best_block_height'. Any other
    value under the 'txindex' key is malformed and must
    raise ObserverConfigurationError, never be read by
    truthiness as 'index available'."""

    def _assert_malformed(self, entry):
        observer = chain.CoreObserver(_EntryTransport(entry),
                                      network="mainnet")
        with self.assertRaises(chain.ObserverConfigurationError):
            observer.txindex_available()

    def test_txindex_entry_none_is_malformed(self):
        self._assert_malformed(None)

    def test_txindex_entry_string_is_malformed(self):
        self._assert_malformed("txindex")

    def test_txindex_entry_integer_is_malformed(self):
        self._assert_malformed(1)

    def test_txindex_entry_unexpected_object_is_malformed(self):
        self._assert_malformed(["synced", True])

    def test_txindex_entry_wrong_fields_is_malformed(self):
        self._assert_malformed({"enabled": True})

    def test_txindex_entry_wrong_field_types_is_malformed(self):
        self._assert_malformed({"synced": "yes",
                                "best_block_height": 110})
        self._assert_malformed({"synced": True,
                                "best_block_height": "110"})

    def test_txindex_entry_not_synced_counts_unavailable(self):
        # The index exists but has not caught up: plain
        # lookups against it could miss confirmed
        # transactions, so it counts as unavailable and
        # lookups take the block-hash path instead.
        observer = chain.CoreObserver(
            _EntryTransport({"synced": False,
                             "best_block_height": 110}),
            network="mainnet")
        self.assertFalse(observer.txindex_available())


# ---- complete-shape migration binding ----

def _multi_observer():
    """A static observer whose migration transaction spends
    the tracked UTXO as its SECOND input and pays the
    destination as its LAST output, behind change and the
    OP_RETURN anchor carrier."""
    return chain.StaticChainObserver(
        height=110, network="mainnet", anchors={
            "mtx": {
                "anchor": "66" * 32, "height": 100,
                "block_hash": BLOCK,
                "input_outpoints": [OTHER_IN, TRACKED],
                "outputs": [
                    (0, CHANGE_SCRIPT, 1000),
                    (1, commitment.op_return_script(
                        bytes.fromhex("66" * 32)).hex(), 0),
                    (2, DEST_SCRIPT, 5000)]}})


class TestCompleteShapeBinding(unittest.TestCase):
    EXPECTED = {"source_outpoint": TRACKED,
                "destination_script_pubkey": DEST_SCRIPT}

    def test_tracked_second_input_and_late_destination_bind(self):
        proof = _multi_observer().confirm_migration(
            "mtx", 6, expected=dict(self.EXPECTED))
        self.assertIsNotNone(proof)
        self.assertEqual(proof.source_outpoint, TRACKED)
        self.assertEqual(proof.destination_script_pubkey,
                         DEST_SCRIPT)
        # The evidence records the MATCHED destination -
        # index 2, where the destination actually is - not
        # the first output's position.
        self.assertEqual(proof.destination_output_index, 2)
        self.assertTrue(ev.content_hash_valid(proof))

    def test_pinned_index_matching_the_destination_binds(self):
        expected = dict(self.EXPECTED,
                        destination_output_index=2)
        proof = _multi_observer().confirm_migration(
            "mtx", 6, expected=expected)
        self.assertIsNotNone(proof)
        self.assertEqual(proof.destination_output_index, 2)

    def test_missing_expected_input_rejected(self):
        expected = dict(self.EXPECTED,
                        source_outpoint="%s:7" % ("46" * 32))
        self.assertIsNone(_multi_observer().confirm_migration(
            "mtx", 6, expected=expected))

    def test_missing_expected_destination_rejected(self):
        expected = dict(self.EXPECTED,
                        destination_script_pubkey="0014"
                        + "99" * 20)
        self.assertIsNone(_multi_observer().confirm_migration(
            "mtx", 6, expected=expected))

    def test_script_and_index_must_coincide_on_one_output(self):
        # The destination script exists (index 2) and the
        # index exists (0) - but no single output is both.
        expected = dict(self.EXPECTED,
                        destination_output_index=0)
        self.assertIsNone(_multi_observer().confirm_migration(
            "mtx", 6, expected=expected))

    def test_change_output_is_not_the_destination(self):
        expected = {"source_outpoint": TRACKED,
                    "destination_script_pubkey": DEST_SCRIPT,
                    "destination_output_index": 0}
        self.assertIsNone(_multi_observer().confirm_migration(
            "mtx", 6, expected=expected))

    def test_simple_shape_still_passes(self):
        # The original single-input / destination-first
        # shape, supplied through the legacy fields only.
        obs = chain.StaticChainObserver(
            height=110, network="mainnet", anchors={
                "mtx": {"anchor": "44" * 32, "height": 100,
                        "block_hash": BLOCK,
                        "source_outpoint": TRACKED,
                        "destination_script_pubkey": DEST_SCRIPT,
                        "destination_output_index": 0}})
        proof = obs.confirm_migration(
            "mtx", 6, expected=dict(self.EXPECTED,
                                    destination_output_index=0))
        self.assertIsNotNone(proof)
        self.assertEqual(proof.source_outpoint, TRACKED)
        self.assertEqual(proof.destination_output_index, 0)

    def test_complete_shape_through_core_observer(self):
        tx = _anchor_tx()
        tx["vin"] = [{"txid": "45" * 32, "vout": 0},
                     {"txid": "44" * 32, "vout": 1}]
        opret = tx["vout"][1]
        tx["vout"] = [
            {"value": 0.25,
             "scriptPubKey": {"hex": CHANGE_SCRIPT}},
            opret,
            {"value": 1.5,
             "scriptPubKey": {"hex": DEST_SCRIPT}}]
        observer = chain.CoreObserver(_IndexTransport(tx),
                                      network="mainnet")
        obs = observer.anchor_observation("mtx")
        self.assertEqual(obs.input_outpoints,
                         (OTHER_IN, TRACKED))
        self.assertEqual([o[0] for o in obs.outputs],
                         [0, 1, 2])
        proof = observer.confirm_migration(
            "mtx", 6, expected=dict(self.EXPECTED))
        self.assertIsNotNone(proof)
        self.assertEqual(proof.source_outpoint, TRACKED)
        self.assertEqual(proof.destination_output_index, 2)


# ---- external event-log checkpoint ----

class TestExternalCheckpoint(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        bundle = _wots_bundle(self.tmp.name, "c.json", 0x71)
        self.registry = reg.ClaimsRegistry(min_confirmations=6)
        self.registry.register(bundle, anchor_height=100,
                               current_height=110)
        self.registry.update_depth(120)

    def tearDown(self):
        self.tmp.cleanup()

    def _tampered_recomputed_export(self):
        """Edit one event, then recompute the ENTIRE
        internal chain over the edited history - the attack
        internal verification alone cannot catch."""
        exported = copy.deepcopy(self.registry.export_state())
        exported["events"][0]["anchor_height"] = 90
        prev = "00" * 32
        for seq, event in enumerate(exported["events"]):
            event["seq"] = seq
            event["prev_hash"] = prev
            event["event_hash"] = reg._compute_event_hash(
                seq, prev, reg._event_core(event))
            prev = event["event_hash"]
        exported["event_head"] = prev
        exported["event_count"] = len(exported["events"])
        exported["event_checkpoint"] = {
            "event_head": prev,
            "event_count": len(exported["events"]),
            "state_digest": "00" * 32}
        return exported

    def test_checkpoint_record_shape(self):
        checkpoint = self.registry.event_checkpoint()
        exported = self.registry.export_state()
        self.assertEqual(checkpoint["event_head"],
                         exported["event_head"])
        self.assertEqual(checkpoint["event_count"],
                         exported["event_count"])
        self.assertEqual(checkpoint["state_digest"],
                         self.registry.state_digest())
        self.assertEqual(exported["event_checkpoint"],
                         checkpoint)

    def test_rebuild_with_matching_checkpoint_passes(self):
        exported = self.registry.export_state()
        checkpoint = self.registry.event_checkpoint()
        rebuilt = reg.ClaimsRegistry.rebuild(
            exported, checkpoint=checkpoint)
        self.assertEqual(rebuilt.state_digest(),
                         self.registry.state_digest())

    def test_recomputed_chain_passes_without_checkpoint(self):
        # Documents the limit honestly: internal chain
        # verification alone does NOT catch an editor who
        # recomputes the whole chain.
        rebuilt = reg.ClaimsRegistry.rebuild(
            self._tampered_recomputed_export())
        self.assertNotEqual(rebuilt.state_digest(),
                            self.registry.state_digest())

    def test_recomputed_chain_fails_with_external_checkpoint(self):
        checkpoint = self.registry.event_checkpoint()
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry.rebuild(
                self._tampered_recomputed_export(),
                checkpoint=checkpoint)

    def test_checkpoint_count_mismatch_fails_closed(self):
        exported = self.registry.export_state()
        checkpoint = self.registry.event_checkpoint()
        checkpoint["event_count"] += 1
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry.rebuild(
                exported, checkpoint=checkpoint)

    def test_checkpoint_head_mismatch_fails_closed(self):
        exported = self.registry.export_state()
        checkpoint = self.registry.event_checkpoint()
        checkpoint["event_head"] = "ff" * 32
        with self.assertRaises(ValueError):
            reg.ClaimsRegistry.rebuild(
                exported, checkpoint=checkpoint)


if __name__ == "__main__":
    unittest.main()
