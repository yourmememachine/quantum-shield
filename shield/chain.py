"""Chain context: network identity and the chain-observer
adapter.

Two things live here:

1. **Network scoping.** A claim reference is not a bare script
   hash. The same scriptPubKey exists on every network, so an
   unscoped reference lets a testnet claim collide with - or be
   replayed as - a mainnet claim. The claim reference is

       claim_reference = SHA256(genesis_hash || scriptPubKey)

   where ``genesis_hash`` is the network's genesis block hash
   (the display-order bytes are used purely as a domain
   separator; every network's genesis hash is a public
   constant, reproduced below from Bitcoin Core's chain
   parameters).

2. **Chain observation.** Confirmation depth is a fact about
   the chain, not a number a claimant supplies. Components
   that need depth (the claims registry, the confirmed-claim
   verifier, migration completion) query a *chain observer*:
   an object with two methods -

       current_height() -> int
       anchor_observation(txid) -> AnchorObservation | None

   ``anchor_observation`` reports where a transaction carrying
   an anchor was included: the anchor bytes it carries, the
   block height, and the block hash. Returning None means "not
   seen in any block" - after a reorg, an observation can
   legitimately disappear or move, and callers must treat that
   as depth loss, never as an error to paper over.

   This package never touches the network itself.
   ``StaticChainObserver`` is the adapter for callers (and
   tests) that obtain chain facts from their own source - a
   node, an explorer export, a fixture file - and hand them
   in. The registry and verifier trust the observer they are
   configured with; choosing that source is a deployment
   decision, and a hostile observer is out of scope exactly
   the way a hostile local clock would be.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from . import evidence as ev

__all__ = [
    "NETWORKS", "GENESIS_HASHES", "genesis_hash", "claim_reference",
    "AnchorObservation", "StaticChainObserver", "CoreObserver",
]

# Genesis block hashes (display order), from Bitcoin Core's
# chain parameters (src/kernel/chainparams.cpp). Public
# constants; used here only as network domain separators.
GENESIS_HASHES = {
    "mainnet": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    "testnet": "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
    "signet": "00000008819873e925422c1ff0f99f7c9fabe6a1c44f9dc9a900e863a3fb5f23",
    "regtest": "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
}

NETWORKS = tuple(GENESIS_HASHES)


def genesis_hash(network: str) -> bytes:
    """The 32-byte genesis hash scoping ``network``.
    Raises ValueError for an unknown network name - an
    unrecognised network is a configuration error, never a
    default to mainnet."""
    try:
        return bytes.fromhex(GENESIS_HASHES[network])
    except KeyError:
        raise ValueError("unknown network %r" % (network,)) from None


def claim_reference(network: str, script_pubkey: bytes) -> bytes:
    """The network-scoped identity of a claim: SHA256 of the
    network's genesis hash and the scriptPubKey. Identical
    scripts on different networks have different references."""
    return hashlib.sha256(
        genesis_hash(network) + script_pubkey).digest()


@dataclass(frozen=True)
class AnchorObservation:
    """One observer's report of an anchor transaction's
    inclusion: the anchor bytes the transaction carries, and
    the block (height + hash) it was included in. The
    optional binding fields describe the transaction itself -
    its first input's outpoint and its first non-OP_RETURN
    output - so migration evidence can be bound to the
    transaction that was actually observed."""
    txid: str
    anchor: bytes
    block_height: int
    block_hash: str
    source_outpoint: str = None
    destination_script_pubkey: str = None
    destination_output_index: int = None


class StaticChainObserver:
    """A chain observer backed by facts the caller supplies.

    ``anchors`` maps txid -> {"anchor": hex, "height": int,
    "block_hash": hex}. ``remove_anchor`` models a reorg that
    un-includes a transaction; ``set_height`` moves the
    observer's view of the chain tip. This is the adapter the
    test suite uses, and the shape a deployment implements
    against its own node."""

    def __init__(self, height: int = 0, anchors: dict = None,
                 network: str = None,
                 outpoints: dict = None):
        if network is not None and network not in NETWORKS:
            raise ValueError("unknown network %r" % (network,))
        self.network = network
        self._height = int(height)
        self._anchors = {}
        for txid, obs in (anchors or {}).items():
            self.add_anchor(
                txid, bytes.fromhex(obs["anchor"]),
                obs["height"], obs["block_hash"],
                source_outpoint=obs.get("source_outpoint"),
                destination_script_pubkey=obs.get(
                    "destination_script_pubkey"),
                destination_output_index=obs.get(
                    "destination_output_index"))
        self._outpoints = {}
        for key, fact in (outpoints or {}).items():
            txid, vout = key.rsplit(":", 1)
            self.add_outpoint(txid, int(vout),
                              spent=fact.get("spent", False),
                              height=fact.get("height"),
                              block_hash=fact.get("block_hash"),
                              script_pubkey=fact.get(
                                  "script_pubkey"))

    # -- observer protocol --
    def current_height(self) -> int:
        return self._height

    def anchor_observation(self, txid: str):
        obs = self._anchors.get(txid)
        if obs is None:
            return None
        return AnchorObservation(
            txid=txid, anchor=obs["anchor"],
            block_height=obs["height"],
            block_hash=obs["block_hash"],
            source_outpoint=obs["source_outpoint"],
            destination_script_pubkey=obs[
                "destination_script_pubkey"],
            destination_output_index=obs[
                "destination_output_index"])

    def outpoint_observation(self, txid: str, vout: int):
        """The observer's fact about one outpoint: whether
        the creating transaction is observed in a block,
        whether the outpoint is spent, and the output's
        actual scriptPubKey (hex) as observed on-chain.
        None = not observed at all (existence unconfirmed).
        ``script_pubkey`` is None only when the fact source
        did not record it - consumers binding a claim to the
        output must treat a missing script as unbound, never
        as a match."""
        fact = self._outpoints.get("%s:%d" % (txid, int(vout)))
        if fact is None:
            return None
        return {"txid": txid, "vout": int(vout), "exists": True,
                "spent": fact["spent"],
                "block_height": fact["height"],
                "block_hash": fact["block_hash"],
                "script_pubkey": fact["script_pubkey"]}

    # -- fact supply (the caller's side of the adapter) --
    def set_height(self, height: int) -> None:
        self._height = int(height)

    def add_anchor(self, txid: str, anchor: bytes,
                   height: int, block_hash: str,
                   source_outpoint: str = None,
                   destination_script_pubkey: str = None,
                   destination_output_index: int = None) -> None:
        self._anchors[txid] = {
            "anchor": bytes(anchor), "height": int(height),
            "block_hash": block_hash,
            "source_outpoint": source_outpoint,
            "destination_script_pubkey":
                destination_script_pubkey,
            "destination_output_index": destination_output_index}

    def remove_anchor(self, txid: str) -> None:
        self._anchors.pop(txid, None)

    def add_outpoint(self, txid: str, vout: int,
                     spent: bool = False, height: int = None,
                     block_hash: str = None,
                     script_pubkey: str = None) -> None:
        self._outpoints["%s:%d" % (txid, int(vout))] = {
            "spent": bool(spent), "height": height,
            "block_hash": block_hash,
            "script_pubkey": script_pubkey}

    def remove_outpoint(self, txid: str, vout: int) -> None:
        self._outpoints.pop("%s:%d" % (txid, int(vout)), None)

    def load_facts(self, facts: dict) -> None:
        """Replace this observer's anchor facts wholesale
        with a recorded snapshot (``{"height": int,
        "anchors": {txid: {...} or None}}``) - the replay
        operation a deterministic registry rebuild drives.
        A txid mapped to None is recorded as not observed."""
        self._height = int(facts["height"])
        self._anchors = {}
        for txid, obs in (facts.get("anchors") or {}).items():
            if obs is None:
                continue
            self.add_anchor(
                txid, bytes.fromhex(obs["anchor"]),
                obs["height"], obs["block_hash"],
                source_outpoint=obs.get("source_outpoint"),
                destination_script_pubkey=obs.get(
                    "destination_script_pubkey"),
                destination_output_index=obs.get(
                    "destination_output_index"))

    # -- evidence issuance --
    def confirm_migration(self, txid: str, required_depth: int,
                          expected: dict = None):
        """Issue a ConfirmedMigrationTransaction if the
        migration transaction is observed at >= the required
        depth (and, when ``expected`` binding fields are
        given, the observed transaction matches them), else
        None. Issuance goes through
        shield.evidence.issue_confirmed_migration_transaction,
        which re-reads this observer's facts: depth and the
        transaction binding come from observation, never
        from the caller."""
        return ev.issue_confirmed_migration_transaction(
            self, txid, required_depth, network=self.network,
            expected=expected)


class CoreObserver:
    """A chain observer backed by a Bitcoin Core node,
    through a small transport callable.

    The transport is any callable ``rpc(method, params)``
    returning the JSON-RPC result value (a dict, number or
    string) and raising - or returning None - when the node
    reports an error. This package ships no networking: a
    deployment supplies a transport speaking to its own node
    (HTTP JSON-RPC, a subprocess, a test fixture). The
    observer uses three calls: ``getblockhash`` (genesis
    check), ``getblockcount`` (tip height),
    ``getrawtransaction`` (verbose; transaction existence,
    block inclusion, OP_RETURN payload, inputs/outputs -
    including each output's actual scriptPubKey) and
    ``gettxout`` (outpoint unspent check).

    Construction verifies the node's genesis block hash
    against the configured network and raises on mismatch:
    an observer pointed at the wrong chain must fail loudly
    at setup, not quietly misreport mainnet facts from a
    test chain.

    Reorgs are handled the way the protocol demands: facts
    are read fresh on every query. A transaction that loses
    its block (mempool after a reorg) reports no anchor
    observation; a transaction re-included in a different
    block reports the new block. Depth is always recomputed
    from the current tip, never cached."""

    def __init__(self, transport, network: str = "mainnet"):
        if network not in NETWORKS:
            raise ValueError("unknown network %r" % (network,))
        self._rpc = transport
        self.network = network
        genesis = self._call("getblockhash", [0])
        if genesis != GENESIS_HASHES[network]:
            raise ValueError(
                "node genesis block %r does not match network "
                "%r (%s): refusing to observe the wrong chain"
                % (genesis, network, GENESIS_HASHES[network]))

    # -- transport --
    def _call(self, method, params):
        try:
            return self._rpc(method, params)
        except Exception:
            return None

    def _raw_tx(self, txid):
        tx = self._call("getrawtransaction", [txid, True])
        return tx if isinstance(tx, dict) else None

    # -- observer protocol --
    def current_height(self) -> int:
        height = self._call("getblockcount", [])
        return int(height) if height is not None else 0

    def anchor_observation(self, txid: str):
        from .commitment import parse_op_return_script
        tx = self._raw_tx(txid)
        if tx is None or "blockhash" not in tx:
            return None
        anchor = None
        destination_script = None
        destination_index = None
        for i, out in enumerate(tx.get("vout", [])):
            script_hex = out.get("scriptPubKey", {}).get("hex")
            if script_hex is None:
                continue
            found = parse_op_return_script(bytes.fromhex(script_hex))
            if found is not None:
                anchor = found
            elif destination_script is None:
                destination_script = script_hex
                destination_index = i
        if anchor is None:
            return None
        confirmations = int(tx.get("confirmations", 0))
        if confirmations < 1:
            return None
        height = self.current_height() - confirmations + 1
        source_outpoint = None
        vin = tx.get("vin", [])
        if vin and "txid" in vin[0]:
            source_outpoint = "%s:%d" % (vin[0]["txid"],
                                         int(vin[0]["vout"]))
        return AnchorObservation(
            txid=txid, anchor=anchor, block_height=height,
            block_hash=tx["blockhash"],
            source_outpoint=source_outpoint,
            destination_script_pubkey=destination_script,
            destination_output_index=destination_index)

    def outpoint_observation(self, txid: str, vout: int):
        tx = self._raw_tx(txid)
        if tx is None or "blockhash" not in tx:
            return None
        unspent = self._call("gettxout", [txid, int(vout), True])
        confirmations = int(tx.get("confirmations", 0))
        height = None
        if confirmations >= 1:
            height = self.current_height() - confirmations + 1
        # The output's actual scriptPubKey, read from the
        # chain - never from a claim about it. The creating
        # transaction's output list is authoritative and
        # covers spent outputs too (gettxout returns nothing
        # for those); gettxout's own scriptPubKey is the
        # fallback for an unspent output.
        script_pubkey = None
        outputs = tx.get("vout", [])
        if 0 <= int(vout) < len(outputs):
            script_pubkey = outputs[int(vout)].get(
                "scriptPubKey", {}).get("hex")
        if script_pubkey is None and isinstance(unspent, dict):
            script_pubkey = unspent.get(
                "scriptPubKey", {}).get("hex")
        return {"txid": txid, "vout": int(vout), "exists": True,
                "spent": unspent is None,
                "block_height": height,
                "block_hash": tx.get("blockhash"),
                "script_pubkey": script_pubkey}

    # -- evidence issuance --
    def confirm_migration(self, txid: str, required_depth: int,
                          expected: dict = None):
        """Issue a ConfirmedMigrationTransaction from this
        node's live observation of ``txid`` (see
        StaticChainObserver.confirm_migration)."""
        return ev.issue_confirmed_migration_transaction(
            self, txid, required_depth, network=self.network,
            expected=expected)
