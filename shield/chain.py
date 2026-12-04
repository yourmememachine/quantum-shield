"""Chain context: network identity and the chain-observer
adapter (WAR_ROOM.md round 2, findings P0-2 and P1-6).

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
    "AnchorObservation", "StaticChainObserver",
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
    the block (height + hash) it was included in."""
    txid: str
    anchor: bytes
    block_height: int
    block_hash: str


class StaticChainObserver:
    """A chain observer backed by facts the caller supplies.

    ``anchors`` maps txid -> {"anchor": hex, "height": int,
    "block_hash": hex}. ``remove_anchor`` models a reorg that
    un-includes a transaction; ``set_height`` moves the
    observer's view of the chain tip. This is the adapter the
    test suite uses, and the shape a deployment implements
    against its own node."""

    def __init__(self, height: int = 0, anchors: dict = None):
        self._height = int(height)
        self._anchors = {}
        for txid, obs in (anchors or {}).items():
            self.add_anchor(txid, bytes.fromhex(obs["anchor"]),
                            obs["height"], obs["block_hash"])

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
            block_hash=obs["block_hash"])

    # -- fact supply (the caller's side of the adapter) --
    def set_height(self, height: int) -> None:
        self._height = int(height)

    def add_anchor(self, txid: str, anchor: bytes,
                   height: int, block_hash: str) -> None:
        self._anchors[txid] = {
            "anchor": bytes(anchor), "height": int(height),
            "block_hash": block_hash}

    def remove_anchor(self, txid: str) -> None:
        self._anchors.pop(txid, None)

    # -- evidence minting --
    def confirm_migration(self, txid: str, required_depth: int):
        """Mint a ConfirmedMigrationTransaction if the
        migration transaction is observed at >= the required
        depth, else None. This is the only constructor path
        for that evidence type: depth here is computed from
        this observer's facts, not asserted by a caller."""
        obs = self.anchor_observation(txid)
        if obs is None:
            return None
        depth = self._height - obs.block_height + 1
        if depth < int(required_depth):
            return None
        return ev.ConfirmedMigrationTransaction._mint(
            txid=txid, block_height=obs.block_height,
            block_hash=obs.block_hash, depth=depth)
