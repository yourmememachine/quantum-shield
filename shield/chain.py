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
       anchor_observation(txid, block_hash=None)
           -> AnchorObservation | None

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
    "ObserverConfigurationError", "CoreRPCError",
]


class ObserverConfigurationError(Exception):
    """The chain observer is not configured to answer the
    question it was asked - for example, a Bitcoin Core node
    without a transaction index was asked to look up a
    confirmed transaction with no block hash to locate it.
    This is a deployment error, never a chain fact: it must
    never be reported as, or confused with, the transaction
    being absent."""


class CoreRPCError(Exception):
    """The Bitcoin Core transport reported an RPC error (or
    returned a malformed result) during a lookup. An RPC
    error is not a chain fact and is never converted into
    one - in particular, never into "transaction absent",
    never into a spent outpoint, and never into a block
    height."""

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
    the block (height + hash) it was included in.

    The COMPLETE transaction shape is exposed alongside:
    ``input_outpoints`` is every input's outpoint
    (``"txid:vout"``, in transaction order) and ``outputs``
    is every output as ``(index, script_pubkey_hex, value)``
    tuples, in transaction order. Migration binding matches
    expectations against these complete sets - a tracked
    outpoint may be any input, and the destination may sit
    behind change or any other output.

    The legacy single-value fields (``source_outpoint``,
    ``destination_script_pubkey``,
    ``destination_output_index``) remain for compatibility.
    Observers fill them positionally (first input, first
    non-OP_RETURN output); consumers that bind a migration
    to an expectation must NOT trust the positions - the
    evidence issuer derives these fields from the matched
    expectation against the complete sets (see
    shield.evidence)."""
    txid: str
    anchor: bytes
    block_height: int
    block_hash: str
    source_outpoint: str = None
    destination_script_pubkey: str = None
    destination_output_index: int = None
    input_outpoints: tuple = ()
    outputs: tuple = ()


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
                    "destination_output_index"),
                input_outpoints=obs.get("input_outpoints"),
                outputs=obs.get("outputs"))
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

    def anchor_observation(self, txid: str, block_hash: str = None):
        # ``block_hash`` is accepted for protocol parity with
        # CoreObserver; a static observer's facts are already
        # located, so the hint is not needed to find them.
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
                "destination_output_index"],
            input_outpoints=obs["input_outpoints"],
            outputs=obs["outputs"])

    def outpoint_observation(self, txid: str, vout: int,
                             block_hash: str = None):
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
                   destination_output_index: int = None,
                   input_outpoints=None,
                   outputs=None) -> None:
        # Complete-shape facts: when the caller supplies only
        # the legacy single values, the complete sets are
        # synthesised from them so consumers matching against
        # the sets see the same transaction either way.
        if input_outpoints is None:
            input_outpoints = (source_outpoint,) \
                if source_outpoint is not None else ()
        if outputs is None:
            outputs = ((destination_output_index,
                        destination_script_pubkey, None),) \
                if destination_script_pubkey is not None else ()
        self._anchors[txid] = {
            "anchor": bytes(anchor), "height": int(height),
            "block_hash": block_hash,
            "source_outpoint": source_outpoint,
            "destination_script_pubkey":
                destination_script_pubkey,
            "destination_output_index": destination_output_index,
            "input_outpoints": tuple(input_outpoints),
            "outputs": tuple(
                (int(o[0]), o[1], o[2] if len(o) > 2 else None)
                for o in outputs)}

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
                    "destination_output_index"),
                input_outpoints=obs.get("input_outpoints"),
                outputs=obs.get("outputs"))

    # -- evidence issuance --
    def confirm_migration(self, txid: str, required_depth: int,
                          expected: dict = None,
                          block_hash: str = None):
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
            expected=expected, block_hash=block_hash)


class CoreObserver:
    """A chain observer backed by a Bitcoin Core node,
    through a small transport callable.

    The transport is any callable ``rpc(method, params)``
    returning the JSON-RPC result value (a dict, number or
    string). A transport signals an RPC error by raising;
    this observer converts that into :class:`CoreRPCError`
    on lookup paths - an RPC error is never converted into
    a chain fact such as "transaction absent". This package
    ships no networking: a deployment supplies a transport
    speaking to its own node (HTTP JSON-RPC, a subprocess,
    a test fixture). The observer uses ``getblockhash``
    (genesis check), ``getblockcount`` (tip height),
    ``getindexinfo`` (deployment probe, below),
    ``getrawtransaction`` (verbose; transaction existence,
    block inclusion, OP_RETURN payload, and the complete
    input/output sets - including each output's actual
    scriptPubKey) and ``gettxout`` (outpoint unspent check).

    **The txindex deployment contract.** On a default Core
    node (no ``-txindex``), ``getrawtransaction`` without a
    block hash only finds transactions the node has another
    reason to know - mempool and wallet transactions - so a
    confirmed anchor transaction can be missed entirely,
    and "not found" would be indistinguishable from a
    configuration gap. This observer therefore does not
    assume a transaction index:

    * On first lookup it probes ``getindexinfo`` and
      records whether a txindex is present. Core omits
      indexes that are not running from the reply's map
      (an absent ``txindex`` entry is the default node's
      answer), and a present entry has a fixed shape - an
      object with a boolean ``synced`` and an integer
      ``best_block_height``. The probe validates that
      shape exactly: a present entry of any other form
      raises :class:`ObserverConfigurationError` rather
      than being read by truthiness, and an index that
      has not finished syncing counts as unavailable,
      because lookups against it can miss confirmed
      transactions.
    * With a txindex, plain lookups are used.
    * Without one, a lookup needs a block hash - supplied
      per call (``anchor_observation(txid, block_hash)``,
      ``outpoint_observation(txid, vout, block_hash)``,
      ``confirm_migration(..., block_hash=...)``) or
      registered ahead of time (the ``block_hash_hints``
      constructor mapping, or ``set_block_hash_hint``) -
      and passes it to ``getrawtransaction``, which locates
      any transaction in that block with no index at all.
    * Without a txindex AND without a block hash for the
      transaction, the lookup raises
      :class:`ObserverConfigurationError`. It never returns
      None for that case: a configuration-caused miss must
      never look like a genuinely absent transaction.

    **Errors are never chain facts.** Every chain-fact
    lookup runs on a strict transport path: a transport
    exception or a malformed result raises
    :class:`CoreRPCError`, and no failure is ever converted
    into a plausible-looking fact. ``current_height`` in
    particular never substitutes a default for an unknown
    tip: every confirmation depth in this package is
    computed from the tip and an inclusion height, so a
    fabricated tip fabricates depths - the failure mode
    this contract exists to exclude is a failed
    ``getblockcount`` quietly becoming height 0, from
    which an inclusion height (tip - confirmations + 1)
    is then derived and a claim can appear to satisfy a
    depth threshold it has not met. The only None results
    are genuine absences the node itself reports in that
    form: ``getrawtransaction`` returning null for an
    unknown transaction, and ``gettxout`` returning null
    for a spent or unknown outpoint. A transport EXCEPTION
    on ``gettxout`` raises - it is not a spent verdict.

    There is deliberately no block-scanning discovery path:
    the primitives this observer is built on cannot locate
    an unknown transaction's block without an index, and
    pretending otherwise would be dishonest. The block hash
    is part of the observation context a deployment already
    has - it recorded the anchor transaction's inclusion, or
    obtained the hash from its wallet, an explorer export,
    or a peer observer.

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

    def __init__(self, transport, network: str = "mainnet",
                 block_hash_hints: dict = None):
        if network not in NETWORKS:
            raise ValueError("unknown network %r" % (network,))
        self._rpc = transport
        self.network = network
        self._block_hash_hints = dict(block_hash_hints or {})
        self._txindex = None        # probed lazily, then cached
        genesis = self._call("getblockhash", [0])
        if not isinstance(genesis, str) \
                or genesis != GENESIS_HASHES[network]:
            raise ValueError(
                "node genesis block %r does not match network "
                "%r (%s): refusing to observe the wrong chain"
                % (genesis, network, GENESIS_HASHES[network]))

    # -- deployment configuration --
    def set_block_hash_hint(self, txid: str,
                            block_hash: str) -> None:
        """Register the block a transaction was included in,
        so lookups for it work on a node with no transaction
        index."""
        self._block_hash_hints[txid] = block_hash

    def txindex_available(self) -> bool:
        """Whether the node reports a usable transaction
        index. Probed once via ``getindexinfo`` and cached.
        Raises ObserverConfigurationError when the probe
        itself fails or the reply's txindex entry is
        malformed: an observer that cannot establish its
        own mode must not guess one.

        Core's reply is a map of the indexes that are
        running; a default node simply has no ``txindex``
        entry, and that absence is the answer. A present
        entry is an object of one fixed shape -
        ``{"synced": bool, "best_block_height": int}`` -
        and anything else (a null, a string, a number, an
        object missing those fields or carrying them in
        the wrong types) is malformed, never read by
        truthiness. An entry reporting ``synced: false``
        counts as unavailable: the index exists but has
        not caught up, so plain lookups against it could
        miss confirmed transactions exactly as if it were
        absent."""
        if self._txindex is None:
            try:
                info = self._rpc("getindexinfo", [])
            except Exception as exc:
                raise ObserverConfigurationError(
                    "getindexinfo probe failed (%s): cannot "
                    "establish whether this node has a "
                    "transaction index, so transaction lookups "
                    "cannot be trusted" % (exc,)) from exc
            if not isinstance(info, dict):
                raise ObserverConfigurationError(
                    "getindexinfo returned %r, not an index "
                    "map: cannot establish whether this node "
                    "has a transaction index" % (info,))
            if "txindex" not in info:
                self._txindex = False
                return self._txindex
            entry = info["txindex"]
            synced = entry.get("synced") \
                if isinstance(entry, dict) else None
            height = entry.get("best_block_height") \
                if isinstance(entry, dict) else None
            if not isinstance(entry, dict) \
                    or not isinstance(synced, bool) \
                    or not isinstance(height, int) \
                    or isinstance(height, bool):
                raise ObserverConfigurationError(
                    "getindexinfo txindex entry %r does not "
                    "have Core's shape (an object with a "
                    "boolean 'synced' and an integer "
                    "'best_block_height'): cannot establish "
                    "whether this node has a transaction "
                    "index" % (entry,))
            self._txindex = synced
        return self._txindex

    # -- transport --
    def _call(self, method, params):
        """One strict JSON-RPC round trip for a chain-fact
        lookup. A transport exception becomes CoreRPCError:
        an RPC failure is not a chain fact and is never
        converted into one. The result is returned exactly
        as the node reported it; each caller validates its
        shape, and None is honoured as an answer only where
        the method itself reports absence that way
        (``getrawtransaction`` for an unknown transaction,
        ``gettxout`` for a spent or unknown outpoint)."""
        try:
            return self._rpc(method, params)
        except Exception as exc:
            raise CoreRPCError(
                "%s reported an RPC error: %s"
                % (method, exc)) from exc

    @staticmethod
    def _confirmations(tx, txid):
        """A transaction result's confirmation count,
        validated: a missing count means the transaction is
        not in a block (0); a malformed one is an RPC-layer
        failure, not a number to compute depths from."""
        raw = tx.get("confirmations", 0)
        if isinstance(raw, bool) or not isinstance(raw, int) \
                or raw < 0:
            raise CoreRPCError(
                "getrawtransaction(%s) returned a malformed "
                "confirmation count: %r" % (txid, raw))
        return raw

    def _resolve_block_hash(self, txid, block_hash):
        if block_hash is not None:
            return block_hash
        return self._block_hash_hints.get(txid)

    def _raw_tx(self, txid, block_hash=None):
        """Fetch one transaction under the deployment
        contract: txindex -> plain lookup; no txindex ->
        block-hash lookup; neither -> ObserverConfiguration
        Error. A transport-raised RPC error becomes
        CoreRPCError (via the strict ``_call`` path).
        Returns the transaction dict, or None only when the
        node genuinely reports no such transaction in the
        searched scope."""
        hint = self._resolve_block_hash(txid, block_hash)
        if self.txindex_available():
            params = [txid, True] + ([hint] if hint else [])
        elif hint is not None:
            params = [txid, True, hint]
        else:
            raise ObserverConfigurationError(
                "this node has no transaction index and no "
                "block hash is known for transaction %s: a "
                "plain getrawtransaction would only search "
                "the mempool and could silently miss a "
                "confirmed transaction. Supply the block "
                "hash (per-call argument or block-hash hint) "
                "or run the node with -txindex" % (txid,))
        tx = self._call("getrawtransaction", params)
        if tx is None:
            return None
        if not isinstance(tx, dict):
            raise CoreRPCError(
                "getrawtransaction(%s) returned a malformed "
                "result: %r" % (txid, tx))
        return tx

    # -- observer protocol --
    def current_height(self) -> int:
        """The node's current tip height. Raises
        CoreRPCError when the lookup fails or the result is
        not a non-negative integer: the tip is never
        defaulted, because confirmation depths - and the
        inclusion heights derived as tip - confirmations
        + 1 - are computed from it. An unknown tip reported
        as 0 would fabricate a historical inclusion height
        and can overstate a claim's depth."""
        height = self._call("getblockcount", [])
        if isinstance(height, bool) \
                or not isinstance(height, int) or height < 0:
            raise CoreRPCError(
                "getblockcount returned a malformed height: "
                "%r" % (height,))
        return height

    def anchor_observation(self, txid: str, block_hash: str = None):
        from .commitment import parse_op_return_script
        tx = self._raw_tx(txid, block_hash)
        if tx is None or "blockhash" not in tx:
            return None
        anchor = None
        destination_script = None
        destination_index = None
        outputs = []
        for i, out in enumerate(tx.get("vout", [])):
            script_hex = out.get("scriptPubKey", {}).get("hex")
            outputs.append((i, script_hex, out.get("value")))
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
        confirmations = self._confirmations(tx, txid)
        if confirmations < 1:
            return None
        height = self.current_height() - confirmations + 1
        input_outpoints = tuple(
            "%s:%d" % (vin["txid"], int(vin["vout"]))
            for vin in tx.get("vin", []) if "txid" in vin)
        return AnchorObservation(
            txid=txid, anchor=anchor, block_height=height,
            block_hash=tx["blockhash"],
            source_outpoint=input_outpoints[0]
            if input_outpoints else None,
            destination_script_pubkey=destination_script,
            destination_output_index=destination_index,
            input_outpoints=input_outpoints,
            outputs=tuple(outputs))

    def outpoint_observation(self, txid: str, vout: int,
                             block_hash: str = None):
        tx = self._raw_tx(txid, block_hash)
        if tx is None or "blockhash" not in tx:
            return None
        # Strict path: a gettxout transport exception
        # raises CoreRPCError via _call. Only the node's
        # own null answer means "spent or unknown" - an
        # exception must never be read as a spent verdict.
        unspent = self._call("gettxout", [txid, int(vout), True])
        if unspent is not None and not isinstance(unspent, dict):
            raise CoreRPCError(
                "gettxout(%s, %d) returned a malformed "
                "result: %r" % (txid, int(vout), unspent))
        confirmations = self._confirmations(tx, txid)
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
                          expected: dict = None,
                          block_hash: str = None):
        """Issue a ConfirmedMigrationTransaction from this
        node's live observation of ``txid`` (see
        StaticChainObserver.confirm_migration)."""
        return ev.issue_confirmed_migration_transaction(
            self, txid, required_depth, network=self.network,
            expected=expected, block_hash=block_hash)
