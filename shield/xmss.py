"""XMSS (RFC 8391) - the long-term PQ credential for this shield.

Bare WOTS+ is a single-use credential: one key, one signature,
ever. That is the wrong shape for an ownership identity that has
to live for years. XMSS turns 2^h WOTS+ key pairs into one
stateful many-time signature scheme under a single 32-byte
public root: h = 10 (1,024 leaves), SHA-256 throughout.

Design and integration: the orchestration in this module -
the typed RFC 8391 addresses, H_msg with its per-signature
randomiser, the masked H function for L-tree and Merkle tree
hashing, and the reserve-before-sign flow - follows an
independently written reference implementation kept under
tests/ (reference_xmss), against which this module is
cross-checked byte-for-byte. Two integration points matter:

* The orchestration needs a WOTS+ adapter implementing
  wots_pk_from_sig with exact RFC address semantics. That
  adapter is shield.wots_adapter, built on address-aware,
  digest-mode operations added to shield.wots.
* An in-memory index store is test-only by construction.
  Production index reservation here uses the durable,
  hash-chained, fsync'd reservation journal from
  shield.stateful (the same store as the one-time ring),
  exposed through JournalIndexStore. A crash after
  reservation burns the leaf; reuse is what must never
  happen.

Key derivation: an XMSS key pair is derived from one 32-byte
master seed by domain-separated hashing into the three RFC
seeds (secret seed, SK PRF, public seed). Each leaf's WOTS+
key is then expanded from the secret seed with PRF_keygen
exactly as in RFC 8391: no intermediate per-leaf seed step,
the public seed inside the PRF input, and the keygen padding
(toByte(4, 32)) separating key generation from the general
PRF. An earlier revision of this module derived a per-leaf
seed first and expanded elements with the general PRF; that
construction was not RFC 8391 and its keys and signatures are
not compatible with this revision (see SHIELD.md).

SLH-DSA (stateless) is the documented future alternative;
it is deferred rather than half-implemented: a stateless
credential is a separate design, with its own parameter
set and its own evidence bar.

WARNING: pure Python, not constant-time. Verification and
research use; production custody needs a hardened signer.

Wire format: every signature produced here
carries a parameter-set header - one length byte plus the
ASCII identifier ``XMSS-SHA2_10_256`` - before the RFC-shaped
body (index || r || WOTS+ signature || auth path). The header
pins the exact parameter set in the wire format itself: a
signature made under any other parameter set (different
height, different hash) is rejected at the header, not merely
by failing to verify. The public key stays the RFC shape
(root || public seed); the parameter set is also named by
``PARAMETER_SET_ID`` for out-of-band pinning.

Evidence status - what backs the claim "this is XMSS",
stated precisely:

* Parameter pinning: the construction's parameters match the
  RFC 8391 XMSS-SHA2_10_256 parameter set (n=32, w=16,
  len=67, h=10) and are pinned by tests.
* Self-consistency: sign/verify round-trips across leaves,
  and rejection of wrong messages, wrong roots, and mutated
  signature/auth-path bytes (tests/test_xmss.py).
* Cross-implementation agreement: this orchestration and the
  WOTS+ adapter it runs on were checked against an
  independently written reference implementation
  (tests/test_interop.py) - two independent code paths
  agreeing byte-for-byte on hashes and signatures.
* Conformance fixtures: outputs of the reference C
  implementation of RFC 8391 for this parameter set - the
  public root, individual leaves, and complete signature
  bodies for fixed seed material - are pinned as constants
  in tests/test_xmss_conformance.py, and this implementation
  must reproduce them byte-for-byte and verify the
  reference-produced signatures. That is the evidence for
  calling the construction RFC 8391 XMSS-SHA2_10_256; the
  RFC's own printed test vectors are a separate artefact and
  are not reproduced here.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from typing import List, Optional

from . import wots
from .stateful import (ReservationJournal, StateIntegrityError,
                       _FileLock, _fsync_dir)
from .wots_adapter import WotsAdapter

HEIGHT = 10
LEAVES = 1 << HEIGHT
N = 32

# The exact parameter set, pinned in the wire format.
PARAMETER_SET_ID = "XMSS-SHA2_10_256"
_SIG_HEADER = bytes([len(PARAMETER_SET_ID)]) \
    + PARAMETER_SET_ID.encode("ascii")
SIG_BODY_SIZE = 4 + N + wots.LEN * wots.N + HEIGHT * N  # 2500
SIG_SIZE = len(_SIG_HEADER) + SIG_BODY_SIZE

__all__ = [
    "HEIGHT", "LEAVES", "SIG_SIZE", "SIG_BODY_SIZE",
    "PARAMETER_SET_ID", "Address", "XMSSKeyPair",
    "XMSSSigner", "JournalIndexStore", "keygen", "sign",
    "verify", "signature_leaf_index", "verify_signer_checkpoint",
]


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _u32(x: int) -> bytes:
    return x.to_bytes(4, "big")


def _to_byte(x: int, n: int = N) -> bytes:
    return x.to_bytes(n, "big")


# ---- RFC 8391 addresses and randomised hash functions ----
# (orchestration as described in the module docstring)

@dataclass(frozen=True)
class Address:
    """RFC 8391 32-byte address: layer(4), tree(8), type(4),
    ots(4), chain(4), hash(4), keyAndMask(4)."""
    layer: int = 0
    tree: int = 0
    typ: int = 0
    ots: int = 0
    chain: int = 0
    hash: int = 0
    key_and_mask: int = 0

    def encode(self) -> bytes:
        return (_u32(self.layer) + self.tree.to_bytes(8, "big")
                + _u32(self.typ) + _u32(self.ots)
                + _u32(self.chain) + _u32(self.hash)
                + _u32(self.key_and_mask))

    def with_fields(self, **kw) -> "Address":
        d = dict(self.__dict__)
        d.update(kw)
        return Address(**d)


def prf(key: bytes, input_: bytes) -> bytes:
    return _sha256(_to_byte(3) + key + input_)


def _key_mask(pub_seed: bytes, addr: Address, selector: int) -> bytes:
    return prf(pub_seed,
               addr.with_fields(key_and_mask=selector).encode())


def h_hash(pub_seed: bytes, addr: Address, left: bytes,
           right: bytes) -> bytes:
    key = _key_mask(pub_seed, addr, 0)
    m0 = _key_mask(pub_seed, addr, 1)
    m1 = _key_mask(pub_seed, addr, 2)
    masked = bytes(a ^ b for a, b in zip(left, m0)) \
        + bytes(a ^ b for a, b in zip(right, m1))
    return _sha256(_to_byte(1) + key + masked)


def h_msg(r: bytes, root: bytes, idx: int, msg: bytes) -> bytes:
    """RFC 8391 H_msg: SHA256(toByte(2) || r || root ||
    toByte(idx) || msg)."""
    return _sha256(_to_byte(2) + r + root + _to_byte(idx) + msg)


def ltree(pub_seed: bytes, ots_idx: int, wots_pk: bytes) -> bytes:
    if len(wots_pk) != wots.LEN * N:
        raise ValueError("WOTS+ public key must be %d bytes"
                         % (wots.LEN * N))
    nodes = [wots_pk[i:i + N] for i in range(0, len(wots_pk), N)]
    height = 0
    while len(nodes) > 1:
        nxt = []
        for j in range(0, len(nodes) - 1, 2):
            a = Address(typ=1, ots=ots_idx, chain=height,
                        hash=j // 2)
            nxt.append(h_hash(pub_seed, a, nodes[j], nodes[j + 1]))
        if len(nodes) & 1:
            nxt.append(nodes[-1])
        nodes = nxt
        height += 1
    return nodes[0]


def _tree_parent(pub_seed: bytes, height: int, parent_index: int,
                 left: bytes, right: bytes) -> bytes:
    a = Address(typ=2, chain=height, hash=parent_index)
    return h_hash(pub_seed, a, left, right)


def _leaf(adapter: WotsAdapter, secret_seed: bytes,
          pub_seed: bytes, idx: int) -> bytes:
    ots_addr = Address(typ=0, ots=idx).encode()
    pk, _sk = adapter.wots_keygen(secret_seed, ots_addr)
    return ltree(pub_seed, idx, pk)


def _auth_path(levels, idx: int):
    out = []
    j = idx
    for _level in range(HEIGHT):
        out.append(levels[_level][j ^ 1])
        j >>= 1
    return out


@dataclass
class _Private:
    secret_seed: bytes
    sk_prf: bytes
    pub_seed: bytes
    root: bytes
    levels: List[List[bytes]]


def _derive_seeds(master_seed: bytes):
    secret_seed = _sha256(b"QS-XMSS-SECRET-SEED" + master_seed)
    sk_prf = _sha256(b"QS-XMSS-SK-PRF" + master_seed)
    pub_seed = _sha256(b"QS-XMSS-PUBSEED" + master_seed)
    return secret_seed, sk_prf, pub_seed


class XMSSKeyPair:
    """An XMSS key pair derived from a 32-byte master seed.
    The Merkle tree (1,024 leaves) is built lazily on first
    use and cached."""

    def __init__(self, master_seed: bytes):
        if len(master_seed) != 32:
            raise ValueError("XMSS master seed must be 32 bytes")
        self._seed = master_seed
        (self._secret_seed, self._sk_prf,
         self.pub_seed) = _derive_seeds(master_seed)
        self.adapter = WotsAdapter(self.pub_seed)
        self._private: Optional[_Private] = None

    def _build(self) -> _Private:
        if self._private is None:
            leaves = [_leaf(self.adapter, self._secret_seed,
                            self.pub_seed, i)
                      for i in range(LEAVES)]
            levels = [leaves]
            for height in range(HEIGHT):
                prev = levels[-1]
                levels.append([
                    _tree_parent(self.pub_seed, height, j // 2,
                                 prev[j], prev[j + 1])
                    for j in range(0, len(prev), 2)])
            self._private = _Private(
                self._secret_seed, self._sk_prf, self.pub_seed,
                levels[-1][0], levels)
        return self._private

    @property
    def root(self) -> bytes:
        return self._build().root

    @property
    def public_key(self) -> bytes:
        """XMSS public key: root (32B) || public seed (32B)."""
        return self.root + self.pub_seed

    def sign_at_index(self, message: bytes, idx: int) -> bytes:
        """Low-level sign with an explicitly chosen leaf. The
        caller owns one-time discipline for the leaf; production
        code must use XMSSSigner, which reserves leaves in the
        journal before signing."""
        private = self._build()
        if not (0 <= idx < LEAVES):
            raise ValueError("leaf index out of range")
        r = prf(private.sk_prf, _to_byte(idx))
        digest = h_msg(r, private.root, idx, message)
        addr = Address(typ=0, ots=idx).encode()
        _pk, sk = self.adapter.wots_keygen(private.secret_seed,
                                           addr)
        sig = self.adapter.wots_sign(digest, sk, addr)
        path = _auth_path(private.levels, idx)
        return _SIG_HEADER + _u32(idx) + r + sig \
            + b"".join(path)


def keygen(master_seed: bytes) -> XMSSKeyPair:
    return XMSSKeyPair(master_seed)


def sign(message: bytes, keypair: XMSSKeyPair,
         leaf_index: int) -> bytes:
    return keypair.sign_at_index(message, leaf_index)


def signature_leaf_index(signature: bytes) -> int:
    """The leaf index a signature claims, or -1 if the
    signature does not carry this parameter set's header."""
    if not signature.startswith(_SIG_HEADER):
        return -1
    body = signature[len(_SIG_HEADER):]
    if len(body) < 4:
        return -1
    return int.from_bytes(body[:4], "big")


def verify(message: bytes, signature: bytes,
           public_key: bytes) -> bool:
    """XMSS verification: recover the WOTS+
    public key from the signature via the adapter, compress
    with the L-tree, walk the authentication path to the
    root. Malformed inputs return False - including any
    signature whose parameter-set header is missing or names
    a different parameter set."""
    if len(public_key) != 64 or len(signature) != SIG_SIZE:
        return False
    if not signature.startswith(_SIG_HEADER):
        return False
    signature = signature[len(_SIG_HEADER):]
    root, pub_seed = public_key[:32], public_key[32:]
    idx = int.from_bytes(signature[:4], "big")
    if idx >= LEAVES:
        return False
    r = signature[4:4 + N]
    p = 4 + N
    wsig = signature[p:p + wots.LEN * N]
    p += wots.LEN * N
    auth = [signature[p + i * N:p + (i + 1) * N]
            for i in range(HEIGHT)]
    digest = h_msg(r, root, idx, message)
    addr = Address(typ=0, ots=idx).encode()
    adapter = WotsAdapter(pub_seed)
    try:
        pk = adapter.wots_pk_from_sig(digest, wsig, addr)
    except (ValueError, Exception):
        return False
    if len(pk) != wots.LEN * N:
        return False
    node = ltree(pub_seed, idx, pk)
    j = idx
    for height, sibling in enumerate(auth):
        parent = j >> 1
        if j & 1:
            node = _tree_parent(pub_seed, height, parent,
                                sibling, node)
        else:
            node = _tree_parent(pub_seed, height, parent,
                                node, sibling)
        j >>= 1
    import hmac as _hmac
    return _hmac.compare_digest(node, root)


class JournalIndexStore:
    """The XMSS IndexStore protocol, backed by the
    durable hash-chained reservation journal (one XMSS key
    per journal, the same discipline as the one-time ring).
    reserve_index returns the smallest unused index and burns
    it in the journal before returning."""

    def __init__(self, journal: ReservationJournal):
        self._journal = journal

    def reserve_index(self, key_id: bytes, limit: int) -> int:
        used = set(self._journal.used_indices())
        nxt = 0
        while nxt in used:
            nxt += 1
        if nxt >= limit:
            raise RuntimeError("XMSS key exhausted")
        self._journal.reserve(nxt)
        return nxt


def verify_signer_checkpoint(checkpoint: dict, signer) -> None:
    """Verify a complete signer-state checkpoint AS A UNIT
    against ``signer``. Raises StateIntegrityError (or its
    RollbackDetectedError subclass) on any mismatch; returns
    None only when every field checks out together:

    * the journal's historical prefix at the checkpoint's
      entry count - head hash and state-anchor digest
      recomputed from that prefix must equal the recorded
      values (the journal check, as before);
    * the recorded XMSS public root equals THIS signer's
      keypair root - a checkpoint minted under a different
      XMSS identity is rejected, however consistent its
      journal fields are;
    * the recorded leaf index is consistent with the
      journal's reservation history for this signer: it is
      exactly the index reserved by the checkpoint's last
      journal entry (-1 when the count is zero);
    * the recorded entry count does not exceed the live
      journal (a short journal is a rollback and the prefix
      check fails closed on it).

    Verifying the fields separately is not equivalent: a
    checkpoint is a claim about one signer at one moment,
    and it is verified as one."""
    if not isinstance(checkpoint, dict):
        raise StateIntegrityError(
            "signer-state checkpoint is not an object")
    required = ("journal_entry_count", "journal_head_hash",
                "state_anchor_digest", "xmss_public_root",
                "xmss_leaf_index")
    for name in required:
        if name not in checkpoint:
            raise StateIntegrityError(
                "signer-state checkpoint is missing %s" % name)
    journal = signer._journal
    journal.reload()
    count = checkpoint["journal_entry_count"]
    if not isinstance(count, int) or isinstance(count, bool) \
            or count < 0:
        raise StateIntegrityError(
            "checkpoint journal_entry_count is not a "
            "non-negative integer")
    # Journal prefix + digest (fails closed on rollback and
    # on any prefix rewrite).
    journal.check_anchor({
        "entries": count,
        "head": checkpoint["journal_head_hash"],
        "digest": checkpoint["state_anchor_digest"]})
    # Identity binding: the root must be THIS signer's.
    if checkpoint["xmss_public_root"] != signer.keypair.root.hex():
        raise StateIntegrityError(
            "checkpoint XMSS public root %s does not match "
            "this signer's root %s: the checkpoint was minted "
            "under a different XMSS identity"
            % (checkpoint["xmss_public_root"],
               signer.keypair.root.hex()))
    # Leaf consistency with the reservation history.
    leaf = checkpoint["xmss_leaf_index"]
    if count == 0:
        expected_leaf = -1
    else:
        expected_leaf = journal.reserved_index_at(count)
    if leaf != expected_leaf:
        raise StateIntegrityError(
            "checkpoint leaf index %r is inconsistent with "
            "the journal's reservation history at entry %d "
            "(expected %d)" % (leaf, count, expected_leaf))


class XMSSSigner:
    """Stateful XMSS signing with journaled leaf indices and
    the same external state anchor / rollback detection as
    the one-time ring.

    Reopening discipline: once a signer's state checkpoint
    has been anchored (``note_anchored_checkpoint`` - the
    deployment step that binds the checkpoint into an
    on-chain attestation), the signer is *anchored*, and
    reopening it REQUIRES the anchored checkpoint to be
    presented via ``checkpoint=`` and verified as a unit
    (``verify_signer_checkpoint``). Reopening an anchored
    signer without its checkpoint fails closed: without the
    checkpoint there is no way to know the identity and
    journal on disk are the ones that were anchored."""

    def __init__(self, state_path: str, master_seed: bytes,
                 anchor: dict = None, keypair: XMSSKeyPair = None,
                 checkpoint: dict = None):
        self.keypair = keypair if keypair is not None \
            else XMSSKeyPair(master_seed)
        self._lock_path = state_path + ".lock"
        self._journal_path = state_path + ".journal"
        self._anchored_path = state_path \
            + ".anchored-checkpoint.json"
        self._journal = ReservationJournal(self._journal_path)
        self._journal.check_anchor(anchor)
        self._store = JournalIndexStore(self._journal)
        stored = self._load_anchored_checkpoint()
        if checkpoint is not None:
            verify_signer_checkpoint(checkpoint, self)
            if stored is not None and int(
                    checkpoint["journal_entry_count"]) < int(
                    stored["journal_entry_count"]):
                raise StateIntegrityError(
                    "presented checkpoint is older than the "
                    "anchored checkpoint on record (%d < %d "
                    "entries): refusing to reopen below the "
                    "anchored state"
                    % (checkpoint["journal_entry_count"],
                       stored["journal_entry_count"]))
        elif stored is not None:
            raise StateIntegrityError(
                "this signer has an anchored state checkpoint "
                "on record, but none was presented on reopen: "
                "refusing to open an anchored signer without "
                "verifying its checkpoint as a unit")

    # -- anchored checkpoint record --
    def _load_anchored_checkpoint(self):
        if not os.path.exists(self._anchored_path):
            return None
        with open(self._anchored_path, "r",
                  encoding="utf-8") as fh:
            return json.load(fh)

    def note_anchored_checkpoint(self, checkpoint: dict) -> None:
        """Record ``checkpoint`` as this signer's anchored
        state checkpoint (the one bound into an on-chain
        attestation). The checkpoint is verified as a unit
        first - an unverifiable checkpoint is never
        recorded - then persisted durably. From this point
        the signer is anchored: reopening requires the
        checkpoint (see the class docstring)."""
        verify_signer_checkpoint(checkpoint, self)
        stored = self._load_anchored_checkpoint()
        if stored is not None and int(
                checkpoint["journal_entry_count"]) < int(
                stored["journal_entry_count"]):
            raise StateIntegrityError(
                "cannot anchor a checkpoint older than the "
                "one already on record")
        directory = os.path.dirname(
            os.path.abspath(self._anchored_path))
        tmp = self._anchored_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(checkpoint, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._anchored_path)
        _fsync_dir(directory)

    def state_anchor(self) -> dict:
        return self._journal.anchor()

    def next_leaf_index(self) -> int:
        used = set(self._journal.used_indices())
        nxt = 0
        while nxt in used:
            nxt += 1
        return nxt

    def preview_state_anchor(self) -> dict:
        return self._journal.preview_anchor_after(
            self.next_leaf_index())

    def state_checkpoint(self) -> dict:
        """The complete signer-state checkpoint: journal
        fields plus this signer's XMSS root
        and the leaf index its most recent signature used
        (-1 before any signature)."""
        cp = self._journal.checkpoint()
        cp["xmss_public_root"] = self.keypair.root.hex()
        used = self._journal.used_indices()
        cp["xmss_leaf_index"] = used[-1] if used else -1
        return cp

    def preview_state_checkpoint(self) -> dict:
        """The checkpoint this signer WILL have after its
        next signature - the value an attestation record
        binds before the signature exists."""
        nxt = self.next_leaf_index()
        cp = self._journal.preview_checkpoint_after(nxt)
        cp["xmss_public_root"] = self.keypair.root.hex()
        cp["xmss_leaf_index"] = nxt
        return cp

    def check_anchor(self, anchor: dict) -> None:
        self._journal.reload()
        self._journal.check_anchor(anchor)

    def used_leaves(self) -> list:
        return self._journal.used_indices()

    @property
    def public_key(self) -> bytes:
        return self.keypair.public_key

    def sign(self, message: bytes) -> bytes:
        # Reserve-before-sign, under the single-writer lock;
        # the leaf is burned in the journal before any
        # signature exists.
        key_id = _sha256(b"XMSS-STATE-ID-V1" + self.keypair.root
                         + self.keypair.pub_seed)
        with _FileLock(self._lock_path):
            self._journal.reload()
            idx = self._store.reserve_index(key_id, LEAVES)
        return self.keypair.sign_at_index(message, idx)
