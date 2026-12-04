"""XMSS (RFC 8391) - the long-term PQ credential for this shield.

Bare WOTS+ is a single-use credential: one key, one signature,
ever. That is the wrong shape for an ownership identity that has
to live for years. XMSS turns 2^h WOTS+ key pairs into one
stateful many-time signature scheme under a single 32-byte
public root: h = 10 (1,024 leaves), SHA-256 throughout.

Provenance and integration: the orchestration in this module -
the typed RFC 8391 addresses, H_msg with its per-signature
randomiser, the masked H function for L-tree and Merkle tree
hashing, and the reserve-before-sign flow - was contributed by
the external review seat in round 1 (verbatim original in
seat_code/seat_xmss.py) and adopted after it passed the same
test battery as the in-house implementation it replaced; see
WAR_ROOM.md, "Seat code integration". Two integration changes
were made, both required by the seat's own README:

* The seat's code could not run: it needs a WOTS+ adapter
  implementing wots_pk_from_sig with exact RFC address
  semantics. That adapter is shield.wots_adapter, built on
  address-aware, digest-mode operations added to shield.wots.
* Its InMemoryIndexStore is explicitly test-only. Production
  index reservation here uses the durable, hash-chained,
  fsync'd reservation journal from shield.stateful (the same
  store as the one-time ring), exposed through
  JournalIndexStore. A crash after reservation burns the
  leaf; reuse is what must never happen.

Key derivation: an XMSS key pair is derived from one 32-byte
master seed by domain-separated hashing into the three RFC
seeds (secret seed, SK PRF, public seed). Leaf WOTS+ seeds are
derived per leaf exactly as in the seat's orchestration.

SLH-DSA (stateless) is the documented future alternative; see
WAR_ROOM.md finding 4 for why it is deferred, not
half-implemented.

WARNING: pure Python, not constant-time. Verification and
research use; production custody needs a hardened signer.

Wire format (round 2, P1-10): every signature produced here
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
stated precisely (round 2, P1-10):

* Parameter pinning: the construction's parameters match the
  RFC 8391 XMSS-SHA2_10_256 parameter set (n=32, w=16,
  len=67, h=10) and are pinned by tests.
* Self-consistency: sign/verify round-trips across leaves,
  and rejection of wrong messages, wrong roots, and mutated
  signature/auth-path bytes (tests/test_xmss.py).
* Cross-implementation agreement: this orchestration and the
  WOTS+ adapter it runs on were checked against each other
  and against the in-house implementation they replaced
  (tests/test_seat_interop.py) - two independent code paths
  agreeing byte-for-byte on hashes and signatures.
* NOT claimed: conformance against the RFC 8391 printed test
  vectors. Those vectors are not reproduced here (a vector
  typed from memory would be worse than none), so RFC
  conformance rests on the structural and cross-implementation
  evidence above, and the docs say so wherever it matters.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Optional

from . import wots
from .stateful import ReservationJournal, _FileLock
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
    "verify", "signature_leaf_index",
]


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _u32(x: int) -> bytes:
    return x.to_bytes(4, "big")


def _to_byte(x: int, n: int = N) -> bytes:
    return x.to_bytes(n, "big")


# ---- RFC 8391 addresses and randomised hash functions ----
# (from the seat's orchestration; see module docstring)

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
    leaf_seed = prf(secret_seed, b"XMSS-WOTS-SEED" + ots_addr)
    pk, _sk = adapter.wots_keygen(leaf_seed, ots_addr)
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
        leaf_seed = prf(private.secret_seed,
                        b"XMSS-WOTS-SEED" + addr)
        _pk, sk = self.adapter.wots_keygen(leaf_seed, addr)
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
    """Seat-orchestration verification: recover the WOTS+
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
    """The seat XMSS IndexStore protocol, backed by the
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


class XMSSSigner:
    """Stateful XMSS signing with journaled leaf indices and
    the same external state anchor / rollback detection as
    the one-time ring."""

    def __init__(self, state_path: str, master_seed: bytes,
                 anchor: dict = None, keypair: XMSSKeyPair = None):
        self.keypair = keypair if keypair is not None \
            else XMSSKeyPair(master_seed)
        self._lock_path = state_path + ".lock"
        self._journal_path = state_path + ".journal"
        self._journal = ReservationJournal(self._journal_path)
        self._journal.check_anchor(anchor)
        self._store = JournalIndexStore(self._journal)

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
        """The complete signer-state checkpoint (round 2,
        P0-4): journal fields plus this signer's XMSS root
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
