# Independent reference implementation, kept for the
# cross-implementation interop tests in tests/test_interop.py.
"""XMSS-SHA2_10_256 orchestration (RFC 8391) around an RFC-compatible WOTS+.

Security invariants:
* An XMSS leaf/index is consumed at most once. Reserve it durably BEFORE signing.
* A reservation is burned even if signing crashes; gaps are safe, reuse is not.
* State-store rollback resistance is an external requirement. This module does not
  pretend that an in-memory counter or ordinary file provides it.
* WOTS+ adapters MUST implement RFC 8391 WOTS+ exactly, including address use.
* Python execution is not constant-time; do not use this as a hardened signer.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Protocol, Callable
import hashlib

N = 32
W = 16
H = 10
LEN1 = 64
LEN2 = 3
LEN = LEN1 + LEN2
MAX_INDEX = 1 << H


def _u32(x: int) -> bytes:
    if not 0 <= x < 1 << 32: raise ValueError("u32 out of range")
    return x.to_bytes(4, "big")

def _u64(x: int) -> bytes:
    if not 0 <= x < 1 << 64: raise ValueError("u64 out of range")
    return x.to_bytes(8, "big")

def _to_byte(x: int, n: int = N) -> bytes:
    if not 0 <= x < 1 << (8*n): raise ValueError("integer does not fit")
    return x.to_bytes(n, "big")

def sha256(b: bytes) -> bytes: return hashlib.sha256(b).digest()

@dataclass(frozen=True)
class Address:
    """RFC 8391 32-byte address: layer(4), tree(8), type(4), ots(4), chain(4), hash(4), keyAndMask(4)."""
    layer: int = 0
    tree: int = 0
    typ: int = 0
    ots: int = 0
    chain: int = 0
    hash: int = 0
    key_and_mask: int = 0
    def encode(self) -> bytes:
        return (_u32(self.layer) + _u64(self.tree) + _u32(self.typ) + _u32(self.ots)
                + _u32(self.chain) + _u32(self.hash) + _u32(self.key_and_mask))
    def with_fields(self, **kw) -> "Address":
        d = self.__dict__.copy(); d.update(kw); return Address(**d)

# RFC 8391 randomized hash functions. pub_seed is the key for PRF.
def prf(key: bytes, input_: bytes) -> bytes:
    if len(key) != N: raise ValueError("PRF key must be 32 bytes")
    return sha256(_to_byte(3) + key + input_)

def _key_mask(pub_seed: bytes, addr: Address, selector: int) -> bytes:
    return prf(pub_seed, addr.with_fields(key_and_mask=selector).encode())

def f_hash(pub_seed: bytes, addr: Address, x: bytes) -> bytes:
    if len(x) != N: raise ValueError("F input must be 32 bytes")
    key = _key_mask(pub_seed, addr, 0); mask = _key_mask(pub_seed, addr, 1)
    return sha256(_to_byte(0) + key + bytes(a ^ b for a,b in zip(x, mask)))

def h_hash(pub_seed: bytes, addr: Address, left: bytes, right: bytes) -> bytes:
    if len(left) != N or len(right) != N: raise ValueError("H inputs must be 32 bytes")
    key = _key_mask(pub_seed, addr, 0)
    m0 = _key_mask(pub_seed, addr, 1); m1 = _key_mask(pub_seed, addr, 2)
    masked = bytes(a ^ b for a,b in zip(left,m0)) + bytes(a ^ b for a,b in zip(right,m1))
    return sha256(_to_byte(1) + key + masked)

def h_msg(r: bytes, root: bytes, idx: int, msg: bytes) -> bytes:
    """RFC 8391 H_msg for n=32; index is encoded as n-byte toByte."""
    if len(r) != N or len(root) != N: raise ValueError("bad H_msg input")
    return sha256(_to_byte(2) + r + root + _to_byte(idx) + msg)

def ltree(pub_seed: bytes, ots_idx: int, wots_pk: bytes) -> bytes:
    """RFC L-tree compression of 67 WOTS+ n-byte elements."""
    if len(wots_pk) != LEN * N: raise ValueError(f"WOTS+ public key must be {LEN*N} bytes")
    nodes = [wots_pk[i:i+N] for i in range(0, len(wots_pk), N)]
    height = 0
    while len(nodes) > 1:
        nxt = []
        for j in range(0, len(nodes)-1, 2):
            a = Address(typ=1, ots=ots_idx, chain=height, hash=j//2)
            nxt.append(h_hash(pub_seed, a, nodes[j], nodes[j+1]))
        if len(nodes) & 1: nxt.append(nodes[-1])
        nodes = nxt; height += 1
    return nodes[0]

def _tree_parent(pub_seed: bytes, height: int, parent_index: int, left: bytes, right: bytes) -> bytes:
    a = Address(typ=2, chain=height, hash=parent_index)
    return h_hash(pub_seed, a, left, right)

class WOTS(Protocol):
    def wots_keygen(self, seed_material: bytes, address: bytes) -> tuple[bytes, bytes]: ...
    def wots_sign(self, msg: bytes, sk: bytes, address: bytes) -> bytes: ...
    def wots_verify(self, msg: bytes, sig: bytes, pk: bytes, address: bytes) -> bool: ...

@dataclass
class XMSSPrivateKey:
    secret_seed: bytes
    sk_prf: bytes
    pub_seed: bytes
    root: bytes
    # Retain nodes for authentication paths. Protect this structure as secret metadata.
    levels: list[list[bytes]]

@dataclass(frozen=True)
class XMSSPublicKey:
    root: bytes
    pub_seed: bytes

class IndexStore(Protocol):
    def reserve_index(self, key_id: bytes, limit: int) -> int:
        """Atomically return and permanently consume next index; fail if exhausted."""
        ...

class InMemoryIndexStore:
    """TEST ONLY. Not rollback resistant, durable, or safe across processes."""
    def __init__(self): self._next: dict[bytes,int] = {}
    def reserve_index(self, key_id: bytes, limit: int) -> int:
        i = self._next.get(key_id, 0)
        if i >= limit: raise RuntimeError("XMSS key exhausted")
        self._next[key_id] = i + 1
        return i

def _leaf(wots: WOTS, secret_seed: bytes, pub_seed: bytes, idx: int) -> bytes:
    ots_addr = Address(typ=0, ots=idx).encode()
    # Per-leaf seed derivation is domain-separated and deterministic.
    leaf_seed = prf(secret_seed, b"XMSS-WOTS-SEED" + ots_addr)
    pk, _sk = wots.wots_keygen(leaf_seed, ots_addr)
    return ltree(pub_seed, idx, pk)

def xmss_keygen(wots: WOTS, secret_seed: bytes, sk_prf: bytes, pub_seed: bytes) -> tuple[XMSSPrivateKey, XMSSPublicKey]:
    """Build the full 2^10-leaf tree and return private/public key material.

    The WOTS adapter must be RFC-compatible. Private seeds must be independently
    generated 32-byte CSPRNG values and stored encrypted outside this module.
    """
    if any(len(x) != N for x in (secret_seed, sk_prf, pub_seed)): raise ValueError("seeds must be 32 bytes")
    leaves = [_leaf(wots, secret_seed, pub_seed, i) for i in range(MAX_INDEX)]
    levels = [leaves]
    for height in range(H):
        prev = levels[-1]; cur = []
        for j in range(0, len(prev), 2): cur.append(_tree_parent(pub_seed, height, j//2, prev[j], prev[j+1]))
        levels.append(cur)
    root = levels[-1][0]
    return XMSSPrivateKey(secret_seed, sk_prf, pub_seed, root, levels), XMSSPublicKey(root, pub_seed)

def _auth_path(levels: list[list[bytes]], idx: int) -> list[bytes]:
    out=[]; j=idx
    for level in range(H): out.append(levels[level][j ^ 1]); j >>= 1
    return out

def xmss_sign(wots: WOTS, private: XMSSPrivateKey, message: bytes, state: IndexStore) -> bytes:
    """Reserve first, then sign. A crash after reservation burns the leaf safely.

    The state namespace is derived from the public root and public seed, so callers
    cannot accidentally restart the same XMSS key under a different caller-supplied ID.
    The external store must still enforce atomic, durable, anti-rollback reservations.
    """
    key_id = sha256(b"XMSS-STATE-ID-V1" + private.root + private.pub_seed)
    idx = state.reserve_index(key_id, MAX_INDEX)  # MUST be durable/atomic in production.
    if not 0 <= idx < MAX_INDEX: raise RuntimeError("invalid state-store index; fail closed")
    r = prf(private.sk_prf, _to_byte(idx))
    digest = h_msg(r, private.root, idx, message)
    addr = Address(typ=0, ots=idx).encode()
    leaf_seed = prf(private.secret_seed, b"XMSS-WOTS-SEED" + addr)
    _pk, wots_sk = wots.wots_keygen(leaf_seed, addr)
    sig = wots.wots_sign(digest, wots_sk, addr)
    path = _auth_path(private.levels, idx)
    if len(sig) != LEN*N: raise ValueError("WOTS adapter returned unexpected signature length")
    return _u32(idx) + r + sig + b"".join(path)

def xmss_verify(wots: WOTS, public: XMSSPublicKey, message: bytes, signature: bytes) -> bool:
    """Verify RFC-shaped XMSS signature; malformed inputs return False."""
    expected = 4 + N + LEN*N + H*N
    if len(signature) != expected or len(public.root) != N or len(public.pub_seed) != N: return False
    idx = int.from_bytes(signature[:4], "big")
    if idx >= MAX_INDEX: return False
    r = signature[4:4+N]; p = 4+N
    wsig = signature[p:p+LEN*N]; p += LEN*N
    auth = [signature[p+i*N:p+(i+1)*N] for i in range(H)]
    digest = h_msg(r, public.root, idx, message)
    addr = Address(typ=0, ots=idx).encode()
    # Recover WOTS public key from signature. Adapter API exposes verify only,
    # so it must additionally provide wots_pk_from_sig(msg,sig,address), or this
    # module cannot compute the XMSS leaf. See adapter contract below.
    recover = getattr(wots, "wots_pk_from_sig", None)
    if recover is None: raise NotImplementedError("WOTS adapter must implement wots_pk_from_sig")
    pk = recover(digest, wsig, addr)
    if not isinstance(pk, bytes) or len(pk) != LEN*N: return False
    node = ltree(public.pub_seed, idx, pk)
    j = idx
    for height, sibling in enumerate(auth):
        parent = j >> 1
        if j & 1: node = _tree_parent(public.pub_seed, height, parent, sibling, node)
        else: node = _tree_parent(public.pub_seed, height, parent, node, sibling)
        j >>= 1
    return node == public.root
