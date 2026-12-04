"""secp256k1 ECDSA in pure Python (standard library only).

Implemented for exactly one purpose in this package: Bitcoin
signed-message authorisation of Attestation v2 records
(shield.attestation). The legacy key signs the attestation; the
verifier recovers the public key from the signature and checks
that its HASH160 is the one committed in the attested
scriptPubKey. This proves historical control of the Bitcoin
spending key - nothing more (see SHIELD.md).

Details:
* Curve arithmetic over the secp256k1 field, Jacobian-free affine
  formulas with modular inverses (slow, simple, auditable - this
  code signs attestations, not transactions at scale).
* RFC 6979 deterministic nonces (HMAC-SHA256), low-S normalised.
* Bitcoin signed-message format: the message hash is
  SHA256d("\\x18Bitcoin Signed Message:\\n" || varint(len) || msg),
  and the signature is the standard 65-byte recoverable signature
  (header byte 27 + recid + 4 if compressed), base64 in transit.

WARNING: this implementation is NOT constant-time (Python big
integers, affine formulas). Use it for verification,
interoperability and testing - never as a hardened production
signer holding real secrets. The same warning applies to the
review seat's implementation; both are reference code.
"""

from __future__ import annotations

import base64
import hashlib
import hmac as _hmac

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

__all__ = [
    "P", "N", "G", "privkey_to_pubkey", "pubkey_to_hash160",
    "hash160", "message_hash", "sign_message", "verify_message",
    "recover_pubkey", "ecdsa_sign_digest", "ecdsa_verify_digest",
]


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _sha256d(b: bytes) -> bytes:
    return _sha256(_sha256(b))


def hash160(b: bytes) -> bytes:
    """RIPEMD-160(SHA-256(b)) - Bitcoin's HASH160."""
    return hashlib.new("ripemd160", _sha256(b)).digest()


# ---- curve arithmetic (affine; None is the point at infinity) ----

def _inv(a: int) -> int:
    """Inverse in the field mod P (for point arithmetic)."""
    return pow(a % P, P - 2, P)


def _inv_n(a: int) -> int:
    """Inverse in the scalar ring mod N (for r, s, nonces)."""
    return pow(a % N, -1, N)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _mul(k: int, point=G):
    if k % N == 0 or point is None:
        return None
    k %= N
    result = None
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def _neg(point):
    if point is None:
        return None
    return (point[0], (-point[1]) % P)


# ---- keys ----

def privkey_to_pubkey(priv: int, compressed: bool = True) -> bytes:
    if not (1 <= priv < N):
        raise ValueError("private key out of range")
    x, y = _mul(priv)
    if compressed:
        return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def pubkey_point(pubkey: bytes):
    if len(pubkey) == 33 and pubkey[0] in (2, 3):
        x = int.from_bytes(pubkey[1:], "big")
        y_sq = (pow(x, 3, P) + 7) % P
        y = pow(y_sq, (P + 1) // 4, P)
        if (y & 1) != (pubkey[0] & 1):
            y = P - y
        if (y * y) % P != y_sq:
            raise ValueError("point not on curve")
        return (x, y)
    if len(pubkey) == 65 and pubkey[0] == 4:
        x = int.from_bytes(pubkey[1:33], "big")
        y = int.from_bytes(pubkey[33:], "big")
        if (y * y - (pow(x, 3, P) + 7)) % P != 0:
            raise ValueError("point not on curve")
        return (x, y)
    raise ValueError("unrecognised public key encoding")


def pubkey_to_hash160(pubkey: bytes) -> bytes:
    return hash160(pubkey)


# ---- RFC 6979 deterministic nonce ----

def _rfc6979_nonce(priv: int, digest: bytes) -> int:
    bx = priv.to_bytes(32, "big")
    bh = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = _hmac.new(k, v + b"\x00" + bx + bh, hashlib.sha256).digest()
    v = _hmac.new(k, v, hashlib.sha256).digest()
    k = _hmac.new(k, v + b"\x01" + bx + bh, hashlib.sha256).digest()
    v = _hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = _hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = _hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = _hmac.new(k, v, hashlib.sha256).digest()


# ---- ECDSA over a raw 32-byte digest ----

def ecdsa_sign_digest(priv: int, digest: bytes):
    """Return (r, s, recid) with low-S normalisation."""
    if not (1 <= priv < N):
        raise ValueError("private key out of range")
    z = int.from_bytes(digest, "big")
    nonce = _rfc6979_nonce(priv, digest)
    rx, ry = _mul(nonce)
    r = rx % N
    s = (_inv_n(nonce) * (z + r * priv)) % N
    recid = (ry & 1) | (2 if rx >= N else 0)
    if s > N // 2:
        s = N - s
        recid ^= 1
    return r, s, recid


def ecdsa_verify_digest(pubkey: bytes, digest: bytes, r: int,
                        s: int) -> bool:
    if not (1 <= r < N and 1 <= s < N):
        return False
    try:
        q = pubkey_point(pubkey)
    except ValueError:
        return False
    z = int.from_bytes(digest, "big")
    w = _inv_n(s)
    point = _add(_mul(z * w % N), _mul(r * w % N, q))
    if point is None:
        return False
    return point[0] % N == r


def recover_pubkey(digest: bytes, r: int, s: int, recid: int,
                   compressed: bool = True) -> bytes:
    """Recover the signer's public key from a recoverable signature."""
    if not (1 <= r < N and 1 <= s < N):
        raise ValueError("r/s out of range")
    if not (0 <= recid <= 3):
        raise ValueError("recovery id out of range")
    x = r + (recid >> 1) * N
    if x >= P:
        raise ValueError("recovered x out of range")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("no curve point for recovered x")
    if (y & 1) != (recid & 1):
        y = P - y
    r_point = (x, y)
    z = int.from_bytes(digest, "big")
    # Q = r^-1 (s*R - z*G)
    q = _mul(_inv_n(r), _add(_mul(s, r_point), _neg(_mul(z))))
    if q is None:
        raise ValueError("recovered point at infinity")
    qx, qy = q
    if compressed:
        return bytes([0x02 | (qy & 1)]) + qx.to_bytes(32, "big")
    return b"\x04" + qx.to_bytes(32, "big") + qy.to_bytes(32, "big")


# ---- Bitcoin signed-message format ----

_MAGIC_PREFIX = b"\x18Bitcoin Signed Message:\n"


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def message_hash(message: bytes) -> bytes:
    return _sha256d(_MAGIC_PREFIX + _varint(len(message)) + message)


def sign_message(priv: int, message: bytes,
                 compressed: bool = True) -> str:
    """Sign ``message`` in Bitcoin signed-message format.
    Returns the base64-encoded 65-byte recoverable signature."""
    digest = message_hash(message)
    r, s, recid = ecdsa_sign_digest(priv, digest)
    header = 27 + recid + (4 if compressed else 0)
    raw = bytes([header]) + r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return base64.b64encode(raw).decode("ascii")


def _parse_signature(signature_b64: str):
    raw = base64.b64decode(signature_b64, validate=True)
    if len(raw) != 65:
        raise ValueError("signed-message signature must be 65 bytes")
    header = raw[0]
    if 27 <= header <= 30:
        compressed, recid = False, header - 27
    elif 31 <= header <= 34:
        compressed, recid = True, header - 31
    else:
        raise ValueError("bad signature header byte")
    r = int.from_bytes(raw[1:33], "big")
    s = int.from_bytes(raw[33:], "big")
    return r, s, recid, compressed


def verify_message(address_hash160: bytes, message: bytes,
                   signature_b64: str) -> bool:
    """Verify a Bitcoin signed message against the HASH160 of the
    signing key (as committed in a P2PKH / P2WPKH scriptPubKey).
    Recovers the public key and compares hashes - the address
    itself is never needed."""
    if len(address_hash160) != 20:
        return False
    try:
        r, s, recid, compressed = _parse_signature(signature_b64)
        # Merged from the review seat's implementation: reject
        # high-S (malleable) signatures on the recovery path,
        # as the seat's compact-message recovery does.
        if s > N // 2:
            return False
        pub = recover_pubkey(message_hash(message), r, s, recid,
                             compressed=compressed)
    except Exception:
        return False
    return _hmac.compare_digest(hash160(pub), address_hash160)
