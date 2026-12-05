"""WOTS+ one-time signatures (SHA-256, RFC 8391 parameters).

Standalone WOTS+ as specified for use inside XMSS in RFC 8391:
  n = 32 bytes (SHA-256), w = 16 (Winternitz parameter),
  len_1 = 64, len_2 = 3, len = 67 chain elements.

Hash functions follow the RFC 8391 SHA-256 instantiations:
  F(KEY, M)   = SHA-256(toByte(0, 32) || KEY || M)
  PRF(KEY, M) = SHA-256(toByte(3, 32) || KEY || M)
  PRF_keygen(SK_SEED, PUB_SEED, adrs)
              = SHA-256(toByte(4, 32) || SK_SEED || PUB_SEED || adrs)
and chains use the randomised hashing (key + bitmask derived from the
public seed and the address) that distinguishes WOTS+ from plain WOTS.
Secret chain elements are expanded from the secret seed with
PRF_keygen exactly as in RFC 8391 section 3.1.2: the seed itself is
the input, the public seed is part of the PRF input, and the OTS
address (with the chain index in its chain field) separates the
elements - there is no intermediate per-key seed derivation.

A WOTS+ key is ONE-TIME. Signing two different messages with the same
key destroys its security. This module provides the raw scheme; the
stateful discipline that makes reuse impossible in practice lives in
``shield.stateful`` and must be used for real signing.
"""

from __future__ import annotations

import hashlib

N = 32
W = 16
LEN1 = 64
LEN2 = 3
LEN = LEN1 + LEN2  # 67

__all__ = [
    "N", "W", "LEN1", "LEN2", "LEN",
    "WOTSKeyPair", "keygen", "sign", "verify", "public_key_hash",
    "sign_digest", "verify_digest", "pk_from_sig",
    "pk_from_sig_digest",
]


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _to_byte(x: int, length: int) -> bytes:
    return x.to_bytes(length, "big")


def _f(key: bytes, msg: bytes) -> bytes:
    return _sha256(_to_byte(0, 32) + key + msg)


def _prf(key: bytes, msg: bytes) -> bytes:
    return _sha256(_to_byte(3, 32) + key + msg)


def _prf_keygen(sk_seed: bytes, pub_seed: bytes,
                adrs_bytes: bytes) -> bytes:
    """RFC 8391 PRF_keygen: SHA-256 over the keygen padding
    (toByte(4, 32)), the secret seed, the public seed, and the
    32-byte address."""
    return _sha256(_to_byte(4, 32) + sk_seed + pub_seed
                   + adrs_bytes)


class _Adrs:
    """32-byte address: layer(4) || tree(8) || type(4) || OTS(4) ||
    chain(4) || hash(4) || keyAndMask(4). Type 0 = OTS hash address."""

    __slots__ = ("_b",)

    def __init__(self, ots_index: int = 0):
        self._b = bytearray(32)
        self.set_ots(ots_index)

    def copy(self) -> "_Adrs":
        a = _Adrs.__new__(_Adrs)
        a._b = bytearray(self._b)
        return a

    def _set_word(self, offset: int, value: int) -> None:
        self._b[offset:offset + 4] = value.to_bytes(4, "big")

    def set_ots(self, i: int) -> None:
        self._set_word(16, i)

    def set_chain(self, i: int) -> None:
        self._set_word(20, i)

    def set_hash(self, i: int) -> None:
        self._set_word(24, i)

    def set_key_and_mask(self, flag: int) -> None:
        self._set_word(28, flag)

    def bytes(self) -> bytes:
        return bytes(self._b)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _chain(x: bytes, start: int, steps: int, pub_seed: bytes, adrs: _Adrs) -> bytes:
    if steps == 0:
        return x
    if start + steps > W - 1:
        raise ValueError("chain step out of range")
    adrs = adrs.copy()
    adrs.set_hash(start)
    adrs.set_key_and_mask(0)
    key = _prf(pub_seed, adrs.bytes())
    adrs.set_key_and_mask(1)
    bitmask = _prf(pub_seed, adrs.bytes())
    tmp = _f(key, _xor(x, bitmask))
    return _chain(tmp, start + 1, steps - 1, pub_seed, adrs)


def _base_w(data: bytes, out_len: int) -> list:
    out = []
    total = 0
    bits = 0
    buffer = 0
    consumed = 0
    for _ in range(out_len):
        if bits == 0:
            buffer = data[consumed]
            consumed += 1
            bits = 8
        bits -= 4
        out.append((buffer >> bits) & 0xF)
        total += 1
    return out


def _digits_from_digest(digest: bytes) -> list:
    """base_w digits of a raw 32-byte digest plus the WOTS+
    checksum (RFC 8391 section 3.1: the checksum is computed
    over the base_w encoding of the message digest)."""
    if len(digest) != N:
        raise ValueError("digest must be 32 bytes")
    digits = _base_w(digest, LEN1)
    checksum = sum(W - 1 - d for d in digits)
    # RFC 8391: the checksum is left-shifted so its bits fill the
    # encoding bytes, then read as LEN2 base-w digits.
    shift = 8 - ((LEN2 * 4) % 8)
    csum_bytes = (checksum << shift).to_bytes(2, "big")
    csum_digits = _base_w(csum_bytes, LEN2)
    return digits + csum_digits


def _message_digits(message: bytes) -> list:
    """base_w digits of SHA-256(message) plus the checksum."""
    return _digits_from_digest(_sha256(message))


class WOTSKeyPair:
    __slots__ = ("sk_seed", "pub_seed", "public_key")

    def __init__(self, sk_seed: bytes, pub_seed: bytes, public_key: bytes):
        self.sk_seed = sk_seed
        self.pub_seed = pub_seed
        self.public_key = public_key


def _secret_element(sk_seed: bytes, pub_seed: bytes, index: int,
                    ots_index: int = 0) -> bytes:
    """Chain element ``index`` of the WOTS+ secret key:
    PRF_keygen over the secret seed and public seed with the
    OTS address carrying this element's chain index (hash and
    keyAndMask fields zero), per RFC 8391 section 3.1.2."""
    adrs = _Adrs(ots_index)
    adrs.set_chain(index)
    adrs.set_hash(0)
    adrs.set_key_and_mask(0)
    return _prf_keygen(sk_seed, pub_seed, adrs.bytes())


def keygen(sk_seed: bytes, pub_seed: bytes,
           ots_index: int = 0) -> WOTSKeyPair:
    """Derive a WOTS+ key pair from a 32-byte secret seed and
    public seed. ``ots_index`` is the RFC 8391 OTS address of
    this key inside a larger scheme (XMSS leaf index); the
    standalone one-time scheme uses 0."""
    if len(sk_seed) != N or len(pub_seed) != N:
        raise ValueError("seeds must be 32 bytes")
    parts = []
    for i in range(LEN):
        adrs = _Adrs(ots_index)
        adrs.set_chain(i)
        sk = _secret_element(sk_seed, pub_seed, i, ots_index)
        parts.append(_chain(sk, 0, W - 1, pub_seed, adrs))
    return WOTSKeyPair(sk_seed, pub_seed, b"".join(parts))


def _sign_digits(digits, keypair: WOTSKeyPair,
                 ots_index: int = 0) -> bytes:
    parts = []
    for i in range(LEN):
        adrs = _Adrs(ots_index)
        adrs.set_chain(i)
        sk = _secret_element(keypair.sk_seed, keypair.pub_seed, i,
                             ots_index)
        parts.append(_chain(sk, 0, digits[i], keypair.pub_seed,
                            adrs))
    return b"".join(parts)


def sign(message: bytes, keypair: WOTSKeyPair) -> bytes:
    """Sign a message (its SHA-256 digest is what is encoded).
    WARNING: one key, one signature, ever. Use the stateful
    key ring (shield.stateful) so this cannot be misused."""
    return _sign_digits(_message_digits(message), keypair)


def sign_digest(digest: bytes, keypair: WOTSKeyPair,
                ots_index: int = 0) -> bytes:
    """Sign a raw 32-byte digest directly (no extra hash).
    This is the form an XMSS layer needs: RFC 8391 XMSS signs
    the H_msg output, which is already a digest."""
    return _sign_digits(_digits_from_digest(digest), keypair,
                        ots_index)


def pk_from_sig_digest(digest: bytes, signature: bytes,
                       pub_seed: bytes,
                       ots_index: int = 0) -> bytes:
    """Reconstruct the WOTS+ public key from a signature over a
    raw digest - the adapter operation an XMSS layer needs to
    compute a leaf from a signature (RFC 8391 section 3.1.3's
    verification computation, returning the key instead of a
    boolean)."""
    if len(signature) != LEN * N:
        raise ValueError("bad WOTS+ signature length")
    digits = _digits_from_digest(digest)
    parts = []
    for i in range(LEN):
        adrs = _Adrs(ots_index)
        adrs.set_chain(i)
        element = signature[i * N:(i + 1) * N]
        parts.append(
            _chain(element, digits[i], W - 1 - digits[i],
                   pub_seed, adrs))
    return b"".join(parts)


def pk_from_sig(message: bytes, signature: bytes,
                pub_seed: bytes, ots_index: int = 0) -> bytes:
    """Reconstruct the public key from a message-mode signature."""
    return pk_from_sig_digest(_sha256(message), signature,
                              pub_seed, ots_index)


def verify(message: bytes, signature: bytes, public_key: bytes,
           pub_seed: bytes) -> bool:
    if len(signature) != LEN * N or len(public_key) != LEN * N:
        return False
    candidate = pk_from_sig(message, signature, pub_seed)
    # constant-time-ish comparison for equal-length byte strings
    import hmac as _hmac
    return _hmac.compare_digest(candidate, public_key)


def verify_digest(digest: bytes, signature: bytes,
                  public_key: bytes, pub_seed: bytes,
                  ots_index: int = 0) -> bool:
    if len(signature) != LEN * N or len(public_key) != LEN * N:
        return False
    candidate = pk_from_sig_digest(digest, signature, pub_seed,
                                   ots_index)
    import hmac as _hmac
    return _hmac.compare_digest(candidate, public_key)


def public_key_hash(public_key: bytes) -> bytes:
    """SHA-256 hash of a WOTS+ public key (the value anchored on-chain)."""
    return _sha256(public_key)
