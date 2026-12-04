"""WOTS+ one-time signatures (SHA-256, RFC 8391 parameters).

Standalone WOTS+ as specified for use inside XMSS in RFC 8391:
  n = 32 bytes (SHA-256), w = 16 (Winternitz parameter),
  len_1 = 64, len_2 = 3, len = 67 chain elements.

Hash functions follow the RFC 8391 SHA-256 instantiations:
  F(KEY, M)   = SHA-256(toByte(0, 32) || KEY || M)
  PRF(KEY, M) = SHA-256(toByte(3, 32) || KEY || M)
and chains use the randomised hashing (key + bitmask derived from the
public seed and the address) that distinguishes WOTS+ from plain WOTS.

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
]


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _to_byte(x: int, length: int) -> bytes:
    return x.to_bytes(length, "big")


def _f(key: bytes, msg: bytes) -> bytes:
    return _sha256(_to_byte(0, 32) + key + msg)


def _prf(key: bytes, msg: bytes) -> bytes:
    return _sha256(_to_byte(3, 32) + key + msg)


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


def _message_digits(message: bytes) -> list:
    """base_w digits of SHA-256(message) plus the WOTS+ checksum."""
    digest = _sha256(message)
    digits = _base_w(digest, LEN1)
    checksum = sum(W - 1 - d for d in digits)
    # RFC 8391: the checksum is left-shifted so its bits fill the
    # encoding bytes, then read as LEN2 base-w digits.
    shift = 8 - ((LEN2 * 4) % 8)
    csum_bytes = (checksum << shift).to_bytes(2, "big")
    csum_digits = _base_w(csum_bytes, LEN2)
    return digits + csum_digits


class WOTSKeyPair:
    __slots__ = ("sk_seed", "pub_seed", "public_key")

    def __init__(self, sk_seed: bytes, pub_seed: bytes, public_key: bytes):
        self.sk_seed = sk_seed
        self.pub_seed = pub_seed
        self.public_key = public_key


def _secret_element(sk_seed: bytes, index: int) -> bytes:
    adrs = _Adrs()
    adrs.set_chain(index)
    adrs.set_hash(0)
    adrs.set_key_and_mask(0)
    return _prf(sk_seed, adrs.bytes())


def keygen(sk_seed: bytes, pub_seed: bytes) -> WOTSKeyPair:
    """Derive a WOTS+ key pair from a 32-byte secret seed and public seed."""
    if len(sk_seed) != N or len(pub_seed) != N:
        raise ValueError("seeds must be 32 bytes")
    parts = []
    for i in range(LEN):
        adrs = _Adrs()
        adrs.set_chain(i)
        sk = _secret_element(sk_seed, i)
        parts.append(_chain(sk, 0, W - 1, pub_seed, adrs))
    return WOTSKeyPair(sk_seed, pub_seed, b"".join(parts))


def sign(message: bytes, keypair: WOTSKeyPair) -> bytes:
    """Sign a message. WARNING: one key, one signature, ever. Use the
    stateful key ring (shield.stateful) so this cannot be misused."""
    digits = _message_digits(message)
    parts = []
    for i in range(LEN):
        adrs = _Adrs()
        adrs.set_chain(i)
        sk = _secret_element(keypair.sk_seed, i)
        parts.append(_chain(sk, 0, digits[i], keypair.pub_seed, adrs))
    return b"".join(parts)


def verify(message: bytes, signature: bytes, public_key: bytes,
           pub_seed: bytes) -> bool:
    if len(signature) != LEN * N or len(public_key) != LEN * N:
        return False
    digits = _message_digits(message)
    parts = []
    for i in range(LEN):
        adrs = _Adrs()
        adrs.set_chain(i)
        element = signature[i * N:(i + 1) * N]
        parts.append(
            _chain(element, digits[i], W - 1 - digits[i], pub_seed, adrs))
    candidate = b"".join(parts)
    # constant-time-ish comparison for equal-length byte strings
    import hmac as _hmac
    return _hmac.compare_digest(candidate, public_key)


def public_key_hash(public_key: bytes) -> bytes:
    """SHA-256 hash of a WOTS+ public key (the value anchored on-chain)."""
    return _sha256(public_key)
