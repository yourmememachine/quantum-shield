"""Local address encodings: base58check and bech32 / bech32m.

Pure standard library. No network access anywhere in this package:
decoding an address is arithmetic on the string the caller supplies.
"""

from __future__ import annotations

import hashlib

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


def _sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def base58check_decode(text: str):
    """Return (version_byte, payload_bytes) or raise ValueError."""
    if not text or any(c not in _B58_INDEX for c in text):
        raise ValueError("invalid base58 characters")
    num = 0
    for c in text:
        num = num * 58 + _B58_INDEX[c]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip("1"))
    raw = b"\x00" * pad + raw
    if len(raw) < 5:
        raise ValueError("base58check string too short")
    body, check = raw[:-4], raw[-4:]
    if _sha256d(body)[:4] != check:
        raise ValueError("base58check checksum mismatch")
    return body[0], body[1:]


def base58check_encode(version: int, payload: bytes) -> str:
    body = bytes([version]) + payload
    raw = body + _sha256d(body)[:4]
    num = int.from_bytes(raw, "big")
    chars = ""
    while num:
        num, rem = divmod(num, 58)
        chars = _B58_ALPHABET[rem] + chars
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + chars


# ---- bech32 / bech32m (BIP-173 / BIP-350) ----

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_INDEX = {c: i for i, c in enumerate(_BECH32_CHARSET)}
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values) -> int:
    chk = 1
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _hrp_expand(hrp: str):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_decode(text: str):
    """Return (hrp, witness_version, witness_program, encoding_name).

    encoding_name is 'bech32' or 'bech32m'. Raises ValueError on any
    malformed input, bad checksum, or invalid witness program length.
    """
    if not text or len(text) > 90:
        raise ValueError("invalid bech32 length")
    if text.lower() != text and text.upper() != text:
        raise ValueError("mixed-case bech32 string")
    text = text.lower()
    pos = text.rfind("1")
    if pos < 1 or pos + 7 > len(text):
        raise ValueError("invalid bech32 separator")
    hrp = text[:pos]
    try:
        data = [_BECH32_INDEX[c] for c in text[pos + 1:]]
    except KeyError:
        raise ValueError("invalid bech32 characters") from None
    polymod = _bech32_polymod(_hrp_expand(hrp) + data)
    if polymod == _BECH32_CONST:
        encoding = "bech32"
    elif polymod == _BECH32M_CONST:
        encoding = "bech32m"
    else:
        raise ValueError("bech32 checksum mismatch")
    data = data[:-6]
    if not data:
        raise ValueError("missing witness version")
    version = data[0]
    if version > 16:
        raise ValueError("witness version out of range")
    # convertbits 5 -> 8, no padding
    acc = 0
    bits = 0
    program = bytearray()
    for v in data[1:]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            program.append((acc >> bits) & 0xFF)
    if bits >= 5 or ((acc << (8 - bits)) & 0xFF):
        raise ValueError("invalid padding in witness program")
    program = bytes(program)
    if not (2 <= len(program) <= 40):
        raise ValueError("witness program length out of range")
    if version == 0 and len(program) not in (20, 32):
        raise ValueError("version-0 witness program must be 20 or 32 bytes")
    if version == 0 and encoding != "bech32":
        raise ValueError("version 0 must use bech32")
    if version >= 1 and encoding != "bech32m":
        raise ValueError("version >= 1 must use bech32m")
    return hrp, version, program, encoding


def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("invalid incomplete group")
    return out


def bech32_encode(hrp: str, version: int, program: bytes) -> str:
    encoding_const = _BECH32_CONST if version == 0 else _BECH32M_CONST
    data = [version] + _convertbits(program, 8, 5)
    polymod = _bech32_polymod(
        _hrp_expand(hrp) + data + [0] * 6) ^ encoding_const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(
        _BECH32_CHARSET[d] for d in data + checksum)
