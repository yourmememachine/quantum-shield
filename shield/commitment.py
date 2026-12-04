"""Post-quantum ownership commitments anchored on-chain.

Idea: while ECDSA is still safe, the owner of a Bitcoin address
creates a WOTS+ key pair, builds a commitment payload binding

    { WOTS+ public-key hash, Bitcoin address, timestamp, nonce }

and anchors SHA256d(payload) in an OP_RETURN output. The payload
itself stays with the owner (off-chain). If ECDSA ever falls, the
owner reveals the payload and proves - with a WOTS+ signature that
no quantum computer can forge (hash-based, ~128-bit post-Grover
security) - that this post-quantum key was committed to this
address at a time when only the rightful owner could have done so.

Payload format (version 1), all integers big-endian:

    offset  size  field
    0       4     magic: ASCII "QSC1"
    4       1     version: 0x01
    5       8     timestamp: unix seconds (uint64)
    13      16    nonce: random bytes
    29      32    WOTS+ public-key hash (SHA-256 of the public key)
    61      1     address length L (bytes, UTF-8)
    62      L     Bitcoin address (UTF-8)

Commitment hash = SHA256d(payload) (double SHA-256), the 32 bytes
placed in the OP_RETURN output as: OP_RETURN <push 36 bytes:
"QS" || 0x01 || 0x00 || commitment hash>. The transaction built by
this module is an UNSIGNED TEMPLATE. It is never signed here, and
nothing in this package broadcasts anything.
"""

from __future__ import annotations

import hashlib
import struct

from . import wots
from .encoding import base58check_decode, bech32_decode

MAGIC = b"QSC1"
VERSION = 1

__all__ = [
    "MAGIC", "VERSION", "build_payload", "parse_payload",
    "commitment_hash", "op_return_script", "parse_op_return_script",
    "address_to_scriptpubkey", "build_unsigned_tx", "parse_tx",
    "sign_commitment", "verify_commitment_proof",
]


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _sha256d(b: bytes) -> bytes:
    return _sha256(_sha256(b))


def build_payload(pq_pubkey_hash: bytes, address: str, timestamp: int,
                  nonce: bytes) -> bytes:
    if len(pq_pubkey_hash) != 32:
        raise ValueError("public-key hash must be 32 bytes")
    if len(nonce) != 16:
        raise ValueError("nonce must be 16 bytes")
    addr = address.encode("utf-8")
    if not (0 < len(addr) <= 255):
        raise ValueError("address length out of range")
    return (MAGIC + bytes([VERSION]) + struct.pack(">Q", timestamp)
            + nonce + pq_pubkey_hash + bytes([len(addr)]) + addr)


def parse_payload(payload: bytes) -> dict:
    if len(payload) < 62 or payload[:4] != MAGIC:
        raise ValueError("bad commitment magic")
    if payload[4] != VERSION:
        raise ValueError("unsupported commitment version")
    timestamp = struct.unpack(">Q", payload[5:13])[0]
    nonce = payload[13:29]
    pq_hash = payload[29:61]
    addr_len = payload[61]
    if len(payload) != 62 + addr_len:
        raise ValueError("payload length does not match address length")
    return {
        "version": payload[4],
        "timestamp": timestamp,
        "nonce": nonce,
        "pq_pubkey_hash": pq_hash,
        "address": payload[62:].decode("utf-8"),
    }


def commitment_hash(payload: bytes) -> bytes:
    return _sha256d(payload)


def op_return_script(commit_hash: bytes) -> bytes:
    if len(commit_hash) != 32:
        raise ValueError("commitment hash must be 32 bytes")
    data = b"QS" + bytes([VERSION, 0]) + commit_hash  # 36 bytes
    return b"\x6a" + bytes([len(data)]) + data


def parse_op_return_script(script: bytes):
    """Return the commitment hash from an OP_RETURN script, or None."""
    if len(script) == 38 and script[0] == 0x6A and script[1] == 36:
        data = script[2:]
        if data[:2] == b"QS" and data[2] == VERSION:
            return data[4:]
    return None


def address_to_scriptpubkey(address: str) -> bytes:
    """scriptPubKey for the standard address types this package
    classifies. Raises ValueError for anything else (including P2TR:
    the tweaked-key output is supported, see below)."""
    text = address.strip()
    if text.lower().startswith(("bc1", "tb1", "bcrt1")):
        _hrp, version, program, _enc = bech32_decode(text)
        if version == 0:
            return bytes([0x00, len(program)]) + program
        if version == 1:
            return bytes([0x51, len(program)]) + program
        raise ValueError("unsupported witness version")
    version, payload = base58check_decode(text)
    if len(payload) != 20:
        raise ValueError("base58 payload must be 20 bytes")
    if version in (0x00, 0x6F):  # P2PKH
        return b"\x76\xa9\x14" + payload + b"\x88\xac"
    if version in (0x05, 0xC4):  # P2SH
        return b"\xa9\x14" + payload + b"\x87"
    raise ValueError("unsupported base58 version 0x%02x" % version)


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _read_varint(buf: bytes, off: int):
    first = buf[off]
    if first < 0xFD:
        return first, off + 1
    if first == 0xFD:
        return struct.unpack("<H", buf[off + 1:off + 3])[0], off + 3
    if first == 0xFE:
        return struct.unpack("<I", buf[off + 1:off + 5])[0], off + 5
    return struct.unpack("<Q", buf[off + 1:off + 9])[0], off + 9


def build_unsigned_tx(inputs, commit_hash: bytes,
                      change_address: str = None,
                      change_value: int = 0) -> str:
    """Build an UNSIGNED commitment transaction template (hex).

    ``inputs`` is a list of dicts: {"txid": hex (big-endian display
    order), "vout": int}. Outputs: the OP_RETURN commitment output
    (value 0) plus, if ``change_address`` is given, a change output
    of ``change_value`` satoshis. No signatures, empty scriptSigs,
    sequence 0xffffffff, locktime 0. This is a template for the
    caller's own wallet to fund, sign and broadcast - this package
    never signs with a real key and never broadcasts.
    """
    if not inputs:
        raise ValueError("at least one input is required")
    tx = struct.pack("<I", 2)  # version
    tx += _varint(len(inputs))
    for inp in inputs:
        txid = bytes.fromhex(inp["txid"])
        if len(txid) != 32:
            raise ValueError("txid must be 32 bytes")
        tx += txid[::-1]  # little-endian in the wire format
        tx += struct.pack("<I", inp["vout"])
        tx += b"\x00"  # empty scriptSig (unsigned)
        tx += struct.pack("<I", 0xFFFFFFFF)
    outputs = [(0, op_return_script(commit_hash))]
    if change_address is not None:
        if change_value <= 0:
            raise ValueError("change value must be positive")
        outputs.append((change_value,
                        address_to_scriptpubkey(change_address)))
    tx += _varint(len(outputs))
    for value, script in outputs:
        tx += struct.pack("<Q", value)
        tx += _varint(len(script)) + script
    tx += struct.pack("<I", 0)  # locktime
    return tx.hex()


def parse_tx(tx_hex: str) -> dict:
    """Parse a (template) transaction back into its parts."""
    raw = bytes.fromhex(tx_hex)
    off = 0
    version = struct.unpack("<I", raw[off:off + 4])[0]
    off += 4
    n_in, off = _read_varint(raw, off)
    inputs = []
    for _ in range(n_in):
        txid = raw[off:off + 32][::-1].hex()
        off += 32
        vout = struct.unpack("<I", raw[off:off + 4])[0]
        off += 4
        slen, off = _read_varint(raw, off)
        script_sig = raw[off:off + slen]
        off += slen
        sequence = struct.unpack("<I", raw[off:off + 4])[0]
        off += 4
        inputs.append({"txid": txid, "vout": vout,
                       "script_sig": script_sig.hex(),
                       "sequence": sequence})
    n_out, off = _read_varint(raw, off)
    outputs = []
    for _ in range(n_out):
        value = struct.unpack("<Q", raw[off:off + 8])[0]
        off += 8
        slen, off = _read_varint(raw, off)
        script = raw[off:off + slen]
        off += slen
        entry = {"value": value, "script_pubkey": script.hex()}
        commit = parse_op_return_script(script)
        if commit is not None:
            entry["commitment_hash"] = commit.hex()
        outputs.append(entry)
    locktime = struct.unpack("<I", raw[off:off + 4])[0]
    off += 4
    if off != len(raw):
        raise ValueError("trailing bytes in transaction")
    return {"version": version, "inputs": inputs, "outputs": outputs,
            "locktime": locktime}


def sign_commitment(payload: bytes, ring, index: int):
    """Prove ownership of a commitment with a one-time WOTS+ key.
    The signed message is the commitment hash. Returns
    (signature, public_key, pub_seed). Goes through the stateful
    ring, so the key index can never sign twice."""
    return ring.sign(index, commitment_hash(payload))


def verify_commitment_proof(payload: bytes, signature: bytes,
                            public_key: bytes, pub_seed: bytes) -> bool:
    """Verify a PQ ownership proof against a commitment payload:
    the public key must hash to the value inside the payload, and
    the WOTS+ signature must verify over the commitment hash."""
    parsed = parse_payload(payload)
    if wots.public_key_hash(public_key) != parsed["pq_pubkey_hash"]:
        return False
    return wots.verify(commitment_hash(payload), signature,
                       public_key, pub_seed)
