"""Pre-committed key succession for PQ ownership commitments.

Problem this solves: a WOTS+ key is one-time, and a key ring can be
lost, burned (signed once - it can never sign again), or need
rotation over the years a commitment may have to live. If the only
commitment names one PQ key and that key becomes unusable, the
ownership claim anchored on-chain is stranded.

Mechanism: every succession link commits, in advance, to the hash
of the NEXT WOTS+ public key:

    link = { address, current PQ key hash, NEXT PQ key hash,
             hash of the previous link, timestamp, nonce }

anchored the same way as a plain commitment (SHA256d of the payload
in an OP_RETURN output; payload kept off-chain). Rotation then
needs no trust and no reuse: the owner reveals the next link, whose
"current" key hash must equal the "next" hash committed to by the
previous link, and proves control by signing the new link's hash
with that next key. The chain of links is verifiable by anyone from
the first anchor forward, and each key still signs at most once.

Link payload format (version 1), integers big-endian:

    offset  size  field
    0       4     magic: ASCII "QSX1"
    4       1     version: 0x01
    5       8     timestamp: unix seconds (uint64)
    13      32    previous link hash (SHA256d of the previous
                  payload; 32 zero bytes for the first link)
    45      32    current WOTS+ public-key hash
    77      32    next WOTS+ public-key hash
    109     16    nonce
    125     1     address length L
    126     L     Bitcoin address (UTF-8)

Link hash = SHA256d(payload).
"""

from __future__ import annotations

import hashlib
import struct

from . import evidence, wots

MAGIC = b"QSX1"
VERSION = 1
ZERO32 = b"\x00" * 32

__all__ = ["MAGIC", "VERSION", "build_link", "parse_link",
           "link_hash", "verify_chain", "verify_rotation",
           "verify_succession_proof"]


def _sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def build_link(current_pq_hash: bytes, next_pq_hash: bytes,
               address: str, timestamp: int, nonce: bytes,
               prev_link_hash: bytes = ZERO32) -> bytes:
    for name, value in (("current_pq_hash", current_pq_hash),
                        ("next_pq_hash", next_pq_hash),
                        ("prev_link_hash", prev_link_hash)):
        if len(value) != 32:
            raise ValueError(name + " must be 32 bytes")
    if len(nonce) != 16:
        raise ValueError("nonce must be 16 bytes")
    addr = address.encode("utf-8")
    if not (0 < len(addr) <= 255):
        raise ValueError("address length out of range")
    return (MAGIC + bytes([VERSION]) + struct.pack(">Q", timestamp)
            + prev_link_hash + current_pq_hash + next_pq_hash
            + nonce + bytes([len(addr)]) + addr)


def parse_link(payload: bytes) -> dict:
    if len(payload) < 126 or payload[:4] != MAGIC:
        raise ValueError("bad succession magic")
    if payload[4] != VERSION:
        raise ValueError("unsupported succession version")
    addr_len = payload[125]
    if len(payload) != 126 + addr_len:
        raise ValueError("payload length does not match address length")
    return {
        "version": payload[4],
        "timestamp": struct.unpack(">Q", payload[5:13])[0],
        "prev_link_hash": payload[13:45],
        "current_pq_hash": payload[45:77],
        "next_pq_hash": payload[77:109],
        "nonce": payload[109:125],
        "address": payload[126:].decode("utf-8"),
    }


def link_hash(payload: bytes) -> bytes:
    return _sha256d(payload)


def verify_chain(payloads) -> bool:
    """Verify a list of succession link payloads, oldest first:
    the first link must start from the zero hash, every later link
    must point at the previous link's hash, its current key hash
    must equal the previous link's pre-committed next key hash, the
    address must stay the same, and timestamps must not go
    backwards."""
    if not payloads:
        return False
    try:
        links = [parse_link(p) for p in payloads]
    except (ValueError, struct.error):
        return False
    if links[0]["prev_link_hash"] != ZERO32:
        return False
    for i, link in enumerate(links):
        if i == 0:
            continue
        prev = links[i - 1]
        if link["prev_link_hash"] != link_hash(payloads[i - 1]):
            return False
        if link["current_pq_hash"] != prev["next_pq_hash"]:
            return False
        if link["address"] != prev["address"]:
            return False
        if link["timestamp"] < prev["timestamp"]:
            return False
    return True


def verify_succession_proof(payloads):
    """verify_chain, returning typed evidence
    (shield.evidence.VerifiedSuccessionProof) on success and
    None on failure. The evidence carries the chain head's
    pre-committed NEXT PQ key hash - the value a claim's
    succession_ref must equal for this proof to speak for
    that claim. This is the only minting path for that
    evidence type."""
    if not payloads or not verify_chain(payloads):
        return None
    head = parse_link(payloads[-1])
    return evidence.VerifiedSuccessionProof._mint(
        head_link_hash=link_hash(payloads[-1]).hex(),
        address=head["address"],
        next_pq_hash=head["next_pq_hash"].hex())


def verify_rotation(new_payload: bytes, signature: bytes,
                    public_key: bytes, pub_seed: bytes) -> bool:
    """Verify that the controller of the pre-committed next key has
    authorised a rotation link: the public key must hash to the new
    link's current key hash, and the WOTS+ signature must verify
    over the new link's hash."""
    parsed = parse_link(new_payload)
    if wots.public_key_hash(public_key) != parsed["current_pq_hash"]:
        return False
    return wots.verify(link_hash(new_payload), signature,
                       public_key, pub_seed)
