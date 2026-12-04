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


def verify_succession_proof(payloads, rotations,
                            attestation_bundle, observer,
                            anchor_txids, network=None,
                            min_confirmations=1):
    """Full succession verification, returning typed evidence
    (shield.evidence.VerifiedSuccessionProof) on success and
    None on failure.

    A hash chain alone authenticates nothing - it proves the
    links point at each other, not that anyone authorised
    them. This verifier therefore requires, for the chain to
    speak for a claim:

    * the original attestation bundle, which must pass full
      cryptographic validation;
    * one rotation authorisation per link (``rotations``,
      parallel to ``payloads``): a PQ signature over the
      link's hash by the key authorised at that step - for
      the genesis link, the attestation's own PQ key; for
      each later link, the key its predecessor pre-committed
      as next;
    * the genesis link's binding to that attestation: its
      current key hash is the attestation's PQ key hash and
      its pre-committed next key hash is the attestation's
      succession reference;
    * one anchor transaction per link (``anchor_txids``,
      parallel), each observed in a block by ``observer``
      carrying exactly that link's hash, on the expected
      network, at a depth at or beyond the confirmation
      floor - the max of the verifier's own positive
      ``min_confirmations`` and the attestation record's
      requested depth. Presence in a block, without depth,
      does not issue a proof.

    Issuance goes through
    shield.evidence.issue_verified_succession_proof, which
    performs these checks against the primary artefacts.
    The evidence carries the full claim identity - network
    genesis hash, claim reference, original attestation
    anchor, head link hash, current and next PQ key hashes,
    address and script - so a consumer compares the whole
    identity, not one field. It also carries each link's
    anchor transaction, anchor hash and observed depth,
    plus the floor applied, so the anchors can be
    re-observed and the floor re-checked at decision
    time."""
    return evidence.issue_verified_succession_proof(
        payloads, rotations, attestation_bundle, observer,
        anchor_txids, network=network,
        min_confirmations=min_confirmations)


def verify_rotation(new_payload: bytes, signature: bytes,
                    public_key: bytes, pub_seed: bytes) -> bool:
    """Verify that the controller of the key named by a link
    has authorised that link: the public key must hash to
    the link's current key hash, and the PQ signature must
    verify over the link's hash. The signature scheme is
    selected by the public key's shape: a WOTS+ public key
    (with its pub seed) verifies under WOTS+; a 64-byte XMSS
    public key verifies under XMSS (the persistent
    credential - it may sign many links; a WOTS+ key signs
    exactly one, ever)."""
    from . import xmss as _xmss
    parsed = parse_link(new_payload)
    import hashlib as _hl
    if _hl.sha256(public_key).digest() != parsed["current_pq_hash"]:
        return False
    if len(public_key) == 64:   # XMSS: root || pub seed
        return _xmss.verify(link_hash(new_payload), signature,
                            public_key)
    return wots.verify(link_hash(new_payload), signature,
                       public_key, pub_seed)
