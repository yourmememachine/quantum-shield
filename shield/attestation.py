"""Attestation v2 - authenticated post-quantum ownership evidence.

Why v2 exists (WAR_ROOM.md finding 1): the v1 commitment was a
bare SHA256d(payload) binding a PQ key hash to an address. That
proved NOTHING about control - anyone could build such a payload
for anyone else's address and anchor it. A claim that costs
nothing to forge for an address you do not control is not
evidence.

Attestation v2 is a canonical, versioned, domain-separated
record:

    { version, network, claim_id,
      bitcoin_reference { scriptPubKey, script hash, address },
      pq_algorithm, pq_public_key, pq_key_hash,
      succession_ref, signer_state_digest,
      salt (256-bit, CSPRNG), created_height, min_confirmations,
      created_at }

    anchor = SHA256("BTC-PQ-ATTESTATION-V2" || canonical(record))

Only the 32-byte anchor goes on-chain (the existing OP_RETURN
builder in shield.commitment carries it unchanged). The record
preimage stays off-chain until reveal, and the salt makes the
anchor a HIDING commitment: the anchor alone reveals nothing
about the address or the PQ key (finding 2).

Two independent authorisations sign the anchor, and an
attestation is valid only if BOTH verify:

* legacy_authorization - an ECDSA signature BY the Bitcoin
  spending key, in Bitcoin signed-message format over the text
  "BTC-PQ-ATTESTATION-V2:<anchor hex>". Verification recovers
  the public key and checks its HASH160 against the hash
  committed in the attested scriptPubKey (P2PKH / P2WPKH).
* pq_authorization - a proof of possession: the PQ key
  (WOTS+ one-time, or XMSS) signs the anchor bytes.

What a valid attestation proves, precisely: at the time of
anchoring, the creator controlled BOTH the Bitcoin spending
key for the referenced output AND the PQ key named in the
record, and bound them together with the stated succession and
policy fields. What it does NOT prove: legal or beneficial
ownership of the coins, and it confers NO consensus spending
rights - Bitcoin nodes do not know this record exists. It is
evidence for whatever recognition or recovery process exists
when it is revealed, anchored at a time when forging the
legacy half was infeasible.

The signer-state digest (finding 5) is the signer's journal
anchor computed as it will be AFTER this signature's index
reservation, so a later rollback of the signer's state to
before this attestation is detectable against the record.
"""

from __future__ import annotations

import hashlib
import secrets
import struct
import time

from . import secp256k1, wots, xmss
from .commitment import address_to_scriptpubkey

DOMAIN = b"BTC-PQ-ATTESTATION-V2"
VERSION = 2

ALG_WOTS = "WOTS+"
ALG_XMSS = "XMSS"

__all__ = [
    "DOMAIN", "VERSION", "ALG_WOTS", "ALG_XMSS",
    "canonical_encode", "attestation_anchor", "script_hash160",
    "create_record", "attest_with_ring", "attest_with_xmss",
    "verify_attestation", "record_from_bundle", "pq_key_hash",
]


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def pq_key_hash(pq_algorithm: str, pq_public_key: bytes) -> bytes:
    """The identifier of a PQ key: SHA-256 of its public key
    (for WOTS+ this matches wots.public_key_hash)."""
    return _sha256(pq_public_key)


# ---- canonical encoding ----

def _field(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + struct.pack(">I", len(value)) + value


def _str_field(tag: int, value: str) -> bytes:
    return _field(tag, value.encode("utf-8"))


def canonical_encode(record: dict) -> bytes:
    """Deterministic TLV encoding of the attestation record.
    Field order and widths are part of the format; the two
    authorisation signatures are NOT part of the record - they
    sign its anchor and travel in the bundle envelope."""
    script = bytes.fromhex(record["script_pubkey"])
    out = b""
    out += _field(0x01, struct.pack(">H", int(record["version"])))
    out += _str_field(0x02, record["network"])
    out += _field(0x03, bytes.fromhex(record["claim_id"]))
    out += _field(0x04, script)
    out += _field(0x05, _sha256(script))
    out += _str_field(0x06, record["address"])
    out += _str_field(0x07, record["pq_algorithm"])
    out += _field(0x08, bytes.fromhex(record["pq_public_key"]))
    out += _field(0x09, bytes.fromhex(record["pq_key_hash"]))
    out += _field(0x0A, bytes.fromhex(record["succession_ref"]))
    out += _field(0x0B, bytes.fromhex(record["signer_state_digest"]))
    out += _field(0x0C, bytes.fromhex(record["salt"]))
    out += _field(0x0D, struct.pack(">q", int(record["created_height"])))
    out += _field(0x0E, struct.pack(">I", int(record["min_confirmations"])))
    out += _field(0x0F, struct.pack(">Q", int(record["created_at"])))
    return out


def attestation_anchor(record: dict) -> bytes:
    return _sha256(DOMAIN + canonical_encode(record))


def script_hash160(script_pubkey: bytes) -> bytes:
    """Extract the key HASH160 committed by a P2PKH or P2WPKH
    scriptPubKey. Raises ValueError for other script types:
    legacy signed-message authorisation is defined here only
    for those two (a P2SH/P2WSH reference needs its redeem /
    witness script, which the record does not carry)."""
    if (len(script_pubkey) == 25 and script_pubkey[:3] == b"\x76\xa9\x14"
            and script_pubkey[23:] == b"\x88\xac"):
        return script_pubkey[3:23]
    if len(script_pubkey) == 22 and script_pubkey[:2] == b"\x00\x14":
        return script_pubkey[2:22]
    raise ValueError(
        "legacy authorisation is supported for P2PKH / P2WPKH "
        "references only")


# ---- record creation ----

def create_record(network: str, address: str, pq_algorithm: str,
                  pq_public_key: bytes, succession_ref: bytes,
                  signer_state_digest: bytes,
                  min_confirmations: int = 6,
                  created_height: int = -1,
                  salt: bytes = None,
                  claim_id: bytes = None,
                  created_at: int = None) -> dict:
    """Build the record dict. The salt is drawn from the OS
    CSPRNG unless explicitly supplied (tests); it must never be
    derived from predictable data - it is what makes the anchor
    a hiding commitment."""
    if salt is None:
        salt = secrets.token_bytes(32)
    if len(salt) != 32:
        raise ValueError("salt must be 32 bytes")
    if claim_id is None:
        claim_id = secrets.token_bytes(16)
    if len(claim_id) != 16:
        raise ValueError("claim_id must be 16 bytes")
    if len(succession_ref) != 32 or len(signer_state_digest) != 32:
        raise ValueError("references and state digest must be 32 bytes")
    script = address_to_scriptpubkey(address)
    return {
        "version": VERSION,
        "network": network,
        "claim_id": claim_id.hex(),
        "script_pubkey": script.hex(),
        "script_hash": _sha256(script).hex(),
        "address": address,
        "pq_algorithm": pq_algorithm,
        "pq_public_key": pq_public_key.hex(),
        "pq_key_hash": pq_key_hash(pq_algorithm, pq_public_key).hex(),
        "succession_ref": succession_ref.hex(),
        "signer_state_digest": signer_state_digest.hex(),
        "salt": salt.hex(),
        "created_height": int(created_height),
        "min_confirmations": int(min_confirmations),
        "created_at": int(time.time()) if created_at is None
                      else int(created_at),
    }


def _legacy_message(anchor: bytes) -> bytes:
    return b"BTC-PQ-ATTESTATION-V2:" + anchor.hex().encode("ascii")


def _bundle(record, legacy_signature_b64, pq_signature,
            pq_pub_seed=None):
    bundle = {
        "record": record,
        "anchor": attestation_anchor(record).hex(),
        "legacy_signature": legacy_signature_b64,
        "pq_signature": pq_signature.hex(),
    }
    if pq_pub_seed is not None:
        bundle["pq_pub_seed"] = pq_pub_seed.hex()
    return bundle


def attest_with_ring(record: dict, legacy_priv: int, ring,
                     key_index: int) -> dict:
    """Complete a bundle using a one-time WOTS+ ring key.
    The record must already name that key's public key and the
    POST-reservation state digest (see
    ring.preview_state_anchor). The reservation the signature
    performs must land exactly on the previewed anchor - if it
    does not, the record's state digest would be wrong, and
    this raises instead of emitting a bad attestation."""
    anchor = attestation_anchor(record)
    legacy_sig = secp256k1.sign_message(legacy_priv,
                                        _legacy_message(anchor))
    sig, pk, ps = ring.sign(key_index, anchor)
    if pk.hex() != record["pq_public_key"]:
        raise ValueError("ring key does not match the record's PQ key")
    actual = ring.state_anchor()
    if actual["digest"] != record["signer_state_digest"]:
        raise ValueError(
            "signer state after reservation does not match the "
            "record's previewed state digest")
    return _bundle(record, legacy_sig, sig, pq_pub_seed=ps)


def attest_with_xmss(record: dict, legacy_priv: int, signer) -> dict:
    """Complete a bundle using a stateful XMSS signer. Same
    preview discipline as attest_with_ring."""
    anchor = attestation_anchor(record)
    legacy_sig = secp256k1.sign_message(legacy_priv,
                                        _legacy_message(anchor))
    sig = signer.sign(anchor)
    if signer.public_key.hex() != record["pq_public_key"]:
        raise ValueError("XMSS key does not match the record's PQ key")
    actual = signer.state_anchor()
    if actual["digest"] != record["signer_state_digest"]:
        raise ValueError(
            "signer state after reservation does not match the "
            "record's previewed state digest")
    return _bundle(record, legacy_sig, sig)


# ---- verification ----

def record_from_bundle(bundle: dict) -> dict:
    return bundle["record"]


def verify_attestation(bundle: dict,
                       expected_pq_algorithm: str = None) -> bool:
    """Full cryptographic validation of a bundle: canonical
    anchor, legacy ECDSA authorisation against the referenced
    script's HASH160, and the PQ proof of possession. Returns
    False (never raises) for any malformed or tampered bundle.
    This is the same check the standalone verifier and the
    claims registry run.

    Suite pinning (merged from the review seat's verifier
    discipline): when ``expected_pq_algorithm`` is given, the
    bundle must name exactly that PQ suite. A bundle can never
    talk a verifier into a different suite than the one the
    verifier pinned out of band - algorithm selection from
    untrusted input is how downgrade attacks start. Internal
    callers that handle both suites (the registry) may leave
    it unpinned; external verification should pin."""
    try:
        record = bundle["record"]
        if int(record["version"]) != VERSION:
            return False
        if expected_pq_algorithm is not None \
                and record["pq_algorithm"] != expected_pq_algorithm:
            return False
        script = bytes.fromhex(record["script_pubkey"])
        if _sha256(script).hex() != record["script_hash"]:
            return False
        if address_to_scriptpubkey(record["address"]) != script:
            return False
        pq_pub = bytes.fromhex(record["pq_public_key"])
        if pq_key_hash(record["pq_algorithm"], pq_pub).hex() \
                != record["pq_key_hash"]:
            return False
        anchor = attestation_anchor(record)
        if bundle.get("anchor") != anchor.hex():
            return False
        # legacy authorisation
        key_hash = script_hash160(script)
        # Seat boundary, adopted: a P2WPKH reference commits to
        # a COMPRESSED key; a signature whose header claims an
        # uncompressed key cannot authorise it.
        if script[:2] == b"\x00\x14":
            _r, _s, _recid, compressed = \
                secp256k1._parse_signature(
                    bundle["legacy_signature"])
            if not compressed:
                return False
        if not secp256k1.verify_message(
                key_hash, _legacy_message(anchor),
                bundle["legacy_signature"]):
            return False
        # PQ proof of possession
        pq_sig = bytes.fromhex(bundle["pq_signature"])
        alg = record["pq_algorithm"]
        if alg == ALG_WOTS:
            # WOTS+ public key is 67 chain ends; the pub seed is
            # required to verify and is carried in the bundle.
            pub_seed = bytes.fromhex(bundle["pq_pub_seed"])
            return wots.verify(anchor, pq_sig, pq_pub, pub_seed)
        if alg == ALG_XMSS:
            return xmss.verify(anchor, pq_sig, pq_pub)
        return False
    except Exception:
        return False
