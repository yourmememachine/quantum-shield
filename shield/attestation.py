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
      succession_ref, signer_state_checkpoint,
      salt (256-bit, CSPRNG), created_height, min_confirmations,
      created_at, claim_type, outpoint }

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

Round-3 revisions (WAR_ROOM.md round 2):

* **Signer-state checkpoint (P0-4).** The record binds the
  signer's COMPLETE state checkpoint - journal entry count,
  journal head hash, state anchor digest, XMSS public root,
  XMSS leaf index - computed as it will be AFTER this
  signature's index reservation. A bare digest hid exactly
  the fields a verifier needs to see; and the journal now
  checks anchors against the historical prefix, so a state
  rollback or rewrite below the checkpoint is detectable.
* **Claim typing (P1-7).** A record is explicitly
  ADDRESS_LEVEL (binds the PQ key to a script/address: it
  speaks for any output paying to that script, and says
  nothing about any specific coin) or UTXO_LEVEL (additionally
  binds one specific outpoint, txid:vout: it speaks for that
  output only, and goes stale for any successor output when
  the coin is spent - the spend creates a new outpoint, which
  needs its own attestation).
* **Strict format validation (P1-9).** Verification treats
  every bundle as hostile: field lengths, ranges and suite
  sizes are validated exactly before any cryptography runs.
  A correctly-signed record that violates a format invariant
  (a 31-byte salt, a zero min_confirmations, an oversized
  public key) FAILS verification - the invariants are part of
  the format, not courtesy checks.
* **Network scoping (P1-6).** The claim reference is
  H(network genesis hash || scriptPubKey) (shield.chain), so
  claims on different networks can never collide; verifiers
  pin the expected network out of band.

Note: the round-3 record revision is wire-incompatible with
pre-round-3 bundles (the state binding changed shape). Old
bundles fail strict validation and are rejected - fail
closed, as a research prototype should.
"""

from __future__ import annotations

import hashlib
import secrets
import struct
import time

from . import chain, evidence, secp256k1, wots, xmss
from .commitment import address_to_scriptpubkey

DOMAIN = b"BTC-PQ-ATTESTATION-V2"
VERSION = 2

ALG_WOTS = "WOTS+"
ALG_XMSS = "XMSS"
ALGORITHMS = (ALG_WOTS, ALG_XMSS)

ADDRESS_LEVEL = "ADDRESS_LEVEL"
UTXO_LEVEL = "UTXO_LEVEL"
CLAIM_TYPES = (ADDRESS_LEVEL, UTXO_LEVEL)

# Format bounds (P1-9). These are part of the wire format.
MIN_CONFIRMATIONS_FLOOR = 1
MAX_MIN_CONFIRMATIONS = 100_000
MAX_CREATED_HEIGHT = 1_000_000_000
MAX_CREATED_AT = 4_102_444_800          # 2100-01-01 UTC
MAX_JOURNAL_ENTRIES = 1 << 40
_PQ_PUBKEY_LEN = {ALG_WOTS: wots.LEN * wots.N, ALG_XMSS: 64}
_PQ_SIG_LEN = {ALG_WOTS: wots.LEN * wots.N, ALG_XMSS: xmss.SIG_SIZE}

__all__ = [
    "DOMAIN", "VERSION", "ALG_WOTS", "ALG_XMSS", "ALGORITHMS",
    "ADDRESS_LEVEL", "UTXO_LEVEL", "CLAIM_TYPES",
    "MIN_CONFIRMATIONS_FLOOR", "MAX_MIN_CONFIRMATIONS",
    "canonical_encode", "attestation_anchor", "script_hash160",
    "create_record", "attest_with_ring", "attest_with_xmss",
    "verify_attestation", "verify_attestation_evidence",
    "validate_record_format", "record_from_bundle",
    "pq_key_hash", "claim_reference",
]


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def pq_key_hash(pq_algorithm: str, pq_public_key: bytes) -> bytes:
    """The identifier of a PQ key: SHA-256 of its public key
    (for WOTS+ this matches wots.public_key_hash)."""
    return _sha256(pq_public_key)


def claim_reference(record: dict) -> bytes:
    """The network-scoped claim reference for a record:
    H(genesis_hash(network) || scriptPubKey)."""
    return chain.claim_reference(
        record["network"], bytes.fromhex(record["script_pubkey"]))


# ---- signer-state checkpoint ----

_CHECKPOINT_FIELDS = ("journal_entry_count", "journal_head_hash",
                      "state_anchor_digest", "xmss_public_root",
                      "xmss_leaf_index")


def _checkpoint_bytes(cp: dict) -> bytes:
    return (
        struct.pack(">Q", int(cp["journal_entry_count"]))
        + bytes.fromhex(cp["journal_head_hash"])
        + bytes.fromhex(cp["state_anchor_digest"])
        + bytes.fromhex(cp["xmss_public_root"])
        + struct.pack(">q", int(cp["xmss_leaf_index"])))


def _validate_checkpoint(cp) -> list:
    reasons = []
    if not isinstance(cp, dict):
        return ["signer_state_checkpoint is not an object"]
    for name in _CHECKPOINT_FIELDS:
        if name not in cp:
            reasons.append("signer_state_checkpoint missing %s"
                           % name)
    if reasons:
        return reasons
    count = cp["journal_entry_count"]
    if not isinstance(count, int) or isinstance(count, bool) \
            or not (0 <= count <= MAX_JOURNAL_ENTRIES):
        reasons.append("journal_entry_count out of bounds")
    for name in ("journal_head_hash", "state_anchor_digest",
                 "xmss_public_root"):
        value = cp[name]
        if not isinstance(value, str):
            reasons.append("%s is not a hex string" % name)
            continue
        try:
            raw = bytes.fromhex(value)
        except ValueError:
            reasons.append("%s is not valid hex" % name)
            continue
        if len(raw) != 32:
            reasons.append("%s must be exactly 32 bytes" % name)
    leaf = cp["xmss_leaf_index"]
    if not isinstance(leaf, int) or isinstance(leaf, bool) \
            or not (-1 <= leaf <= (1 << 31) - 1):
        reasons.append("xmss_leaf_index out of bounds")
    return reasons


def _check_checkpoint(cp: dict) -> None:
    reasons = _validate_checkpoint(cp)
    if reasons:
        raise ValueError("invalid signer_state_checkpoint: %s"
                         % "; ".join(reasons))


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
    outpoint = record.get("outpoint")
    if outpoint is None:
        txid, vout = b"\x00" * 32, 0xFFFFFFFF
    else:
        txid = bytes.fromhex(outpoint["txid"])
        vout = int(outpoint["vout"])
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
    out += _field(0x0B, _checkpoint_bytes(
        record["signer_state_checkpoint"]))
    out += _field(0x0C, bytes.fromhex(record["salt"]))
    out += _field(0x0D, struct.pack(">q", int(record["created_height"])))
    out += _field(0x0E, struct.pack(">I", int(record["min_confirmations"])))
    out += _field(0x0F, struct.pack(">Q", int(record["created_at"])))
    out += _str_field(0x10, record["claim_type"])
    out += _field(0x11, txid)
    out += _field(0x12, struct.pack(">I", vout))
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


# ---- strict format validation (P1-9) ----

def _hex_len(value, expected: int):
    """(ok, reason): value is a hex string of exactly
    ``expected`` bytes."""
    if not isinstance(value, str):
        return False, "not a hex string"
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return False, "not valid hex"
    if len(raw) != expected:
        return False, "must be exactly %d bytes, got %d" \
            % (expected, len(raw))
    return True, ""


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_record_format(record) -> list:
    """Every format invariant of the record, checked exactly.
    Returns a list of violations (empty = well-formed). This
    runs BEFORE any cryptography in every verification path:
    the verifier assumes the bundle is hostile, and a record
    that violates the format fails even if its signatures are
    genuine - otherwise the invariants are negotiable, and
    whatever is negotiable will be negotiated by an attacker."""
    reasons = []
    if not isinstance(record, dict):
        return ["record is not an object"]

    def need(name):
        if name not in record:
            reasons.append("record missing %s" % name)
            return False
        return True

    if need("version"):
        if not _is_int(record["version"]) \
                or record["version"] != VERSION:
            reasons.append("version must be %d" % VERSION)
    network_ok = False
    if need("network"):
        if record["network"] not in chain.NETWORKS:
            reasons.append("unknown network %r"
                           % (record["network"],))
        else:
            network_ok = True
    for name, size in (("claim_id", 16), ("salt", 32),
                       ("succession_ref", 32), ("pq_key_hash", 32),
                       ("script_hash", 32)):
        if need(name):
            ok, why = _hex_len(record[name], size)
            if not ok:
                reasons.append("%s %s" % (name, why))
    script = None
    if need("script_pubkey"):
        value = record["script_pubkey"]
        if not isinstance(value, str):
            reasons.append("script_pubkey is not a hex string")
        else:
            try:
                script = bytes.fromhex(value)
            except ValueError:
                reasons.append("script_pubkey is not valid hex")
            else:
                if not (1 <= len(script) <= 10_000):
                    reasons.append("script_pubkey length out of "
                                   "bounds")
                elif record.get("script_hash") != _sha256(script).hex():
                    reasons.append("script_hash does not match "
                                   "script_pubkey")
    if need("address"):
        if not isinstance(record["address"], str) \
                or not (1 <= len(record["address"]) <= 100):
            reasons.append("address length out of bounds")
    alg = record.get("pq_algorithm")
    if need("pq_algorithm"):
        if alg not in ALGORITHMS:
            reasons.append("unknown pq_algorithm %r" % (alg,))
    if need("pq_public_key") and alg in _PQ_PUBKEY_LEN:
        ok, why = _hex_len(record["pq_public_key"],
                           _PQ_PUBKEY_LEN[alg])
        if not ok:
            reasons.append("pq_public_key %s for suite %s"
                           % (why, alg))
    if need("signer_state_checkpoint"):
        reasons.extend(_validate_checkpoint(
            record["signer_state_checkpoint"]))
    if need("created_height"):
        value = record["created_height"]
        if not _is_int(value) or not (-1 <= value <= MAX_CREATED_HEIGHT):
            reasons.append("created_height out of bounds")
    if need("min_confirmations"):
        value = record["min_confirmations"]
        if not _is_int(value) or not (
                MIN_CONFIRMATIONS_FLOOR <= value
                <= MAX_MIN_CONFIRMATIONS):
            reasons.append(
                "min_confirmations must be between %d and %d "
                "(a claimant may never set it to zero)"
                % (MIN_CONFIRMATIONS_FLOOR, MAX_MIN_CONFIRMATIONS))
    if need("created_at"):
        value = record["created_at"]
        if not _is_int(value) or not (0 <= value <= MAX_CREATED_AT):
            reasons.append("created_at out of bounds")
    if need("claim_type"):
        ctype = record["claim_type"]
        if ctype not in CLAIM_TYPES:
            reasons.append("unknown claim_type %r" % (ctype,))
        elif ctype == ADDRESS_LEVEL:
            if record.get("outpoint") is not None:
                reasons.append("ADDRESS_LEVEL record must not "
                               "carry an outpoint")
        else:
            outpoint = record.get("outpoint")
            if not isinstance(outpoint, dict):
                reasons.append("UTXO_LEVEL record must carry an "
                               "outpoint")
            else:
                ok, why = _hex_len(outpoint.get("txid"), 32)
                if not ok:
                    reasons.append("outpoint.txid %s" % why)
                elif bytes.fromhex(outpoint["txid"]) == b"\x00" * 32:
                    reasons.append("outpoint.txid must not be "
                                   "the zero txid")
                vout = outpoint.get("vout")
                if not _is_int(vout) or not (0 <= vout <= (1 << 31) - 1):
                    reasons.append("outpoint.vout out of bounds")
    return reasons


def validate_bundle_format(bundle) -> list:
    """Record invariants plus envelope invariants (signature
    sizes are suite-exact)."""
    if not isinstance(bundle, dict) \
            or not isinstance(bundle.get("record"), dict):
        return ["bundle has no record"]
    reasons = validate_record_format(bundle["record"])
    record = bundle["record"]
    alg = record.get("pq_algorithm")
    if alg in _PQ_SIG_LEN:
        ok, why = _hex_len(bundle.get("pq_signature"),
                           _PQ_SIG_LEN[alg])
        if not ok:
            reasons.append("pq_signature %s for suite %s"
                           % (why, alg))
        if alg == ALG_WOTS:
            ok, why = _hex_len(bundle.get("pq_pub_seed"), 32)
            if not ok:
                reasons.append("pq_pub_seed %s" % why)
    ok, why = _hex_len(bundle.get("anchor"), 32)
    if not ok:
        reasons.append("anchor %s" % why)
    if not isinstance(bundle.get("legacy_signature"), str) \
            or not bundle["legacy_signature"]:
        reasons.append("legacy_signature missing")
    return reasons


# ---- record creation ----

def create_record(network: str, address: str, pq_algorithm: str,
                  pq_public_key: bytes, succession_ref: bytes,
                  signer_state_checkpoint: dict,
                  min_confirmations: int = 6,
                  created_height: int = -1,
                  salt: bytes = None,
                  claim_id: bytes = None,
                  created_at: int = None,
                  outpoint: dict = None) -> dict:
    """Build the record dict. The salt is drawn from the OS
    CSPRNG unless explicitly supplied (tests); it must never be
    derived from predictable data - it is what makes the anchor
    a hiding commitment.

    ``signer_state_checkpoint`` is the signer's complete
    state checkpoint as it will be AFTER this signature's
    index reservation (ring.preview_state_checkpoint /
    signer.preview_state_checkpoint). ``outpoint``, when
    given as {"txid": bytes, "vout": int}, makes the record
    UTXO_LEVEL; without it the record is ADDRESS_LEVEL.

    min_confirmations is validated here, at creation: it must
    be positive and within the format bounds. (The registry
    additionally enforces its own policy minimum - a record
    may request MORE depth than policy, never less; see
    shield.registry.)"""
    if network not in chain.NETWORKS:
        raise ValueError("unknown network %r" % (network,))
    if pq_algorithm not in ALGORITHMS:
        raise ValueError("unknown pq_algorithm %r" % (pq_algorithm,))
    if len(pq_public_key) != _PQ_PUBKEY_LEN[pq_algorithm]:
        raise ValueError("pq_public_key must be %d bytes for %s"
                         % (_PQ_PUBKEY_LEN[pq_algorithm],
                            pq_algorithm))
    if salt is None:
        salt = secrets.token_bytes(32)
    if len(salt) != 32:
        raise ValueError("salt must be 32 bytes")
    if claim_id is None:
        claim_id = secrets.token_bytes(16)
    if len(claim_id) != 16:
        raise ValueError("claim_id must be 16 bytes")
    if len(succession_ref) != 32:
        raise ValueError("succession_ref must be 32 bytes")
    _check_checkpoint(signer_state_checkpoint)
    if not _is_int(min_confirmations) or not (
            MIN_CONFIRMATIONS_FLOOR <= min_confirmations
            <= MAX_MIN_CONFIRMATIONS):
        raise ValueError(
            "min_confirmations must be between %d and %d"
            % (MIN_CONFIRMATIONS_FLOOR, MAX_MIN_CONFIRMATIONS))
    if not (-1 <= int(created_height) <= MAX_CREATED_HEIGHT):
        raise ValueError("created_height out of bounds")
    claim_type = ADDRESS_LEVEL
    outpoint_field = None
    if outpoint is not None:
        txid = outpoint["txid"]
        if isinstance(txid, str):
            txid = bytes.fromhex(txid)
        if len(txid) != 32 or txid == b"\x00" * 32:
            raise ValueError("outpoint txid must be 32 bytes "
                             "and non-zero")
        vout = int(outpoint["vout"])
        if not (0 <= vout <= (1 << 31) - 1):
            raise ValueError("outpoint vout out of bounds")
        claim_type = UTXO_LEVEL
        outpoint_field = {"txid": txid.hex(), "vout": vout}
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
        "signer_state_checkpoint": dict(signer_state_checkpoint),
        "salt": salt.hex(),
        "created_height": int(created_height),
        "min_confirmations": int(min_confirmations),
        "created_at": int(time.time()) if created_at is None
                      else int(created_at),
        "claim_type": claim_type,
        "outpoint": outpoint_field,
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
    POST-reservation state checkpoint (see
    ring.preview_state_checkpoint). The reservation the
    signature performs must land exactly on the previewed
    checkpoint - if it does not, the record's checkpoint would
    be wrong, and this raises instead of emitting a bad
    attestation."""
    anchor = attestation_anchor(record)
    legacy_sig = secp256k1.sign_message(legacy_priv,
                                        _legacy_message(anchor))
    sig, pk, ps = ring.sign(key_index, anchor)
    if pk.hex() != record["pq_public_key"]:
        raise ValueError("ring key does not match the record's PQ key")
    actual = ring.state_checkpoint()
    if actual != record["signer_state_checkpoint"]:
        raise ValueError(
            "signer state after reservation does not match the "
            "record's previewed state checkpoint")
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
    actual = signer.state_checkpoint()
    if actual != record["signer_state_checkpoint"]:
        raise ValueError(
            "signer state after reservation does not match the "
            "record's previewed state checkpoint")
    return _bundle(record, legacy_sig, sig)


# ---- verification ----

def record_from_bundle(bundle: dict) -> dict:
    return bundle["record"]


def verify_attestation(bundle: dict,
                       expected_pq_algorithm: str = None,
                       expected_network: str = None) -> bool:
    """Full cryptographic validation of a bundle: strict
    format validation first (P1-9), then canonical anchor,
    legacy ECDSA authorisation against the referenced
    script's HASH160, and the PQ proof of possession. Returns
    False (never raises) for any malformed or tampered bundle.
    This is the same check the standalone verifier and the
    claims registry run.

    Suite and network pinning: when ``expected_pq_algorithm``
    / ``expected_network`` are given, the bundle must name
    exactly those. A bundle can never talk a verifier into a
    different suite or network than the one pinned out of
    band - selection from untrusted input is how downgrade
    and cross-network replay attacks start."""
    try:
        if validate_bundle_format(bundle):
            return False
        record = bundle["record"]
        if expected_pq_algorithm is not None \
                and record["pq_algorithm"] != expected_pq_algorithm:
            return False
        if expected_network is not None \
                and record["network"] != expected_network:
            return False
        script = bytes.fromhex(record["script_pubkey"])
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


def verify_attestation_evidence(bundle: dict,
                                expected_pq_algorithm: str = None,
                                expected_network: str = None):
    """verify_attestation, returning typed evidence
    (shield.evidence.VerifiedAttestation) on success and None
    on failure. This is the ONLY minting path for that
    evidence type: the policy engine's ATTESTED transition
    accepts nothing else."""
    if not verify_attestation(
            bundle,
            expected_pq_algorithm=expected_pq_algorithm,
            expected_network=expected_network):
        return None
    record = bundle["record"]
    return evidence.VerifiedAttestation._mint(
        claim_reference=claim_reference(record).hex(),
        anchor=bundle["anchor"],
        network=record["network"],
        pq_algorithm=record["pq_algorithm"],
        succession_ref=record["succession_ref"],
        claim_type=record["claim_type"])
