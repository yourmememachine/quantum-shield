"""Canonical AttestationV2 encoding and independent verifier.

Security invariants:
* Encoding is deterministic, bounded, versioned, and rejects non-canonical inputs.
* The Bitcoin anchor commits to EVERY encoded field, including both signatures.
* Legacy authorization binds the script, network, claim, PQ key, succession policy,
  salt and policy depth; it is not a signature over an address string.
* PQ proof-of-possession signs a pre-proof attestation digest, avoiding circularity.
* Verification is stateless and database-free. A PQ verifier for the selected suite
  MUST be supplied; hashlib cannot implement a post-quantum signature algorithm.
* Only P2PKH and P2WPKH single-key scripts are accepted by this v1 verifier.
  Complex scripts require a separate spending-policy authorization verifier.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Callable
import hashlib
try:
    from .bitcoin_ecdsa import sign_compact_message, verify_compact_message_for_script, SignatureError
except ImportError:  # direct module execution with this directory on sys.path
    from bitcoin_ecdsa import sign_compact_message, verify_compact_message_for_script, SignatureError

ANCHOR_DOMAIN=b"BTC-PQ-ATTESTATION-V2"
AUTH_DOMAIN=b"BTC-PQ-LEGACY-AUTH-V2"
POP_DOMAIN=b"BTC-PQ-POP-V2"
MAX_FIELD=1_000_000
MAX_POLICY_DEPTH=65535

class AttestationError(ValueError): pass

def sha256(b: bytes) -> bytes: return hashlib.sha256(b).digest()
def _lp(b: bytes) -> bytes:
    if not isinstance(b,bytes) or len(b)>MAX_FIELD: raise AttestationError("invalid/oversized field")
    return len(b).to_bytes(4,"big")+b

def _u16(n: int) -> bytes:
    if not 0<=n<=65535: raise AttestationError("u16 out of range")
    return n.to_bytes(2,"big")

@dataclass(frozen=True)
class AttestationV2:
    version: int
    network: str
    claim_id: bytes
    script_pubkey: bytes
    script_hash: bytes
    legacy_authorization: bytes
    pq_public_key: bytes
    pq_proof_of_possession: bytes
    succession_next_key_hash: bytes
    salt: bytes
    policy_depth: int

    def _validate(self) -> None:
        if self.version != 2: raise AttestationError("unsupported attestation version")
        if self.network not in ("mainnet","testnet","signet","regtest"): raise AttestationError("unknown network")
        if not self.claim_id or len(self.claim_id)>128: raise AttestationError("claim_id must be 1..128 bytes")
        if not self.script_pubkey or len(self.script_pubkey)>10000: raise AttestationError("invalid scriptPubKey")
        if len(self.script_hash)!=32 or self.script_hash!=sha256(self.script_pubkey): raise AttestationError("script_hash mismatch")
        if len(self.legacy_authorization)!=65: raise AttestationError("legacy authorization must be 65-byte compact signature")
        if not self.pq_public_key or len(self.pq_public_key)>MAX_FIELD: raise AttestationError("invalid PQ public key")
        if not self.pq_proof_of_possession or len(self.pq_proof_of_possession)>MAX_FIELD: raise AttestationError("invalid PQ proof")
        if self.succession_next_key_hash and len(self.succession_next_key_hash)!=32: raise AttestationError("succession hash must be empty or 32 bytes")
        if len(self.salt)!=32: raise AttestationError("salt must be 32 random bytes")
        if not 0<=self.policy_depth<=MAX_POLICY_DEPTH: raise AttestationError("policy_depth out of range")

    def _encode(self, include_legacy: bool=True, include_pop: bool=True) -> bytes:
        """Fixed order, network encoded ASCII, all variable fields u32-length-prefixed."""
        self._validate()
        out=_u16(self.version)+_lp(self.network.encode("ascii"))+_lp(self.claim_id)+_lp(self.script_pubkey)
        out+=self.script_hash
        out+=_lp(self.legacy_authorization if include_legacy else b"")
        out+=_lp(self.pq_public_key)
        out+=_lp(self.pq_proof_of_possession if include_pop else b"")
        out+=_lp(self.succession_next_key_hash)+self.salt+_u16(self.policy_depth)
        return out

    def encode(self) -> bytes: return self._encode(True,True)

    def legacy_authorization_message(self) -> bytes:
        """Message authorized by the old Bitcoin key; excludes both signatures."""
        return AUTH_DOMAIN+sha256(self._encode(include_legacy=False,include_pop=False))

    def attestation_hash(self) -> bytes:
        """PQ PoP message digest: binds legacy authorization and all fields except PoP."""
        return sha256(POP_DOMAIN+self._encode(include_legacy=True,include_pop=False))

    def anchor_hash(self) -> bytes:
        return sha256(ANCHOR_DOMAIN+self.encode())

    @classmethod
    def create_legacy_authorization(cls, *, version: int, network: str, claim_id: bytes,
            script_pubkey: bytes, pq_public_key: bytes, succession_next_key_hash: bytes,
            salt: bytes, policy_depth: int, legacy_private_key: int, compressed: bool=True) -> bytes:
        """Helper for the legacy-key holder to sign the canonical authorization message.

        PQ PoP is created afterward over attestation_hash(). Construct a provisional
        record with a nonempty placeholder PoP to compute the message consistently.
        """
        provisional=cls(version,network,claim_id,script_pubkey,sha256(script_pubkey),b"\x00"*65,
                        pq_public_key,b"placeholder",succession_next_key_hash,salt,policy_depth)
        msg=provisional.legacy_authorization_message()
        return sign_compact_message(legacy_private_key,msg,compressed)

@dataclass(frozen=True)
class AttestationBundle:
    record: AttestationV2

# pq_verify(public_key: bytes, message: bytes, signature: bytes) -> bool
PQVerifier = Callable[[bytes, bytes, bytes], bool]

def verify_attestation(bundle: AttestationBundle | AttestationV2,
                       anchor_from_chain: bytes,
                       pq_verify: PQVerifier,
                       expected_network: str) -> bool:
    """Stateless verification against a chain-observed 32-byte anchor.

    Returns False for malformed or invalid records. pq_verify must be pinned to a
    pre-agreed PQ signature suite; never choose a verifier based on untrusted input.
    """
    try:
        rec=bundle.record if isinstance(bundle,AttestationBundle) else bundle
        if not isinstance(rec,AttestationV2) or len(anchor_from_chain)!=32: return False
        rec._validate()
        if expected_network not in ("mainnet", "testnet", "signet", "regtest") or rec.network != expected_network: return False
        if rec.anchor_hash()!=anchor_from_chain: return False
        # Recompute exactly the legacy message. The placeholder used by the helper
        # is irrelevant because both signature fields are excluded from this digest.
        legacy_msg=rec.legacy_authorization_message()
        verify_compact_message_for_script(legacy_msg,rec.legacy_authorization,rec.script_pubkey)
        if not pq_verify(rec.pq_public_key,rec.attestation_hash(),rec.pq_proof_of_possession): return False
        return True
    except Exception:
        # Fail closed on malformed input or a failing verifier adapter.
        return False


def make_pq_pop_message(record_without_pop: AttestationV2) -> bytes:
    """Return exact digest/message the configured PQ signer must sign."""
    return record_without_pop.attestation_hash()
