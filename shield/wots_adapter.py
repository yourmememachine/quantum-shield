"""WOTS+ adapter for the XMSS orchestration layer.

The XMSS layer (shield.xmss) is written against an adapter
contract: it needs WOTS+ key generation, signing, verification
- and, critically, ``wots_pk_from_sig``: reconstruction of the
WOTS+ public key from a signature, without which an XMSS
verifier cannot compute the leaf a signature belongs to. A
boolean-only WOTS+ verify is insufficient for XMSS, which is
why shield.wots exposes pk_from_sig_digest as a first-class
operation.

Conventions (RFC 8391):
* The adapter is constructed with the XMSS public seed; all
  WOTS+ chain hashing uses it.
* ``address`` is the 32-byte RFC address; the OTS index is
  read from it and passed into every chain computation, so
  each XMSS leaf has its own addressed key space.
* The message argument is always a raw 32-byte digest (the
  XMSS H_msg output); signing is digest-mode
  (shield.wots.sign_digest), never a second hash.
* The adapter's secret key is the XMSS secret seed itself.
  Each leaf's WOTS+ chain secrets are expanded from it with
  PRF_keygen (RFC 8391 section 3.1.2), the leaf's OTS address
  binding the expansion to that leaf - the XMSS layer passes
  the secret seed through unchanged, with no intermediate
  per-leaf seed derivation.
"""

from __future__ import annotations

from . import wots

__all__ = ["WotsAdapter"]


class WotsAdapter:
    def __init__(self, pub_seed: bytes):
        if len(pub_seed) != wots.N:
            raise ValueError("pub_seed must be 32 bytes")
        self._pub_seed = pub_seed

    @staticmethod
    def _ots(address: bytes) -> int:
        if len(address) != 32:
            raise ValueError("address must be 32 bytes")
        return int.from_bytes(address[16:20], "big")

    def wots_keygen(self, seed_material: bytes, address: bytes):
        """Return (public_key, secret_key). The secret key is
        the seed material itself (the XMSS secret seed); chain
        secrets are expanded from it by PRF_keygen under the
        address."""
        ots = self._ots(address)
        kp = wots.keygen(seed_material, self._pub_seed,
                         ots_index=ots)
        return kp.public_key, seed_material

    def wots_sign(self, msg: bytes, sk: bytes,
                  address: bytes) -> bytes:
        ots = self._ots(address)
        kp = wots.WOTSKeyPair(sk, self._pub_seed, b"")
        return wots.sign_digest(msg, kp, ots_index=ots)

    def wots_verify(self, msg: bytes, sig: bytes, pk: bytes,
                    address: bytes) -> bool:
        return wots.verify_digest(
            msg, sig, pk, self._pub_seed,
            ots_index=self._ots(address))

    def wots_pk_from_sig(self, msg: bytes, sig: bytes,
                         address: bytes) -> bytes:
        return wots.pk_from_sig_digest(
            msg, sig, self._pub_seed,
            ots_index=self._ots(address))
