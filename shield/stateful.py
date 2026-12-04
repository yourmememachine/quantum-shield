"""Stateful one-time key discipline for WOTS+.

WOTS+ keys are one-time: signing two different messages with the same
key index destroys the scheme's security (an attacker who sees two
signatures under one key can forge). This module makes reuse
impossible rather than merely discouraged:

* Keys are derived deterministically from a master seed by index
  (index = a separate one-time key).
* A JSON state file records every used index.
* ``sign()`` checks the index, marks it used and persists the state
  file *before* producing the signature (fail-closed: a crash after
  marking wastes a key, it never reuses one).
* Signing with a used index raises :class:`KeyReuseError`, including
  after a restart, because the state is read back from disk.

The state file contains the ring identifier (a hash) but NOT the
master seed; the seed is supplied by the caller each time and checked
against the ring identifier. Keep the master seed itself in proper
secret storage; this prototype does not solve custody.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile

from . import wots

__all__ = ["KeyReuseError", "OneTimeKeyRing"]


class KeyReuseError(Exception):
    """Raised when a one-time key index is asked to sign twice."""


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _derive(master_seed: bytes, index: int):
    idx = index.to_bytes(8, "big")
    sk_seed = _sha256(b"QS-WOTS-SK" + master_seed + idx)
    pub_seed = _sha256(b"QS-WOTS-PS" + master_seed + idx)
    return sk_seed, pub_seed


class OneTimeKeyRing:
    def __init__(self, state_path: str, master_seed: bytes):
        if len(master_seed) < 16:
            raise ValueError("master seed too short")
        self._path = state_path
        self._seed = master_seed
        self._ring_id = hashlib.sha256(
            b"QS-RING" + master_seed).hexdigest()
        if os.path.exists(state_path):
            with open(state_path, "r", encoding="utf-8") as fh:
                state = json.load(fh)
            if state.get("ring_id") != self._ring_id:
                raise ValueError(
                    "state file belongs to a different key ring")
            self._used = set(int(i) for i in state.get("used", []))
        else:
            self._used = set()
            self._persist()

    def _persist(self) -> None:
        state = {"ring_id": self._ring_id,
                 "used": sorted(self._used)}
        directory = os.path.dirname(os.path.abspath(self._path))
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".qs-state-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, indent=2, sort_keys=True)
            os.replace(tmp, self._path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def used_indices(self) -> list:
        return sorted(self._used)

    def keypair(self, index: int) -> wots.WOTSKeyPair:
        """Derive the (still unused) key pair for an index. Deriving a
        public key never marks the index used; only signing does."""
        if index < 0:
            raise ValueError("index must be >= 0")
        sk_seed, pub_seed = _derive(self._seed, index)
        return wots.keygen(sk_seed, pub_seed)

    def public_key(self, index: int) -> bytes:
        return self.keypair(index).public_key

    def pub_seed(self, index: int) -> bytes:
        _, pub_seed = _derive(self._seed, index)
        return pub_seed

    def sign(self, index: int, message: bytes):
        """Sign with key ``index`` exactly once. Returns
        (signature, public_key, pub_seed). Raises KeyReuseError if the
        index has ever signed before."""
        if index in self._used:
            raise KeyReuseError(
                "WOTS+ key index %d has already signed; reuse would "
                "destroy its security" % index)
        # Fail-closed: persist the used mark BEFORE signing.
        self._used.add(index)
        self._persist()
        kp = self.keypair(index)
        return wots.sign(message, kp), kp.public_key, kp.pub_seed
