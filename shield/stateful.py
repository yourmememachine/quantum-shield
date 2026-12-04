"""Stateful one-time key discipline for WOTS+ - hardened.

WOTS+ keys are one-time: signing two different messages with the
same key index destroys the scheme's security (an attacker who
sees two signatures under one key can forge). This module makes
reuse impossible rather than merely discouraged, and makes
the state itself rollback- and tamper-evident:

* Keys are derived deterministically from a master seed by index
  (index = a separate one-time key).
* Every index is reserved through a **write-ahead journal**
  before it signs: an append-only file of hash-chained entries,
  fsync'd on every append. Reservation is atomic under a
  single-writer lock file, and the state is re-read from disk
  inside the lock, so concurrent signers cannot race.
* The state file is only a cache of the journal plus the ring
  identifier. On load, the journal chain is verified and the
  state cache is checked against it: a state file claiming an
  index the journal never reserved, a broken chain, or a head
  mismatch is a hard error (StateIntegrityError), never a silent
  repair.
* A crash between journal reservation and state persistence is
  safe by construction: on the next load the journal wins, and
  the index stays burned.
* **Rollback detection:** the journal's head hash and entry
  count form a *state anchor*. The anchor is meant to be
  embedded in on-chain attestations (shield.attestation does
  this). Opening a ring with ``anchor=`` (or calling
  ``check_anchor``) compares the live journal against the
  anchored high-water mark: a journal with fewer entries than
  the anchor - exactly what restoring an old backup produces -
  fails closed with RollbackDetectedError. A local file pair
  alone cannot detect its own rollback; the anchor must come
  from outside the backup, which is why it lives on-chain.

The state/journal files contain the ring identifier (a hash) but
NOT the master seed; the seed is supplied by the caller each
time and checked against the ring identifier. Keep the master
seed itself in proper secret storage; this prototype does not
solve custody.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time

from . import wots

__all__ = [
    "KeyReuseError", "StateIntegrityError", "RollbackDetectedError",
    "StateLockError", "ReservationJournal", "OneTimeKeyRing",
]


class KeyReuseError(Exception):
    """Raised when a one-time key index is asked to sign twice."""


class StateIntegrityError(Exception):
    """Raised when the journal/state pair fails verification."""


class RollbackDetectedError(StateIntegrityError):
    """Raised when the journal is below an anchored high-water
    mark - the signature of a restored old backup."""


class StateLockError(Exception):
    """Raised when the single-writer lock cannot be acquired."""


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


_GENESIS = _sha256(b"QS-JOURNAL-GENESIS-v1")


def _fsync_dir(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _fsync_dir_strict(path: str) -> None:
    """Directory fsync that FAILS CLOSED.
    Used on the journal-creation path: a journal whose
    directory entry is not durably recorded may vanish in a
    crash, taking the reservation record with it - exactly
    the loss this journal exists to prevent. Silently
    ignoring that failure would manufacture a durability
    guarantee the filesystem never gave."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        raise StateIntegrityError(
            "cannot open journal directory %s for fsync: %s"
            % (path, exc))
    try:
        os.fsync(fd)
    except OSError as exc:
        raise StateIntegrityError(
            "directory fsync failed for %s: %s - refusing to "
            "create a journal whose durability cannot be "
            "established" % (path, exc))
    finally:
        os.close(fd)


class ReservationJournal:
    """Append-only, hash-chained reservation journal.

    Each entry: {seq, index, prev, hash} with
    hash = SHA256(prev || seq(8B BE) || index(8B BE) ||
                  "QS-JOURNAL-RESERVE").
    The journal file is the source of truth for which indices
    are burned.
    """

    def __init__(self, journal_path: str):
        self._path = journal_path
        self._entries = []          # list of dicts
        self._used = set()
        self._head = _GENESIS
        if os.path.exists(journal_path):
            self._load()
        else:
            self._create()

    def _create(self) -> None:
        """Create a new empty journal, durably: the file and
        its directory entry are fsync'd, and any failure is a
        hard error - a signer must never run
        on a journal whose creation might not survive the
        crash the journal exists to outlive."""
        directory = os.path.dirname(os.path.abspath(self._path))
        try:
            fd = os.open(self._path,
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            self._load()
            return
        except OSError as exc:
            raise StateIntegrityError(
                "cannot create journal %s: %s"
                % (self._path, exc))
        try:
            os.fsync(fd)
        except OSError as exc:
            raise StateIntegrityError(
                "cannot fsync new journal %s: %s"
                % (self._path, exc))
        finally:
            os.close(fd)
        _fsync_dir_strict(directory)

    # -- loading / verification --
    def _load(self) -> None:
        prev = _GENESIS
        used = set()
        entries = []
        with open(self._path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                    seq = int(e["seq"])
                    index = int(e["index"])
                    recorded_prev = bytes.fromhex(e["prev"])
                    recorded_hash = bytes.fromhex(e["hash"])
                except (ValueError, KeyError, TypeError) as exc:
                    raise StateIntegrityError(
                        "journal entry is malformed: %s" % exc)
                expect = _sha256(prev + seq.to_bytes(8, "big")
                                 + index.to_bytes(8, "big")
                                 + b"QS-JOURNAL-RESERVE")
                if recorded_prev != prev or recorded_hash != expect:
                    raise StateIntegrityError(
                        "journal hash chain is broken at seq %d" % seq)
                if seq != len(entries):
                    raise StateIntegrityError(
                        "journal sequence gap at %d" % seq)
                if index in used:
                    raise StateIntegrityError(
                        "journal reserves index %d twice" % index)
                used.add(index)
                entries.append(e)
                prev = recorded_hash
        self._entries = entries
        self._used = used
        self._head = prev

    def reload(self) -> None:
        self._entries = []
        self._used = set()
        self._head = _GENESIS
        if os.path.exists(self._path):
            self._load()

    # -- queries --
    def used_indices(self) -> list:
        return sorted(self._used)

    def is_used(self, index: int) -> bool:
        return index in self._used

    def __len__(self) -> int:
        return len(self._entries)

    def head(self) -> bytes:
        return self._head

    @staticmethod
    def _anchor_digest(head: bytes, count: int) -> bytes:
        return _sha256(b"QS-STATE-ANCHOR" + head
                       + count.to_bytes(8, "big"))

    def reserved_index_at(self, count: int) -> int:
        """The key index reserved by the ``count``-th entry
        (1-based count of entries). Raises ValueError when
        the journal holds fewer than ``count`` entries."""
        if count < 1 or count > len(self._entries):
            raise ValueError("entry count %d outside journal"
                             % count)
        return int(self._entries[count - 1]["index"])

    def entry_hash_at(self, count: int) -> bytes:
        """The journal head after exactly ``count`` entries -
        the historical head, even when the live journal is
        longer. ``count`` 0 is the genesis head."""
        if count < 0 or count > len(self._entries):
            raise ValueError("entry count %d outside journal"
                             % count)
        if count == 0:
            return _GENESIS
        return bytes.fromhex(self._entries[count - 1]["hash"])

    def anchor(self) -> dict:
        """The externally-anchorable high-water mark."""
        digest = self._anchor_digest(self._head,
                                     len(self._entries))
        return {"entries": len(self._entries),
                "head": self._head.hex(),
                "digest": digest.hex()}

    def checkpoint(self) -> dict:
        """The complete signer-state checkpoint: entry
        count, head hash and anchor digest of
        this journal. Attestation records bind this whole
        structure - not a bare digest - so a verifier can see
        exactly which state was attested."""
        a = self.anchor()
        return {"journal_entry_count": a["entries"],
                "journal_head_hash": a["head"],
                "state_anchor_digest": a["digest"]}

    def preview_anchor_after(self, index: int) -> dict:
        """The anchor this journal WILL have after reserving
        ``index`` next - deterministic from the current head.
        Attestation records embed this preview in their
        signer-state checkpoint, so the checkpoint names the
        state that includes the attestation's own signature
        reservation."""
        seq = len(self._entries)
        entry_hash = _sha256(self._head + seq.to_bytes(8, "big")
                             + index.to_bytes(8, "big")
                             + b"QS-JOURNAL-RESERVE")
        digest = self._anchor_digest(entry_hash, seq + 1)
        return {"entries": seq + 1, "head": entry_hash.hex(),
                "digest": digest.hex()}

    def preview_checkpoint_after(self, index: int) -> dict:
        a = self.preview_anchor_after(index)
        return {"journal_entry_count": a["entries"],
                "journal_head_hash": a["head"],
                "state_anchor_digest": a["digest"]}

    def check_anchor(self, anchor: dict) -> None:
        """Fail closed if this journal is below - or diverges
        from - an anchored high-water mark.

        The comparison is against the journal
        PREFIX at the anchored entry count, not only against
        the live head when counts happen to be equal. A
        rewritten journal that recomputes its own hash chain
        over different reservations and grows LONGER than the
        anchor previously sailed through (more entries looked
        like progress). Now the historical head at the
        anchored count must equal the anchored head, and the
        digest recomputed from that prefix must equal the
        anchored digest: any prefix divergence is rejected,
        however long the rewritten journal is."""
        if anchor is None:
            return
        a_entries = int(anchor["entries"])
        if len(self._entries) < a_entries:
            raise RollbackDetectedError(
                "journal holds %d reservations but the anchored "
                "high-water mark is %d: this state is a restored "
                "old backup (or was rolled back); refusing to "
                "sign" % (len(self._entries), a_entries))
        prefix_head = self.entry_hash_at(a_entries)
        prefix_digest = self._anchor_digest(
            prefix_head, a_entries).hex()
        if anchor.get("head") is not None \
                and prefix_head.hex() != anchor["head"]:
            raise StateIntegrityError(
                "journal prefix diverges from the anchored "
                "head at entry %d: the journal was rewritten "
                "below its anchored high-water mark"
                % a_entries)
        if prefix_digest != anchor["digest"]:
            raise StateIntegrityError(
                "journal prefix digest does not match the "
                "anchored digest at entry %d: the journal was "
                "rewritten below its anchored high-water mark"
                % a_entries)

    # -- mutation --
    def reserve(self, index: int, crash_hook=None) -> None:
        """Atomically record ``index`` as burned, fsync'd,
        before any signature is produced. Raises KeyReuseError
        if the index is already reserved. ``crash_hook`` exists
        for adversarial tests: it runs after the journal append
        and before the caller's state persistence."""
        if index in self._used:
            raise KeyReuseError(
                "one-time key index %d has already signed; reuse "
                "would destroy its security" % index)
        seq = len(self._entries)
        entry_hash = _sha256(self._head + seq.to_bytes(8, "big")
                             + index.to_bytes(8, "big")
                             + b"QS-JOURNAL-RESERVE")
        entry = {"seq": seq, "index": index,
                 "prev": self._head.hex(), "hash": entry_hash.hex()}
        directory = os.path.dirname(os.path.abspath(self._path))
        with open(self._path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        _fsync_dir(directory)
        self._entries.append(entry)
        self._used.add(index)
        self._head = entry_hash
        if crash_hook is not None:
            crash_hook()


class _FileLock:
    """Single-writer lock via O_CREAT|O_EXCL lock file."""

    def __init__(self, lock_path: str, timeout: float = 10.0):
        self._path = lock_path
        self._timeout = timeout
        self._fd = None

    def acquire(self):
        deadline = time.monotonic() + self._timeout
        while True:
            try:
                self._fd = os.open(
                    self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(self._fd, str(os.getpid()).encode())
                return self
            except FileExistsError:
                if time.monotonic() >= deadline:
                    raise StateLockError(
                        "could not acquire signer lock %s within "
                        "%.1fs (another writer holds it)"
                        % (self._path, self._timeout))
                time.sleep(0.01)

    def release(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
            try:
                os.unlink(self._path)
            except FileNotFoundError:
                pass

    def __enter__(self):
        return self.acquire()

    def __exit__(self, *exc):
        self.release()
        return False


def _derive(master_seed: bytes, index: int):
    idx = index.to_bytes(8, "big")
    sk_seed = _sha256(b"QS-WOTS-SK" + master_seed + idx)
    pub_seed = _sha256(b"QS-WOTS-PS" + master_seed + idx)
    return sk_seed, pub_seed


class OneTimeKeyRing:
    """A ring of one-time WOTS+ keys with journaled state.

    ``anchor`` (optional) is a state anchor dict previously
    obtained from :meth:`state_anchor` - typically recovered
    from an on-chain attestation. If the on-disk journal is
    below it, construction fails closed.
    """

    def __init__(self, state_path: str, master_seed: bytes,
                 anchor: dict = None):
        if len(master_seed) < 16:
            raise ValueError("master seed too short")
        self._path = state_path
        self._seed = master_seed
        self._ring_id = hashlib.sha256(
            b"QS-RING" + master_seed).hexdigest()
        self._journal_path = state_path + ".journal"
        self._lock_path = state_path + ".lock"
        # Adversarial-test hook: callable run after the journal
        # reservation, before the state cache is persisted.
        self.crash_hook = None
        self._journal = ReservationJournal(self._journal_path)
        self._load_state_cache()
        self._journal.check_anchor(anchor)

    # -- state cache (the journal is authoritative) --
    def _load_state_cache(self) -> None:
        if os.path.exists(self._path):
            with open(self._path, "r", encoding="utf-8") as fh:
                state = json.load(fh)
            if state.get("ring_id") != self._ring_id:
                raise ValueError(
                    "state file belongs to a different key ring")
            cached_used = set(int(i) for i in state.get("used", []))
            journal_used = set(self._journal.used_indices())
            extra = cached_used - journal_used
            if extra:
                raise StateIntegrityError(
                    "state file claims indices the journal never "
                    "reserved: %s (tampered state cache)"
                    % sorted(extra))
            snap_entries = state.get("journal_entries")
            snap_head = state.get("journal_head")
            if snap_entries is not None:
                if int(snap_entries) > len(self._journal):
                    raise StateIntegrityError(
                        "state cache is ahead of the journal "
                        "(%s > %d entries): inconsistent pair"
                        % (snap_entries, len(self._journal)))
                if int(snap_entries) == len(self._journal) \
                        and snap_head != self._journal.head().hex():
                    raise StateIntegrityError(
                        "state cache head does not match the "
                        "journal head at the same entry count")
        self._persist()

    def _persist(self) -> None:
        state = {"ring_id": self._ring_id,
                 "used": self._journal.used_indices(),
                 "journal_entries": len(self._journal),
                 "journal_head": self._journal.head().hex()}
        directory = os.path.dirname(os.path.abspath(self._path))
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".qs-state-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._path)
            _fsync_dir(directory)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # -- anchors --
    def state_anchor(self) -> dict:
        return self._journal.anchor()

    def preview_state_anchor(self, index: int) -> dict:
        """The state anchor after ``index`` is reserved - see
        ReservationJournal.preview_anchor_after."""
        return self._journal.preview_anchor_after(index)

    def state_checkpoint(self) -> dict:
        """The complete signer-state checkpoint for this ring.
        A one-time ring has no XMSS tree, so
        the XMSS fields carry their null values (zero root,
        leaf index -1)."""
        cp = self._journal.checkpoint()
        cp["xmss_public_root"] = (b"\x00" * 32).hex()
        cp["xmss_leaf_index"] = -1
        return cp

    def preview_state_checkpoint(self, index: int) -> dict:
        """The checkpoint this ring WILL have after ``index``
        is reserved - the value an attestation record binds
        before the signature exists."""
        cp = self._journal.preview_checkpoint_after(index)
        cp["xmss_public_root"] = (b"\x00" * 32).hex()
        cp["xmss_leaf_index"] = -1
        return cp

    def check_anchor(self, anchor: dict) -> None:
        self._journal.reload()
        self._journal.check_anchor(anchor)

    def used_indices(self) -> list:
        return self._journal.used_indices()

    # -- key derivation (never burns an index) --
    def keypair(self, index: int) -> wots.WOTSKeyPair:
        if index < 0:
            raise ValueError("index must be >= 0")
        sk_seed, pub_seed = _derive(self._seed, index)
        return wots.keygen(sk_seed, pub_seed)

    def public_key(self, index: int) -> bytes:
        return self.keypair(index).public_key

    def pub_seed(self, index: int) -> bytes:
        _, pub_seed = _derive(self._seed, index)
        return pub_seed

    # -- signing --
    def sign(self, index: int, message: bytes):
        """Sign with key ``index`` exactly once. Returns
        (signature, public_key, pub_seed). The index is reserved
        in the fsync'd journal - under the single-writer lock,
        with state re-read from disk - BEFORE the signature is
        produced, so a crash wastes the key but can never reuse
        it, and a concurrent signer either waits or fails."""
        with _FileLock(self._lock_path):
            self._journal.reload()
            self._load_state_cache()
            self._journal.reserve(index, crash_hook=self.crash_hook)
            self._persist()
        kp = self.keypair(index)
        return wots.sign(message, kp), kp.public_key, kp.pub_seed
