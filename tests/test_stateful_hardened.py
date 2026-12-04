"""Adversarial tests for the hardened stateful signer
(WAR_ROOM.md finding 5): crash between reservation and sign,
restore-from-old-backup, concurrent signing, tampering."""
import json
import os
import shutil
import tempfile
import threading
import unittest

from shield.stateful import (
    OneTimeKeyRing, KeyReuseError, StateIntegrityError,
    RollbackDetectedError)

SEED = b"\x42" * 32


class TestHardenedRing(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "ring.json")

    def tearDown(self):
        self.tmp.cleanup()

    def _snapshot(self, tag):
        snap = os.path.join(self.tmp.name, tag)
        os.mkdir(snap)
        for suffix in ("", ".journal"):
            src = self.path + suffix
            if os.path.exists(src):
                shutil.copy(src, os.path.join(
                    snap, os.path.basename(src)))
        return snap

    def _restore(self, snap):
        for suffix in ("", ".journal", ".lock"):
            p = self.path + suffix
            if os.path.exists(p):
                os.unlink(p)
        for name in os.listdir(snap):
            shutil.copy(os.path.join(snap, name),
                        os.path.join(self.tmp.name, name))

    def test_crash_between_reservation_and_sign_burns_index(self):
        ring = OneTimeKeyRing(self.path, SEED)

        def boom():
            raise RuntimeError("simulated crash")

        ring.crash_hook = boom
        with self.assertRaises(RuntimeError):
            ring.sign(3, b"never completed")
        # A fresh ring over the same files: index 3 is burned
        # (recovered from the journal), index 4 still works.
        ring2 = OneTimeKeyRing(self.path, SEED)
        self.assertIn(3, ring2.used_indices())
        with self.assertRaises(KeyReuseError):
            ring2.sign(3, b"retry after crash")
        ring2.sign(4, b"next index fine")

    def test_old_backup_restore_detected_against_anchor(self):
        ring = OneTimeKeyRing(self.path, SEED)
        ring.sign(0, b"first")
        snap = self._snapshot("old-backup")
        ring.sign(1, b"second")
        anchor = ring.state_anchor()
        self.assertEqual(anchor["entries"], 2)
        # Restore the old backup (journal knows only index 0).
        self._restore(snap)
        with self.assertRaises(RollbackDetectedError):
            OneTimeKeyRing(self.path, SEED, anchor=anchor)
        # Without the external anchor the pair is self-consistent
        # (that is exactly why the anchor must live on-chain) -
        # but check_anchor against it still fails closed.
        ring_old = OneTimeKeyRing(self.path, SEED)
        with self.assertRaises(RollbackDetectedError):
            ring_old.check_anchor(anchor)

    def test_state_file_tampering_detected(self):
        ring = OneTimeKeyRing(self.path, SEED)
        ring.sign(0, b"x")
        with open(self.path, "r", encoding="utf-8") as fh:
            state = json.load(fh)
        state["used"] = [0, 99]  # claim an index never reserved
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        with self.assertRaises(StateIntegrityError):
            OneTimeKeyRing(self.path, SEED)

    def test_journal_tampering_detected(self):
        ring = OneTimeKeyRing(self.path, SEED)
        ring.sign(0, b"x")
        jpath = self.path + ".journal"
        with open(jpath, "r", encoding="utf-8") as fh:
            entry = json.loads(fh.readline())
        entry["index"] = 7
        with open(jpath, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        with self.assertRaises(StateIntegrityError):
            OneTimeKeyRing(self.path, SEED)

    def test_concurrent_signing_same_index_exactly_one_wins(self):
        results = {"ok": 0, "reuse": 0, "other": []}
        lock = threading.Lock()

        def worker(msg):
            try:
                ring = OneTimeKeyRing(self.path, SEED)
                ring.sign(0, msg)
                with lock:
                    results["ok"] += 1
            except KeyReuseError:
                with lock:
                    results["reuse"] += 1
            except Exception as exc:  # noqa: BLE001
                with lock:
                    results["other"].append(repr(exc))

        threads = [threading.Thread(target=worker,
                                    args=(b"m%d" % i,))
                   for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results["other"], [])
        self.assertEqual(results["ok"], 1)
        self.assertEqual(results["reuse"], 3)

    def test_concurrent_signing_different_indices_all_succeed(self):
        errors = []

        def worker(i):
            try:
                ring = OneTimeKeyRing(self.path, SEED)
                ring.sign(i, b"msg %d" % i)
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        ring = OneTimeKeyRing(self.path, SEED)
        self.assertEqual(ring.used_indices(), [0, 1, 2, 3])

    def test_preview_anchor_matches_post_sign_anchor(self):
        ring = OneTimeKeyRing(self.path, SEED)
        preview = ring.preview_state_anchor(0)
        ring.sign(0, b"x")
        self.assertEqual(ring.state_anchor()["digest"],
                         preview["digest"])
        self.assertEqual(ring.state_anchor()["entries"],
                         preview["entries"])

    def test_journal_is_hash_chained(self):
        ring = OneTimeKeyRing(self.path, SEED)
        ring.sign(0, b"a")
        ring.sign(1, b"b")
        with open(self.path + ".journal", encoding="utf-8") as fh:
            entries = [json.loads(l) for l in fh if l.strip()]
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[1]["prev"], entries[0]["hash"])


if __name__ == "__main__":
    unittest.main()
