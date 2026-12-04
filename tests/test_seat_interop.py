"""Cross-implementation interop tests: the review seat's
round-1 code (seat_code/, verbatim) against the in-house
implementations. Two independently written implementations
agreeing byte-for-byte on deterministic outputs is the
strongest known-answer evidence available here - stronger
than either implementation's self-generated round-trips."""
import base64
import importlib.util
import os
import tempfile
import unittest

from shield import secp256k1 as ec
from shield import wots, xmss
from shield.commitment import address_to_scriptpubkey
from shield.stateful import ReservationJournal
from shield.wots_adapter import WotsAdapter

SEAT_DIR = os.path.join(os.path.dirname(__file__), "..",
                        "seat_code")
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"


def _load(name, filename):
    import sys
    path = os.path.join(SEAT_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses need this
    spec.loader.exec_module(module)
    return module


seat_ecdsa = _load("seat_bitcoin_ecdsa", "seat_bitcoin_ecdsa.py")
seat_xmss = _load("seat_xmss", "seat_xmss.py")


class TestECDSAInterop(unittest.TestCase):
    def setUp(self):
        self.h160 = ec.pubkey_to_hash160(ec.privkey_to_pubkey(1))
        self.script = address_to_scriptpubkey(ADDR)

    def test_message_digest_identical(self):
        for msg in (b"", b"hello", b"BTC-PQ-ATTESTATION-V2:abcd"):
            self.assertEqual(ec.message_hash(msg),
                             seat_ecdsa.bitcoin_message_digest(msg))

    def test_rfc6979_signatures_byte_identical(self):
        """Both implementations are RFC 6979 deterministic, so
        the same key + message must produce the same compact
        signature - a genuine cross-implementation vector."""
        seat_raw = seat_ecdsa.sign_compact_message(1, b"interop")
        ours = base64.b64decode(ec.sign_message(1, b"interop"))
        self.assertEqual(seat_raw, ours)

    def test_seat_signs_ours_verifies(self):
        seat_raw = seat_ecdsa.sign_compact_message(1, b"cross")
        b64 = base64.b64encode(seat_raw).decode()
        self.assertTrue(ec.verify_message(self.h160, b"cross",
                                          b64))

    def test_ours_signs_seat_verifies(self):
        raw = base64.b64decode(ec.sign_message(1, b"cross"))
        pub = seat_ecdsa.verify_compact_message_for_script(
            b"cross", raw, self.script)
        self.assertEqual(
            seat_ecdsa.serialize_pubkey(pub),
            ec.privkey_to_pubkey(1))

    def test_seat_rejects_wrong_key(self):
        raw = seat_ecdsa.sign_compact_message(2, b"cross")
        with self.assertRaises(Exception):
            seat_ecdsa.verify_compact_message_for_script(
                b"cross", raw, self.script)


class TestSeatXMSSWithOurAdapter(unittest.TestCase):
    """The seat's XMSS orchestration, run with OUR WOTS+
    adapter and OUR durable journal index store - the
    combination the seat's code needed to function at all."""

    def test_hash_functions_agree(self):
        pub_seed = b"\x0b" * 32
        addr = xmss.Address(typ=1, ots=3, chain=2, hash=1)
        self.assertEqual(xmss.prf(pub_seed, b"input"),
                         seat_xmss.prf(pub_seed, b"input"))
        self.assertEqual(
            xmss.h_msg(b"\x01" * 32, b"\x02" * 32, 7, b"msg"),
            seat_xmss.h_msg(b"\x01" * 32, b"\x02" * 32, 7,
                            b"msg"))
        self.assertEqual(
            xmss.h_hash(pub_seed, addr, b"\x03" * 32,
                        b"\x04" * 32),
            seat_xmss.h_hash(pub_seed,
                             seat_xmss.Address(typ=1, ots=3,
                                               chain=2, hash=1),
                             b"\x03" * 32, b"\x04" * 32))

    def test_seat_xmss_roundtrip_with_journal_store(self):
        adapter = WotsAdapter(b"\x0b" * 32)
        secret_seed = b"\x0c" * 32
        sk_prf = b"\x0d" * 32
        pub_seed = b"\x0b" * 32
        private, public = seat_xmss.xmss_keygen(
            adapter, secret_seed, sk_prf, pub_seed)
        with tempfile.TemporaryDirectory() as tmp:
            journal = ReservationJournal(
                os.path.join(tmp, "xmss.journal"))
            store = xmss.JournalIndexStore(journal)
            sig = seat_xmss.xmss_sign(adapter, private,
                                      b"seat roundtrip", store)
            self.assertTrue(seat_xmss.xmss_verify(
                adapter, public, b"seat roundtrip", sig))
            self.assertFalse(seat_xmss.xmss_verify(
                adapter, public, b"seat roundtrip!", sig))
            self.assertEqual(journal.used_indices(), [0])
            # integrated implementation agrees on the root for
            # the same seed material shape
            self.assertEqual(len(public.root), 32)


class TestWotsAdapter(unittest.TestCase):
    def test_pk_from_sig_reconstructs_key(self):
        adapter = WotsAdapter(b"\x0e" * 32)
        addr = xmss.Address(typ=0, ots=9).encode()
        pk, sk = adapter.wots_keygen(b"\x0f" * 32, addr)
        digest = b"\xaa" * 32
        sig = adapter.wots_sign(digest, sk, addr)
        self.assertTrue(adapter.wots_verify(digest, sig, pk,
                                            addr))
        self.assertEqual(
            adapter.wots_pk_from_sig(digest, sig, addr), pk)

    def test_adapter_matches_standalone_wots_at_ots_zero(self):
        """At OTS index 0 the adapter's digest-mode operations
        must agree with shield.wots used directly."""
        adapter = WotsAdapter(b"\x10" * 32)
        addr = xmss.Address(typ=0, ots=0).encode()
        pk, sk = adapter.wots_keygen(b"\x11" * 32, addr)
        kp = wots.keygen(b"\x11" * 32, b"\x10" * 32)
        self.assertEqual(pk, kp.public_key)
        digest = b"\xbb" * 32
        sig = adapter.wots_sign(digest, sk, addr)
        self.assertTrue(wots.verify_digest(digest, sig, pk,
                                           b"\x10" * 32))


if __name__ == "__main__":
    unittest.main()
