import hashlib
import unittest

from shield.encoding import bech32_encode
from shield.scanner import classify_address, classify_script, scan_many

# Standard published example addresses (Bitcoin wiki / BIP-173 /
# BIP-350 examples and the genesis-block address). Public test
# material only; no keys are involved anywhere in this package.
P2PKH_ADDR = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
P2SH_ADDR = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
P2WPKH_ADDR = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
P2TR_ADDR = ("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v"
             "qzk5jj0")
GENERATOR_PUBKEY = bytes.fromhex(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")


class TestAddresses(unittest.TestCase):
    def test_p2pkh(self):
        r = classify_address(P2PKH_ADDR)
        self.assertEqual(r["class"], "P2PKH")
        self.assertEqual(r["rating"], "LOW")
        self.assertFalse(r["pubkey_exposed"])

    def test_p2pkh_reuse_status_is_unknown_not_guessed(self):
        r = classify_address(P2PKH_ADDR)
        self.assertEqual(r["reuse_status"], "UNKNOWN")

    def test_p2sh_contents_unknown(self):
        r = classify_address(P2SH_ADDR)
        self.assertEqual(r["class"], "P2SH")
        self.assertEqual(r["rating"], "UNKNOWN")

    def test_p2wpkh(self):
        r = classify_address(P2WPKH_ADDR)
        self.assertEqual(r["class"], "P2WPKH")
        self.assertEqual(r["rating"], "LOW")

    def test_p2wsh_via_generated_address(self):
        program = hashlib.sha256(b"example witness script").digest()
        addr = bech32_encode("bc", 0, program)
        r = classify_address(addr)
        self.assertEqual(r["class"], "P2WSH")
        self.assertEqual(r["rating"], "UNKNOWN")

    def test_p2tr_pubkey_exposed(self):
        r = classify_address(P2TR_ADDR)
        self.assertEqual(r["class"], "P2TR")
        self.assertEqual(r["rating"], "HIGH")
        self.assertTrue(r["pubkey_exposed"])

    def test_invalid_address(self):
        bad = P2PKH_ADDR[:-1] + ("x" if P2PKH_ADDR[-1] != "x" else "y")
        r = classify_address(bad)
        self.assertEqual(r["class"], "INVALID")

    def test_garbage_is_invalid(self):
        self.assertEqual(classify_address("not an address")["class"],
                         "INVALID")
        self.assertEqual(classify_address("")["class"], "INVALID")


class TestScripts(unittest.TestCase):
    def test_p2pk_script_is_exposed(self):
        script = (bytes([len(GENERATOR_PUBKEY)]) + GENERATOR_PUBKEY
                  + b"\xac")
        r = classify_script(script.hex())
        self.assertEqual(r["class"], "P2PK")
        self.assertEqual(r["rating"], "HIGH")
        self.assertTrue(r["pubkey_exposed"])

    def test_p2tr_script(self):
        script = b"\x51\x20" + hashlib.sha256(b"tweaked key").digest()
        self.assertEqual(classify_script(script.hex())["class"], "P2TR")

    def test_p2wpkh_script(self):
        script = b"\x00\x14" + hashlib.sha256(b"k").digest()[:20]
        self.assertEqual(classify_script(script.hex())["class"],
                         "P2WPKH")

    def test_script_takes_precedence_over_address(self):
        script = (bytes([len(GENERATOR_PUBKEY)]) + GENERATOR_PUBKEY
                  + b"\xac")
        r = classify_address(P2PKH_ADDR, script_hex=script.hex())
        self.assertEqual(r["class"], "P2PK")


class TestDescriptors(unittest.TestCase):
    def test_wpkh(self):
        r = classify_address("", descriptor="wpkh(%s)" % "x" * 10)
        self.assertEqual(r["class"], "P2WPKH")

    def test_tr(self):
        r = classify_address("", descriptor="tr(%s)" % "x" * 10)
        self.assertEqual(r["class"], "P2TR")

    def test_pk(self):
        r = classify_address("", descriptor="pk(%s)" % "x" * 10)
        self.assertEqual(r["class"], "P2PK")

    def test_sh_wpkh_reports_inner(self):
        r = classify_address("", descriptor="sh(wpkh(%s))" % "x" * 10)
        self.assertEqual(r["class"], "P2WPKH")


class TestScanMany(unittest.TestCase):
    def test_mixed_list(self):
        results = scan_many([P2PKH_ADDR, P2TR_ADDR])
        self.assertEqual([r["class"] for r in results],
                         ["P2PKH", "P2TR"])


if __name__ == "__main__":
    unittest.main()
