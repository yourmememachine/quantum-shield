import unittest

from shield.scanner import classify_script
from shield.policy import protection_plan

GENERATOR_PUBKEY = bytes.fromhex(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")


def _bare_multisig_1_of_1():
    # OP_1 <33-byte pubkey> OP_1 OP_CHECKMULTISIG
    return (b"\x51" + bytes([len(GENERATOR_PUBKEY)]) + GENERATOR_PUBKEY
            + b"\x51\xae")


class TestBareMultisig(unittest.TestCase):
    def test_bare_multisig_classified_exposed(self):
        r = classify_script(_bare_multisig_1_of_1().hex())
        self.assertEqual(r["class"], "P2MS")
        self.assertEqual(r["rating"], "HIGH")
        self.assertTrue(r["pubkey_exposed"])

    def test_policy_sweeps_bare_multisig(self):
        plan = protection_plan([
            {"address": "msig", "class": "P2MS", "rating": "HIGH"}])
        swept = [e["address"]
                 for e in plan["sweep_to_fresh_hash_protected"]]
        self.assertEqual(swept, ["msig"])


if __name__ == "__main__":
    unittest.main()
