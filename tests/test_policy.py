import unittest

from shield.policy import protection_plan, render_plan


def _fixture():
    return [
        {"address": "addr-stay", "class": "P2WPKH", "rating": "LOW",
         "value_sats": 50000, "spent_from": False,
         "has_pq_commitment": True},
        {"address": "addr-tr", "class": "P2TR", "rating": "HIGH",
         "value_sats": 70000},
        {"address": "addr-reused", "class": "P2PKH", "rating": "LOW",
         "value_sats": 10000, "spent_from": True},
        {"address": "addr-script", "class": "P2WSH",
         "rating": "UNKNOWN", "value_sats": 30000},
        {"address": "addr-nocommit", "class": "P2PKH", "rating": "LOW",
         "value_sats": 20000, "spent_from": False,
         "has_pq_commitment": False},
    ]


class TestPolicy(unittest.TestCase):
    def setUp(self):
        self.plan = protection_plan(_fixture())

    def test_safe_output_stays(self):
        addrs = [e["address"] for e in self.plan["stay"]]
        self.assertIn("addr-stay", addrs)
        self.assertIn("addr-nocommit", addrs)

    def test_missing_commitment_is_flagged_on_stay(self):
        entry = [e for e in self.plan["stay"]
                 if e["address"] == "addr-nocommit"][0]
        self.assertIn("anchor a PQ commitment", entry["reason"])

    def test_exposed_outputs_swept(self):
        addrs = [e["address"]
                 for e in self.plan["sweep_to_fresh_hash_protected"]]
        self.assertIn("addr-tr", addrs)

    def test_spent_from_output_swept(self):
        addrs = [e["address"]
                 for e in self.plan["sweep_to_fresh_hash_protected"]]
        self.assertIn("addr-reused", addrs)

    def test_unknown_script_inspected(self):
        addrs = [e["address"] for e in self.plan["inspect"]]
        self.assertIn("addr-script", addrs)

    def test_never_reuse_rule_present(self):
        joined = " ".join(self.plan["rules"])
        self.assertIn("Never reuse an address", joined)
        self.assertIn("Spend-window warning", joined)

    def test_emergency_plan_structure(self):
        ep = self.plan["emergency_plan"]
        self.assertIn("honest_limit", ep)
        self.assertIn("forgeable", ep["honest_limit"])
        entries = ep["plan_data_format"]["entries"]
        self.assertEqual(len(entries), 5)
        self.assertIn("wots_key_index", entries[0])

    def test_render_contains_sections(self):
        text = render_plan(self.plan)
        self.assertIn("Safe where they are", text)
        self.assertIn("Sweep to fresh", text)
        self.assertIn("Standing rules", text)


if __name__ == "__main__":
    unittest.main()
