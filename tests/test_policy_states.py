import unittest

from shield.policy import (
    MigrationTracker, TransitionError, capability_status,
    protection_plan,
    UNASSESSED, ASSESSED, ATTESTED, PQREADY, MIGRATING, MIGRATED,
    CONFLICT, FAILED)


class TestCapabilityBoundary(unittest.TestCase):
    def test_default_is_pq_committed_not_spendable(self):
        cap = capability_status()
        self.assertEqual(cap["capability"], "PQ-COMMITTED")
        self.assertTrue(cap["pq_committed"])
        self.assertFalse(cap["pq_spendable"])

    def test_plan_carries_capability(self):
        plan = protection_plan([])
        self.assertIn("capability", plan)
        self.assertEqual(plan["capability"]["capability"],
                         "PQ-COMMITTED")
        self.assertFalse(plan["capability"]["pq_spendable"])


class TestMigrationStateMachine(unittest.TestCase):
    def _tracker(self):
        return MigrationTracker("script-hash-ref")

    def _to_attested(self):
        t = self._tracker()
        t.assess({"class": "P2WPKH", "rating": "LOW"})
        t.attest(True)
        return t

    def _to_pqready(self):
        t = self._to_attested()
        t.pq_ready(claim_active=True, succession_committed=True)
        return t

    def test_happy_path_to_pqready(self):
        t = self._to_pqready()
        self.assertEqual(t.state, PQREADY)
        report = t.report()
        self.assertEqual(report["state"], PQREADY)
        self.assertEqual(report["capability"]["capability"],
                         "PQ-COMMITTED")

    def test_assess_requires_valid_scanner_result(self):
        t = self._tracker()
        with self.assertRaises(TransitionError):
            t.assess({"class": "INVALID"})
        with self.assertRaises(TransitionError):
            t.assess({})
        self.assertEqual(t.state, UNASSESSED)

    def test_attest_requires_validity_and_order(self):
        t = self._tracker()
        with self.assertRaises(TransitionError):
            t.attest(True)          # not assessed yet
        t.assess({"class": "P2PKH", "rating": "LOW"})
        with self.assertRaises(TransitionError):
            t.attest(False)         # invalid attestation
        t.attest(True)
        self.assertEqual(t.state, ATTESTED)

    def test_pq_ready_preconditions(self):
        t = self._to_attested()
        with self.assertRaises(TransitionError):
            t.pq_ready(claim_active=False,
                       succession_committed=True)
        with self.assertRaises(TransitionError):
            t.pq_ready(claim_active=True,
                       succession_committed=False)
        t.pq_ready(claim_active=True, succession_committed=True)
        self.assertEqual(t.state, PQREADY)

    def test_migration_blocked_today(self):
        """The boundary that must never blur: with no consensus
        PQ output in existence, MIGRATING is unreachable."""
        t = self._to_pqready()
        with self.assertRaises(TransitionError):
            t.begin_migration(pq_consensus_output=False)
        self.assertEqual(t.state, PQREADY)
        self.assertFalse(
            t.report()["capability"]["pq_spendable"])

    def test_full_path_in_a_pq_consensus_world(self):
        t = self._to_pqready()
        t.begin_migration(pq_consensus_output=True)
        self.assertEqual(t.state, MIGRATING)
        self.assertTrue(
            t.report()["capability"]["pq_spendable"])
        with self.assertRaises(TransitionError):
            t.complete_migration(depth=3, required_depth=6)
        t.complete_migration(depth=6, required_depth=6)
        self.assertEqual(t.state, MIGRATED)

    def test_conflict_and_fail_states(self):
        t = self._to_attested()
        t.flag_conflict("contested claim registered")
        self.assertEqual(t.state, CONFLICT)
        t2 = self._to_pqready()
        t2.fail("destination output invalidated")
        self.assertEqual(t2.state, FAILED)

    def test_history_is_recorded(self):
        t = self._to_pqready()
        states = [(h["from"], h["to"]) for h in t.history]
        self.assertEqual(states, [(UNASSESSED, ASSESSED),
                                  (ASSESSED, ATTESTED),
                                  (ATTESTED, PQREADY)])


if __name__ == "__main__":
    unittest.main()
