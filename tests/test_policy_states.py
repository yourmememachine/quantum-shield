"""Migration state machine + capability boundary, evidence
edition: transitions accept typed evidence
objects issued by the verifying components - never booleans.
Earlier tests passed True/False into these
transitions; that API was the defect."""
import os
import tempfile
import unittest

from shield import attestation as att
from shield import chain
from shield import evidence as ev
from shield import registry as reg
from shield import succession as sx
from shield import wots
from shield import xmss
from shield.policy import (
    MigrationTracker, TransitionError, capability_status,
    consensus_capability_proof, protection_plan,
    UNASSESSED, ASSESSED, ATTESTED, PQREADY, MIGRATING, MIGRATED,
    CONFLICT, FAILED)
from shield.stateful import OneTimeKeyRing

LEGACY_PRIV = 1
ADDR = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
SEED = b"\x21" * 32


class TestCapabilityBoundary(unittest.TestCase):
    def test_default_is_pq_committed_not_spendable(self):
        cap = capability_status()
        self.assertEqual(cap["capability"], "PQ-COMMITTED")
        self.assertTrue(cap["pq_committed"])
        self.assertFalse(cap["pq_spendable"])

    def test_boolean_assertion_raises(self):
        """The earlier defect, as a test: capability_status
        (True) used to return PQ-SPENDABLE. It now raises -
        spendability is evidence, not an assertion."""
        with self.assertRaises(TypeError):
            capability_status(True)

    def test_no_mainnet_capability_proof_can_be_minted(self):
        with self.assertRaises(TransitionError):
            consensus_capability_proof("mainnet", "P2QRH",
                                       900000)
        with self.assertRaises(TransitionError):
            consensus_capability_proof("mainnet", "P2MR", 1)

    def test_evidence_objects_cannot_be_forged_directly(self):
        with self.assertRaises(TypeError):
            ev.ConsensusCapabilityProof(
                network="mainnet", output_type="P2QRH",
                activation_height=1)
        with self.assertRaises(TypeError):
            ev.VerifiedAttestation(
                claim_reference="00" * 32, anchor="00" * 32,
                network="mainnet", pq_algorithm="XMSS",
                succession_ref="00" * 32,
                claim_type="ADDRESS_LEVEL")

    def test_plan_carries_capability(self):
        plan = protection_plan([])
        self.assertIn("capability", plan)
        self.assertEqual(plan["capability"]["capability"],
                         "PQ-COMMITTED")
        self.assertFalse(plan["capability"]["pq_spendable"])


class _EvidenceWorld:
    """Real evidence, issued by the real components: an XMSS
    attestation bundle, its VerifiedAttestation, a registry
    ConfirmedRegistryClaim at depth, and a succession proof -
    genesis link signed by the attestation's XMSS credential
    and anchored in a static observer - whose full claim
    identity matches the record."""

    def __init__(self, tmp):
        self.signer = xmss.XMSSSigner(
            os.path.join(tmp, "xmss.json"), b"\x07" * 32)
        self.successor = xmss.XMSSKeyPair(b"\x09" * 32)
        succession_ref = att.pq_key_hash(
            att.ALG_XMSS, self.successor.public_key)
        self.record = att.create_record(
            network="mainnet", address=ADDR,
            pq_algorithm=att.ALG_XMSS,
            pq_public_key=self.signer.public_key,
            succession_ref=succession_ref,
            signer_state_checkpoint=self.signer
            .preview_state_checkpoint(),
            min_confirmations=6, created_height=100,
            created_at=1700000000)
        self.bundle = att.attest_with_xmss(
            self.record, LEGACY_PRIV, self.signer)
        self.reference = att.claim_reference(self.record).hex()
        self.attestation_evidence = \
            att.verify_attestation_evidence(self.bundle)
        registry = reg.ClaimsRegistry()
        registry.register(self.bundle, anchor_height=100,
                          current_height=110)
        self.claim_evidence = registry.evidence_for(
            self.reference)
        link = sx.build_link(
            bytes.fromhex(self.record["pq_key_hash"]),
            bytes.fromhex(self.record["succession_ref"]),
            ADDR, 1700000000, b"\x05" * 16)
        rotation = {
            "signature": self.signer.sign(sx.link_hash(link)),
            "public_key": self.signer.public_key,
            "pub_seed": self.signer.keypair.pub_seed,
        }
        observer = chain.StaticChainObserver(
            height=110, network="mainnet",
            anchors={"linktx": {
                "anchor": sx.link_hash(link).hex(),
                "height": 100, "block_hash": "ab" * 32}})
        self.succession_evidence = sx.verify_succession_proof(
            [link], [rotation], self.bundle, observer,
            ["linktx"])


class TestMigrationStateMachine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.world = _EvidenceWorld(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _tracker(self):
        return MigrationTracker(self.world.reference)

    def _to_attested(self):
        t = self._tracker()
        t.assess({"class": "P2WPKH", "rating": "LOW"})
        t.attest(self.world.attestation_evidence)
        return t

    def _to_pqready(self):
        t = self._to_attested()
        t.pq_ready(self.world.claim_evidence,
                   self.world.succession_evidence)
        return t

    def test_world_evidence_is_real(self):
        self.assertIsInstance(self.world.attestation_evidence,
                              ev.VerifiedAttestation)
        self.assertIsInstance(self.world.claim_evidence,
                              ev.ConfirmedRegistryClaim)
        self.assertIsInstance(self.world.succession_evidence,
                              ev.VerifiedSuccessionProof)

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

    def test_attest_requires_evidence_not_boolean(self):
        t = self._tracker()
        with self.assertRaises(TransitionError):
            t.attest(self.world.attestation_evidence)  # order
        t.assess({"class": "P2PKH", "rating": "LOW"})
        for bad in (True, False, None, {"valid": True}, "yes"):
            with self.assertRaises(TransitionError):
                t.attest(bad)
        self.assertEqual(t.state, ASSESSED)
        t.attest(self.world.attestation_evidence)
        self.assertEqual(t.state, ATTESTED)

    def test_attest_evidence_for_another_claim_rejected(self):
        other = MigrationTracker("ab" * 32)
        other.assess({"class": "P2PKH", "rating": "LOW"})
        with self.assertRaises(TransitionError):
            other.attest(self.world.attestation_evidence)

    def test_pq_ready_requires_both_evidences(self):
        t = self._to_attested()
        with self.assertRaises(TransitionError):
            t.pq_ready(True, True)
        with self.assertRaises(TransitionError):
            t.pq_ready(self.world.claim_evidence, True)
        with self.assertRaises(TransitionError):
            t.pq_ready(True, self.world.succession_evidence)
        with self.assertRaises(TransitionError):
            t.pq_ready(None, None)
        t.pq_ready(self.world.claim_evidence,
                   self.world.succession_evidence)
        self.assertEqual(t.state, PQREADY)

    def test_migration_blocked_today(self):
        """The boundary that must never blur: with no
        consensus PQ output in existence, MIGRATING is
        unreachable - booleans raise, None raises, and the
        capability minter itself refuses mainnet."""
        t = self._to_pqready()
        for bad in (True, False, None, "P2QRH"):
            with self.assertRaises(TransitionError):
                t.begin_migration(bad)
        self.assertEqual(t.state, PQREADY)
        self.assertFalse(
            t.report()["capability"]["pq_spendable"])

    def test_complete_migration_unreachable_without_proof(self):
        """Because MIGRATING cannot be entered, completion
        cannot be reached either; and raw depth integers are
        not evidence in any case."""
        t = self._to_pqready()
        with self.assertRaises(TransitionError):
            t.complete_migration(True)
        with self.assertRaises(TransitionError):
            t.complete_migration(6)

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
