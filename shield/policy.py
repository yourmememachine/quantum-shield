"""Vault policy engine.

Input: scanner results (dicts from shield.scanner), optionally with
per-output context the scanner cannot know on its own:

    {"address": ..., "class": ..., "rating": ...,
     "value_sats": int (optional),
     "spent_from": bool (optional) - True if this address has ever
        been spent from, which means its public key is on-chain,
     "has_pq_commitment": bool (optional)}

Output: a protection plan - which outputs are safe where they are,
which must be swept, which need inspection, the standing rules, and
the structure of a pre-signed emergency migration plan.
"""

from __future__ import annotations

from . import evidence as ev

__all__ = ["protection_plan", "render_plan",
           "emergency_migration_plan", "capability_status",
           "consensus_capability_proof",
           "MigrationTracker", "TransitionError",
           "UNASSESSED", "ASSESSED", "ATTESTED", "PQREADY",
           "MIGRATING", "MIGRATED", "CONFLICT", "FAILED"]


# ---- capability boundary ----
#
# Two capabilities are never blurred in any plan or report this
# module produces:
#   PQ-COMMITTED: post-quantum EVIDENCE exists (attestations
#     anchored, PQ keys committed). True today; it authorises
#     nothing on-chain.
#   PQ-SPENDABLE: coins can be SPENT under post-quantum
#     authorisation. Requires Bitcoin consensus support for a
#     PQ output type. False today; becomes true only if/when a
#     PQ output activates (e.g. a BIP-360-class soft fork).
#
# This boundary used to be a boolean parameter, which meant
# any caller could simply assert it. It is now an
# evidence object (shield.evidence.ConsensusCapabilityProof)
# that only a consensus-capability check can mint - and the
# activation table below is EMPTY, so no such proof can be
# minted for any network, mainnet included, by any code path
# in this package today. Adding an entry is a deliberate code
# change gated on a real activation, not a runtime input.

_ACTIVATED_PQ_OUTPUTS = {
    # (network, output_type) -> activation height.
    # EMPTY as of this writing: no post-quantum output type
    # has activated on any Bitcoin network. BIP-360 (P2QRH /
    # P2MR) is a draft proposal, not an activation.
}


def consensus_capability_proof(network: str, output_type: str,
                               activation_height: int):
    """Issue a ConsensusCapabilityProof - IF the named output
    type has actually activated on the named network per the
    activation table. Raises TransitionError otherwise. For
    mainnet today this ALWAYS raises: there is no path from
    this function to a proof, and therefore no path to
    PQ-SPENDABLE, until a real activation is recorded here.
    Issuance goes through
    shield.evidence.issue_consensus_capability_proof with
    this module's table as the authority."""
    proof = ev.issue_consensus_capability_proof(
        network, output_type, activation_height,
        _ACTIVATED_PQ_OUTPUTS)
    if proof is None:
        key = (network, output_type)
        if key not in _ACTIVATED_PQ_OUTPUTS:
            raise TransitionError(
                "no post-quantum output type %r has activated "
                "on %s; PQ-SPENDABLE cannot be established"
                % (output_type, network))
        raise TransitionError(
            "activation height mismatch for %r on %s"
            % (output_type, network))
    return proof


def _capability_proof_authoritative(proof) -> bool:
    """Re-validate a capability proof at decision time
    against the primary source: the activation table. The
    object is a carrier; the TABLE is the authority. A proof
    whose content hash fails, or whose (network, output
    type, height) the table does not record, establishes
    nothing - in particular, a proof-shaped object naming
    mainnet establishes nothing, because the table has no
    mainnet entry."""
    if not isinstance(proof, ev.ConsensusCapabilityProof):
        return False
    if not ev.content_hash_valid(proof):
        return False
    key = (proof.network, proof.output_type)
    return key in _ACTIVATED_PQ_OUTPUTS \
        and int(proof.activation_height) \
        == int(_ACTIVATED_PQ_OUTPUTS[key])


def capability_status(capability_proof=None) -> dict:
    """The capability boundary for a plan or report. Without
    an authoritative ConsensusCapabilityProof the answer is
    PQ-COMMITTED / pq_spendable False - always. The proof is
    re-validated against the activation table here, at
    decision time: an object the table does not back yields
    NOT-ACTIVE, however it was constructed. A non-proof
    argument is a programming error and raises: silently
    treating True as spendable was the earlier defect."""
    if capability_proof is not None and not isinstance(
            capability_proof, ev.ConsensusCapabilityProof):
        raise TypeError(
            "capability_status requires a "
            "ConsensusCapabilityProof (shield.evidence), not "
            "%r - PQ-SPENDABLE is established by evidence, "
            "never asserted by a caller"
            % type(capability_proof).__name__)
    spendable = _capability_proof_authoritative(capability_proof)
    return {
        "capability": "PQ-SPENDABLE" if spendable
                      else "PQ-COMMITTED",
        "pq_committed": True,
        "pq_spendable": spendable,
        "pq_spendable_note": (
            "Bitcoin consensus recognises a post-quantum spend "
            "condition for this output (%s on %s, activated "
            "at height %d)."
            % (capability_proof.output_type,
               capability_proof.network,
               capability_proof.activation_height)
            if spendable else
            "Bitcoin consensus does not currently recognise any "
            "post-quantum spend condition. Everything in this "
            "system is evidence and preparation (PQ-COMMITTED), "
            "not spend authorisation."),
    }


# ---- migration state machine ----

UNASSESSED = "UNASSESSED"
ASSESSED = "ASSESSED"
ATTESTED = "ATTESTED"
PQREADY = "PQREADY"
MIGRATING = "MIGRATING"
MIGRATED = "MIGRATED"
CONFLICT = "CONFLICT"
FAILED = "FAILED"


class TransitionError(Exception):
    """Raised when a migration transition's cryptographic
    preconditions are not met."""


class MigrationTracker:
    """Per-output migration lifecycle whose transitions take
    EVIDENCE, not booleans:

    UNASSESSED --assess(scanner result)--> ASSESSED
    ASSESSED   --attest(VerifiedAttestation)--> ATTESTED
    ATTESTED   --pq_ready(ConfirmedRegistryClaim +
                 VerifiedSuccessionProof)--> PQREADY
    PQREADY    --begin_migration(ConsensusCapabilityProof)-->
                 MIGRATING        [impossible today, by design:
                                   no such proof can be minted]
    MIGRATING  --complete(ConfirmedMigrationTransaction)-->
                 MIGRATED
    any non-terminal state --flag_conflict--> CONFLICT
    any state  --fail--> FAILED

    Every evidence object is checked for type AND for
    belonging to THIS tracker's reference: evidence about a
    different claim does not move this tracker. Passing True,
    a dict, or a forged/wrong-type object raises
    TransitionError.

    Evidence is a snapshot: it was true when it was issued.
    A transition that consumes registry or succession
    evidence therefore re-validates the underlying facts at
    decision time whenever the tracker is configured with
    the primary sources - a ``registry`` and/or a chain
    ``observer``, constructor-injected the way the registry
    itself takes its observer. With a registry, pq_ready
    re-reads the registry's live standing claim (refreshing
    its depths from its observer first, when it has one):
    the claim must still stand ACTIVE, unreplaced, at its
    required depth. With an observer, pq_ready re-observes
    the attestation anchor and every succession link anchor:
    each must still be present in the active chain, still
    carrying the attested bytes, at or beyond its required
    depth. A reorg between issuance and decision therefore
    blocks the transition and leaves the state unchanged -
    stale evidence moves nothing. A tracker configured with
    neither source runs in the trusted-local mode the
    registry also supports: it checks the evidence objects
    themselves (type, content hash, identity binding) and
    cannot re-observe the chain.
    """

    def __init__(self, reference: str, network: str = "mainnet",
                 registry=None, observer=None):
        self.reference = reference
        self.network = network
        self.state = UNASSESSED
        self.history = []
        self._capability_proof = None
        self._attest_evidence = None
        self._required_depth = None
        self._expected_migration = None
        self._registry = registry
        self._observer = observer

    def _go(self, new_state, note):
        self.history.append(
            {"from": self.state, "to": new_state, "note": note})
        self.state = new_state

    def _require(self, *states):
        if self.state not in states:
            raise TransitionError(
                "transition requires state %s, currently %s"
                % (" or ".join(states), self.state))

    def assess(self, scanner_result: dict):
        self._require(UNASSESSED)
        if not isinstance(scanner_result, dict) \
                or "class" not in scanner_result \
                or scanner_result.get("class") == "INVALID":
            raise TransitionError(
                "assess requires a scanner result with a valid "
                "output class")
        self._go(ASSESSED, "classified as %s (rating %s)"
                 % (scanner_result["class"],
                    scanner_result.get("rating")))

    def attest(self, attestation_evidence):
        self._require(ASSESSED)
        if not isinstance(attestation_evidence,
                          ev.VerifiedAttestation):
            raise TransitionError(
                "attest requires a VerifiedAttestation issued "
                "by shield.attestation's verifier - not a "
                "boolean, not a caller's assertion")
        if not ev.content_hash_valid(attestation_evidence):
            raise TransitionError(
                "attestation evidence fails its content-hash "
                "check: it was not issued in this form by the "
                "verifier")
        if attestation_evidence.claim_reference != self.reference:
            raise TransitionError(
                "attestation evidence is for a different claim "
                "reference")
        if attestation_evidence.network != self.network:
            raise TransitionError(
                "attestation evidence is for network %r, this "
                "tracker is %r"
                % (attestation_evidence.network, self.network))
        self._attest_evidence = attestation_evidence
        self._go(ATTESTED, "valid attestation anchored "
                           "(anchor %s...)"
                 % attestation_evidence.anchor[:16])

    def pq_ready(self, claim_evidence, succession_evidence):
        self._require(ATTESTED)
        if not isinstance(claim_evidence,
                          ev.ConfirmedRegistryClaim):
            raise TransitionError(
                "PQREADY requires a ConfirmedRegistryClaim "
                "issued by the claims registry for an ACTIVE "
                "claim - not a boolean")
        if not ev.content_hash_valid(claim_evidence):
            raise TransitionError(
                "registry evidence fails its content-hash "
                "check: it was not issued in this form by the "
                "registry")
        if claim_evidence.claim_reference != self.reference:
            raise TransitionError(
                "registry evidence is for a different claim "
                "reference")
        if claim_evidence.anchor != self._attest_evidence.anchor:
            raise TransitionError(
                "registry evidence names a different anchor "
                "than the attested bundle")
        if not isinstance(succession_evidence,
                          ev.VerifiedSuccessionProof):
            raise TransitionError(
                "PQREADY requires a VerifiedSuccessionProof "
                "issued by shield.succession's chain verifier "
                "- not a boolean")
        if not ev.content_hash_valid(succession_evidence):
            raise TransitionError(
                "succession proof fails its content-hash "
                "check: it was not issued in this form by the "
                "succession verifier")
        # The FULL claim identity must match the attested
        # record - reference, network, original anchor,
        # current key, pre-committed next key, address and
        # script. Comparing only the next-key hash (the
        # earlier behaviour) let a proof about a different
        # claim with a colliding next-key hash speak for
        # this tracker.
        from . import chain as _chain
        att_ev = self._attest_evidence
        identity_checks = (
            ("claim reference", succession_evidence
             .claim_reference, self.reference),
            ("network genesis hash", succession_evidence
             .network_genesis_hash,
             _chain.genesis_hash(self.network).hex()),
            ("original attestation anchor", succession_evidence
             .original_attestation_anchor, att_ev.anchor),
            ("current PQ key hash", succession_evidence
             .current_pq_key_hash, att_ev.pq_key_hash),
            ("pre-committed next key hash", succession_evidence
             .next_pq_hash, att_ev.succession_ref),
            ("address", succession_evidence.address,
             att_ev.address),
            ("script", succession_evidence.script_pubkey,
             att_ev.script_pubkey),
        )
        for name, got, want in identity_checks:
            if got != want:
                raise TransitionError(
                    "succession proof's %s does not match the "
                    "attested claim's identity" % name)
        self._verify_fresh(claim_evidence, succession_evidence)
        self._required_depth = claim_evidence.required_depth
        self._go(PQREADY, "claim active at depth %d, "
                          "succession committed"
                 % claim_evidence.depth)

    def _verify_fresh(self, claim_evidence, succession_evidence):
        """Decision-time re-validation of the facts the
        evidence was issued against, run by pq_ready before
        it moves. The evidence objects are snapshots; the
        registry and the chain observer are the live primary
        sources. Any fact that no longer holds - the claim
        superseded, suspended, or below depth; an anchor
        reorged out of the active chain or shallower than
        its floor - raises TransitionError and the tracker
        does not move. Sources the tracker was not
        configured with are not consulted (see the class
        docstring on trusted-local mode)."""
        registry = self._registry
        if registry is not None:
            # Refresh the registry's depths from its own
            # observer first, when it has one, so the
            # standing claim is judged on current chain
            # facts, not on the depths stored at issuance.
            if getattr(registry, "_observer", None) is not None:
                registry.update_depth()
            fresh = registry.evidence_for(self.reference)
            if fresh is None:
                raise TransitionError(
                    "the registry no longer reports this "
                    "claim ACTIVE at its required depth: the "
                    "registry evidence is stale (the claim "
                    "was superseded, suspended, or lost "
                    "depth) and PQREADY is refused")
            if fresh.anchor != claim_evidence.anchor \
                    or fresh.anchor \
                    != self._attest_evidence.anchor:
                raise TransitionError(
                    "the registry's standing claim has a "
                    "different anchor than the evidence "
                    "presented: the evidence is stale (a "
                    "successor now stands) and PQREADY is "
                    "refused")
            if fresh.anchor_txid != claim_evidence.anchor_txid:
                raise TransitionError(
                    "the registry's standing claim is "
                    "anchored by a different transaction than "
                    "the evidence presented: the evidence is "
                    "stale and PQREADY is refused")
        observer = self._observer
        if observer is None:
            return
        observer_network = getattr(observer, "network", None)
        if observer_network is not None \
                and observer_network != self.network:
            raise TransitionError(
                "the configured chain observer reports "
                "network %r, this tracker is %r"
                % (observer_network, self.network))
        tip = observer.current_height()
        anchor_txid = claim_evidence.anchor_txid
        if anchor_txid is None:
            raise TransitionError(
                "the registry evidence names no anchor "
                "transaction, so the attestation anchor "
                "cannot be re-observed at decision time: "
                "PQREADY is refused")
        obs = observer.anchor_observation(anchor_txid)
        if obs is None:
            raise TransitionError(
                "the attestation anchor transaction is no "
                "longer observed in the active chain (a "
                "reorg removed it): the evidence is stale "
                "and PQREADY is refused")
        if obs.anchor.hex() != self._attest_evidence.anchor:
            raise TransitionError(
                "the attestation anchor transaction no "
                "longer carries the attested anchor: the "
                "evidence is stale and PQREADY is refused")
        depth = tip - obs.block_height + 1
        if depth < claim_evidence.required_depth:
            raise TransitionError(
                "the attestation anchor's depth is now %d, "
                "below the required %d: the evidence is "
                "stale and PQREADY is refused"
                % (depth, claim_evidence.required_depth))
        required = succession_evidence.required_depth
        links = zip(succession_evidence.anchor_txids,
                    succession_evidence.link_anchor_hashes)
        for txid, anchor_hex in links:
            link_obs = observer.anchor_observation(txid)
            if link_obs is None:
                raise TransitionError(
                    "succession anchor transaction %s is no "
                    "longer observed in the active chain (a "
                    "reorg removed it): the succession proof "
                    "is stale and PQREADY is refused" % txid)
            if link_obs.anchor.hex() != anchor_hex:
                raise TransitionError(
                    "succession anchor transaction %s no "
                    "longer carries its link hash: the "
                    "succession proof is stale and PQREADY "
                    "is refused" % txid)
            link_depth = tip - link_obs.block_height + 1
            if link_depth < required:
                raise TransitionError(
                    "succession anchor %s is now at depth "
                    "%d, below the required %d: the "
                    "succession proof is stale and PQREADY "
                    "is refused" % (txid, link_depth, required))

    def begin_migration(self, capability_proof,
                        expected_source_outpoint=None,
                        expected_destination_script_pubkey=None,
                        expected_destination_output_index=None):
        self._require(PQREADY)
        if not isinstance(capability_proof,
                          ev.ConsensusCapabilityProof):
            raise TransitionError(
                "MIGRATING requires a ConsensusCapabilityProof "
                "(PQ-SPENDABLE established by a consensus "
                "activation). None can be issued for any "
                "network today; the output stays PQ-COMMITTED.")
        if not _capability_proof_authoritative(capability_proof):
            raise TransitionError(
                "capability proof is not backed by the "
                "activation table: the table, not the object, "
                "is the authority on PQ-SPENDABLE, and it "
                "records no such activation")
        if capability_proof.network != self.network:
            raise TransitionError(
                "capability proof is for network %r, this "
                "tracker is %r"
                % (capability_proof.network, self.network))
        self._capability_proof = capability_proof
        self._expected_migration = {
            "source_outpoint": expected_source_outpoint,
            "destination_script_pubkey":
                expected_destination_script_pubkey,
            "destination_output_index":
                expected_destination_output_index,
        }
        self._go(MIGRATING,
                 "consensus PQ output %r available on %s; "
                 "migration begun"
                 % (capability_proof.output_type,
                    capability_proof.network))

    def complete_migration(self, tx_evidence):
        self._require(MIGRATING)
        if not isinstance(tx_evidence,
                          ev.ConfirmedMigrationTransaction):
            raise TransitionError(
                "complete requires a "
                "ConfirmedMigrationTransaction issued by a "
                "chain observer - not caller-supplied depths")
        if not ev.content_hash_valid(tx_evidence):
            raise TransitionError(
                "migration transaction evidence fails its "
                "content-hash check: it was not issued in "
                "this form by a chain observer")
        from . import chain as _chain
        if tx_evidence.network_genesis_hash is not None \
                and tx_evidence.network_genesis_hash \
                != _chain.genesis_hash(self.network).hex():
            raise TransitionError(
                "migration transaction was observed on a "
                "different network than this tracker")
        if tx_evidence.depth < self._required_depth:
            raise TransitionError(
                "migration transaction depth %d below required "
                "%d" % (tx_evidence.depth, self._required_depth))
        if self._expected_migration:
            binding = (
                ("source outpoint", tx_evidence.source_outpoint,
                 self._expected_migration["source_outpoint"]),
                ("destination script",
                 tx_evidence.destination_script_pubkey,
                 self._expected_migration[
                     "destination_script_pubkey"]),
                ("destination output index",
                 tx_evidence.destination_output_index,
                 self._expected_migration[
                     "destination_output_index"]),
            )
            for name, got, want in binding:
                if want is not None and got != want:
                    raise TransitionError(
                        "confirmed migration transaction's %s "
                        "does not match the migration begun "
                        "for this tracker" % name)
        self._go(MIGRATED, "migration confirmed at depth %d "
                           "(block %s)"
                 % (tx_evidence.depth,
                    tx_evidence.block_hash[:16]))

    def flag_conflict(self, reason: str):
        self._require(UNASSESSED, ASSESSED, ATTESTED, PQREADY,
                      MIGRATING)
        self._go(CONFLICT, reason)

    def fail(self, reason: str):
        self._go(FAILED, reason)

    def report(self) -> dict:
        return {
            "reference": self.reference,
            "state": self.state,
            "capability": capability_status(
                self._capability_proof),
            "history": list(self.history),
        }

STANDING_RULES = [
    "Never reuse an address after spending from it. A spend reveals "
    "the public key; any coins later received at that address sit "
    "behind an exposed key.",
    "Keep coins in hash-protected outputs (P2PKH / P2WPKH, fresh and "
    "never spent-from) until Bitcoin adopts post-quantum outputs.",
    "Anchor a post-quantum commitment for every address "
    "holding a material balance, while ECDSA is still safe - the "
    "commitment is only credible if it predates a quantum break. "
    "The default persistent credential is XMSS (many-time, one "
    "identity for years of claims). WOTS+ is an advanced "
    "single-use alternative - one key, one signature, ever - "
    "appropriate for one-shot proofs, not for a standing "
    "identity.",
    "Spend-window warning: spending from a hash-protected address "
    "exposes its public key in the mempool until the transaction "
    "confirms (and forever on-chain afterwards for that key). Plan "
    "fees so the spend confirms quickly, sweep the FULL balance, "
    "and send change to a fresh address - never back to the source.",
    "Keep the PQ signer state (the XMSS reservation journal; "
    "for WOTS+ rings, the ring state file) backed up with the "
    "seed. Losing signer state risks one-time-key reuse; "
    "reusing a one-time key destroys its security. If state "
    "is lost, retire the credential and rotate via the "
    "succession chain.",
    "Keep commitment payloads (off-chain) backed up in at least two "
    "places: the on-chain OP_RETURN hash is useless without the "
    "payload it commits to.",
]


def protection_plan(results) -> dict:
    stay, sweep, inspect_list = [], [], []
    for r in results:
        entry = {"address": r.get("address"),
                 "class": r.get("class"),
                 "value_sats": r.get("value_sats")}
        cls = r.get("class")
        spent_from = r.get("spent_from") is True
        if cls in ("P2PK", "P2TR", "P2MS"):
            entry["reason"] = ("public key exposed by the output "
                                "type itself")
            sweep.append(entry)
        elif spent_from and cls in ("P2PKH", "P2WPKH", "P2SH", "P2WSH"):
            entry["reason"] = ("address has been spent from before, "
                                "so its public key / script is "
                                "revealed on-chain")
            sweep.append(entry)
        elif cls in ("P2SH", "P2WSH", "UNKNOWN"):
            entry["reason"] = ("script contents unknown; classify the "
                                "inner script before deciding")
            inspect_list.append(entry)
        elif cls == "INVALID":
            entry["reason"] = "not a valid address; do not use"
            inspect_list.append(entry)
        else:  # P2PKH / P2WPKH, hash-protected, never spent-from
            entry["reason"] = ("hash-protected and never spent-from; "
                                "safe where it is")
            if not r.get("has_pq_commitment"):
                entry["reason"] += ("; anchor a PQ commitment for "
                                     "this address")
            stay.append(entry)
    return {
        "capability": capability_status(),
        "stay": stay,
        "sweep_to_fresh_hash_protected": sweep,
        "inspect": inspect_list,
        "sweep_destination": (
            "fresh, never-used P2WPKH (or P2PKH) addresses, one per "
            "swept output, generated at sweep time - never an address "
            "that has received or spent before"),
        "rules": list(STANDING_RULES),
        "emergency_plan": emergency_migration_plan(results),
    }


def emergency_migration_plan(results) -> dict:
    """Structure of a pre-signed emergency migration plan.

    This returns the plan STRUCTURE (documents and data formats),
    not signed transactions and not keys. A pre-signed emergency
    transaction signed with ECDSA gives no protection if ECDSA has
    already fallen - its value is speed against a *sudden but not
    yet exploited* break, and it must say so.
    """
    addresses = [r.get("address") for r in results if r.get("address")]
    return {
        "purpose": (
            "If a cryptographically relevant quantum computer is "
            "announced or credibly demonstrated, execute in hours, "
            "not weeks: sweep every exposed or spent-from output to "
            "fresh hash-protected addresses and publish the PQ "
            "commitments that were anchored in advance."),
        "honest_limit": (
            "A pre-signed ECDSA transaction is itself forgeable "
            "once ECDSA falls. Pre-signing buys execution speed "
            "only in the window where a break is known but not yet "
            "exploited at scale. The durable protection is the "
            "pre-anchored PQ commitment, not the pre-signed "
            "transaction."),
        "trigger": (
            "credible public demonstration of Shor's algorithm "
            "against a >=128-bit elliptic curve, or a verified "
            "theft attributable to a quantum key recovery"),
        "steps": [
            "1. Freeze all outgoing payments from exposed addresses.",
            "2. Sweep P2PK / P2TR / spent-from outputs to the fresh "
            "destinations listed in the plan data (below), highest "
            "value first, with fees set for next-block confirmation.",
            "3. Publish / refresh PQ commitments (XMSS by "
            "default; WOTS+ only as a single-use alternative) "
            "for every new destination address.",
            "4. Monitor confirmations; treat any competing spend of "
            "an exposed output as an active attack.",
            "5. When Bitcoin adopts post-quantum outputs (for "
            "example the BIP-360 P2QRH proposal, if activated), "
            "migrate again from hash-protected addresses to true "
            "PQ outputs.",
        ],
        "plan_data_format": {
            "version": 1,
            "entries": [
                {"address": a,
                 "sweep_destination": "<fresh address generated at "
                                      "plan time, recorded here>",
                 "commitment_payload_file": "<file name holding "
                                            "the off-chain payload>",
                 "pq_credential": "<XMSS public root (default "
                                  "persistent credential), or a "
                                  "WOTS+ ring index for the "
                                  "single-use alternative>"}
                for a in addresses
            ],
        },
        "documents_to_keep": [
            "this plan, printed, with the seed backup",
            "PQ signer state backup - XMSS reservation journal "
            "or WOTS+ key ring state file (see rules)",
            "commitment payloads for every anchored address",
            "scanner report the plan was generated from",
        ],
    }


def render_plan(plan: dict) -> str:
    lines = ["PROTECTION PLAN", "=" * 60]
    cap = plan.get("capability") or capability_status()
    lines.append("Capability: %s (PQ-committed: %s, "
                 "PQ-spendable: %s)"
                 % (cap["capability"], cap["pq_committed"],
                    cap["pq_spendable"]))
    lines.append(cap["pq_spendable_note"])
    for section, key in (
            ("Safe where they are", "stay"),
            ("Sweep to fresh hash-protected addresses",
             "sweep_to_fresh_hash_protected"),
            ("Inspect before deciding", "inspect")):
        lines.append("")
        lines.append(section + ":")
        entries = plan[key]
        if not entries:
            lines.append("  (none)")
        for e in entries:
            lines.append("  - %s [%s]: %s"
                         % (e["address"], e["class"], e["reason"]))
    lines.append("")
    lines.append("Sweep destination policy: " + plan["sweep_destination"])
    lines.append("")
    lines.append("Standing rules:")
    for i, rule in enumerate(plan["rules"], 1):
        lines.append("  %d. %s" % (i, rule))
    lines.append("")
    lines.append("Emergency migration plan: see 'emergency_plan' - "
                 + plan["emergency_plan"]["purpose"])
    lines.append("Honest limit: " + plan["emergency_plan"]["honest_limit"])
    return "\n".join(lines)
