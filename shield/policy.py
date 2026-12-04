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


# ---- capability boundary (WAR_ROOM.md finding 6) ----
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
# Round 2, P0-3: this boundary used to be a boolean parameter,
# which meant any caller could simply assert it. It is now an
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
    """Mint a ConsensusCapabilityProof - IF the named output
    type has actually activated on the named network per the
    activation table. Raises TransitionError otherwise. For
    mainnet today this ALWAYS raises: there is no path from
    this function to a proof, and therefore no path to
    PQ-SPENDABLE, until a real activation is recorded here."""
    key = (network, output_type)
    if key not in _ACTIVATED_PQ_OUTPUTS:
        raise TransitionError(
            "no post-quantum output type %r has activated on "
            "%s; PQ-SPENDABLE cannot be established"
            % (output_type, network))
    if int(activation_height) != _ACTIVATED_PQ_OUTPUTS[key]:
        raise TransitionError(
            "activation height mismatch for %r on %s"
            % (output_type, network))
    return ev.ConsensusCapabilityProof._mint(
        network=network, output_type=output_type,
        activation_height=int(activation_height))


def capability_status(capability_proof=None) -> dict:
    """The capability boundary for a plan or report. Without
    a ConsensusCapabilityProof the answer is PQ-COMMITTED /
    pq_spendable False - always. A non-proof argument is a
    programming error and raises: silently treating True as
    spendable was the round-2 defect."""
    if capability_proof is not None and not isinstance(
            capability_proof, ev.ConsensusCapabilityProof):
        raise TypeError(
            "capability_status requires a "
            "ConsensusCapabilityProof (shield.evidence), not "
            "%r - PQ-SPENDABLE is established by evidence, "
            "never asserted by a caller"
            % type(capability_proof).__name__)
    spendable = capability_proof is not None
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


# ---- migration state machine (WAR_ROOM.md finding 6) ----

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
    EVIDENCE, not booleans (round 2, P0-3):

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
    """

    def __init__(self, reference: str, network: str = "mainnet"):
        self.reference = reference
        self.network = network
        self.state = UNASSESSED
        self.history = []
        self._capability_proof = None
        self._attest_evidence = None
        self._required_depth = None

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
        if succession_evidence.next_pq_hash \
                != self._attest_evidence.succession_ref:
            raise TransitionError(
                "succession proof's pre-committed next key "
                "does not match the attested record's "
                "succession reference")
        self._required_depth = claim_evidence.required_depth
        self._go(PQREADY, "claim active at depth %d, "
                          "succession committed"
                 % claim_evidence.depth)

    def begin_migration(self, capability_proof):
        self._require(PQREADY)
        if not isinstance(capability_proof,
                          ev.ConsensusCapabilityProof):
            raise TransitionError(
                "MIGRATING requires a ConsensusCapabilityProof "
                "(PQ-SPENDABLE established by a consensus "
                "activation). None can be minted for any "
                "network today; the output stays PQ-COMMITTED.")
        if capability_proof.network != self.network:
            raise TransitionError(
                "capability proof is for network %r, this "
                "tracker is %r"
                % (capability_proof.network, self.network))
        self._capability_proof = capability_proof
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
        if tx_evidence.depth < self._required_depth:
            raise TransitionError(
                "migration transaction depth %d below required "
                "%d" % (tx_evidence.depth, self._required_depth))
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
