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

__all__ = ["protection_plan", "render_plan",
           "emergency_migration_plan", "capability_status",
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

def capability_status(pq_spendable: bool = False) -> dict:
    return {
        "capability": "PQ-SPENDABLE" if pq_spendable
                      else "PQ-COMMITTED",
        "pq_committed": True,
        "pq_spendable": bool(pq_spendable),
        "pq_spendable_note": (
            "Bitcoin consensus recognises a post-quantum spend "
            "condition for this output."
            if pq_spendable else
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
    """Per-output migration lifecycle with explicit
    preconditions per transition:

    UNASSESSED --assess(scanner result)--> ASSESSED
    ASSESSED   --attest(valid attestation)--> ATTESTED
    ATTESTED   --pq_ready(claim ACTIVE + succession committed)-->
                 PQREADY
    PQREADY    --begin_migration(consensus PQ output exists)-->
                 MIGRATING        [impossible today, by design]
    MIGRATING  --complete(depth >= required)--> MIGRATED
    any non-terminal state --flag_conflict--> CONFLICT
    any state  --fail--> FAILED
    """

    def __init__(self, reference: str):
        self.reference = reference
        self.state = UNASSESSED
        self.history = []
        self._pq_spendable = False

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

    def attest(self, attestation_valid: bool):
        self._require(ASSESSED)
        if attestation_valid is not True:
            raise TransitionError(
                "attest requires a cryptographically valid "
                "Attestation v2 bundle")
        self._go(ATTESTED, "valid attestation anchored")

    def pq_ready(self, claim_active: bool,
                 succession_committed: bool):
        self._require(ATTESTED)
        if claim_active is not True:
            raise TransitionError(
                "PQREADY requires the claim to be ACTIVE in the "
                "registry (confirmation depth reached)")
        if succession_committed is not True:
            raise TransitionError(
                "PQREADY requires a pre-committed succession "
                "reference, so the PQ identity can rotate "
                "without trust")
        self._go(PQREADY, "claim active, succession committed")

    def begin_migration(self, pq_consensus_output: bool):
        self._require(PQREADY)
        if pq_consensus_output is not True:
            raise TransitionError(
                "MIGRATING requires a consensus-recognised "
                "post-quantum output type (PQ-SPENDABLE). None "
                "exists on Bitcoin today; the output stays "
                "PQ-COMMITTED.")
        self._pq_spendable = True
        self._go(MIGRATING,
                 "consensus PQ output available; migration begun")

    def complete_migration(self, depth: int, required_depth: int):
        self._require(MIGRATING)
        if int(depth) < int(required_depth):
            raise TransitionError(
                "migration transaction depth %d below required "
                "%d" % (depth, required_depth))
        self._go(MIGRATED, "migration confirmed at depth %d"
                 % depth)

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
            "capability": capability_status(self._pq_spendable),
            "history": list(self.history),
        }

STANDING_RULES = [
    "Never reuse an address after spending from it. A spend reveals "
    "the public key; any coins later received at that address sit "
    "behind an exposed key.",
    "Keep coins in hash-protected outputs (P2PKH / P2WPKH, fresh and "
    "never spent-from) until Bitcoin adopts post-quantum outputs.",
    "Anchor a post-quantum (WOTS+) commitment for every address "
    "holding a material balance, while ECDSA is still safe - the "
    "commitment is only credible if it predates a quantum break.",
    "Spend-window warning: spending from a hash-protected address "
    "exposes its public key in the mempool until the transaction "
    "confirms (and forever on-chain afterwards for that key). Plan "
    "fees so the spend confirms quickly, sweep the FULL balance, "
    "and send change to a fresh address - never back to the source.",
    "Keep the WOTS+ state file backed up with the seed. Losing the "
    "state file risks one-time-key reuse; reusing a WOTS+ key "
    "destroys its security. If state is lost, retire the ring.",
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
            "3. Publish / refresh WOTS+ commitments for every new "
            "destination address.",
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
                 "wots_key_index": "<integer index in the key "
                                   "ring>"}
                for a in addresses
            ],
        },
        "documents_to_keep": [
            "this plan, printed, with the seed backup",
            "WOTS+ key ring state file backup (see rules)",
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
