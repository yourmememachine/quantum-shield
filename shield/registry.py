"""Claims registry - deterministic conflict resolution for
Attestation v2 claims (WAR_ROOM.md finding 3).

A registry answers one question: for a given Bitcoin output
(the reference = its scriptPubKey), which PQ claim currently
stands? Without rules, the answer is "whoever anchored last" -
which a Q-day attacker with a recovered legacy key would win.
The rules here are deterministic: the same sequence of claims
and heights always produces the same registry state.

Claim lifecycle: PENDING (anchored, below the required
confirmation depth) -> ACTIVE (depth reached) -> SUPERSEDED
(replaced by an authorised successor). A depth drop (reorg)
suspends an ACTIVE claim back through SUSPENDED until depth is
restored. A claim that cannot take over is CONTESTED.

Takeover rules for a reference that already has a standing
claim - the new claim must be cryptographically VALID first
(shield.attestation.verify_attestation; an invalid claim is
rejected outright, it never enters the registry). Then:

* **Succession takeover:** the new claim's PQ key hash equals
  the standing claim's pre-committed ``succession_ref``. The
  rotation was authorised before it was needed, by the key it
  replaces. This is the only takeover path that survives the
  legacy key being broken, which is the entire point.
* **Same-identity refresh:** the new claim names the SAME PQ
  key as the standing claim (re-anchoring the same identity,
  e.g. at a greater depth). Same claimant, no identity change.
* **Everything else is CONTESTED:** in particular, a claim
  carrying a valid legacy signature but pointing at a
  *different, uncommitted* PQ key. Note on the wording of the
  rule: "authorised by the same legacy key" cannot by itself
  authorise a PQ-identity switch, because attestation validity
  already requires the legacy key - if a legacy signature alone
  could replace the PQ key, the succession rule would never
  bind, and a compromised (or quantum-recovered) legacy key
  could silently re-point every claim. So the legacy-key path
  authorises refresh of the SAME PQ identity; switching PQ
  identity requires the succession path. A contested claim is
  stored, the standing claim is flagged, and neither silently
  replaces the other.

The registry is an evidence bookkeeper, not a consensus
mechanism: it confers no spending rights (see the capability
boundary in shield.policy).
"""

from __future__ import annotations

from . import attestation as att

__all__ = [
    "ClaimsRegistry", "InvalidClaimError",
    "PENDING", "ACTIVE", "SUSPENDED", "CONTESTED", "SUPERSEDED",
]

PENDING = "PENDING"
ACTIVE = "ACTIVE"
SUSPENDED = "SUSPENDED"
CONTESTED = "CONTESTED"
SUPERSEDED = "SUPERSEDED"


class InvalidClaimError(ValueError):
    """Raised when a bundle fails cryptographic validation."""


class ClaimsRegistry:
    def __init__(self, required_depth: int = None):
        """``required_depth`` overrides the per-record
        min_confirmations when set."""
        self._required_depth = required_depth
        self._claims = []            # every stored claim, in order
        self._standing = {}          # reference -> standing claim

    # -- helpers --
    def _depth(self, claim, current_height):
        if claim["anchor_height"] is None or current_height is None:
            return 0
        return max(0, current_height - claim["anchor_height"] + 1)

    def _required(self, claim):
        if self._required_depth is not None:
            return self._required_depth
        return int(claim["bundle"]["record"]["min_confirmations"])

    def _refresh_status(self, claim, current_height):
        if claim["status"] in (CONTESTED, SUPERSEDED):
            return
        depth = self._depth(claim, current_height)
        claim["depth"] = depth
        if depth >= self._required(claim):
            claim["status"] = ACTIVE
        elif claim["status"] == ACTIVE or claim["status"] == SUSPENDED:
            claim["status"] = SUSPENDED
        else:
            claim["status"] = PENDING

    # -- registration --
    def register(self, bundle: dict, anchor_height: int = None,
                 current_height: int = None) -> dict:
        if not att.verify_attestation(bundle):
            raise InvalidClaimError(
                "bundle fails cryptographic validation "
                "(canonical anchor, legacy authorisation, or PQ "
                "proof of possession)")
        record = bundle["record"]
        reference = record["script_hash"]
        claim = {
            "reference": reference,
            "address": record["address"],
            "anchor": bundle["anchor"],
            "bundle": bundle,
            "anchor_height": anchor_height,
            "depth": 0,
            "status": PENDING,
            "contested": False,
            "supersedes": None,
        }
        standing = self._standing.get(reference)
        if standing is None:
            self._standing[reference] = claim
            self._claims.append(claim)
            self._refresh_status(claim, current_height)
            return claim
        # A standing claim exists: decide takeover.
        new_pq = record["pq_key_hash"]
        old_record = standing["bundle"]["record"]
        via_succession = new_pq == old_record["succession_ref"]
        same_identity = new_pq == old_record["pq_key_hash"]
        if via_succession or same_identity:
            claim["supersedes"] = standing["anchor"]
            standing["status"] = SUPERSEDED
            self._standing[reference] = claim
            self._claims.append(claim)
            self._refresh_status(claim, current_height)
            return claim
        # Valid but unauthorised to take over: contested.
        claim["status"] = CONTESTED
        standing["contested"] = True
        self._claims.append(claim)
        return claim

    # -- depth tracking --
    def update_depth(self, current_height: int) -> None:
        """Recompute every live claim's depth/status at a new
        chain height. A reorg that drops depth suspends ACTIVE
        claims; restored depth reactivates them."""
        for claim in self._claims:
            if claim["status"] in (PENDING, ACTIVE, SUSPENDED):
                self._refresh_status(claim, current_height)

    # -- queries --
    def standing_claim(self, reference: str):
        return self._standing.get(reference)

    def claims_for(self, reference: str) -> list:
        return [c for c in self._claims
                if c["reference"] == reference]

    def all_claims(self) -> list:
        return list(self._claims)
