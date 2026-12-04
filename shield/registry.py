"""Claims registry - deterministic conflict resolution for
Attestation v2 claims (WAR_ROOM.md finding 3; round-3
revisions per round 2 findings P0-1, P0-2, P1-6, P1-8).

A registry answers one question: for a given Bitcoin output
(identified by its network-scoped claim reference,
H(genesis hash || scriptPubKey) - shield.chain), which PQ
claim currently stands? Without rules, the answer is "whoever
anchored last" - which a Q-day attacker with a recovered
legacy key would win. The rules here are deterministic: the
same sequence of claims and chain observations always
produces the same registry state.

Claim lifecycle: PENDING (anchored, below the required
confirmation depth) -> ACTIVE (depth reached) -> SUPERSEDED
(replaced by an authorised successor). A depth drop (reorg)
suspends an ACTIVE claim back through SUSPENDED until depth
is restored. A claim that cannot take over is CONTESTED.

**Staged succession (round 2, P0-1).** A successor NEVER
supersedes the standing claim at registration time. The old
registry did exactly that, and a reorg that un-confirmed the
successor then left NO standing claim at all - the registry
had destroyed good evidence on the strength of evidence that
turned out not to exist. Now: the successor is registered as
a pending successor, the standing claim keeps standing, and
promotion happens only when the SUCCESSOR's own confirmation
threshold is reached - atomically, in the same depth update
that establishes it. If a promoted successor later loses its
depth to a reorg and its predecessor still meets its own
threshold, the predecessor is restored as standing and the
successor returns to pending. At every height, exactly the
best-confirmed authorised claim stands.

**Depth is policy, not claimant input (round 2, P0-2).**
The registry is configured with a positive minimum
confirmation depth. A record may request MORE depth than
policy; it can never obtain LESS - the effective requirement
is max(policy, record). Records with a non-positive or
out-of-bounds min_confirmations are rejected at format
validation, and this registry refuses construction with a
non-positive policy minimum. Depth itself is computed from
chain observations: when the registry is configured with a
chain observer (shield.chain), anchor heights and the
current height come from the observer - never from integers
the claimant passes in. (Observer-less operation remains
for trusted local use, where the caller IS the chain source;
the security path is the observer.)

**Pinning (round 2, P1-6/P1-8).** The registry is pinned to
one network and an explicit, versioned set of accepted PQ
algorithms, both from local configuration. A bundle from
another network, or naming a suite outside the accepted set,
is rejected: bundles cannot choose the network or the suite
they are judged under, and widening the accepted set is a
configuration change, never a silent default.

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
from . import evidence as ev

__all__ = [
    "ClaimsRegistry", "InvalidClaimError",
    "PENDING", "ACTIVE", "SUSPENDED", "CONTESTED", "SUPERSEDED",
    "DEFAULT_ACCEPTED_ALGORITHMS",
]

PENDING = "PENDING"
ACTIVE = "ACTIVE"
SUSPENDED = "SUSPENDED"
CONTESTED = "CONTESTED"
SUPERSEDED = "SUPERSEDED"

# The accepted-algorithm set, versioned with this code. A
# deployment narrows or widens it ONLY by explicit
# configuration; a bundle can never widen it.
DEFAULT_ACCEPTED_ALGORITHMS = (att.ALG_XMSS, att.ALG_WOTS)

MAX_POLICY_DEPTH = 100_000


class InvalidClaimError(ValueError):
    """Raised when a bundle fails validation or pinning."""


class ClaimsRegistry:
    def __init__(self, network: str = "mainnet",
                 min_confirmations: int = 6,
                 accepted_algorithms=DEFAULT_ACCEPTED_ALGORITHMS,
                 observer=None,
                 required_depth: int = None):
        """``network`` and ``accepted_algorithms`` pin what
        this registry will judge; ``min_confirmations`` is
        the policy floor for depth (a record may demand
        more, never less). ``required_depth`` is accepted as
        a legacy alias and can only raise the floor.
        ``observer`` (shield.chain) supplies anchor heights,
        block hashes and the current height; without one, the
        caller supplies heights directly (trusted-local
        mode)."""
        from . import chain
        if network not in chain.NETWORKS:
            raise ValueError("unknown network %r" % (network,))
        floor = int(min_confirmations)
        if required_depth is not None:
            floor = max(floor, int(required_depth))
        if not (1 <= floor <= MAX_POLICY_DEPTH):
            raise ValueError(
                "registry policy min_confirmations must be "
                "between 1 and %d - confirmation depth is "
                "registry policy and may not be zero"
                % MAX_POLICY_DEPTH)
        accepted = tuple(accepted_algorithms)
        if not accepted or any(a not in att.ALGORITHMS
                                for a in accepted):
            raise ValueError(
                "accepted_algorithms must be a non-empty "
                "subset of %r" % (att.ALGORITHMS,))
        self.network = network
        self.min_confirmations = floor
        self.accepted_algorithms = accepted
        self._observer = observer
        self._claims = []            # every stored claim, in order
        self._standing = {}          # reference -> standing claim

    # -- helpers --
    def _depth(self, claim, current_height):
        if claim["anchor_height"] is None or current_height is None:
            return 0
        return max(0, current_height - claim["anchor_height"] + 1)

    def _required(self, claim):
        """Effective depth requirement: the policy floor, or
        the record's own (validated positive) request when it
        asks for MORE. Never less than policy."""
        requested = int(claim["bundle"]["record"]
                        ["min_confirmations"])
        return max(self.min_confirmations, requested)

    def _is_standing(self, claim):
        return self._standing.get(claim["reference"]) is claim

    def _refresh_status(self, claim, current_height):
        if claim["status"] == CONTESTED:
            return
        depth = self._depth(claim, current_height)
        claim["depth"] = depth
        if claim["status"] == SUPERSEDED:
            return              # depth tracked for restoration
        if self._is_standing(claim):
            if depth >= self._required(claim):
                claim["status"] = ACTIVE
            elif claim["status"] in (ACTIVE, SUSPENDED):
                claim["status"] = SUSPENDED
            else:
                claim["status"] = PENDING
        else:
            # A staged successor: PENDING until promotion,
            # whatever its depth - promotion is a separate,
            # atomic step (P0-1).
            claim["status"] = PENDING

    def _find(self, reference, anchor):
        for c in self._claims:
            if c["reference"] == reference \
                    and c["anchor"] == anchor:
                return c
        return None

    def _settle(self, reference):
        """Promotion and restoration for one reference, run
        after every depth refresh. Promotion: a staged
        successor at its required depth atomically supersedes
        the standing claim. Restoration: if the standing
        claim is SUSPENDED (reorg) and the claim it superseded
        still meets its own requirement, the predecessor
        stands again and the successor returns to pending."""
        standing = self._standing.get(reference)
        if standing is None:
            return
        for c in self._claims:
            if c["reference"] == reference \
                    and c.get("succeeds") == standing["anchor"] \
                    and c["status"] == PENDING \
                    and c["depth"] >= self._required(c):
                standing["status"] = SUPERSEDED
                c["status"] = ACTIVE
                c["supersedes"] = standing["anchor"]
                self._standing[reference] = c
                standing = c
                break
        if standing["status"] == SUSPENDED \
                and standing.get("supersedes"):
            pred = self._find(reference, standing["supersedes"])
            if pred is not None \
                    and pred["status"] == SUPERSEDED \
                    and pred["depth"] >= self._required(pred):
                pred["status"] = ACTIVE
                standing["status"] = PENDING
                standing["supersedes"] = None
                self._standing[reference] = pred

    def _observe(self, claim):
        """Refresh a claim's anchor facts from the observer.
        A disappeared observation (reorg) clears the height:
        depth falls to zero rather than freezing at a stale
        value."""
        if self._observer is None or claim["anchor_txid"] is None:
            return
        obs = self._observer.anchor_observation(
            claim["anchor_txid"])
        if obs is None:
            claim["anchor_height"] = None
            claim["anchor_block_hash"] = None
        else:
            claim["anchor_height"] = obs.block_height
            claim["anchor_block_hash"] = obs.block_hash

    # -- registration --
    def register(self, bundle: dict, anchor_txid: str = None,
                 anchor_height: int = None,
                 current_height: int = None) -> dict:
        if not isinstance(bundle, dict) \
                or not isinstance(bundle.get("record"), dict):
            raise InvalidClaimError("bundle has no record")
        record = bundle["record"]
        if record.get("network") != self.network:
            raise InvalidClaimError(
                "bundle is for network %r; this registry is "
                "pinned to %r"
                % (record.get("network"), self.network))
        if record.get("pq_algorithm") not in self.accepted_algorithms:
            raise InvalidClaimError(
                "bundle's PQ suite %r is not in this "
                "registry's accepted set %r"
                % (record.get("pq_algorithm"),
                   self.accepted_algorithms))
        if not att.verify_attestation(
                bundle,
                expected_pq_algorithm=record["pq_algorithm"],
                expected_network=self.network):
            raise InvalidClaimError(
                "bundle fails cryptographic validation "
                "(format, canonical anchor, legacy "
                "authorisation, or PQ proof of possession)")
        anchor_block_hash = None
        if self._observer is not None:
            if anchor_txid is None:
                raise InvalidClaimError(
                    "this registry is observer-backed: an "
                    "anchor txid is required so depth comes "
                    "from chain observation, not the claimant")
            obs = self._observer.anchor_observation(anchor_txid)
            if obs is not None:
                if obs.anchor != bytes.fromhex(bundle["anchor"]):
                    raise InvalidClaimError(
                        "the anchor transaction does not carry "
                        "this bundle's anchor")
                anchor_height = obs.block_height
                anchor_block_hash = obs.block_hash
            else:
                anchor_height = None
            current_height = self._observer.current_height()
        reference = att.claim_reference(record).hex()
        claim = {
            "reference": reference,
            "script_hash": record["script_hash"],
            "address": record["address"],
            "anchor": bundle["anchor"],
            "bundle": bundle,
            "anchor_txid": anchor_txid,
            "anchor_block_hash": anchor_block_hash,
            "anchor_height": anchor_height,
            "depth": 0,
            "status": PENDING,
            "contested": False,
            "supersedes": None,
            "succeeds": None,
        }
        standing = self._standing.get(reference)
        if standing is None:
            self._standing[reference] = claim
            self._claims.append(claim)
            self._refresh_status(claim, current_height)
            return claim
        # A standing claim exists: decide the relationship.
        new_pq = record["pq_key_hash"]
        old_record = standing["bundle"]["record"]
        via_succession = new_pq == old_record["succession_ref"]
        same_identity = new_pq == old_record["pq_key_hash"]
        if via_succession or same_identity:
            # Staged (P0-1): the successor waits for its OWN
            # depth; the standing claim keeps standing until
            # promotion settles.
            claim["succeeds"] = standing["anchor"]
            self._claims.append(claim)
            self._refresh_status(claim, current_height)
            self._settle(reference)
            return claim
        # Valid but unauthorised to take over: contested.
        claim["status"] = CONTESTED
        standing["contested"] = True
        self._claims.append(claim)
        return claim

    # -- depth tracking --
    def update_depth(self, current_height: int = None) -> None:
        """Recompute every claim's depth/status at the
        current chain height. With an observer, the height
        and anchor inclusions come from the observer (a
        reorg that un-includes an anchor drops its depth to
        zero); otherwise ``current_height`` is required.
        Promotions and restorations settle afterwards."""
        if self._observer is not None:
            current_height = self._observer.current_height()
            for claim in self._claims:
                self._observe(claim)
        elif current_height is None:
            raise ValueError(
                "current_height is required for an "
                "observer-less registry")
        for claim in self._claims:
            if claim["status"] in (PENDING, ACTIVE, SUSPENDED,
                                   SUPERSEDED):
                self._refresh_status(claim, current_height)
        for reference in list(self._standing):
            self._settle(reference)

    # -- evidence --
    def evidence_for(self, reference: str):
        """Typed evidence (shield.evidence.ConfirmedRegistryClaim)
        that the standing claim for ``reference`` is ACTIVE -
        or None. This is the only minting path for that
        evidence type, and it is issued only while the claim
        actually stands at its required depth."""
        claim = self._standing.get(reference)
        if claim is None or claim["status"] != ACTIVE:
            return None
        return ev.ConfirmedRegistryClaim._mint(
            claim_reference=reference,
            anchor=claim["anchor"],
            network=self.network,
            pq_algorithm=claim["bundle"]["record"]
            ["pq_algorithm"],
            depth=claim["depth"],
            required_depth=self._required(claim),
            anchor_txid=claim["anchor_txid"],
            anchor_block_hash=claim["anchor_block_hash"])

    # -- queries --
    def standing_claim(self, reference: str):
        return self._standing.get(reference)

    def claims_for(self, reference: str) -> list:
        return [c for c in self._claims
                if c["reference"] == reference]

    def all_claims(self) -> list:
        return list(self._claims)
