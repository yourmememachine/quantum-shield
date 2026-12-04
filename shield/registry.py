"""Claims registry - deterministic conflict resolution for
Attestation v2 claims.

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

**Staged succession.** A successor NEVER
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

**Depth is policy, not claimant input.**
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

**Pinning.** The registry is pinned to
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

**Hash-chained, tamper-evident history.** The registry's
decisions are a deterministic function of its input
history, and ``rebuild`` replays that history from an
export. An export is data, and data can be edited: a
replayed history that was quietly rewritten would rebuild
a different registry with no sign of the edit. The event
log is therefore hash-chained and tamper-evident, the way
the signer journals in this package chain their entries:
every event carries a sequence number, the hash of the
previous event, and its own hash over both plus its
content. ``export_state`` records the chain's head hash
and event count alongside the log, and ``rebuild``
verifies the whole chain - sequence, links, head - BEFORE
replaying anything, rejecting a tampered, reordered,
truncated or extended history outright.

Stated precisely, that chain is tamper-EVIDENT, not
authenticated: it catches edits, swaps, deletions and
insertions, but an editor willing to recompute the entire
chain over a rewritten history produces an export whose
internal chain verifies perfectly. Internal consistency
cannot anchor itself. For an authenticated history, a
deployment retains an **external checkpoint** -
``event_checkpoint()`` emits the head hash, event count
and state digest as a small record kept SEPARATELY from
the export - and passes it to ``rebuild``: the rebuild
then fails closed unless the exported history's head and
count match the checkpoint, and the rebuilt state digest
matches it too. The outside record is what catches the
recomputing editor; without one, no authenticity is
claimed.

The registry is an evidence bookkeeper, not a consensus
mechanism: it confers no spending rights (see the capability
boundary in shield.policy).
"""

from __future__ import annotations

import hashlib
import json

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


# ---- event-log hash chain (tamper-evident) ----
#
# Each recorded event is chained to its predecessor:
# event_hash = SHA256(domain || seq (8B BE) || prev_hash ||
# canonical JSON of the event's content). The genesis
# prev_hash is 32 zero bytes. Verification re-walks the
# whole chain; any edit, swap, deletion or insertion breaks
# a link, the sequence, or the exported head/count.

_EVENT_DOMAIN = b"QS-REGISTRY-EVENT-V1"
_EVENT_GENESIS = "00" * 32
_EVENT_CHAIN_FIELDS = ("seq", "prev_hash", "event_hash")


def _canonical_event_json(core: dict) -> bytes:
    def fallback(value):
        if isinstance(value, (bytes, bytearray)):
            return {"__bytes__": bytes(value).hex()}
        raise TypeError("event field is not JSON-canonical: "
                        "%r" % type(value).__name__)
    return json.dumps(core, sort_keys=True,
                      separators=(",", ":"),
                      default=fallback).encode("utf-8")


def _event_core(event: dict) -> dict:
    return {k: v for k, v in event.items()
            if k not in _EVENT_CHAIN_FIELDS}


def _compute_event_hash(seq: int, prev_hash: str,
                        core: dict) -> str:
    h = hashlib.sha256()
    h.update(_EVENT_DOMAIN)
    h.update(seq.to_bytes(8, "big"))
    h.update(bytes.fromhex(prev_hash))
    h.update(_canonical_event_json(core))
    return h.hexdigest()


def _verify_event_chain(events, expected_count=None,
                        expected_head=None) -> str:
    """Verify an exported event log's hash chain end to
    end and return its head hash. Raises ValueError on any
    break: a missing or wrong sequence number, a prev_hash
    that does not link to the previous event, a content hash
    that does not recompute (an edited event), or a final
    head/count that does not match the export's recorded
    values (a truncated or extended history). An event with
    no chain fields at all is rejected, not grandfathered:
    a history with no hash chain is not a history rebuild
    will replay. This verification establishes internal
    consistency (tamper-evidence) only; authenticity
    against an editor who recomputes the whole chain
    requires the external checkpoint ``rebuild`` accepts."""
    if expected_count is not None \
            and len(events) != expected_count:
        raise ValueError(
            "event log has %d events but the export records "
            "%d: the history was truncated or extended"
            % (len(events), expected_count))
    prev = _EVENT_GENESIS
    for seq, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError("event %d is not an object" % seq)
        if event.get("seq") != seq:
            raise ValueError(
                "event at position %d carries sequence %r: "
                "the history was reordered or edited"
                % (seq, event.get("seq")))
        if event.get("prev_hash") != prev:
            raise ValueError(
                "event %d does not link to its predecessor: "
                "the history was reordered or edited" % seq)
        recorded = event.get("event_hash")
        if not isinstance(recorded, str):
            raise ValueError(
                "event %d carries no chain hash: the history "
                "is not hash-chained" % seq)
        expect = _compute_event_hash(seq, prev,
                                     _event_core(event))
        if recorded != expect:
            raise ValueError(
                "event %d fails its chain hash: its content "
                "was altered after recording" % seq)
        prev = recorded
    if expected_head is not None and prev != expected_head:
        raise ValueError(
            "event log head does not match the export's "
            "recorded head: the history was truncated or "
            "extended")
    return prev


def _verify_external_checkpoint(checkpoint, event_count,
                                event_head) -> None:
    """Fail closed unless an externally retained checkpoint
    agrees with a history's head hash and event count. The
    checkpoint lives OUTSIDE the export, so an editor who
    rewrites the history and recomputes its internal chain
    - head included - still cannot match a head that was
    recorded elsewhere beforehand. Raises ValueError on any
    mismatch or on a malformed checkpoint."""
    if not isinstance(checkpoint, dict):
        raise ValueError(
            "external checkpoint is not a record: rebuild "
            "cannot authenticate the history against it")
    if checkpoint.get("event_count") != event_count:
        raise ValueError(
            "event log has %d events but the external "
            "checkpoint records %r: the history was "
            "truncated, extended or replaced"
            % (event_count, checkpoint.get("event_count")))
    if checkpoint.get("event_head") != event_head:
        raise ValueError(
            "event log head does not match the external "
            "checkpoint's recorded head: the history was "
            "rewritten (a recomputed internal chain does "
            "not match a head retained outside the export)")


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
        self._last_height = None     # last height depths were
                                     # computed at (export/rebuild)
        self._events = []            # ordered register/update
                                     # log: the deterministic
                                     # input history rebuild
                                     # replays, hash-chained
        self._event_head = _EVENT_GENESIS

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
            # atomic step.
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

    # -- event log (deterministic rebuild) --
    def _observer_snapshot(self):
        """The observer's current facts for every anchor
        txid this registry has seen, in StaticChainObserver
        facts form (None value = not currently observed).
        None when the registry has no observer."""
        if self._observer is None:
            return None
        anchors = {}
        for c in self._claims:
            txid = c["anchor_txid"]
            if txid is None or txid in anchors:
                continue
            o = self._observer.anchor_observation(txid)
            anchors[txid] = None if o is None else {
                "anchor": o.anchor.hex(),
                "height": o.block_height,
                "block_hash": o.block_hash,
                "source_outpoint": o.source_outpoint,
                "destination_script_pubkey":
                    o.destination_script_pubkey,
                "destination_output_index":
                    o.destination_output_index,
                "input_outpoints": list(o.input_outpoints),
                "outputs": [list(out) for out in o.outputs]}
        return {"height": self._observer.current_height(),
                "anchors": anchors}

    def _record_event(self, event: dict) -> None:
        event["observer"] = self._observer_snapshot()
        seq = len(self._events)
        event["seq"] = seq
        event["prev_hash"] = self._event_head
        event["event_hash"] = _compute_event_hash(
            seq, self._event_head, _event_core(event))
        self._event_head = event["event_hash"]
        self._events.append(event)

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
        if current_height is not None:
            self._last_height = current_height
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
            self._record_event({
                "op": "register", "bundle": bundle,
                "anchor_txid": anchor_txid,
                "anchor_height": anchor_height,
                "current_height": current_height})
            return claim
        # A standing claim exists: decide the relationship.
        new_pq = record["pq_key_hash"]
        old_record = standing["bundle"]["record"]
        via_succession = new_pq == old_record["succession_ref"]
        same_identity = new_pq == old_record["pq_key_hash"]
        if via_succession or same_identity:
            # Staged: the successor waits for its OWN
            # depth; the standing claim keeps standing until
            # promotion settles.
            claim["succeeds"] = standing["anchor"]
            self._claims.append(claim)
            self._refresh_status(claim, current_height)
            self._settle(reference)
            self._record_event({
                "op": "register", "bundle": bundle,
                "anchor_txid": anchor_txid,
                "anchor_height": anchor_height,
                "current_height": current_height})
            return claim
        # Valid but unauthorised to take over: contested.
        claim["status"] = CONTESTED
        standing["contested"] = True
        self._claims.append(claim)
        self._record_event({
            "op": "register", "bundle": bundle,
            "anchor_txid": anchor_txid,
            "anchor_height": anchor_height,
            "current_height": current_height})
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
        self._last_height = current_height
        for claim in self._claims:
            if claim["status"] in (PENDING, ACTIVE, SUSPENDED,
                                   SUPERSEDED):
                self._refresh_status(claim, current_height)
        for reference in list(self._standing):
            self._settle(reference)
        self._record_event({"op": "update_depth",
                            "current_height": current_height})

    # -- evidence --
    def evidence_for(self, reference: str):
        """Typed evidence (shield.evidence.ConfirmedRegistryClaim)
        that the standing claim for ``reference`` is ACTIVE -
        or None. Issuance goes through
        shield.evidence.issue_confirmed_registry_claim, which
        reads this registry's live state itself: the evidence
        exists only while the claim actually stands at its
        required depth."""
        return ev.issue_confirmed_registry_claim(self, reference)

    # -- deterministic export / rebuild --
    def state_digest(self) -> str:
        """A canonical digest of the registry's decision
        state: every claim's reference, anchor, status,
        depth, contest flag and succession links, plus the
        standing map. Two registries with the same digest
        have reached the same decisions from the same
        inputs."""
        import hashlib
        import json
        claims = [{
            "reference": c["reference"],
            "anchor": c["anchor"],
            "status": c["status"],
            "depth": c["depth"],
            "contested": c["contested"],
            "supersedes": c["supersedes"],
            "succeeds": c["succeeds"],
            "anchor_txid": c["anchor_txid"],
            "anchor_height": c["anchor_height"],
            "anchor_block_hash": c["anchor_block_hash"],
        } for c in self._claims]
        standing = {ref: c["anchor"]
                    for ref, c in self._standing.items()}
        blob = json.dumps(
            {"network": self.network,
             "min_confirmations": self.min_confirmations,
             "accepted_algorithms": list(self.accepted_algorithms),
             "claims": claims, "standing": standing},
            sort_keys=True).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()

    def event_checkpoint(self) -> dict:
        """A small external-checkpoint record for the event
        log: the chain's head hash, the event count, and the
        registry's current state digest. A deployment
        retains this record SEPARATELY from any export (a
        different file, system, or medium) and passes it to
        ``rebuild`` as ``checkpoint=``. Kept inside the
        export it would anchor nothing - an editor rewriting
        the export would rewrite it too; kept outside, it is
        the anchor that catches a history whose internal
        chain was recomputed after editing."""
        return {"event_head": self._event_head,
                "event_count": len(self._events),
                "state_digest": self.state_digest()}

    def export_state(self) -> dict:
        """Export everything needed to rebuild this registry
        deterministically: its configuration, the
        cryptographically validated claim bundles in
        registration order (with the anchor facts
        registration used), the chain observations an
        observer-backed registry was judged against, and the
        hash-chained, tamper-evident event log with its head
        hash and event count, so rebuild can verify the
        chain before replaying it. (For authentication
        against a recomputing editor, retain
        ``event_checkpoint()`` outside the export and pass
        it to rebuild.) The export contains only data the
        registry itself verified - bundles were
        cryptographically validated at registration, and
        rebuild re-validates them."""
        entries = []
        for c in self._claims:
            if c["status"] == CONTESTED:
                relationship = "contested"
            elif c.get("succeeds") is not None:
                relationship = "successor"
            else:
                relationship = "standing"
            entries.append({
                "bundle": c["bundle"],
                "anchor_txid": c["anchor_txid"],
                "anchor_height": c["anchor_height"],
                "anchor_block_hash": c["anchor_block_hash"],
                "relationship": relationship,
            })
        observations = None
        if self._observer is not None:
            obs = self._observer
            anchors = {}
            for c in self._claims:
                if c["anchor_txid"] is None:
                    continue
                o = obs.anchor_observation(c["anchor_txid"])
                if o is not None:
                    anchors[c["anchor_txid"]] = {
                        "anchor": o.anchor.hex(),
                        "height": o.block_height,
                        "block_hash": o.block_hash,
                        "source_outpoint": o.source_outpoint,
                        "destination_script_pubkey":
                            o.destination_script_pubkey,
                        "destination_output_index":
                            o.destination_output_index,
                        "input_outpoints":
                            list(o.input_outpoints),
                        "outputs": [list(out)
                                    for out in o.outputs]}
            observations = {"height": obs.current_height(),
                            "anchors": anchors}
        return {
            "network": self.network,
            "min_confirmations": self.min_confirmations,
            "accepted_algorithms": list(self.accepted_algorithms),
            "current_height": self._last_height,
            "claims": entries,
            "observations": observations,
            "events": self._events,
            "event_count": len(self._events),
            "event_head": self._event_head,
            "event_checkpoint": self.event_checkpoint(),
        }

    @classmethod
    def rebuild(cls, exported: dict, observer=None,
                checkpoint: dict = None):
        """Reconstruct a registry from ``export_state``
        output by replaying its recorded input history:
        every registration (each bundle re-validated
        cryptographically - the export is data, not
        authority) and every depth update, in the original
        order, against the observer facts recorded at each
        step. Registry state is a deterministic function of
        that history - including history-dependent outcomes
        like a promotion at one height followed by a reorg
        suspension at a lower one - so the rebuilt
        registry's ``state_digest`` equals the original's.

        The history's hash chain is verified before it is
        replayed: sequence numbers, prev-hash links,
        per-event content hashes, and the export's recorded
        head hash and event count are checked end to end,
        and a tampered, reordered, truncated or extended
        history raises ValueError without replaying a single
        event. That verification is tamper-evidence -
        internal consistency - not authentication: an
        editor who recomputes the whole chain over a
        rewritten history passes it. Pass ``checkpoint`` -
        an ``event_checkpoint()`` record retained OUTSIDE
        the export - to authenticate: rebuild then fails
        closed unless the exported history's head hash and
        event count match the checkpoint, and the rebuilt
        registry's state digest matches the checkpoint's.

        **Rebuild is historical replay, and only that.**
        Each step is judged against the observer snapshot
        recorded in its event - never against today's
        chain. The modes are not interchangeable: judging
        the recorded history against current facts can
        change history-dependent outcomes (a claim promoted
        at one height and suspended by a reorg at a lower
        one must settle exactly as it did at the time), so
        a live observer is never silently mixed into a
        replay. ``observer`` may be omitted (a snapshot
        observer is constructed from the export) or
        supplied as an object with ``load_facts`` to
        receive the recorded snapshots; any other supplied
        observer raises ValueError naming the two modes.
        Checking the recorded claims against the CURRENT
        chain - live revalidation - is a different
        operation, and rebuild does not perform it: build
        a fresh registry against a live observer and
        register or refresh the claims there."""
        from . import chain as _chain
        events = exported.get("events") or []
        _verify_event_chain(events, exported.get("event_count"),
                            exported.get("event_head"))
        if checkpoint is not None:
            _verify_external_checkpoint(
                checkpoint, exported.get("event_count"),
                exported.get("event_head"))
        if observer is not None \
                and not hasattr(observer, "load_facts"):
            raise ValueError(
                "rebuild performs historical replay from "
                "the observer snapshots recorded in the "
                "export; the supplied observer cannot load "
                "recorded snapshots (it has no load_facts), "
                "so it would judge the history against "
                "today's chain facts instead - live "
                "revalidation, a different operation that "
                "can change history-dependent outcomes and "
                "does not reproduce historical state. Pass "
                "no observer, or an observer with "
                "load_facts, to rebuild; use a fresh "
                "registry against a live observer for live "
                "revalidation")
        if observer is None and any(
                e.get("observer") for e in events):
            observer = _chain.StaticChainObserver(
                network=exported["network"])
        registry = cls(
            network=exported["network"],
            min_confirmations=exported["min_confirmations"],
            accepted_algorithms=tuple(
                exported["accepted_algorithms"]),
            observer=observer)
        for event in events:
            snapshot = event.get("observer")
            if observer is not None and snapshot is not None \
                    and hasattr(observer, "load_facts"):
                observer.load_facts(snapshot)
            if event["op"] == "register":
                if observer is not None:
                    registry.register(
                        event["bundle"],
                        anchor_txid=event["anchor_txid"])
                else:
                    registry.register(
                        event["bundle"],
                        anchor_height=event["anchor_height"],
                        current_height=event["current_height"])
            elif event["op"] == "update_depth":
                registry.update_depth(event["current_height"])
        if checkpoint is not None \
                and checkpoint.get("state_digest") is not None \
                and registry.state_digest() \
                != checkpoint["state_digest"]:
            raise ValueError(
                "rebuilt state digest does not match the "
                "external checkpoint's recorded digest: the "
                "history, though internally consistent, is "
                "not the history the checkpoint was taken "
                "from")
        return registry

    # -- queries --
    def standing_claim(self, reference: str):
        return self._standing.get(reference)

    def claims_for(self, reference: str) -> list:
        return [c for c in self._claims
                if c["reference"] == reference]

    def all_claims(self) -> list:
        return list(self._claims)
