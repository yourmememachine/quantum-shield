# WAR ROOM - external review record

## Round 1 - ChatGPT co-design seat

- Conversation: https://chatgpt.com/c/6b1279e2-8a98-83e8-a953-2bfaf825aa8d
- Reviewed: the shield design at commit 47e6998 (60/60 tests).
- **Score: 0.55 / 1.00 - NO-SHIP as a serious security product.**

| Area | Sub-score |
|---|---|
| Threat model | 0.85 |
| Crypto choices | 0.65 |
| Ownership proof | 0.30 |
| Key-state safety | 0.45 |
| Bitcoin integration | 0.40 |
| Migration | 0.65 |
| Novelty | 0.35 |
| Ops readiness | 0.45 |

The seat's core verdict: the threat model and the choice of
hash-based signatures were sound, but a bare hash commitment
proved no control of anything, the one-time-key state was not
rollback-resistant, there was no rule for competing claims, bare
WOTS+ was the wrong long-term credential, and "committed" was
allowed to blur into "spendable". Most of that was right. The
fix round below is the reconciliation.

## Findings and dispositions

### P0

1. **Ownership semantics / authenticated attestation.** A bare
   SHA256(PQ key || address) commitment proves nothing about
   control - anyone can register a claim on anyone else's
   address. **FIXED** - Attestation v2 (`shield/attestation.py`):
   a canonical, versioned, domain-separated record carrying the
   scriptPubKey reference, a random 256-bit salt, and two
   independent authorisations over the attestation anchor: an
   ECDSA signature by the Bitcoin spending key (Bitcoin
   signed-message format, `shield/secp256k1.py`) and a PQ
   proof-of-possession signature. A claim is valid only if BOTH
   verify. Docs state precisely what this proves: historical
   control of the Bitcoin key plus control of the PQ key - not
   legal/beneficial ownership, not consensus spending rights.
2. **Privacy / hiding commitment (seat's Attack 5).** The
   anchor must be a hiding commitment, not a searchable hash of
   guessable data. **FIXED** - the 256-bit salt is drawn from
   the OS CSPRNG (`secrets`), never derived; the record preimage
   stays off-chain until reveal; the anchor is
   SHA256(domain || canonical(record)).
3. **Conflict resolution.** No rules existed for competing
   claims on one output. **FIXED** - claims registry
   (`shield/registry.py`) with deterministic rules: a competing
   claim is CONTESTED unless authorised by the same legacy key
   or by the standing claim's pre-committed PQ succession
   chain; contested claims never silently replace the standing
   claim; claims turn ACTIVE only at a configurable
   confirmation depth; a depth drop suspends them to PENDING.
4. **Signature architecture.** Bare WOTS+ is a single-use
   credential, not a long-term identity. **FIXED (XMSS)** -
   XMSS (RFC 8391, height 10, SHA-256) implemented on the
   existing WOTS+ (`shield/xmss.py`) as the primary long-term
   PQ credential behind a selectable algorithm interface
   (WOTS+ / XMSS); bare WOTS+ remains for single-use proofs.
   (Integration update: the shipped XMSS core is the seat's
   contributed orchestration, adopted after testing, on our
   WOTS+ adapter and journal store - see "Seat code
   integration" below.)
   **DEFERRED (SLH-DSA), with reason** - SLH-DSA is the
   stateless alternative and the natural next credential, but
   half-implementing SPHINCS+ inside this fix round would
   produce exactly the kind of unverified cryptography the
   seat scored down; it is scheduled as its own round with its
   own test vectors. ChatGPT's primary recommendation (XMSS)
   is what shipped here.
5. **State safety / rollback (seat's Attack 6).** A restored
   old state-file backup could silently re-enable a burned
   one-time key. **FIXED** - the signer (`shield/stateful.py`)
   now reserves indices through an atomic, fsync'd,
   hash-chained write-ahead journal under a single-writer
   lock; the journal head digest and entry count form a state
   anchor that is included in new attestations, and opening a
   ring whose journal falls below an anchored high-water mark
   fails closed (RollbackDetectedError). Crash-between-
   reservation-and-sign, old-backup restore, concurrent
   signing and state-file tampering are covered by adversarial
   tests.
6. **Migration state machine + capability boundary.**
   **FIXED** - explicit states Unassessed, Assessed,
   Attested, PQReady, Migrating, Migrated, plus Conflict and
   Failed (`shield/policy.py`), each transition gated on
   cryptographic preconditions; every plan and report carries
   a capability field that distinguishes PQ-COMMITTED
   (evidence only - true today) from PQ-SPENDABLE (requires
   Bitcoin consensus support - false today).
7. **Independent verifier.** **FIXED** - standalone verifier
   (`shield/verify.py`) validates an attestation bundle
   (canonical encoding, anchor, legacy ECDSA authorisation,
   PQ signature, succession link) using only the bundle and
   the chain anchor - no signer state or database. Tampering
   with any element fails verification (tested element by
   element).

### P1 / docs

8. **SHIELD.md ownership wording + Q-day playbook + scanner
   model.** **FIXED** - ownership claims rewritten to the
   precise semantics of finding 1; a Q-day incident playbook
   added (validate the announcement, freeze exposure, verify
   credentials, prioritise exposed outputs, migrate only to
   consensus-recognised PQ conditions, retire); the scanner
   section states its model is UTXO/script-based where data
   allows and UNKNOWN where it does not.
9. **NOVELTY.md stricter verdict.** **FIXED** - the scanner
   and registry concepts are acknowledged as existing at
   Project Eleven; the defensible novelty is narrowed to the
   rigorous ownership-continuity lifecycle: authenticated
   attestation + deterministic conflict resolution +
   pre-committed succession + migration state machine.

## Seat code integration (round 1 contributions)

The seat also contributed three code modules (verbatim in
`seat_code/`, with its own README flagging their gaps). Per
the integration rules, the code was treated as untrusted
candidate input: it earned its place by passing the same
tests as the in-house implementations, including
cross-implementation vectors. Outcome:

* **XMSS orchestration - ADOPTED as the core of
  `shield/xmss.py`.** Its RFC 8391 structure (H_msg with
  randomiser, masked H for tree hashing, typed addresses) is
  strictly more faithful than the in-house XMSS it replaced
  (which used domain-separated tree hashing and no H_msg).
  Two gaps the seat itself flagged had to be closed first:
  (1) it could not run at all - it requires a WOTS+
  `wots_pk_from_sig` adapter with exact RFC address
  semantics; that adapter was implemented in-house
  (`shield/wots_adapter.py`, on address-aware digest-mode
  operations added to `shield/wots.py`) and proven by
  `tests/test_seat_interop.py` (adapter reconstructs keys;
  the seat's orchestration signs and verifies with our
  adapter; hash functions agree byte-for-byte). (2) Its
  InMemoryIndexStore is test-only by its own statement; the
  production path wires the seat's IndexStore protocol to
  our durable hash-chained reservation journal
  (`JournalIndexStore`). The public API of `shield.xmss`
  (keypair / signer / verify) was preserved, so attestations
  and the registry were unaffected. Signature size changed
  2,468 -> 2,500 bytes (the H_msg randomiser field).
* **ECDSA module - KEPT as interop reference; hardening
  merged.** Cross-implementation tests assert the strongest
  available known-answer evidence: both implementations are
  RFC 6979 deterministic, and for the same key and message
  they produce **byte-identical** compact signatures; each
  verifies the other's signatures; the message digests are
  identical. Merged into `shield/secp256k1.py` /
  `shield/attestation.py` from the seat's version: low-S
  rejection on the recovery path, explicit r/s range checks,
  compressed-only matching for P2WPKH. Both implementations
  carry the not-constant-time warning; verification/interop
  use only.
* **Attestation module - FORMAT NOT ADOPTED; discipline
  adopted.** Its record format drops the signer-state
  digest (finding 5 requires it), created height, and the
  address, and its two-signature ordering (legacy signs a
  digest excluding both signatures; the PoP signs a digest
  including the legacy signature) is sound but not superior
  to the envelope design here, where signatures live outside
  the hashed record - the seat's anti-circularity property
  holds structurally in both, and is now pinned by a test
  (`tests/test_traps.py`). What WAS adopted: **suite
  pinning** - a verifier must pin the PQ suite out of band
  (`expected_pq_algorithm` in `shield/attestation.py`,
  `--suite` in `shield/verify.py`); a bundle cannot select
  its own verification algorithm. Its script boundary
  (P2PKH/P2WPKH only, reject everything else) was already
  our behaviour and is now tested type by type.
* **Trap list - ADOPTED as tests** (`tests/test_traps.py`):
  field-mutation replay over every record field,
  canonical-encoding tampering/order-independence, PoP
  circularity, wrong-suite failure, verifier-exception
  returns False, high-S / range ECDSA traps, and rejected
  script types (P2SH, P2WSH, P2TR rejected; P2WPKH as the
  accepted control).

One interpretation note on finding 3: its rule (a),
"authorised by the same legacy key", is implemented as
same legacy key AND same PQ identity (a refresh). A legacy
signature alone cannot switch the PQ identity, because
attestation validity already requires the legacy key - if it
could, the succession rule (b) would never bind, and a
compromised legacy key could re-point every claim. The
reasoning is recorded in `shield/registry.py`.

## Round 2 - same seat, re-review of the fix round

- Reviewed commit: **63bb53881006a92b681e5101daaf4f14dc704e84**
  (151/151 tests at review time).
- **Score: 0.76 / 1.00 - SHIP as a public research prototype
  only.** Explicitly NOT production, NOT for real funds. The
  seat read the actual repository source this time, and its
  serious findings are defects in whether the architecture's
  central promises are true - not feature requests. Its
  instruction for round 3: NO new features; close the
  security defects.

| Area | Round 1 | Round 2 |
|---|---|---|
| Threat model | 0.85 | 0.90 |
| Crypto choices | 0.65 | 0.79 |
| Ownership proof | 0.30 | 0.86 |
| Key-state safety | 0.45 | 0.76 |
| Bitcoin integration | 0.40 | 0.76 |
| Migration | 0.65 | 0.85 |
| Novelty honesty | 0.35 | 0.86 |
| Ops readiness | 0.45 | 0.64 |

### Round-2 findings and round-3 dispositions

#### P0 - the central promises

1. **Registry succession is not transactional.** A
   succession claim superseded the standing claim at
   registration, before its own confirmation depth was
   evaluated; a reorg then left NO standing claim.
   **FIXED (round 3)** - staged succession in
   `shield/registry.py`: the standing claim keeps standing;
   the successor registers as a pending successor and is
   promoted only when ITS threshold is reached, atomically
   superseding the old claim in the same depth update; a
   promoted successor that loses depth to a reorg is
   demoted and its predecessor restored if the predecessor
   still meets its own threshold. Regression tests cover
   both directions and both reorg timings
   (`tests/test_round3_security.py::TestStagedSuccession`).
2. **Confirmation depth is partly claimant-controlled.**
   A record could set min_confirmations to 0, and depth was
   computed from caller-supplied heights. **FIXED** -
   depth is registry policy: the registry is constructed
   with a positive minimum and the effective requirement is
   max(policy, record request) - a record may demand more,
   never less; record creation and format validation reject
   non-positive or out-of-bounds values, and the confirmed
   verifier enforces its own positive minimum too. Heights
   in the security path come from a chain-observer adapter
   (`shield/chain.py`): the registry queries the observer
   for the current height and for anchor inclusion (txid +
   block hash + height); a disappeared observation reads as
   depth zero, never as a stale value.
3. **Migration capability is assertable by booleans.**
   `begin_migration(pq_consensus_output=True)` and friends
   let any caller assert the preconditions - including the
   PQ-SPENDABLE boundary itself. **FIXED** - all security
   transitions in `shield/policy.py` now take typed evidence
   objects (`shield/evidence.py`) that only the verifying
   components can mint: VerifiedAttestation (attestation
   verifier), ConfirmedRegistryClaim (registry, ACTIVE
   claims only), VerifiedSuccessionProof (succession chain
   verifier), ConfirmedMigrationTransaction (chain
   observer). Evidence is checked for type AND for naming
   this tracker's claim. PQ-SPENDABLE additionally requires
   a ConsensusCapabilityProof, whose only minter consults
   an activation table that is EMPTY: for current Bitcoin
   mainnet config there is no code path to such a proof.
   `capability_status(True)` now raises TypeError. Tests
   pass raw booleans, dicts, wrong-type and directly
   constructed (forged) objects - all fail
   (`tests/test_policy_states.py`).
4. **Signer-state checkpoint incompletely bound.**
   Attestations bound a bare 32-byte state digest, and
   `check_anchor` compared only when entry counts were
   equal - a rewritten, internally recomputed journal with
   MORE entries evaded it. **FIXED** - records now bind the
   complete checkpoint {journal_entry_count,
   journal_head_hash, state_anchor_digest, xmss_public_root,
   xmss_leaf_index} (`shield/attestation.py`,
   `shield/stateful.py`, `shield/xmss.py`), and
   check_anchor compares the journal PREFIX at the anchored
   count: the historical head and the digest recomputed
   from it must match, however long the live journal is.
   Regression test: a rewritten longer journal is rejected;
   a longer journal with the same prefix is accepted. Also:
   journal creation now fails closed on directory fsync
   failure (`_fsync_dir_strict`) instead of silently
   ignoring it on the durability path.

#### P1 - mandatory for the round

5. **Verifier separation.** `verify_bundle` returned an
   unqualified VALID for never-anchored bundles. **FIXED** -
   `shield/verify.py` now exposes
   verify_cryptographic_bundle / verify_anchored_claim /
   verify_confirmed_claim, each returning a result that
   names its level (CRYPTOGRAPHIC / ANCHORED / CONFIRMED);
   the ANCHORED level cannot pass without a supplied chain
   anchor, and the CLI prints the level with every verdict.
6. **Network scoping.** Claim references were bare script
   hashes - identical on every network. **FIXED** - the
   claim reference is H(network genesis hash ||
   scriptPubKey) (`shield/chain.py`); registry and verifier
   pin an expected network from local config and reject
   cross-network bundles. Test: the same script on testnet
   vs mainnet does not collide, and a testnet bundle is
   rejected by a mainnet registry.
7. **UTXO-level attestation.** **FIXED** - records carry an
   explicit claim_type: ADDRESS_LEVEL (binds a script; says
   nothing about any specific coin) or UTXO_LEVEL (binds
   one outpoint txid:vout as well; goes stale for successor
   outputs when the coin moves). SHIELD.md states what each
   does and does not establish.
8. **Suite pinning everywhere.** **FIXED** - the registry
   holds an explicit, versioned accepted-algorithm set from
   local config and verifies with the suite pinned; a WOTS+
   bundle registered into an XMSS-only registry fails.
   Widening the set is a configuration change, never a
   bundle's choice.
9. **Strict verifier-side format validation.** **FIXED** -
   `validate_record_format` / `validate_bundle_format` in
   `shield/attestation.py` run before any cryptography in
   every verification path: salt exactly 32 bytes, claim_id
   exactly 16, succession ref exactly 32, checkpoint field
   lengths exact, confirmation count positive and bounded,
   height/timestamp ranges, public-key and signature
   lengths exact for the pinned suite. Tests sign
   invariant-violating records with genuine keys - the
   signatures are valid, the bundles still FAIL.
10. **XMSS evidence upgrade.** **FIXED (evidence stated,
    not overstated)** - key generation is seed-injected and
    fully deterministic (same seed: same root, same
    signature - tested); the wire format now pins the exact
    parameter-set identifier (XMSS-SHA2_10_256 header on
    every signature; wrong or missing header rejected);
    malformed-signature, truncation, leaf-index and
    auth-path-position mutation tests added. RFC conformance
    is NOT claimed from self-consistency: `shield/xmss.py`
    documents exactly what evidence exists (parameter
    pinning, round-trips, tamper rejection, and
    cross-implementation agreement with the seat's
    independent orchestration) and that the RFC 8391 printed
    test vectors are not reproduced. No vector was
    fabricated.
11. **Credential architecture consistency.** **FIXED** -
    XMSS is the default persistent credential in the policy
    engine's standing rules, the emergency migration plan,
    and the README examples; WOTS+ is labelled everywhere
    user-facing as the advanced single-use alternative.

#### Housekeeping (evidence quality)

- README test count and command corrected to the true
  suite (it still said 60 after two rounds of growth).
- This section records round 2 and the reviewed SHA
  (above); SHIELD.md updated for staged succession,
  observer-based depth, evidence-based policy, verifier
  levels, network scoping, UTXO-level claims, and the
  complete checkpoint.

#### Explicitly NOT done (Manager's instruction)

No new features: no SLH-DSA (remains deferred as its own
round, per round 1), no new address types, no scanner
features. Round 3 changed only whether the existing
promises are true.

## Round 3 status

Round-3 fixes are implemented and committed locally on top
of 63bb538; the push gate is unchanged (CEO verification,
then push, then round-4 re-review by the same seat). The
record revision in finding P0-4/P1-9 is wire-incompatible
with pre-round-3 bundles: old bundles fail strict format
validation and are rejected - fail closed, as a research
prototype should.
