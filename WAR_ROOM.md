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

## Round 2

Pending: the reconciled design goes back to the same seat.
The repository is public at the v1 commit; this fix round
pushes on top once the CEO's verification passes, labelled
as a research implementation (v0.2 prototype) - the round-2
score decides the claims and labelling, per the CEO ruling.
