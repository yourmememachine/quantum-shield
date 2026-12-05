# SHIELD - threat model, design, limits

## The threat

Bitcoin spends are authorised by ECDSA (legacy / SegWit v0) and
Schnorr (Taproot) signatures over secp256k1. **Shor's algorithm**
solves the elliptic-curve discrete logarithm problem in polynomial
time on a cryptographically relevant quantum computer (CRQC), so
any **public key visible on-chain** can, in that world, be turned
into its private key by whoever has the machine.

Published resource estimates for breaking a 256-bit elliptic curve
(Roetteler et al. 2017; Webber et al. 2022), stated as published
estimates, not measurements of this project:

* ~2,330 logical qubits and ~1.26 x 10^11 Toffoli gates for the
  secp256k1 discrete log itself.
* At realistic surface-code error rates, roughly **13 million
  physical qubits to break a key in about a day**, and roughly
  **317 million to do it in about an hour**.

No such machine exists today. The planning problem is that the
defence - moving coins and anchoring commitments - only works if
it happens **before** one does, and "harvest now, decrypt later"
has an exact analogue here: exposed public keys are already
recorded on a public ledger, forever.

**Grover's algorithm** is the lesser threat: it gives at most a
quadratic speed-up against hash preimage search, halving the
effective security of SHA-256 to ~128 bits. That is beyond any
projected quantum reach, and it is the entire basis of this
layer's guarantee:

> Hash-based signatures reduce to SHA-256 preimage resistance;
> Grover only halves that to ~128-bit security. That, not the
> word "unbreakable", is the guarantee.

## Exposure classes

| Class | Key visible? | Basis |
|---|---|---|
| P2PK | Yes - the key is the script | Shor-exposed |
| Bare multisig (P2MS) | Yes - keys sit in the scriptPubKey | Shor-exposed |
| P2TR (Taproot) | Yes - the output is a tweaked public key | Shor-exposed |
| P2PKH | No, until spent from | HASH160 hides the key |
| P2WPKH | No, until spent from | SHA-256 + RIPEMD-160 hides the key |
| P2SH / P2WSH | Script hidden until spent | Contents unknowable from the address - the scanner says UNKNOWN |
| Any hash-protected address **after** it has been spent from | Yes - the spend revealed it | Reuse after a spend is the classic failure |

Two attack windows follow: the **long-exposure** window (keys
already visible, attacked at leisure) and the **spend window**
(a key revealed in the mempool can be attacked while the spend
waits to confirm - only relevant once a CRQC is fast, but the
reason the policy engine insists on full-balance sweeps, fresh
change addresses, and fees that confirm quickly).

## Design

1. **WOTS+ signatures** (`shield/wots.py`): Winternitz one-time
   signatures over SHA-256 with RFC 8391 parameters (n=32, w=16,
   len_1=64, len_2=3, len=67). Secret chain elements are
   expanded from the secret seed with PRF_keygen - the
   keygen-padded PRF over the secret seed, the public seed, and
   the element's address - exactly as in RFC 8391 section
   3.1.2. Public key and signature are each
   2,144 bytes. The module also exposes digest-mode signing and
   public-key reconstruction from a signature - the operation an
   XMSS verifier needs.
2. **XMSS** (`shield/xmss.py`): the default long-term PQ
   credential - 1,024 WOTS+ leaves under one Merkle root
   (height 10), with H_msg randomisation and masked tree
   hashing. Every signature carries the exact parameter-set
   identifier (XMSS-SHA2_10_256) in its wire format; a
   signature under any other parameter set is rejected at
   the header. The orchestration is integrated with the
   WOTS+ adapter and journal store in this package. Bare
   WOTS+ remains, labelled as what it is: an advanced
   single-use alternative. Evidence status, stated
   precisely: the parameters match the RFC 8391
   XMSS-SHA2_10_256 set and are pinned by tests;
   correctness rests on sign/verify round-trips, tamper
   rejection, byte-level agreement with an independent
   in-tree reference implementation, and conformance
   fixtures pinned in tests/test_xmss_conformance.py -
   outputs of the reference C implementation of RFC 8391
   (the public root, individual leaves, and complete
   signature bodies for fixed seed material) that this
   implementation must reproduce byte-for-byte, and whose
   signatures it must verify. On that evidence the
   construction is RFC 8391 XMSS-SHA2_10_256. The RFC's
   own printed test vectors are a separate artefact and
   are not reproduced here.
3. **Stateful discipline** (`shield/stateful.py`): one-time
   keys are reserved through a hash-chained, fsync'd
   write-ahead journal under a single-writer lock, **before**
   signing (fail-closed: a crash burns a key, it never reuses
   one; journal creation itself fails closed if the
   directory fsync fails - no silent durability). The
   journal's entry count, head hash and anchor digest -
   together with the XMSS root and leaf index - form the
   complete **signer-state checkpoint** embedded in
   attestations. Checking a journal against a checkpoint
   compares the historical PREFIX at the checkpoint's entry
   count: a restored old backup (too few entries) fails
   closed with a rollback error, and a rewritten journal
   that recomputes its own chain over different reservations
   fails too, however long it has grown.
4. **Exposure scanner** (`shield/scanner.py`): local base58check /
   bech32 / bech32m decoding plus script and descriptor
   classification, mapped to Bitcoin Core's own output types
   (see BTC_INTEGRATION.md). Its model is UTXO/script-based
   where the supplied data allows: a scriptPubKey or descriptor
   classifies definitively; an address alone classifies only
   its type, and anything that depends on chain history -
   above all whether a hash-protected output has been spent
   from - is reported UNKNOWN, never inferred.
5. **Attestation v2** (`shield/attestation.py`): the v1 bare
   hash commitment (still in `shield/commitment.py` for the
   OP_RETURN carrier and transaction templates) proved nothing
   about control - anyone could commit anyone's address. V2 is
   a canonical, versioned, domain-separated record carrying
   the scriptPubKey reference, the PQ key, a succession
   reference, the complete signer-state checkpoint, policy
   fields, and a random 256-bit salt (the anchor is a *hiding*
   commitment; the preimage stays off-chain until reveal).
   Only the 32-byte anchor goes on-chain. Two authorisations
   sign the anchor, and a claim is valid only if **both**
   verify: an ECDSA signature by the Bitcoin spending key
   (Bitcoin signed-message format, `shield/secp256k1.py`) and
   a PQ proof of possession. Verification is strict before it
   is cryptographic: every field length and range is a format
   invariant, and a correctly-signed record that violates one
   (a short salt, a zero confirmation count) fails. Claims
   are typed. **ADDRESS_LEVEL** binds the PQ key to a
   script/address: it speaks for any output paying to that
   script and establishes nothing about any specific coin.
   **UTXO_LEVEL** additionally binds one specific outpoint
   (txid:vout) and the network's genesis hash via the claim
   reference: it speaks for that output only, and goes stale
   for any successor output when the coin is spent - the
   spend creates a new outpoint, which needs its own
   attestation. Claim references are network-scoped
   (H(genesis hash || scriptPubKey), `shield/chain.py`), so
   claims never collide across networks.
6. **Claims registry** (`shield/registry.py`): deterministic
   conflict rules. An invalid claim is rejected outright. A
   competing claim takes over only via the pre-committed
   succession chain, or as a same-identity refresh; anything
   else is CONTESTED and never silently replaces the standing
   claim. Takeover is **staged**: the successor registers as
   pending and is promoted only when its OWN confirmation
   depth is reached, atomically superseding the old claim;
   if a promoted successor loses depth to a reorg, the
   predecessor is restored when it still meets its own
   threshold - at every height, exactly the best-confirmed
   authorised claim stands. Depth is **policy, not claimant
   input**: the registry is configured with a positive
   minimum (a record may demand more, never less), and in
   the security path heights and anchor inclusions come from
   a chain observer (`shield/chain.py`), never from integers
   a claimant supplies. The registry is also pinned - one
   network, one explicit accepted-algorithm set, both from
   local configuration; a bundle cannot choose the network
   or suite it is judged under. Its recorded history is a
   hash-chained, tamper-evident event log: rebuild
   verifies the chain before replaying it. That chain
   alone is not authentication - an editor who recomputes
   it wholesale produces an internally consistent export -
   so a deployment that needs authenticated history
   retains the registry's external checkpoint (head hash,
   event count, state digest) separately from the export
   and passes it to rebuild, which fails closed unless
   the history and the rebuilt state match it.
7. **Key succession** (`shield/succession.py`): every claim
   pre-commits to the hash of the next PQ key, forming a
   verifiable chain. A burned or lost key rotates to the
   pre-committed successor instead of stranding the claim.
   A succession proof authenticates the chain, not just its
   hash links: every link's rotation signature, the genesis
   link's binding to the original attestation, and every
   link's on-chain anchor are all verified before the proof
   is issued.
8. **Policy engine + migration state machine**
   (`shield/policy.py`): stay / sweep / inspect decisions, the
   standing rules, an emergency migration plan structure, and
   the lifecycle Unassessed, Assessed, Attested, PQReady,
   Migrating, Migrated (plus Conflict / Failed). Transitions
   take **typed evidence, not booleans** (`shield/evidence.py`):
   each evidence object is issued only by an issuer function
   that re-verifies the primary artefacts behind it, carries
   a content hash over its fields, and is re-validated at
   decision time - the tracker checks the full claim
   identity the evidence names, and the capability boundary
   re-checks the activation table, which is the authority:
   an object the table does not back establishes nothing.
   Every plan
   and report carries the capability boundary in writing:
   **PQ-COMMITTED** (evidence exists - true today) is not
   **PQ-SPENDABLE** (spending under PQ authorisation -
   requires Bitcoin consensus support; false today. It is
   established only by a ConsensusCapabilityProof, and no
   code path in this package can issue one for mainnet,
   because no PQ output type has activated - the Migrating
   transition is unreachable until one does).
9. **Standalone verifier** (`shield/verify.py`): validates a
   bundle using only the bundle and chain data - no signer
   state, no registry, no database. Verification is
   **levelled**, and every result names its level:
   CRYPTOGRAPHIC (the bundle is internally genuine),
   ANCHORED (a supplied chain anchor matches), CONFIRMED
   (a chain observer sees the anchor in a block at the
   required depth, where the verifier enforces its own
   positive minimum). Nothing returns an unqualified VALID
   for a bundle that was never anchored. The verifier pins
   the PQ suite and the network out of band; a bundle cannot
   select the algorithm or network it is verified under.
   UTXO-level claims are levelled separately -
   UTXO_CLAIM_SIGNED (genuinely signed; establishes nothing
   on-chain), UTXO_EXISTENCE_CONFIRMED and
   UTXO_UNSPENT_CONFIRMED (both requiring chain-observer
   evidence) - and a signed claim is never reported as
   existence-confirmed.

### What an attestation proves - precisely

A valid Attestation v2 proves that, at anchoring time, its
creator controlled **both** the Bitcoin spending key for the
referenced output **and** the named PQ key, and bound them
together with the stated succession and policy fields. It
does **not** prove legal or beneficial ownership of the coins.
It confers **no** consensus spending rights: Bitcoin nodes do
not know the record exists. It is evidence - timestamped while
forging the legacy half was infeasible - for whatever
recognition or recovery process exists when it is revealed.
The legacy authorisation covers P2PKH and P2WPKH references
only; P2SH, P2WSH, P2TR, P2PK and multisig references are
rejected by the verifier rather than approximated, because a
compact message signature does not prove those spending
policies.

## Q-day playbook (incident summary)

If a cryptographically relevant quantum computer is credibly
announced or demonstrated:

1. **Validate the announcement** - independent reproduction
   or a verified quantum-attributable theft; do not react to
   press releases alone.
2. **Freeze exposure** - stop all spends from exposed outputs
   (P2PK, P2MS, P2TR, spent-from); every spend from them is a
   race.
3. **Verify credentials** - re-run the standalone verifier
   over every attestation bundle at the CONFIRMED level
   against its chain anchor; confirm signer state against
   the anchored state checkpoints (rollback / rewrite check)
   before trusting any PQ key.
4. **Prioritise exposed outputs** - sweep in value order to
   fresh hash-protected addresses with next-block fees; the
   pre-signed emergency plan (policy engine) is the checklist.
5. **Migrate only to consensus-recognised PQ conditions** -
   if a PQ output type has activated, migrate under the state
   machine (PQReady, Migrating, Migrated); if none has, coins
   stay hash-protected and claims stay PQ-COMMITTED - do not
   let urgency blur that boundary.
6. **Retire** - after migration, retire the legacy claims,
   rotate PQ identities through the succession chain, and
   publish the final claim state.

## Measured performance

WOTS+ timings on the build machine (Python 3.12, standard library
only, averages of 20 runs per invocation of
`python3 benchmark.py`, repeated several times):

| Operation | Measured range |
|---|---|
| Key generation | ~34-106 ms |
| Sign | ~7-84 ms |
| Verify | ~13-67 ms |

The ranges are wide because the build machine's CPU is shared and
quota-limited; on an idle desktop all three operations sit at the
fast end. The order of magnitude - tens of milliseconds - is the
stable part of the measurement.

Public key 2,144 bytes; signature 2,144 bytes. These are
deliberately unoptimised pure-Python numbers; the scheme's cost is
a few thousand SHA-256 compressions per operation.

## Limits - stated plainly

* **Status: research implementation (v0.8 prototype).** The
  pure-Python cryptography is not constant-time; the package
  has been through several design revisions - not an audit -
  and it must not protect real funds. The current record
  revision is wire-incompatible with earlier bundles:
  they fail strict format validation and are rejected.
  The v0.4 revision closes the authorization-integrity
  defects found in v0.3: evidence objects are now issued
  only after re-verification and are re-validated against
  primary sources at decision time (the activation table,
  not an object, decides PQ-SPENDABLE); succession proofs
  now authenticate - every rotation signature, the genesis
  binding, and every link's anchor are checked, and the
  full claim identity is compared; and an XMSS signer's
  state checkpoint is verified as a unit (journal prefix,
  public root, leaf index) before an anchored signer is
  reopened. The v0.5 revision closes the freshness and
  binding gaps that remained: evidence is no longer trusted
  as a permanent snapshot - a migration tracker configured
  with the registry and a chain observer re-validates at
  decision time that the claim still stands ACTIVE at its
  required depth and that the attestation and succession
  anchors are still in the active chain at theirs, so a
  reorg between issuance and decision blocks the
  transition; UTXO existence/unspent levels now require
  the observed output's actual scriptPubKey to match the
  attested script byte-for-byte; succession anchors must
  sit at or beyond a positive depth floor (the max of the
  verifier's own minimum and the claim record's request),
  recorded in the proof and re-checked at consumption; and
  the registry's event log is hash-chained, with rebuild
  verifying the chain before replaying any of it.
  The v0.6 revision closes the observer and binding gaps
  that remained: the Core-backed chain observer no longer
  assumes a transaction index - it probes the node's
  index configuration, locates a transaction by its block
  hash when no index exists, and raises a configuration
  error rather than reporting a confirmed transaction
  absent when neither an index nor a block hash is
  available (RPC errors raise too, never becoming chain
  facts); migration binding no longer assumes position -
  observations expose the complete input and output sets,
  the expected source must be among the inputs and the
  expected destination among the outputs, and the
  evidence records the matched values; and the event
  log's wording is exact - the hash chain is
  tamper-evident, and history is called authenticated
  only when a checkpoint (head hash, event count, state
  digest) retained outside the export is supplied to
  rebuild, which fails closed on any mismatch.
  The v0.7 revision closes the error-semantics defects
  that remained: every chain-fact call in the Core-backed
  observer is strict - a transport exception or a
  malformed result raises instead of becoming a chain
  fact, and the chain tip is never defaulted, so a failed
  height lookup can no longer fabricate an inclusion
  height (tip - confirmations + 1) and overstate a
  claim's depth; a gettxout exception is not a spent
  verdict either - only the node's own null answer is.
  And registry rebuild's modes are explicit: rebuild is
  historical replay from the recorded observer
  snapshots only, and a supplied observer that cannot
  load those snapshots is rejected with an error naming
  the two modes, rather than silently judging the
  recorded history against today's chain facts.
  The v0.8 revision corrects the WOTS+ secret-element
  derivation, which deviated from RFC 8391 in three
  stacked particulars: it first derived an intermediate
  per-leaf seed (a step that exists in neither the RFC
  nor conforming implementations), it omitted the public
  seed from the element expansion input, and it used the
  general PRF padding where key generation has its own
  (PRF_keygen). The result was self-consistent - and
  agreed with the in-tree reference implementation, which
  shared the same derivation - but it was not
  XMSS-SHA2_10_256: its keys and signatures did not
  interoperate with conforming implementations. The
  derivation now follows PRF_keygen exactly, and outputs
  of the reference C implementation of the RFC are
  pinned as conformance fixtures in the test suite.
  Because the derivation changed, WOTS+ and XMSS keys
  and signatures produced by earlier revisions are not
  compatible with this revision: the same seed derives
  a different key, and earlier signatures do not verify
  against it.
* This layer cannot change Bitcoin's consensus rules. Nothing
  here makes an on-chain spend quantum-resistant; spends are
  still ECDSA/Schnorr until Bitcoin adopts post-quantum outputs.
* It cannot rescue coins whose keys are already exposed if a
  CRQC arrives suddenly and is used immediately. The commitment
  is evidence for a future recovery / fork-recognition process,
  not a consensus guarantee that such a process will honour it.
* A commitment only has evidentiary force if anchored **before**
  a break. Anchoring after Q-day proves nothing, because an
  attacker with the private key could anchor first.
* WOTS+ state is a custody burden: lose the state file and the
  ring must be retired, never reconstructed from the seed and
  reused. The succession chain exists to make rotation possible
  without reuse.
* Proposed PQ outputs (BIP-360 P2QRH / P2MR) are drafts, not
  mainnet. The migration path this layer prepares for is: stay
  hash-protected, keep commitments current, and move to true PQ
  outputs if and when they activate.

## Novelty

See NOVELTY.md for the comparison against BIP-360, Project
Eleven's Yellowpages, the OP_CAT / Lamport line of work, QRL, and
the commit/reveal proposals. Short version: the scanner and registry concepts exist at
Project Eleven, and the components all exist somewhere. The
defensible novelty is the rigorous ownership-continuity
lifecycle as one system - authenticated attestation,
deterministic conflict resolution, pre-committed succession,
and the migration state machine - and NOVELTY.md says exactly
that, with the table to back it.
