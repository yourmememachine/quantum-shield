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
   len_1=64, len_2=3, len=67). Public key and signature are each
   2,144 bytes. The module also exposes digest-mode signing and
   public-key reconstruction from a signature - the operation an
   XMSS verifier needs.
2. **XMSS** (`shield/xmss.py`): the long-term PQ credential -
   1,024 WOTS+ leaves under one Merkle root (RFC 8391, height
   10), with H_msg randomisation and masked tree hashing. The
   orchestration was contributed by the external review seat
   and integrated with our WOTS+ adapter and journal store
   (see WAR_ROOM.md). Bare WOTS+ remains for single-use proofs.
3. **Stateful discipline** (`shield/stateful.py`): one-time
   keys are reserved through a hash-chained, fsync'd
   write-ahead journal under a single-writer lock, **before**
   signing (fail-closed: a crash burns a key, it never reuses
   one). The journal's head digest and entry count form a
   state anchor that is embedded in attestations; opening a
   ring whose journal sits below an anchored high-water mark
   - exactly what restoring an old backup produces - fails
   closed with a rollback error.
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
   reference, the signer-state digest, policy fields, and a
   random 256-bit salt (the anchor is a *hiding* commitment;
   the preimage stays off-chain until reveal). Only the
   32-byte anchor goes on-chain. Two authorisations sign the
   anchor, and a claim is valid only if **both** verify: an
   ECDSA signature by the Bitcoin spending key (Bitcoin
   signed-message format, `shield/secp256k1.py`) and a PQ
   proof of possession.
6. **Claims registry** (`shield/registry.py`): deterministic
   conflict rules. An invalid claim is rejected outright. A
   competing claim takes over only via the pre-committed
   succession chain, or as a same-identity refresh; anything
   else is CONTESTED and never silently replaces the standing
   claim. Claims become ACTIVE only at a configurable
   confirmation depth; a depth drop suspends them.
7. **Key succession** (`shield/succession.py`): every claim
   pre-commits to the hash of the next PQ key, forming a
   verifiable chain. A burned or lost key rotates to the
   pre-committed successor instead of stranding the claim.
8. **Policy engine + migration state machine**
   (`shield/policy.py`): stay / sweep / inspect decisions, the
   standing rules, an emergency migration plan structure, and
   the lifecycle Unassessed, Assessed, Attested, PQReady,
   Migrating, Migrated (plus Conflict / Failed), each
   transition gated on cryptographic preconditions. Every plan
   and report carries the capability boundary in writing:
   **PQ-COMMITTED** (evidence exists - true today) is not
   **PQ-SPENDABLE** (spending under PQ authorisation -
   requires Bitcoin consensus support; false today, and the
   Migrating transition is unreachable until it exists).
9. **Standalone verifier** (`shield/verify.py`): validates a
   bundle using only the bundle and the chain anchor - no
   signer state, no registry, no database. The verifier pins
   the PQ suite out of band; a bundle cannot select the
   algorithm it is verified under.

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
   over every attestation bundle against its chain anchor;
   confirm signer state against the anchored state digests
   (rollback check) before trusting any PQ key.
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

* **Status: research implementation (v0.2 prototype).** The
  pure-Python cryptography is not constant-time, the package
  has had one external review round (0.55) plus this fix
  round - not an audit - and it must not protect real funds.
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
the commit/reveal proposals. Short version, tightened after
external review: the scanner and registry concepts exist at
Project Eleven, and the components all exist somewhere. The
defensible novelty is the rigorous ownership-continuity
lifecycle as one system - authenticated attestation,
deterministic conflict resolution, pre-committed succession,
and the migration state machine - and NOVELTY.md says exactly
that, with the table to back it.
