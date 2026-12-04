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
   len_1=64, len_2=3, len=67), the same scheme family standardised
   inside XMSS. Public key and signature are each 2,144 bytes.
2. **Stateful discipline** (`shield/stateful.py`): WOTS+ is a
   one-time scheme. Reuse is catastrophic, so the key ring derives
   keys by index from a master seed, persists every used index to
   a state file, marks the index used **before** signing
   (fail-closed), and refuses - across restarts - to ever sign
   twice with one index.
3. **Exposure scanner** (`shield/scanner.py`): local base58check /
   bech32 / bech32m decoding plus script and descriptor
   classification, mapped to Bitcoin Core's own output types (see
   BTC_INTEGRATION.md). Where the truth needs chain data it
   reports UNKNOWN instead of guessing.
4. **Commitments** (`shield/commitment.py`): a payload binding
   {WOTS+ public-key hash, address, timestamp, nonce}; only its
   SHA256d hash goes on-chain, in an OP_RETURN output of 38 bytes
   total - inside even the historical 80-byte data-carrier limit
   (see BTC_INTEGRATION.md). The payload stays off-chain with the
   owner. Ownership is later proven by a WOTS+ signature over the
   commitment hash - a signature that can be created **after**
   ECDSA falls, not only before it.
5. **Key succession** (`shield/succession.py`): every commitment
   can pre-commit to the hash of the next WOTS+ key, forming a
   verifiable chain. A burned or lost key rotates to the
   pre-committed successor instead of stranding the claim, and no
   key is ever reused to do it.
6. **Policy engine** (`shield/policy.py`): turns scanner results
   into stay / sweep / inspect decisions, the standing rules
   (never reuse, spend-window hygiene), and an emergency
   migration plan structure - with its own honest limit printed
   inside it: a pre-signed ECDSA transaction is forgeable once
   ECDSA falls, so pre-signing buys speed only in the window
   where a break is known but not yet exploited.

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
the commit/reveal proposals. Short version: the components all
exist somewhere; the combination, the on-chain (not
registry-hosted) anchoring, the live post-Q-day authentication,
and the pre-committed succession chain are what this package
adds - and NOVELTY.md says exactly that, with the table to back
it.
