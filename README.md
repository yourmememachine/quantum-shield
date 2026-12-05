# quantum-shield

A post-quantum protection layer for Bitcoin: hash-based
signatures (WOTS+ and XMSS), a local quantum-exposure scanner
for addresses, authenticated on-chain ownership attestations,
a claims registry, and a vault policy / migration engine.

Pure Python 3.12 standard library. No dependencies, no network
access, no real keys, nothing is ever broadcast.

> **Status: research implementation - v0.8 prototype.**
> This is not a production release. Earlier revisions had
> real defects - an attestation that proved nothing about
> control, a registry that could destroy its own standing
> claim on a reorg, claimant-chosen confirmation depth,
> migration transitions gated on caller-asserted booleans,
> an incompletely bound signer-state checkpoint, evidence
> objects any caller could construct, succession proofs
> that checked hash links but never the rotation
> signatures behind them, a signer checkpoint whose
> XMSS identity fields were never compared to the signer
> on reopen, evidence trusted forever once issued (a reorg
> after issuance changed nothing), UTXO existence granted
> without comparing the output's actual script, succession
> anchors accepted at any depth, a registry history
> that rebuild replayed with no chain verification at
> all, a chain observer that silently missed confirmed
> transactions on any node running without a transaction
> index, migration binding that assumed the source was
> the first input and the destination the first output,
> and an event log described as authenticated when its
> hash chain alone is only tamper-evident - an editor
> who recomputes the whole chain defeats internal
> verification, and only a checkpoint retained outside
> the export catches that. The v0.6 revision also had
> two error-semantics defects of its own: the Core
> observer's transport helper swallowed RPC failures
> into "no answer", and an unknown chain tip quietly
> became height 0 - from which an inclusion height,
> and so a confirmation depth, could be fabricated
> during exactly the kind of transient node failure
> the observer exists to survive; and registry rebuild
> accepted a live observer it could not feed recorded
> snapshots to, silently judging history against
> today's chain. The WOTS+ secret-element derivation
> also deviated from the RFC 8391 construction it was
> named for, in three stacked particulars: an extra
> per-leaf seed step that exists in neither the RFC nor
> conforming implementations, the public seed omitted
> from the element expansion input, and the general PRF
> padding used where key generation has its own
> (PRF_keygen). The scheme was self-consistent, and
> agreed with the in-tree reference implementation that
> shared the same derivation, but its keys and
> signatures were not XMSS-SHA2_10_256 and did not
> interoperate with conforming implementations; the
> derivation is corrected in this revision and pinned
> by conformance fixtures from the reference C
> implementation of RFC 8391 in the test suite. Keys
> and signatures produced by earlier revisions are NOT
> compatible with this revision: the same seed now
> derives a different (conforming) key, and earlier
> signatures do not verify against it. The
> current design closes those defects; the design history
> is written into the module docstrings and
> [SHIELD.md](SHIELD.md).
> The pure-Python crypto is not constant-time and has not
> been audited. Do not protect real funds with it.

## Honest scope - read this first

This layer **cannot change Bitcoin's protocol**, and it **cannot
rescue coins whose public keys are already exposed** if a
cryptographically relevant quantum computer (CRQC) arrives
suddenly: once Shor's algorithm can recover a private key from an
exposed public key, moving the coins is a race the defender is not
guaranteed to win.

What this layer DOES deliver:

1. **Keeps coins in the quantum-safest form Bitcoin allows today** -
   fresh, never-reused, hash-protected outputs (scanner + policy
   engine below).
2. **Post-quantum-signed ownership commitments anchored on-chain
   NOW**, while ECDSA is still safe, so the rightful owner's claim
   is timestamped and provable even after ECDSA falls.
3. **An emergency migration plan** ready to execute if a quantum
   break is announced.
4. **Readiness for proposed PQ address types** - for example
   BIP-360's P2QRH (pay-to-quantum-resistant-hash). BIP-360 is a
   *proposal*, not a mainnet feature; nothing here pretends
   otherwise.

The security claim, stated exactly: **hash-based signatures reduce
to SHA-256 preimage resistance; Grover's algorithm only halves that
to ~128-bit security, which is beyond any projected quantum
reach.** That - not the word "unbreakable" - is the guarantee.
The full threat model is in [SHIELD.md](SHIELD.md).

## Components

| Module | What it does |
|---|---|
| `shield/wots.py` | WOTS+ one-time signatures (SHA-256, RFC 8391 parameters: n=32, w=16, len=67), incl. digest-mode signing and public-key reconstruction from signatures. The advanced single-use alternative - not the default credential |
| `shield/xmss.py` | XMSS (XMSS-SHA2_10_256, height 10) - the default long-term PQ credential; orchestration cross-checked byte-for-byte against an independent reference implementation, with conformance fixtures from the reference C implementation of RFC 8391 pinned in the test suite; integrated with the journal store; parameter set pinned in the signature wire format |
| `shield/stateful.py` | Stateful key discipline: hash-chained, fsync'd reservation journal, single-writer lock, rollback/rewrite detection against on-chain state checkpoints (prefix-strict) |
| `shield/secp256k1.py` | Pure-Python ECDSA + Bitcoin signed-message format (legacy authorisation only; not constant-time) |
| `shield/scanner.py` | Local quantum-exposure classification of addresses / scripts / descriptors |
| `shield/commitment.py` | v1 OP_RETURN commitment payloads and unsigned tx templates (superseded by Attestation v2 for new claims) |
| `shield/attestation.py` | Attestation v2: salted, domain-separated records authorised by BOTH the Bitcoin key (ECDSA) and the PQ key; complete signer-state checkpoint; ADDRESS_LEVEL and UTXO_LEVEL claim types; strict format validation |
| `shield/registry.py` | Claims registry: deterministic conflict resolution, staged succession, policy-owned confirmation depth read from a chain observer, network + suite pinning; exportable and rebuildable from its recorded input history with an identical state digest - the history is a hash-chained, tamper-evident event log whose chain rebuild verifies before replaying it, and which a deployment can authenticate by retaining an external checkpoint (head hash, event count, state digest) outside the export and passing it to rebuild |
| `shield/succession.py` | Pre-committed key succession: each commitment commits to the next PQ key's hash, so a burned/lost key rotates without reuse; a succession proof verifies every rotation's PQ signature, the genesis link's binding to the original attestation, and every link's on-chain anchor at or beyond a positive confirmation-depth floor |
| `shield/policy.py` | Protection plans, the migration state machine (transitions take typed evidence, not booleans, and - with a registry / chain observer configured - re-validate the live facts behind it at decision time, so evidence a reorg has overtaken moves nothing), and the PQ-COMMITTED / PQ-SPENDABLE capability boundary |
| `shield/verify.py` | Standalone attestation verifier with named levels (CRYPTOGRAPHIC / ANCHORED / CONFIRMED) plus levelled UTXO-claim verification (UTXO_CLAIM_SIGNED / UTXO_EXISTENCE_CONFIRMED / UTXO_UNSPENT_CONFIRMED; the higher levels require the observed output's script to match the attested script byte-for-byte) - no signer state |
| `shield/chain.py` | Network identity: genesis-scoped claim references, and the chain-observer adapters confirmation depth is read from - a static facts adapter and a Bitcoin Core-backed observer over a caller-supplied transport. The Core observer does not assume a transaction index: it probes `getindexinfo`, locates transactions by block hash when no index exists, and raises a configuration error - never a silent "absent" - when neither an index nor a block hash is available; observations expose the complete input and output sets for binding |
| `shield/evidence.py` | Typed evidence objects - the only inputs the policy engine's security transitions accept; issued only by this module's issuer functions after re-verification, and content-hashed; migration evidence matches its expectation against the observed transaction's complete input and output sets and records the matched source and destination |

See also: [SHIELD.md](SHIELD.md) (threat model and limits),
[BTC_INTEGRATION.md](BTC_INTEGRATION.md) (how the classes and the
OP_RETURN anchor map to Bitcoin Core's own code, checked against
the Core source tree), and [NOVELTY.md](NOVELTY.md) (what already
exists - BIP-360, Yellowpages, commit/reveal proposals, QRL - and
what is actually new here, stated precisely).

## How to use it

### 1. Signatures - XMSS by default

The default persistent credential is **XMSS**: one identity
(2^10 one-time leaves under a single Merkle root) that can
sign years of claims. Leaf indices are reserved in the
stateful journal before signing, so a leaf can never be
reused - even across a crash.

```python
import os
from shield import xmss

signer = xmss.XMSSSigner("xmss-state.json",
                         master_seed=os.urandom(32))
sig = signer.sign(b"my message")
assert xmss.verify(b"my message", sig, signer.public_key)
```

**Advanced alternative - WOTS+ (single-use).** A bare WOTS+
key signs exactly once, ever; it suits one-shot proofs, not a
standing identity. Always sign through the stateful ring,
which enforces the one-time discipline:

```python
from shield.stateful import OneTimeKeyRing
from shield import wots

ring = OneTimeKeyRing("keyring-state.json", master_seed=os.urandom(32))
sig, pub_key, pub_seed = ring.sign(0, b"my message")
assert wots.verify(b"my message", sig, pub_key, pub_seed)
ring.sign(0, b"another message")   # raises KeyReuseError - always
```

Raw `wots.sign()` exists for tests and verification tooling.
Reusing a WOTS+ key destroys its security - see SHIELD.md.

### 2. Scan addresses for quantum exposure

```python
from shield.scanner import scan_many, classify_address

for result in scan_many(["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                         "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2"
                         "e72q4k9hcz7vqzk5jj0"]):
    print(result["address"], result["class"], result["rating"])
    print("   ", result["action"])
```

Classification is local string/script arithmetic only. Where the
answer needs chain data (has this address been spent from before?
what script hides inside a P2SH hash?) the scanner says UNKNOWN
rather than guessing. Supply `script_hex=` or `descriptor=` to
`classify_address` for a definitive answer when you have them.

### 3. Anchor a PQ ownership commitment

```python
from shield import commitment as cm
from shield import wots

payload = cm.build_payload(
    pq_pubkey_hash=wots.public_key_hash(pub_key),
    address="bc1q...", timestamp=1764806400, nonce=os.urandom(16))
anchor_hash = cm.commitment_hash(payload)          # SHA256d
tx_hex = cm.build_unsigned_tx(
    inputs=[{"txid": "<funding txid>", "vout": 0}],
    commit_hash=anchor_hash,
    change_address="<your change address>", change_value=99000)
# tx_hex is an UNSIGNED TEMPLATE. Fund/sign/broadcast it with your
# own wallet. Keep `payload` backed up off-chain: the on-chain hash
# is useless without it.
```

Later, prove ownership (even in a world where ECDSA is broken):

```python
sig, pk, ps = cm.sign_commitment(payload, ring, index=1)
assert cm.verify_commitment_proof(payload, sig, pk, ps)
```

Payload format, byte by byte, is documented at the top of
`shield/commitment.py`. The OP_RETURN output carries only the
32-byte commitment hash (with a 4-byte `QS` + version prefix).

### 4. Get a protection plan

```python
from shield.policy import protection_plan, render_plan

results = scan_many([...])           # scanner output
for r in results:                    # add what only you can know
    r["spent_from"] = False          # chain/wallet knowledge
    r["has_pq_commitment"] = False
plan = protection_plan(results)
print(render_plan(plan))
```

The plan says which outputs are safe where they are, which must be
swept to fresh hash-protected addresses and why, and includes the
standing rules (never reuse, the spend-window warning) and the
emergency migration plan structure.

## Tests

```bash
python3 -m unittest discover -s tests    # 298 tests
python3 benchmark.py                     # WOTS+ timing
```

The transaction-builder test uses a documented throwaway test key
(the integer 1, whose public key is the secp256k1 generator point)
to derive a testnet address locally. It signs nothing for the
network and broadcasts nothing. **Never send funds to any key that
appears in source code or documentation.**

## Layout

```
shield/          the package (wots, xmss, stateful, encoding,
                 scanner, commitment, attestation, registry,
                 succession, policy, verify, chain, evidence)
tests/           unittest suite (incl. independent reference
                 implementations used by the interop tests)
benchmark.py     WOTS+ keygen/sign/verify timing
SHIELD.md        threat model, design, measured numbers, limits
```
