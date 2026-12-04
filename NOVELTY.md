# NOVELTY - what already exists, and what is actually new here

Researched 2026-12-04 (web sources cited per row). The rule for
this document: **"first ever" is claimed for nothing.** Where an
earlier effort does the same thing, the table says so.

## The landscape

| Effort | What it does | What this shield shares | What differs here |
|---|---|---|---|
| **BIP-360** - Pay to Quantum Resistant Hash (P2QRH), later revisions Pay to Merkle Root (P2MR). Draft BIP (created 2024-12-18), consensus soft fork, new output type (bc1r / bc1z in later revisions), hybrid classical + PQ keys, algorithms left open (FN-DSA / ML-DSA / SLH-DSA discussed). | A real on-chain PQ **spend** path. | Same threat model; same exposure table for legacy output types; the shield's policy engine names BIP-360 outputs as the migration destination. | BIP-360 needs a soft fork and does not exist on mainnet; it protects **spends**, not **claims**. The shield needs no fork and works today, but by the same token can never authorise a spend - it anchors evidence and plans migration. Complementary, not competing. |
| **Project Eleven - Yellowpages** (launched 2025; company registry, audited by Cure53 per their announcements) | Users generate PQ (lattice/hybrid) key pairs and create a timestamped proof linking a Bitcoin address to a PQ key, stored in Yellowpages' **off-chain registry**, as a fallback ownership record if ECC breaks. | The core idea - bind an address to a PQ key **now**, as a provable claim for a post-Q-day world - is the same idea. This shield did not invent it, and this document does not pretend otherwise. | (1) **No registry operator:** the shield's anchor is an OP_RETURN output on Bitcoin itself; there is no company database to trust, subpoena, or lose. (2) **Hash-based keys** (WOTS+) instead of lattice keys - security reduces to SHA-256 only. (3) The proof here is **live**: the PQ key can sign new statements after ECDSA falls; a registry entry is a static record. (4) Yellowpages ships no exposure scanner or vault policy engine. |
| **Commit/reveal PQ rescue proposals** - Ruffing et al. (2018, commit to a PQ key / txid), Fawkescoin variant (2025, OP_RETURN txid commitments), DropKick (2026, hidden commitment + later reveal to spend legacy coins forward) | Protocol-level schemes: hide a commitment on-chain, reveal it after Q-day to **rescue / spend** coins under new (soft-forked) rules. | Same primitive insight: Bitcoin as a timestamping service for a secret committed to before Q-day. The shield's OP_RETURN hash is the same kind of object. | Those are **consensus proposals**: the reveal only has power if a soft fork makes nodes honour it, and they aim at spend authorisation. The shield claims no consensus power; its commitment is evidence for whatever recovery process emerges, usable with zero protocol change, and it adds the parts the proposals assume away - which coins are exposed (scanner), what to do about it (policy), and how the PQ key survives years of custody (stateful ring + succession). |
| **OP_CAT + Lamport / Winternitz in script** - BIP-347 (OP_CAT reactivation); 2025 bitcoin-dev work showing OP_CAT enables Lamport and WOTS verification inside Tapscript, tested on regtest (Bitcoin Inquisition) | Would let a Taproot script leaf verify hash-based signatures **on-chain**, giving real PQ spend conditions without new signature opcodes. | Same signature family (Winternitz one-time signatures, SHA-256, w=16 in the OP_CAT WOTS work - the same parameters as this shield's WOTS+). | Requires OP_CAT activation **and** disabling Taproot key-path spends to mean anything; the signatures live inside spends. The shield's WOTS+ runs entirely off-chain today and signs commitments / statements, not spends. If OP_CAT ever activates, this shield's key ring is the natural custody layer for exactly those in-script keys - stated as compatibility, not as a shipped feature. |
| **QRL (Quantum Resistant Ledger)** - separate L1, mainnet since June 2018, XMSS (RFC 8391) signatures for every account | A chain that was PQ from genesis; proves stateful hash-based signatures work in production, including the wallet state-management burden. | The shield's WOTS+ is the one-time core of XMSS with the same RFC 8391 parameters, and the same statefulness discipline QRL wallets must enforce. | QRL is a different asset on a different chain; it does nothing for coins held on Bitcoin. The shield is a layer **for Bitcoin holders** who are not moving chains. |
| **Solana Winternitz Vault / Winterwallet** (Jan 2025) | Opt-in on-chain vault on Solana: funds locked under WOTS authorisation, fresh vault per spend, no protocol change needed because Solana has programs. | Proof that "opt-in WOTS vault, no fork" is a viable product shape - on a chain with a program model. | Bitcoin has no program layer, so the vault half of that shape is impossible on Bitcoin today; the shield implements the half that **is** possible (commitments, scanning, policy, custody) and says so. |
| **PACT** (commitment timestamping for holders who cannot move) | Holders hash an EC signature + salt into a 32-byte commitment, batched by a pooling service into a Merkle root anchored via OP_RETURN; reveals nothing about the address. | OP_RETURN-anchored commitments as pre-Q-day evidence; privacy care about what the anchor reveals. | PACT's secret is a **pre-made EC signature** - static proof, made before Q-day, of control at that time. The shield binds a **PQ key** that can authenticate **new** statements after Q-day (rotations, migration instructions), and its anchor is per-owner and self-custodial rather than pooled. PACT's address-hiding is stronger than this shield's (our OP_RETURN hash also hides the address - only the hash is on-chain - but the funding transaction can still link the anchor to the funder's other activity; see SHIELD.md limits). |

## The stricter verdict after external review (round 1)

The external review seat scored novelty 0.35 and pushed back
on the framing above, correctly: **the scanner concept and
the registry concept both exist at Project Eleven**, and
"we combined known parts" is a weak claim if it is the whole
claim. The defensible novelty is narrower and more specific
than a combination:

**The rigorous ownership-continuity lifecycle.** No surveyed
effort treats a PQ claim as a *lifecycle* with authenticated
state transitions: an attestation that must prove control of
both keys before it counts (not a bare hash); deterministic
rules for what happens when claims collide, including the
post-Q-day case where the legacy key must be assumed broken;
a successor key committed to before it is needed, so identity
survives the death of any one-time key; and a migration state
machine that refuses to call evidence "spendable" until
consensus does. The individual mechanisms have ancestors -
pre-rotation in identity systems, registries at Project
Eleven, commitments in the 2018 literature - but the
lifecycle, with cryptographic preconditions on every
transition, is the contribution. The section below is kept
from the original research with that framing applied.

## What is actually new here - stated precisely

After the research above, the honest conclusion is:

**Novel combination, existing components - plus one mechanism
that none of the surveyed efforts describe.**

* **The combination:** no surveyed effort packages (a) a local,
  chain-data-honest exposure scanner mapped to Bitcoin Core's own
  output taxonomy, (b) a stateful WOTS+ key ring with enforced
  one-time discipline, (c) self-custodial OP_RETURN ownership
  commitments (no registry operator), (d) live post-Q-day
  authentication by the committed PQ key, and (e) a vault policy /
  emergency-migration engine - into one dependency-free tool a
  holder can run today. Each component exists somewhere; the
  surveyed record shows no single prior system doing all five.
* **The mechanism - pre-committed key succession**
  (`shield/succession.py`): each commitment pre-commits to the
  hash of the **next** PQ key, forming a verifiable chain, so a
  burned or lost one-time key rotates to a successor that was
  committed to **before** the rotation was needed - without key
  reuse and without a new trust decision at rotation time.
  Yellowpages binds one PQ key per proof; the commit/reveal
  proposals bind one commitment per coin; neither surveyed
  system pre-commits a successor key inside the anchor itself.
  (Pre-rotation as a general idea exists in identity systems
  such as KERI; its use inside a Bitcoin PQ ownership commitment
  is, among the efforts surveyed here, this shield's addition.
  That is a scoped claim about the surveyed record, not a claim
  about all of cryptography.)

## What is NOT claimed

* Not the first PQ scheme for Bitcoin (BIP-360 and others
  predate this).
* Not the first address-to-PQ-key binding (Yellowpages).
* Not the first OP_RETURN commitment scheme (Ruffing 2018,
  Fawkescoin, PACT, and the timestamping literature predate it).
* Not a PQ spend path: nothing here moves coins under PQ
  authorisation, and only a soft fork (BIP-360, OP_CAT, or a
  successor) can create one.
