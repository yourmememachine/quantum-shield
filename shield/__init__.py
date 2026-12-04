"""quantum-shield: a post-quantum protection layer for Bitcoin.

Components:
  wots        - WOTS+ one-time signatures (SHA-256, RFC 8391 params)
  xmss        - XMSS (RFC 8391) many-time PQ signatures over WOTS+
  stateful    - enforced one-time-key discipline with a
                hash-chained, rollback-evident reservation journal
  secp256k1   - pure-Python ECDSA + Bitcoin signed-message format
                (legacy authorisation of attestations only)
  scanner     - local quantum-exposure classification of addresses
  commitment  - v1 OP_RETURN commitments and unsigned tx templates
  attestation - Attestation v2: authenticated, salted,
                domain-separated PQ ownership evidence
  registry    - deterministic claims registry / conflict rules
  succession  - pre-committed PQ key succession chains
  policy      - vault protection plans, the migration state
                machine, and the PQ-COMMITTED / PQ-SPENDABLE
                capability boundary
  verify      - standalone bundle verifier (no signer state)
  chain       - network identity (genesis-scoped claim
                references) and the chain-observer adapter
                that confirmation depth is read from
  evidence    - typed evidence objects: the only inputs the
                policy engine's security transitions accept

Honest scope, up front: this layer cannot change Bitcoin's
protocol and cannot rescue coins whose public keys are already
exposed if a cryptographically relevant quantum computer arrives
suddenly. A valid attestation proves historical control of a
Bitcoin key plus control of a PQ key - not legal ownership and
not consensus spending rights. See README.md and SHIELD.md.
"""

from . import (wots, xmss, stateful, secp256k1, scanner,
               commitment, attestation, registry, succession,
               policy, verify, chain, evidence)

__version__ = "2.1.0"
__all__ = ["wots", "xmss", "stateful", "secp256k1", "scanner",
           "commitment", "attestation", "registry", "succession",
           "policy", "verify", "chain", "evidence", "__version__"]
