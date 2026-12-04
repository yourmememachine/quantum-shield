"""quantum-shield: a post-quantum protection layer for Bitcoin.

Components:
  wots        - WOTS+ one-time signatures (SHA-256, RFC 8391 params)
  stateful    - enforced one-time-key discipline (no index signs twice)
  scanner     - local quantum-exposure classification of addresses
  commitment  - OP_RETURN post-quantum ownership commitments and
                unsigned transaction templates
  policy      - vault protection plans and emergency migration plan

Honest scope, up front: this layer cannot change Bitcoin's protocol
and cannot rescue coins whose public keys are already exposed if a
cryptographically relevant quantum computer arrives suddenly. See
README.md and SHIELD.md.
"""

from . import wots, stateful, scanner, commitment, policy, succession

__version__ = "1.0.0"
__all__ = ["wots", "stateful", "scanner", "commitment", "policy",
           "succession", "__version__"]
