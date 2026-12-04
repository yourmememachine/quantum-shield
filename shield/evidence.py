"""Typed evidence objects (WAR_ROOM.md round 2, finding P0-3).

Round 2's migration finding, in one sentence: a security
transition that accepts ``attestation_valid=True`` from its
caller has no preconditions at all - the caller *is* the
precondition. This module replaces booleans with evidence:
small immutable objects that

* can only be constructed by the component that performed
  the verification (each class's ``__init__`` demands a
  module-private mint token; the verifying components call
  the ``_mint`` classmethod, and nothing else in the package
  does),
* carry the facts the verification established (which claim,
  which anchor, which network, what depth), so a consumer
  can check the evidence is about *its* output, not just
  that some evidence exists, and
* are frozen after construction.

Passing ``True``, a dict, a string, or an instance of the
wrong evidence class to a policy transition fails its
``isinstance`` check and raises. Forging an instance from
outside this module fails too: the mint token is not
exported, and ``copy``/``pickle`` of a genuine instance only
reproduce evidence a verifier actually issued - the threat
model here is caller-asserted facts, not an attacker with
write access to the process's memory.

Evidence types:

* ``VerifiedAttestation`` - minted by
  ``shield.attestation.verify_attestation_evidence`` after
  the full cryptographic validation passes.
* ``ConfirmedRegistryClaim`` - minted by the claims registry
  for its standing claim, only while that claim is ACTIVE.
* ``VerifiedSuccessionProof`` - minted by
  ``shield.succession.verify_succession_proof`` after a
  succession link chain verifies.
* ``ConsensusCapabilityProof`` - would be minted by a
  consensus-capability check establishing that a PQ output
  type has ACTIVATED on a network. No minter for mainnet
  exists in this code base, because no such output type has
  activated; see ``shield.policy``.
* ``ConfirmedMigrationTransaction`` - minted by a chain
  observer adapter (``shield.chain.StaticChainObserver``)
  when a migration transaction is observed at depth.
"""

from __future__ import annotations

__all__ = [
    "VerifiedAttestation", "ConfirmedRegistryClaim",
    "VerifiedSuccessionProof", "ConsensusCapabilityProof",
    "ConfirmedMigrationTransaction",
]

_MINT = object()


class _Evidence:
    """Base: mint-token construction + immutability."""

    __slots__ = ("_sealed",)
    _fields = ()

    def __init__(self, _token=None, **fields):
        if _token is not _MINT:
            raise TypeError(
                "%s cannot be constructed directly; it is "
                "issued only by the component that performed "
                "the verification" % type(self).__name__)
        object.__setattr__(self, "_sealed", False)
        for name in self._fields:
            object.__setattr__(self, name, fields[name])
        object.__setattr__(self, "_sealed", True)

    def __setattr__(self, name, value):
        if getattr(self, "_sealed", False):
            raise AttributeError(
                "%s is immutable" % type(self).__name__)
        object.__setattr__(self, name, value)

    @classmethod
    def _mint(cls, **fields):
        return cls(_token=_MINT, **fields)

    def __repr__(self):
        inner = ", ".join("%s=%r" % (f, getattr(self, f))
                          for f in self._fields)
        return "%s(%s)" % (type(self).__name__, inner)


class VerifiedAttestation(_Evidence):
    """A bundle passed full cryptographic validation.
    Carries the claim reference (network-scoped), the anchor,
    the network, the PQ suite, and the record's pre-committed
    succession reference."""
    __slots__ = ("claim_reference", "anchor", "network",
                 "pq_algorithm", "succession_ref", "claim_type")
    _fields = __slots__


class ConfirmedRegistryClaim(_Evidence):
    """The registry's standing claim for a reference is
    ACTIVE: anchored, succession/refresh rules satisfied, and
    at or beyond the registry's required confirmation depth
    (which the evidence records, alongside observed depth)."""
    __slots__ = ("claim_reference", "anchor", "network",
                 "pq_algorithm", "depth", "required_depth",
                 "anchor_txid", "anchor_block_hash")
    _fields = __slots__


class VerifiedSuccessionProof(_Evidence):
    """A succession link chain verified end to end. Carries
    the head link's hash, the address it binds, and the
    pre-committed NEXT PQ key hash - the value a claim's
    succession_ref must equal for the proof to authorise
    PQREADY for that claim."""
    __slots__ = ("head_link_hash", "address", "next_pq_hash")
    _fields = __slots__


class ConsensusCapabilityProof(_Evidence):
    """A PQ output type has activated on a network, so
    spending under PQ authorisation (PQ-SPENDABLE) is a
    consensus fact there - not a caller's opinion. No code
    path in this package mints one for mainnet today."""
    __slots__ = ("network", "output_type", "activation_height")
    _fields = __slots__


class ConfirmedMigrationTransaction(_Evidence):
    """A migration transaction observed in a block at a
    stated depth by a chain observer."""
    __slots__ = ("txid", "block_height", "block_hash", "depth")
    _fields = __slots__
