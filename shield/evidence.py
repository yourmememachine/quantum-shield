"""Typed evidence objects, issued only after re-verification.

The design rule, in one sentence: a security transition that
accepts ``attestation_valid=True`` from its caller has no
preconditions at all - the caller *is* the precondition.
This module replaces booleans with evidence: small immutable
objects that

* can only be constructed through the issuer functions in
  THIS module (``issue_*`` below). Each issuer re-verifies
  the underlying primary artefacts - signatures, registry
  state, chain-observer observations, the activation table -
  before it issues anything. There is no ``_mint``
  classmethod on the evidence classes and no other
  construction path in the package: a class's ``__init__``
  demands a module-private token that only the issuers hold,
* carry a content hash over every field, computed at
  issuance, so a consumer can detect an object whose fields
  were stuffed or altered after the fact, and
* carry the facts the verification established (which claim,
  which anchor, which network, what depth), so a consumer
  re-validates the evidence's binding fields against its own
  primary sources at decision time instead of trusting that
  some evidence exists.

Honest scope of this boundary: everything here runs in one
Python interpreter. Code executing in the same process with
the same privileges can, in principle, reach module
privates, patch functions, or fabricate an object and a
matching content hash - no in-process construction trick can
stop arbitrary hostile code execution in the same
interpreter, and this module does not claim to. The boundary
protects against the threat that actually occurs in
application code: accidental trust (a caller passing a flag,
a dict, or a plausible-looking object) and forgery by
ordinary application code that does not control the
interpreter. Consumers therefore do not trust a bare object:
policy decisions re-check the content hash AND re-validate
binding fields against the primary sources available at
decision time (the activation table, the tracker's own
attested identity, the chain observer). An object is a
carrier for verified facts, not a capability.

Evidence types and their issuers:

* ``VerifiedAttestation`` - ``issue_verified_attestation``,
  after the bundle passes full cryptographic validation.
* ``ConfirmedRegistryClaim`` - ``issue_confirmed_registry_claim``,
  issued for a registry's standing claim only while that
  claim is ACTIVE at its required depth.
* ``VerifiedSuccessionProof`` -
  ``issue_verified_succession_proof``, after a succession
  chain's hash links, rotation signatures, genesis binding
  and per-link chain anchors all verify, each anchor at or
  beyond a positive confirmation-depth floor.
* ``ConsensusCapabilityProof`` -
  ``issue_consensus_capability_proof``, issued only when
  the network's activation table records the named PQ
  output type at the named height. The table is the
  authority; no table entry, no proof - for mainnet the
  table is empty, so no proof can be issued.
* ``ConfirmedMigrationTransaction`` -
  ``issue_confirmed_migration_transaction``, after a chain
  observer reports the transaction in a block at the
  required depth, with its network, source outpoint and
  destination output read from the observation - never
  from the caller.
"""

from __future__ import annotations

import hashlib

__all__ = [
    "VerifiedAttestation", "ConfirmedRegistryClaim",
    "VerifiedSuccessionProof", "ConsensusCapabilityProof",
    "ConfirmedMigrationTransaction",
    "issue_verified_attestation",
    "issue_confirmed_registry_claim",
    "issue_verified_succession_proof",
    "issue_consensus_capability_proof",
    "issue_confirmed_migration_transaction",
    "content_hash_valid",
]

_MINT = object()
_DOMAIN = b"QS-EVIDENCE-V2"


def _field_bytes(value) -> bytes:
    if value is None:
        return b"\x00"
    if isinstance(value, bool):
        return b"b:1" if value else b"b:0"
    if isinstance(value, int):
        return b"i:" + str(value).encode("ascii")
    if isinstance(value, str):
        return b"s:" + value.encode("utf-8")
    if isinstance(value, (bytes, bytearray)):
        return b"y:" + bytes(value)
    if isinstance(value, (tuple, list)):
        return b"l:[" + b"\x1f".join(
            _field_bytes(item) for item in value) + b"]"
    raise TypeError("unhashable evidence field type %r"
                    % type(value).__name__)


def _compute_content_hash(class_name: str, fields: tuple,
                          values: dict) -> str:
    h = hashlib.sha256()
    h.update(_DOMAIN)
    h.update(class_name.encode("ascii"))
    for name in fields:
        h.update(b"\x1f")
        h.update(name.encode("ascii"))
        h.update(b"\x1e")
        h.update(_field_bytes(values[name]))
    return h.hexdigest()


class _Evidence:
    """Base: token-guarded construction, a content hash over
    all data fields, and immutability after issuance."""

    __slots__ = ("_sealed", "content_hash")
    _fields = ()

    def __init__(self, _token=None, **fields):
        if _token is not _MINT:
            raise TypeError(
                "%s cannot be constructed directly; it is "
                "issued only by an issuer function in "
                "shield.evidence after re-verification"
                % type(self).__name__)
        object.__setattr__(self, "_sealed", False)
        values = {}
        for name in self._fields:
            values[name] = fields[name]
            object.__setattr__(self, name, fields[name])
        object.__setattr__(
            self, "content_hash",
            _compute_content_hash(type(self).__name__,
                                  self._fields, values))
        object.__setattr__(self, "_sealed", True)

    def __setattr__(self, name, value):
        if getattr(self, "_sealed", False):
            raise AttributeError(
                "%s is immutable" % type(self).__name__)
        object.__setattr__(self, name, value)

    def verify_integrity(self) -> bool:
        """Recompute the content hash from the object's
        current fields and compare it to the hash recorded
        at issuance. An object built by field stuffing
        (``object.__new__`` + attribute writes) carries no
        valid hash and fails here."""
        try:
            values = {name: getattr(self, name)
                      for name in self._fields}
            recorded = getattr(self, "content_hash")
        except AttributeError:
            return False
        if not isinstance(recorded, str):
            return False
        expect = _compute_content_hash(
            type(self).__name__, self._fields, values)
        return expect == recorded

    def __repr__(self):
        inner = ", ".join("%s=%r" % (f, getattr(self, f))
                          for f in self._fields)
        return "%s(%s)" % (type(self).__name__, inner)


def content_hash_valid(obj) -> bool:
    """True iff ``obj`` is an evidence object whose recorded
    content hash matches its current fields."""
    return isinstance(obj, _Evidence) and obj.verify_integrity()


def _issue(cls, **fields):
    """The single construction path, reachable only from the
    issuer functions in this module."""
    return cls(_token=_MINT, **fields)


class VerifiedAttestation(_Evidence):
    """A bundle passed full cryptographic validation.
    Carries the claim reference (network-scoped), the anchor,
    the network, the PQ suite, the record's PQ key hash, its
    address and script, and its pre-committed succession
    reference."""
    __slots__ = ("claim_reference", "anchor", "network",
                 "pq_algorithm", "pq_key_hash", "address",
                 "script_pubkey", "succession_ref", "claim_type")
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
    """A succession link chain verified end to end: hash
    links, every rotation's PQ signature, the genesis link's
    binding to the original attestation, and every link's
    on-chain anchor - each anchor confirmed at or beyond a
    positive depth floor when the proof was issued. Carries
    the full claim identity - the network genesis hash, the
    claim reference, the original attestation's anchor, the
    head link's hash, the current and pre-committed next PQ
    key hashes, and the claim's address and script - so a
    consumer can compare the whole identity, not one field
    of it. It also carries, per link, the anchor transaction
    id, the anchor hash it carried, and the depth observed
    at issuance, plus the depth floor that was applied - so
    a consumer can re-observe every anchor at decision time
    and require the floor to still hold, instead of trusting
    that the anchors were confirmed once, at issuance."""
    __slots__ = ("network_genesis_hash", "claim_reference",
                 "original_attestation_anchor", "head_link_hash",
                 "current_pq_key_hash", "next_pq_hash",
                 "address", "script_pubkey", "anchor_txids",
                 "link_anchor_hashes", "link_depths",
                 "required_depth")
    _fields = __slots__


class ConsensusCapabilityProof(_Evidence):
    """A PQ output type has activated on a network, so
    spending under PQ authorisation (PQ-SPENDABLE) is a
    consensus fact there - not a caller's opinion. Issued
    only against an activation-table entry; no entry exists
    for mainnet today."""
    __slots__ = ("network", "output_type", "activation_height")
    _fields = __slots__


class ConfirmedMigrationTransaction(_Evidence):
    """A migration transaction observed in a block at a
    stated depth by a chain observer, bound to its network,
    its source outpoint, and its destination output - all
    read from the observation, so a consumer can check the
    confirmed transaction is the migration it expected."""
    __slots__ = ("txid", "block_height", "block_hash", "depth",
                 "network_genesis_hash", "source_outpoint",
                 "destination_script_pubkey",
                 "destination_output_index")
    _fields = __slots__


# ---- issuers ----
#
# Each issuer re-verifies the primary artefacts itself and
# returns None (or raises, where the caller's contract is
# exception-based) when verification fails. No other code in
# the package constructs evidence objects.

def issue_verified_attestation(bundle,
                               expected_pq_algorithm=None,
                               expected_network=None):
    """Re-run the full attestation validation (strict format,
    canonical anchor, legacy ECDSA authorisation, PQ proof
    of possession) and issue a VerifiedAttestation on
    success, else None."""
    from . import attestation as att
    if not att.verify_attestation(
            bundle,
            expected_pq_algorithm=expected_pq_algorithm,
            expected_network=expected_network):
        return None
    record = bundle["record"]
    return _issue(
        VerifiedAttestation,
        claim_reference=att.claim_reference(record).hex(),
        anchor=bundle["anchor"],
        network=record["network"],
        pq_algorithm=record["pq_algorithm"],
        pq_key_hash=record["pq_key_hash"],
        address=record["address"],
        script_pubkey=record["script_pubkey"],
        succession_ref=record["succession_ref"],
        claim_type=record["claim_type"])


def issue_confirmed_registry_claim(registry, reference):
    """Issue a ConfirmedRegistryClaim for ``registry``'s
    standing claim at ``reference`` - only while the registry
    itself reports that claim ACTIVE at its required depth.
    The registry's live state is the primary artefact and is
    read here, not asserted by the caller."""
    claim = registry.standing_claim(reference)
    if claim is None or claim["status"] != "ACTIVE":
        return None
    required = registry._required(claim)
    if int(claim["depth"]) < required:
        return None
    return _issue(
        ConfirmedRegistryClaim,
        claim_reference=reference,
        anchor=claim["anchor"],
        network=registry.network,
        pq_algorithm=claim["bundle"]["record"]["pq_algorithm"],
        depth=claim["depth"],
        required_depth=required,
        anchor_txid=claim["anchor_txid"],
        anchor_block_hash=claim["anchor_block_hash"])


def issue_verified_succession_proof(payloads, rotations,
                                    attestation_bundle, observer,
                                    anchor_txids, network=None,
                                    min_confirmations=1):
    """Verify a succession chain end to end and issue a
    VerifiedSuccessionProof, else None. Every step is
    checked against primary artefacts:

    * the original attestation bundle passes full
      cryptographic validation (pinned to ``network`` when
      given);
    * the hash chain links (``verify_chain``);
    * EVERY link's rotation is authorised by a PQ signature
      from the key authorised at that step
      (``verify_rotation``) - the genesis link's key is the
      attestation's PQ key;
    * the genesis link's current key hash equals the
      attestation's PQ key hash and its pre-committed next
      key hash equals the attestation's succession
      reference;
    * every link is anchored: the chain observer reports
      its anchor transaction in a block, carrying exactly
      that link's hash, on the expected network, at a depth
      at or beyond the confirmation floor.

    The depth floor is verifier policy, never claimant
    input: it is the max of this function's own
    ``min_confirmations`` (a positive integer; zero or
    negative is a configuration error and raises) and the
    attestation record's requested depth - the claim's own
    policy. Presence in a block alone is not enough: an
    anchor at depth 1 can be reorged away as easily as it
    arrived, and a proof issued against it would outlive
    the fact it rests on. The proof records the floor and
    each link's observed depth so consumers can re-check
    both at decision time.
    """
    if not isinstance(min_confirmations, int) \
            or isinstance(min_confirmations, bool) \
            or min_confirmations < 1:
        raise ValueError(
            "verifier min_confirmations must be a positive "
            "integer - succession anchor depth is verifier "
            "policy, never zero")
    from . import attestation as att
    from . import chain
    from . import succession as sx
    if not payloads or not rotations or not anchor_txids:
        return None
    if not (len(payloads) == len(rotations) == len(anchor_txids)):
        return None
    if not isinstance(attestation_bundle, dict) \
            or not isinstance(attestation_bundle.get("record"),
                              dict):
        return None
    record = attestation_bundle["record"]
    effective_network = network or record.get("network")
    if effective_network is None \
            or record.get("network") != effective_network:
        return None
    if not att.verify_attestation(
            attestation_bundle, expected_network=effective_network):
        return None
    if not sx.verify_chain(payloads):
        return None
    try:
        links = [sx.parse_link(p) for p in payloads]
    except Exception:
        return None
    genesis = links[0]
    if genesis["address"] != record["address"]:
        return None
    if genesis["current_pq_hash"].hex() != record["pq_key_hash"]:
        return None
    if genesis["next_pq_hash"].hex() != record["succession_ref"]:
        return None
    observer_network = getattr(observer, "network", None)
    if observer_network is not None \
            and observer_network != effective_network:
        return None
    try:
        record_floor = int(record.get("min_confirmations") or 0)
    except (TypeError, ValueError):
        return None
    required_depth = max(min_confirmations, record_floor)
    if required_depth < 1:
        return None
    tip = observer.current_height()
    link_depths = []
    for payload, rotation, txid in zip(payloads, rotations,
                                       anchor_txids):
        if not isinstance(rotation, dict):
            return None
        try:
            ok = sx.verify_rotation(
                payload, rotation["signature"],
                rotation["public_key"], rotation["pub_seed"])
        except Exception:
            return None
        if not ok:
            return None
        obs = observer.anchor_observation(txid)
        if obs is None:
            return None
        if obs.anchor != sx.link_hash(payload):
            return None
        depth = tip - obs.block_height + 1
        if depth < required_depth:
            return None
        link_depths.append(depth)
    head = links[-1]
    script = bytes.fromhex(record["script_pubkey"])
    return _issue(
        VerifiedSuccessionProof,
        network_genesis_hash=chain.genesis_hash(
            effective_network).hex(),
        claim_reference=chain.claim_reference(
            effective_network, script).hex(),
        original_attestation_anchor=attestation_bundle["anchor"],
        head_link_hash=sx.link_hash(payloads[-1]).hex(),
        current_pq_key_hash=head["current_pq_hash"].hex(),
        next_pq_hash=head["next_pq_hash"].hex(),
        address=head["address"],
        script_pubkey=record["script_pubkey"],
        anchor_txids=tuple(anchor_txids),
        link_anchor_hashes=tuple(
            sx.link_hash(p).hex() for p in payloads),
        link_depths=tuple(link_depths),
        required_depth=required_depth)


def issue_consensus_capability_proof(network, output_type,
                                     activation_height,
                                     activation_table):
    """Issue a ConsensusCapabilityProof ONLY if
    ``activation_table`` - the authority, supplied by the
    policy module from its own configuration - records
    ``output_type`` activated on ``network`` at exactly
    ``activation_height``. Returns None otherwise: with an
    empty table (mainnet today) no proof can be issued."""
    key = (network, output_type)
    if key not in activation_table:
        return None
    if int(activation_height) != int(activation_table[key]):
        return None
    return _issue(
        ConsensusCapabilityProof,
        network=network, output_type=output_type,
        activation_height=int(activation_height))


def _is_op_return_script(script_hex) -> bool:
    """True when a script (hex) is an OP_RETURN output -
    such an output carries data, never a payment, so it is
    never a migration destination candidate."""
    if not isinstance(script_hex, str):
        return False
    try:
        raw = bytes.fromhex(script_hex)
    except ValueError:
        return False
    return len(raw) >= 1 and raw[0] == 0x6A


def _observed_shape(obs):
    """The complete transaction shape from an observation:
    every input outpoint, and every non-OP_RETURN output as
    ``(index, script_pubkey_hex)``. Observations that only
    carry the legacy single-value fields have their sets
    synthesised from those fields, so matching behaves the
    same either way."""
    inputs = tuple(getattr(obs, "input_outpoints", ()) or ())
    if not inputs and getattr(obs, "source_outpoint", None):
        inputs = (obs.source_outpoint,)
    outputs = []
    for entry in (getattr(obs, "outputs", ()) or ()):
        index, script = entry[0], entry[1]
        if _is_op_return_script(script):
            continue
        outputs.append((int(index), script))
    if not outputs \
            and getattr(obs, "destination_script_pubkey", None) \
            is not None:
        outputs = [(obs.destination_output_index,
                    obs.destination_script_pubkey)]
    return inputs, tuple(outputs)


def _match_migration_binding(obs, expected):
    """Match an expectation against the COMPLETE observed
    transaction shape. Returns the binding the evidence
    will carry - the matched source outpoint and the
    matched destination (script + index) - or None when
    the expectation is not satisfied by the transaction
    that was actually observed.

    The expected source outpoint must be AMONG the observed
    inputs (any position - a tracked UTXO spent as the
    second or third input is still the migration's source).
    The expected destination must be AMONG the observed
    non-OP_RETURN outputs: when both a script and an index
    are pinned, one output must satisfy both; when only a
    script is pinned, the matched output is the one paying
    to it (change to a different script earlier in the
    output list does not matter); when only an index is
    pinned, that output must exist. With no expectation,
    the legacy single-value fields are carried as the
    observer reported them (compatibility only - no binding
    is established by position alone)."""
    inputs, outputs = _observed_shape(obs)
    expected = expected or {}
    want_source = expected.get("source_outpoint")
    want_script = expected.get("destination_script_pubkey")
    want_index = expected.get("destination_output_index")
    if want_source is not None:
        if want_source not in inputs:
            return None
        source = want_source
    else:
        source = getattr(obs, "source_outpoint", None)
    if want_script is None and want_index is None:
        return {
            "source_outpoint": source,
            "destination_script_pubkey": getattr(
                obs, "destination_script_pubkey", None),
            "destination_output_index": getattr(
                obs, "destination_output_index", None)}
    matched = None
    for index, script in outputs:
        if want_index is not None and index != want_index:
            continue
        if want_script is not None and script != want_script:
            continue
        matched = (index, script)
        break
    if matched is None:
        return None
    return {"source_outpoint": source,
            "destination_script_pubkey": matched[1],
            "destination_output_index": matched[0]}


def issue_confirmed_migration_transaction(observer, txid,
                                          required_depth,
                                          network=None,
                                          expected=None,
                                          block_hash=None):
    """Issue a ConfirmedMigrationTransaction from a chain
    observer's live observation of ``txid``: the transaction
    must be observed in a block at >= ``required_depth``,
    and when ``expected`` (a dict with any of
    ``source_outpoint``, ``destination_script_pubkey``,
    ``destination_output_index``) is given, the expectation
    is matched against the observation's COMPLETE shape -
    the source among all inputs, the destination among all
    outputs (see ``_match_migration_binding``). The
    evidence's binding fields record the MATCHED source and
    destination, read from the observation, never merely
    asserted by the caller and never assumed from position.
    ``block_hash`` is forwarded to observers that need it
    to locate the transaction (a Core node with no
    transaction index). Returns None on any failure."""
    if block_hash is not None:
        obs = observer.anchor_observation(txid,
                                          block_hash=block_hash)
    else:
        obs = observer.anchor_observation(txid)
    if obs is None:
        return None
    depth = observer.current_height() - obs.block_height + 1
    if depth < int(required_depth):
        return None
    observed_binding = _match_migration_binding(obs, expected)
    if observed_binding is None:
        return None
    from . import chain
    effective_network = network or getattr(observer, "network",
                                           None)
    genesis = chain.genesis_hash(effective_network).hex() \
        if effective_network is not None else None
    return _issue(
        ConfirmedMigrationTransaction,
        txid=txid, block_height=obs.block_height,
        block_hash=obs.block_hash, depth=depth,
        network_genesis_hash=genesis,
        source_outpoint=observed_binding["source_outpoint"],
        destination_script_pubkey=observed_binding[
            "destination_script_pubkey"],
        destination_output_index=observed_binding[
            "destination_output_index"])
