"""Standalone verifier for Attestation v2 bundles.

This module is deliberately independent of the signing side:
it imports the *verification* halves of the crypto modules and
the canonical-encoding rules, and nothing from the signer
state, the key ring, the registry, or any database.

**Verification levels.** An earlier verifier design
returned an unqualified VALID for a bundle that had never
been anchored anywhere - a bundle its author may have created
a minute ago, indistinguishable in the output from one
anchored for years. Verification is now levelled, and every
result names the level actually established:

* ``verify_cryptographic_bundle`` - LEVEL CRYPTOGRAPHIC:
  strict format validation, canonical anchor recomputation,
  legacy ECDSA authorisation, PQ proof of possession,
  succession-link binding. Establishes: the bundle is
  internally genuine. It does NOT establish that the claim
  was ever anchored on-chain.
* ``verify_anchored_claim`` - LEVEL ANCHORED: everything
  above, plus a chain anchor (hash or OP_RETURN script)
  supplied out of band that matches the recomputed anchor.
  Establishes: this exact claim was committed on-chain.
* ``verify_confirmed_claim`` - LEVEL CONFIRMED: the anchor
  is observed in a block by a chain observer
  (shield.chain), at or beyond the required confirmation
  depth - where the required depth is the max of the
  verifier's own positive minimum and the record's request.
  Establishes: the anchored claim has survived on-chain to
  the required depth.

No function returns an unqualified success for less than it
checked, and the CLI prints the level with every verdict.

Checks shared by all levels, in order: strict format
validation (the bundle is assumed hostile - exact field
lengths, suite-exact key/signature sizes, bounded ranges);
script hash and address/script consistency;
PQ key hash; canonical anchor recomputation; legacy ECDSA
authorisation against the script's HASH160; PQ proof of
possession; and, when the bundle carries a succession link,
that the link genuinely binds this claim: its address
matches, and either its current key is the record's PQ key
(this claim is the link's head) or its next key is the
record's PQ key (this claim is the link's pre-committed
successor), and - when the bundle also names the link's own
anchor - that the link hash matches it. A link is a
commitment object: its force comes from its own anchor, not
from a signature inside this bundle.

CLI:
  python3 -m shield.verify BUNDLE.json
      cryptographic level only
  python3 -m shield.verify BUNDLE.json ANCHOR_HEX
  python3 -m shield.verify BUNDLE.json --script SCRIPT_HEX
      anchored level
  python3 -m shield.verify BUNDLE.json --confirmed TXID \
      --observer OBSERVER.json [--min-confirmations N]
      confirmed level; OBSERVER.json is
      {"height": int, "anchors": {txid: {"anchor": hex,
      "height": int, "block_hash": hex}}}
  Global flags: --suite SUITE, --network NETWORK
Exit code 0 = the requested level passed, 1 = it did not.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field

from . import attestation as att
from . import chain
from . import succession as sx
from .commitment import parse_op_return_script

__all__ = [
    "VerificationResult", "LEVEL_CRYPTOGRAPHIC",
    "LEVEL_ANCHORED", "LEVEL_CONFIRMED",
    "UTXO_CLAIM_SIGNED", "UTXO_EXISTENCE_CONFIRMED",
    "UTXO_UNSPENT_CONFIRMED", "verify_utxo_claim",
    "verify_cryptographic_bundle", "verify_anchored_claim",
    "verify_confirmed_claim", "verify_bundle",
    "verify_bundle_file", "load_observer", "main",
]

LEVEL_CRYPTOGRAPHIC = "CRYPTOGRAPHIC"
LEVEL_ANCHORED = "ANCHORED"
LEVEL_CONFIRMED = "CONFIRMED"

# UTXO-level claim verification levels. A UTXO_LEVEL bundle
# makes a claim about one specific outpoint, and three
# different facts can be established about it, in increasing
# strength. They are reported separately and never blurred:
UTXO_CLAIM_SIGNED = "UTXO_CLAIM_SIGNED"
UTXO_EXISTENCE_CONFIRMED = "UTXO_EXISTENCE_CONFIRMED"
UTXO_UNSPENT_CONFIRMED = "UTXO_UNSPENT_CONFIRMED"
_UTXO_LEVEL_ORDER = (UTXO_CLAIM_SIGNED, UTXO_EXISTENCE_CONFIRMED,
                     UTXO_UNSPENT_CONFIRMED)


@dataclass
class VerificationResult:
    ok: bool
    level: str
    reasons: list = field(default_factory=list)


def _cryptographic_checks(bundle, expected_pq_algorithm=None,
                          expected_network=None):
    """Shared core: strict format + full cryptography +
    succession binding. Returns (record, recomputed_anchor,
    reasons)."""
    reasons = []
    if not isinstance(bundle, dict) \
            or not isinstance(bundle.get("record"), dict):
        return None, None, ["bundle has no record"]
    record = bundle["record"]
    format_reasons = att.validate_bundle_format(bundle)
    if format_reasons:
        reasons.extend("format: %s" % r for r in format_reasons)
        return record, None, reasons
    if expected_pq_algorithm is not None \
            and record.get("pq_algorithm") != expected_pq_algorithm:
        reasons.append("bundle's PQ suite %r does not match the "
                       "verifier-pinned suite %r"
                       % (record.get("pq_algorithm"),
                          expected_pq_algorithm))
    if expected_network is not None \
            and record.get("network") != expected_network:
        reasons.append("bundle is for network %r; the verifier "
                       "is pinned to %r"
                       % (record.get("network"), expected_network))
    try:
        recomputed = att.attestation_anchor(record)
    except Exception as exc:
        return record, None, [
            "record does not canonically encode: %s" % exc]
    if bundle.get("anchor") != recomputed.hex():
        reasons.append("bundle anchor does not match the "
                       "canonical record encoding")
    if not att.verify_attestation(
            bundle,
            expected_pq_algorithm=expected_pq_algorithm,
            expected_network=expected_network):
        reasons.append("cryptographic validation failed "
                       "(legacy authorisation, PQ proof of "
                       "possession, or record consistency)")
    succession = bundle.get("succession")
    if succession is not None:
        try:
            link = bytes.fromhex(succession["link_payload"])
            parsed = sx.parse_link(link)
            if parsed["address"] != record["address"]:
                reasons.append("succession link is for a "
                               "different address")
            bound = parsed["current_pq_hash"].hex() \
                == record["pq_key_hash"] or \
                parsed["next_pq_hash"].hex() \
                == record["pq_key_hash"]
            if not bound:
                reasons.append("succession link does not bind "
                               "the record's PQ key (neither its "
                               "current nor its next key matches)")
            named_anchor = succession.get("link_anchor")
            if named_anchor is not None \
                    and sx.link_hash(link).hex() != named_anchor:
                reasons.append("succession link hash does not "
                               "match its named anchor")
        except Exception as exc:
            reasons.append("succession link malformed: %s" % exc)
    return record, recomputed, reasons


def verify_cryptographic_bundle(bundle: dict,
                                expected_pq_algorithm: str = None,
                                expected_network: str = None
                                ) -> VerificationResult:
    """LEVEL CRYPTOGRAPHIC: the bundle is internally genuine.
    Says nothing about anchoring - and says so."""
    _record, _anchor, reasons = _cryptographic_checks(
        bundle, expected_pq_algorithm, expected_network)
    if reasons:
        return VerificationResult(False, LEVEL_CRYPTOGRAPHIC,
                                  reasons)
    return VerificationResult(True, LEVEL_CRYPTOGRAPHIC, [
        "canonical form, legacy authorisation and PQ proof "
        "of possession verified. NO chain anchor was checked: "
        "this does not establish the claim was ever anchored"])


def verify_anchored_claim(bundle: dict,
                          anchor_hex: str = None,
                          op_return_script_hex: str = None,
                          expected_pq_algorithm: str = None,
                          expected_network: str = None
                          ) -> VerificationResult:
    """LEVEL ANCHORED: cryptographic validity plus a chain
    anchor, supplied out of band, matching the recomputed
    anchor. Without a supplied anchor this CANNOT pass -
    anchoring is the claim being checked, not a default."""
    _record, recomputed, reasons = _cryptographic_checks(
        bundle, expected_pq_algorithm, expected_network)
    if recomputed is None:
        return VerificationResult(False, LEVEL_ANCHORED, reasons)
    chain_anchor = None
    if op_return_script_hex is not None:
        try:
            found = parse_op_return_script(
                bytes.fromhex(op_return_script_hex))
        except ValueError:
            found = None
        if found is None:
            reasons.append("supplied OP_RETURN script carries "
                           "no recognisable commitment")
        else:
            chain_anchor = found.hex()
    if anchor_hex is not None:
        if chain_anchor is not None and chain_anchor != anchor_hex:
            reasons.append("anchor argument and OP_RETURN script "
                           "disagree")
        chain_anchor = anchor_hex
    if chain_anchor is None:
        reasons.append("no chain anchor supplied: an "
                       "unanchored bundle cannot reach the "
                       "ANCHORED level")
    elif chain_anchor != recomputed.hex():
        reasons.append("chain anchor does not match the "
                       "recomputed attestation anchor")
    if reasons:
        return VerificationResult(False, LEVEL_ANCHORED, reasons)
    return VerificationResult(True, LEVEL_ANCHORED, [
        "cryptographic validity verified and the supplied "
        "chain anchor matches the recomputed anchor. "
        "Confirmation depth was NOT checked"])


def verify_confirmed_claim(bundle: dict, observer,
                           anchor_txid: str,
                           min_confirmations: int = 1,
                           expected_pq_algorithm: str = None,
                           expected_network: str = None
                           ) -> VerificationResult:
    """LEVEL CONFIRMED: the anchor transaction is observed
    in a block by ``observer`` (shield.chain) and its depth
    meets the required minimum - the max of the verifier's
    own ``min_confirmations`` (a positive, verifier-side
    policy; zero or negative is a configuration error and
    raises) and the record's requested depth."""
    if not isinstance(min_confirmations, int) \
            or isinstance(min_confirmations, bool) \
            or min_confirmations < 1:
        raise ValueError(
            "verifier min_confirmations must be a positive "
            "integer - confirmation depth is verifier policy, "
            "never zero")
    record, recomputed, reasons = _cryptographic_checks(
        bundle, expected_pq_algorithm, expected_network)
    if recomputed is None:
        return VerificationResult(False, LEVEL_CONFIRMED, reasons)
    obs = observer.anchor_observation(anchor_txid)
    if obs is None:
        reasons.append("anchor transaction %s is not "
                       "observed in any block" % anchor_txid)
        return VerificationResult(False, LEVEL_CONFIRMED, reasons)
    if obs.anchor != recomputed:
        reasons.append("the observed anchor transaction does "
                       "not carry this bundle's anchor")
    depth = observer.current_height() - obs.block_height + 1
    required = max(min_confirmations,
                   int(record["min_confirmations"]))
    if depth < required:
        reasons.append("anchor depth %d is below the "
                       "required %d (verifier minimum %d, "
                       "record request %d)"
                       % (depth, required, min_confirmations,
                          int(record["min_confirmations"])))
    if reasons:
        return VerificationResult(False, LEVEL_CONFIRMED, reasons)
    return VerificationResult(True, LEVEL_CONFIRMED, [
        "cryptographic validity verified; anchor observed "
        "in block %s at height %d, depth %d >= required %d"
        % (obs.block_hash, obs.block_height, depth, required)])


def verify_utxo_claim(bundle: dict, observer=None,
                      require: str = UTXO_CLAIM_SIGNED,
                      expected_pq_algorithm: str = None,
                      expected_network: str = None
                      ) -> VerificationResult:
    """Verify a UTXO_LEVEL claim, level by level:

    * ``UTXO_CLAIM_SIGNED`` - the bundle is a UTXO_LEVEL
      record and passes full cryptographic validation: the
      claim about the outpoint is genuinely signed by both
      keys. A signed claim alone establishes NOTHING about
      the outpoint on-chain, and this function never reports
      it as more.
    * ``UTXO_EXISTENCE_CONFIRMED`` - additionally, a chain
      observer reports the outpoint's creating transaction
      in a block AND the output actually observed there
      carries exactly the scriptPubKey the claim attests.
      Existence of an outpoint is not existence of THIS
      claim's output: a signed claim naming a real outpoint
      but a different script binds nothing on-chain, so a
      script mismatch (or an observation that does not
      report the script at all) stops at UTXO_CLAIM_SIGNED.
    * ``UTXO_UNSPENT_CONFIRMED`` - additionally, the
      observer reports the outpoint currently unspent.

    The two higher levels REQUIRE chain-observer evidence:
    without an observer, or without an observation, the
    result stops at UTXO_CLAIM_SIGNED. ``require`` names the
    level the caller needs; the result is ok only when the
    established level is at least the required one, and its
    ``level`` always names the level actually established."""
    if require not in _UTXO_LEVEL_ORDER:
        raise ValueError("unknown UTXO level %r" % (require,))
    record, _anchor, reasons = _cryptographic_checks(
        bundle, expected_pq_algorithm, expected_network)
    if record is None or reasons:
        return VerificationResult(False, UTXO_CLAIM_SIGNED,
                                  reasons or
                                  ["bundle has no record"])
    if record.get("claim_type") != att.UTXO_LEVEL:
        return VerificationResult(False, UTXO_CLAIM_SIGNED, [
            "record is %s, not UTXO_LEVEL: it binds no "
            "specific outpoint" % record.get("claim_type")])
    established = UTXO_CLAIM_SIGNED
    notes = ["claim is genuinely signed (both authorisations "
             "verified) and binds outpoint %s:%s. This alone "
             "establishes nothing about the outpoint on-chain"
             % (record["outpoint"]["txid"],
                record["outpoint"]["vout"])]
    if observer is not None:
        obs = observer.outpoint_observation(
            record["outpoint"]["txid"],
            int(record["outpoint"]["vout"]))
        if obs is not None and obs.get("exists") \
                and obs.get("script_pubkey") is None:
            notes.append(
                "the observer reports the outpoint but not "
                "its scriptPubKey: the claim's script binding "
                "cannot be confirmed, so existence is NOT "
                "confirmed")
        elif obs is not None and obs.get("exists") \
                and obs.get("script_pubkey") \
                != record["script_pubkey"]:
            notes.append(
                "the observer reports scriptPubKey %s for "
                "the outpoint, but the claim attests %s: the "
                "claim does not bind the observed output, so "
                "existence is NOT confirmed"
                % (obs.get("script_pubkey"),
                   record["script_pubkey"]))
        elif obs is not None and obs.get("exists"):
            established = UTXO_EXISTENCE_CONFIRMED
            notes.append(
                "the outpoint's creating transaction is "
                "observed in block %s and the observed "
                "output carries exactly the attested "
                "scriptPubKey: the outpoint exists as claimed"
                % obs.get("block_hash"))
            if not obs.get("spent", True):
                established = UTXO_UNSPENT_CONFIRMED
                notes.append("the observer reports the "
                             "outpoint currently unspent")
            else:
                notes.append("the observer reports the "
                             "outpoint SPENT: unspent is NOT "
                             "confirmed")
        else:
            notes.append("the observer does not report the "
                         "outpoint's creating transaction: "
                         "existence is NOT confirmed")
    else:
        notes.append("no chain observer supplied: existence "
                     "and unspent status are NOT confirmed")
    ok = _UTXO_LEVEL_ORDER.index(established) \
        >= _UTXO_LEVEL_ORDER.index(require)
    if not ok:
        notes.append("required level %s was not established "
                     "(established: %s)" % (require, established))
    return VerificationResult(ok, established, notes)


# ---- backwards-compatible tuple API ----

def verify_bundle(bundle: dict, anchor_hex: str = None,
                  op_return_script_hex: str = None,
                  expected_pq_algorithm: str = None,
                  expected_network: str = None):
    """Legacy (ok, reasons) form. Maps to the ANCHORED level
    when a chain anchor is supplied and to the CRYPTOGRAPHIC
    level when it is not; the reasons always name the level
    actually established, so a cryptographic-only success can
    no longer be mistaken for an anchored one."""
    if anchor_hex is not None or op_return_script_hex is not None:
        result = verify_anchored_claim(
            bundle, anchor_hex=anchor_hex,
            op_return_script_hex=op_return_script_hex,
            expected_pq_algorithm=expected_pq_algorithm,
            expected_network=expected_network)
    else:
        result = verify_cryptographic_bundle(
            bundle,
            expected_pq_algorithm=expected_pq_algorithm,
            expected_network=expected_network)
    prefix = "level %s: " % result.level
    return result.ok, [prefix + r for r in result.reasons]


def verify_bundle_file(path: str, anchor_hex: str = None,
                       op_return_script_hex: str = None,
                       expected_pq_algorithm: str = None,
                       expected_network: str = None):
    with open(path, "r", encoding="utf-8") as fh:
        bundle = json.load(fh)
    return verify_bundle(
        bundle, anchor_hex=anchor_hex,
        op_return_script_hex=op_return_script_hex,
        expected_pq_algorithm=expected_pq_algorithm,
        expected_network=expected_network)


def load_observer(path: str) -> chain.StaticChainObserver:
    """Load a StaticChainObserver from a JSON facts file:
    {"height": int, "anchors": {txid: {"anchor": hex,
    "height": int, "block_hash": hex}}}."""
    with open(path, "r", encoding="utf-8") as fh:
        facts = json.load(fh)
    return chain.StaticChainObserver(
        height=facts.get("height", 0),
        anchors=facts.get("anchors", {}))


def _load_bundle(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    def take(flag):
        if flag in argv:
            i = argv.index(flag)
            value = argv[i + 1]
            del argv[i:i + 2]
            return value
        return None

    suite = take("--suite")
    network = take("--network")
    confirmed_txid = take("--confirmed")
    observer_path = take("--observer")
    min_conf = take("--min-confirmations")
    script_hex = take("--script")
    if not argv:
        print("usage: python3 -m shield.verify BUNDLE.json "
              "[ANCHOR_HEX | --script SCRIPT_HEX | "
              "--confirmed TXID --observer OBSERVER.json] "
              "[--suite SUITE] [--network NETWORK] "
              "[--min-confirmations N]")
        return 2
    bundle = _load_bundle(argv[0])
    if confirmed_txid is not None:
        if observer_path is None:
            print("--confirmed requires --observer FACTS.json")
            return 2
        result = verify_confirmed_claim(
            bundle, load_observer(observer_path), confirmed_txid,
            min_confirmations=int(min_conf) if min_conf else 1,
            expected_pq_algorithm=suite,
            expected_network=network)
    elif script_hex is not None or len(argv) > 1:
        result = verify_anchored_claim(
            bundle,
            anchor_hex=argv[1] if len(argv) > 1 else None,
            op_return_script_hex=script_hex,
            expected_pq_algorithm=suite,
            expected_network=network)
    else:
        result = verify_cryptographic_bundle(
            bundle, expected_pq_algorithm=suite,
            expected_network=network)
    for r in result.reasons:
        print(("- " if not result.ok else "") + r)
    print("%s (level %s)"
          % ("VALID" if result.ok else "INVALID", result.level))
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
