"""Standalone verifier for Attestation v2 bundles
(WAR_ROOM.md finding 7).

This module is deliberately independent of the signing side:
it imports the *verification* halves of the crypto modules and
the canonical-encoding rules, and nothing from the signer
state, the key ring, the registry, or any database. Given only

  1. an attestation bundle (JSON), and
  2. the chain anchor data (the 32-byte anchor hash, or the
     OP_RETURN script it was anchored in),

anyone can decide whether the claim is valid - that is what
makes the evidence portable to whatever recognition process
exists when it is revealed.

Checks, in order: bundle structure and version; script hash
and address/script consistency; PQ key hash; canonical anchor
recomputed and compared to the supplied chain anchor; legacy
ECDSA authorisation against the script's HASH160; PQ proof of
possession; and, when the bundle carries a succession link,
that the link genuinely binds this claim: its address matches,
and either its current key is the record's PQ key (this claim
is the link's head) or its next key is the record's PQ key
(this claim is the link's pre-committed successor), and - when
the bundle also names the link's own anchor - that the link
hash matches it. A link is a commitment object: its force
comes from its own anchor, not from a signature inside this
bundle (a one-time key cannot sign both a link and an
attestation, and this verifier does not pretend otherwise).

CLI:  python3 -m shield.verify BUNDLE.json ANCHOR_HEX
      python3 -m shield.verify BUNDLE.json --script HEX
Exit code 0 = VALID, 1 = INVALID. Reasons are printed either
way.
"""

from __future__ import annotations

import json
import sys

from . import attestation as att
from . import succession as sx
from .commitment import parse_op_return_script

__all__ = ["verify_bundle", "verify_bundle_file", "main"]


def verify_bundle(bundle: dict, anchor_hex: str = None,
                  op_return_script_hex: str = None,
                  expected_pq_algorithm: str = None):
    """Return (ok, reasons). ``reasons`` lists every failed
    check (or the single 'all checks passed')."""
    reasons = []
    record = bundle.get("record") if isinstance(bundle, dict) \
        else None
    if record is None:
        return False, ["bundle has no record"]
    # Anchor from chain data, if supplied.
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
    # Canonical anchor recomputation.
    try:
        recomputed = att.attestation_anchor(record).hex()
    except Exception as exc:
        return False, ["record does not canonically encode: %s"
                       % exc]
    if bundle.get("anchor") != recomputed:
        reasons.append("bundle anchor does not match the "
                       "canonical record encoding")
    if chain_anchor is not None and chain_anchor != recomputed:
        reasons.append("chain anchor does not match the "
                       "recomputed attestation anchor")
    # Full cryptographic validation (legacy + PQ + consistency).
    if expected_pq_algorithm is not None \
            and record.get("pq_algorithm") != expected_pq_algorithm:
        reasons.append("bundle's PQ suite %r does not match the "
                       "verifier-pinned suite %r"
                       % (record.get("pq_algorithm"),
                          expected_pq_algorithm))
    if not att.verify_attestation(
            bundle, expected_pq_algorithm=expected_pq_algorithm):
        reasons.append("cryptographic validation failed "
                       "(legacy authorisation, PQ proof of "
                       "possession, or record consistency)")
    # Succession link, when carried.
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
    if reasons:
        return False, reasons
    return True, ["all checks passed: canonical anchor, chain "
                  "anchor, legacy authorisation, PQ proof of "
                  "possession"
                  + (", succession link" if succession else "")]


def verify_bundle_file(path: str, anchor_hex: str = None,
                       op_return_script_hex: str = None,
                       expected_pq_algorithm: str = None):
    with open(path, "r", encoding="utf-8") as fh:
        bundle = json.load(fh)
    return verify_bundle(
        bundle, anchor_hex=anchor_hex,
        op_return_script_hex=op_return_script_hex,
        expected_pq_algorithm=expected_pq_algorithm)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    suite = None
    if "--suite" in argv:
        i = argv.index("--suite")
        suite = argv[i + 1]
        del argv[i:i + 2]
    if len(argv) < 2:
        print("usage: python3 -m shield.verify BUNDLE.json "
              "ANCHOR_HEX | --script SCRIPT_HEX [--suite SUITE]")
        return 2
    path = argv[0]
    if argv[1] == "--script":
        ok, reasons = verify_bundle_file(
            path, op_return_script_hex=argv[2],
            expected_pq_algorithm=suite)
    else:
        ok, reasons = verify_bundle_file(
            path, anchor_hex=argv[1],
            expected_pq_algorithm=suite)
    for r in reasons:
        print(("- " if not ok else "") + r)
    print("VALID" if ok else "INVALID")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
