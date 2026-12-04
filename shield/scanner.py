"""Quantum-exposure scanner for Bitcoin addresses.

Classification is done entirely locally from the address string, an
optional scriptPubKey (hex), or an optional output descriptor. No
network access: an address string on its own cannot tell us the
chain history of the coins behind it, and this scanner is explicit
about that boundary instead of guessing:

* The address TYPE is always knowable from the string.
* Whether a hash-protected address has been SPENT FROM before (which
  reveals its public key on-chain) is chain data. Without it, that
  question is reported as UNKNOWN, never assumed.
* A P2SH / P2WSH address is a hash of a script. What the script
  contains is not inferable from the address: class UNKNOWN contents.

Risk model (see SHIELD.md for the full threat model):
* Shor's algorithm breaks ECDSA/Schnorr once a cryptographically
  relevant quantum computer (CRQC) exists. Any output whose public
  key is visible on-chain is exposed to it.
* Hash-protected outputs (HASH160 / SHA-256 of the key or script)
  hide the key until the coins are spent. Grover's algorithm only
  halves hash preimage security (~128-bit for SHA-256), which is
  beyond any projected quantum reach.
"""

from __future__ import annotations

from .encoding import base58check_decode, bech32_decode

__all__ = ["classify_address", "classify_script", "classify_descriptor",
           "scan_many"]

# rating: LOW / MEDIUM / HIGH / UNKNOWN / INVALID
_CLASSES = {
    "P2PK": dict(
        rating="HIGH",
        action=("Public key is exposed on-chain. While ECDSA is still "
                "safe, sweep these coins to a fresh hash-protected "
                "address and anchor a post-quantum commitment for the "
                "new address. If a CRQC already existed, exposed coins "
                "could not be rescued by moving them - the sweep only "
                "helps if done before one arrives.")),
    "P2TR": dict(
        rating="HIGH",
        action=("Taproot encodes a (tweaked) public key directly in "
                "the output, so the key is exposed by design. Treat "
                "like P2PK for quantum planning: sweep to a fresh "
                "hash-protected address and anchor a PQ commitment.")),
    "P2MS": dict(
        rating="HIGH",
        action=("Bare multisig: the public keys sit in the "
                "scriptPubKey itself (Bitcoin Core TxoutType "
                "MULTISIG), so they are exposed on-chain. Sweep to a "
                "fresh hash-protected address (or a P2SH/P2WSH "
                "wrapper, which hashes the script) and anchor a PQ "
                "commitment.")),
    "P2PKH": dict(
        rating="LOW",
        action=("Hash-protected while unspent and never spent-from. "
                "Keep the coins here, never reuse the address after "
                "spending from it, and anchor a PQ commitment. If this "
                "address was ever spent from, its key is already "
                "revealed: sweep remaining coins to a fresh address.")),
    "P2WPKH": dict(
        rating="LOW",
        action=("Hash-protected (SHA-256 + RIPEMD-160 of the key) "
                "while unspent. Same rules as P2PKH: never reuse after "
                "spending, anchor a PQ commitment.")),
    "P2SH": dict(
        rating="UNKNOWN",
        action=("Address is a hash of a redeem script; the script's "
                "contents cannot be inferred from the address. "
                "Inspect the descriptor / redeem script, classify the "
                "inner script, and never reuse after spending.")),
    "P2WSH": dict(
        rating="UNKNOWN",
        action=("Address is a SHA-256 hash of a witness script; the "
                "script's contents cannot be inferred from the "
                "address. Inspect the descriptor / witness script.")),
    "UNKNOWN": dict(
        rating="UNKNOWN",
        action=("Could not determine the output type from the "
                "supplied data. Supply a scriptPubKey or descriptor "
                "for a definitive classification.")),
    "INVALID": dict(
        rating="INVALID",
        action="Not a valid Bitcoin address encoding. Do not use."),
}


def _result(cls, source, detail, extra=None):
    info = _CLASSES[cls]
    out = {
        "class": cls,
        "rating": info["rating"],
        "action": info["action"],
        "source": source,
        "detail": detail,
        "pubkey_exposed": cls in ("P2PK", "P2TR", "P2MS"),
        "reuse_status": "UNKNOWN",
    }
    if extra:
        out.update(extra)
    return out


def classify_script(script_hex: str) -> dict:
    """Classify a scriptPubKey given as hex."""
    try:
        s = bytes.fromhex(script_hex.strip())
    except ValueError:
        return _result("INVALID", "script", "scriptPubKey is not hex")
    if (len(s) == 25 and s[0] == 0x76 and s[1] == 0xA9 and s[2] == 0x14
            and s[23] == 0x88 and s[24] == 0xAC):
        return _result("P2PKH", "script", "OP_DUP OP_HASH160 <20B> "
                       "OP_EQUALVERIFY OP_CHECKSIG")
    if len(s) == 23 and s[0] == 0xA9 and s[1] == 0x14 and s[22] == 0x87:
        return _result("P2SH", "script", "OP_HASH160 <20B> OP_EQUAL")
    if len(s) == 22 and s[0] == 0x00 and s[1] == 0x14:
        return _result("P2WPKH", "script", "v0 witness, 20-byte program")
    if len(s) == 34 and s[0] == 0x00 and s[1] == 0x20:
        return _result("P2WSH", "script", "v0 witness, 32-byte program")
    if len(s) == 34 and s[0] == 0x51 and s[1] == 0x20:
        return _result("P2TR", "script", "v1 witness (taproot), "
                       "32-byte tweaked public key as the program")
    # P2PK: <push pubkey> OP_CHECKSIG ; 33-byte compressed or 65-byte raw
    if len(s) in (35, 67) and s[-1] == 0xAC and s[0] == len(s) - 2:
        return _result("P2PK", "script", "bare public key output "
                       "(P2PK-era); the key itself is the script")
    # Bare multisig: OP_m <pubkeys...> OP_n OP_CHECKMULTISIG (0xae);
    # Bitcoin Core Solver classifies this as TxoutType::MULTISIG and
    # the keys are visible in the script itself.
    if len(s) >= 37 and s[-1] == 0xAE:
        return _result("P2MS", "script", "bare multisig "
                       "(OP_CHECKMULTISIG); public keys are in the "
                       "scriptPubKey")
    return _result("UNKNOWN", "script", "unrecognised scriptPubKey "
                   "pattern (multisig, timelocked, or nonstandard)")


def classify_descriptor(descriptor: str) -> dict:
    """Classify an output descriptor such as wpkh(...), tr(...),
    sh(wpkh(...)), pk(...). Checks the outermost wrapper first."""
    d = descriptor.strip()
    core = d.split("#")[0]  # strip checksum suffix
    checks = [
        ("tr(", "P2TR"),
        ("wpkh(", "P2WPKH"),
        ("wsh(", "P2WSH"),
        ("pkh(", "P2PKH"),
        ("pk(", "P2PK"),
    ]
    # sh(...) wraps an inner script: the outer class is P2SH, but the
    # inner type decides the real exposure, so report the inner class
    # with a note when an inner pattern is present.
    if core.startswith("sh("):
        for prefix, cls in checks:
            if prefix in core[3:]:
                r = _result(cls, "descriptor",
                            "P2SH-wrapped %s descriptor" % cls)
                r["detail"] += ("; outer output is P2SH (script hash) "
                                "until spent")
                return r
        return _result("P2SH", "descriptor", "P2SH descriptor")
    for prefix, cls in checks:
        if core.startswith(prefix):
            return _result(cls, "descriptor", "%s descriptor" % cls)
    if core.startswith("sh("):
        return _result("P2SH", "descriptor", "P2SH descriptor")
    return _result("UNKNOWN", "descriptor",
                   "unrecognised descriptor form")


_BASE58_VERSIONS = {
    0x00: ("P2PKH", "mainnet"),
    0x05: ("P2SH", "mainnet"),
    0x6F: ("P2PKH", "testnet"),
    0xC4: ("P2SH", "testnet"),
}


def classify_address(address: str, script_hex: str = None,
                     descriptor: str = None) -> dict:
    """Classify one address. If a scriptPubKey or descriptor is
    supplied it takes precedence (it carries strictly more
    information than the address string)."""
    if descriptor:
        r = classify_descriptor(descriptor)
        r["address"] = address
        return r
    if script_hex:
        r = classify_script(script_hex)
        r["address"] = address
        return r
    text = (address or "").strip()
    if not text:
        return _result("INVALID", "address", "empty address")
    # bech32 / bech32m (segwit)
    lowered = text.lower()
    if lowered.startswith(("bc1", "tb1", "bcrt1")):
        try:
            hrp, version, program, _enc = bech32_decode(text)
        except ValueError as exc:
            return _result("INVALID", "address", str(exc))
        if version == 0 and len(program) == 20:
            cls = "P2WPKH"
        elif version == 0 and len(program) == 32:
            cls = "P2WSH"
        elif version == 1 and len(program) == 32:
            cls = "P2TR"
        else:
            return _result("UNKNOWN", "address",
                           "witness v%d, %d-byte program (no standard "
                           "class assigned)" % (version, len(program)))
        r = _result(cls, "address",
                    "segwit hrp=%s version=%d" % (hrp, version))
        r["address"] = text
        return r
    # base58check (legacy)
    try:
        version, payload = base58check_decode(text)
    except ValueError as exc:
        return _result("INVALID", "address", str(exc))
    if version in _BASE58_VERSIONS and len(payload) == 20:
        cls, network = _BASE58_VERSIONS[version]
        r = _result(cls, "address",
                    "base58check version=0x%02x (%s)" % (version, network))
        r["address"] = text
        r["network"] = network
        return r
    return _result("UNKNOWN", "address",
                   "base58check version=0x%02x, %d-byte payload; no "
                   "standard class. Note: a P2PK output has no "
                   "address of its own - the address form of an early "
                   "key is a P2PKH hash of it, so P2PK-era exposure "
                   "cannot be proven from an address alone; supply "
                   "the scriptPubKey to check." % (version, len(payload)))


def scan_many(items) -> list:
    """Scan a list of addresses (strings) or dicts with keys
    address / script_hex / descriptor."""
    out = []
    for item in items:
        if isinstance(item, str):
            out.append(classify_address(item))
        else:
            out.append(classify_address(
                item.get("address", ""),
                script_hex=item.get("script_hex"),
                descriptor=item.get("descriptor")))
    return out
