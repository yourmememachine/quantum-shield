# BTC_INTEGRATION - how this shield maps to Bitcoin Core

Grounded in a shallow clone of `bitcoin/bitcoin` master at commit
`2f3f6397bb92beccaccce16742f0574d1617fb3e` (2026-12-03), read
directly from the source tree. File paths below are paths in that
tree. (Note: current master has renamed the older
`src/script/standard.{h,cpp}` to `src/script/solver.{h,cpp}`; the
`Solver` / `TxoutType` API lives there now.)

## 1. Output types: Core's Solver vs the shield's scanner

`src/script/solver.h` defines `enum class TxoutType` and
`src/script/solver.cpp` implements `Solver()` (with
`GetTxnOutputType()` giving Core's string names):

| Core TxoutType (solver.h) | Core name | Shield scanner class | Notes |
|---|---|---|---|
| `PUBKEY` | `pubkey` | `P2PK` | `MatchPayToPubkey`: 33- or 65-byte key + OP_CHECKSIG. Key exposed. |
| `PUBKEYHASH` | `pubkeyhash` | `P2PKH` | 25-byte script, HASH160 of the key. |
| `SCRIPTHASH` | `scripthash` | `P2SH` | `OP_HASH160 <20B> OP_EQUAL`. Contents unknown from the script - matches the scanner's UNKNOWN-contents treatment. |
| `MULTISIG` | `multisig` | `P2MS` | Bare multisig; keys are in the scriptPubKey, hence exposed. **Design change driven by this read:** the scanner originally returned UNKNOWN for these scripts; it now classifies OP_CHECKMULTISIG-terminated scripts as P2MS / HIGH and the policy engine sweeps them. |
| `NULL_DATA` | `nulldata` | (commitment output) | OP_RETURN: `Solver` accepts OP_RETURN followed by push-only data. See section 2. |
| `WITNESS_V0_KEYHASH` | `witness_v0_keyhash` | `P2WPKH` | v0 witness program, 20 bytes. |
| `WITNESS_V0_SCRIPTHASH` | `witness_v0_scripthash` | `P2WSH` | v0 witness program, 32 bytes. |
| `WITNESS_V1_TAPROOT` | `witness_v1_taproot` | `P2TR` | v1 witness program, 32 bytes = the tweaked key itself. |
| `WITNESS_UNKNOWN` | `witness_unknown` | `UNKNOWN` | Future witness versions; the scanner likewise assigns no standard class. |
| `ANCHOR` | `anchor` | `UNKNOWN` | Pay-to-anchor (BIP-431): anyone-can-spend ephemeral anchor, no key at risk; the scanner has no class for it and reports UNKNOWN, which is safe (the policy engine asks for inspection, never calls it safe). |
| `NONSTANDARD` | `nonstandard` | `UNKNOWN` / `INVALID` | Scanner UNKNOWN for unrecognised well-formed scripts, INVALID for undecodable addresses. |

## 2. OP_RETURN budget - the commitment fits, with room to spare

Policy (not consensus), from `src/policy/policy.h` and
`src/policy/policy.cpp`:

* `DEFAULT_ACCEPT_DATACARRIER = true` and, in current master,
  `MAX_OP_RETURN_RELAY = MAX_STANDARD_TX_WEIGHT / WITNESS_SCALE_FACTOR`
  = 400,000 / 4 = **100,000 bytes** as the default `-datacarriersize`.
* `IsStandardTx()` in policy.cpp applies that budget to the
  **sum of the scriptPubKey sizes of all NULL_DATA outputs** in a
  transaction (`datacarrier_bytes_left`), and `IsStandard()` /
  `Solver` require the OP_RETURN script to be OP_RETURN followed
  by push-only data.
* The much older and still widely deployed default was an
  **80-byte data limit** (83-byte script). Node policy varies by
  version and operator; miners can mine larger regardless.

**Design consequence - deliberately conservative:** this shield
does NOT put its commitment payload on-chain. The payload (126+
bytes for a succession link, 62+ bytes for a plain commitment) is
kept off-chain by the owner, and the OP_RETURN output carries
only:

```
OP_RETURN <push 36 bytes: "QS" || version(1) || 0x00 || SHA256d(payload)>
```

Total scriptPubKey size: **38 bytes** - standard under the
historical 80-byte regime, under the current 100,000-byte
default, and with multiple commitments per transaction (each
additional anchor costs 38 bytes of the same shared budget).
Nothing in the design needs to change if node policy tightens
again; that is why the hash-only design was kept even though
current defaults would allow far more.

## 3. Address encoding - matches Core's key_io

`src/key_io.cpp` (`DestinationEncoder` / `DecodeDestination`):

* PKHash -> base58check with the chain's PUBKEY_ADDRESS prefix
  (0x00 mainnet / 0x6F testnet); ScriptHash -> SCRIPT_ADDRESS
  prefix (0x05 / 0xC4). The shield's `encoding.base58check_decode`
  and scanner version table use exactly these values.
* WitnessV0KeyHash / WitnessV0ScriptHash -> bech32 (BIP-173)
  with version byte 0 prepended and 8->5 bit conversion;
  WitnessV1Taproot and future witness versions -> **bech32m**
  (BIP-350). The shield's bech32 decoder enforces the same rule
  (v0 must be bech32, v>=1 must be bech32m) and the same witness
  program bounds (2-40 bytes; v0 must be 20 or 32).
* PubKeyDestination (bare P2PK) has **no address encoding** in
  Core - the encoder returns an empty string. This confirms the
  scanner's stance: P2PK-era exposure cannot be proven from an
  address alone; the scriptPubKey is required.

## 4. Anything else in Core that bears on the design

* **Standardness is policy, not consensus** (policy.cpp header
  comment; `IsStandardTx` reasons include `datacarrier`). An
  anchor transaction that is nonstandard for a given node can
  still be mined; the shield's templates stay well inside every
  standardness bound read here.
* **Dust:** `GetDustThreshold` returns 0 for unspendable
  (OP_RETURN) outputs, so a 0-value commitment output is never
  dust - the template's 0-value OP_RETURN output is correct.
* **Taproot spend paths:** Core's `WITNESS_V1_TAPROOT` treats the
  32-byte program as the output key. A taproot output with a
  script tree still exposes that output key, which is why the
  scanner rates all P2TR HIGH rather than trying to guess whether
  a "safe" script path exists.
* **Descriptors:** Core's `src/script/descriptor.cpp` uses the
  same `pk() / pkh() / sh() / wpkh() / wsh() / tr()` function
  names the scanner's descriptor classifier accepts.
