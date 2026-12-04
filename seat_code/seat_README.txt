BTC PQ v2 reference modules

Files:
  xmss.py             XMSS-SHA2_10_256 orchestration around an RFC 8391 WOTS+ adapter
  bitcoin_ecdsa.py    secp256k1 + Bitcoin compact signed-message signing/recovery
  attestation_v2.py   canonical AttestationV2 record and stateless verifier

Important limitations:
- xmss.WOTS adapter must additionally implement wots_pk_from_sig(msg,sig,address),
  because the three supplied functions alone cannot reconstruct the WOTS public key
  needed to calculate an XMSS Merkle leaf. It must also use the exact RFC 8391 WOTS+
  address/hash semantics. A mere wots_verify boolean is insufficient.
- xmss.InMemoryIndexStore is TEST ONLY. Production requires durable, atomic,
  anti-rollback reservation, ideally backed by a monotonic hardware counter or a
  separately protected signer service. A crash after reservation burns the index.
- bitcoin_ecdsa.py is not constant-time and should not hold production secrets.
- AttestationV2 PQ verification is injected. Standard-library SHA-256 is not a PQ
  signature scheme. Pin the verifier/algorithm out-of-band; do not trust algorithm
  selection from an untrusted bundle.
- AttestationV2 currently supports only single-key P2PKH and P2WPKH authorization.
  It rejects P2SH, P2WSH, P2TR, P2PK and multisig rather than pretending a compact
  Bitcoin message signature proves those spending policies.
- The anchor is SHA256(domain || canonical_encoding), while the PQ PoP signs a
  pre-proof digest to avoid circularity. Legacy authorization signs a digest that
  binds all policy fields but excludes both signatures. This is deliberate.
