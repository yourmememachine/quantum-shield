# seat_code - external review seat contributions (round 1)

These three modules were contributed verbatim by the external
review seat (the Manager role in ORG.md) during the round-1
co-design session, together with `seat_README.txt` - the seat's
own statement of their limitations. They are kept here as the
provenance record.

They were NOT adopted verbatim. Per the integration rules in
WAR_ROOM.md, seat code is a candidate: it earns its place by
passing the same tests as the in-house implementations. What
was integrated, what was changed during integration, and what
was not adopted (and why) is recorded in WAR_ROOM.md under
"Seat code integration".

Summary of the outcome:

* `seat_xmss.py` - its XMSS orchestration (RFC 8391 H_msg,
  masked tree hashing, typed addresses) was adopted as the
  core of `shield/xmss.py`, after the missing
  `wots_pk_from_sig` adapter was implemented against
  `shield/wots.py` and the result passed the full XMSS test
  battery. Its in-memory index store was not adopted; the
  production path uses the durable hash-chained reservation
  journal in `shield/stateful.py`.
* `seat_bitcoin_ecdsa.py` - kept as the interop reference.
  Cross-implementation tests (tests/test_seat_interop.py)
  assert byte-identical RFC 6979 signatures and two-way
  signed-message verification between it and
  `shield/secp256k1.py`. Its hardening details (low-S
  rejection on recovery, explicit r/s range checks,
  compressed-only P2WPKH matching) were merged into
  `shield/secp256k1.py` / `shield/attestation.py`.
* `seat_attestation_v2.py` - its record format was not
  adopted (it carries no signer-state binding, which finding
  5 requires), but its verifier discipline was: PQ suite
  pinning is now enforced by `shield/attestation.py` /
  `shield/verify.py` (a verifier must pin the suite out of
  band; a bundle cannot talk a verifier into a different
  suite), and its script boundary - P2PKH/P2WPKH only, reject
  everything else - is tested explicitly.
