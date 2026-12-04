# ORG - how this project is run

## Mission

Protect Bitcoin holders from the quantum threat: build the
post-quantum protection layer for Bitcoin - exposure scanning,
authenticated post-quantum ownership evidence, key custody that
cannot silently fail, and a migration path that is ready before
it is needed.

## Structure

This project runs as a small company with functional roles.
Titles below are roles, not people.

| Role | Responsibility |
|---|---|
| **Owner** | Sets outcomes and direction. Receives results, not process. The only authority that can change the mission. |
| **CEO** | Final decisions, independent verification of everything that ships, and the push gate. Nothing is published on anyone else's word - the CEO re-checks tests, files and claims directly. |
| **Manager** (external review seat) | Design direction, code contributions, and scored review rounds. Its scores and findings are **management reports to the CEO** - inputs to decisions, not orders. Code it contributes is untrusted until it passes the same test suite as any other code. |
| **Lead Engineer** (Shield Division) | Implementation: design, code, tests, documentation, and the review record (WAR_ROOM.md). Reports through that record. |
| **QA** (supporting) | Bug-finding only: adversarial tests, edge cases, verification support. QA does not build features - the organisation stays lean by rule: one lead, review above it, bug-finding beside it, no extra builder layers. |

## Decision rights

* The CEO decides, after Manager review. A Manager finding is
  fixed, answered in writing, or deferred with a recorded
  reason - never silently ignored (see WAR_ROOM.md).
* **Ship band:** a build ships only at or above the settled
  quality band for this project. Below the band means another
  fix round, not a launch. Scores are never rounded up, and a
  reviewer's "ship" label never overrides a below-band number.
* Nothing pushes publicly below the band, and nothing pushes
  without the CEO's own verification of the actual files and
  test results.
* The Owner can stop, redirect, or re-scope any line of work at
  any time; a stop order ends that work completely.

## Development pipeline

1. **Build** - Lead Engineer implements against the current
   design and the open findings.
2. **Tests** - the full suite must pass; new behaviour ships
   with new tests, including adversarial ones.
3. **Manager review** - the external seat reviews the design
   and code and issues a scored report.
4. **Fix** - findings are reconciled: fixed, answered, or
   deferred with reasons, all recorded in WAR_ROOM.md.
5. **Manager re-review** - the reconciled build goes back to
   the same seat for a new score.
6. **CEO verification** - the CEO independently re-runs the
   tests, re-reads the files, and confirms the claims match
   the evidence.
7. **Push** - only after step 6, and only at or above the
   ship band.

## Current org status

* **v1 built** - WOTS+ signatures with stateful one-time
  discipline, exposure scanner, OP_RETURN ownership
  commitments, pre-committed key succession, vault policy
  engine (60/60 tests at the initial commit).
* **Manager round 1: 0.55 / 1.00 - NO-SHIP** as a serious
  security product. Core hit: a bare hash commitment proved
  no control of the address it claimed. Full report and
  sub-scores in WAR_ROOM.md.
* **Fix round shipped as v0.2** - authenticated Attestation
  v2, XMSS as the long-term credential, rollback-resistant
  key state, deterministic conflict resolution, migration
  state machine, and a standalone verifier (151/151 tests).
* **Manager round 2: 0.76 / 1.00 - SHIP as a public research
  prototype only**, with P0/P1 security findings (registry
  succession, depth policy, boolean migration
  preconditions, incomplete state checkpoint). Full record
  in WAR_ROOM.md.
* **Round 3 (security closure) complete** - the round-2
  findings fixed with no new features: staged succession,
  policy-owned observer-read depth, evidence-based
  migration transitions, complete prefix-checked state
  checkpoints, levelled verification, network scoping,
  UTXO-level claims, strict format validation. Awaiting CEO
  verification and the round-4 re-review.
