# Bounded Passgrant models

Run from the repository root with Node 26 (tested on 26.15.1).
Node 22.23.4 lacks the Uint8Array.toBase64 method used by the checker.

```sh
cd verification
npm ci --ignore-scripts
npm test
```

This directory is outside the application workspaces. Its only direct dependency
is the development tool [tla](https://github.com/aidenybai/tla-ts) 0.0.23 (MIT).
The lock pins its compiler package @typescript/typescript6 to 6.0.2.

## What CI checks

| Model | Generated | Distinct | Queued at completion | Depth |
| --- | ---: | ---: | ---: | ---: |
| chain.tla.ts | 17,870 | 5,518 | 0 | 11 |
| stepup.tla.ts | 913,459 | 142,008 | 0 | 16 |

The checker explores all reachable states for each model separately, without a
depth or time cutoff. The runner checks success, the invariant list and the
counts above. Review count changes when changing bounds or transitions.
Separate searches negate each required outcome and print a counterexample
showing how to reach it. These cover Root use before expiry, successful
two-hop attenuation, both requests completing, two workers competing for
one proof, duplicate jti rejection, expiry and
revocation during a retry. Three traces each change only one field (operation,
body or key), observe rejection, then succeed with the original values.
In another trace, A and B receive 428, A is approved,
X starts A, the parent is revoked while B is pending, and X cannot commit.
The synthetic broken.tla.ts must violate ticketUsedOnce after exactly
grant → redeem → redeem with two uses.

## Bounds and implementation mapping

- **Chain** models one explicit UV-confirmed Root at tick 0, no renewal,
  and ticks 0–3. Expiry is exclusive. Root grants read and write plus
  step-up deploy for two hops. Masks 1, 2 and 3 encode read, write and both.
  The first Sub attempts 1, 3 or an ungranted bit 4, expiry 2–4 and
  remaining depth 0–2. The second attempts 1–3, expiry 1 or 3 and depth
  0–1. Each can request deploy. Remaining depth represents maxDepth
  minus depth. Offline issuance can continue after revocation. A single
  marker kills a parent without updating descendants. Verification checks
  the chain on use. See packages/core/src/mandate.ts and
  crates/passgrant-core/src/mandate.rs.
- **Step-Up** starts with a valid chain for one leaf agent. Ticks run
  from 0 to 4, with Sub expiry at 3 and Root expiry at 4. Pending requests
  and proofs each last two ticks from creation and approval respectively.
  Requests A and B bind (operation, body, Idempotency-Key) to (1,1,1)
  and (2,2,2). The operation abstracts the method and path.
  The eight actionDigest identifiers distinguish all retry combinations.
  Other digest inputs stay fixed. Initial calls use distinct fresh JTIs.
  Two workers can each start either proof with either retry jti in a
  shared replay window. A decision may arrive after revocation. Commit
  rechecks the chain, deadline, binding and spent flag in one model step.
  Counts and snapshots at each success preserve the facts checked by the
  invariants even when time advances or a parent is later revoked.
- See packages/core/src/{server,stepup,dpop}.ts for 428, decision, resume
  and replay handling, crates/passgrant-core/src/{stepup,dpop}.rs for
  the corresponding Rust functions, packages/adapters/src/{sqlite,d1,postgres}
  for consumeApprovalProof and consumeJti, and apps/site/src/worker.ts
  and protocol/mandate.ts under that same src directory for the sandbox.

These are safety properties of abstract transitions. UV is a Boolean and
cryptographic values are opaque. Chain verification, proof consumption and
application effects are separate operations in the SDK. The model assumes
an atomic authorization point and does not prove that a deployment provides
that transaction boundary. It also excludes cryptography, storage failures,
unbounded chains, other constraints, fairness, delivery and eventual approval.
