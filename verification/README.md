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
| client.tla.ts | 297 | 131 | 0 | 9 |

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
Client traces cover a completed retry, a retry that returns 428, a dispatch
followed by expiry and abort, and stopped flows for a mismatched key, a
cross-origin status URL, rejection, and a late poll result. Separate searches
limit when an abort or poll result can arrive so the traces reach the
dispatch check. They verify that dispatch ends the flow with zero retries
after abort during signing, abort after signing, absolute expiry, or approval
timeout. An in-memory mutation removes only the dispatch-time check.
It must violate `timelyDispatch` after approval starts signing, the clock
reaches the deadline, signing finishes, and the retry dispatches.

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

## Client retry bounds and PR #24 mapping

The client model begins with one agent's first HTTP 428 and auto-wait
enabled. A valid response starts one outstanding status wait. The clock runs
from tick 0 to 2. The relative approval timeout and absolute expiry are
exclusive and take values 1 and 2 in either order, so either can expire
first. Polling abstracts the wait for a terminal decision, including SSE.
A missing or equal key echo passes the key guard. One Boolean represents
the selected signed status URL passing the same-origin check. A successful
poll result starts signing, and signing completion and dispatch are
separate transitions. The dispatch snapshot retains the time and abort
state at that point. The retry response, including another 428, ends the flow.

The model follows [PR #24](https://github.com/kandotrun/passgrant/pull/24).
The TypeScript client calls `finishApproval()` after `prepareSignedRequest`
and before invoking fetch. Python checks in `_send_approved` after preparation,
including after the async worker handoff. The Rust CLI calls `remaining()`
after preparing the replay and immediately before sending it.

- `tests/agent-cancellation.test.ts` covers one replay after polling or SSE,
  mismatched echoes and invalid status origins, rejected decisions,
  cancellation before and after replay dispatch, and both deadlines crossing
  while replay signing finishes.
- `python/tests/test_client.py` covers matching and mismatched echoes and
  invalid status origins in `test_sync_and_async_replay_policy`, late
  approval in `test_sync_drops_approval_received_after_deadline`, and signing,
  transport handoff, and in-flight timing in
  `test_sync_and_async_check_deadline_at_replay_dispatch`.
- `cli_request_enforces_replay_policy` in `crates/passgrant-cli/src/main.rs`
  covers matching and absent echoes, mismatched echoes, invalid status
  origins, late poll results, and expiry at the final pre-send check.
  The model also explores a second 428. Each implementation returns the
  retry response or surfaces its error directly from the original call.

These checks cover the bounded client transitions. They abstract response
parsing, URL normalization, signing, timers, network behavior, and
application execution. The separate SDK-wide request timeout and the
caller's handling of an in-flight response are outside the model.
