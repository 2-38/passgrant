import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { check, compile, type CheckResult } from "tla";

async function explore(model: string, extra = "", transform = (source: string) => source) {
  const fileName = model + ".tla.ts";
  const source = transform(readFileSync(fileName, "utf8")) + extra;
  const spec = await compile({ source, fileName });
  const result = await check(spec);
  assert.equal(result.failure, undefined);
  assert.equal(result.additionalViolation, undefined);
  assert.deepEqual(result.initialStates, { generated: 1, distinct: 1 });
  return { result, config: spec.config };
}

async function complete(model: string, invariants: string[], counts: number[]) {
  const { result, config } = await explore(model);
  assert.deepEqual([...config.matchAll(/^INVARIANT (\w+)$/gm)].map(m => m[1]), invariants);
  const { status, violation, generatedStates, distinctStates, queuedStates, depth } = result;
  console.log(model, { status, generatedStates, distinctStates, queuedStates, depth });
  if (violation) console.dir(violation, { depth: null });
  assert.equal(status, "success");
  assert.equal(violation, undefined);
  assert.equal(queuedStates, 0);
  assert.deepEqual([generatedStates, distinctStates, depth], counts);
}

function counterexample(result: CheckResult, name: string) {
  assert.equal(result.status, "invariant-violation");
  const v = result.violation;
  assert.ok(v && v.name === name && !v.traceFailure && !v.hasReportedThrow && !v.warning);
  assert.ok(v.trace.length > 1 && v.trace.slice(1).every(step => step.action));
  console.log(name, v.trace.slice(1).map(step => step.label?.split(" line ")[0] ?? step.action).join(" -> "));
  return v.trace;
}

// A false invariant gives a shortest witness for each required outcome.
// Keep the normal invariants enabled during these separate searches.
async function witness(model: string, name: string, target: string) {
  const { result } = await explore(model, `\nexport const ${name} = () => !(${target});\n`);
  counterexample(result, name);
}

const broken = await explore("broken");
const trace = counterexample(broken.result, "ticketUsedOnce");
assert.deepEqual(trace.map(s => s.action), [undefined, "grant", "redeem", "redeem"]);
assert.equal(trace.at(-1)?.state.uses, 2);

await complete("chain", [
  "explicitLifetime", "parentWithinRoot", "leafWithinAncestors", "validRootUse", "validUse",
], [17870, 5518, 11]);
await witness("chain", "rootUse", "rootUsedAt === 2 && now === 3");
await witness("chain", "offlineUse", "usedAt >= 0 && scopes === 3 && leafScopes === 1 && leafDeploy");
await witness("chain", "revokedChain", "killed && parentKilled && leafScopes !== 0");

await complete("stepup", [
  "decisionAfterRequest", "oneUse", "uniqueJti", "validAtCommit", "matchesApproval",
], [913459, 142008, 16]);
await witness("stepup", "bothExecuted", "executionsA === 1 && executionsB === 1");
await witness("stepup", "workersRace", "lostRace && executionsA === 1");
await witness("stepup", "killDuringPending",
  "blockedByKill && !rootKilled && parentKilled && requestedB >= 0 && approvedB < 0 && now === 0");
await witness("stepup", "expiredDuringRetry", "blockedByTime && now === 3");
await witness("stepup", "expiredProof", "proofExpired && now === 2");
await witness("stepup", "bodyOnly", "mismatch === 1 && executionsA === 1 && approvedB < 0");
await witness("stepup", "keyOnly", "mismatch === 2 && executionsA === 1 && approvedB < 0");
await witness("stepup", "operationOnly", "mismatch === 3 && executionsA === 1 && approvedB < 0");
await witness("stepup", "duplicateJti", "replayRejected && workerX !== 0");
await witness("stepup", "rootInterrupt", "blockedByKill && rootKilled && !parentKilled");

const clientInvariants = [
  "timelyDispatch", "uncancelledDispatch", "approvedDispatch", "originalKey", "originalOrigin", "onlyOneRetry",
];
await complete("client", clientInvariants, [297, 131, 9]);
await witness("client", "retryCompletes", 'phase === "done" && retries === 1 && !retry428');
await witness("client", "retryReturns428", "retry428 && retries === 1");
await witness("client", "sentBeforeAbortAndExpiry",
  'phase === "sent" && retries === 1 && aborted && now === expiry && dispatchedAt < expiry');
await witness("client", "rejected", 'phase === "done" && decision === "rejected" && retries === 0');
await witness("client", "changedKey", 'phase === "done" && !keyMatches && sameOrigin && retries === 0');
await witness("client", "crossOrigin", 'phase === "done" && keyMatches && !sameOrigin && retries === 0');
await witness("client", "latePollResult",
  'phase === "done" && decision === "approved" && !aborted && now === timeout && now < expiry && retries === 0');
await witness("client", "abortDuringSigning",
  'phase === "prepared" && aborted && now === 0 && retries === 0');
await witness("client", "expiryDuringSigning",
  'phase === "prepared" && !aborted && now === expiry && now < timeout && retries === 0');

// Leave the poll-result check and the dispatch-time invariant intact.
const withoutDispatchTimeCheck = await explore("client", "", source => {
  const guard = "if (aborted || !inTime())";
  assert.equal(source.split(guard).length, 2);
  return source.replace(guard, "if (aborted)");
});
const late = counterexample(withoutDispatchTimeCheck.result, "timelyDispatch");
assert.deepEqual(late.map(step => step.action),
  [undefined, "handle428", "pollResult", "tick", "finishSigning", "dispatch"]);
assert.equal(late.at(-1)?.state.dispatchedAt, 1);
