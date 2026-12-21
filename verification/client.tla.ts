// One automatic approval flow starting at the first HTTP 428.
let phase = "first428";
let now = 0;
let timeout = 0;
let expiry = 0;
let keyMatches = false;
let sameOrigin = false;
let decision = "pending";
let aborted = false;
let retries = 0;
let dispatchedAt = -1;
let abortedAtDispatch = false;
let retry428 = false;

function inTime() {
  return now < timeout && now < expiry;
}

// A missing key echo is equivalent to a matching echo in this model.
export function handle428(matches: boolean, same: boolean, expiryFirst: boolean) {
  if (phase !== "first428") return;
  keyMatches = matches;
  sameOrigin = same;
  timeout = expiryFirst ? 2 : 1;
  expiry = expiryFirst ? 1 : 2;
  phase = matches && same ? "polling" : "done";
}

export function tick() {
  if (phase !== "first428" && now < 2) now++;
}

export function abort() {
  if (phase !== "first428") aborted = true;
}

export function pollResult(result: "approved" | "rejected") {
  if (phase !== "polling") return;
  decision = result;
  phase = result === "approved" && !aborted && inTime() ? "signing" : "done";
}

// The signer can finish even if the clock advanced or the caller aborted.
export function finishSigning() {
  if (phase === "signing") phase = "prepared";
}

export function dispatch() {
  if (phase !== "prepared") return;
  if (aborted || !inTime()) {
    phase = "done";
    return;
  }
  dispatchedAt = now;
  abortedAtDispatch = aborted;
  retries++;
  phase = "sent";
}

export function retryResult(is428: boolean) {
  if (phase !== "sent") return;
  retry428 = is428;
  phase = "done";
}

export const timelyDispatch = () => retries === 0 || (dispatchedAt < timeout && dispatchedAt < expiry);
export const uncancelledDispatch = () => retries === 0 || !abortedAtDispatch;
export const approvedDispatch = () => retries === 0 || decision === "approved";
export const originalKey = () => retries === 0 || keyMatches;
export const originalOrigin = () => retries === 0 || sameOrigin;
export const onlyOneRetry = () => retries <= 1 && (!retry428 || (phase === "done" && retries === 1));
