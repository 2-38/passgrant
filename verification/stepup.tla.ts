// Fixed valid chain. Root and Sub expire at 4 and 3 respectively.
// A and B share a leaf agent. Distinct 428 calls have fresh reserved JTIs.
// Retry JTIs 1 and 2 share one replay window across both workers.
let now = 0;
let rootKilled = false;
let parentKilled = false;
let requestedA = -1;
let requestedB = -1;
let approvedA = -1;
let approvedB = -1;
let confirmedA = false;
let confirmedB = false;
let spentA = false;
let spentB = false;
let workerX = 0;
let workerY = 0;
let replayRejected = false;
let seen1 = false;
let seen2 = false;
let accepted1 = 0;
let accepted2 = 0;

function live() {
  return !rootKilled && !parentKilled && now < 4 && now < 3;
}

export function tick() {
  if (now < 4) now++;
}

export function killRoot() {
  rootKilled = true;
}

export function killParent() {
  parentKilled = true;
}

export function request428(id: 1 | 2) {
  if (!live()) return;
  if (id === 1 && requestedA === -1) requestedA = now;
  if (id === 2 && requestedB === -1) requestedB = now;
}

// An outstanding decision can arrive after revocation. Only commit grants access.
export function approve(id: 1 | 2, uv: boolean) {
  if (!uv) return;
  if (id === 1 && requestedA >= 0 && now < requestedA + 2 && approvedA === -1) {
    approvedA = now;
    confirmedA = uv;
  }
  if (id === 2 && requestedB >= 0 && now < requestedB + 2 && approvedB === -1) {
    approvedB = now;
    confirmedB = uv;
  }
}

export function begin(worker: 1 | 2, proof: 1 | 2, jti: 1 | 2) {
  if (!live() || (worker === 1 ? workerX : workerY) !== 0) return;
  const approved = proof === 1 ? approvedA : approvedB;
  if (approved < 0 || now >= approved + 2 || (proof === 1 ? spentA : spentB)) return;
  if (jti === 1) {
    if (seen1) {
      replayRejected = true;
      return;
    }
    seen1 = true;
    accepted1++;
  } else {
    if (seen2) {
      replayRejected = true;
      return;
    }
    seen2 = true;
    accepted2++;
  }
  if (worker === 1) workerX = proof;
  else workerY = proof;
}

// Store observations of each successful authorization.
// Three opaque digits identify (operation, body, key). A binds 111 and B binds 222.
let proofExpired = false;
// 1 = body alone, 2 = key alone, 3 = operation alone, 4 = multiple fields.
let mismatch = 0;
let blockedByKill = false;
let blockedByTime = false;
let lostRace = false;
let executionsA = 0;
let executionsB = 0;
let lastProof = 0;
let lastOperation = 0;
let lastBody = 0;
let lastKey = 0;
let lastDigest = 0;
let committedAt = -1;
let killedAtCommit = false;

export function commit(worker: 1 | 2, operation: 1 | 2, body: 1 | 2, key: 1 | 2) {
  const proof = worker === 1 ? workerX : workerY;
  if (proof === 0) return;
  if (worker === 1) workerX = 0;
  else workerY = 0;
  const digest = operation * 100 + body * 10 + key;
  if (!live()) {
    if (parentKilled || rootKilled) blockedByKill = true;
    else blockedByTime = true;
    return;
  }
  if (proof === 1 ? spentA : spentB) {
    lostRace = true;
    return;
  }
  const approved = proof === 1 ? approvedA : approvedB;
  if (now >= approved + 2) {
    proofExpired = true;
    return;
  }
  const expectedKey = proof === 1 ? 1 : 2;
  const expected = proof === 1 ? 111 : 222;
  if (digest !== expected || key !== expectedKey) {
    if (operation === proof && key === proof && body !== proof) mismatch = 1;
    else if (operation === proof && body === proof && key !== proof) mismatch = 2;
    else if (body === proof && key === proof && operation !== proof) mismatch = 3;
    else mismatch = 4;
    return;
  }
  if (proof === 1) {
    spentA = true;
    executionsA++;
  } else {
    spentB = true;
    executionsB++;
  }
  lastProof = proof;
  lastOperation = operation;
  lastBody = body;
  lastKey = key;
  lastDigest = digest;
  committedAt = now;
  killedAtCommit = rootKilled || parentKilled;
}

export const decisionAfterRequest = () =>
  (approvedA < 0 || (confirmedA && requestedA >= 0 && approvedA >= requestedA && approvedA - requestedA <= 1)) &&
  (approvedB < 0 || (confirmedB && requestedB >= 0 && approvedB >= requestedB && approvedB - requestedB <= 1));
export const oneUse = () =>
  executionsA === (spentA ? 1 : 0) && executionsB === (spentB ? 1 : 0);
export const uniqueJti = () => accepted1 <= 1 && accepted2 <= 1;
export const validAtCommit = () => committedAt < 0 ||
  (!killedAtCommit && committedAt < 3 && committedAt < 4 &&
   committedAt - (lastProof === 1 ? approvedA : approvedB) <= 1 &&
   (lastProof === 1 ? approvedA : approvedB) >= 0 &&
   (lastProof === 1 ? approvedA : approvedB) <= committedAt);
export const matchesApproval = () => committedAt < 0 ||
  (lastProof === 1 && lastOperation === 1 && lastBody === 1 && lastKey === 1 && lastDigest === 111) ||
  (lastProof === 2 && lastOperation === 2 && lastBody === 2 && lastKey === 2 && lastDigest === 222);
