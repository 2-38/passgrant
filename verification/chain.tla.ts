// One Root ID. Only an explicit user action creates it.
let now = 0;
let issued = false;
let userConfirmed = false;
let issuanceCount = 0;
let rootExpiry = 0;
let killed = false;
let parentKilled = false;

// Scope masks: read=1, write=2. Step-up deploy is a separate permission.
let scopes = 0;
let deploy = false;
let expiry = 0;
let remaining = 0;
let leafScopes = 0;
let leafDeploy = false;
let leafExpiry = 0;
let leafRemaining = 0;

export function issueRoot(uv: boolean) {
  if (uv && !issued && now === 0) {
    issued = true;
    userConfirmed = uv;
    issuanceCount++;
    rootExpiry = 3;
  }
}

export function tick() {
  if (now < 3) now++;
}

export function killRoot() {
  if (issued) killed = true;
}

export function killParent() {
  if (scopes !== 0) parentKilled = true;
}

// Offline issuance does not query revocation. Root grants both bits,
// deploy, and two hops. Each child can lower the depth limit further.
export function delegate(mask: 1 | 3 | 4, step: boolean, end: 2 | 3 | 4, left: 0 | 1 | 2) {
  if (scopes === 0 && issued && now < end && end <= rootExpiry && left < 2 && mask <= 3) {
    scopes = mask;
    deploy = step;
    expiry = end;
    remaining = left;
  }
}

export function delegateAgain(mask: 1 | 2 | 3, step: boolean, end: 1 | 3, left: 0 | 1) {
  if (leafScopes === 0 && now < end && end <= expiry && left < remaining &&
      (mask & scopes) === mask && (!step || deploy)) {
    leafScopes = mask;
    leafDeploy = step;
    leafExpiry = end;
    leafRemaining = left;
  }
}

let rootUsedAt = -1;
let killedAtRootUse = false;
export function useRoot() {
  if (issued && !killed && now < rootExpiry) {
    rootUsedAt = now;
    killedAtRootUse = killed;
  }
}

let usedAt = -1;
let revokedAtUse = false;
export function useLeaf() {
  if (leafScopes !== 0 && !killed && !parentKilled &&
      now < rootExpiry && now < expiry && now < leafExpiry) {
    usedAt = now;
    revokedAtUse = killed || parentKilled;
  }
}

export const explicitLifetime = () => issued === userConfirmed &&
  issuanceCount === (issued ? 1 : 0) && rootExpiry === (issued ? 3 : 0);
export const parentWithinRoot = () => scopes === 0 ||
  (issued && scopes >= 1 && scopes <= 3 && expiry <= 3 && remaining <= 1);
export const leafWithinAncestors = () => leafScopes === 0 ||
  (scopes !== 0 && (scopes === 3 || leafScopes === scopes) && leafScopes <= 3 &&
   (!leafDeploy || deploy) && leafExpiry <= expiry && leafExpiry <= 3 &&
   remaining === 1 && leafRemaining === 0);
export const validRootUse = () => rootUsedAt === -1 ||
  (userConfirmed && !killedAtRootUse && rootUsedAt < 3);
export const validUse = () => usedAt === -1 ||
  (issued && !revokedAtUse && usedAt < 3 && usedAt < expiry && usedAt < leafExpiry);
