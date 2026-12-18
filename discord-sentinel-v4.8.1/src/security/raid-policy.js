export function shouldTriggerRaid({joins,youngJoins,joinThreshold=10,youngThreshold=5}) {
  if (![joins,youngJoins,joinThreshold,youngThreshold].every(Number.isFinite)) return false;
  if(joinThreshold<1 || youngThreshold<1 || joins<0 || youngJoins<0 || youngJoins>joins) return false;
  return joins>=joinThreshold && youngJoins>=youngThreshold;
}
export function isActiveRaid(state,now=Date.now()) {
  return Boolean(state && ['planned','active','degraded'].includes(state.status) && Number(state.expires_ms)>now);
}
export function limitLockdownSeconds(seconds) {
  return Math.max(60,Math.min(3600,Number(seconds)||300));
}
export function parseIncidentExpiry(iso) {
  const ms=Date.parse(iso||'');
  return Number.isFinite(ms)?ms:null;
}
export function shouldUnpauseOwnedInvite({owned,expectedUntil,actualUntil,now=Date.now()}) {
  if(!owned || !expectedUntil || !actualUntil || actualUntil<=now) return false;
  // Never clear an invite pause that another administrator has modified.
  return expectedUntil===actualUntil;
}
