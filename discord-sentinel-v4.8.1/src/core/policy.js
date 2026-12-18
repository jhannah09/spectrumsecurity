export function accountAgeDays(createdTimestamp, now = Date.now()) {
  return Math.max(0, (now - createdTimestamp) / 86_400_000);
}
export function isAccountOldEnough(createdTimestamp, minDays, now = Date.now()) {
  return accountAgeDays(createdTimestamp, now) >= minDays;
}
export function nextFailedAttempt(attempts, limit) {
  const next = attempts + 1;
  return { attempts: next, locked: next >= limit };
}
export function shouldReissue(issuedAt, cooldownSeconds, now = Date.now()) {
  return now - new Date(issuedAt).getTime() >= cooldownSeconds * 1_000;
}
export function shortenError(error) {
  return String(error?.message || error).slice(0, 200);
}
