/**
 * Guided setup checklist (pure). Turns a small snapshot of configuration state into an
 * ordered list of steps and one recommended next action. Read-only: it never changes
 * anything and every command it names already exists.
 *
 * Status: done | todo | warn | info. `todo` steps block the "next" pointer, `warn`
 * is advice that does not, `info` is context.
 */
const DAY = 86_400_000;
export const STALE_SNAPSHOT_DAYS = 14;
const ICON = { done: '✅', todo: '⬜', warn: '⚠️', info: 'ℹ️' };

export function buildSetupChecklist(state) {
  const steps = [];
  const add = (id, status, text) => steps.push({ id, status, text });
  const policy = state.policy;

  // 1. Permissions and hierarchy (role-level only; /defense audit also scans members).
  if (!state.hardening) {
    add('permissions', 'warn', 'The role-level permission check could not run. Run /defense audit.');
  } else if (state.hardening.critical + state.hardening.high > 0) {
    add('permissions', 'todo', `${state.hardening.critical} critical and ${state.hardening.high} high permission or hierarchy finding(s). Run /defense audit and fix them first.`);
  } else {
    add('permissions', 'done', 'No critical or high role-level findings. /defense audit also checks individual members.');
  }

  // 2. Alerts. Enforce mode refuses to start without a private alert channel.
  add('alerts', policy.alertChannelId ? 'done' : 'todo',
    policy.alertChannelId ? 'A private staff alert channel is set.' : 'Choose a private staff alert channel with /defense alerts (required for enforce mode).');

  // 3. Recovery readiness.
  const rec = state.recovery;
  if (!rec?.enabled) {
    add('recovery', 'warn', 'Recovery snapshots are off (RECOVERY_ENABLED=false). Without a snapshot there is nothing to restore after an attack.');
  } else if (!rec.snapshots.length) {
    add('recovery', 'todo', 'Recovery is on but no snapshot exists. Run /recovery snapshot while the server is in a known good state.');
  } else {
    const newest = Math.max(...rec.snapshots.map(item => item.createdAt));
    const age = Math.floor((state.now - newest) / DAY);
    add('recovery', age > STALE_SNAPSHOT_DAYS ? 'warn' : 'done',
      age > STALE_SNAPSHOT_DAYS ? `The newest snapshot is ${age} days old. Take a fresh one with /recovery snapshot after reviewing recent changes.`
        : `A snapshot exists (newest ${age} day(s) old). Snapshots are taken manually; take another after major changes.`);
  }

  // 4. Observe period and what it has found.
  const incidents = state.incidents;
  if (policy.mode === 'enforce') {
    add('observe', 'done', 'Enforce mode is on.');
  } else if (incidents.total > 0) {
    add('observe', 'todo', `Observe mode recorded ${incidents.total} incident(s) in the last ${incidents.days} days. Review them with /defense incidents before enforcing.`);
  } else {
    add('observe', 'todo', `Observe mode has recorded no incidents in the last ${incidents.days} days. Let it run through normal activity (staff restructuring, bots) before enforcing.`);
  }

  // 5. Trust suggestions come from observed behavior, never automatically applied.
  const trusted = new Set(policy.trustedActorIds);
  const suspects = (state.suspects ?? []).filter(item => !trusted.has(item.id));
  if (suspects.length) {
    const list = suspects.slice(0, 5).map(item => `<@${item.id}> (${item.count}${item.bot === true ? ', bot' : ''})`).join(', ');
    add('trust', 'warn', `Triggered incidents in the last ${incidents.days} days: ${list}. If any is automation you control and have reviewed, /defense trust can raise its threshold; otherwise investigate it.`);
  } else {
    add('trust', 'done', 'No untrusted account repeatedly triggered incidents.');
  }

  // 6. Optional username filter.
  const filter = policy.usernameFilter;
  add('namefilter', 'info', filter.mode === 'off'
    ? 'Username filter is off (optional). Configure it with /defense namefilter and preview names with action:test.'
    : `Username filter is ${filter.mode} with ${filter.strict.length + filter.wildcard.length} pattern(s).`);

  // 7. Modules that depend on the join gate record.
  if (!state.verificationEnabled) {
    add('modules', 'info', 'Raid detection, spam scoring and quarantine are inactive in this deployment (VERIFICATION_ENABLED=false).');
  } else if (!state.gateEnabled) {
    add('modules', 'warn', 'The join gate is not enabled. Raid detection, spam scoring and quarantine need it: run /security init, then /security protect.');
  } else {
    add('modules', 'done', 'The join gate is enabled, so raid detection, spam scoring and quarantine can run.');
  }

  // 8. Final step.
  add('enforce', policy.mode === 'enforce' ? 'done' : 'todo',
    policy.mode === 'enforce' ? 'Enforcement is active.' : 'When the steps above are done: /defense mode value:enforce confirm:true.');

  const next = steps.find(step => step.status === 'todo') ?? null;
  return { steps, next, done: steps.filter(step => step.status === 'done').length, total: steps.length };
}

export function formatSetupChecklist(result) {
  const lines = result.steps.map(step => `${ICON[step.status]} ${step.text}`);
  const head = `**Spectrum Security setup checklist** — ${result.done} of ${result.total} done. Read-only.`;
  const tail = result.next ? `\n**Next:** ${result.next.text}` : '\n**Next:** nothing is blocking. Keep monitoring /defense incidents.';
  const body = `${head}\n\n${lines.join('\n')}\n${tail}`;
  return body.length > 1900 ? `${body.slice(0, 1897)}...` : body;
}
