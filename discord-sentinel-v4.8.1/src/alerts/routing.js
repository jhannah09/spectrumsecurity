/** Pure alert-routing logic for fast offline tests. */
export const ALERT_CATEGORIES = Object.freeze(['all','raid','spam','verification','join','antinuke','moderation','ban','quarantine','unban','detection']);
export const MAX_ALERT_ROUTES_PER_GUILD=12;
export const MAX_ALERT_ROUTES_PER_CATEGORY=5;
export function validAlertCategory(category) {
  return typeof category==='string' && ALERT_CATEGORIES.includes(category);
}
export function routeTargets(routes, category) {
  if (!validAlertCategory(category)) throw new TypeError('Unsupported alert category');
  const selected=new Set();
  for(const row of routes) {
    if(row.category==='all' || row.category===category || ['antinuke','raid','spam'].includes(category)&&row.category==='detection') selected.add(row.channel_id);
    if(selected.size>=MAX_ALERT_ROUTES_PER_GUILD) break;
  }
  return [...selected];
}
export function joinBatchMessage({count,youngCount,windowSeconds,lastId}) {
  const number=Math.max(0,Math.floor(Number(count)||0));
  const young=Math.max(0,Math.min(number,Math.floor(Number(youngCount)||0)));
  return `👤 **Spectrum Security member joins** — ${number} member(s) joined in the last ${windowSeconds}s. `+
    `New accounts: ${young}.`+(lastId&&/^\d{16,22}$/.test(lastId)?` Latest: <@${lastId}>.`:'');
}
