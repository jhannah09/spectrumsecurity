export function eligibleForSpamEnforcement(member,botId) {
  if(!member || !member.id || member.user?.bot || member.id===botId || typeof member.permissions?.has!=='function') return false;
  if(member.guild?.ownerId===member.id) return false;
  // Moderators and administrators are exempt by default to prevent auto-timeouts on staff.
  return !member.permissions.has('ManageGuild') && !member.permissions.has('Administrator') && !member.permissions.has('ManageMessages');
}
export function spamThresholdReached({count,threshold=12}) {
  return Number.isFinite(count)&&Number.isFinite(threshold)&&count>=0&&threshold>=1&&count>=threshold;
}
