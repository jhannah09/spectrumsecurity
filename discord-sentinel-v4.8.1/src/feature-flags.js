/**
 * Deployment-level switches that must be readable without loading the full
 * configuration (and its web/OAuth/Turnstile requirements).
 *
 * VERIFICATION_ENABLED defaults to true so existing installations are unchanged.
 * When false the bot runs anti-nuke, raid, spam, recovery and logging only: no
 * web server, no OAuth, no Turnstile and no join gate. Config validation rejects
 * anything other than the literal strings true/false.
 */
export function verificationEnabled(env = process.env) {
  return (env.VERIFICATION_ENABLED?.trim() || 'true') !== 'false';
}
