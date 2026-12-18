import { existsSync } from 'node:fs';
import { isIP } from 'node:net';
import {loadRecoveryKeys,recoveryKeyProblem} from './recovery/crypto.js';
// Native Node.js dotenv loading; avoids an extra runtime dependency.
if (existsSync('.env')) process.loadEnvFile('.env');

export function buildConfig(env = process.env) {
  const required = name => {
    const value = env[name]?.trim();
    if (!value || value.startsWith('replace_')) throw new Error(`Missing required environment variable: ${name}`);
    return value;
  };
  const boolean = name => {
    const value = env[name]?.trim() || 'false';
    if (!['true', 'false'].includes(value)) throw new Error(`${name} must be true or false`);
    return value === 'true';
  };
  const production = env.NODE_ENV === 'production';
  const recoveryEnabled=boolean('RECOVERY_ENABLED');
  let recoveryKeys=null;
  if(recoveryEnabled) {
    try {recoveryKeys=loadRecoveryKeys(env);}
    catch {
      const problem=recoveryKeyProblem(env);
      throw new Error(`Recovery key configuration is invalid${problem?`: ${problem}`:''}. RECOVERY_ENABLED=true needs exactly one key source; set RECOVERY_ENABLED=false to run without recovery.`);
    }
  }
  const verificationValue = env.VERIFICATION_ENABLED?.trim() || 'true';
  if (!['true', 'false'].includes(verificationValue)) throw new Error('VERIFICATION_ENABLED must be true or false');
  const verificationEnabled = verificationValue === 'true';
  const webConfig = () => {
    let publicUrl;
    try { publicUrl = new URL(required('PUBLIC_BASE_URL')); }
    catch { throw new Error('Invalid or missing PUBLIC_BASE_URL'); }
    if (publicUrl.username || publicUrl.password) throw new Error('PUBLIC_BASE_URL must not contain credentials');
    if (publicUrl.pathname !== '/' || publicUrl.search || publicUrl.hash) throw new Error('PUBLIC_BASE_URL must be origin only');
    if (production && publicUrl.protocol !== 'https:') throw new Error('Production PUBLIC_BASE_URL must be HTTPS');
    if (!['https:', 'http:'].includes(publicUrl.protocol)) throw new Error('Invalid PUBLIC_BASE_URL');
    if (publicUrl.protocol === 'http:' && !['localhost','127.0.0.1','[::1]'].includes(publicUrl.hostname)) throw new Error('HTTP allowed only on localhost');
    const turnstileSiteKey = required('TURNSTILE_SITE_KEY');
    const turnstileSecret = required('TURNSTILE_SECRET_KEY');
    const testKeys = /^[123]x0{18,}/.test(turnstileSiteKey) || /^[123]x0{18,}/.test(turnstileSecret);
    if (production && testKeys) throw new Error('Cloudflare Turnstile test keys are forbidden in production');
    // Direct Node deployments bind loopback unless an operator explicitly exposes
    // the service behind their HTTPS proxy (for example, inside Docker).
    const webHost = env.WEB_HOST?.trim() || '127.0.0.1';
    if (webHost !== 'localhost' && !isIP(webHost)) throw new Error('WEB_HOST must be localhost or an IP address');
    const loopback = ['localhost','127.0.0.1','::1'].includes(webHost);
    if ((!loopback && publicUrl.protocol === 'http:') || (!loopback && testKeys)) {
      throw new Error('HTTP and Turnstile test-key configurations must bind a loopback WEB_HOST');
    }
    const port = Number(env.WEB_PORT || 3000);
    return { publicUrl, turnstileSiteKey, turnstileSecret, webHost, port };
  };
  // Without the verification gate there is no web server, so none of its
  // settings are required or validated.
  const web = verificationEnabled ? webConfig() : null;
  const mysqlPort = Number(env.MYSQL_PORT || 3306);
  if ((web && (!Number.isInteger(web.port) || web.port < 1 || web.port > 65535)) || !Number.isInteger(mysqlPort) || mysqlPort < 1 || mysqlPort > 65535) throw new Error('Invalid port');
  return Object.freeze({
    token: required('DISCORD_TOKEN'), applicationId: required('DISCORD_APPLICATION_ID'),
    verificationEnabled,
    oauthClientSecret: web ? required('DISCORD_OAUTH_CLIENT_SECRET') : null,
    testGuildId: env.DISCORD_TEST_GUILD_ID?.trim() || null,
    publicBaseUrl: web?.publicUrl.origin ?? null, publicHostname: web?.publicUrl.hostname ?? null, isHttps: web ? web.publicUrl.protocol === 'https:' : false,
    port: web?.port ?? null, webHost: web?.webHost ?? null, turnstileSiteKey: web?.turnstileSiteKey ?? null, turnstileSecret: web?.turnstileSecret ?? null,
    mysqlHost: required('MYSQL_HOST'), mysqlPort, mysqlUser: required('MYSQL_USER'),
    mysqlPassword: required('MYSQL_PASSWORD'), mysqlDatabase: required('MYSQL_DATABASE'),
    mysqlSsl: boolean('MYSQL_SSL'), tokenLeakGuard: boolean('TOKEN_LEAK_GUARD'), logLevel: env.LOG_LEVEL || 'info',
    recoveryEnabled,recoveryKeys,
    testTurnstile: web ? web.turnstileSiteKey === '1x00000000000000000000AA' && web.turnstileSecret === '1x0000000000000000000000000000000AA' : false
  });
}
let cached;
export function loadConfig() { return cached ||= buildConfig(); }
