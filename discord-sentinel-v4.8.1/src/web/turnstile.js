import { loadConfig } from '../config.js';

export const TURNSTILE_ACTION = 'discord_verify';
export const turnstileCdata = (uuid) => uuid.replaceAll('-', '');

export function validateSiteverifyResponse(result, expected, config = loadConfig()) {
  if (!result || result.success !== true) return {valid:false,reason:'challenge_rejected'};
  // Cloudflare's official testing keys deliberately return example.com and no action/cdata.
  // They are prohibited in production by loadConfig().
  if (config.testTurnstile) return {valid:true};
  if (result.hostname !== config.publicHostname) return {valid:false,reason:'hostname_mismatch'};
  if (result.action !== TURNSTILE_ACTION) return {valid:false,reason:'action_mismatch'};
  if (result.cdata !== turnstileCdata(expected.sessionId)) return {valid:false,reason:'session_mismatch'};
  if (!result.challenge_ts || Number.isNaN(Date.parse(result.challenge_ts)) ||
      Date.now()-Date.parse(result.challenge_ts)>300_000 || Date.parse(result.challenge_ts)-Date.now()>30_000)
    return {valid:false,reason:'challenge_timestamp_invalid'};
  return {valid:true};
}

export async function verifyTurnstile(token,claim,fetcher=fetch,config=loadConfig()) {
  if (typeof token!=='string' || token.length<1 || token.length>2048) return {valid:false,reason:'token_invalid'};
  const form = new URLSearchParams({secret:config.turnstileSecret,response:token,idempotency_key:claim.nonce});
  const response=await fetcher('https://challenges.cloudflare.com/turnstile/v0/siteverify',{
    method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},
    body:form,signal:AbortSignal.timeout(8000)
  });
  if (!response.ok) throw new Error(`Cloudflare Siteverify unavailable (HTTP ${response.status})`);
  const result=await response.json();
  return validateSiteverifyResponse(result,claim,config);
}
