import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { loadConfig } from '../config.js';
import { randomToken, isToken } from '../core/tokens.js';
import {reference} from './support.js';
import { auditEvent, guildConfig } from '../db.js';
import {
  findTicket,createOAuthState,consumeOAuthState,authorizeBrowser,
  browserSession,claimVerification,finishVerification,releaseVerification,markGrantFailure
} from '../verification-store.js';
import { grantVerifiedRoles } from '../discord/verification.js';
import { verifyTurnstile, TURNSTILE_ACTION, turnstileCdata } from './turnstile.js';
import { log } from '../logger.js';

const MAX_BODY_BYTES=4096;
const config=loadConfig();
const oauthCookieName=config.isHttps?'__Host-sentinel_oauth':'sentinel_oauth';
const sessionCookieName=config.isHttps?'__Host-sentinel_session':'sentinel_session';
const cookieAttributes=`Path=/; HttpOnly; SameSite=Lax${config.isHttps?'; Secure':''}`;

function cookieHeader(name,value,maxAge) { return `${name}=${encodeURIComponent(value)}; ${cookieAttributes}; Max-Age=${maxAge}`; }
function parseCookies(header='') {
  const cookies={};
  for (const part of header.split(';')) {
    const index=part.indexOf('=');
    if (index<0) continue;
    try {cookies[part.slice(0,index).trim()]=decodeURIComponent(part.slice(index+1).trim());} catch {/* ignore */}
  }
  return cookies;
}
const htmlEscape=(value)=>String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');

function headers(extra={}) {
  return { 'Cache-Control':'no-store, private', 'Pragma':'no-cache',
    'X-Content-Type-Options':'nosniff', 'X-Frame-Options':'DENY',
    'Referrer-Policy':'no-referrer', 'Permissions-Policy':'camera=(), microphone=(), geolocation=()',
    'Strict-Transport-Security':config.isHttps?'max-age=31536000':'max-age=0', ...extra };
}
function reply(res,status,content,type='text/plain; charset=utf-8',more={}) {
  res.writeHead(status,headers({'Content-Type':type,...more})); res.end(content);
}
function redirect(res,path,cookie) {
  res.writeHead(303,headers({Location:path,...(cookie?{'Set-Cookie':cookie}:{})})); res.end();
}
function page(res,status,title,body,extra='') {
  const nonce=randomBytes(16).toString('base64');
  const content=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${htmlEscape(title)} | Spectrum Security</title>
<style nonce="${nonce}">:root{color-scheme:dark}body{margin:0;background:#141316;color:#faf6f1;font-family:system-ui,-apple-system,sans-serif;min-height:100vh;display:grid;place-items:center}main{width:min(520px,calc(100% - 48px));background:#201e22;padding:32px;border:1px solid #48434c;border-radius:18px}h1{font-size:26px}p{line-height:1.6;color:#cbc3cf}.muted{font-size:13px;color:#a89faf}button{border:0;border-radius:9px;background:#ffb476;color:#291706;font-weight:700;padding:13px 20px;cursor:pointer}button:disabled{opacity:.55;cursor:wait}#result{min-height:32px}.cf-turnstile{margin:24px 0}</style>
</head><body><main><h1>${htmlEscape(title)}</h1>${body}</main>${extra}</body></html>`;
  reply(res,status,content,'text/html; charset=utf-8',{
    'Content-Security-Policy':`default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; script-src 'nonce-${nonce}' https://challenges.cloudflare.com; style-src 'nonce-${nonce}'; frame-src https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; img-src 'self' data: https://challenges.cloudflare.com; ${config.isHttps?'upgrade-insecure-requests;':''}`
  });
}
function verificationPage(res,session) {
  const nonce=randomBytes(16).toString('base64');
  const cdata=turnstileCdata(session.session_id);
  const html=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Verify with Cloudflare | Spectrum Security</title>
<style nonce="${nonce}">:root{color-scheme:dark}body{background:#141316;color:#faf6f1;font-family:system-ui,-apple-system,sans-serif;min-height:100vh;display:grid;place-items:center;margin:0}main{background:#201e22;border:1px solid #48434c;border-radius:16px;padding:32px;width:min(520px,calc(100% - 48px))}h1{font-size:27px;margin-top:0}p{color:#cbc3cf;line-height:1.6}.muted{color:#a89faf;font-size:13px}button{background:#ffb476;color:#291706;border:0;border-radius:10px;padding:12px 24px;font-weight:700;cursor:pointer}button:disabled{opacity:.5;cursor:wait}.cf-turnstile{margin:24px 0}#result{min-height:32px;white-space:pre-wrap}</style>
</head><body><main><h1>🔐 Verify your account</h1><p>Complete Cloudflare Turnstile below. Your Discord identity was authenticated; this challenge is tied to your server membership.</p>
<p id="deadline" role="status"></p><form id="verify-form"><div class="cf-turnstile" data-sitekey="${htmlEscape(config.turnstileSiteKey)}" data-action="${TURNSTILE_ACTION}" data-cdata="${cdata}"></div><button id="submit" type="submit">Complete verification</button></form>
<p id="result" role="status" aria-live="polite"></p><p class="muted">Protected by Cloudflare Turnstile. Return to Discord when finished. If this session expires, use /verify again.</p></main>
<script nonce="${nonce}" src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<script nonce="${nonce}">const deadline=document.getElementById('deadline'),remaining=${Math.max(0,Number(session.expires_ms)-Date.now())};
deadline.textContent='Complete this check within '+Math.ceil(remaining/1000)+' seconds.';
if(remaining>30000)setTimeout(()=>deadline.textContent='30 seconds left. Request a new link in Discord if needed.',remaining-30000);
if(remaining>12000)setTimeout(()=>{if(!document.querySelector('.cf-turnstile iframe'))deadline.textContent='If the check has not loaded, allow Cloudflare and reload this page.'},12000);
setTimeout(()=>deadline.textContent='This link expired. Return to Discord for a new one.',remaining);
document.getElementById('verify-form').addEventListener('submit',async(e)=>{e.preventDefault();const button=document.getElementById('submit');const result=document.getElementById('result');const token=document.querySelector('[name="cf-turnstile-response"]')?.value; if(!token){result.textContent='Complete the Turnstile challenge first.';return;}button.disabled=true;result.textContent='Validating securely...';try{const response=await fetch('/api/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token})});const data=await response.json();result.textContent=data.message||'Unable to verify.';if(data.ok){document.getElementById('verify-form').remove();return;}}catch{result.textContent='Temporary connection problem. Please try again.';}finally{button.disabled=false;try{window.turnstile?.reset();}catch{}}});</script>
</body></html>`;
  reply(res,200,html,'text/html; charset=utf-8',{
    'Content-Security-Policy':`default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; script-src 'nonce-${nonce}' https://challenges.cloudflare.com; style-src 'nonce-${nonce}'; frame-src https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; img-src 'self' data: https://challenges.cloudflare.com; ${config.isHttps?'upgrade-insecure-requests;':''}`
  });
}
async function oauthExchange(code) {
  const tokenResponse=await fetch('https://discord.com/api/v10/oauth2/token',{
    method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
    body:new URLSearchParams({client_id:config.applicationId,client_secret:config.oauthClientSecret,
      grant_type:'authorization_code',code,redirect_uri:`${config.publicBaseUrl}/auth/discord/callback`}),
    signal:AbortSignal.timeout(8000)
  });
  if (!tokenResponse.ok) throw new Error(`Discord OAuth token exchange failed (${tokenResponse.status})`);
  const access=await tokenResponse.json();
  if (typeof access.access_token!=='string' || access.token_type?.toLowerCase()!=='bearer') throw new Error('Invalid OAuth token response');
  const userResponse=await fetch('https://discord.com/api/v10/users/@me',{
    headers:{Authorization:`Bearer ${access.access_token}`},signal:AbortSignal.timeout(8000)
  });
  if (!userResponse.ok) throw new Error(`Discord OAuth identity lookup failed (${userResponse.status})`);
  const user=await userResponse.json();
  if (!/^\d{16,22}$/.test(user.id||'')) throw new Error('Invalid Discord OAuth identity');
  return user.id;
}
async function readJson(req) {
  if (!req.headers['content-type']?.startsWith('application/json')) throw new Error('Invalid content type');
  let size=0,body='';
  for await(const part of req) {
    size+=part.length;
    if(size>MAX_BODY_BYTES) throw new Error('Request too large');
    body+=part.toString('utf8');
  }
  return JSON.parse(body);
}

export async function handleRequest(req,res,client) {
  const path=new URL(req.url,'http://localhost');
  const cookies=parseCookies(req.headers.cookie||'');
  if (req.method==='GET' && path.pathname==='/healthz') {
    return reply(res,client.isReady()?200:503,client.isReady()?'ready':'starting');
  }
  if (req.method==='GET' && (path.pathname==='/' || path.pathname==='/verify') && path.searchParams.has('ticket')) {
    const ticket=path.searchParams.get('ticket');
    if (!await findTicket(ticket)) return page(res,410,'This link has expired','<p>Use the verification button in Discord to request a new link.</p>');
    return redirect(res,`/auth/discord?ticket=${encodeURIComponent(ticket)}`);
  }
  if (req.method==='GET' && path.pathname==='/auth/discord') {
    const ticket=path.searchParams.get('ticket');
    const nonce=randomToken();
    const state=await createOAuthState(ticket,nonce);
    if (!state) return page(res,410,'Verification unavailable','<p>This link has expired or too many pending sign-in attempts. Return to Discord and try again.</p>');
    const authorize=new URL('https://discord.com/oauth2/authorize');
    authorize.searchParams.set('client_id',config.applicationId);
    authorize.searchParams.set('redirect_uri',`${config.publicBaseUrl}/auth/discord/callback`);
    authorize.searchParams.set('response_type','code');
    authorize.searchParams.set('scope','identify');
    authorize.searchParams.set('state',state);
    return redirect(res,authorize.toString(),cookieHeader(oauthCookieName,nonce,300));
  }
  if (req.method==='GET' && path.pathname==='/auth/discord/callback') {
    const state=path.searchParams.get('state');
    const code=path.searchParams.get('code');
    if (!isToken(state)||!code||code.length>1024) return page(res,403,'Sign-in stopped','<p>Return to Discord and restart verification.</p>');
    const session=await consumeOAuthState(state,cookies[oauthCookieName]);
    res.setHeader('Set-Cookie',cookieHeader(oauthCookieName,'',0));
    if (!session) return page(res,403,'Session invalid','<p>Restart verification from Discord. Make sure cookies are enabled.</p>');
    let authenticatedId;
    try { authenticatedId=await oauthExchange(code); }
    catch(error){log('warn','oauth_exchange_failed',{error:error.message});return page(res,503,'Discord sign-in failed','<p>Restart verification from Discord.</p>');}
    if (authenticatedId!==session.user_id) return page(res,403,'Use the account that requested access','<p>Sign in with the same Discord account that clicked Verify. Restart verification from Discord.</p>');
    // Confirm member is still on the server before issuing a browser-bound challenge session.
    try { const guild=await client.guilds.fetch(session.guild_id);await guild.members.fetch({user:authenticatedId,force:true}); }
    catch{return page(res,403,'Not a server member','<p>Join the server before attempting verification.</p>');}
    const browserToken=await authorizeBrowser(session,authenticatedId);
    if(!browserToken) return page(res,410,'Your session ended','<p>Select Verify in Discord to get a new link.</p>');
    return redirect(res,'/verify',[
      cookieHeader(oauthCookieName,'',0),
      cookieHeader(sessionCookieName,browserToken,1200)
    ]);
  }
  if (req.method==='GET' && (path.pathname==='/'||path.pathname==='/verify')) {
    const session=await browserSession(cookies[sessionCookieName]);
    if (!session) return page(res,403,'Verification link required','<p>Open Discord and click the Verify my account button in your server.</p>');
    return verificationPage(res,session);
  }
  if (req.method==='POST' && path.pathname==='/api/verify') {
    if (req.headers.origin!==config.publicBaseUrl) return reply(res,403,JSON.stringify({ok:false,message:'Invalid origin.'}),'application/json; charset=utf-8');
    let body;
    try {body=await readJson(req);} catch {return reply(res,400,JSON.stringify({ok:false,message:'Invalid request.'}),'application/json; charset=utf-8');}
    const token=body?.token;
    if (typeof token!=='string'||token.length<1||token.length>2048) return reply(res,400,JSON.stringify({ok:false,message:'Complete Turnstile first.'}),'application/json; charset=utf-8');
    const claim=await claimVerification(cookies[sessionCookieName]);
    if(claim.kind!=='claimed') return reply(res,claim.kind==='busy'?409:403,
      JSON.stringify({ok:false,message:claim.kind==='busy'?'Verification is already being checked.':'This session expired. Start again in Discord.'}),'application/json; charset=utf-8');
    let validation;
    try {validation=await verifyTurnstile(token,claim);} catch(error) {
      await releaseVerification(claim);
      log('warn','turnstile_network_error',{error:error.message});
      return reply(res,503,JSON.stringify({ok:false,message:'Cloudflare is temporarily unavailable. Retry with a new challenge.'+await reference(claim,'provider')}),'application/json; charset=utf-8');
    }
    const conf=await guildConfig(claim.guildId);
    if(!conf?.enabled){await releaseVerification(claim);return reply(res,403,JSON.stringify({ok:false,message:'Verification has been disabled.'}),'application/json; charset=utf-8');}
    const outcome=await finishVerification(claim,validation.valid,conf.captcha_max_attempts);
    if(outcome.kind!=='accepted') {
      await auditEvent(claim.guildId,claim.userId,'turnstile_rejected',{reason:validation.reason||outcome.kind}).catch(()=>{});
      return reply(res,403,JSON.stringify({ok:false,message:(outcome.kind==='incorrect'?`Verification not accepted. ${outcome.remaining} attempt(s) remain.`:'Challenge expired or locked. Start again in Discord.')+await reference(claim,'challenge')}),'application/json; charset=utf-8');
    }
    try {
      const guild=await client.guilds.fetch(claim.guildId);
      await grantVerifiedRoles(guild,claim.userId,conf,claim.sessionId);
      return reply(res,200,JSON.stringify({ok:true,message:'✅ Verified! Your Discord roles are now updated. You may return to Discord.'}),'application/json; charset=utf-8');
    } catch(error) {
      await markGrantFailure(claim.guildId,claim.userId,claim.sessionId,error.message).catch(()=>{});
      log('error','grant_roles_failed',{guildId:claim.guildId,error:error.message});
      return reply(res,202,JSON.stringify({ok:true,message:'✅ Challenge passed. Discord role assignment is queued for automatic retry.'+await reference(claim,'grant')}),'application/json; charset=utf-8');
    }
  }
  return reply(res,404,'Not found');
}

export async function startWebServer(client) {
  const server=createServer((req,res)=>{
    Promise.resolve(handleRequest(req,res,client)).catch(error=>{
      log('error','web_request_failed',{error:error.message});
      if(!res.headersSent) reply(res,500,'Temporary internal error.');
      else res.end();
    });
  });
  server.requestTimeout=15_000;
  server.headersTimeout=10_000;
  server.maxRequestsPerSocket=100;
  await new Promise((resolve,reject)=>{
    server.once('error',reject);
    // Local HTTP is restricted to loopback; production HTTPS sits behind a reverse proxy.
    server.listen(config.port,config.webHost,resolve);
  });
  log('info','verification_web_listening',{port:config.port,hostname:config.publicHostname,binding:config.webHost});
  return server;
}
