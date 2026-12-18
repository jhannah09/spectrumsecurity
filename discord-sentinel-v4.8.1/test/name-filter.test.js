import test from 'node:test';
import assert from 'node:assert/strict';
import {MAX_NAME_PATTERNS,matchName,normalizeNameFilter,normalizePattern,sanitizeName} from '../src/core/name-filter.js';
import {validatePolicy,DEFAULT_POLICY} from '../src/core/defense-policy.js';
import {checkJoinName} from '../src/discord/name-filter-response.js';
import {defenseCommand,handleDefenseCommand,planNameFilterChange} from '../src/discord/defense-commands.js';

const filter=(over={})=>normalizeNameFilter({mode:'alert',strict:[],wildcard:[],...over});

test('sanitizing defeats common evasions while keeping ordinary text readable',()=>{
  const cases=[['ＡＤＭＩＮ','admin'],['a̷d̸m̶i̵n̴','admin'],['ad\u200Bmin','admin'],['ad\u202Emin','admin'],['4dm1n','admin'],
    ['аdmin','admin'],['a.d_m-i n','admin'],['ADMIN','admin'],['$cam','scam'],['\u{1D400}dmin','admin']];
  for(const [input,compact] of cases)assert.equal(sanitizeName(input).compact,compact,JSON.stringify(input));
  // Symbols read as letters for patterns, but as separators when a name is checked too.
  assert.equal(sanitizeName('Free  Nitro!!').spaced,'free nitroii');
  assert.equal(sanitizeName('Free  Nitro!!',{symbols:'separate'}).spaced,'free nitro');
  assert.equal(sanitizeName('$cam').compact,'scam');
  assert.equal(sanitizeName('$cam',{symbols:'separate'}).compact,'cam');
  assert.deepEqual(sanitizeName(''),{spaced:'',compact:''});
  assert.deepEqual(sanitizeName(null),{spaced:'',compact:''});
  assert.equal(sanitizeName('x'.repeat(10_000)).compact.length,256,'input is bounded before processing');
});

test('sanitizing is idempotent so stored patterns can be re-validated safely',()=>{
  for(const input of ['4dm1n','Free N1tro','аdmin','a.d.m.i.n','ＳＣＡＭ'])for(const kind of ['strict','wildcard']) {
    const once=normalizePattern(kind,input);
    assert.equal(normalizePattern(kind,once),once,`${kind}:${input}`);
  }
});

test('pattern limits are enforced after cleaning, not before',()=>{
  assert.throws(()=>normalizePattern('wildcard','ab'),/3 to 32/);
  assert.throws(()=>normalizePattern('wildcard','a.b'),/3 to 32/,'separators do not count toward length');
  assert.equal(normalizePattern('wildcard','a.b.c'),'abc');
  assert.throws(()=>normalizePattern('strict','a'),/at least two letters or digits/);
  assert.throws(()=>normalizePattern('strict','!a'),/at least two letters or digits/,'only real letters and digits count');
  assert.throws(()=>normalizePattern('strict','x'.repeat(33)),/2 to 32/);
  assert.throws(()=>normalizePattern('wildcard','x'.repeat(33)),/3 to 32/);
  assert.throws(()=>normalizePattern('regex','abc'),/strict or wildcard/);
  assert.throws(()=>normalizePattern('strict',5),/text/);
  for(const kind of ['strict','wildcard'])for(const junk of ['!!!','$$$$','|||','@ @ @','...'])
    assert.throws(()=>normalizePattern(kind,junk),/at least two letters or digits/,`${kind}:${junk}`);
  assert.equal(normalizePattern('wildcard','$cam'),'scam','symbols are fine alongside real characters');
});

test('strict patterns match whole words only; wildcard patterns match inside words',()=>{
  const f=filter({strict:['admin','free nitro'],wildcard:['scam']});
  for(const name of ['Admin Support','support.admin','a.d.m.i.n','4dmin','FREE Nitro Giveaway','free_nitro','xX FREE-NITRO Xx',
    'Free Nitro!','FREE NITRO!!!','free|nitro','Free@Nitro','[Admin]','Admin!',
    // Diacritics and zalgo inside a multi-word name must not break the word boundary.
    'Ádmín Support','a̷d̸m̶i̵n̴ support','Support Âdmin','ａｄｍｉｎ team','ad\u200Bmin team'])
    assert.equal(matchName(f,{username:name})?.kind,'strict',name);
  for(const name of ['Administrator','badminton','nitro free','freenitrogiveaway','Sam','scan'])
    assert.equal(matchName(f,{username:name}),null,name);
  for(const name of ['FreeSc4m99','s.c.a.m','xxSCAMxx','$cam','free$cam'])assert.equal(matchName(f,{username:name})?.kind,'wildcard',name);
});

test('every name field is checked and the result never contains the raw name',()=>{
  const f=filter({strict:['admin']});
  const hit=matchName(f,{username:'harmless',globalName:null,displayName:'Server Admin'});
  assert.deepEqual(hit,{kind:'strict',pattern:'admin',field:'displayName'});
  assert.ok(!JSON.stringify(hit).includes('Server'));
  assert.equal(matchName(f,{username:'harmless',globalName:'fine'}),null);
  assert.equal(matchName(f,{}),null);assert.equal(matchName(f,undefined),null);
  assert.equal(matchName({...f,mode:'off'},{username:'admin'}),null);
  assert.equal(matchName(null,{username:'admin'}),null);
  assert.equal(matchName(f,{username:'ａｄｍｉｎ'})?.field,'username');
});

test('very long or hostile names are bounded and cannot stall matching',()=>{
  const f=filter({strict:['admin'],wildcard:['scam']});
  const started=performance.now();
  assert.equal(matchName(f,{username:'a'.repeat(1_000_000)}),null);
  assert.equal(matchName(f,{username:`${'x'.repeat(100)}scam`}),null,'only the first 64 characters are inspected');
  assert.ok(performance.now()-started<250);
});

test('stored filters are validated, canonicalized and bounded',()=>{
  const clean=normalizeNameFilter({mode:'alert',strict:['4dmin','Admin','free  nitro'],wildcard:['SC4M','scam']});
  assert.deepEqual(clean,{mode:'alert',strict:['admin','free nitro'],wildcard:['scam']});
  assert.deepEqual(normalizeNameFilter(clean),clean);
  assert.deepEqual(normalizeNameFilter(undefined),{mode:'off',strict:[],wildcard:[]});
  for(const bad of [[],'x',{mode:'block'},{mode:'off',extra:1},{mode:'off',strict:'admin'},{mode:'off',strict:[5]},
    {mode:'off',wildcard:['ab']},{mode:'off',strict:Array.from({length:MAX_NAME_PATTERNS+1},(_,i)=>`word${String.fromCharCode(97+i%26)}${String.fromCharCode(97+(i/26|0))}`)}])
    assert.throws(()=>normalizeNameFilter(bad),undefined,JSON.stringify(bad)?.slice(0,60));
  const wide=Array.from({length:30},(_,i)=>`alpha${String.fromCharCode(97+i)}`);
  assert.throws(()=>normalizeNameFilter({mode:'off',strict:wide,wildcard:wide.map(item=>`${item}x`)}),/at most 50 patterns in total/);
});

test('the filter is off by default and pre-4.8 stored policies still load',()=>{
  assert.deepEqual(validatePolicy().usernameFilter,{mode:'off',strict:[],wildcard:[]});
  const legacy={...DEFAULT_POLICY};delete legacy.usernameFilter;
  assert.equal(validatePolicy(legacy).usernameFilter.mode,'off');
  assert.deepEqual(validatePolicy({usernameFilter:{mode:'quarantine',strict:['Admin']}}).usernameFilter,{mode:'quarantine',strict:['admin'],wildcard:[]});
  assert.throws(()=>validatePolicy({usernameFilter:{mode:'nope'}}),/usernameFilter\.mode/);
});

test('planNameFilterChange lists, previews, switches mode and edits patterns',()=>{
  const base=filter({mode:'off',strict:['admin'],wildcard:[]});
  assert.match(planNameFilterChange({filter:base,action:'list'}).message,/Username filter:\*\* off[\s\S]*`admin`[\s\S]*1\/50/);
  const hit=planNameFilterChange({filter:base,action:'test',pattern:'Server 4dmin'});
  assert.match(hit.message,/strict pattern `admin`.*filter is off/);assert.equal(hit.filter,null);
  assert.match(planNameFilterChange({filter:{...base,mode:'alert'},action:'test',pattern:'x admin'}).message,/staff would be alerted/);
  assert.match(planNameFilterChange({filter:{...base,mode:'quarantine'},action:'test',pattern:'admin'}).message,/quarantined if quarantine is configured/);
  assert.match(planNameFilterChange({filter:base,action:'test',pattern:'friendly'}).message,/No match/);
  assert.match(planNameFilterChange({filter:base,action:'test'}).message,/name to test/);

  const mode=planNameFilterChange({filter:base,action:'mode',mode:'quarantine'});
  assert.equal(mode.filter.mode,'quarantine');assert.match(mode.message,/quarantine-setup/);
  assert.equal(planNameFilterChange({filter:base,action:'mode',mode:'off'}).filter,null);
  assert.equal(planNameFilterChange({filter:base,action:'mode',mode:'ban'}).filter,null);

  const added=planNameFilterChange({filter:base,action:'add',kind:'wildcard',pattern:'Sc4m'});
  assert.deepEqual(added.filter.wildcard,['scam']);assert.deepEqual(added.filter.strict,['admin']);
  assert.match(added.message,/Wildcards match inside longer words/);assert.deepEqual(added.detail,{action:'add',kind:'wildcard',pattern:'scam'});
  assert.equal(planNameFilterChange({filter:base,action:'add',kind:'strict',pattern:'ADMIN'}).filter,null);
  assert.match(planNameFilterChange({filter:base,action:'add',kind:'wildcard',pattern:'ab'}).message,/cannot be used/);
  assert.match(planNameFilterChange({filter:base,action:'add',pattern:'abc'}).message,/strict or wildcard/);
  const removed=planNameFilterChange({filter:base,action:'remove',kind:'strict',pattern:'4dmin'});
  assert.deepEqual(removed.filter.strict,[]);
  assert.match(planNameFilterChange({filter:base,action:'remove',kind:'strict',pattern:'other'}).message,/not in the filter/);
  const full=filter({mode:'off',strict:Array.from({length:MAX_NAME_PATTERNS},(_,i)=>`word${String.fromCharCode(97+i%26)}${String.fromCharCode(97+(i/26|0))}`)});
  assert.match(planNameFilterChange({filter:full,action:'add',kind:'strict',pattern:'newword'}).message,/full/);
  assert.match(planNameFilterChange({filter:base,action:'frobnicate'}).message,/Unknown/);
});

const IDS={guild:'100000000000000001',member:'200000000000000001',owner:'200000000000000002',bot:'200000000000000003'};
function harness(over={}) {
  const calls={audit:[],alerts:[],quarantine:[],logs:[]};
  const services={auditEvent:async(...args)=>{calls.audit.push(args);},
    sendSecurityAlert:async(...args)=>{calls.alerts.push(args);},
    quarantineMember:async(...args)=>{calls.quarantine.push(args);return over.quarantine?await over.quarantine(...args):{status:'active'};},
    log:(...args)=>calls.logs.push(args),...(over.services??{})};
  const member={id:IDS.member,displayName:'Totally Fine',user:{username:'xX_4dmin_Xx',globalName:null},guild:{id:IDS.guild,ownerId:IDS.owner,client:{user:{id:IDS.bot}}},...over.member};
  const conf={policy:{alertChannelId:'300000000000000001',usernameFilter:filter({mode:'alert',strict:['xx 4dmin xx'.replace('4','a')],...over.filter})}};
  return {calls,services,member,conf};
}

test('alert mode records and alerts without acting, and never repeats the raw name',async()=>{
  const {calls,services,member,conf}=harness({filter:{strict:['xx admin xx']}});
  const result=await checkJoinName(member,conf,{},services);
  assert.deepEqual(result,{hit:{kind:'strict',pattern:'xx admin xx',field:'username'},outcome:'alerted'});
  assert.equal(calls.quarantine.length,0);
  assert.deepEqual(calls.audit[0].slice(0,3),[IDS.guild,IDS.member,'username_filter_match']);
  assert.deepEqual(calls.audit[0][3],{kind:'strict',pattern:'xx admin xx',field:'username',mode:'alert',outcome:'alerted'});
  const [guild,category,text,options]=calls.alerts[0];
  assert.equal(guild.id,IDS.guild);assert.equal(category,'join');assert.equal(options.fallbackChannelId,'300000000000000001');
  assert.match(text,new RegExp(`<@${IDS.member}>`));assert.match(text,/no action was taken/);
  assert.ok(!text.includes('xX_4dmin_Xx')&&!text.includes('Totally'),'raw names must not be echoed');
});

test('quarantine mode quarantines through the existing journaled path and reports failure honestly',async()=>{
  const ok=harness({filter:{mode:'quarantine',strict:['xx admin xx']}});
  ok.conf.policy.usernameFilter={...ok.conf.policy.usernameFilter,mode:'quarantine'};
  assert.equal((await checkJoinName(ok.member,ok.conf,{db:true},ok.services)).outcome,'quarantined');
  assert.deepEqual(ok.calls.quarantine[0].slice(1,2),[IDS.member]);
  assert.deepEqual(ok.calls.quarantine[0][2],{source:'antinuke',db:{db:true}});
  assert.match(ok.calls.alerts[0][2],/was quarantined/);

  for(const quarantine of [async()=>{throw new Error('Quarantine is not fully configured');},async()=>({status:'review'})]) {
    const bad=harness({filter:{strict:['xx admin xx']},quarantine});
    bad.conf.policy.usernameFilter={...bad.conf.policy.usernameFilter,mode:'quarantine'};
    const result=await checkJoinName(bad.member,bad.conf,{},bad.services);
    assert.equal(result.outcome,'quarantine_failed');
    assert.match(bad.calls.alerts[0][2],/did not complete/);
    assert.equal(bad.calls.audit[0][3].outcome,'quarantine_failed');
  }
  const detail=harness({filter:{strict:['xx admin xx']},quarantine:async()=>{throw new Error('Quarantine is not fully configured');}});
  detail.conf.policy.usernameFilter={...detail.conf.policy.usernameFilter,mode:'quarantine'};
  await checkJoinName(detail.member,detail.conf,{},detail.services);
  assert.match(detail.calls.alerts[0][2],/Reason: Quarantine is not fully configured/);
});

test('nothing happens when off, unmatched, or for the owner and Spectrum Security itself',async()=>{
  const off=harness({filter:{strict:['xx admin xx']}});off.conf.policy.usernameFilter={...off.conf.policy.usernameFilter,mode:'off'};
  assert.equal(await checkJoinName(off.member,off.conf,{},off.services),null);
  const clean=harness({member:{user:{username:'friendly'},displayName:'Friendly'},filter:{strict:['xx admin xx']}});
  assert.equal(await checkJoinName(clean.member,clean.conf,{},clean.services),null);
  for(const id of [IDS.owner,IDS.bot]) {
    const special=harness({member:{id},filter:{strict:['xx admin xx']}});
    assert.equal(await checkJoinName(special.member,special.conf,{},special.services),null,id);
    assert.equal(special.calls.alerts.length+special.calls.audit.length,0);
  }
  for(const conf of [null,undefined,{},{policy:{}}])assert.equal(await checkJoinName(off.member,conf,{},off.services),null);
  assert.equal(off.calls.audit.length+off.calls.alerts.length+off.calls.quarantine.length,0);
});

test('a failing alert or database write never throws into join processing',async()=>{
  for(const services of [{sendSecurityAlert:async()=>{throw new Error('discord down');}},{auditEvent:async()=>{throw new Error('db down');}}]) {
    const {calls,member,conf,services:base}=harness({filter:{strict:['xx admin xx']},services});
    assert.equal(await checkJoinName(member,conf,{},base),null);
    assert.equal(calls.logs[0][1],'username_filter_failed');
  }
});

test('namefilter command is registered and its changes cannot be made without being the owner',async()=>{
  const sub=defenseCommand.toJSON().options.find(option=>option.name==='namefilter');
  assert.ok(sub);const byName=Object.fromEntries(sub.options.map(option=>[option.name,option]));
  assert.equal(byName.action.required,true);
  assert.deepEqual(byName.action.choices.map(choice=>choice.value),['list','test','mode','add','remove']);
  assert.deepEqual(byName.mode.choices.map(choice=>choice.value),['off','alert','quarantine']);
  assert.equal(byName.pattern.max_length,64);
  for(const action of ['mode','add','remove']) {
    const replies=[];
    const guild={id:IDS.guild,ownerId:IDS.owner,fetch:async()=>guild};
    const interaction={commandName:'defense',guildId:IDS.guild,guild,user:{id:'900000000000000001'},isChatInputCommand:()=>true,
      memberPermissions:{has:()=>true},options:{getSubcommand:()=>'namefilter',getString:()=>action,getBoolean:()=>true},
      deferReply:async()=>{},editReply:async value=>{replies.push(value);}};
    assert.equal(await handleDefenseCommand(interaction),true);
    assert.match(typeof replies[0]==='string'?replies[0]:replies[0].content,/Only the current server owner|Only the actual server owner/,action);
  }
});
