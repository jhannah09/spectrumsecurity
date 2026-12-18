import {fileURLToPath} from 'node:url';
import test from 'node:test';
import assert from 'node:assert/strict';
import {readdirSync,readFileSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {STALE_SNAPSHOT_DAYS,buildSetupChecklist,formatSetupChecklist} from '../src/security/setup-checklist.js';
import {validatePolicy} from '../src/core/defense-policy.js';
import {defenseCommand,planNameFilterChange,planTrustChange} from '../src/discord/defense-commands.js';
import {recoveryCommand} from '../src/discord/recovery-commands.js';
import {automodCommand} from '../src/discord/automod.js';
import {commandDefinitions} from '../src/discord/commands.js';

const NOW=1_800_000_000_000,DAY=86_400_000;
const state=(over={})=>({now:NOW,policy:validatePolicy({alertChannelId:'100000000000000009',...(over.policy??{})}),verificationEnabled:true,gateEnabled:true,
  hardening:{critical:0,high:0,medium:0,info:1},recovery:{enabled:true,snapshots:[{createdAt:NOW-2*DAY}]},
  incidents:{days:7,total:0},suspects:[],...Object.fromEntries(Object.entries(over).filter(([key])=>key!=='policy'))});
const step=(result,id)=>result.steps.find(item=>item.id===id);

test('a fresh observe-mode server is told what to do, in order, with one next action',()=>{
  const result=buildSetupChecklist(state({policy:{alertChannelId:null},recovery:{enabled:true,snapshots:[]},incidents:{days:7,total:0}}));
  assert.deepEqual(result.steps.map(item=>item.id),['permissions','alerts','recovery','observe','trust','namefilter','modules','enforce']);
  assert.equal(step(result,'alerts').status,'todo');assert.equal(step(result,'recovery').status,'todo');
  assert.equal(step(result,'observe').status,'todo');assert.equal(step(result,'enforce').status,'todo');
  assert.equal(result.next.id,'alerts','the first unfinished required step is the next action');
});

test('permission findings block progress; an unavailable check only warns',()=>{
  const blocked=buildSetupChecklist(state({hardening:{critical:1,high:2,medium:0,info:0}}));
  assert.equal(step(blocked,'permissions').status,'todo');assert.match(step(blocked,'permissions').text,/1 critical and 2 high/);
  assert.equal(blocked.next.id,'permissions');
  assert.equal(step(buildSetupChecklist(state({hardening:{critical:0,high:0,medium:5,info:3}})),'permissions').status,'done','medium findings do not block');
  assert.equal(step(buildSetupChecklist(state({hardening:null})),'permissions').status,'warn');
});

test('recovery readiness distinguishes off, empty, fresh and stale snapshots at the documented boundary',()=>{
  const status=recovery=>step(buildSetupChecklist(state({recovery})),'recovery');
  assert.equal(status({enabled:false,snapshots:[]}).status,'warn');
  assert.equal(status(undefined).status,'warn');
  assert.equal(status({enabled:true,snapshots:[]}).status,'todo');
  assert.equal(status({enabled:true,snapshots:[{createdAt:NOW-STALE_SNAPSHOT_DAYS*DAY}]}).status,'done');
  assert.equal(status({enabled:true,snapshots:[{createdAt:NOW-(STALE_SNAPSHOT_DAYS+1)*DAY}]}).status,'warn');
  const newest=status({enabled:true,snapshots:[{createdAt:NOW-90*DAY},{createdAt:NOW-1*DAY},{createdAt:NOW-40*DAY}]});
  assert.equal(newest.status,'done');assert.match(newest.text,/newest 1 day/);
});

test('observe mode asks for review of what it recorded; enforce mode is done',()=>{
  const some=buildSetupChecklist(state({incidents:{days:7,total:3}}));
  assert.match(step(some,'observe').text,/3 incident\(s\).*\/defense incidents/);
  assert.match(step(buildSetupChecklist(state()),'observe').text,/no incidents/);
  const enforced=buildSetupChecklist(state({policy:{mode:'enforce'}}));
  assert.equal(step(enforced,'observe').status,'done');assert.equal(step(enforced,'enforce').status,'done');
});

test('trust suggestions come from observed incidents, exclude already trusted accounts, and are advice only',()=>{
  const suspects=[{id:'200000000000000001',count:4,bot:true},{id:'200000000000000002',count:2,bot:false},{id:'200000000000000003',count:2,bot:null}];
  const result=buildSetupChecklist(state({suspects,policy:{trustedActorIds:['200000000000000002']}}));
  const trust=step(result,'trust');
  assert.equal(trust.status,'warn');assert.notEqual(result.next?.id,'trust','advice never becomes the required next step');
  assert.match(trust.text,/<@200000000000000001> \(4, bot\)/);assert.match(trust.text,/<@200000000000000003> \(2\)/);
  assert.doesNotMatch(trust.text,/<@200000000000000002>/);
  assert.match(trust.text,/investigate/);
  const many=buildSetupChecklist(state({suspects:Array.from({length:9},(_,i)=>({id:`30000000000000000${i}`,count:2,bot:null}))}));
  assert.equal((step(many,'trust').text.match(/<@/g)??[]).length,5);
  assert.equal(step(buildSetupChecklist(state({suspects:[{id:'200000000000000001',count:3,bot:true}],policy:{trustedActorIds:['200000000000000001']}})),'trust').status,'done');
});

test('modules that need the join gate are explained for each deployment mode',()=>{
  assert.equal(step(buildSetupChecklist(state({verificationEnabled:false,gateEnabled:false})),'modules').status,'info');
  assert.match(step(buildSetupChecklist(state({verificationEnabled:false})),'modules').text,/inactive/);
  assert.equal(step(buildSetupChecklist(state({gateEnabled:false})),'modules').status,'warn');
  assert.equal(step(buildSetupChecklist(state()),'modules').status,'done');
});

test('username filter status reflects the stored filter',()=>{
  assert.match(step(buildSetupChecklist(state()),'namefilter').text,/off \(optional\)/);
  const on=step(buildSetupChecklist(state({policy:{usernameFilter:{mode:'alert',strict:['admin'],wildcard:['scam']}}})),'namefilter');
  assert.match(on.text,/alert with 2 pattern/);
});

test('when nothing blocks, the checklist says so; the formatted message always fits Discord',()=>{
  const done=buildSetupChecklist(state({policy:{mode:'enforce'}}));
  assert.equal(done.next,null);
  const text=formatSetupChecklist(done);
  assert.match(text,/nothing is blocking/);assert.match(text,/\*\*Spectrum Security setup checklist\*\* — \d+ of 8 done/);assert.match(text,/✅/);
  const worst=formatSetupChecklist(buildSetupChecklist(state({hardening:{critical:9,high:9,medium:0,info:0},recovery:{enabled:true,snapshots:[]},
    policy:{alertChannelId:null},incidents:{days:7,total:99999},suspects:Array.from({length:9},(_,i)=>({id:`20000000000000000${i}`,count:99,bot:true}))})));
  assert.ok(worst.length<=1900);assert.match(worst,/\*\*Next:\*\*/);
});

// ---- guard: never tell an operator to run a command that does not exist ----
const registered=new Map();
for(const command of [defenseCommand,recoveryCommand,automodCommand,...commandDefinitions]) {
  const json=command.toJSON();
  registered.set(json.name,new Set((json.options??[]).filter(option=>option.type===1||option.type===2).map(option=>option.name)));
}
const mentioned=text=>[...String(text).matchAll(/\/(defense|recovery|security|automod) ([a-z][a-z-]*)/g)].map(match=>[match[1],match[2]]);
const assertExists=(text,label)=>{
  for(const [command,sub] of mentioned(text))
    assert.ok(registered.get(command)?.has(sub),`${label} mentions /${command} ${sub}, which is not a registered subcommand`);
};

test('every command the checklist and planners mention is a real registered subcommand',()=>{
  const texts=[];
  for(const hardening of [null,{critical:1,high:0,medium:0,info:0},{critical:0,high:0,medium:0,info:0}])
    for(const recovery of [undefined,{enabled:true,snapshots:[]},{enabled:true,snapshots:[{createdAt:NOW-60*DAY}]},{enabled:true,snapshots:[{createdAt:NOW}]}])
      for(const [verificationEnabled,gateEnabled] of [[false,false],[true,false],[true,true]])
        for(const mode of ['observe','enforce'])
          for(const total of [0,3]) {
            const result=buildSetupChecklist(state({hardening,recovery,verificationEnabled,gateEnabled,incidents:{days:7,total},
              suspects:[{id:'200000000000000001',count:2,bot:true}],policy:{mode,alertChannelId:mode==='observe'?null:'100000000000000009'}}));
            texts.push(...result.steps.map(item=>item.text),formatSetupChecklist(result));
          }
  const policy=validatePolicy({usernameFilter:{mode:'alert',strict:['admin'],wildcard:['scam']}});
  for(const action of ['list','test','mode','add','remove','x'])for(const kind of ['strict','wildcard'])
    texts.push(planNameFilterChange({filter:policy.usernameFilter,action,mode:'quarantine',kind,pattern:'free nitro'}).message);
  for(const action of ['list','add','remove','x'])
    texts.push(planTrustChange({policy,action,userId:'200000000000000001',botId:'200000000000000002',ownerId:'200000000000000003'}).message);
  assert.ok(texts.some(text=>mentioned(text).length),'the scan must actually find command mentions');
  for(const text of texts)assertExists(text,'message');
});

function sourceFiles(dir) {
  return readdirSync(dir).flatMap(name=>{const path=join(dir,name);return statSync(path).isDirectory()?sourceFiles(path):path.endsWith('.js')?[path]:[];});
}
test('no source file anywhere names a slash command that does not exist',()=>{
  let found=0;
  for(const file of sourceFiles(fileURLToPath(new URL('../src',import.meta.url)))) {
    const text=readFileSync(file,'utf8');
    for(const [command,sub] of mentioned(text)) {
      found++;
      assert.ok(registered.get(command)?.has(sub),`${file} mentions /${command} ${sub}, which is not a registered subcommand`);
    }
  }
  assert.ok(found>20,`expected to scan many command mentions, found ${found}`);
});
