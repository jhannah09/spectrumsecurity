import test from 'node:test';
import assert from 'node:assert/strict';
import {createAutoLogSetup} from '../src/alerts/auto-log-setup.js';

const bot='123456789012345678',guildId='223456789012345678',second='323456789012345678',third='423456789012345678';
const owner='523456789012345678',replacement='623456789012345678';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function fixture(options={}) {
  const calls=[],logs=[],timers=new Map();let serial=0;
  const state={ready:true,owner,fetch:null,setup:null};
  const client={user:{id:bot,bot:true},application:{id:bot},guilds:{cache:new Map()},
    isReady:()=>state.ready,token:'private-log-test-token'};
  for(const id of [guildId,second,third]) {
    const guild={id,client,get ownerId(){return state.owner;},fetch:async()=>{
      calls.push({operation:'fetch',guildId:id});return state.fetch?state.fetch(id,guild):guild;
    }};
    client.guilds.cache.set(id,guild);
  }
  const setup=createAutoLogSetup(client,{
    autoCreateLogChannels:async(guild,requestedBy)=>{
      calls.push({operation:'setup',guildId:guild.id,requestedBy});
      return state.setup?state.setup(guild,requestedBy):{created:['channel'],reused:[],errors:[]};
    },log:(level,event,fields)=>logs.push({level,event,...fields}),
    setTimeout:(callback,delay)=>{const handle={id:++serial,unref(){}};timers.set(handle,{callback,delay});return handle;},
    clearTimeout:handle=>timers.delete(handle),...options
  });
  async function fire() {
    const [handle,job]=timers.entries().next().value||[];assert.ok(job,'Expected retry timer');
    timers.delete(handle);job.callback();await tick();
  }
  return {state,client,setup,calls,logs,timers,fire};
}
const submitted=f=>f.calls.filter(call=>call.operation==='setup');

test('automatic log setup uses the joined guild and freshly reported owner without a gate configuration',async()=>{
  const f=fixture();assert.equal(f.setup.enqueue(guildId),true);await f.setup.whenIdle();
  assert.deepEqual(submitted(f),[{operation:'setup',guildId,requestedBy:owner}]);
  assert.equal(f.setup.stateSizes().pending,0);
});

test('freshly returned ownership takes precedence over stale cached owner metadata',async()=>{
  const f=fixture();f.state.fetch=async(id,guild)=>({...guild,ownerId:replacement});
  f.setup.enqueue(guildId);await f.setup.whenIdle();
  assert.equal(submitted(f).length,1);assert.equal(submitted(f)[0].requestedBy,replacement);
});

test('duplicate startup/join deliveries coalesce while setup is in flight',async()=>{
  const f=fixture();let release;
  f.state.setup=()=>new Promise(resolve=>{release=resolve;});
  assert.equal(f.setup.enqueue(guildId),true);await tick();
  for(let i=0;i<20;i++)assert.equal(f.setup.enqueue(guildId),true);
  assert.equal(submitted(f).length,1);release({created:[],reused:['existing'],errors:[]});
  await f.setup.whenIdle();assert.equal(submitted(f).length,1);
});

test('queued automatic setup rechecks ownership before invoking resource creation',async()=>{
  const f=fixture();let release;
  f.state.setup=async guild=>guild.id===guildId?new Promise(resolve=>{release=resolve;}):{created:[],reused:[],errors:[]};
  f.setup.enqueue(guildId);f.setup.enqueue(second);await tick();f.state.owner=replacement;
  release({created:[],reused:[],errors:[]});await f.setup.whenIdle();
  assert.equal(submitted(f).find(call=>call.guildId===second).requestedBy,replacement);
});

test('invalid or unjoined guild IDs never invoke log setup',async()=>{
  const f=fixture();
  for(const id of [null,'',123,Number(guildId),'00000000000000000','arbitrary','723456789012345678'])
    assert.equal(f.setup.enqueue(id),false);
  await f.setup.whenIdle();assert.deepEqual(f.calls,[]);
});

test('missing or mismatched fresh guild identity prevents resource creation',async()=>{
  for(const response of [null,{id:second,ownerId:owner},{id:guildId,ownerId:null},{id:guildId,ownerId:Number(owner)},
    {id:guildId,ownerId:Number(owner),client:{user:{id:bot}}}]) {
    const f=fixture();f.state.fetch=async()=>response;f.setup.enqueue(guildId);await f.setup.whenIdle();
    assert.equal(submitted(f).length,0);assert.equal(f.timers.size,0);
  }
});

test('pre-ready enqueues wait and start after a ready enqueue without duplication',async()=>{
  const f=fixture();f.state.ready=false;
  assert.equal(f.setup.enqueue(guildId),true);assert.equal(f.setup.enqueue(guildId),true);assert.equal(f.calls.length,0);
  f.state.ready=true;f.setup.enqueue(guildId);await f.setup.whenIdle();assert.equal(submitted(f).length,1);
});

test('transient read failures retry with a fixed budget and release their slot between attempts',async()=>{
  const f=fixture();f.state.fetch=async(id,guild)=>{
    if(id===guildId)throw Object.assign(new Error('Service unavailable'),{status:503});return guild;
  };
  f.setup.enqueue(guildId);f.setup.enqueue(second);await tick();
  assert.equal(f.timers.size,1);assert.equal(submitted(f).filter(call=>call.guildId===second).length,1);
  await f.fire();assert.equal(f.timers.size,1);await f.fire();await f.setup.whenIdle();
  assert.equal(f.calls.filter(call=>call.operation==='fetch'&&call.guildId===guildId).length,3);
  assert.equal(f.timers.size,0);assert.equal(f.setup.stateSizes().pending,0);
});

test('a transient pre-creation setup failure can recover without duplicate successful setup',async()=>{
  const f=fixture();let first=true;
  f.state.setup=async()=>{if(first){first=false;throw Object.assign(new Error('Connection reset before creation'),{code:'ECONNRESET'});}return {created:['new'],reused:[],errors:[]};};
  f.setup.enqueue(guildId);await tick();assert.equal(f.timers.size,1);
  await f.fire();await f.setup.whenIdle();assert.equal(submitted(f).length,2);assert.equal(f.timers.size,0);
});

test('known permission errors and uncertain creation outcomes require review without automatic retry',async()=>{
  const denied=fixture();denied.state.setup=async()=>{throw Object.assign(new Error('Missing access'),{status:403});};
  denied.setup.enqueue(guildId);await denied.setup.whenIdle();assert.equal(submitted(denied).length,1);assert.equal(denied.timers.size,0);
  const uncertain=fixture();uncertain.state.setup=async()=>({created:[],reused:[],errors:['ban: prior create is running or requires review']});
  uncertain.setup.enqueue(guildId);await uncertain.setup.whenIdle();assert.equal(submitted(uncertain).length,1);assert.equal(uncertain.timers.size,0);
  assert.ok(uncertain.logs.length>0);
});

test('automatic setup queue rejects overflow while preserving its configured concurrency',async()=>{
  const f=fixture({maxPending:2,maxConcurrent:1});let release;
  f.state.setup=()=>new Promise(resolve=>{release=resolve;});f.setup.enqueue(guildId);await tick();
  assert.equal(f.setup.enqueue(second),true);assert.equal(f.setup.enqueue(third),false);
  assert.equal(submitted(f).length,1);assert.equal(f.setup.stateSizes().pending,2);
  f.setup.remove(second);release({created:[],reused:[],errors:[]});await f.setup.whenIdle();assert.equal(submitted(f).length,1);
});

test('guild removal during fresh lookup prevents later creation',async()=>{
  const f=fixture();let release;
  f.state.fetch=async(id,guild)=>new Promise(resolve=>{release=()=>resolve(guild);});
  f.setup.enqueue(guildId);await tick();f.client.guilds.cache.delete(guildId);f.setup.remove(guildId);release();
  await f.setup.whenIdle();assert.equal(submitted(f).length,0);assert.equal(f.timers.size,0);
});

test('stop clears pending work and retry timers, and does not start a new create after an in-flight read',async()=>{
  const f=fixture();f.state.fetch=async()=>{throw Object.assign(new Error('Temporary read failure'),{status:503});};
  f.setup.enqueue(guildId);await tick();assert.equal(f.timers.size,1);f.setup.stop();f.setup.stop();await f.setup.whenIdle();
  assert.equal(f.timers.size,0);assert.equal(f.setup.enqueue(guildId),false);
  const pending=fixture();let release;
  pending.state.fetch=async(id,guild)=>new Promise(resolve=>{release=()=>resolve(guild);});
  pending.setup.enqueue(guildId);await tick();pending.setup.stop();release();await pending.setup.whenIdle();
  assert.equal(submitted(pending).length,0);
});

test('invalid queue bounds fail immediately',()=>{
  for(const options of [{maxPending:0},{maxConcurrent:0},{maxAttempts:0},{baseDelayMs:0},
    {maxPending:100001},{maxConcurrent:11},{maxAttempts:11}])assert.throws(()=>fixture(options));
});

test('queue diagnostics redact the connected bot token even when it is absent from process environment',async()=>{
  const f=fixture();f.state.setup=async()=>{throw Object.assign(new Error(`Denied ${f.client.token}`),{status:403});};
  f.setup.enqueue(guildId);await f.setup.whenIdle();
  assert.doesNotMatch(JSON.stringify(f.logs),/private-log-test-token/);
});

test('automatic setup completion receives the actual result after resources finish',async()=>{
  const completed=[];let f;
  f=fixture({afterSetup:async(guild,result)=>{
    assert.equal(submitted(f).length,1);assert.equal(guild.id,guildId);assert.equal(guild.ownerId,owner);
    completed.push(result);
  }});
  f.setup.enqueue(guildId);await f.setup.whenIdle();
  assert.deepEqual(completed,[{created:['channel'],reused:[],errors:[]}]);
});
