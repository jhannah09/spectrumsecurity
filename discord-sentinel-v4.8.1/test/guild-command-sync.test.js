import test from 'node:test';
import assert from 'node:assert/strict';
import {Routes} from 'discord.js';
import {getCommandPayloads} from '../src/discord/command-registry.js';
import {createGuildCommandSync,normalizeCommandDefinitions} from '../src/discord/guild-command-sync.js';

const app='123456789012345678',guild='223456789012345678',second='323456789012345678',third='423456789012345678';
const clone=value=>structuredClone(value),tick=()=>new Promise(resolve=>setImmediate(resolve));
const definitions=()=>[
  {type:1,name:'verify',description:'Verify membership',options:[]},
  {type:1,name:'security',description:'Security controls',default_member_permissions:'32',options:[
    {type:1,name:'settings',description:'Owner settings',options:[
      {type:4,name:'threshold',description:'Threshold',min_value:0,max_value:100,choices:[{name:'Zero',value:0}]}]}]}
];
function fixture({existing=[],ready=true,...options}={}) {
  const calls=[],logs=[],timers=new Map();let serial=0;
  const state={ready,get:null,put:null};
  const current=new Map([[Routes.applicationGuildCommands(app,guild),clone(existing)]]);
  const client={user:{id:app},application:{id:app},guilds:{cache:new Map([[guild,{}],[second,{}],[third,{}]])},
    isReady:()=>state.ready,token:'private-test-token',rest:{
      get:async(route,request)=>{calls.push({method:'GET',route,request});return state.get?state.get(route,request):clone(current.get(route)||[]);},
      put:async(route,request)=>{calls.push({method:'PUT',route,request:clone({body:request.body})});
        if(state.put)return state.put(route,request);current.set(route,clone(request.body));return clone(request.body);}
    }};
  const sync=createGuildCommandSync(client,{applicationId:app,payloads:definitions,log:(level,event,fields)=>logs.push({level,event,...fields}),
    random:()=>0,setTimeout:(callback,delay)=>{const handle={id:++serial,unref:()=>{}};timers.set(handle,{callback,delay});return handle;},
    clearTimeout:handle=>timers.delete(handle),...options});
  const fire=async()=>{const [handle,job]=timers.entries().next().value||[];assert.ok(job,'Expected retry timer');timers.delete(handle);job.callback();await tick();};
  return {client,state,sync,calls,logs,timers,current,fire};
}

test('registry is shared by manual and runtime registration and contains no simulation commands',()=>{
  const payload=getCommandPayloads();
  assert.deepEqual(payload.map(row=>row.name),['verify','security','defense','automod','recovery','setup','panic','quarantine','unquarantine','whitelist','logs']);
  assert.equal(payload.length,new Set(payload.map(row=>row.name)).size);
  payload[0].name='modified';assert.equal(getCommandPayloads()[0].name,'verify');
  assert.ok(!payload.some(row=>/simulate|drill/.test(row.name)));
});
test('a joined guild is registered using its discovered ID and the authenticated application',async()=>{
  const f=fixture();assert.equal(f.sync.enqueue(guild),true);await f.sync.whenIdle();
  assert.deepEqual(f.calls.map(row=>row.method),['GET','PUT']);
  assert.ok(f.calls.every(row=>row.route===Routes.applicationGuildCommands(app,guild)));
  assert.deepEqual(f.calls[1].request.body,definitions());
  assert.equal(f.sync.stateSizes().pending,0);assert.ok(f.logs.some(row=>row.event==='guild_commands_registered'));
});
test('Discord metadata and omitted default values do not cause an unchanged registration overwrite',async()=>{
  const existing=definitions().map((row,index)=>({...row,id:`id-${index}`,application_id:app,guild_id:guild,version:'version',
    default_permission:true,dm_permission:true,default_member_permissions:row.default_member_permissions??null,
    nsfw:false,name_localizations:null,description_localizations:null}));
  existing[1].options[0].required=false;existing[1].options[0].options[0].autocomplete=false;
  const f=fixture({existing});f.sync.enqueue(guild);await f.sync.whenIdle();
  assert.deepEqual(f.calls.map(row=>row.method),['GET']);
  // The next startup still checks remote drift but does not recreate commands.
  f.sync.enqueue(guild);await f.sync.whenIdle();assert.equal(f.calls.filter(row=>row.method==='PUT').length,0);
});
test('changed descriptions, options and permission defaults are restored from the registry',async()=>{
  for(const mutate of [rows=>{rows[0].description='Old';},rows=>{rows[1].default_member_permissions=null;},
    rows=>{rows[1].options[0].options[0].min_value=5;},rows=>{rows.push({type:1,name:'obsolete',description:'Old command'});}]) {
    const existing=definitions();mutate(existing);const f=fixture({existing});f.sync.enqueue(guild);await f.sync.whenIdle();
    assert.equal(f.calls.filter(row=>row.method==='PUT').length,1);
  }
});
test('canonical comparison retains localizations and values while ignoring command and channel-type ordering',()=>{
  const source=[{type:1,name:'tool',description:'Tool',name_localizations:{fr:'outil',de:'werkzeug'},options:[
    {type:7,name:'channel',description:'Channel',channel_types:[2,0]},
    {type:3,name:'choice',description:'Choice',choices:[{name:'First',name_localizations:{fr:'premier'},value:'a'}]}]}];
  const reordered=clone(source);reordered[0].name_localizations={de:'werkzeug',fr:'outil'};reordered[0].options[0].channel_types=[0,2];
  assert.deepEqual(normalizeCommandDefinitions(source),normalizeCommandDefinitions(reordered));
  reordered[0].options[1].choices[0].value='b';assert.notDeepEqual(normalizeCommandDefinitions(source),normalizeCommandDefinitions(reordered));
});
test('wrong application IDs, numeric IDs and nonmember guilds never reach Discord REST',async()=>{
  for(const change of [f=>{f.client.application.id=second;},f=>{f.client.application=null;},f=>{f.client.user=null;},
    f=>{f.client.guilds.cache.delete(guild);}]) {
    const f=fixture();change(f);assert.equal(f.sync.enqueue(guild),false);assert.deepEqual(f.calls,[]);await f.sync.whenIdle();
  }
  const f=fixture();for(const id of [Number(guild),'00000000000000000','arbitrary',null,''])assert.equal(f.sync.enqueue(id),false);
  assert.deepEqual(f.calls,[]);
});
test('a valid authenticated application ID need not equal its bot user ID',async()=>{
  const f=fixture();f.client.user.id=third;f.sync.enqueue(guild);await f.sync.whenIdle();
  assert.ok(f.calls.some(row=>row.method==='PUT'));
});
test('queued initial guilds wait for ClientReady, then coalesce duplicate delivery',async()=>{
  const f=fixture({ready:false});assert.equal(f.sync.enqueue(guild),true);assert.equal(f.sync.enqueue(guild),true);
  assert.equal(f.calls.length,0);assert.equal(f.sync.stateSizes().pending,1);
  f.state.ready=true;f.sync.enqueue(guild);await f.sync.whenIdle();assert.equal(f.calls.filter(row=>row.method==='PUT').length,1);
});
test('simultaneous duplicate guild events share one in-flight operation and snapshot command payloads',async()=>{
  let release;const payload=definitions();const f=fixture({payloads:()=>payload});
  f.state.get=()=>new Promise(resolve=>{release=resolve;});f.sync.enqueue(guild);f.sync.enqueue(guild);
  payload[0].description='Modified after enqueue';assert.equal(f.calls.length,1);release([]);await f.sync.whenIdle();
  assert.equal(f.calls.filter(row=>row.method==='PUT').length,1);
  assert.equal(f.calls[1].request.body[0].description,'Verify membership');
});
test('guild removal while a GET is pending prevents a later overwrite or retry',async()=>{
  let release;const f=fixture();f.state.get=()=>new Promise(resolve=>{release=resolve;});f.sync.enqueue(guild);
  f.client.guilds.cache.delete(guild);assert.equal(f.sync.remove(guild),true);release([]);await f.sync.whenIdle();
  assert.equal(f.calls.filter(row=>row.method==='PUT').length,0);assert.equal(f.timers.size,0);
  assert.equal(f.sync.stateSizes().pending,0);
});
test('transient failures have bounded exponential retries and release all state at exhaustion',async()=>{
  const f=fixture();f.state.get=async()=>{throw Object.assign(new Error('Service unavailable'),{status:503});};
  f.sync.enqueue(guild);await tick();assert.equal(f.timers.size,1);assert.equal([...f.timers.values()][0].delay,1000);
  await f.fire();assert.equal([...f.timers.values()][0].delay,2000);await f.fire();await f.sync.whenIdle();
  assert.equal(f.calls.length,3);assert.equal(f.timers.size,0);assert.equal(f.sync.stateSizes().pending,0);
  assert.deepEqual(f.logs.filter(row=>row.event==='guild_command_registration_failed').map(row=>row.retry),[true,true,false]);
});
test('transient recovery retries only the failed guild and subsequently registers once',async()=>{
  const f=fixture();let first=true;f.state.get=async()=>{if(first){first=false;throw Object.assign(new Error('Reset'),{code:'ECONNRESET'});}return [];};
  f.sync.enqueue(guild);await tick();await f.fire();await f.sync.whenIdle();
  assert.deepEqual(f.calls.map(row=>row.method),['GET','GET','PUT']);
});
test('permanent REST failures do not retry and logs redact the connected bot token',async()=>{
  for(const status of [401,403,404]) {
    const f=fixture();f.state.get=async()=>{throw Object.assign(new Error('Denied private-test-token'),{status});};
    f.sync.enqueue(guild);await f.sync.whenIdle();assert.equal(f.calls.length,1);assert.equal(f.timers.size,0);
    assert.ok(!JSON.stringify(f.logs).includes('private-test-token'));
  }
});
test('bounded registration queue preserves concurrency and rejects overflow explicitly',async()=>{
  let release;const f=fixture({maxPending:2});f.state.get=()=>new Promise(resolve=>{release=resolve;});
  f.sync.enqueue(guild);assert.equal(f.sync.enqueue(second),true);assert.equal(f.sync.enqueue(third),false);
  assert.deepEqual(f.sync.stateSizes(),{pending:2,queued:1,active:1,retries:0,stopped:false});
  assert.ok(f.logs.some(row=>row.event==='guild_command_registration_capacity'));
  f.sync.remove(second);release([]);await f.sync.whenIdle();assert.ok(f.calls.every(row=>row.route.includes(guild)));
});
test('stop clears retries and queue state and forbids delayed work from being scheduled again',async()=>{
  const f=fixture();f.state.get=async()=>{throw Object.assign(new Error('Unavailable'),{status:503});};
  f.sync.enqueue(guild);await tick();assert.equal(f.timers.size,1);f.sync.stop();f.sync.stop();await f.sync.whenIdle();
  assert.equal(f.timers.size,0);assert.equal(f.sync.enqueue(guild),false);
  assert.deepEqual(f.sync.stateSizes(),{pending:0,queued:0,active:0,retries:0,stopped:true});
  let release;const pending=fixture();pending.state.get=()=>new Promise(resolve=>{release=resolve;});pending.sync.enqueue(guild);
  pending.sync.stop();release([]);await pending.sync.whenIdle();assert.equal(pending.calls.length,1);assert.equal(pending.timers.size,0);
});
test('registration payloads have bounded nesting and invalid configuration fails before REST',async()=>{
  for(const invalid of [{maxPending:0},{maxAttempts:11},{maxConcurrent:11},{applicationId:Number(app)},
    {baseDelayMs:500,maxDelayMs:100},{payloads:null}])assert.throws(()=>fixture(invalid));
  const f=fixture({payloads:()=>[{type:1,name:'bad',description:'Bad',options:Array(26).fill({})}]});
  assert.equal(f.sync.enqueue(guild),false);await f.sync.whenIdle();assert.equal(f.calls.length,0);
});
