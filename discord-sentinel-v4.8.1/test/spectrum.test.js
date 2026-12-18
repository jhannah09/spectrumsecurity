import test from 'node:test';
import assert from 'node:assert/strict';
import {getCommandPayloads} from '../src/discord/command-registry.js';
import {eligibleAction} from '../src/recovery/automatic.js';
import {createHeatMonitor} from '../src/security/heat.js';
import {countAudit} from '../src/security/window.js';
import {normalizeAuditEntry} from '../src/discord/defense-adapter.js';
import {AuditLogEvent as A} from 'discord.js';
test('aliases retain confirmation and separate release from isolation',()=>{
 const commands=getCommandPayloads();
 for(const name of ['quarantine','unquarantine','panic','whitelist']){
  const cmd=commands.find(c=>c.name===name);
  assert.ok(cmd.options.some(o=>o.name==='confirm'));
  assert.equal(cmd.dm_permission,false);
 }
 assert.equal(new Set(commands.map(c=>c.name)).size,commands.length);
});
test('rollback requires one eligible confirmed missing object',()=>{
 const e={targetId:'42',kind:'channel_delete'};
 const a={oldId:'42',kind:'channel_create',status:'planned',deps:[],before:null,after:{permissionOverwrites:[]}};
 assert.ok(eligibleAction([a],e));
 for(const patch of [{dangerous:true},{oldId:'99'},{deps:['x']},{status:'blocked'},{after:{permissionOverwrites:[{type:0,allow:'1'}]}}])
  assert.equal(eligibleAction([{...a,...patch}],e),false);
 assert.equal(eligibleAction([a,a],e),false);
});
test('actor and server counters are colocated, isolated and keyed by audit ID',async()=>{
 let opts;
 const client={isReady:true,eval:async(_,o)=>{opts=o;return [1,2]}};
 const event={guildId:'42',actorId:'17',occurredAt:999,id:'audit:3'};
 assert.deepEqual(await countAudit(event,client,1000),{actor:1,guild:2});
 assert.deepEqual(opts.keys,['spectrum:{42}:17','spectrum:{42}:all']);
 assert.equal(opts.arguments[2],event.id);
 assert.equal(await countAudit(event,client,100000),null);
});
test('weighted heat separates webhooks, guilds and humans and suppresses replay',async()=>{
 const alerts=[],monitor=createHeatMonitor({content:true,config:async()=>({enabled:1,spam_enabled:1,spam_threshold:5}),now:()=>10,alert:async(...a)=>alerts.push(a)});
 const m={id:'a',guild:{id:'1'},author:{id:'2'},content:'https://example.org',channelId:'3'};
 assert.equal((await monitor.observe(m)).weight,3);
 assert.equal(await monitor.observe(m),undefined);
 assert.equal((await monitor.observe({...m,id:'b',webhookId:'2'})).heat,3);
 assert.equal((await monitor.observe({...m,id:'c',guild:{id:'2'}})).heat,3);
 assert.equal((await monitor.observe({...m,id:'d'})).heat,8);
 assert.equal(alerts.length,1);
 assert.ok(!JSON.stringify(alerts).includes('example.org'));
});
test('new audit types preserve executor and target',()=>{
 const id='123456789012345678',executorId='223456789012345678';
 for(const action of [A.ChannelUpdate,A.WebhookUpdate,A.IntegrationCreate,A.RoleUpdate]){
  const e=normalizeAuditEntry({id,action,executorId,targetId:id,createdTimestamp:10000,changes:[{key:'name',new:'new'}]},{id},'444444444444444444',10001);
  assert.equal(e.actorId,executorId);
  assert.equal(e.targetId,id);
 }
});
