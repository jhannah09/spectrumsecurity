import test from 'node:test';
import assert from 'node:assert/strict';
import {PermissionFlagsBits as P} from 'discord.js';
import {createSpamCleanup} from '../src/security/spam-cleanup.js';

const gid='123456789012345678',bot='223456789012345678',owner='323456789012345678';
const actor='423456789012345678',channelId='523456789012345678',other='623456789012345678';
const at=1_800_000_000_000;
const snowflake=(time,sequence)=>(((BigInt(time)-1420070400000n)<<22n)+BigInt(sequence)).toString();
const clone=value=>structuredClone(value);
const split=raw=>raw.split(',').map(part=>part.trim());

function fixture({count=5,threshold=5,maxActive=2,maxQueued=100}={}) {
  const calls=[],jobs=new Map(),events=[];
  const state={now:at,permission:true,memberMissing:false,memberError:null,fetchErrors:new Map(),
    messages:new Map(),deleteError:null,bulkError:null,dbFailure:null,lockDepth:0,memberHook:null,fetchHook:null,deleteHook:null};
  const cfg={guild_id:gid,enabled:1,spam_enabled:1,spam_delete_messages:1,spam_action:'ban',spam_threshold:threshold,
    spam_window_seconds:8,spam_score_threshold:60,spam_score_window_seconds:60};
  const evidence={actorId:actor,membershipMs:at-86400_000,accountType:'bot',triggeredAt:at,
    policy:{threshold,windowSeconds:8,scoreThreshold:60,scoreWindowSeconds:60},bursts:[],messages:[]};
  for(let index=0;index<count;index++) {
    const id=snowflake(at-100+index%100,index+1);
    evidence.messages.push({messageId:id,channelId});
  }
  for(let index=0;index<count;index+=threshold)evidence.bursts.push({messageIds:evidence.messages.slice(index,index+threshold).map(row=>row.messageId)});
  const me={id:bot,guild:{id:gid},permissions:{has:()=>state.permission}};
  const member={id:actor,guild:{id:gid,ownerId:owner},joinedTimestamp:evidence.membershipMs,user:{id:actor,bot:true},
    permissions:{has:()=>false}};
  const assertRunning=()=>{
    assert.equal(state.lockDepth,0,'cleanup Discord calls must stay outside the shared defense lock');
    assert.ok([...jobs.values()].some(row=>row.status==='running'),'durable running intent must precede deletion');
  };
  const channel={id:channelId,guildId:gid,guild:{id:gid},isTextBased:()=>true,isDMBased:()=>false,
    permissionsFor:value=>{assert.equal(value,me);return {has:permissions=>{
      assert.ok(Array.isArray(permissions)||[P.ViewChannel,P.ReadMessageHistory,P.ManageMessages].includes(permissions));
      return state.permission;
    }};},messages:{
      fetch:async options=>{
        assert.equal(state.lockDepth,0);assert.deepEqual(options,{message:options.message,force:true,cache:false});
        calls.push({fetch:options.message});if(state.fetchHook)await state.fetchHook(options.message);
        if(state.fetchErrors.has(options.message))throw state.fetchErrors.get(options.message);
        const found=state.messages.get(options.message);if(!found)throw Object.assign(new Error('Unknown Message'),{code:10008});return found;
      },
      delete:async id=>{assertRunning();calls.push({delete:id});if(state.deleteHook)await state.deleteHook(id);if(state.deleteError)throw state.deleteError;state.messages.delete(id);}
    },bulkDelete:async(ids,...options)=>{
      assertRunning();assert.ok(Array.isArray(ids));assert.ok(ids.length>=2&&ids.length<=100);
      assert.ok(options.length===0||options[0]===false||options[0]===true);calls.push({bulk:[...ids]});
      if(state.deleteHook)await state.deleteHook(ids);if(state.bulkError)throw state.bulkError;
      const removed=new Map();for(const id of ids){removed.set(id,state.messages.get(id));state.messages.delete(id);}return removed;
    }};
  const guild={id:gid,ownerId:owner,client:{user:{id:bot}},fetch:async()=>{calls.push('guild');assert.equal(state.lockDepth,0);return guild;},
    roles:{fetch:async()=>{}},
    members:{fetchMe:async options=>{assert.equal(state.lockDepth,0);assert.equal(options.force,true);return me;},
      fetch:async options=>{assert.equal(state.lockDepth,0);assert.equal(options.user,actor);assert.equal(options.force,true);
        if(state.memberHook)await state.memberHook();if(state.memberError)throw state.memberError;
        if(state.memberMissing)throw Object.assign(new Error('Unknown Member'),{code:10007});return member;}},
    channels:{fetch:async(id,options)=>{assert.equal(state.lockDepth,0);assert.equal(id,channelId);assert.deepEqual(options,{force:true});return channel;}}};
  for(const {messageId:id} of evidence.messages) {
    const message={id,guildId:gid,guild:{id:gid},channelId,channel,author:{id:actor,bot:true},
      createdTimestamp:Number((BigInt(id)>>22n)+1420070400000n),system:false,webhookId:null};
    Object.defineProperty(message,'content',{get(){throw new Error('Cleanup must not read message content');}});
    state.messages.set(id,message);
  }
  const db={beginTransaction:async()=>calls.push('begin'),commit:async()=>calls.push('commit'),rollback:async()=>calls.push('rollback'),
    execute:async(sql,args=[])=>{
      const normal=sql.replace(/\s+/g,' ').trim();calls.push({sql:normal,args});
      if(state.dbFailure&&state.dbFailure(normal,args))throw new Error('Database unavailable');
      if(/^SELECT .* FROM guild_security\b/.test(normal))return [[clone(cfg)]];
      if(/^SELECT .* FROM spam_cleanup_jobs\b/.test(normal)) {
        let rows=[...jobs.values()];
        const knownId=args.find(value=>jobs.has(value));if(knownId)rows=rows.filter(row=>row.id===knownId);
        if(/fingerprint=\?/.test(normal))rows=rows.filter(row=>args.includes(row.fingerprint));
        if(/guild_id=\?/.test(normal))rows=rows.filter(row=>args.includes(row.guild_id));
        if(/status='planned'/.test(normal))rows=rows.filter(row=>row.status==='planned');
        if(/ORDER BY updated_ms LIMIT 10/.test(normal))rows.sort((a,b)=>Number(a.updated_ms)-Number(b.updated_ms)),rows=rows.slice(0,10);
        return [clone(rows)];
      }
      if(/^INSERT(?: IGNORE)? INTO spam_cleanup_jobs\b/.test(normal)) {
        const match=/spam_cleanup_jobs \(([^)]+)\) VALUES \(([^)]+)\)/.exec(normal);assert.ok(match,normal);
        const cols=split(match[1]),values=split(match[2]);let pos=0;const row={};
        for(let i=0;i<cols.length;i++)row[cols[i]]=values[i]==='?'?args[pos++]:/^'.*'$/.test(values[i])?values[i].slice(1,-1):null;
        assert.equal(pos,args.length);row.status??='planned';
        if([...jobs.values()].some(old=>old.guild_id===row.guild_id&&old.fingerprint===row.fingerprint))return [{affectedRows:0}];
        jobs.set(row.id,row);return [{affectedRows:1}];
      }
      if(/^UPDATE spam_cleanup_jobs SET /.test(normal)) {
        const [setPart,where]=normal.slice('UPDATE spam_cleanup_jobs SET '.length).split(' WHERE '),patch={};let pos=0;
        for(const assignment of split(setPart)) {
          const [key,value]=assignment.split('=');
          patch[key.trim()]=value.trim()==='?'?args[pos++]:/^'.*'$/.test(value.trim())?value.trim().slice(1,-1):null;
        }
        let rows=[...jobs.values()];const rest=args.slice(pos),id=rest.find(value=>jobs.has(value));if(id)rows=rows.filter(row=>row.id===id);
        if(/guild_id=\?/.test(where))rows=rows.filter(row=>rest.includes(row.guild_id));
        const literal=/status='([^']+)'/.exec(where);if(literal)rows=rows.filter(row=>row.status===literal[1]);
        if(/status=\?/.test(where))rows=rows.filter(row=>rest.includes(row.status));
        for(const row of rows)Object.assign(row,patch);return [{affectedRows:rows.length}];
      }
      if(/^INSERT INTO security_events\b/.test(normal)){events.push({guild:args[0],actor:args[1],type:args[2],details:args[3]});return [{affectedRows:1}];}
      throw new Error(`Unexpected fixture SQL ${normal}`);
    }};
  const services={getPool:()=>db,withGuildLock:async(id,callback)=>{
    assert.equal(id,gid);state.lockDepth++;try{return await callback(db);}finally{state.lockDepth--;}
  },now:()=>state.now,log:()=>{},sendSecurityAlert:async()=>({queued:true}),maxActive,maxQueued};
  const monitor=createSpamCleanup(services);
  const run=async()=>{const queued=await monitor.enqueueSpamCleanup(guild,evidence);await monitor.whenIdle();return queued;};
  return {calls,jobs,events,state,cfg,evidence,me,member,guild,channel,db,services,monitor,run};
}
const writes=f=>f.calls.filter(row=>row&&typeof row==='object'&&(row.bulk||row.delete));
const result=f=>{const value=[...f.jobs.values()].at(-1)?.result;const parsed=typeof value==='string'?JSON.parse(value):value;return parsed?.summary??parsed;};

// These fixtures intentionally omit Message Content and use only bound IDs.
test('scored cleanup commits intent and deletes only the exact verified cohort outside the defense lock',async()=>{
  const f=fixture();const expected=f.evidence.messages.map(row=>row.messageId),queued=await f.run();
  assert.equal(queued.status,'queued');assert.equal(f.jobs.size,1);assert.equal(writes(f).length,1);
  assert.deepEqual(writes(f)[0].bulk,expected);assert.equal([...f.jobs.values()][0].status,'applied');
  assert.equal(result(f).deleted,expected.length);assert.equal(f.state.messages.size,0);
});

test('more than one hundred verified IDs are split into Discord-compatible batches',async()=>{
  const f=fixture({count:105,threshold:35});await f.run();
  assert.deepEqual(writes(f).map(row=>row.bulk?.length??1),[100,5]);assert.equal(result(f).deleted,105);
});

test('a single remaining verified message uses a single delete rather than invalid bulk deletion',async()=>{
  const f=fixture();for(const row of f.evidence.messages.slice(1))f.state.messages.delete(row.messageId);
  await f.run();assert.deepEqual(writes(f).map(row=>row.delete),[f.evidence.messages[0].messageId]);
  assert.equal(result(f).deleted,1);assert.equal(result(f).already_absent,4);
});

test('disabled monitoring, cleanup opt-out and changed score policy cannot submit deletions',async()=>{
  for(const change of [f=>{f.cfg.enabled=0;},f=>{f.cfg.spam_enabled=0;},f=>{f.cfg.spam_delete_messages=0;},
    f=>{delete f.cfg.spam_delete_messages;},f=>{f.cfg.spam_score_threshold=100;},f=>{f.cfg.spam_window_seconds=3;}]) {
    const f=fixture();change(f);await f.run();assert.equal(writes(f).length,0);
  }
});

test('forged, duplicate, unrelated and below-threshold score mappings are rejected before deletion',async()=>{
  for(const change of [
    f=>{f.evidence.messages[1].messageId=f.evidence.messages[0].messageId;},
    f=>{f.evidence.messages[0].messageId=snowflake(at,999);},
    f=>{f.evidence.messages[0].channelId='bad';},f=>{f.evidence.messages.pop();},
    f=>{f.evidence.policy.scoreThreshold=100;f.cfg.spam_score_threshold=100;},
    f=>{f.evidence.bursts[0].messageIds[0]=snowflake(at+1,999);},f=>{f.state.now+=180001;}
  ]) {const f=fixture();change(f);await f.run();assert.equal(writes(f).length,0);}
});

test('fresh owner and Spectrum Security exclusions prevent deleting their messages',async()=>{
  for(const change of [f=>{f.guild.ownerId=actor;},f=>{f.guild.client.user.id=actor;}]) {
    const f=fixture();change(f);await f.run();assert.equal(writes(f).length,0);
  }
});

test('a changed current membership and human staff exemption stop cleanup',async()=>{
  const f=fixture();f.member.joinedTimestamp++;await f.run();assert.equal(writes(f).length,0);
  const g=fixture();g.evidence.accountType='user';g.member.user.bot=false;g.member.permissions.has=()=>true;
  for(const message of g.state.messages.values())message.author.bot=false;
  await g.run();assert.equal(writes(g).length,0);
});

test('a missing member after a ban does not prevent deleting their exactly matched spam messages',async()=>{
  const f=fixture();f.state.memberMissing=true;await f.run();assert.equal(result(f).deleted,5);
});

test('missing channel permissions prevent all delete requests',async()=>{
  const f=fixture();f.state.permission=false;await f.run();assert.equal(writes(f).length,0);
});

test('fetched messages from another author, guild, channel, bot type or webhook are never deleted',async()=>{
  for(const change of [message=>{message.author.id=other;},message=>{message.guildId=other;message.guild.id=other;},
    message=>{message.channelId=other;},message=>{message.author.bot=false;},message=>{message.webhookId=other;},
    message=>{message.system=true;},message=>{message.createdTimestamp--;}]) {
    const f=fixture();for(const message of f.state.messages.values())change(message);
    await f.run();assert.equal(writes(f).length,0);
  }
});

test('a permission or lookup error is accounted for without becoming an unhandled rejection',async()=>{
  const f=fixture();for(const row of f.evidence.messages)f.state.fetchErrors.set(row.messageId,new Error('Discord unavailable'));
  await f.run();assert.equal(writes(f).length,0);assert.ok(result(f).failed+result(f).unknown+result(f).skipped>=5);
});

test('ambiguous delete outcomes require review and cannot be repeated by the same evidence after restart',async()=>{
  const f=fixture();f.state.bulkError=new Error('Discord response unknown');await f.run();
  const first=[...f.jobs.values()][0];assert.equal(first.status,'review');assert.equal(writes(f).length,1);
  const otherMonitor=createSpamCleanup(f.services);const outcome=await otherMonitor.enqueueSpamCleanup(f.guild,f.evidence);await otherMonitor.whenIdle();
  assert.equal(outcome.duplicate,true);assert.equal(writes(f).length,1);assert.ok(result(f).unknown>=5);
});

test('duplicate confirmed cleanup never resubmits immutable message IDs',async()=>{
  const f=fixture();await f.run();const first=[...f.jobs.values()][0];await f.run();
  assert.equal(f.jobs.size,1);assert.equal([...f.jobs.values()][0].id,first.id);assert.equal(writes(f).length,1);
});

test('a failed durable plan or running transition prevents mutation',async()=>{
  for(const stage of ['plan','running']) {
    const f=fixture();f.state.dbFailure=(sql,args)=>stage==='plan'?/^INSERT(?: IGNORE)? INTO spam_cleanup_jobs/.test(sql):
      sql.startsWith('UPDATE spam_cleanup_jobs')&&(/running/.test(sql)||args.includes('running'));
    await f.run();assert.equal(writes(f).length,0);
  }
});

test('fresh policy revocation during lookup prevents the next delete batch',async()=>{
  const f=fixture();let reads=0;f.state.fetchHook=async()=>{if(++reads===5)f.cfg.spam_delete_messages=0;};
  await f.run();assert.equal(writes(f).length,0);
});

test('stop cancels pending work before a paused lookup can submit deletion',async()=>{
  const f=fixture();let release,entered;const gate=new Promise(resolve=>{release=resolve;}),started=new Promise(resolve=>{entered=resolve;});
  f.state.fetchHook=async()=>{entered();await gate;};
  await f.monitor.enqueueSpamCleanup(f.guild,f.evidence);await started;f.monitor.stop();release();await f.monitor.whenIdle();
  assert.equal(writes(f).length,0);
});


function additionalEvidence(f,offset) {
  const copy=clone(f.evidence),ids=copy.messages.map((row,index)=>snowflake(at-100+index,index+offset));
  copy.messages=ids.map(messageId=>({messageId,channelId}));copy.bursts=[{messageIds:ids}];
  for(const id of ids)f.state.messages.set(id,{id,guildId:gid,guild:{id:gid},channelId,channel:f.channel,
    author:{id:actor,bot:true},createdTimestamp:Number((BigInt(id)>>22n)+1420070400000n),system:false,webhookId:null});
  return copy;
}

test('cleanup queue capacity stays bounded while one guild lookup is paused',async()=>{
  const f=fixture({maxActive:1,maxQueued:1});let release,entered;
  const gate=new Promise(resolve=>{release=resolve;}),started=new Promise(resolve=>{entered=resolve;});
  f.state.fetchHook=async()=>{entered();await gate;};
  await f.monitor.enqueueSpamCleanup(f.guild,f.evidence);await started;
  const second=await f.monitor.enqueueSpamCleanup(f.guild,additionalEvidence(f,1000));assert.equal(second.status,'queued');
  const third=await f.monitor.enqueueSpamCleanup(f.guild,additionalEvidence(f,2000));assert.notEqual(third.status,'queued');
  const sizes=f.monitor.stateSizes();assert.ok((sizes.queued??sizes.pending??0)<=1);
  f.monitor.stop();release();await f.monitor.whenIdle();assert.equal(writes(f).length,0);
});

test('a planned queued cleanup can resume after shutdown while a running job is never replayed',async()=>{
  const f=fixture({maxActive:1,maxQueued:1});let release,entered;
  const gate=new Promise(resolve=>{release=resolve;}),started=new Promise(resolve=>{entered=resolve;});
  f.state.fetchHook=async()=>{entered();await gate;};
  await f.monitor.enqueueSpamCleanup(f.guild,f.evidence);await started;
  const secondEvidence=additionalEvidence(f,1000),second=await f.monitor.enqueueSpamCleanup(f.guild,secondEvidence);
  f.monitor.stop();release();await f.monitor.whenIdle();f.state.fetchHook=null;
  assert.equal(f.jobs.get(second.jobId).status,'planned');
  const next=createSpamCleanup(f.services);
  await next.reconcileSpamCleanup({guilds:{fetch:async id=>{assert.equal(id,gid);return f.guild;}}});await next.whenIdle();
  assert.equal(f.jobs.get(second.jobId).status,'applied');
  assert.equal(writes(f).length,1);assert.deepEqual(new Set(writes(f)[0].bulk),new Set(secondEvidence.messages.map(row=>row.messageId)));
});

test('cross-channel cleanup checks each channel independently and preserves a forbidden channel',async()=>{
  const f=fixture();
  const second={...f.channel,id:other};
  const secondIds=new Set(f.evidence.messages.slice(3).map(row=>row.messageId));
  for(const row of f.evidence.messages)if(secondIds.has(row.messageId)) {
    row.channelId=other;const message=f.state.messages.get(row.messageId);message.channelId=other;message.channel=second;
  }
  f.channel.permissionsFor=()=>({has:()=>false});
  f.guild.channels.fetch=async(id,options)=>{assert.deepEqual(options,{force:true});assert.ok([channelId,other].includes(id));return id===channelId?f.channel:second;};
  await f.run();assert.equal(writes(f).length,1);assert.deepEqual(new Set(writes(f)[0].bulk),secondIds);
  assert.equal(result(f).deleted,2);assert.equal(result(f).skipped,3);
  assert.equal([...f.jobs.values()][0].status,'partial');
});


test('the final channel fetch cannot hide a concurrent cleanup-policy revocation',async()=>{
  const f=fixture();let fetches=0;const original=f.guild.channels.fetch;
  f.guild.channels.fetch=async(...args)=>{const channel=await original(...args);if(++fetches===2)f.cfg.spam_delete_messages=0;return channel;};
  await f.run();assert.equal(writes(f).length,0);assert.equal(result(f).skipped,5);
});

test('same-guild serialization respects a zero waiting-queue limit even with a spare global slot',async()=>{
  const f=fixture({maxActive:2,maxQueued:0});let release,entered;
  const gate=new Promise(resolve=>{release=resolve;}),started=new Promise(resolve=>{entered=resolve;});
  f.state.fetchHook=async()=>{entered();await gate;};
  await f.monitor.enqueueSpamCleanup(f.guild,f.evidence);await started;
  const second=await f.monitor.enqueueSpamCleanup(f.guild,additionalEvidence(f,1000));assert.equal(second.status,'capacity');
  assert.equal(f.monitor.stateSizes().queued,0);f.monitor.stop();release();await f.monitor.whenIdle();
});

test('expired planned rows are retired so an old ten-row head cannot starve fresh reconciliation work',async()=>{
  const f=fixture(),originalMessages=new Map(f.state.messages);await f.run();
  const template=clone([...f.jobs.values()][0]);f.jobs.clear();f.calls.length=0;
  for(const [id,message] of originalMessages)f.state.messages.set(id,message);
  const expired=[];
  for(let index=0;index<10;index++) {
    const oldTime=at-180001,indexIds=Array.from({length:5},(_,j)=>snowflake(oldTime-100+j,index*10+j+1));
    const payload={...clone(f.evidence),triggeredAt:oldTime,bursts:[{messageIds:indexIds}],
      messages:indexIds.map(messageId=>({messageId,channelId}))};
    const id=`00000000-0000-4000-8000-${String(index+1).padStart(12,'0')}`;
    f.jobs.set(id,{...clone(template),id,status:'planned',fingerprint:String(index).repeat(64),payload:JSON.stringify(payload),
      triggered_ms:oldTime,created_ms:oldTime,updated_ms:oldTime,result:null});expired.push(id);
  }
  const fresh={...template,status:'planned',result:null};f.jobs.set(fresh.id,fresh);
  const client={guilds:{fetch:async id=>{assert.equal(id,gid);return f.guild;}}};
  await f.monitor.reconcileSpamCleanup(client);await f.monitor.whenIdle();
  for(const id of expired)assert.equal(f.jobs.get(id).status,'skipped');assert.equal(f.jobs.get(fresh.id).status,'planned');
  await f.monitor.reconcileSpamCleanup(client);await f.monitor.whenIdle();
  assert.equal(f.jobs.get(fresh.id).status,'applied');assert.equal(writes(f).length,1);
});
