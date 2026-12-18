import test from 'node:test';
import assert from 'node:assert/strict';
import {processDefenseSignal} from '../src/discord/defense.js';

const guildId='123456789012345678',actorId='223456789012345678';
function fixture({mode='enforce',ruleId='nuke.actor-burst',actor=actorId,banStatus='applied'}={}) {
  const calls=[],texts=[];
  const guild={id:guildId,ownerId:'323456789012345678',client:{user:{id:'423456789012345678'}}};
  const incident={id:'11111111-1111-4111-8111-111111111111',guildId,ruleId,mode,kind:'nuke',actorId:actor,reasons:['Corroborated actor burst']};
  const db={execute:async sql=>{assert.match(sql,/SELECT quarantine_enabled/);calls.push('quarantine-check');return [[{quarantine_enabled:0}]];}};
  const services={recordSignal:async()=>{calls.push('evidence-committed');return [incident];},
    banAttackingBot:async()=>{calls.push('ban');return {status:banStatus,message:banStatus==='applied'?'Attacking bot banned.':'Ban requires review.'};},
    containActor:async()=>{calls.push('roles');return 'Roles inspected.';},
    defenseConfig:async()=>({policy:{mode}}),notifyDefense:async(guild,text)=>{texts.push(text);calls.push('alert');}};
  return {guild,incident,db,services,calls,texts};
}
test('confirmed ban is attempted immediately after committed detection and skips unnecessary role changes',async()=>{
  const f=fixture();await processDefenseSignal(f.guild,{},f.db,f.services);
  assert.deepEqual(f.calls,['evidence-committed','ban','alert']);assert.match(f.texts[0],/Attacking bot banned/);
  assert.doesNotMatch(f.texts[0],/\[object Object\]/);
});
test('blocked or uncertain bans retain conservative role containment and quarantine checks',async()=>{
  for(const banStatus of ['blocked','review','disabled']) {
    const f=fixture({banStatus});await processDefenseSignal(f.guild,{},f.db,f.services);
    assert.deepEqual(f.calls,['evidence-committed','ban','roles','quarantine-check','alert']);
  }
});
test('observe mode and anonymous guild findings never submit a ban',async()=>{
  for(const settings of [{mode:'observe'},{actor:null,ruleId:'nuke.guild-burst'}]) {
    const f=fixture(settings);await processDefenseSignal(f.guild,{},f.db,f.services);
    assert.deepEqual(f.calls,['evidence-committed','alert']);
  }
});
test('a failed ban handler cannot prevent role containment and owner alerts',async()=>{
  const f=fixture();f.services.banAttackingBot=async()=>{f.calls.push('ban');throw new Error('Unavailable');};
  await processDefenseSignal(f.guild,{},f.db,f.services);
  assert.deepEqual(f.calls,['evidence-committed','ban','roles','quarantine-check','alert']);
  assert.match(f.texts[0],/Bot ban needs owner review/);
});
test('a fresh recheck only confirms the ban and never replays role or quarantine fallback',async()=>{
  const f=fixture();Object.assign(f.incident,{responseRecheck:true,triggerEventId:'fresh-event',score:15});
  f.db.execute=async(sql,args)=>{
    assert.match(sql,/^INSERT INTO security_events/);assert.equal(args[2],'attacker_ban_recheck_result');
    const saved=JSON.parse(args[3]);assert.equal(saved.incidentId,f.incident.id);assert.equal(saved.triggerEventId,'fresh-event');
    assert.equal(saved.status,'applied');f.calls.push('recheck-result');return [{affectedRows:1}];
  };
  await processDefenseSignal(f.guild,{id:'fresh-event',actorId},f.db,f.services);
  assert.deepEqual(f.calls,['evidence-committed','ban','recheck-result','alert']);
  assert.match(f.texts[0],/ban confirmed after fresh evidence/);
});
test('blocked, disabled and uncertain rechecks record outcomes without repeated alerts or fallback actions',async()=>{
  for(const banStatus of ['blocked','disabled','review']) {
    const f=fixture({banStatus});Object.assign(f.incident,{responseRecheck:true,triggerEventId:'fresh-event'});
    f.db.execute=async(sql,args)=>{assert.match(sql,/^INSERT INTO security_events/);assert.equal(JSON.parse(args[3]).status,banStatus);
      f.calls.push('recheck-result');return [{affectedRows:1}];};
    await processDefenseSignal(f.guild,{id:'fresh-event',actorId},f.db,f.services);
    assert.deepEqual(f.calls,['evidence-committed','ban','recheck-result']);assert.equal(f.texts.length,0);
  }
});
test('a recheck cannot be applied to a different triggering event or executor',async()=>{
  for(const mismatch of ['event','actor']) {
    const f=fixture();Object.assign(f.incident,{responseRecheck:true,triggerEventId:mismatch==='event'?'old-event':'fresh-event'});
    await processDefenseSignal(f.guild,{id:'fresh-event',actorId:mismatch==='actor'?'different-account':actorId},f.db,f.services);
    assert.deepEqual(f.calls,['evidence-committed']);
  }
});
