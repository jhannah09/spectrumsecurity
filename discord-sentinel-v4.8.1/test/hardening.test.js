import test from 'node:test';
import assert from 'node:assert/strict';
import {PermissionFlagsBits as P} from 'discord.js';
import {collectHardeningSnapshot,evaluateHardening,formatHardeningReport,MEMBER_SCAN_LIMIT} from '../src/security/hardening.js';
import {defenseCommand,handleDefenseCommand} from '../src/discord/defense-commands.js';

const G='100000000000000001',OWNER='100000000000000002',BOT='100000000000000003';
const role=(id,position,permissions=0n,extra={})=>({id,name:`role-${id}`,position,managed:false,permissions:String(permissions),...extra});
const member=(id,roleIds,bot=false)=>({id,bot,roleIds:[G,...roleIds]});
const snapshot=(over={})=>({guildId:G,ownerId:OWNER,botId:BOT,mfaLevel:1,
  botPermissions:String(P.ViewAuditLog|P.ManageRoles|P.BanMembers),botHighestPosition:10,botRoleIds:['botrole'],memberCount:4,
  roles:[role(G,0,0n),role('botrole',10,P.ManageRoles|P.BanMembers,{managed:true}),role('plain',3,P.ViewChannel)],
  members:[member(OWNER,[]),member(BOT,['botrole'],true),member('u1',['plain'])],...over});
const policy=(over={})=>({mode:'enforce',banAttackingBots:true,banUserAttackers:false,alertChannelId:'200000000000000001',trustedActorIds:[],...over});
const codes=result=>result.findings.map(item=>item.code);
const find=(result,code)=>result.findings.find(item=>item.code===code);

test('a well-configured server reports no weaknesses and says what the audit does not cover',()=>{
  const result=evaluateHardening(snapshot(),policy());
  assert.deepEqual(codes(result),['clean']);
  assert.equal(result.summary.critical+result.summary.high+result.summary.medium,0);
  assert.match(find(result,'clean').message,/does not test detection or recovery/);
});

test('bot permission problems are reported with the right severity and ban permission is policy-dependent',()=>{
  const blind=evaluateHardening(snapshot({botPermissions:String(P.SendMessages)}),policy());
  assert.equal(find(blind,'no_audit_log').severity,'critical');
  assert.equal(find(blind,'no_manage_roles').severity,'high');
  assert.equal(find(blind,'no_ban_members').severity,'high');
  const rolesOnly=evaluateHardening(snapshot({botPermissions:String(P.ViewAuditLog|P.ManageRoles)}),policy({banAttackingBots:false}));
  assert.ok(!codes(rolesOnly).includes('no_ban_members'));
  const admin=evaluateHardening(snapshot({botPermissions:String(P.Administrator)}),policy());
  assert.equal(find(admin,'bot_admin').severity,'medium');
  assert.ok(!codes(admin).includes('no_audit_log'),'Administrator implies the specific permissions');
});

test('dangerous @everyone permissions are flagged and explain that containment is disabled',()=>{
  const strong=evaluateHardening(snapshot({roles:[role(G,0,P.ManageChannels|P.ViewChannel),role('botrole',10,P.ManageRoles,{managed:true})]}),policy());
  assert.equal(find(strong,'everyone_dangerous').severity,'critical');
  assert.match(find(strong,'everyone_dangerous').message,/ManageChannels/);
  assert.match(find(strong,'everyone_dangerous').message,/containment is disabled/);
  // Mention-everyone is common by default and does NOT disable role-removal containment.
  const weak=evaluateHardening(snapshot({roles:[role(G,0,P.MentionEveryone),role('botrole',10,P.ManageRoles,{managed:true})]}),policy());
  assert.equal(find(weak,'everyone_weak').severity,'medium');
  assert.match(find(weak,'everyone_weak').message,/does not disable/);
  assert.ok(!codes(weak).includes('everyone_dangerous'));
  // Kick Members is destructive, so it is treated like the other strong permissions.
  const kick=evaluateHardening(snapshot({roles:[role(G,0,P.KickMembers),role('botrole',10,P.ManageRoles,{managed:true})]}),policy());
  assert.equal(find(kick,'everyone_dangerous').severity,'critical');
});

test('missing 2FA for moderator actions is reported',()=>{
  assert.equal(find(evaluateHardening(snapshot({mfaLevel:0}),policy()),'mfa_off').severity,'high');
  assert.ok(!codes(evaluateHardening(snapshot({mfaLevel:1}),policy())).includes('mfa_off'));
});

test('accounts Spectrum Security cannot contain are found with the same rules as containment',()=>{
  const roles=[role(G,0),role('botrole',10,P.ManageRoles,{managed:true}),
    role('top',20,P.ManageRoles),role('integ',5,P.Administrator,{managed:true}),role('mod',5,P.KickMembers),role('plain',3,P.ViewChannel)];
  const members=[member(OWNER,['top']),member(BOT,['botrole'],true),
    member('above',['top']),member('managed',['integ'],true),member('fine',['mod']),member('harmless',['plain'])];
  const result=evaluateHardening(snapshot({roles,members,memberCount:6}),policy());
  const found=find(result,'uncontainable');
  assert.equal(found.severity,'high','an uncontainable Administrator makes this high');
  assert.match(found.message,/2 account\(s\)/);
  assert.match(found.message,/1 sit at or above/);assert.match(found.message,/1 receive them through integration roles/);
  assert.match(found.message,/<@above>/);assert.match(found.message,/<@managed>/);
  assert.doesNotMatch(found.message,/<@fine>|<@harmless>|<@100000000000000002>|<@100000000000000003>/);
  assert.equal(find(result,'roles_above_bot').severity,'medium');
  // Without an Administrator among them, the same condition is medium.
  const medium=evaluateHardening(snapshot({roles:[role(G,0),role('botrole',10,P.ManageRoles,{managed:true}),role('top',20,P.KickMembers)],
    members:[member('above',['top'])],memberCount:1}),policy());
  assert.equal(find(medium,'uncontainable').severity,'medium');
});

test('other Administrator bots, many human admins and exposed trusted accounts are reported',()=>{
  const roles=[role(G,0),role('botrole',10,P.ManageRoles,{managed:true}),role('admin',5,P.Administrator)];
  const humans=Array.from({length:6},(_,i)=>member(`h${i}`,['admin']));
  const result=evaluateHardening(snapshot({roles,members:[member('b1',['admin'],true),...humans],memberCount:7}),policy({trustedActorIds:['b1','h0','nobody']}));
  assert.equal(find(result,'admin_bots').severity,'high');assert.match(find(result,'admin_bots').message,/<@b1>/);
  assert.equal(find(result,'many_admins').severity,'medium');assert.match(find(result,'many_admins').message,/6 members/);
  assert.match(find(result,'trusted_blind_spot').message,/2 trusted account/);
  // Exactly five human admins is not flagged.
  const five=evaluateHardening(snapshot({roles,members:humans.slice(0,5),memberCount:5}),policy());
  assert.ok(!codes(five).includes('many_admins'));
});

test('large servers skip the member scan but still get role-level checks',()=>{
  const roles=[role(G,0),role('botrole',10,P.ManageRoles,{managed:true}),role('top',20,P.BanMembers)];
  const result=evaluateHardening(snapshot({roles,members:null,memberCount:MEMBER_SCAN_LIMIT+1}),policy());
  assert.equal(result.memberScan,false);
  assert.ok(codes(result).includes('member_scan_skipped'));
  assert.ok(codes(result).includes('roles_above_bot'));
  assert.ok(!codes(result).includes('uncontainable'));
  assert.match(formatHardeningReport(result),/Members inspected: none/);
});

test('observe mode and a missing alert channel are reported',()=>{
  const result=evaluateHardening(snapshot(),policy({mode:'observe',alertChannelId:null}));
  assert.equal(find(result,'observe_mode').severity,'info');
  assert.equal(find(result,'no_alert_channel').severity,'medium');
  assert.ok(!codes(result).includes('clean'),'a medium finding means the server is not clean');
});

test('findings are ordered by severity and the report fits one Discord message',()=>{
  const roles=[role(G,0,P.Administrator),role('botrole',10,P.ManageRoles,{managed:true}),role('top',20,P.Administrator)];
  const members=Array.from({length:40},(_,i)=>member(`bot${i}`,['top'],true));
  const result=evaluateHardening(snapshot({roles,members,memberCount:40,mfaLevel:0,botPermissions:'0'}),policy({mode:'observe',alertChannelId:null}));
  const order=result.findings.map(item=>item.severity);
  assert.deepEqual(order,[...order].sort((a,b)=>({critical:0,high:1,medium:2,info:3}[a]-{critical:0,high:1,medium:2,info:3}[b])));
  assert.equal(result.findings[0].severity,'critical');
  const report=formatHardeningReport(result);
  assert.ok(report.length<=1950,`report is ${report.length} characters`);
  assert.match(report,/\*\*Spectrum Security hardening audit\*\* — \d+ critical/);
  // Long member lists are capped rather than flooding the message.
  assert.match(find(result,'admin_bots').message,/and 32 more/);
});

test('snapshot collection performs only bounded read calls and verifies guild identity',async()=>{
  const calls=[];
  const makeGuild=(memberCount,id=G)=>{
    const guild={id:G,memberCount,fetch:async()=>{calls.push('guild');return {id,ownerId:OWNER,mfaLevel:1,memberCount,
      roles:{fetch:async()=>new Map([[G,{id:G,name:'@everyone',position:0,managed:false,permissions:{bitfield:0n}}],
        ['r1',{id:'r1',name:'Mod',position:4,managed:false,permissions:{bitfield:P.KickMembers}}]])},
      members:{fetchMe:async options=>{calls.push(['me',options]);return {id:BOT,permissions:{bitfield:P.ViewAuditLog},roles:{highest:{position:9},cache:new Map([['botrole',{}]])}};},
        fetch:async()=>{calls.push('members');return new Map([['m1',{id:'m1',user:{bot:true},roles:{cache:new Map([[G,{}],['r1',{}]])}}]]);}}};}};
    return guild;
  };
  const small=await collectHardeningSnapshot(makeGuild(3));
  assert.equal(small.botHighestPosition,9);assert.deepEqual(small.botRoleIds,['botrole']);
  assert.deepEqual(small.members,[{id:'m1',bot:true,roleIds:[G,'r1']}]);
  assert.equal(small.roles.find(item=>item.id==='r1').permissions,String(P.KickMembers));
  assert.deepEqual(calls.find(item=>Array.isArray(item)),['me',{force:true}]);
  calls.length=0;
  const large=await collectHardeningSnapshot(makeGuild(MEMBER_SCAN_LIMIT+1));
  assert.equal(large.members,null);assert.ok(!calls.includes('members'),'no full member fetch above the limit');
  await assert.rejects(collectHardeningSnapshot(makeGuild(3,'999999999999999999')),/identity mismatch/);
  await assert.rejects(collectHardeningSnapshot({}),/cannot be inspected/);
});

test('audit command is registered, within Discord description limits, and not reachable without Manage Server',async()=>{
  const audit=defenseCommand.toJSON().options.find(option=>option.name==='audit');
  assert.ok(audit);assert.ok(audit.description.length<=100);
  const replies=[];
  const guild={id:G,ownerId:OWNER,fetch:async()=>guild};
  const interaction={commandName:'defense',guildId:G,guild,user:{id:'300000000000000001'},isChatInputCommand:()=>true,
    memberPermissions:{has:()=>false},options:{getSubcommand:()=>'audit',getString:()=>null},
    deferReply:async()=>{},editReply:async value=>{replies.push(value);}};
  assert.equal(await handleDefenseCommand(interaction),true);
  assert.match(typeof replies[0]==='string'?replies[0]:replies[0].content,/Only the current server owner|Only the actual server owner/);
});
