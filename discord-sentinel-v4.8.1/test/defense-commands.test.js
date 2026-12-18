import test from 'node:test';
import assert from 'node:assert/strict';
import { PermissionFlagsBits } from 'discord.js';
import { defenseCommand, handleDefenseCommand } from '../src/discord/defense-commands.js';

function interaction(sub, overrides = {}) {
  const replies = [];
  const guild={id:'123456789012345678',ownerId:'223456789012345678',fetch:async()=>guild};
  return {
    commandName: 'defense', guildId: guild.id, guild,
    user: { id: '323456789012345678' }, isChatInputCommand: () => true,
    memberPermissions: { has: bit => bit === PermissionFlagsBits.ManageGuild },
    options: { getSubcommand: () => sub },
    deferReply: async options => { replies.push({ deferred: options }); },
    editReply: async value => { replies.push(value); },
    replies, ...overrides
  };
}

test('only actual server owner may change protection or restore privileges', async () => {
  for (const sub of ['mode', 'settings', 'alerts', 'resolve', 'release', 'restore']) {
    const i = interaction(sub);
    assert.equal(await handleDefenseCommand(i), true);
    assert.equal(i.replies.length, 2);
    assert.match(typeof i.replies[1]==='string'?i.replies[1]:i.replies[1].content, /Only the actual server owner|Only the current server owner/);
  }
});

test('unprivileged users and direct messages do not reach defense storage', async () => {
  for (const overrides of [{ memberPermissions: { has: () => false } }, { guild: null }]) {
    const i = interaction('status', overrides);
    assert.equal(await handleDefenseCommand(i), true);
    assert.match(typeof i.replies[1]==='string'?i.replies[1]:i.replies[1].content, /Server managers can view defense|Only the current server owner/);
  }
});

test('unrelated interactions are left for their handlers', async () => {
  for (const overrides of [{ commandName: 'verify' }, { isChatInputCommand: () => false }]) {
    const i = interaction('status', overrides);
    assert.equal(await handleDefenseCommand(i), false);
    assert.deepEqual(i.replies, []);
  }
});

test('command registration requests explicit confirmation for enforcement and recovery', () => {
  const command = defenseCommand.toJSON();
  assert.equal(command.default_member_permissions, String(PermissionFlagsBits.ManageGuild));
  for (const sub of ['mode', 'release', 'restore']) {
    const confirm = command.options.find(option => option.name === sub).options.find(option => option.name === 'confirm');
    assert.equal(confirm.required, true);
  }
});
