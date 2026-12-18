import {shortcuts} from './shortcuts.js';
import {commandDefinitions} from './commands.js';
import {defenseCommand} from './defense-commands.js';
import {automodCommand} from './automod.js';
import {recoveryCommand} from './recovery-commands.js';

/** One registry for manual and automatic command registration. The caller owns
 * its returned snapshot; no application/guild IDs or environment are modified. */
export function getCommandPayloads() {
  return [...commandDefinitions,defenseCommand,automodCommand,recoveryCommand].map(command=>command.toJSON()).concat(shortcuts());
}
