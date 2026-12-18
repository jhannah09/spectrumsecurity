import { REST, Routes } from 'discord.js';
import { loadConfig } from './config.js';
import {getCommandPayloads} from './discord/command-registry.js';
const config = loadConfig();
const rest = new REST({version:'10'}).setToken(config.token);
const route = config.testGuildId ?
  Routes.applicationGuildCommands(config.applicationId,config.testGuildId) :
  Routes.applicationCommands(config.applicationId);
const commands=getCommandPayloads();
await rest.put(route,{body:commands});
console.log(`Registered ${commands.length} commands ${config.testGuildId?'in test guild':'globally'}. Runtime also auto-registers commands in each joined guild.`);
