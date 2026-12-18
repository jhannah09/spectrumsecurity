import {PermissionFlagsBits} from 'discord.js';
import {commandDefinitions,handleSecurityCommand} from './commands.js';
import {defenseCommand,handleDefenseCommand} from './defense-commands.js';

const routes={
  setup:['defense','setup'], panic:['security','panic'],
  quarantine:['security','quarantine'], unquarantine:['security','quarantine-release'],
  whitelist:['defense','trust'], logs:['security','logs-status']
};

export function shortcuts(){
  return Object.entries(routes).map(([name,[group,sub]])=>{
    const parent=group==='defense'?defenseCommand:commandDefinitions.find(cmd=>cmd.name===group);
    const {description,options}=structuredClone(parent.toJSON()).options.find(o=>o.name===sub);
    if(name==='unquarantine'){
      options.find(o=>o.name==='restore_roles').description='Restore unchanged ordinary roles from this membership unless explicitly disabled.';
    }
    return {name,description,options:options||[],dm_permission:false,
      default_member_permissions:String(PermissionFlagsBits.ManageGuild)};
  });
}

export async function handleShortcut(interaction){
  if(!interaction.isChatInputCommand()||!Object.hasOwn(routes,interaction.commandName))return false;
  const [group,sub]=routes[interaction.commandName];
  if(group==='defense')await handleDefenseCommand(interaction,sub);
  else await handleSecurityCommand(interaction,{},sub);
  return true;
}
