const fs=require('node:fs')
const t=require('./tokens.json')
const vars=[]
for(const group of ['color','font','space','radius','shadow','motion','layout']){
  for(const [key,val] of Object.entries(t[group])){
    const name=group==='space'?val:key
    vars.push('  --'+group+'-'+name+': '+val+(typeof val==='number'?'px':'')+';')
  }
}
for(const [name,item] of Object.entries(t.type))
  vars.push('  --type-'+name+': '+item.weight+' '+item.size/16+'rem/'+item.line/16+'rem var(--font-sans);')
fs.writeFileSync(__dirname+'/tokens.css',':root {\n'+vars.join('\n')+'\n}\n')