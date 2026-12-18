const t=require('./tokens.json')
const map=(o,f)=>Object.fromEntries(Object.entries(o).map(([k,v])=>[k,f(v,k)]))
module.exports={content:['./*.html','./*.js'],theme:{extend:{
 colors:{...t.color,muted:t.color['text-muted']},
 fontFamily:t.font,fontSize:map(t.type,v=>[v.size/16+'rem',{lineHeight:v.line/16+'rem',fontWeight:v.weight}]),
 spacing:Object.fromEntries(t.space.map(n=>[n/4,n+'px'])),
 borderRadius:map(t.radius,n=>n+'px'),boxShadow:t.shadow,
 transitionDuration:{fast:t.motion.fast,base:t.motion.base},transitionTimingFunction:{spectrum:t.motion.ease},
 maxWidth:{console:t.layout.max+'px'},screens:{console:t.layout.split+'px'}
}}}