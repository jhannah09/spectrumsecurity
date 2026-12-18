import { revalidatePath } from 'next/cache'
import { headers } from 'next/headers'
import { origin,sessionToken } from './auth'
import { overview,saveProtection } from '@sentinel/db'
import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'
import { ownedGuilds } from './auth'

async function update(form:FormData){
  'use server'
  if((await headers()).get('origin')!==origin())throw Error('Invalid origin')
  const id=String(form.get('guild'))
  const owned=await ownedGuilds()
  if(!owned?.some(g=>g.id===id))throw Error('Owner access required')
  const token=await sessionToken()
  if(!token)throw Error('Sign in again')
  const user=await fetch('https://discord.com/api/v10/users/@me',{headers:{Authorization:'Bearer '+token},signal:AbortSignal.timeout(8000),cache:'no-store'})
  if(!user.ok)throw Error('Sign in again')
  const kind=form.get('kind')
  if(kind!=='policy'&&(!form.has('confirm')||(kind!=='release'&&kind!=='resolve')))throw Error('Confirm operation')
  await saveProtection(owned.map(g=>g.id),id,(await user.json()).id,String(form.get('revision')),kind==='resolve'?{kind,incident:String(form.get('incident'))}:kind==='release'?{kind}:{kind:'policy',score:Number(form.get('score')),auto:form.has('automation')})
  revalidatePath('/')
}

async function logout() {
  'use server'
  ;(await cookies()).delete('sentinel_session')
  redirect('/')
}
export default async function Home({searchParams}:{searchParams:Promise<{guild?:string}>}) {
  const guilds = await ownedGuilds()
  const {guild} = await searchParams
  const data = guilds && await overview(guilds.map(g=>g.id), guild)
  const selected = guilds?.find(g => g.id === guild && data?.ids.includes(g.id))
  return <main>
    <header><strong>SPECTRUM SECURITY</strong>{guilds && <form action={logout}><button>Sign out</button></form>}</header>
    <h1>{selected?.name ?? 'Security overview'}</h1>
    {!guilds ? <section><h2>Owner access</h2><p>Choose a server you own to see what happened and when.</p>
      <a href="/login">Continue with Discord →</a></section> : <>
      <nav aria-label="Servers">{guilds.filter(g=>data?.ids.includes(g.id)).map(g=>
        <a key={g.id} aria-current={selected===g?'page':undefined} href={'/?guild='+g.id}>{g.name}</a>)}</nav>
      {!selected ? <p>{data?.ids.length ? 'Choose a server to review its incidents.' : 'No connected servers are available to this account.'}</p> :
      <section><h2>Protection policy</h2>
        {data?.settings && <form action={update} key={selected.id}>
          <input type="hidden" name="kind" value="policy"/>
          <input type="hidden" name="guild" value={selected.id}/>
          <input type="hidden" name="revision" value={data.settings.updated_ms+':'+(data.settings.revision??0)}/>
          <p>Mode: {data.settings.mode}. Change enforcement with the Discord defense command.</p>
          <label>Actor threshold <input type="number" required min="2" max="1000" name="score" defaultValue={data.settings.score}/></label>
          <p><label><input type="checkbox" name="automation" defaultChecked={!!data.settings.enabled}/> Enable encrypted snapshots and limited automatic restore in enforce mode</label></p>
          <p>{data.settings.baseline?'Baseline saved':'No baseline yet. Recovery keys required.'}</p>
          <button>Save protection policy</button>
        </form>}
        {data?.settings?.hold===1&&<form action={update}><input type="hidden" name="guild" value={selected.id}/>
          <input type="hidden" name="revision" value={data.settings.updated_ms+':'+(data.settings.revision??0)}/>
          <label><input type="checkbox" name="confirm" required/> I reviewed this action</label>
          <button name="kind" value="release">Release verification hold</button>
        </form>}
        <h2>Verification support</h2>
        {!data?.cases?.length&&<p>No pending references.</p>}
        {data?.cases?.map(c=><article key={c.id}>{c.stage} · <code>{c.id}</code></article>)}
        <h2>Latest incidents</h2>
        {!data?.incidents.length && <p>No incidents recorded for this server.</p>}
        {data?.incidents.map(i=><article key={i.id}><b>{i.rule_id}</b><span>{i.status}</span>
          <time>{new Date(Number(i.created_ms)).toISOString().replace('T',' ').slice(0,16)} UTC</time><details><summary>Inspect</summary><p>{i.id} · {i.mode} · score {i.score}</p>
          {i.status==='open'&&data?.settings&&<form action={update}><input type="hidden" name="guild" value={selected.id}/>
          <input type="hidden" name="revision" value={data.settings.updated_ms+':'+(data.settings.revision??0)}/>
          <label><input type="checkbox" name="confirm" required/> I reviewed this action</label>
            <input type="hidden" name="incident" value={i.id}/>
            <button name="kind" value="resolve">Resolve without releasing hold</button>
          </form>}</details></article>)}
      </section>}</>}
  </main>
}
