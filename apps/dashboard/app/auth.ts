import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { cookies } from 'next/headers'

export function origin() {
  const url = new URL(process.env.DASHBOARD_ORIGIN!)
  if (url.protocol !== 'https:' && url.hostname !== 'localhost') throw Error('HTTPS required')
  return url.origin
}
export function options(maxAge: number) {
  return { secure: origin().startsWith('https:'), httpOnly: true, sameSite: 'lax' as const, path: '/', maxAge }
}
function key() {
  return Buffer.from(process.env.DASHBOARD_KEY!, 'hex')
}
export function seal(token: string) {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key(), iv)
  const data = cipher.update(JSON.stringify({ token, expires: Date.now() + 600000 }))
  return Buffer.concat([iv, data, cipher.final(), cipher.getAuthTag()]).toString('base64url')
}
export async function sessionToken():Promise<string|null>{
  const value = (await cookies()).get('sentinel_session')?.value
  if (!value) return null
  let session
  try {
    const bytes = Buffer.from(value, 'base64url')
    const decipher = createDecipheriv('aes-256-gcm', key(), bytes.subarray(0,12))
    decipher.setAuthTag(bytes.subarray(-16))
    session = JSON.parse(Buffer.concat([decipher.update(bytes.subarray(12,-16)), decipher.final()]).toString())
    if (session.expires <= Date.now()) return null
  } catch { return null }
  return session.token
}
export async function ownedGuilds(): Promise<{id:string,name:string}[] | null> {
  const token=await sessionToken()
  if(!token)return null
  const result = await fetch('https://discord.com/api/v10/users/@me/guilds?limit=200', {
    headers: { Authorization: 'Bearer ' + token }, cache: 'no-store', signal: AbortSignal.timeout(8000)
  })
  if (result.status === 401) return null
  if (!result.ok) throw Error('Guild ownership unavailable')
  return (await result.json()).filter((g: {owner:boolean}) => g.owner === true)
}
