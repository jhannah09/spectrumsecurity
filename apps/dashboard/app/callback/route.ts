import { NextRequest, NextResponse } from 'next/server'
import { options, origin, seal } from '../auth'

export async function GET(req: NextRequest) {
  const params = req.nextUrl.searchParams
  const code = params.get('code')
  const state = req.cookies.get('sentinel_state')?.value
  if (!code || !state || params.get('state') !== state) return new Response('Invalid login', {status:403})
  const result = await fetch('https://discord.com/api/v10/oauth2/token', {
    method: 'POST', cache: 'no-store', signal: AbortSignal.timeout(8000),
    body: new URLSearchParams({ client_id: process.env.DASHBOARD_CLIENT_ID!,
      client_secret: process.env.DASHBOARD_CLIENT_SECRET!, grant_type: 'authorization_code',
      redirect_uri: origin() + '/callback', code })
  })
  if (!result.ok) return new Response('Discord login failed', {status:403})
  const { access_token } = await result.json()
  if (!access_token) return new Response('Missing token', {status:403})
  const response = NextResponse.redirect(origin())
  response.cookies.delete('sentinel_state')
  response.cookies.set('sentinel_session', seal(access_token), options(600))
  response.headers.set('Referrer-Policy','no-referrer')
  response.headers.set('Cache-Control','no-store')
  return response
}
