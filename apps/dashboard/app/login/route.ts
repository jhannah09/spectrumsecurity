import { randomBytes } from 'node:crypto'
import { NextResponse } from 'next/server'
import { options, origin } from '../auth'

export function GET() {
  const state = randomBytes(32).toString('hex')
  const params = new URLSearchParams({ client_id: process.env.DASHBOARD_CLIENT_ID!,
    redirect_uri: origin() + '/callback', response_type: 'code', scope: 'identify guilds', state })
  const response = NextResponse.redirect('https://discord.com/oauth2/authorize?' + params)
  response.cookies.set('sentinel_state', state, options(300))
  response.headers.set('Cache-Control', 'no-store')
  return response
}
