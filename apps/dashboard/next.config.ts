import type { NextConfig } from 'next'
const config: NextConfig = {
  transpilePackages: ['@sentinel/db'],
  serverExternalPackages: ['mysql2'],
  poweredByHeader: false,
  async headers() {
    return [{source:'/:path*',headers:[
      {key:'Referrer-Policy',value:'no-referrer'},
      {key:'X-Frame-Options',value:'DENY'}
    ]}]
  }
}
export default config