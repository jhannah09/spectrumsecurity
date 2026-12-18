import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: '.',
  testMatch: '**/*.spec.ts',
  use: {
    baseURL: 'http://127.0.0.1:3100',
    headless: true,
    viewport: { width: 1280, height: 900 },
  },
  reporter: 'list',
  webServer: {
    command: 'npm run dev -w @sentinel/dashboard -- --hostname 127.0.0.1 --port 3100',
    url: 'http://127.0.0.1:3100',
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
    env: { ...process.env, DASHBOARD_ORIGIN: 'http://127.0.0.1:3100' },
  },
})
