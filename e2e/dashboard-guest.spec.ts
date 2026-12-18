import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

test.beforeEach(async ({ page }) => {
  page.on('console', message => {
    if (message.type() === 'error') throw new Error(`Browser console error: ${message.text()}`)
  })
  page.on('pageerror', error => { throw error })
  page.on('response', response => {
    if (response.status() >= 500) throw new Error(`HTTP ${response.status()} for ${response.url()}`)
  })
})

test('guest can find the Discord sign-in entry and overview heading', async ({ page }) => {
  await page.goto('/')
  await expect(page).toHaveTitle(/Spectrum Security/)
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Owner access' })).toBeVisible()
  await expect(page.getByRole('link', { name: /Continue with Discord/ })).toHaveAttribute('href', '/login')
  const scan = await new AxeBuilder({ page }).analyze()
  expect(scan.violations, JSON.stringify(scan.violations.map(v => ({ id: v.id, impact: v.impact, nodes: v.nodes.length })), null, 2)).toEqual([])
})

test('guest sign-in entry is keyboard reachable and mobile layout fits viewport', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 780 })
  await page.goto('/')
  const signIn = page.getByRole('link', { name: /Continue with Discord/ })
  await page.keyboard.press('Tab')
  await expect(signIn).toBeFocused()
  const dimensions = await page.evaluate(() => ({
    viewport: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth,
  }))
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport)
  const scan = await new AxeBuilder({ page }).analyze()
  expect(scan.violations, JSON.stringify(scan.violations.map(v => ({ id: v.id, impact: v.impact, nodes: v.nodes.length })), null, 2)).toEqual([])
})
