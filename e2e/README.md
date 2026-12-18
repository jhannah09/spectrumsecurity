# Local end-to-end QA

Playwright with Chromium and axe is configured. The dashboard also needs Discord OAuth credentials, a test MariaDB, seeded guild data, and an owner test account for authenticated flows. No Discord test guild or credentials are configured, so the runnable browser spec covers the unauthenticated dashboard entry only.

Run `npm run test:e2e` for the guest entry checks. Use [the test plan](../replica/test-plan.md) against a disposable local/test environment for F01–F07 with a test guild and test owner. For each additional browser screen, fail on console errors and HTTP 5xx, and run axe. Do not point these checks at production or another server’s live bot.
