import { defineConfig, devices } from '@playwright/test';

const SITE = 'http://127.0.0.1:4173/';
const isCi = process.env['CI'] !== undefined;

/** The browser tests run against the built page (DEM-007). `npm run build` has to come first. */
export default defineConfig({
  testDir: 'test/browser',
  forbidOnly: isCi,
  fullyParallel: true,
  reporter: 'list',
  use: { baseURL: SITE },
  projects: [
    { name: 'chromium', use: devices['Desktop Chrome'] },
    { name: 'firefox', use: devices['Desktop Firefox'] },
  ],
  webServer: {
    command: 'npm run preview -- --host 127.0.0.1 --port 4173 --strictPort',
    url: SITE,
    reuseExistingServer: !isCi,
  },
});
