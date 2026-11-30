import { defineConfig } from '@playwright/test';

const baseURL = process.env.BP_BASE_URL || 'http://127.0.0.1:8080';
const chromePath = process.env.CHROME_PATH || '/usr/bin/google-chrome-stable';

const launchEnv = { ...process.env, DISPLAY: '' };

export default defineConfig({
  testDir: './tests',
  timeout: 60_000,
  expect: {
    timeout: 10_000,
  },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [
    ['list'],
    ['json', { outputFile: 'artifacts/results.json' }],
  ],
  outputDir: 'artifacts/test-results',
  use: {
    baseURL,
    headless: true,
    ignoreHTTPSErrors: process.env.BP_IGNORE_HTTPS_ERRORS === '1',
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
    launchOptions: {
      executablePath: chromePath,
      headless: true,
      args: [
        '--no-sandbox',
        '--disable-gpu',
        '--disable-dev-shm-usage',
        '--disable-extensions',
      ],
      env: launchEnv,
    },
  },
});
