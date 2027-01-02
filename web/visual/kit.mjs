#!/usr/bin/env node
// Pictures of every kit control: each theme at desktop and phone width, and an open sheet.
// Builds visual/kit (never shipped) under the portal's own CSP and lets a headless Chrome draw it.
//
//   node visual/kit.mjs     writes visual/out/kit-<theme>-<width>.png
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { build, preview } from 'vite';

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, 'out');
const CHROME =
  process.env.CHROME_BIN ||
  ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].find((p) => existsSync(p));
if (!CHROME) {
  console.error('No Chrome/Chromium found; set CHROME_BIN.');
  process.exit(2);
}
mkdirSync(out, { recursive: true });

const config = {
  configFile: false,
  root: join(here, 'kit'),
  publicDir: resolve(here, '../public'),
  plugins: [react()],
  logLevel: 'warn',
  build: { outDir: join(here, '.dist/kit'), emptyOutDir: true },
};
await build(config);
const server = await preview({ ...config, preview: { host: '127.0.0.1', port: 0 } });
const base = `http://127.0.0.1:${server.httpServer.address().port}/`;
const profile = mkdtempSync(join(tmpdir(), 'bp-ent-kit-'));

const shoot = (file, query, size) =>
  new Promise((ok, fail) => {
    const chrome = spawn(
      CHROME,
      [
        '--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', `--user-data-dir=${profile}`,
        ...(process.env.CI ? ['--no-sandbox'] : []),
        `--window-size=${size}`, '--virtual-time-budget=2000', `--screenshot=${file}`, `${base}?${query}`,
      ],
      { stdio: 'ignore' },
    );
    chrome.on('error', fail);
    chrome.on('exit', (code) => (code === 0 && existsSync(file) ? ok() : fail(new Error(`${file}: Chrome exited ${code}`))));
  });

try {
  for (const theme of ['cockpit', 'dark', 'light']) {
    for (const [name, query, size] of [
      ['1280', '', '1280,800'],
      // Headless Chrome's window is never narrower than 500.
      ['500', '', '500,1900'],
      ['sheet', '&sheet', '1280,800'],
    ]) {
      const file = join(out, `kit-${theme}-${name}.png`);
      rmSync(file, { force: true });
      await shoot(file, `theme=${theme}${query}`, size);
      console.log(file);
    }
  }
} finally {
  await server.close();
  rmSync(profile, { recursive: true, force: true });
}
process.exit(0);
