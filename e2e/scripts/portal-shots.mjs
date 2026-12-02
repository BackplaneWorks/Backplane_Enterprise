// Screenshots of every key portal page of a deployed server, signed in with an account token read from a file
// (sent as a header from the browser context; never written to the page, a URL or the output).
//   node e2e/scripts/portal-shots.mjs <base url> <token file> <out dir> [light|dark]
import { chromium } from '@playwright/test';
import { readFileSync, mkdirSync } from 'node:fs';

const [base, tokenFile, out, theme = 'light'] = process.argv.slice(2);
if (!base || !tokenFile || !out) { console.error('usage: portal-shots.mjs <base url> <token file> <out dir> [light|dark]'); process.exit(2); }
mkdirSync(out, { recursive: true });
const token = readFileSync(tokenFile, 'utf8').trim();
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome-stable', headless: true });
const words = [];
const shot = async (page, name) => {
  await page.waitForTimeout(900);
  await page.screenshot({ path: `${out}/${name}.png`, fullPage: true });
  const text = await page.evaluate(() => document.body.innerText);
  if (/\bboats?\b/i.test(text)) words.push(name);
  console.log(`${name}.png`);
};

// Signed out: the sign-in page, as a visitor sees it.
{
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: theme });
  const page = await ctx.newPage();
  await page.goto(base, { waitUntil: 'networkidle' });
  await shot(page, '01-sign-in');
  await ctx.close();
}

const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: theme });
await ctx.route(`${base}/v1/**`, (route) => route.continue({ headers: { ...route.request().headers(), authorization: `Bearer ${token}` } }));
const page = await ctx.newPage();
const errors = [];
page.on('response', (r) => { if (r.status() >= 400) errors.push(`${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`); });
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text().slice(0, 200)); });
await page.goto(base, { waitUntil: 'networkidle' });
await shot(page, '02-overview');

const nav = async (label) => { await page.getByRole('button', { name: label, exact: true }).or(page.getByRole('link', { name: label, exact: true })).or(page.getByRole('tab', { name: label, exact: true })).first().click(); await page.waitForLoadState('networkidle').catch(() => {}); };
const tabs = async () => page.getByRole('tab').allInnerTexts();

await nav('Workspace');
for (const [i, t] of (await tabs()).entries()) {
  await page.getByRole('tab', { name: t, exact: true }).click();
  await page.waitForLoadState('networkidle').catch(() => {});
  await shot(page, `03-workspace-${i + 1}-${t.toLowerCase().replace(/[^a-z]+/g, '-')}`);
  if (/machines/i.test(t)) {
    const connect = page.getByRole('button', { name: 'Connect', exact: true }).first();
    if (await connect.count()) { await connect.click(); await shot(page, '03-workspace-machines-connect'); await connect.click(); }
    const creds = page.getByRole('button', { name: 'Credentials', exact: true }).first();
    if (await creds.count()) { await creds.click(); await shot(page, '03-workspace-machines-credentials'); await creds.click(); }
    const add = page.getByRole('button', { name: 'New remote hub', exact: true }).first();
    if (await add.count()) { await add.click(); await shot(page, '03-workspace-machines-new'); await page.getByRole('button', { name: 'Cancel', exact: true }).first().click(); }
  }
}
await nav('Admin');
for (const [i, t] of (await tabs()).entries()) {
  await page.getByRole('tab', { name: t, exact: true }).click();
  await page.waitForLoadState('networkidle').catch(() => {});
  await shot(page, `04-admin-${i + 1}-${t.toLowerCase().replace(/[^a-z]+/g, '-')}`);
}
for (const [n, label] of [['05-boards', 'Boards & Review'], ['06-library', 'Library'], ['07-orders', 'Orders']]) {
  await nav(label).then(() => shot(page, n)).catch((e) => console.log(`${n}: not reachable (${String(e).slice(0, 80)})`));
}
// A phone-width look at the two pages a person opens from a phone.
await page.setViewportSize({ width: 390, height: 844 });
await nav('Overview').catch(() => {});
await shot(page, '08-phone-overview');
await browser.close();
console.log(words.length ? `BOAT WORDING on: ${words.join(', ')}` : 'no Boat wording on any page');
if (errors.length) console.log(`console errors: ${[...new Set(errors)].slice(0, 8).join(' | ')}`);
