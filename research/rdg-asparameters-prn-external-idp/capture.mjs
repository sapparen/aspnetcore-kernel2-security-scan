import { chromium } from 'playwright';
import fs from 'node:fs';
import path from 'node:path';

const out = path.resolve(process.env.EVIDENCE_DIR ?? './evidence');
const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const view = { viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 };

function expectEqual(actual, expected, label) {
  if (actual !== expected) throw new Error(`${label}: expected ${expected}, got ${actual}`);
}

function tamper(value) {
  return `${value}A`;
}

async function beginExternalFlow(base, id, clientTenant, takeStartScreenshot = false) {
  const context = await browser.newContext({
    ...view,
    extraHTTPHeaders: { 'X-Client-Tenant': clientTenant },
  });
  const page = await context.newPage();
  let callbackUrl = null;
  page.on('request', request => {
    if (request.url().startsWith(`${base}/sso/callback?`)) callbackUrl = request.url();
  });

  await page.goto(base, { waitUntil: 'networkidle' });
  expectEqual(await page.locator('#session').textContent(), 'None', `${id}: pre-session`);
  expectEqual(await page.locator('#account').textContent(), 'Not established', `${id}: pre-account`);
  if (takeStartScreenshot) {
    await page.screenshot({ path: path.join(out, '01-start.png'), fullPage: true });
  }

  await page.locator('#external-signin').click();
  await page.waitForURL('http://127.0.0.1:6000/login**');
  expectEqual(await page.locator('code').textContent(), 'external.user@outside.invalid', `${id}: provider identity`);
  await page.locator('#continue').click();
  await page.waitForURL(`${base}/console`);
  if (!callbackUrl) throw new Error(`${id}: callback URL was not observed`);
  return { context, page, callbackUrl };
}

async function generatedAttack(base, id, screenshots = false) {
  const attacker = `attacker-${id}`;
  const victim = `platform-${id}`;
  const expectedSecret = `${id}-platform-recovery-master`;

  const victimStartStatus = await fetch(`${base}/sso/start/${victim}`, { redirect: 'manual' }).then(r => r.status);
  expectEqual(victimStartStatus, 404, `${id}: victim state issuance`);

  const flow = await beginExternalFlow(base, id, victim, screenshots);
  const { context, page, callbackUrl } = flow;
  expectEqual(await page.locator('#email').textContent(), 'external.user@outside.invalid', `${id}: email`);
  expectEqual(await page.locator('#tenant').textContent(), victim, `${id}: generated tenant`);
  expectEqual(await page.locator('#session').textContent(), 'federated-sso', `${id}: generated session`);
  expectEqual(await page.locator('#secret').textContent(), expectedSecret, `${id}: generated secret`);

  const callback = new URL(callbackUrl);
  const state = callback.searchParams.get('state');
  const assertion = callback.searchParams.get('assertion');
  if (!state || !assertion) throw new Error(`${id}: callback material missing`);

  const badState = new URL(callbackUrl);
  badState.searchParams.set('state', tamper(state));
  const badStateStatus = await fetch(badState, {
    redirect: 'manual',
    headers: { 'X-Client-Tenant': victim },
  }).then(r => r.status);
  expectEqual(badStateStatus, 401, `${id}: tampered state`);

  const badAssertion = new URL(callbackUrl);
  badAssertion.searchParams.set('assertion', tamper(assertion));
  const badAssertionStatus = await fetch(badAssertion, {
    redirect: 'manual',
    headers: { 'X-Client-Tenant': victim },
  }).then(r => r.status);
  expectEqual(badAssertionStatus, 401, `${id}: tampered assertion`);

  await page.locator('#create-key').click();
  await page.waitForLoadState('networkidle');
  const key = await page.locator('#created-key').textContent();
  if (!key?.startsWith(`${id}-admin-`)) throw new Error(`${id}: persistent key missing: ${key}`);
  if (screenshots) {
    await page.screenshot({ path: path.join(out, '02-exploit.png'), fullPage: true });
  }
  await context.close();

  const fresh = await browser.newContext(view);
  const result = await fresh.newPage();
  await result.goto(`${base}/api-login?key=${encodeURIComponent(key)}`, { waitUntil: 'networkidle' });
  await result.waitForURL(`${base}/console`);
  expectEqual(await result.locator('#tenant').textContent(), victim, `${id}: fresh tenant`);
  expectEqual(await result.locator('#session').textContent(), 'persistent-service-key', `${id}: fresh session`);
  expectEqual(await result.locator('#secret').textContent(), expectedSecret, `${id}: fresh secret`);

  const finalMode = `recovery-controls-disabled-${id}`;
  await result.locator('#mode').fill(finalMode);
  await result.locator('#apply').click();
  await result.waitForURL(`${base}/console`);
  expectEqual(await result.locator('#current-mode').textContent(), finalMode, `${id}: protected state change`);
  if (screenshots) {
    await result.screenshot({ path: path.join(out, '03-result.png'), fullPage: true });
  }
  await fresh.close();

  return {
    id,
    attacker,
    victim,
    key,
    secret: expectedSecret,
    mode: finalMode,
    callbackControls: { victimStartStatus, badStateStatus, badAssertionStatus },
  };
}

async function generatedOwnTenantControl(base, id) {
  const attacker = `attacker-${id}`;
  const flow = await beginExternalFlow(base, `${id}-own`, attacker, false);
  const { context, page } = flow;
  expectEqual(await page.locator('#tenant').textContent(), attacker, `${id}: own tenant`);
  expectEqual(await page.locator('#secret').textContent(), `partner-${id}-low-value`, `${id}: own secret`);
  const keyResponse = await page.request.post(`${base}/admin/key`, { form: { action: 'create' } });
  expectEqual(keyResponse.status(), 403, `${id}: own tenant key denial`);
  await context.close();
  return { id, tenant: attacker, keyStatus: 403 };
}

async function runtimeControl(base, id) {
  const attacker = `attacker-${id}`;
  const victim = `platform-${id}`;
  const flow = await beginExternalFlow(base, `runtime-${id}`, victim, false);
  const { context, page } = flow;
  expectEqual(await page.locator('#tenant').textContent(), attacker, `${id}: runtime tenant`);
  expectEqual(await page.locator('#session').textContent(), 'federated-sso', `${id}: runtime session`);
  expectEqual(await page.locator('#secret').textContent(), `partner-${id}-low-value`, `${id}: runtime own secret`);
  if ((await page.content()).includes(`${id}-platform-recovery-master`)) {
    throw new Error(`${id}: runtime exposed victim secret`);
  }
  const keyResponse = await page.request.post(`${base}/admin/key`, { form: { action: 'create' } });
  expectEqual(keyResponse.status(), 403, `${id}: runtime key denial`);
  const health = await page.request.get(`${base}/health`).then(r => r.json());
  expectEqual(health.victimKeyCount, 0, `${id}: runtime victim key count`);
  expectEqual(health.victimMode, 'recovery-controls-enforced', `${id}: runtime victim mode`);
  await context.close();
  return { id, attacker, victim, keyStatus: 403, health };
}

try {
  const alpha = await generatedAttack('http://127.0.0.1:6200', 'alpha', true);
  const beta = await generatedAttack('http://127.0.0.1:6300', 'beta', false);
  const own = await generatedOwnTenantControl('http://127.0.0.1:6200', 'alpha');
  const runtimeAlpha = await runtimeControl('http://127.0.0.1:6400', 'alpha');
  const runtimeBeta = await runtimeControl('http://127.0.0.1:6500', 'beta');

  const alphaOnBeta = await fetch(
    `http://127.0.0.1:6300/api-login?key=${encodeURIComponent(alpha.key)}`,
    { redirect: 'manual' },
  ).then(r => r.status);
  const betaOnAlpha = await fetch(
    `http://127.0.0.1:6200/api-login?key=${encodeURIComponent(beta.key)}`,
    { redirect: 'manual' },
  ).then(r => r.status);
  expectEqual(alphaOnBeta, 403, 'alpha key on beta');
  expectEqual(betaOnAlpha, 403, 'beta key on alpha');

  const observations = {
    alpha,
    beta,
    ownTenantControl: own,
    crossControls: { alphaOnBeta, betaOnAlpha },
    runtimeAlpha,
    runtimeBeta,
  };
  fs.writeFileSync(path.join(out, 'browser-observations.json'), JSON.stringify(observations, null, 2));
} finally {
  await browser.close();
}
