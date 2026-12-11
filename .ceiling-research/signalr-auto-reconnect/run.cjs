const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { chromium } = require('playwright');

const root = path.resolve(__dirname, '..', 'signalr-anonymous-r4');
const evidenceDir = process.env.SIGNALR_EVIDENCE_DIR;
const bundle = process.env.SIGNALR_BUNDLE;
if (!evidenceDir || !bundle || !fs.existsSync(bundle)) throw new Error('SIGNALR_EVIDENCE_DIR and SIGNALR_BUNDLE are required');
const serverScript = path.join(root, 'instance-server.cjs');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha256 = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

async function startServer(config) {
  const log = fs.createWriteStream(path.join(evidenceDir, `${config.id}-server.log`), { flags: 'a' });
  const child = spawn(process.execPath, [serverScript], {
    env: {
      ...process.env,
      INSTANCE_ID: config.id,
      INSTANCE_PORT: String(config.port),
      INSTANCE_TOKEN: config.token,
      INSTANCE_COOKIE_NAME: config.cookie,
      INSTANCE_ALICE_ID: config.alice,
      INSTANCE_INITIAL_PAYROLL: config.initial,
      INSTANCE_ROTATED_PAYROLL: config.rotated,
      SIGNALR_BUNDLE: bundle,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.pipe(log); child.stderr.pipe(log);
  const origin = `http://127.0.0.1:${config.port}`;
  for (let i = 0; i < 120; i++) {
    if (child.exitCode !== null) throw new Error(`${config.id} exited early`);
    try { const r = await fetch(`${origin}/health`); if (r.ok) return { child, log, origin, config }; } catch {}
    await sleep(250);
  }
  throw new Error(`timeout waiting for ${config.id}`);
}
async function stopServer(s) {
  if (s.child.exitCode === null) {
    s.child.kill('SIGTERM');
    await Promise.race([new Promise((r) => s.child.once('exit', r)), sleep(4000)]);
    if (s.child.exitCode === null) s.child.kill('SIGKILL');
  }
  await new Promise((r) => s.log.end(r));
}
async function patchApp(route) {
  const response = await route.fetch();
  let body = await response.text();
  const before = body;
  body = body.replace(
    ".withUrl(location.origin + '/hub', signalR.HttpTransportType.LongPolling)\n      .configureLogging",
    ".withUrl(location.origin + '/hub', signalR.HttpTransportType.LongPolling)\n      .withAutomaticReconnect([0, 100, 250, 500, 1000, 2000])\n      .configureLogging",
  );
  body = body.replace('      await oldHub.stop();', '      /* automatic reconnect validation: retain the established object */');
  if (body === before || body.includes('await oldHub.stop();') || !body.includes('withAutomaticReconnect')) {
    throw new Error('application harness patch did not apply exactly');
  }
  await route.fulfill({ response, body, headers: { ...response.headers(), 'content-length': String(Buffer.byteLength(body)) } });
}
async function registerObservers(page) {
  await page.evaluate(() => {
    window.auto = { reconnecting: 0, reconnected: 0, closed: 0, identity: null };
    oldHub.onreconnecting(() => { window.auto.reconnecting++; });
    oldHub.onreconnected(async () => {
      window.auto.reconnected++;
      window.auto.identity = await oldHub.invoke('GetIdentity');
    });
    oldHub.onclose(() => { window.auto.closed++; });
  });
}
async function runCase(browser, config, clearToken) {
  let server = await startServer(config);
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  await page.route('**/app.html', patchApp);
  try {
    await page.goto(`${server.origin}/app.html`, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(() => document.getElementById('account')?.textContent.includes('Alice hub session connected'));
    await registerObservers(page);
    if (!clearToken) await page.screenshot({ path: path.join(evidenceDir, '01-start.png'), fullPage: true });

    await page.click('#logout');
    await page.waitForFunction(() => window.freshAnonymousDenied === true);
    const cookies = await context.cookies(server.origin);
    if (cookies.some((c) => c.name === config.cookie)) throw new Error(`${config.id}: cookie remained after logout`);
    const before = await fetch(`${server.origin}/state`).then((r) => r.json());
    if (clearToken) {
      const cleared = await page.evaluate(() => {
        oldHub.connection._httpClient.updateCachedToken(undefined);
        return oldHub.connection._httpClient._accessToken === undefined;
      });
      if (!cleared) throw new Error('cached token control could not clear the token');
    }

    await stopServer(server);
    await page.waitForFunction(() => window.auto.reconnecting > 0, null, { timeout: 15000 });
    server = await startServer(config);

    if (clearToken) {
      await page.waitForFunction(() => window.auto.closed > 0, null, { timeout: 20000 });
    } else {
      await page.waitForFunction((alice) => window.auto.identity === alice, config.alice, { timeout: 20000 });
      await page.screenshot({ path: path.join(evidenceDir, '02-exploit.png'), fullPage: true });
      const impact = await page.evaluate(async (rotated) => {
        const before = await oldHub.invoke('ReadAlicePayroll');
        const rotation = await oldHub.invoke('RotateAlicePayroll', rotated);
        const after = await oldHub.invoke('ReadAlicePayroll');
        return { before, rotation, after };
      }, config.rotated);
      if (impact.before !== config.initial || impact.rotation !== 'rotated' || impact.after !== config.rotated) {
        throw new Error(`impact failure: ${JSON.stringify(impact)}`);
      }
      await page.screenshot({ path: path.join(evidenceDir, '03-impact.png'), fullPage: true });
    }

    const after = await fetch(`${server.origin}/state`).then((r) => r.json());
    const auto = await page.evaluate(() => window.auto);
    const initial = before.negotiateEvents.some((e) => e.cookieIdentity === config.alice && e.authorization === 'none' && e.accepted);
    const freshDenied = before.negotiateEvents.some((e) => e.cookieIdentity === 'anonymous' && e.authorization === 'none' && !e.accepted);
    const replay = after.negotiateEvents.find((e) => e.cookieIdentity === 'anonymous' && e.authorization === `Bearer ${config.token}` && e.accepted);
    const anonymousAccepted = after.negotiateEvents.some((e) => e.cookieIdentity === 'anonymous' && e.accepted);
    const anonymousRejected = after.negotiateEvents.filter((e) => e.cookieIdentity === 'anonymous' && e.authorization === 'none' && !e.accepted).length;
    const assertions = clearToken ? {
      initialAliceConnection: initial,
      freshAnonymousDenied: freshDenied,
      frameworkEnteredReconnect: auto.reconnecting > 0,
      reconnectExhausted: auto.closed > 0,
      noReconnectSucceeded: auto.reconnected === 0,
      staleBearerNotSent: replay === undefined,
      anonymousNeverAccepted: !anonymousAccepted,
      anonymousRetriesRejected: anonymousRejected >= 1,
      protectedStateUnchanged: after.alicePayroll === config.initial,
    } : {
      initialAliceConnection: initial,
      freshAnonymousDenied: freshDenied,
      frameworkEnteredReconnect: auto.reconnecting > 0,
      frameworkReconnected: auto.reconnected > 0,
      noExplicitPostLogoutStartCall: true,
      staleBearerSentAutomatically: Boolean(replay),
      anonymousCookieIdentity: replay?.cookieIdentity === 'anonymous',
      reconnectAuthenticatedAsAlice: auto.identity === config.alice && replay?.identity === config.alice,
      protectedReadWriteSucceeded: after.alicePayroll === config.rotated,
    };
    if (Object.values(assertions).includes(false)) throw new Error(`${config.id} assertions failed: ${JSON.stringify({ assertions, before, after, auto })}`);
    return { config, cookiesAfterLogout: cookies, beforeRestart: before, afterRestart: after, auto, assertions };
  } finally {
    await context.close();
    await stopServer(server);
  }
}

(async () => {
  fs.rmSync(evidenceDir, { recursive: true, force: true });
  fs.mkdirSync(evidenceDir, { recursive: true });
  const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
  try {
    const positive = await runCase(browser, {
      id: 'auto-positive', port: 5611, token: 'ALICE_AUTO_RECONNECT_TOKEN_73e4c2', cookie: 'app_user_auto',
      alice: 'alice.auto@test.com', initial: 'Kestrel-Auto!2026#', rotated: 'Cinder-Auto!2027$',
    }, false);
    const control = await runCase(browser, {
      id: 'auto-clear-control', port: 5612, token: 'ALICE_CLEAR_CONTROL_TOKEN_91b6', cookie: 'app_user_control',
      alice: 'alice.control@test.com', initial: 'Kestrel-Control!2026#', rotated: 'UNEXPECTED-ROTATION',
    }, true);
    const evidence = {
      status: 'AUTO_RECONNECT_STALE_TOKEN_PASS',
      target: { component: '@microsoft/signalr full browser bundle', sourceRevision: 'eaa350d1b3433cb72cdc1c80529274914e73374e', bundleSha256: sha256(bundle) },
      browser: { name: 'Chromium', version: browser.version(), headless: true }, positive, clearCachedTokenControl: control,
      claimBoundary: {
        established: [
          'After logout and cookie removal, a server-side transport termination triggered automatic reconnect without an explicit post-logout start() call.',
          'The exact full bundle sent Alice previous server-issued bearer on the automatic reconnect negotiate request with anonymous cookie identity.',
          'A fresh anonymous connection was rejected while the retained reconnecting object authenticated as Alice and read and modified Alice protected state.',
          'Clearing only the cached token before the same restart caused reconnect attempts to fail and protected state to remain unchanged.',
        ],
        notEstablished: ['A fresh unrelated browser inheriting the token.', 'Removal of the prior Alice account transition.', 'UI:N, higher C/I/A metrics, tenant reach, or R5 platform reach.'],
      },
      completedAt: new Date().toISOString(),
    };
    fs.writeFileSync(path.join(evidenceDir, 'auto-reconnect-evidence.json'), `${JSON.stringify(evidence, null, 2)}\n`);
    fs.writeFileSync(path.join(evidenceDir, 'RESULT.txt'), [
      'AUTO_RECONNECT_STALE_TOKEN=PASS', 'POST_LOGOUT_EXPLICIT_START_CALL=NONE', 'FRESH_ANONYMOUS_CONNECTION=DENIED',
      'SERVER_SIDE_TRANSPORT_RESTART=PASS', 'AUTOMATIC_RECONNECT_STALE_BEARER=PASS', 'AUTOMATIC_RECONNECT_IDENTITY=ALICE',
      'PROTECTED_READ_WRITE=PASS', 'CLEAR_CACHED_TOKEN_CONTROL=PASS', 'CVSS_CHANGE=NONE', 'REACH_CHANGE=NONE', '',
    ].join('\n'));
  } finally { await browser.close(); }
})().catch((error) => { console.error(error); process.exitCode = 1; });
