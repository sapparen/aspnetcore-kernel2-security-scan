const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { chromium } = require('playwright');

const root = __dirname;
const bundlePath = process.env.SIGNALR_BUNDLE;
const evidenceDir = path.resolve(process.env.SIGNALR_EVIDENCE_DIR || path.join(root, 'evidence'));
if (!bundlePath || !fs.existsSync(bundlePath)) throw new Error('SIGNALR_BUNDLE must point to the pinned browser bundle');

const instances = [
  {
    id: 'alpha',
    port: 5411,
    token: 'ALPHA_ALICE_SESSION_TOKEN_73e4c2',
    cookieName: 'app_user_alpha',
    aliceIdentity: 'alice-alpha@test.com',
    initialPayroll: 'Kestrel-Alpha!2026#',
    rotatedPayroll: 'Cinder-Alpha!2027$',
  },
  {
    id: 'beta',
    port: 5422,
    token: 'BETA_ALICE_SESSION_TOKEN_91b6d4',
    cookieName: 'app_user_beta',
    aliceIdentity: 'alice-beta@test.com',
    initialPayroll: 'Kestrel-Beta!2026#',
    rotatedPayroll: 'Cinder-Beta!2027$',
  },
];

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

async function waitForHealth(origin, child) {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    if (child.exitCode !== null) throw new Error(`${origin} exited early with ${child.exitCode}`);
    try {
      const response = await fetch(`${origin}/health`);
      if (response.ok) return response.json();
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`Timed out waiting for ${origin}`);
}

async function stopChild(item) {
  if (!item) return;
  if (item.child.exitCode === null) {
    item.child.kill('SIGTERM');
    await Promise.race([
      new Promise((resolve) => item.child.once('exit', resolve)),
      new Promise((resolve) => setTimeout(resolve, 4000)),
    ]);
    if (item.child.exitCode === null) item.child.kill('SIGKILL');
  }
  await new Promise((resolve) => item.stream.end(resolve));
}

async function negotiate(origin, token) {
  const headers = token ? { authorization: `Bearer ${token}` } : {};
  const response = await fetch(`${origin}/hub/negotiate?negotiateVersion=1`, { method: 'POST', headers });
  const body = await response.text();
  return { status: response.status, body };
}

async function validateInstance(browser, instance) {
  const origin = `http://127.0.0.1:${instance.port}`;
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  try {
    await page.goto(`${origin}/app.html`, { waitUntil: 'networkidle' });
    await page.waitForFunction(() => document.getElementById('account')?.textContent.includes('Alice hub session connected'));
    await page.screenshot({ path: path.join(evidenceDir, `${instance.id}-01-start.png`), fullPage: true });

    await page.click('#logout');
    await page.waitForFunction(() => document.getElementById('fresh')?.textContent.includes('Fresh anonymous connection: denied'));
    const cookiesAfterLogout = await context.cookies(origin);
    const instanceCookie = cookiesAfterLogout.find((cookie) => cookie.name === instance.cookieName);

    await page.click('#restore');
    await page.waitForFunction(
      (identity) => document.getElementById('replay')?.textContent.includes(`Hub connection identity: ${identity}`),
      instance.aliceIdentity,
    );
    await page.screenshot({ path: path.join(evidenceDir, `${instance.id}-02-exploit.png`), fullPage: true });

    await page.click('#impact');
    await page.waitForFunction(
      (rotated) => document.getElementById('replay')?.textContent.includes(rotated),
      instance.rotatedPayroll,
    );
    await page.screenshot({ path: path.join(evidenceDir, `${instance.id}-03-impact.png`), fullPage: true });

    const state = await fetch(`${origin}/state`).then((response) => response.json());
    const freshDenied = await page.evaluate(() => window.freshAnonymousDenied === true);
    const initialEvent = state.negotiateEvents.find((event) =>
      event.cookieIdentity === instance.aliceIdentity &&
      event.authorization === 'none' &&
      event.identity === instance.aliceIdentity &&
      event.accepted === true);
    const anonymousDeniedEvent = state.negotiateEvents.find((event) =>
      event.cookieIdentity === 'anonymous' &&
      event.authorization === 'none' &&
      event.identity === 'anonymous' &&
      event.accepted === false);
    const staleReplayEvent = [...state.negotiateEvents].reverse().find((event) =>
      event.cookieIdentity === 'anonymous' &&
      event.authorization === `Bearer ${instance.token}` &&
      event.identity === instance.aliceIdentity &&
      event.accepted === true);

    const assertions = {
      aliceInitiallyConnected: Boolean(initialEvent),
      instanceCookieCleared: instanceCookie === undefined,
      freshAnonymousDenied: freshDenied && Boolean(anonymousDeniedEvent),
      retainedObjectSentOwnStaleToken: Boolean(staleReplayEvent),
      replayAuthenticatedAsOwnAlice: staleReplayEvent?.identity === instance.aliceIdentity,
      protectedPayrollReadAndRotated: state.alicePayroll === instance.rotatedPayroll,
      distinctInstanceState: state.instance === instance.id && state.port === instance.port,
    };
    if (Object.values(assertions).includes(false)) {
      throw new Error(`${instance.id} assertion failure: ${JSON.stringify({ assertions, state, cookiesAfterLogout })}`);
    }

    return {
      id: instance.id,
      origin,
      cookiesAfterLogout,
      state,
      assertions,
      screenshots: [
        `${instance.id}-01-start.png`,
        `${instance.id}-02-exploit.png`,
        `${instance.id}-03-impact.png`,
      ],
    };
  } finally {
    await context.close();
  }
}

(async () => {
  fs.rmSync(evidenceDir, { recursive: true, force: true });
  fs.mkdirSync(evidenceDir, { recursive: true });

  const children = [];
  for (const instance of instances) {
    const logPath = path.join(evidenceDir, `${instance.id}-server.log`);
    const stream = fs.createWriteStream(logPath);
    const child = spawn(process.execPath, [path.join(root, 'instance-server.cjs')], {
      cwd: root,
      env: {
        ...process.env,
        INSTANCE_ID: instance.id,
        INSTANCE_PORT: String(instance.port),
        INSTANCE_TOKEN: instance.token,
        INSTANCE_COOKIE_NAME: instance.cookieName,
        INSTANCE_ALICE_ID: instance.aliceIdentity,
        INSTANCE_INITIAL_PAYROLL: instance.initialPayroll,
        INSTANCE_ROTATED_PAYROLL: instance.rotatedPayroll,
        SIGNALR_BUNDLE: bundlePath,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout.pipe(stream);
    child.stderr.pipe(stream);
    children.push({ instance, child, stream, logPath });
  }

  const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
  try {
    const health = [];
    for (const item of children) {
      health.push(await waitForHealth(`http://127.0.0.1:${item.instance.port}`, item.child));
    }

    const alpha = await validateInstance(browser, instances[0]);
    const beta = await validateInstance(browser, instances[1]);

    const alphaOnBeta = await negotiate(beta.origin, instances[0].token);
    const betaOnAlpha = await negotiate(alpha.origin, instances[1].token);
    const alphaOnAlpha = await negotiate(alpha.origin, instances[0].token);
    const betaOnBeta = await negotiate(beta.origin, instances[1].token);
    const anonymousAlpha = await negotiate(alpha.origin, undefined);
    const anonymousBeta = await negotiate(beta.origin, undefined);

    const isolation = {
      distinctPids: health[0].pid !== health[1].pid,
      distinctPorts: health[0].port !== health[1].port,
      distinctTokens: instances[0].token !== instances[1].token,
      distinctCookieNames: instances[0].cookieName !== instances[1].cookieName,
      distinctAliceIdentities: instances[0].aliceIdentity !== instances[1].aliceIdentity,
      distinctInitialPayroll: instances[0].initialPayroll !== instances[1].initialPayroll,
      distinctRotatedPayroll: instances[0].rotatedPayroll !== instances[1].rotatedPayroll,
      alphaTokenRejectedByBeta: alphaOnBeta.status === 401,
      betaTokenRejectedByAlpha: betaOnAlpha.status === 401,
      alphaTokenAcceptedByAlpha: alphaOnAlpha.status === 200,
      betaTokenAcceptedByBeta: betaOnBeta.status === 200,
      freshAnonymousRejectedByAlpha: anonymousAlpha.status === 401,
      freshAnonymousRejectedByBeta: anonymousBeta.status === 401,
    };
    if (Object.values(isolation).includes(false)) {
      throw new Error(`Isolation failure: ${JSON.stringify({ isolation, alphaOnBeta, betaOnAlpha, alphaOnAlpha, betaOnBeta, anonymousAlpha, anonymousBeta })}`);
    }

    const evidence = {
      status: 'R4_MULTI_INSTANCE_GATE_PASS',
      target: {
        component: '@microsoft/signalr full browser bundle',
        sourceRevision: 'eaa350d1b3433cb72cdc1c80529274914e73374e',
        bundleSha256: sha256(bundlePath),
      },
      browser: { name: 'Chromium', version: browser.version(), headless: true },
      processes: health,
      instances: [alpha, beta],
      crossInstanceControls: { alphaOnBeta, betaOnAlpha, alphaOnAlpha, betaOnBeta, anonymousAlpha, anonymousBeta },
      isolation,
      claimBoundary: {
        established: [
          'The exact full SignalR browser bundle independently reused a previous user server-issued bearer token after logout in two isolated application processes.',
          'Each anonymous post-logout browser context was denied with a fresh connection, while its retained HubConnection authenticated as the source instance Alice identity and read and changed protected payroll state.',
          'Each instance used a distinct PID, port, cookie name, Alice identity, bearer token, initial payroll value, rotated payroll value, connection map, audit log, and process memory state.',
          'Each stale bearer was rejected by the other application instance.',
        ],
        notEstablished: [
          'One action automatically propagating across instances.',
          'A fresh unrelated browser inheriting the stale token.',
          'Remote attacker control over HubConnection.baseUrl.',
          'Tenant-boundary, shared-control-plane, Microsoft-hosted fleet, or platform-wide compromise.',
          'A higher CVSS Base vector than the existing 5.4 assessment.',
        ],
      },
      completedAt: new Date().toISOString(),
    };
    fs.writeFileSync(path.join(evidenceDir, 'r4-evidence.json'), `${JSON.stringify(evidence, null, 2)}\n`);
    fs.writeFileSync(path.join(evidenceDir, 'RESULT.txt'), [
      'R4_MULTI_INSTANCE_GATE=PASS',
      `ALPHA_PID=${health[0].pid}`,
      `BETA_PID=${health[1].pid}`,
      'ALPHA_FRESH_ANONYMOUS=DENIED',
      'BETA_FRESH_ANONYMOUS=DENIED',
      'ALPHA_STALE_REPLAY=PASS',
      'BETA_STALE_REPLAY=PASS',
      'RECIPROCAL_TOKEN_REJECTION=PASS',
      'CVSS_CHANGE=NONE',
      'REACH_UPGRADE=R2_APPLICATION_TO_R4_MULTI_INSTANCE',
      'R5_PLATFORM_WIDE=NOT_ESTABLISHED',
      '',
    ].join('\n'));
  } finally {
    await browser.close();
    for (const item of children) await stopChild(item);
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
