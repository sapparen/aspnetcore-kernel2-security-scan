'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { chromium } = require('playwright');

const APP = process.env.APP_URL || 'http://127.0.0.1:5055';
const EVIDENCE_DIR = process.env.SIGNALR_EVIDENCE_DIR || path.join(__dirname, 'evidence');
fs.mkdirSync(EVIDENCE_DIR, { recursive: true });

const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function assert(condition, message) {
  if (!condition) {
    throw new Error(`ASSERTION_FAILED: ${message}`);
  }
}

(async () => {
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext();
  const page = await context.newPage();
  const network = [];
  const browserConsole = [];
  let currentStage = 'setup';
  await page.exposeFunction('reportStage', (stage) => { currentStage = stage; });

  page.on('console', (message) => browserConsole.push({ type: message.type(), text: message.text() }));
  page.on('request', async (request) => {
    const url = request.url();
    if (!url.includes('/negotiate')) return;
    const stage = currentStage;
    const headers = await request.allHeaders();
    const bearer = (headers.authorization || '').replace(/^Bearer\s+/i, '');
    network.push({
      phase: 'request',
      url,
      method: request.method(),
      authorizationSha256: bearer ? sha256(bearer) : null,
      cookiePresent: Boolean(headers.cookie),
      stage,
    });
  });
  page.on('response', async (response) => {
    const url = response.url();
    if (!url.includes('/negotiate')) return;
    network.push({ phase: 'response', url, status: response.status(), stage: currentStage });
  });

  await page.goto(APP, { waitUntil: 'domcontentloaded' });
  await page.addScriptTag({ url: `${APP}/signalr.js` });
  await page.evaluate(() => fetch('/reset', { method: 'POST' }));

  const result = await page.evaluate(async () => {
    const events = [];
    const call = async (url) => {
      const response = await fetch(url, { method: 'POST' });
      return { status: response.status, body: await response.text() };
    };
    const startOutcome = async (connection, label) => {
      try {
        await connection.start();
        events.push({ label, ok: true, state: connection.state });
        return { ok: true };
      } catch (error) {
        events.push({ label, ok: false, error: String(error), state: connection.state });
        return { ok: false, error: String(error) };
      }
    };
    const build = (url, options) => {
      const resolvedUrl = new URL(url, window.location.origin).toString();
      return new signalR.HubConnectionBuilder()
      .withUrl(resolvedUrl, options)
      .configureLogging(signalR.LogLevel.Trace)
      .build();
    };

    await call('/login/alice');
    await window.reportStage('protected-alice-start');
    const protectedConnection = build('/protected');
    const aliceStart = await startOutcome(protectedConnection, 'protected-alice-start');
    if (aliceStart.ok) await protectedConnection.stop();

    await call('/logout');
    await window.reportStage('protected-retained-after-logout');
    const cookieAfterLogout = document.cookie;
    const retainedAnonymous = await startOutcome(protectedConnection, 'protected-retained-after-logout');

    await window.reportStage('protected-fresh-anonymous');
    const freshAnonymousConnection = build('/protected');
    const freshAnonymous = await startOutcome(freshAnonymousConnection, 'protected-fresh-anonymous');
    if (freshAnonymous.ok) await freshAnonymousConnection.stop();

    await call('/login/robert');
    await window.reportStage('protected-retained-robert');
    const retainedRobert = await startOutcome(protectedConnection, 'protected-retained-robert');
    if (retainedRobert.ok) await protectedConnection.stop();

    await window.reportStage('protected-fresh-robert');
    const freshRobertConnection = build('/protected');
    const freshRobert = await startOutcome(freshRobertConnection, 'protected-fresh-robert');
    if (freshRobert.ok) await freshRobertConnection.stop();

    await call('/logout');
    await call('/login/alice');
    await window.reportStage('public-alice-start');
    const publicConnection = build('/public');
    const publicAlice = await startOutcome(publicConnection, 'public-alice-start');
    if (publicAlice.ok) await publicConnection.stop();
    await call('/logout');
    await window.reportStage('public-retained-after-logout');
    const publicRetainedAnonymous = await startOutcome(publicConnection, 'public-retained-after-logout');
    if (publicRetainedAnonymous.ok) await publicConnection.stop();

    await window.reportStage('emulator-invalid-token-control');
    const invalidDirect = build(
      'http://127.0.0.1:8888/client/?hub=native-public',
      { accessTokenFactory: () => 'invalid.jwt.token' });
    const invalidResult = await startOutcome(invalidDirect, 'emulator-invalid-token-control');
    if (invalidResult.ok) await invalidDirect.stop();

    return {
      events,
      cookieAfterLogout,
      aliceStart,
      retainedAnonymous,
      freshAnonymous,
      retainedRobert,
      freshRobert,
      publicAlice,
      publicRetainedAnonymous,
      invalidResult,
    };
  });

  await delay(500);
  const records = await (await context.request.get(`${APP}/records`)).json();

  const protectedRecords = records.filter((record) => record.path === '/protected/negotiate');
  const publicRecords = records.filter((record) => record.path === '/public/negotiate');

  assert(result.aliceStart.ok, 'Alice must connect through the protected native topology');
  assert(!result.retainedAnonymous.ok, 'Retained protected connection must fail after logout');
  assert(!result.freshAnonymous.ok, 'Fresh anonymous protected connection must fail');
  assert(result.retainedRobert.ok, 'Retained connection must reconnect as Robert after Robert login');
  assert(result.freshRobert.ok, 'Fresh Robert connection control must succeed');
  assert(result.publicAlice.ok, 'Alice must connect through the public native topology');
  assert(result.publicRetainedAnonymous.ok, 'Public topology must reconnect as anonymous after logout');

  const aliceProtected = protectedRecords.find((r) => r.sessionUser === 'alice' && r.statusCode === 200);
  const logoutProtected = protectedRecords.find((r) => r.sessionUser === null && r.incomingTokenUser === 'alice' && r.statusCode === 401);
  const freshAnonymousProtected = protectedRecords.find((r) => r.sessionUser === null && r.incomingTokenSha256 === null && r.statusCode === 401);
  const robertRetained = protectedRecords.find((r) => r.sessionUser === 'robert' && r.incomingTokenUser === 'alice' && r.issuedUser === 'robert' && r.statusCode === 200);
  const robertFresh = protectedRecords.find((r) => r.sessionUser === 'robert' && r.incomingTokenSha256 === null && r.issuedUser === 'robert' && r.statusCode === 200);
  const alicePublic = publicRecords.find((r) => r.sessionUser === 'alice' && r.issuedUser === 'alice');
  const anonymousPublic = publicRecords.find((r) => r.sessionUser === null && r.incomingTokenUser === 'alice' && r.issuedUser === null && r.statusCode === 200);

  assert(aliceProtected, 'Protected Alice negotiate record missing');
  assert(logoutProtected, 'Native protected logout record did not show stale Alice token rejected');
  assert(freshAnonymousProtected, 'Fresh anonymous protected control missing');
  assert(robertRetained, 'Robert retained record did not show stale Alice token replaced by Robert token');
  assert(robertFresh, 'Fresh Robert control missing');
  assert(alicePublic, 'Public Alice negotiate record missing');
  assert(anonymousPublic, 'Public anonymous record did not show stale Alice token replaced by anonymous token');
  assert(robertRetained.issuedTokenSha256 !== robertRetained.incomingTokenSha256, 'Robert token must differ from incoming Alice token');
  assert(anonymousPublic.issuedTokenSha256 !== anonymousPublic.incomingTokenSha256, 'Anonymous token must differ from incoming Alice token');

  assert(!result.invalidResult.ok, 'Invalid-token emulator control must fail');
  const invalidResponses = network.filter((entry) => entry.phase === 'response' && entry.stage === 'emulator-invalid-token-control');
  assert(invalidResponses.some((entry) => entry.status === 401), 'Invalid-token emulator control must receive HTTP 401');

  const serviceRequests = network.filter((entry) => entry.phase === 'request' && entry.url.includes('127.0.0.1:8888/client/negotiate'));
  const aliceService = serviceRequests.find((entry) => entry.stage === 'protected-alice-start');
  const logoutService = serviceRequests.find((entry) => entry.stage === 'protected-retained-after-logout');
  const robertService = serviceRequests.find((entry) => entry.stage === 'protected-retained-robert');
  const publicAliceService = serviceRequests.find((entry) => entry.stage === 'public-alice-start');
  const publicAnonymousService = serviceRequests.find((entry) => entry.stage === 'public-retained-after-logout');
  assert(aliceService?.authorizationSha256 === aliceProtected.issuedTokenSha256, 'Emulator did not receive the issued Alice token');
  assert(!logoutService, 'Protected logout path must stop at the application negotiate endpoint');
  assert(robertService?.authorizationSha256 === robertRetained.issuedTokenSha256, 'Emulator did not receive the issued Robert token');
  assert(robertService.authorizationSha256 !== robertRetained.incomingTokenSha256, 'Emulator received stale Alice token instead of Robert replacement');
  assert(publicAliceService?.authorizationSha256 === alicePublic.issuedTokenSha256, 'Emulator did not receive the public Alice token');
  assert(publicAnonymousService?.authorizationSha256 === anonymousPublic.issuedTokenSha256, 'Emulator did not receive the replacement anonymous token');
  assert(publicAnonymousService.authorizationSha256 !== anonymousPublic.incomingTokenSha256, 'Emulator received stale Alice token instead of anonymous replacement');

  const evidence = {
    verdict: 'NO_NATIVE_UPLIFT',
    conclusion: 'The exact client sends the cached Azure service token to the application negotiate endpoint, but a protected endpoint rejects it without the application session; a new authenticated negotiate replaces it with the current user token; and an anonymous-compatible negotiate replaces it with an anonymous token before the emulator transport is created.',
    result,
    records,
    network,
    browserConsole,
    controls: {
      protectedLogoutRejected: true,
      freshAnonymousRejected: true,
      robertReplacementAcceptedByEmulator: true,
      publicAnonymousReplacementAcceptedByEmulator: true,
      invalidTokenRejectedByEmulator: true,
    },
  };

  fs.writeFileSync(path.join(EVIDENCE_DIR, 'azure-native-evidence.json'), JSON.stringify(evidence, null, 2));
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'RESULT.txt'), [
    'RESULT=PASS',
    'VERDICT=NO_NATIVE_UPLIFT',
    `PROTECTED_RECORDS=${protectedRecords.length}`,
    `PUBLIC_RECORDS=${publicRecords.length}`,
    `NETWORK_EVENTS=${network.length}`,
    'STALE_ALICE_AT_APP_NEGOTIATE=YES',
    'STALE_ALICE_ACCEPTED_AFTER_LOGOUT=NO',
    'ROBERT_REPLACEMENT_TOKEN_ACCEPTED_BY_EMULATOR=YES',
    'ANONYMOUS_REPLACEMENT_TOKEN_ACCEPTED_BY_EMULATOR=YES',
    'INVALID_TOKEN_REJECTED_BY_EMULATOR=YES',
    '',
  ].join('\n'));

  await browser.close();
  console.log(JSON.stringify({ result: 'PASS', verdict: evidence.verdict, records: records.length, network: network.length }));
})().catch((error) => {
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'RESULT.txt'), `RESULT=FAIL\nERROR=${error.stack || error}\n`);
  console.error(error);
  process.exit(1);
});
