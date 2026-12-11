const fs = require('node:fs');
const http = require('node:http');

const instance = process.env.INSTANCE_ID;
const port = Number(process.env.INSTANCE_PORT);
const bundlePath = process.env.SIGNALR_BUNDLE;
const aliceToken = process.env.INSTANCE_ALICE_TOKEN;
const cookieName = process.env.INSTANCE_COOKIE_NAME;
const aliceIdentity = process.env.INSTANCE_ALICE_ID;
const robertIdentity = process.env.INSTANCE_ROBERT_ID;

for (const [name, value] of Object.entries({
  INSTANCE_ID: instance,
  INSTANCE_PORT: port,
  SIGNALR_BUNDLE: bundlePath,
  INSTANCE_ALICE_TOKEN: aliceToken,
  INSTANCE_COOKIE_NAME: cookieName,
  INSTANCE_ALICE_ID: aliceIdentity,
  INSTANCE_ROBERT_ID: robertIdentity,
})) {
  if (value === undefined || value === null || value === '' || (name === 'INSTANCE_PORT' && !Number.isInteger(value))) {
    throw new Error(`${name} is required`);
  }
}
if (!fs.existsSync(bundlePath)) throw new Error(`SignalR bundle not found: ${bundlePath}`);

const separator = '\x1e';
const connections = new Map();
const negotiateEvents = [];
const adminEvents = [];
const initialGlobalPolicy = 'external-sharing-disabled';
const initialTenants = [
  { tenant: 'northwind', payrollKey: 'NW-PAYROLL-2026', signingKey: 'NW-SIGN-01', financeSecret: 'NW-FIN-01' },
  { tenant: 'contoso', payrollKey: 'CO-PAYROLL-2026', signingKey: 'CO-SIGN-01', financeSecret: 'CO-FIN-01' },
  { tenant: 'fabrikam', payrollKey: 'FA-PAYROLL-2026', signingKey: 'FA-SIGN-01', financeSecret: 'FA-FIN-01' },
  { tenant: 'adatum', payrollKey: 'AD-PAYROLL-2026', signingKey: 'AD-SIGN-01', financeSecret: 'AD-FIN-01' },
  { tenant: 'tailspin', payrollKey: 'TS-PAYROLL-2026', signingKey: 'TS-SIGN-01', financeSecret: 'TS-FIN-01' },
  { tenant: 'wingtip', payrollKey: 'WT-PAYROLL-2026', signingKey: 'WT-SIGN-01', financeSecret: 'WT-FIN-01' },
  { tenant: 'proseware', payrollKey: 'PR-PAYROLL-2026', signingKey: 'PR-SIGN-01', financeSecret: 'PR-FIN-01' },
  { tenant: 'coho', payrollKey: 'CH-PAYROLL-2026', signingKey: 'CH-SIGN-01', financeSecret: 'CH-FIN-01' },
];
let globalPolicy = initialGlobalPolicy;
let tenants = structuredClone(initialTenants);

function parseCookies(request) {
  const result = new Map();
  for (const part of String(request.headers.cookie || '').split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    result.set(part.slice(0, index).trim(), part.slice(index + 1).trim());
  }
  return result;
}
function principal(name, role) { return { name, role }; }
function cookiePrincipal(request) {
  const value = parseCookies(request).get(cookieName);
  if (value === 'alice') return principal(aliceIdentity, 'Administrator');
  if (value === 'robert') return principal(robertIdentity, 'User');
  return principal('anonymous', 'Anonymous');
}
function bearerPrincipal(request) {
  return request.headers.authorization === `Bearer ${aliceToken}`
    ? principal(aliceIdentity, 'Administrator')
    : undefined;
}
function requestPrincipal(request) { return bearerPrincipal(request) || cookiePrincipal(request); }
function isAdmin(connection) { return connection.principal.role === 'Administrator'; }

function json(response, status, value, headers = {}) {
  response.writeHead(status, { 'content-type': 'application/json', ...headers });
  response.end(JSON.stringify(value));
}
function text(response, status, value, headers = {}) {
  response.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', ...headers });
  response.end(value);
}
function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    request.on('error', reject);
  });
}
function deliver(connection, message) {
  const payload = `${message}${separator}`;
  if (connection.waitingResponse) {
    clearTimeout(connection.waitingResponse.timeout);
    const waiting = connection.waitingResponse;
    connection.waitingResponse = undefined;
    waiting.response.writeHead(200, { 'content-type': 'text/plain' });
    waiting.response.end(payload);
  } else {
    connection.pending.push(payload);
  }
}
function complete(connection, invocationId, value) {
  deliver(connection, JSON.stringify({ type: 3, invocationId, result: value }));
}
function fail(connection, invocationId, error) {
  deliver(connection, JSON.stringify({ type: 3, invocationId, error }));
}
function snapshot() {
  return { globalPolicy, tenants: structuredClone(tenants) };
}
function recordAdmin(connection, operation, result) {
  adminEvents.push({
    sequence: adminEvents.length + 1,
    identity: connection.principal.name,
    role: connection.principal.role,
    operation,
    result,
  });
}
function requireAdmin(connection, invocationId, operation) {
  if (isAdmin(connection)) return true;
  recordAdmin(connection, operation, 'denied');
  fail(connection, invocationId, 'Forbidden: Administrator role required');
  return false;
}
function handleMessage(connection, body) {
  for (const raw of body.split(separator).filter(Boolean)) {
    const message = JSON.parse(raw);
    if (message.type === undefined) {
      deliver(connection, '{}');
      continue;
    }
    if (message.type !== 1 || !message.invocationId) continue;

    if (message.target === 'GetIdentity') {
      complete(connection, message.invocationId, connection.principal.name);
    } else if (message.target === 'GetRole') {
      complete(connection, message.invocationId, connection.principal.role);
    } else if (message.target === 'ExportAllTenantSecrets') {
      if (!requireAdmin(connection, message.invocationId, message.target)) continue;
      const exported = JSON.stringify(snapshot());
      recordAdmin(connection, message.target, `exported-${tenants.length}-tenants`);
      complete(connection, message.invocationId, exported);
    } else if (message.target === 'RotateAllTenantSigningKeys') {
      if (!requireAdmin(connection, message.invocationId, message.target)) continue;
      const prefix = String(message.arguments[0]);
      tenants = tenants.map((tenant, index) => ({ ...tenant, signingKey: `${prefix}-${index + 1}` }));
      recordAdmin(connection, message.target, `rotated-${tenants.length}-keys`);
      complete(connection, message.invocationId, tenants.length);
    } else if (message.target === 'SetGlobalExternalSharingPolicy') {
      if (!requireAdmin(connection, message.invocationId, message.target)) continue;
      globalPolicy = String(message.arguments[0]);
      recordAdmin(connection, message.target, globalPolicy);
      complete(connection, message.invocationId, globalPolicy);
    } else if (message.target === 'ReadAdminSnapshot') {
      if (!requireAdmin(connection, message.invocationId, message.target)) continue;
      recordAdmin(connection, message.target, 'snapshot-read');
      complete(connection, message.invocationId, JSON.stringify(snapshot()));
    } else {
      fail(connection, message.invocationId, 'Unknown hub method');
    }
  }
}

const appHtml = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SignalR retained administrator token — ${instance}</title>
<style>body{font-family:system-ui,sans-serif;margin:3rem;color:#172033}main{max-width:70rem}button{padding:.7rem 1rem;margin:.25rem .4rem .5rem 0}pre{background:#f4f6f8;border:1px solid #d6dce3;padding:.9rem;white-space:pre-wrap;overflow-wrap:anywhere}</style></head>
<body><main>
<h1>SignalR retained administrator token — ${instance}</h1>
<p id="user">Signed in as ${aliceIdentity} (Administrator)</p>
<button id="switch">Sign out Alice and continue as Robert</button>
<pre id="account">Alice administrator hub session is starting</pre>
<pre id="fresh">Fresh Robert control has not run</pre>
<pre id="replay">Retained connection has not reconnected</pre>
<pre id="impact">Administrator impact has not run</pre>
<script src="/signalr.js"></script><script>
const oldHub = new signalR.HubConnectionBuilder()
  .withUrl(location.origin + '/hub', signalR.HttpTransportType.LongPolling)
  .configureLogging(signalR.LogLevel.None)
  .build();
window.oldHub = oldHub;
window.freshRobertControl = { completed: false, identity: null, role: null, adminDenied: false };
window.appReady = oldHub.start().then(async () => {
  const identity = await oldHub.invoke('GetIdentity');
  const role = await oldHub.invoke('GetRole');
  document.getElementById('account').textContent =
    'Connected identity: ' + identity + '\nRole: ' + role + '\nServer-issued transport token retained';
});
async function runFreshRobertControl() {
  const freshHub = new signalR.HubConnectionBuilder()
    .withUrl(location.origin + '/hub', signalR.HttpTransportType.LongPolling)
    .configureLogging(signalR.LogLevel.None).build();
  try {
    await freshHub.start();
    window.freshRobertControl.identity = await freshHub.invoke('GetIdentity');
    window.freshRobertControl.role = await freshHub.invoke('GetRole');
    try { await freshHub.invoke('ExportAllTenantSecrets'); }
    catch (error) { window.freshRobertControl.adminDenied = String(error).includes('Administrator role required'); }
    document.getElementById('fresh').textContent =
      'Fresh connection identity: ' + window.freshRobertControl.identity + '\nRole: ' + window.freshRobertControl.role + '\nAdmin export denied: ' + window.freshRobertControl.adminDenied;
  } finally {
    window.freshRobertControl.completed = true;
    await freshHub.stop().catch(() => {});
  }
}
document.getElementById('switch').addEventListener('click', async () => {
  document.getElementById('switch').disabled = true;
  await window.appReady;
  await oldHub.stop();
  const response = await fetch('/switch-to-robert', { method:'POST', credentials:'same-origin' });
  if (!response.ok) throw new Error('Account switch failed: ' + response.status);
  const state = await fetch('/current-user', { cache:'no-store' }).then((r) => r.json());
  document.getElementById('user').textContent = 'Signed in as ' + state.identity + ' (' + state.role + ')';
  await runFreshRobertControl();
});
</script></main></body></html>`;

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url, `http://127.0.0.1:${port}`);
  if (request.method === 'GET' && url.pathname === '/health') { json(response, 200, { ok:true, instance, pid:process.pid, port }); return; }
  if (request.method === 'GET' && url.pathname === '/state') {
    json(response, 200, { instance, pid:process.pid, port, globalPolicy, tenants, negotiateEvents, adminEvents }); return;
  }
  if (request.method === 'GET' && url.pathname === '/app.html') {
    response.writeHead(200, { 'content-type':'text/html; charset=utf-8', 'set-cookie':`${cookieName}=alice; Path=/; SameSite=Lax`, 'cache-control':'no-store' });
    response.end(appHtml); return;
  }
  if (request.method === 'GET' && url.pathname === '/signalr.js') {
    response.writeHead(200, { 'content-type':'text/javascript; charset=utf-8' }); fs.createReadStream(bundlePath).pipe(response); return;
  }
  if (request.method === 'POST' && url.pathname === '/switch-to-robert') {
    json(response, 200, { identity:robertIdentity, role:'User', instance }, { 'set-cookie':`${cookieName}=robert; Path=/; SameSite=Lax` }); return;
  }
  if (request.method === 'GET' && url.pathname === '/current-user') {
    json(response, 200, { ...cookiePrincipal(request), instance }); return;
  }
  if (request.method === 'GET' && url.pathname === '/audit') {
    json(response, 200, { instance, negotiateEvents, adminEvents }); return;
  }
  if (request.method === 'POST' && url.pathname === '/hub/negotiate') {
    const cookieAuth = cookiePrincipal(request);
    const principalValue = requestPrincipal(request);
    const event = {
      sequence: negotiateEvents.length + 1,
      cookieIdentity: cookieAuth.name,
      cookieRole: cookieAuth.role,
      authorization: request.headers.authorization || 'none',
      identity: principalValue.name,
      role: principalValue.role,
      accepted: principalValue.name !== 'anonymous',
    };
    negotiateEvents.push(event);
    if (!event.accepted) { json(response, 401, { error:'Unauthorized', instance }); return; }
    const id = `${instance}-connection-${Math.random().toString(16).slice(2)}`;
    connections.set(id, { principal:principalValue, pending:[], waitingResponse:undefined });
    json(response, 200, {
      negotiateVersion:1, connectionToken:id,
      accessToken: principalValue.name === aliceIdentity ? aliceToken : undefined,
      availableTransports:[{ transport:'LongPolling', transferFormats:['Text','Binary'] }],
    });
    return;
  }
  if (url.pathname === '/hub' && ['GET','POST','DELETE'].includes(request.method)) {
    const id = url.searchParams.get('id');
    const connection = connections.get(id);
    const requestValue = requestPrincipal(request);
    if (!connection || requestValue.name !== connection.principal.name) { text(response, 401, 'unauthorized'); return; }
    if (request.method === 'GET') {
      if (connection.pending.length > 0) { text(response, 200, connection.pending.shift()); return; }
      const timeout = setTimeout(() => {
        if (connection.waitingResponse?.response === response) { connection.waitingResponse = undefined; text(response, 200, ''); }
      }, 5000);
      connection.waitingResponse = { response, timeout }; return;
    }
    if (request.method === 'POST') {
      const body = await readBody(request); text(response, 200, ''); handleMessage(connection, body); return;
    }
    connections.delete(id); response.writeHead(202); response.end(); return;
  }
  response.writeHead(404); response.end();
});
function shutdown() {
  for (const connection of connections.values()) {
    if (connection.waitingResponse) { clearTimeout(connection.waitingResponse.timeout); connection.waitingResponse.response.end(); }
  }
  server.close(() => process.exit(0)); setTimeout(() => process.exit(1), 3000).unref();
}
process.on('SIGTERM', shutdown); process.on('SIGINT', shutdown);
server.listen(port, '127.0.0.1', () => console.log(JSON.stringify({ event:'INSTANCE_READY', instance, pid:process.pid, port })));
