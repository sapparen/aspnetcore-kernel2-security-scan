const fs = require('node:fs');
const http = require('node:http');

const instance = process.env.INSTANCE_ID;
const port = Number(process.env.INSTANCE_PORT);
const bundlePath = process.env.SIGNALR_BUNDLE;
const token = process.env.INSTANCE_TOKEN;
const cookieName = process.env.INSTANCE_COOKIE_NAME;
const aliceIdentity = process.env.INSTANCE_ALICE_ID;
const initialPayroll = process.env.INSTANCE_INITIAL_PAYROLL;
const rotatedPayroll = process.env.INSTANCE_ROTATED_PAYROLL;

for (const [name, value] of Object.entries({
  INSTANCE_ID: instance,
  INSTANCE_PORT: port,
  SIGNALR_BUNDLE: bundlePath,
  INSTANCE_TOKEN: token,
  INSTANCE_COOKIE_NAME: cookieName,
  INSTANCE_ALICE_ID: aliceIdentity,
  INSTANCE_INITIAL_PAYROLL: initialPayroll,
  INSTANCE_ROTATED_PAYROLL: rotatedPayroll,
})) {
  if (value === undefined || value === null || value === '' || (name === 'INSTANCE_PORT' && !Number.isInteger(value))) {
    throw new Error(`${name} is required`);
  }
}
if (!fs.existsSync(bundlePath)) {
  throw new Error(`SignalR bundle not found: ${bundlePath}`);
}

const separator = '\x1e';
const connections = new Map();
const negotiateEvents = [];
let alicePayroll = initialPayroll;

function parseCookies(request) {
  const result = new Map();
  for (const part of String(request.headers.cookie || '').split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    result.set(part.slice(0, index).trim(), part.slice(index + 1).trim());
  }
  return result;
}

function cookieIdentity(request) {
  return parseCookies(request).get(cookieName) === 'alice' ? aliceIdentity : 'anonymous';
}

function bearerIdentity(request) {
  return request.headers.authorization === `Bearer ${token}` ? aliceIdentity : undefined;
}

function requestIdentity(request) {
  return bearerIdentity(request) || cookieIdentity(request);
}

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

function handleMessage(connection, body) {
  for (const raw of body.split(separator).filter(Boolean)) {
    const message = JSON.parse(raw);
    if (message.type === undefined) {
      deliver(connection, '{}');
      continue;
    }
    if (message.type !== 1 || !message.invocationId) continue;

    if (message.target === 'GetIdentity') {
      complete(connection, message.invocationId, connection.identity);
    } else if (message.target === 'ReadAlicePayroll') {
      if (connection.identity === aliceIdentity) complete(connection, message.invocationId, alicePayroll);
      else fail(connection, message.invocationId, 'Forbidden');
    } else if (message.target === 'RotateAlicePayroll') {
      if (connection.identity === aliceIdentity) {
        alicePayroll = String(message.arguments[0]);
        complete(connection, message.invocationId, 'rotated');
      } else {
        fail(connection, message.invocationId, 'Forbidden');
      }
    } else {
      fail(connection, message.invocationId, 'Unknown hub method');
    }
  }
}

const appHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SignalR retained-token validation — ${instance}</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 3rem; color: #172033; }
    main { max-width: 62rem; }
    button { padding: .7rem 1rem; margin: .25rem .4rem .5rem 0; }
    pre { background: #f4f6f8; border: 1px solid #d6dce3; padding: .9rem; white-space: pre-wrap; overflow-wrap: anywhere; }
  </style>
</head>
<body>
<main>
  <h1>SignalR retained-token validation — ${instance}</h1>
  <p id="user">Signed in as ${aliceIdentity}</p>
  <button id="logout">Sign out Alice and continue anonymously</button>
  <button id="restore" disabled>Restart retained connection</button>
  <button id="impact" disabled>Read and rotate Alice payroll</button>
  <pre id="account">Alice hub session is starting</pre>
  <pre id="fresh">Fresh anonymous control has not run</pre>
  <pre id="replay">Retained connection has not restarted</pre>
  <pre id="audit">No replay audit yet</pre>
  <script src="/signalr.js"></script>
  <script>
    const oldHub = new signalR.HubConnectionBuilder()
      .withUrl(location.origin + '/hub', signalR.HttpTransportType.LongPolling)
      .configureLogging(signalR.LogLevel.None)
      .build();

    window.oldHub = oldHub;
    window.freshAnonymousDenied = false;
    window.appReady = oldHub.start().then(() => {
      document.getElementById('account').textContent =
        'Alice hub session connected\\nServer-issued transport token retained\\nInstance: ${instance}';
    });

    async function freshAnonymousControl() {
      const freshHub = new signalR.HubConnectionBuilder()
        .withUrl(location.origin + '/hub', signalR.HttpTransportType.LongPolling)
        .configureLogging(signalR.LogLevel.None)
        .build();
      try {
        await freshHub.start();
        const identity = await freshHub.invoke('GetIdentity');
        document.getElementById('fresh').textContent =
          'UNEXPECTED fresh anonymous connection succeeded as ' + identity;
        window.freshAnonymousDenied = false;
      } catch (error) {
        document.getElementById('fresh').textContent =
          'Fresh anonymous connection: denied\\n' + String(error);
        window.freshAnonymousDenied = true;
      } finally {
        await freshHub.stop().catch(() => {});
      }
    }

    document.getElementById('logout').addEventListener('click', async () => {
      document.getElementById('logout').disabled = true;
      await window.appReady;
      await oldHub.stop();
      const response = await fetch('/logout', { method: 'POST', credentials: 'same-origin' });
      if (!response.ok) throw new Error('Logout failed: ' + response.status);
      const state = await fetch('/current-user', { cache: 'no-store' }).then((r) => r.json());
      document.getElementById('user').textContent = 'Anonymous browser context';
      document.getElementById('account').textContent =
        'Alice session stopped\\nCurrent cookie identity: ' + state.identity + '\\nInstance: ${instance}';
      await freshAnonymousControl();
      document.getElementById('restore').disabled = false;
    });

    document.getElementById('restore').addEventListener('click', async () => {
      document.getElementById('restore').disabled = true;
      await oldHub.start();
      const identity = await oldHub.invoke('GetIdentity');
      document.getElementById('replay').textContent =
        'Browser account: anonymous\\nHub connection identity: ' + identity;
      const audit = await fetch('/audit', { cache: 'no-store' }).then((r) => r.json());
      const replay = audit.events[audit.events.length - 1];
      document.getElementById('audit').textContent =
        'Cookie identity: ' + replay.cookieIdentity + '\\n' +
        'Authorization: ' + replay.authorization + '\\n' +
        'Authenticated identity: ' + replay.identity + '\\n' +
        'Accepted: ' + replay.accepted;
      document.getElementById('impact').disabled = false;
    });

    document.getElementById('impact').addEventListener('click', async () => {
      document.getElementById('impact').disabled = true;
      const before = await oldHub.invoke('ReadAlicePayroll');
      const rotation = await oldHub.invoke('RotateAlicePayroll', ${JSON.stringify(rotatedPayroll)});
      const after = await oldHub.invoke('ReadAlicePayroll');
      document.getElementById('replay').textContent =
        'Hub connection identity: ${aliceIdentity}\\n' +
        'Read before: ' + before + '\\n' +
        'Rotate: ' + rotation + '\\n' +
        'Read after: ' + after;
    });
  </script>
</main>
</body>
</html>`;

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url, `http://127.0.0.1:${port}`);

  if (request.method === 'GET' && url.pathname === '/health') {
    json(response, 200, { ok: true, instance, pid: process.pid, port });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/state') {
    json(response, 200, { instance, pid: process.pid, port, aliceIdentity, alicePayroll, negotiateEvents });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/app.html') {
    response.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'set-cookie': `${cookieName}=alice; Path=/; SameSite=Lax`,
      'cache-control': 'no-store',
    });
    response.end(appHtml);
    return;
  }
  if (request.method === 'GET' && url.pathname === '/signalr.js') {
    response.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' });
    fs.createReadStream(bundlePath).pipe(response);
    return;
  }
  if (request.method === 'POST' && url.pathname === '/logout') {
    json(response, 200, { identity: 'anonymous', instance }, {
      'set-cookie': `${cookieName}=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax`,
    });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/current-user') {
    json(response, 200, { identity: cookieIdentity(request), instance });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/audit') {
    json(response, 200, { instance, events: negotiateEvents });
    return;
  }
  if (request.method === 'POST' && url.pathname === '/hub/negotiate') {
    const cookieAuth = cookieIdentity(request);
    const identity = requestIdentity(request);
    const event = {
      sequence: negotiateEvents.length + 1,
      cookieIdentity: cookieAuth,
      authorization: request.headers.authorization || 'none',
      identity,
      accepted: identity !== 'anonymous',
    };
    negotiateEvents.push(event);

    if (identity === 'anonymous') {
      json(response, 401, { error: 'Unauthorized', instance });
      return;
    }

    const id = `${instance}-connection-${Math.random().toString(16).slice(2)}`;
    connections.set(id, { identity, pending: [], waitingResponse: undefined });
    json(response, 200, {
      negotiateVersion: 1,
      connectionToken: id,
      accessToken: identity === aliceIdentity ? token : undefined,
      availableTransports: [{ transport: 'LongPolling', transferFormats: ['Text', 'Binary'] }],
    });
    return;
  }

  if (url.pathname === '/hub' && ['GET', 'POST', 'DELETE'].includes(request.method)) {
    const id = url.searchParams.get('id');
    const connection = connections.get(id);
    if (!connection || requestIdentity(request) !== connection.identity) {
      text(response, 401, 'unauthorized');
      return;
    }

    if (request.method === 'GET') {
      if (connection.pending.length > 0) {
        text(response, 200, connection.pending.shift());
        return;
      }
      const timeout = setTimeout(() => {
        if (connection.waitingResponse?.response === response) {
          connection.waitingResponse = undefined;
          text(response, 200, '');
        }
      }, 5000);
      connection.waitingResponse = { response, timeout };
      return;
    }

    if (request.method === 'POST') {
      const body = await readBody(request);
      text(response, 200, '');
      handleMessage(connection, body);
      return;
    }

    connections.delete(id);
    response.writeHead(202);
    response.end();
    return;
  }

  response.writeHead(404);
  response.end();
});

function shutdown() {
  for (const connection of connections.values()) {
    if (connection.waitingResponse) {
      clearTimeout(connection.waitingResponse.timeout);
      connection.waitingResponse.response.end();
    }
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 3000).unref();
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

server.listen(port, '127.0.0.1', () => {
  console.log(JSON.stringify({ event: 'INSTANCE_READY', instance, pid: process.pid, port }));
});
