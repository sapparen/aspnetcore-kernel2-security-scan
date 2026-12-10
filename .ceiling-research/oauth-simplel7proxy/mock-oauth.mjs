import http from 'node:http';
import { URL, URLSearchParams } from 'node:url';

const host = '127.0.0.1';
const port = 7001;

function send(res, status, headers, body = '') {
  res.writeHead(status, headers);
  res.end(body);
}

function json(res, status, value) {
  send(res, status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  }, JSON.stringify(value));
}

function html(res, status, body) {
  send(res, status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }, body);
}

function readCookies(req) {
  return Object.fromEntries(
    String(req.headers.cookie ?? '')
      .split(';')
      .map(part => part.trim())
      .filter(Boolean)
      .map(part => {
        const index = part.indexOf('=');
        return index < 0
          ? [part, '']
          : [part.slice(0, index), decodeURIComponent(part.slice(index + 1))];
      }),
  );
}

function selectedAccount(req) {
  return readCookies(req).research_account === 'approved' ? 'approved' : 'outsider';
}

function identity(account) {
  return account === 'approved'
    ? {
        id: 9001002,
        login: 'approved-operator',
        name: 'Approved Operations User',
        avatar_url: 'https://avatars.invalid/approved.png',
      }
    : {
        id: 9001001,
        login: 'outsider-researcher',
        name: 'Outside Research Account',
        avatar_url: 'https://avatars.invalid/outsider.png',
      };
}

async function readBody(req) {
  let body = '';
  for await (const chunk of req) body += chunk;
  return body;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://${host}:${port}`);
  console.log(`${new Date().toISOString()} ${req.method} ${url.pathname}${url.search}`);

  if (url.pathname === '/health') {
    return send(res, 200, { 'content-type': 'text/plain' }, 'ok');
  }

  if (req.method === 'GET' && url.pathname === '/login/oauth/authorize') {
    const account = selectedAccount(req);
    const currentIdentity = identity(account);
    const redirectUri = url.searchParams.get('redirect_uri') ?? '';
    const state = url.searchParams.get('state') ?? '';
    const clientId = url.searchParams.get('client_id') ?? '';
    const approve = new URL('/approve', `http://${host}:${port}`);
    approve.searchParams.set('redirect_uri', redirectUri);
    approve.searchParams.set('state', state);
    approve.searchParams.set('account', account);

    return html(res, 200, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize application</title>
<style>
:root{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#1f2328;background:#f6f8fa}
body{margin:0}header{height:64px;background:#24292f;color:#fff;display:flex;align-items:center;padding:0 34px;font-weight:650}
main{max-width:520px;margin:72px auto;background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:30px;box-shadow:0 8px 24px rgba(140,149,159,.2)}
h1{font-size:24px;margin:0 0 12px}.account{border:1px solid #d8dee4;border-radius:8px;padding:16px;margin:22px 0;background:#f6f8fa}
.account strong{display:block;font-size:17px}.account span{color:#57606a}button{border:1px solid rgba(27,31,36,.15);border-radius:6px;background:#2da44e;color:white;padding:10px 18px;font-weight:650;cursor:pointer}
.meta{color:#57606a;font-size:13px;margin-top:22px}
</style></head>
<body><header>GitHub OAuth</header><main>
<h1>Authorize CompanionApp</h1>
<p>Continue with the selected GitHub account.</p>
<div class="account"><strong>${escapeHtml(currentIdentity.login)}</strong><span>Personal account</span></div>
<form method="get" action="${approve.pathname}">
<input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}">
<input type="hidden" name="state" value="${escapeHtml(state)}">
<input type="hidden" name="account" value="${escapeHtml(account)}">
<button type="submit">Authorize application</button>
</form>
<p class="meta">OAuth client: ${escapeHtml(clientId)}</p>
</main></body></html>`);
  }

  if (req.method === 'GET' && url.pathname === '/approve') {
    const redirectUri = url.searchParams.get('redirect_uri');
    const state = url.searchParams.get('state') ?? '';
    const account = url.searchParams.get('account') === 'approved' ? 'approved' : 'outsider';
    if (!redirectUri) {
      return send(res, 400, { 'content-type': 'text/plain' }, 'missing redirect_uri');
    }
    const callback = new URL(redirectUri);
    callback.searchParams.set('code', `ceiling-research-code-${account}`);
    callback.searchParams.set('state', state);
    return send(res, 302, { location: callback.toString(), 'cache-control': 'no-store' });
  }

  if (req.method === 'POST' && url.pathname === '/login/oauth/access_token') {
    const body = await readBody(req);
    const form = new URLSearchParams(body);
    const account = String(form.get('code') ?? '').endsWith('-approved') ? 'approved' : 'outsider';
    console.log(`token_account=${account}`);
    return json(res, 200, {
      access_token: `loopback-${account}-token`,
      token_type: 'bearer',
      scope: 'read:user',
    });
  }

  if (req.method === 'GET' && url.pathname === '/user') {
    const authorization = String(req.headers.authorization ?? '');
    const account = authorization.includes('approved') ? 'approved' : 'outsider';
    const currentIdentity = identity(account);
    console.log(`user_identity=${currentIdentity.login}`);
    return json(res, 200, currentIdentity);
  }

  if (req.method === 'GET' && (url.pathname === '/user/orgs' || url.pathname === '/user/teams')) {
    return json(res, 200, []);
  }

  return send(res, 404, { 'content-type': 'text/plain' }, 'not found');
});

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}

server.listen(port, host, () => {
  console.log(`loopback OAuth provider listening on http://${host}:${port}`);
});
