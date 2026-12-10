import http from 'node:http';
import { appendFileSync } from 'node:fs';

const listenPort = Number(process.env.LISTEN_PORT ?? '6120');
const backend = new URL(process.env.BACKEND_URL ?? 'http://127.0.0.1:5120');
const trustedTenant = process.env.TRUSTED_TENANT ?? 'attacker';
const logPath = process.env.PROXY_LOG ?? './proxy.log';

function log(message) {
  const line = `${new Date().toISOString()} ${message}\n`;
  appendFileSync(logPath, line);
  process.stdout.write(line);
}

const server = http.createServer((request, response) => {
  const headers = { ...request.headers };
  const inboundTrusted = headers['x-trusted-tenant'] ?? '';
  const inboundClient = headers['x-client-tenant'] ?? '';

  delete headers['x-trusted-tenant'];
  delete headers.connection;
  delete headers['proxy-connection'];
  delete headers['keep-alive'];
  delete headers['transfer-encoding'];
  delete headers.upgrade;

  headers['x-trusted-tenant'] = trustedTenant;
  headers['x-forwarded-for'] = request.socket.remoteAddress ?? 'unknown';
  headers.host = backend.host;

  log(
    `PROXY_REQUEST method=${request.method} path=${request.url} ` +
    `inbound_trusted=${JSON.stringify(inboundTrusted)} ` +
    `inbound_client=${JSON.stringify(inboundClient)} ` +
    `forwarded_trusted=${trustedTenant}`
  );

  const upstream = http.request({
    protocol: backend.protocol,
    hostname: backend.hostname,
    port: backend.port,
    method: request.method,
    path: request.url,
    headers,
  }, (upstreamResponse) => {
    response.writeHead(upstreamResponse.statusCode ?? 502, upstreamResponse.headers);
    upstreamResponse.pipe(response);
  });

  upstream.on('error', (error) => {
    log(`PROXY_ERROR ${error.stack ?? error.message}`);
    if (!response.headersSent) {
      response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    }
    response.end('bad gateway');
  });

  request.pipe(upstream);
});

server.listen(listenPort, '127.0.0.1', () => {
  log(`PROXY_READY listen=127.0.0.1:${listenPort} backend=${backend.href} trusted=${trustedTenant}`);
});
