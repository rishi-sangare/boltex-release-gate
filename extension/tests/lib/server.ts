// Local fixture server: plain http on 127.0.0.1:18520 and https on 127.0.0.1:18521 with a
// throwaway self-signed certificate (made with openssl at run time, kept under test-results/).
// The https listener is what a mapped AI hostname (--host-resolver-rules) reaches.
// If MOCK_AI_URL is set (builder c's Mock Chat page), both listeners proxy GETs to its origin
// instead of serving extension/fixtures/chat.html.
import { execFileSync } from 'child_process';
import fs from 'fs';
import http from 'http';
import https from 'https';
import path from 'path';
import { EXT_ROOT, PORTS } from './gate';

export interface Fixture { httpUrl: string; httpsPath: string; source: string; close: () => Promise<void> }

function cert(): { key: Buffer; cert: Buffer } {
  const dir = path.join(EXT_ROOT, 'test-results', 'certs');
  fs.mkdirSync(dir, { recursive: true });
  const key = path.join(dir, 'key.pem');
  const crt = path.join(dir, 'cert.pem');
  if (!fs.existsSync(key) || !fs.existsSync(crt)) {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=boltex-gate-fixture',
      '-keyout', key, '-out', crt], { stdio: 'ignore' });
  }
  return { key: fs.readFileSync(key), cert: fs.readFileSync(crt) };
}

export async function startFixture(): Promise<Fixture> {
  const mock = process.env.MOCK_AI_URL ? new URL(process.env.MOCK_AI_URL) : null;
  if (mock && !['127.0.0.1', 'localhost', '[::1]'].includes(mock.hostname)) throw new Error('MOCK_AI_URL must be on loopback');
  const fixturePath = path.join(EXT_ROOT, 'fixtures', 'chat.html');
  const handler: http.RequestListener = (req, res) => {
    if (mock) {
      const up = http.request({ host: mock.hostname, port: mock.port || 80, path: req.url, method: req.method, headers: { ...req.headers, host: mock.host } }, (r) => {
        res.writeHead(r.statusCode || 502, r.headers); r.pipe(res);
      });
      up.on('error', () => { res.writeHead(502); res.end('mock upstream unreachable'); });
      req.pipe(up);
      return;
    }
    const url = new URL(req.url || '/', 'http://x');
    if (url.pathname === '/' || url.pathname === '/chat' || url.pathname === '/chat.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      res.end(fs.readFileSync(fixturePath));
    } else if (url.pathname === '/favicon.ico') {
      res.writeHead(204); res.end();
    } else {
      res.writeHead(404, { 'content-type': 'text/plain' }); res.end('not found');
    }
  };
  const h1 = http.createServer(handler);
  const h2 = https.createServer(cert(), handler);
  await new Promise<void>((r) => h1.listen(PORTS.http, '127.0.0.1', () => r()));
  await new Promise<void>((r) => h2.listen(PORTS.https, '127.0.0.1', () => r()));
  const p = mock ? mock.pathname + mock.search : '/chat.html';
  return {
    httpUrl: `http://127.0.0.1:${PORTS.http}${p}`,
    httpsPath: p,
    source: mock ? `MOCK_AI_URL (${mock.origin}${mock.pathname})` : 'extension/fixtures/chat.html',
    close: async () => {
      await new Promise<void>((r) => h1.close(() => r()));
      await new Promise<void>((r) => h2.close(() => r()));
    },
  };
}
