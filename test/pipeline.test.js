import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { buildDemoApp } from '../src/demo/app.js';
import { CHROME_UA } from './helpers.js';

/** End-to-end: real Express app, real HTTP, full ingest → detect → decide → enforce path. */
function startDemo(otterwall = {}) {
  const { app, ow } = buildDemoApp(
    { dashboardPassword: 'test-pw', otterwall: { honeypot: { trapPaths: ['/demo/specials-archive'], tarpitMs: 0 }, ...otterwall } },
    {},
  );
  const server = http.createServer(app);
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, ow, base: `http://127.0.0.1:${server.address().port}` })));
}

function send(base, { method = 'GET', path, headers = {}, body }) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const h = { ...headers };
    if (payload) Object.assign(h, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) });
    const req = http.request(new URL(path, base), { method, headers: h }, (res) => {
      let data = '';
      res.on('data', (d) => (data += d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

const browser = (ip) => ({
  'x-forwarded-for': ip,
  'user-agent': CHROME_UA,
  accept: 'text/html',
  'accept-language': 'en-US',
  'sec-fetch-mode': 'navigate',
});

describe('Pipeline (enforce mode)', () => {
  let env;
  before(async () => (env = await startDemo()));
  after(() => env.server.close());

  test('a real-looking browser visit reaches the real route', async () => {
    const res = await send(env.base, { path: '/demo', headers: browser('192.0.2.50') });
    assert.equal(res.status, 200);
    assert.equal(res.headers['x-otterwall-action'], 'allow');
    assert.match(res.body, /Otter Supply Co/);
    assert.match(String(res.headers['set-cookie']), /ow_sid=/);
  });

  test('a scanner gets decoy content, not a 404, and a case is opened without banning', async () => {
    const res = await send(env.base, { path: '/.env', headers: { 'x-forwarded-for': '203.0.113.77', 'user-agent': 'zgrab/0.x' } });
    assert.equal(res.status, 200);
    assert.equal(res.headers['x-otterwall-action'], 'flag_for_human');
    assert.match(res.body, /DB_PASSWORD=ow-canary-/);
    await new Promise((r) => setTimeout(r, 100));
    const cases = await env.ow.review.listCases();
    assert.ok(cases.some((c) => c.clientKey === '203.0.113.77'));
    assert.equal(await env.ow.store.getBan('203.0.113.77'), null);
  });

  test('a credential-stuffing bot is told login "succeeded" while real users get a real failure', async () => {
    const human = await send(env.base, { method: 'POST', path: '/demo/login', headers: { ...browser('192.0.2.51'), accept: 'application/json' }, body: { email: 'a@example.com', password: 'x' } });
    assert.equal(human.status, 401);

    const bot = await send(env.base, {
      method: 'POST', path: '/demo/login',
      headers: { 'x-forwarded-for': '198.51.100.77', 'user-agent': 'python-requests/2.32', accept: 'application/json' },
      body: { email: 'victim@example.com', password: 'Summer2026!' },
    });
    assert.equal(bot.status, 200);
    assert.equal(JSON.parse(bot.body).success, true);

    const hp = (await env.ow.store.eventsForClient('198.51.100.77')).find((e) => e.type === 'honeypot_interaction');
    assert.equal(hp.body.email, 'victim@example.com');
    assert.equal(hp.body.password.redacted, true, 'stolen password must not be stored raw');
  });

  test('the hidden trap link escalates an otherwise clean-looking client', async () => {
    const res = await send(env.base, { path: '/demo/specials-archive', headers: browser('192.0.2.52') });
    assert.ok(['honeypot', 'flag_for_human'].includes(res.headers['x-otterwall-action']));
  });

  test('only a human-approved ban blocks a client outright', async () => {
    const ip = '198.51.100.78';
    await send(env.base, { path: '/wp-login.php', headers: { 'x-forwarded-for': ip, 'user-agent': 'curl/8.0' } });
    await new Promise((r) => setTimeout(r, 100));
    const kase = (await env.ow.review.listCases()).find((c) => c.clientKey === ip);
    const before = await send(env.base, { path: '/demo', headers: { 'x-forwarded-for': ip, 'user-agent': 'curl/8.0' } });
    assert.notEqual(before.status, 403);

    await env.ow.review.decide(kase.id, { proposal: 'permanent_ban', verdict: 'approve', reviewer: 'Test Reviewer' });
    const afterBan = await send(env.base, { path: '/demo', headers: { 'x-forwarded-for': ip, 'user-agent': 'curl/8.0' } });
    assert.equal(afterBan.status, 403);
    assert.equal(afterBan.headers['x-otterwall-action'], 'block');
  });

  test('the dashboard requires auth and state changes require the CSRF header', async () => {
    assert.equal((await send(env.base, { path: '/otterwall/api/stats' })).status, 401);
    const auth = { authorization: 'Basic ' + Buffer.from('admin:test-pw').toString('base64') };
    const stats = await send(env.base, { path: '/otterwall/api/stats', headers: auth });
    assert.equal(stats.status, 200);
    assert.ok(JSON.parse(stats.body).requests > 0);
    const [kase] = await env.ow.review.listCases({ status: 'pending' });
    const noHeader = await send(env.base, { method: 'POST', path: `/otterwall/api/cases/${kase.id}/decide`, headers: auth, body: { proposal: 'permanent_ban', verdict: 'approve' } });
    assert.equal(noHeader.status, 400);
  });

  test('every recorded event is part of a valid hash chain', async () => {
    const { verifyChain } = await import('../src/store/index.js');
    assert.equal(verifyChain(await env.ow.store.allEvents()).valid, true);
  });
});

describe('Pipeline (monitor mode)', () => {
  let env;
  before(async () => (env = await startDemo({ mode: 'monitor' })));
  after(() => env.server.close());

  test('scores and logs bots but never interferes with the response', async () => {
    const res = await send(env.base, { path: '/demo/api/products', headers: { 'x-forwarded-for': '198.51.100.90', 'user-agent': 'curl/8.0' } });
    assert.equal(res.status, 200);
    assert.ok(JSON.parse(res.body).items, 'got the real route');
    const [event] = await env.ow.store.recentEvents({ type: 'request', limit: 1 });
    assert.equal(event.mode, 'monitor');
    assert.ok(event.score >= 0.8);
  });
});
