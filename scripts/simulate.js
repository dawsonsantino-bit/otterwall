#!/usr/bin/env node
/**
 * Otterwall traffic simulator.
 *
 * Plays two human visitors and four kinds of bot against the demo shop and
 * shows what Otterwall decided for every request. Each persona uses its own
 * documentation-range IP (RFC 5737) via X-Forwarded-For, which the demo app
 * trusts for this purpose only.
 *
 *   npm run simulate                         # starts an in-process demo server
 *   npm run simulate -- --target http://127.0.0.1:3000 [--password <dashboard pw>]
 *   npm run simulate -- --speed 2            # run twice as fast
 *
 * Safety: it only targets localhost unless you pass --i-own-this-host.
 * Point it only at infrastructure you own.
 */
import http from 'node:http';
import { mkdirSync, writeFileSync } from 'node:fs';

// ---------------------------------------------------------------- arguments
const args = process.argv.slice(2);
const flag = (name) => args.includes(`--${name}`);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i !== -1 && args[i + 1] ? args[i + 1] : fallback;
};
const SPEED = Math.max(0.1, Number(opt('speed', 1)) || 1);
const QUIET = flag('quiet');

// ------------------------------------------------------------------- output
const tty = process.stdout.isTTY;
const c = (code) => (s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const dim = c('2'), bold = c('1'), green = c('32'), yellow = c('33'), red = c('31'), magenta = c('35'), cyan = c('36');
const ACTION_STYLE = { allow: green, challenge: yellow, rate_limit: yellow, honeypot: magenta, flag_for_human: red, block: red };
const styleAction = (a) => (ACTION_STYLE[a] ?? dim)(a);

// --------------------------------------------------------------- http layer
// node:http instead of fetch(): fetch adds its own Accept-Language and
// Sec-Fetch-* headers, which would blur the difference between personas.
function request(base, { method = 'GET', path, headers = {}, body }) {
  return new Promise((resolve, reject) => {
    const url = new URL(path, base);
    const payload = body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
    const h = { ...headers };
    if (payload !== undefined) {
      h['content-type'] ??= 'application/json';
      h['content-length'] = Buffer.byteLength(payload);
    }
    const req = http.request(url, { method, headers: h }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms / SPEED));
const between = (lo, hi) => lo + Math.random() * (hi - lo);

const CHROME_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const SAFARI_IOS_UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1';

const chromeNav = {
  'user-agent': CHROME_UA,
  accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  'accept-language': 'en-US,en;q=0.9',
  'accept-encoding': 'gzip, deflate, br',
  'sec-ch-ua': '"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"',
  'sec-ch-ua-mobile': '?0',
  'sec-ch-ua-platform': '"Windows"',
  'sec-fetch-site': 'same-origin',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-dest': 'document',
  'upgrade-insecure-requests': '1',
};
const chromeXhr = { ...chromeNav, accept: 'application/json', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' };
delete chromeXhr['upgrade-insecure-requests'];

// ------------------------------------------------------------------ client
/** One simulated visitor: fixed IP, optional cookie jar, request log. */
function makeClient(base, persona) {
  const jar = new Map();
  const log = [];
  return {
    log,
    async send({ method = 'GET', path, headers = {}, body, internal = false }) {
      const h = { ...headers, 'x-forwarded-for': persona.ip };
      if (persona.cookies && jar.size) h.cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
      const res = await request(base, { method, path, headers: h, body });
      if (persona.cookies) {
        for (const sc of [].concat(res.headers['set-cookie'] ?? [])) {
          const [pair] = sc.split(';');
          const i = pair.indexOf('=');
          jar.set(pair.slice(0, i), pair.slice(i + 1));
        }
      }
      if (!internal) {
        const entry = {
          method, path, status: res.status,
          action: res.headers['x-otterwall-action'] ?? 'n/a',
          score: Number(res.headers['x-otterwall-score'] ?? NaN),
        };
        log.push(entry);
        if (!QUIET) {
          const score = Number.isNaN(entry.score) ? '' : dim(`(${entry.score.toFixed(2)})`);
          console.log(`  ${persona.color(persona.short.padEnd(9))} ${dim(method.padEnd(4))} ${path.padEnd(34)} ${dim('→')} ${styleAction(entry.action)} ${score} ${dim(res.status)}`);
        }
      }
      return res;
    },
    telemetry(data) {
      return this.send({ method: 'POST', path: '/__ow/t', headers: { 'user-agent': persona.ua ?? CHROME_UA }, body: data, internal: true });
    },
  };
}

// ---------------------------------------------------------------- personas
async function humanDesktop(cl) {
  await cl.send({ path: '/demo', headers: chromeNav });
  await cl.send({ path: '/__ow/telemetry.js', headers: chromeNav, internal: true });
  let t = { mouseMoves: 0, mouseSpeedCv: 0, keystrokes: 0, keyIntervalCv: 0, scrollEvents: 0, timeOnPageMs: 0,
    webdriver: false, screenWidth: 1920, screenHeight: 1080, hardwareConcurrency: 8, timezone: 'America/Chicago', languages: ['en-US', 'en'] };
  const pages = [
    () => ({ path: `/demo/api/products?page=${1 + Math.floor(Math.random() * 2)}`, headers: chromeXhr }),
    () => ({ path: '/demo/search?q=mug', headers: chromeXhr }),
    () => ({ path: '/demo', headers: chromeNav }),
  ];
  for (let i = 0; i < 6; i++) {
    const wait = between(500, 1900);
    await sleep(wait);
    t = { ...t, mouseMoves: t.mouseMoves + Math.round(between(15, 60)), mouseSpeedCv: between(0.4, 0.9),
      scrollEvents: t.scrollEvents + Math.round(between(0, 8)), timeOnPageMs: t.timeOnPageMs + wait };
    await cl.telemetry(t);
    await cl.send(pages[Math.floor(Math.random() * pages.length)]());
  }
  await sleep(between(2000, 3000));
  await cl.telemetry({ ...t, keystrokes: 26, keyIntervalCv: between(0.35, 0.6), formFillMs: between(6000, 9000) });
  await cl.send({ method: 'POST', path: '/demo/login', headers: chromeXhr, body: { email: 'alice@example.com', password: 'correct horse battery staple' } });
}

async function humanMobile(cl) {
  const nav = { ...chromeNav, 'user-agent': SAFARI_IOS_UA };
  for (const k of ['sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform']) delete nav[k]; // Safari sends no client hints
  const xhr = { ...nav, accept: 'application/json', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' };
  await cl.send({ path: '/demo', headers: nav });
  let t = { touchEvents: 0, mouseMoves: 0, scrollEvents: 0, timeOnPageMs: 0, webdriver: false, screenWidth: 393, screenHeight: 852,
    hardwareConcurrency: 6, timezone: 'Europe/Lisbon', languages: ['pt-PT', 'en'] };
  for (let i = 0; i < 5; i++) {
    const wait = between(700, 2400);
    await sleep(wait);
    t = { ...t, touchEvents: t.touchEvents + Math.round(between(3, 9)), scrollEvents: t.scrollEvents + Math.round(between(2, 12)), timeOnPageMs: t.timeOnPageMs + wait };
    await cl.telemetry(t);
    await cl.send(i % 2 ? { path: '/demo/search?q=otter', headers: xhr } : { path: `/demo/api/products?page=${i + 1}`, headers: xhr });
  }
}

async function scraper(cl) {
  const h = { 'user-agent': 'python-requests/2.32.3', accept: '*/*', 'accept-encoding': 'gzip, deflate', connection: 'keep-alive' };
  for (let page = 1; page <= 14; page++) {
    await cl.send({ path: `/demo/api/products?page=${page}`, headers: h });
    await sleep(120);
  }
}

async function headless(cl) {
  const ua = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36';
  const nav = { ...chromeNav, 'user-agent': ua };
  const xhr = { ...chromeXhr, 'user-agent': ua };
  await cl.send({ path: '/demo', headers: nav });
  await sleep(400);
  await cl.telemetry({ webdriver: true, mouseMoves: 0, keystrokes: 16, keyIntervalCv: 0.02, timeOnPageMs: 420, formFillMs: 130, screenWidth: 800, screenHeight: 600 });
  const combos = ['jamie@example.com', 'sam@example.com', 'alex@example.com', 'kim@example.com', 'lee@example.com', 'pat@example.com'];
  for (const email of combos) {
    await cl.send({ method: 'POST', path: '/demo/login', headers: xhr, body: { email, password: `Summer2026!${email.length}` } });
    await sleep(200);
  }
  // "Logged in" (to the honeypot) — go looking for data.
  await cl.send({ path: '/demo/api/users?page=1', headers: xhr });
  await cl.send({ path: '/demo/login', headers: nav }); // honeypot login page with recorder script
  await cl.send({
    method: 'POST', path: '/__ow/hp', headers: { 'user-agent': ua }, internal: true,
    body: { path: '/demo/login', submitted: true, keyTimingsMs: Array.from({ length: 16 }, () => 35),
      fields: [{ name: 'username', type: 'text', value: 'jamie@example.com' }, { name: 'password', type: 'password', value: 'Summer2026!17' }] },
  });
}

async function stealth(cl) {
  // Looks like Chrome on the wire, but never runs JavaScript, never keeps
  // cookies, and keeps a perfectly regular rhythm.
  for (let i = 1; i <= 12; i++) {
    await cl.send(i % 3 ? { path: `/demo/api/products?page=${i}`, headers: chromeXhr } : { path: '/demo', headers: chromeNav });
    await sleep(250);
  }
  await cl.send({ path: '/demo/specials-archive', headers: chromeNav }); // the hidden trap link
  for (let i = 0; i < 3; i++) {
    await sleep(250);
    await cl.send({ path: `/demo/api/products?page=${i + 20}`, headers: chromeXhr });
  }
}

async function scanner(cl) {
  const h = { 'user-agent': 'Mozilla/5.0 zgrab/0.x', accept: '*/*' };
  for (const path of ['/.env', '/wp-login.php', '/.git/config', '/phpmyadmin/', '/config.json', '/actuator/health', '/demo/api/users']) {
    await cl.send({ path, headers: h });
    await sleep(150);
  }
}

const PERSONAS = [
  { short: 'alice', name: 'Alice: human, desktop Chrome', kind: 'human', ip: '192.0.2.10', cookies: true, run: humanDesktop, color: green },
  { short: 'bob', name: 'Bob: human, iPhone Safari', kind: 'human', ip: '192.0.2.11', cookies: true, run: humanMobile, color: green, ua: SAFARI_IOS_UA },
  { short: 'scraper', name: 'Scraper: python-requests', kind: 'bot', ip: '198.51.100.20', cookies: false, run: scraper, color: cyan },
  { short: 'headless', name: 'Headless: credential stuffing', kind: 'bot', ip: '198.51.100.21', cookies: true, run: headless, color: cyan },
  { short: 'stealth', name: 'Stealth: spoofed Chrome headers', kind: 'bot', ip: '198.51.100.22', cookies: false, run: stealth, color: cyan },
  { short: 'scanner', name: 'Scanner: vulnerability probe', kind: 'bot', ip: '203.0.113.31', cookies: false, run: scanner, color: cyan },
];

// -------------------------------------------------------------------- main
function assertLocal(target) {
  const host = new URL(target).hostname;
  if (['localhost', '127.0.0.1', '::1', '[::1]'].includes(host) || flag('i-own-this-host')) return;
  console.error(`Refusing to simulate traffic against ${host}. Only target infrastructure you own; pass --i-own-this-host to confirm.`);
  process.exit(2);
}

async function main() {
  let target = opt('target');
  let server, ow;
  if (target) {
    assertLocal(target);
  } else {
    const { buildDemoApp } = await import('../src/demo/app.js');
    const built = buildDemoApp({ dashboardPassword: 'simulator' });
    ow = built.ow;
    server = http.createServer(built.app);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    target = `http://127.0.0.1:${server.address().port}`;
  }

  console.log(`\n${bold('🦦 Otterwall traffic simulation')} ${dim(`→ ${target}`)}\n`);
  for (const p of PERSONAS) console.log(`  ${p.color(p.short.padEnd(9))} ${p.name} ${dim(p.ip)}`);
  console.log('');

  const clients = PERSONAS.map((p) => ({ p, cl: makeClient(target, p) }));
  await Promise.all(clients.map(({ p, cl }) => p.run(cl).catch((err) => console.error(red(`${p.short} failed: ${err.message}`)))));

  // ---- summary
  console.log(`\n${bold('Summary')}\n`);
  console.log(dim(`  ${'persona'.padEnd(10)}${'kind'.padEnd(7)}${'reqs'.padStart(5)}  ${'max'.padStart(5)}  ${'final action'.padEnd(16)} actions`));
  const failures = [];
  for (const { p, cl } of clients) {
    const counts = {};
    for (const e of cl.log) counts[e.action] = (counts[e.action] ?? 0) + 1;
    const scores = cl.log.map((e) => e.score).filter((s) => !Number.isNaN(s));
    const max = scores.length ? Math.max(...scores) : NaN;
    const final = cl.log.at(-1)?.action ?? 'n/a';
    const summary = Object.entries(counts).map(([a, n]) => `${styleAction(a)}×${n}`).join(' ');
    console.log(`  ${p.color(p.short.padEnd(10))}${p.kind.padEnd(7)}${String(cl.log.length).padStart(5)}  ${max.toFixed(2).padStart(5)}  ${styleAction(final.padEnd(16))} ${summary}`);

    if (p.kind === 'human' && cl.log.some((e) => e.action !== 'allow')) failures.push(`${p.short}: a human was not allowed on every request`);
    if (p.kind === 'bot' && !['honeypot', 'flag_for_human'].includes(final)) failures.push(`${p.short}: bot ended in "${final}", expected honeypot/flag_for_human`);
  }

  if (ow) {
    await new Promise((r) => setTimeout(r, 300)); // let async attribution finish
    for (const kase of await ow.review.listCases()) await ow.attribution.refreshCase(kase.id);
    const cases = await ow.review.listCases();
    const bans = await ow.store.listBans();
    console.log(`\n${bold('Human review queue')} ${dim('(nothing irreversible happens until a person approves it)')}\n`);
    for (const k of cases) {
      const s = k.report.summary;
      console.log(`  ${red(k.id)}  ${k.clientKey.padEnd(15)} ${String(s.totalRequests).padStart(3)} reqs  ${String(s.honeypotInteractions).padStart(3)} honeypot hits  ${s.credentialAttempts} credential attempts  ` +
        dim(`ban: ${k.proposals.permanent_ban.status}, referral: ${k.proposals.law_enforcement_referral.status}`));
    }
    console.log(`\n  Permanent bans in effect: ${bans.length === 0 ? green('0 (correct: none approved by a human)') : red(bans.length)}`);
    if (bans.length) failures.push('a permanent ban exists without human approval');
    if (cases.length < 3) failures.push(`expected at least 3 review cases, got ${cases.length}`);

    if (cases.length) {
      const sample = cases.find((k) => k.report.summary.credentialAttempts > 0) ?? cases[0];
      mkdirSync('demo-output', { recursive: true });
      writeFileSync(`demo-output/${sample.report.reportId}.json`, JSON.stringify(sample.report, null, 2));
      writeFileSync(`demo-output/${sample.report.reportId}.md`, ow.attribution.renderMarkdown(sample.report));
      console.log(`  Sample evidence report: ${cyan(`demo-output/${sample.report.reportId}.md`)} ${dim('(+ .json)')}`);
    }
  } else if (opt('password')) {
    const auth = 'Basic ' + Buffer.from(`admin:${opt('password')}`).toString('base64');
    const res = await request(target, { path: '/otterwall/api/cases', headers: { authorization: auth } });
    if (res.status === 200) console.log(`\n  Review queue: ${JSON.parse(res.body).length} case(s). Open ${cyan(`${target}/otterwall/`)} to review.`);
  } else {
    console.log(`\n  Open ${cyan(`${target}/otterwall/`)} to see the live feed and review queue.`);
  }

  console.log('');
  if (failures.length) {
    console.log(red(bold('✗ Simulation checks failed:')));
    for (const f of failures) console.log(red(`  - ${f}`));
  } else {
    console.log(green(bold('✓ All checks passed:')) + ' humans were never challenged, every bot was contained, and no irreversible action was taken.');
  }
  server?.close();
  process.exitCode = failures.length ? 1 : 0;
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
