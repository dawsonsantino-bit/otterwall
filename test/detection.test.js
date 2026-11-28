import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { RulesDetector, DEFAULT_RULES } from '../src/detection/index.js';
import { makeCtx, ORGANIC_TELEMETRY } from './helpers.js';

const detector = new RulesDetector();
const score = (overrides) => detector.scoreSync(makeCtx(overrides));
const fired = (result) => result.reasons.map((r) => r.rule);

describe('RulesDetector: human traffic', () => {
  test('a normal first browser visit scores low with no positive signals', () => {
    const r = score();
    assert.ok(r.score < 0.35, `expected < 0.35, got ${r.score}`);
    assert.deepEqual(r.reasons.filter((x) => x.weight > 0), []);
  });

  test('organic mouse movement lowers the score and is explained', () => {
    const plain = score();
    const organic = score({ telemetry: ORGANIC_TELEMETRY, history: { totalRequests: 5, cookieReturned: true } });
    assert.ok(organic.score < plain.score);
    assert.ok(fired(organic).includes('telemetry.organic_interaction'));
  });

  test('a mobile user with touch input and irregular timing stays allowed-range', () => {
    const r = score({
      ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1',
      telemetry: { webdriver: false, touchEvents: 14, mouseMoves: 0, timeOnPageMs: 12000 },
      history: { totalRequests: 8, cookieReturned: true, intervalSamples: 7, intervalCv: 0.6, meanIntervalMs: 1400 },
    });
    assert.ok(r.score < 0.1, `got ${r.score}`);
  });
});

describe('RulesDetector: bot signals', () => {
  test('automation-tool User-Agent is detected and named', () => {
    const r = score({ ua: 'python-requests/2.32.3', headers: { 'user-agent': 'python-requests/2.32.3', 'accept-language': undefined } });
    assert.ok(fired(r).includes('ua.automation_tool'));
    assert.match(r.reasons.find((x) => x.rule === 'ua.automation_tool').detail, /python-requests/);
    assert.ok(r.score >= 0.8, `got ${r.score}`);
  });

  test('missing User-Agent fires ua.missing', () => {
    assert.ok(fired(score({ ua: '' })).includes('ua.missing'));
  });

  test('headless browser + webdriver flag scores near 1', () => {
    const ua = 'Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131.0.0.0 Safari/537.36';
    const r = score({ ua, telemetry: { webdriver: true, mouseMoves: 0, timeOnPageMs: 400 } });
    assert.ok(fired(r).includes('ua.headless'));
    assert.ok(fired(r).includes('telemetry.webdriver'));
    assert.ok(r.score > 0.95);
  });

  test('webdriver=true never earns the organic-interaction credit', () => {
    const r = score({ telemetry: { ...ORGANIC_TELEMETRY, webdriver: true } });
    assert.ok(!fired(r).includes('telemetry.organic_interaction'));
  });

  test('Chrome UA without Fetch Metadata headers is a mismatch', () => {
    const r = score({ headers: { 'sec-fetch-mode': undefined } });
    assert.ok(fired(r).includes('headers.browser_mismatch'));
  });

  test('clockwork request timing fires timing.robotic only with enough samples', () => {
    const few = score({ history: { intervalSamples: 3, intervalCv: 0.01, meanIntervalMs: 100 } });
    const many = score({ history: { intervalSamples: 10, intervalCv: 0.01, meanIntervalMs: 100 } });
    assert.ok(!fired(few).includes('timing.robotic'));
    assert.ok(fired(many).includes('timing.robotic'));
  });

  test('vulnerability-scanner paths are detected', () => {
    for (const path of ['/.env', '/wp-login.php', '/.git/config', '/phpmyadmin/index.php', '/vendor/phpunit/x']) {
      assert.ok(fired(score({ path })).includes('path.scanner_probe'), path);
    }
    assert.ok(!fired(score({ path: '/demo/products' })).includes('path.scanner_probe'));
  });

  test('following the hidden trap link is a strong signal', () => {
    const r = score({ history: { trapTripped: true } });
    assert.ok(fired(r).includes('trap.tripped'));
    assert.ok(r.score >= 0.8);
  });

  test('cookieless + no telemetry only count after a few requests', () => {
    assert.deepEqual(fired(score({ history: { totalRequests: 2 } })), []);
    const later = fired(score({ history: { totalRequests: 6 } }));
    assert.ok(later.includes('session.cookieless'));
    assert.ok(later.includes('telemetry.absent'));
  });

  test('flood rate outranks elevated rate and they never both fire', () => {
    const elevated = fired(score({ history: { requestsInWindow: 50 } }));
    const flood = fired(score({ history: { requestsInWindow: 200 } }));
    assert.ok(elevated.includes('rate.elevated') && !elevated.includes('rate.flood'));
    assert.ok(flood.includes('rate.flood') && !flood.includes('rate.elevated'));
  });

  test('local reputation categories map to rules', () => {
    const r = score({ reputation: { categories: ['denylist', 'datacenter'] } });
    assert.ok(fired(r).includes('reputation.denylist'));
    assert.ok(fired(r).includes('reputation.datacenter'));
  });

  test('instant form fill and metronomic typing are detected', () => {
    const r = score({ telemetry: { webdriver: false, keystrokes: 20, keyIntervalCv: 0.01, formFillMs: 150, timeOnPageMs: 500 } });
    assert.ok(fired(r).includes('telemetry.instant_form'));
    assert.ok(fired(r).includes('telemetry.synthetic_typing'));
  });
});

describe('RulesDetector: output contract', () => {
  test('score is always within [0, 1], even with every bot signal at once', () => {
    const worst = score({
      ua: 'curl/8.0 HeadlessChrome',
      path: '/.env',
      headers: { 'accept-language': undefined, 'sec-fetch-mode': undefined },
      telemetry: { webdriver: true, formFillMs: 10, keystrokes: 50, keyIntervalCv: 0, mouseMoves: 50, mouseSpeedCv: 0, timeOnPageMs: 10000 },
      history: { totalRequests: 500, requestsInWindow: 500, intervalSamples: 20, intervalCv: 0, trapTripped: true },
      reputation: { categories: ['denylist', 'datacenter'] },
    });
    assert.ok(worst.score >= 0 && worst.score <= 1);
    assert.ok(worst.score > 0.999);
  });

  test('reasons are sorted by absolute weight and include rule, weight, detail', () => {
    const r = score({ path: '/.env', telemetry: ORGANIC_TELEMETRY, ua: 'curl/8.0' });
    for (const reason of r.reasons) {
      assert.equal(typeof reason.rule, 'string');
      assert.equal(typeof reason.weight, 'number');
      assert.equal(typeof reason.detail, 'string');
    }
    const weights = r.reasons.map((x) => Math.abs(x.weight));
    assert.deepEqual(weights, [...weights].sort((a, b) => b - a));
  });

  test('score() is async and matches scoreSync()', async () => {
    const ctx = makeCtx({ path: '/.env' });
    assert.deepEqual(await detector.score(ctx), detector.scoreSync(ctx));
  });

  test('a rule that throws is ignored instead of breaking scoring', () => {
    const d = new RulesDetector({ rules: [...DEFAULT_RULES, { id: 'boom', weight: 5, evaluate: () => { throw new Error('x'); } }] });
    const r = d.scoreSync(makeCtx());
    assert.ok(!r.reasons.some((x) => x.rule === 'boom'));
  });

  test('custom rules and bias can be plugged in', () => {
    const d = new RulesDetector({ bias: 0, rules: [{ id: 'always', weight: 2, evaluate: () => 'yes' }] });
    const r = d.scoreSync(makeCtx());
    assert.equal(r.logit, 2);
    assert.ok(Math.abs(r.score - 1 / (1 + Math.exp(-2))) < 1e-3);
  });

  test('invalid or duplicate rules are rejected at construction', () => {
    assert.throws(() => new RulesDetector({ rules: [{ id: 'x', weight: 'heavy', evaluate: () => null }] }));
    const r = { id: 'dup', weight: 1, evaluate: () => null };
    assert.throws(() => new RulesDetector({ rules: [r, r] }), /Duplicate/);
  });
});
