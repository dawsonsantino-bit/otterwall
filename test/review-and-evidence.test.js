import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { MemoryStore, verifyChain } from '../src/store/index.js';
import { createReviewQueue } from '../src/review/index.js';
import { buildReport, renderMarkdown } from '../src/attribution/report.js';
import { redactSecrets, redactField } from '../src/honeypot/index.js';
import { makeNonce, verifySolution, makePassToken, verifyPassToken } from '../src/enforcement/challenge.js';
import { sha256Hex } from '../src/util/crypto.js';

async function setup() {
  const store = new MemoryStore();
  const review = createReviewQueue({ store });
  const report = buildReport({ clientKey: '198.51.100.9', events: [], chain: null });
  const c = await review.openCase({ clientKey: '198.51.100.9', trigger: {}, report });
  return { store, review, c };
}

describe('Review queue: irreversible actions need a named human', () => {
  test('a new case bans nobody and transmits nothing', async () => {
    const { store, c } = await setup();
    assert.equal(c.status, 'pending');
    assert.equal(c.transmitted, false);
    assert.equal(await store.getBan('198.51.100.9'), null);
  });

  test('decisions without a reviewer name are refused', async () => {
    const { review, c } = await setup();
    for (const reviewer of [undefined, '', ' ', 'x']) {
      await assert.rejects(review.decide(c.id, { proposal: 'permanent_ban', verdict: 'approve', reviewer }), /reviewer/);
    }
  });

  test('approving the ban proposal creates a ban attributed to the reviewer', async () => {
    const { store, review, c } = await setup();
    await review.decide(c.id, { proposal: 'permanent_ban', verdict: 'approve', reviewer: 'Dana (on-call)' });
    const ban = await store.getBan('198.51.100.9');
    assert.equal(ban.approvedBy, 'Dana (on-call)');
    assert.equal(ban.caseId, c.id);
  });

  test('rejecting the ban proposal creates no ban', async () => {
    const { store, review, c } = await setup();
    await review.decide(c.id, { proposal: 'permanent_ban', verdict: 'reject', reviewer: 'Dana' });
    assert.equal(await store.getBan('198.51.100.9'), null);
  });

  test('a proposal cannot be decided twice', async () => {
    const { review, c } = await setup();
    await review.decide(c.id, { proposal: 'permanent_ban', verdict: 'reject', reviewer: 'Dana' });
    await assert.rejects(review.decide(c.id, { proposal: 'permanent_ban', verdict: 'approve', reviewer: 'Eve' }), /already/);
  });

  test('referral package export requires approval and is never marked transmitted', async () => {
    const { review, c } = await setup();
    await assert.rejects(review.exportPackage(c.id), /not been approved/);
    const updated = await review.decide(c.id, { proposal: 'law_enforcement_referral', verdict: 'approve', reviewer: 'Dana' });
    assert.equal(updated.status, 'pending'); // ban proposal still open
    const pkg = await review.exportPackage(c.id);
    assert.equal(pkg.transmitted, false);
    assert.match(pkg.handoff, /never transmits/);
    assert.match(pkg.report.status, /APPROVED FOR REFERRAL by Dana/);
  });

  test('case resolves once every proposal is decided, and decisions are logged', async () => {
    const { store, review, c } = await setup();
    await review.decide(c.id, { proposal: 'law_enforcement_referral', verdict: 'reject', reviewer: 'Dana' });
    const done = await review.decide(c.id, { proposal: 'permanent_ban', verdict: 'reject', reviewer: 'Dana' });
    assert.equal(done.status, 'resolved');
    const decisions = (await store.allEvents()).filter((e) => e.type === 'review_decision');
    assert.equal(decisions.length, 2);
  });

  test('a human can revoke a ban', async () => {
    const { store, review, c } = await setup();
    await review.decide(c.id, { proposal: 'permanent_ban', verdict: 'approve', reviewer: 'Dana' });
    await review.revokeBan('198.51.100.9', 'Dana');
    assert.equal(await store.getBan('198.51.100.9'), null);
  });
});

describe('Evidence integrity', () => {
  test('the event log hash chain verifies, and detects tampering', async () => {
    const store = new MemoryStore();
    for (let i = 0; i < 5; i++) await store.appendEvent({ type: 'request', clientKey: 'k', path: `/p${i}` });
    const events = await store.allEvents();
    assert.equal(verifyChain(events).valid, true);
    const tampered = events.map((e, i) => (i === 2 ? { ...e, path: '/innocent' } : e));
    const result = verifyChain(tampered);
    assert.equal(result.valid, false);
    assert.equal(result.brokenAt, 3);
  });

  test('report summarises events, carries limitations, and has a reproducible digest', async () => {
    const store = new MemoryStore();
    await store.appendEvent({ type: 'request', clientKey: 'k', ip: '198.51.100.9', method: 'POST', path: '/login', score: 0.99, action: 'flag_for_human', reasons: [{ rule: 'ua.headless', weight: 3 }] });
    await store.appendEvent({ type: 'honeypot_interaction', clientKey: 'k', ip: '198.51.100.9', method: 'POST', path: '/login', template: 'login_success', canary: 'abc123' });
    const events = await store.allEvents();
    const report = buildReport({ clientKey: 'k', events, chain: { ...verifyChain(events), head: events.at(-1).hash }, now: 0 });
    assert.equal(report.summary.totalRequests, 1);
    assert.equal(report.summary.credentialAttempts, 1);
    assert.deepEqual(report.summary.canaryTokensIssued, ['abc123']);
    assert.equal(report.integrity.chainValid, true);
    assert.match(report.status, /Not transmitted/);
    assert.ok(report.limitations.some((l) => l.includes('not a person')));
    assert.match(report.integrity.reportDigest, /^[a-f0-9]{64}$/);
    assert.match(renderMarkdown(report), /Otterwall evidence report/);
  });
});

describe('Honeypot secret handling', () => {
  test('secret-looking fields are stored as SHA-256 + length by default', () => {
    const out = redactSecrets({ email: 'a@example.com', password: 'hunter2', nested: { apiToken: 'xyz' } });
    assert.equal(out.email, 'a@example.com');
    assert.deepEqual(out.password, { redacted: true, sha256: sha256Hex('hunter2'), length: 7 });
    assert.equal(out.nested.apiToken.redacted, true);
  });

  test('recorded password inputs are redacted by type or name', () => {
    assert.equal(redactField({ name: 'pw', type: 'password', value: 'x' }).value.redacted, true);
    assert.equal(redactField({ name: 'user_pass', type: 'text', value: 'x' }).value.redacted, true);
    assert.equal(redactField({ name: 'username', type: 'text', value: 'bob' }).value, 'bob');
  });

  test('storeSecrets=true keeps raw values (explicit opt-in)', () => {
    assert.equal(redactSecrets({ password: 'hunter2' }, true).password, 'hunter2');
  });
});

describe('Proof-of-work challenge', () => {
  const secret = 's3cret';
  const solve = (nonce, difficulty) => {
    for (let i = 0; ; i++) if (sha256Hex(nonce + i).startsWith('0'.repeat(difficulty))) return String(i);
  };

  test('a correct solution verifies; wrong client, stale nonce or bad solution do not', () => {
    const nonce = makeNonce('1.2.3.4', secret, 1000);
    const solution = solve(nonce, 2);
    const base = { nonce, solution, clientKey: '1.2.3.4', secret, difficulty: 2, ttlMs: 60_000, now: 2000 };
    assert.equal(verifySolution(base), true);
    assert.equal(verifySolution({ ...base, clientKey: '5.6.7.8' }), false);
    assert.equal(verifySolution({ ...base, now: 1000 + 60_001 }), false);
    assert.equal(verifySolution({ ...base, solution: 'nope' }), false);
  });

  test('pass tokens are bound to the client and expire', () => {
    const token = makePassToken('1.2.3.4', secret, 1000, 0);
    assert.equal(verifyPassToken(token, '1.2.3.4', secret, 500), true);
    assert.equal(verifyPassToken(token, '5.6.7.8', secret, 500), false);
    assert.equal(verifyPassToken(token, '1.2.3.4', secret, 1001), false);
    assert.equal(verifyPassToken('garbage', '1.2.3.4', secret, 0), false);
  });
});
