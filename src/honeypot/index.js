import { hmacHex, randomId, seededRandom, sha256Hex } from '../util/crypto.js';
import { wantsHtml } from '../util/http.js';
import { fakeConfigFile, fakeRecords, fakeHtmlPage, fakeLoginPage, fakeAccountPage } from './fakeData.js';

const SECRET_FIELD = /pass|pwd|secret|token|card|cvv|cvc|ssn|pin\b|otp|auth/i;

/**
 * Bots may submit real victims' stolen credentials. By default we never
 * store those raw: keep a SHA-256 (useful for matching against breach
 * corpora or correlating campaigns) plus the length.
 */
export function redactSecrets(value, storeSecrets = false, depth = 0) {
  if (storeSecrets || value === null || value === undefined) return value;
  if (Array.isArray(value)) return depth > 4 ? '[array]' : value.slice(0, 50).map((v) => redactSecrets(v, false, depth + 1));
  if (typeof value === 'object') {
    if (depth > 4) return '[object]';
    const out = {};
    for (const [k, v] of Object.entries(value).slice(0, 100)) {
      out[k] = SECRET_FIELD.test(k) && v !== null && typeof v !== 'object'
        ? { redacted: true, sha256: sha256Hex(String(v)), length: String(v).length }
        : redactSecrets(v, false, depth + 1);
    }
    return out;
  }
  return typeof value === 'string' ? value.slice(0, 2000) : value;
}

/** A recorded form field {name, type, value}: redact the value if the field looks secret. */
export function redactField(field, storeSecrets = false) {
  if (!field || typeof field !== 'object') return null;
  const name = String(field.name ?? '').slice(0, 100);
  const type = String(field.type ?? '').slice(0, 30);
  const value = String(field.value ?? '').slice(0, 2000);
  const secret = type === 'password' || SECRET_FIELD.test(name);
  if (secret && !storeSecrets) {
    return { name, type, value: { redacted: true, sha256: sha256Hex(value), length: value.length } };
  }
  return { name, type, value };
}

/**
 * Module 4 — Honeypot. Serves convincing fake responses to flagged clients
 * and records everything they send. Everything happens on your own server;
 * the "deception" is simply what we choose to answer with.
 *
 * Fake records contain per-client canary tokens (unique emails / keys).
 * If that data ever shows up somewhere else, it identifies which bot
 * session took it.
 */
export function createHoneypot({ store, config }) {
  const recorderSrc = `${config.internalPrefix}/hp.js`;

  async function record(ctx, req, extra = {}) {
    const state = await store.getClientState(ctx.clientKey);
    state.honeypotHits += 1;
    await store.saveClientState(ctx.clientKey, state);
    return store.appendEvent({
      type: 'honeypot_interaction',
      clientKey: ctx.clientKey,
      ip: ctx.ip,
      sessionId: ctx.sessionId,
      method: req.method,
      path: req.path,
      query: redactSecrets(req.query, config.honeypot.storeSecrets),
      body: redactSecrets(req.body, config.honeypot.storeSecrets),
      ua: ctx.ua,
      ...extra,
    });
  }

  async function serve(req, res, ctx) {
    const canary = hmacHex(config.secret, `canary.${ctx.clientKey}`).slice(0, 10);
    const rand = seededRandom(sha256Hex(ctx.clientKey + req.path));
    const p = req.path.toLowerCase();
    let template;

    if (config.honeypot.tarpitMs > 0) {
      await new Promise((r) => setTimeout(r, Math.round(config.honeypot.tarpitMs * (0.5 + rand()))));
    }

    res.setHeader('Cache-Control', 'no-store');

    if (/\.env$|\.git\/|config\.(php|json|ya?ml)$|\.aws/.test(p)) {
      template = 'config_file';
      res.type('text').send(fakeConfigFile(canary));
    } else if (req.method === 'POST' && /login|signin|auth|session|wp-login/.test(p)) {
      template = 'login_success';
      const token = `ow_${randomId(12)}`;
      if (wantsHtml(req) || req.is('urlencoded')) res.type('html').send(fakeAccountPage(canary, rand));
      else res.json({ success: true, token, user: { id: Math.floor(rand() * 90000) + 10000, email: `member.${canary}@example.com` } });
    } else if (/login|signin|wp-login|wp-admin|admin|phpmyadmin/.test(p)) {
      template = 'login_page';
      res.type('html').send(fakeLoginPage(req.path, recorderSrc));
    } else if (/account|dashboard|profile/.test(p) && wantsHtml(req)) {
      template = 'account_page';
      res.type('html').send(fakeAccountPage(canary, rand));
    } else if (!wantsHtml(req) || /\/api\//.test(p)) {
      template = 'json_records';
      const page = Math.max(1, Number(req.query?.page) || 1);
      res.json(fakeRecords({ path: p, page, canary, rand }));
    } else {
      template = 'html_page';
      res.type('html').send(fakeHtmlPage(req.path, rand));
    }

    await record(ctx, req, { template, canary });
  }

  /**
   * POST <prefix>/hp — the recorder script on honeypot pages posts form
   * inputs and keystroke timing here. Only accepted from clients that are
   * already in the honeypot, so ordinary visitors are never recorded.
   */
  function recordInputsHandler(clientKeyOf) {
    return async (req, res) => {
      const clientKey = clientKeyOf(req);
      const state = await store.getClientState(clientKey);
      if (!state.honeypotHits) return res.status(204).end();
      const b = req.body ?? {};
      await store.appendEvent({
        type: 'honeypot_inputs',
        clientKey,
        path: String(b.path ?? '').slice(0, 300),
        fields: (Array.isArray(b.fields) ? b.fields.slice(0, 50) : []).map((f) => redactField(f, config.honeypot.storeSecrets)),
        keyTimingsMs: Array.isArray(b.keyTimingsMs) ? b.keyTimingsMs.slice(0, 500).map(Number).filter(Number.isFinite) : [],
        submitted: Boolean(b.submitted),
      });
      res.status(204).end();
    };
  }

  return { serve, recordInputsHandler, recorderScript: () => recorderScript(config.internalPrefix) };
}

function recorderScript(prefix) {
  return `(() => {
  const url = ${JSON.stringify(prefix + '/hp')}; const timings = []; let last = null;
  addEventListener('keydown', (e) => { const t = e.timeStamp; if (last !== null) timings.push(Math.round(t - last)); last = t; });
  function fields(form) { return [...form.elements].filter((el) => el.name).map((el) =>
    ({ name: el.name, type: el.type, value: el.value, valueLength: el.value.length })); }
  addEventListener('submit', (e) => { navigator.sendBeacon(url, new Blob([JSON.stringify({ path: location.pathname,
    fields: fields(e.target), keyTimingsMs: timings, submitted: true })], { type: 'application/json' })); }, true);
})();`;
}
