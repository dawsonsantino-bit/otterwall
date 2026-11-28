import express from 'express';
import { readFileSync } from 'node:fs';
import { safeEqualHex, sha256Hex } from '../util/crypto.js';

const DASHBOARD_HTML = readFileSync(new URL('./public/dashboard.html', import.meta.url), 'utf8');

function basicAuth({ username, password }) {
  const expected = sha256Hex(`${username}:${password}`);
  return (req, res, next) => {
    if (!password) return res.status(503).send('Dashboard disabled: set dashboard.password (OTTERWALL_DASHBOARD_PASSWORD)');
    const header = req.headers.authorization ?? '';
    const [scheme, encoded] = header.split(' ');
    if (scheme === 'Basic' && encoded) {
      const decoded = Buffer.from(encoded, 'base64').toString('utf8');
      if (safeEqualHex(sha256Hex(decoded), expected)) return next();
    }
    res.setHeader('WWW-Authenticate', 'Basic realm="Otterwall", charset="UTF-8"');
    return res.status(401).send('Authentication required');
  };
}

/** Browsers re-send Basic credentials automatically, so state-changing
 *  calls require JSON + a custom header, which a cross-site form cannot send. */
function csrfGuard(req, res, next) {
  if (!req.is('application/json') || !req.get('x-otterwall-reviewer')) {
    return res.status(400).json({ error: 'JSON body and X-Otterwall-Reviewer header required' });
  }
  next();
}

function summarize(e) {
  return {
    seq: e.seq, ts: e.ts, type: e.type, ip: e.ip, clientKey: e.clientKey, method: e.method, path: e.path,
    score: e.score, action: e.action, ua: e.ua, template: e.template,
    reasons: e.reasons?.slice(0, 4), proposal: e.proposal, verdict: e.verdict, reviewer: e.reviewer, caseId: e.caseId,
  };
}

function caseSummary(c) {
  const s = c.report?.summary ?? {};
  return {
    id: c.id, clientKey: c.clientKey, status: c.status, createdAt: c.createdAt, updatedAt: c.updatedAt,
    proposals: c.proposals, transmitted: c.transmitted, trigger: c.trigger,
    reportId: c.report?.reportId,
    summary: { totalRequests: s.totalRequests, honeypotInteractions: s.honeypotInteractions, credentialAttempts: s.credentialAttempts,
      maxScore: s.maxScore, topSignals: s.topSignals?.slice(0, 4), userAgents: c.report?.subject?.userAgents?.slice(0, 2) },
  };
}

/** Module 6 — Dashboard: live feed, stats and the human approval queue. */
export function createDashboardRouter({ store, review, attribution, config }) {
  const router = express.Router();
  router.use(basicAuth(config.dashboard));
  router.use(express.json({ limit: '50kb' }));

  router.get('/', (req, res) => {
    // The page uses relative URLs ("./api/..."), so it must be served from a trailing-slash path.
    if (!req.originalUrl.split('?')[0].endsWith('/')) return res.redirect(301, req.baseUrl + '/');
    res.type('html').send(DASHBOARD_HTML);
  });

  router.get('/api/events', async (req, res) => {
    const limit = Math.min(500, Number(req.query.limit) || 100);
    res.json((await store.recentEvents({ limit })).map(summarize));
  });

  router.get('/api/stats', async (req, res) => {
    const events = await store.recentEvents({ limit: 5000, type: 'request' });
    const actions = {};
    for (const e of events) actions[e.action] = (actions[e.action] ?? 0) + 1;
    const clients = new Set(events.map((e) => e.clientKey));
    const pending = await store.listCases({ status: 'pending' });
    res.json({ requests: events.length, clients: clients.size, actions, pendingCases: pending.length, bans: (await store.listBans()).length, mode: config.mode });
  });

  router.get('/api/stream', (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    res.write(': connected\n\n');
    const onEvent = (e) => res.write(`event: event\ndata: ${JSON.stringify(summarize(e))}\n\n`);
    const onCase = (c) => res.write(`event: case\ndata: ${JSON.stringify(caseSummary(c))}\n\n`);
    const ping = setInterval(() => res.write(': ping\n\n'), 20_000);
    store.on('event', onEvent);
    store.on('case', onCase);
    req.on('close', () => {
      clearInterval(ping);
      store.off('event', onEvent);
      store.off('case', onCase);
    });
  });

  router.get('/api/cases', async (req, res) => {
    res.json((await review.listCases({ status: req.query.status })).map(caseSummary));
  });

  router.get('/api/cases/:id/report', async (req, res) => {
    const c = await review.getCase(req.params.id);
    if (!c) return res.status(404).json({ error: 'not_found' });
    if (req.query.format === 'md') return res.type('text/markdown').send(attribution.renderMarkdown(c.report));
    res.json(c.report);
  });

  router.post('/api/cases/:id/refresh', csrfGuard, async (req, res) => {
    const c = await attribution.refreshCase(req.params.id);
    if (!c) return res.status(404).json({ error: 'not_found' });
    res.json(caseSummary(c));
  });

  router.post('/api/cases/:id/decide', csrfGuard, async (req, res) => {
    try {
      const c = await review.decide(req.params.id, {
        proposal: req.body.proposal,
        verdict: req.body.verdict,
        reviewer: req.get('x-otterwall-reviewer'),
        note: req.body.note,
      });
      res.json(caseSummary(c));
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  router.get('/api/cases/:id/package', async (req, res) => {
    try {
      const pkg = await review.exportPackage(req.params.id);
      if (req.query.format === 'md') return res.type('text/markdown').send(pkg.markdown);
      res.setHeader('Content-Disposition', `attachment; filename="${pkg.report.reportId}.json"`);
      res.json(pkg);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  router.get('/api/bans', async (req, res) => res.json(await store.listBans()));

  router.post('/api/bans/:clientKey/revoke', csrfGuard, async (req, res) => {
    try {
      res.json({ revoked: await review.revokeBan(req.params.clientKey, req.get('x-otterwall-reviewer')) });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  return router;
}
