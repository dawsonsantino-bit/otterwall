import express from 'express';
import { resolveConfig } from './config.js';
import { MemoryStore } from './store/index.js';
import { createIngestion } from './ingestion/index.js';
import { sanitizeTelemetry, telemetryClientScript } from './ingestion/telemetry.js';
import { createLocalReputation } from './intel/localReputation.js';
import { createDetector } from './detection/index.js';
import { DecisionEngine } from './decision/index.js';
import { createChallenge } from './enforcement/challenge.js';
import { createRateLimiter } from './enforcement/rateLimiter.js';
import { createEnforcer } from './enforcement/index.js';
import { createHoneypot } from './honeypot/index.js';
import { createAttribution } from './attribution/index.js';
import { createReviewQueue } from './review/index.js';
import { createDashboardRouter } from './dashboard/index.js';
import { normalizeIp, parseCookies } from './util/http.js';
import { SID_COOKIE } from './ingestion/index.js';

export { resolveConfig, DEFAULT_CONFIG } from './config.js';
export { RulesDetector, DEFAULT_RULES } from './detection/index.js';
export { DecisionEngine, ACTIONS, DEFAULT_POLICY } from './decision/index.js';
export { MemoryStore, SupabaseStore, createStoreFromEnv, verifyChain } from './store/index.js';
export { createAbuseIpdbFeed, createSpamhausFeed } from './attribution/feeds/index.js';

/**
 * Wire all modules together. Every piece can be swapped:
 *   createOtterwall({ store, detector, decisionEngine, feeds, ...config })
 *
 * Usage:
 *   const ow = createOtterwall({ ... });
 *   app.use(express.json());
 *   ow.mount(app);          // internal routes, dashboard, then the protection middleware
 *   app.get('/', ...);      // your routes, now protected
 */
export function createOtterwall(options = {}) {
  const { store = new MemoryStore(), detector, decisionEngine, feeds = [], ...rest } = options;
  const config = resolveConfig(rest);
  store.setMaxListeners?.(100);
  if (store.listenerCount?.('error') === 0) store.on('error', (err) => console.error('[otterwall]', err));

  const reputation = createLocalReputation(config.reputation);
  const ingestion = createIngestion({ store, config, reputation });
  const det = detector ?? createDetector();
  const engine = decisionEngine ?? new DecisionEngine({ honeypotHitsToFlag: config.repeatOffender.honeypotHitsToFlag });
  const challenge = createChallenge({ config });
  const rateLimiter = createRateLimiter(config.rateLimit);
  const honeypot = createHoneypot({ store, config });
  const review = createReviewQueue({ store });
  const attribution = createAttribution({ store, feeds, review });
  const enforce = createEnforcer({ config, challenge, rateLimiter, honeypot });

  const clientKeyOf = (req) => normalizeIp(req.ip || req.socket?.remoteAddress);

  /** Ingest → detect → decide → record → enforce. */
  async function protect(req, res, next) {
    try {
      if (isExcluded(req.path)) return next();
      const ctx = await ingestion.capture(req, res);

      const ban = await store.getBan(ctx.clientKey);
      if (ban) {
        const decision = { action: 'block', score: 1, authorizedBy: ban.approvedBy, notes: [`human-approved ban (case ${ban.caseId})`] };
        await recordRequest(ctx, { score: 1, reasons: [], model: 'human-ban' }, decision);
        return enforce(decision, ctx, req, res, next);
      }

      const detection = await det.score(ctx);
      const decision = engine.decide(detection, ctx);
      await recordRequest(ctx, detection, decision);

      if (decision.action === 'flag_for_human') {
        attribution.openOrRefreshCase(ctx.clientKey, { reqId: ctx.id, score: detection.score }).catch((err) => store.emit('error', err));
      }

      if (config.mode === 'monitor') return next();
      return enforce(decision, ctx, req, res, next);
    } catch (err) {
      next(err);
    }
  }

  function isExcluded(path) {
    return (
      path.startsWith(config.internalPrefix) ||
      path === config.dashboardPath || path.startsWith(config.dashboardPath + '/') ||
      config.excludePaths.some((p) => path === p || path.startsWith(p.endsWith('/') ? p : p + '/'))
    );
  }

  function recordRequest(ctx, detection, decision) {
    return store.appendEvent({
      type: 'request',
      clientKey: ctx.clientKey,
      ip: ctx.ip,
      sessionId: ctx.sessionId,
      method: ctx.method,
      path: ctx.path,
      ua: ctx.ua,
      fingerprint: ctx.fingerprint.hash,
      bodyShape: ctx.bodyShape,
      score: detection.score,
      reasons: detection.reasons,
      model: detection.model,
      action: decision.action,
      notes: decision.notes,
      proposals: decision.proposals,
      mode: config.mode,
    });
  }

  /** Internal endpoints: telemetry beacon, challenge verification, honeypot recorder. */
  const internalRouter = express.Router();
  internalRouter.use(express.json({ limit: '20kb', type: ['application/json', 'text/plain'] }));
  internalRouter.get('/telemetry.js', (req, res) => res.type('js').send(telemetryClientScript(config.internalPrefix)));
  internalRouter.get('/hp.js', (req, res) => res.type('js').send(honeypot.recorderScript()));
  internalRouter.post('/t', async (req, res) => {
    const sid = parseCookies(req.headers.cookie)[SID_COOKIE];
    const t = sanitizeTelemetry(req.body);
    if (sid && /^[a-f0-9]{32}$/.test(sid) && t) await store.setTelemetry(sid, t);
    res.status(204).end();
  });
  internalRouter.post('/challenge', challenge.verifyHandler(clientKeyOf));
  internalRouter.post('/hp', honeypot.recordInputsHandler(clientKeyOf));

  const dashboardRouter = createDashboardRouter({ store, review, attribution, config });

  function mount(app) {
    app.use(config.internalPrefix, internalRouter);
    app.use(config.dashboardPath, dashboardRouter);
    app.use(protect);
    return app;
  }

  return {
    config,
    store,
    detector: det,
    decisionEngine: engine,
    ingestion,
    honeypot,
    attribution,
    review,
    middleware: protect,
    internalRouter,
    dashboardRouter,
    mount,
  };
}
