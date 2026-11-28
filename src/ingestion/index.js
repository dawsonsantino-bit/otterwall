import { randomId, sha256Hex } from '../util/crypto.js';
import { appendSetCookie, normalizeIp, parseCookies } from '../util/http.js';
import { coefficientOfVariation, mean } from '../util/stats.js';
import { verifyPassToken } from '../enforcement/challenge.js';

export const SID_COOKIE = 'ow_sid';
export const PASS_COOKIE = 'ow_pass';

/** Headers worth keeping. Cookie/Authorization are deliberately never stored. */
const KEPT_HEADERS = [
  'user-agent', 'accept', 'accept-language', 'accept-encoding', 'connection', 'referer', 'origin',
  'content-type', 'dnt', 'upgrade-insecure-requests', 'sec-fetch-site', 'sec-fetch-mode',
  'sec-fetch-dest', 'sec-fetch-user', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform',
];

export function pickHeaders(headers) {
  const out = {};
  for (const h of KEPT_HEADERS) if (headers[h] !== undefined) out[h] = String(headers[h]).slice(0, 512);
  return out;
}

/** Describe a body's structure (keys + types) without storing its values. */
export function bodyShape(value, depth = 0) {
  if (value === null || value === undefined) return null;
  if (Array.isArray(value)) return depth >= 3 ? 'array' : [value.length, bodyShape(value[0], depth + 1)];
  if (typeof value === 'object') {
    if (depth >= 3) return 'object';
    const out = {};
    for (const key of Object.keys(value).slice(0, 50)) out[key] = bodyShape(value[key], depth + 1);
    return out;
  }
  return typeof value;
}

/**
 * Server-side fingerprint: hashes stable header traits (including header
 * order, which differs between real browsers and HTTP libraries) plus any
 * device traits from the telemetry beacon.
 */
export function fingerprint(headers, headerOrder, telemetry) {
  const components = {
    ua: headers['user-agent'] ?? '',
    acceptLanguage: headers['accept-language'] ?? '',
    acceptEncoding: headers['accept-encoding'] ?? '',
    secChUa: headers['sec-ch-ua'] ?? '',
    platform: headers['sec-ch-ua-platform'] ?? '',
    headerOrder: headerOrder.join(','),
    screen: telemetry ? `${telemetry.screenWidth ?? '?'}x${telemetry.screenHeight ?? '?'}` : null,
    timezone: telemetry?.timezone ?? null,
    hardwareConcurrency: telemetry?.hardwareConcurrency ?? null,
  };
  return { hash: sha256Hex(JSON.stringify(components)).slice(0, 16), components };
}

function updateHistory(state, now, path, windowMs) {
  state.totalRequests += 1;
  state.requestTimes.push(now);
  state.requestTimes = state.requestTimes.filter((t) => now - t <= windowMs).slice(-200);
  state.recentPaths.push(path);
  if (state.recentPaths.length > 50) state.recentPaths.shift();

  const times = state.requestTimes.slice(-21);
  const intervals = times.slice(1).map((t, i) => t - times[i]);
  return {
    firstSeen: state.firstSeen,
    totalRequests: state.totalRequests,
    requestsInWindow: state.requestTimes.length,
    intervalSamples: intervals.length,
    meanIntervalMs: Math.round(mean(intervals)),
    intervalCv: coefficientOfVariation(intervals),
    distinctPaths: new Set(state.recentPaths).size,
    cookieReturned: state.cookieReturned,
    trapTripped: state.trapTripped,
    honeypotHits: state.honeypotHits,
  };
}

/**
 * Module 1 — Ingestion. Turns an Express request into a "request context":
 * a plain object of signals that the detection engine scores. Detection is
 * a pure function of this object, which keeps it easy to test and replace.
 */
export function createIngestion({ store, config, reputation }) {
  async function capture(req, res) {
    const now = Date.now();
    const ip = normalizeIp(req.ip || req.socket?.remoteAddress);
    const clientKey = ip; // v1 keys clients by IP; see roadmap for fingerprint-linked identities
    const cookies = parseCookies(req.headers.cookie);

    let sessionId = cookies[SID_COOKIE];
    const cookieReturned = typeof sessionId === 'string' && /^[a-f0-9]{32}$/.test(sessionId);
    if (!cookieReturned) {
      sessionId = randomId(16);
      appendSetCookie(res, `${SID_COOKIE}=${sessionId}; Path=/; HttpOnly; SameSite=Lax`);
    }

    const headers = pickHeaders(req.headers);
    const headerOrder = [];
    for (let i = 0; i < req.rawHeaders.length; i += 2) headerOrder.push(req.rawHeaders[i].toLowerCase());
    const telemetry = await store.getTelemetry(sessionId);

    const state = await store.getClientState(clientKey);
    if (cookieReturned) state.cookieReturned = true;
    if (config.honeypot.trapPaths.includes(req.path)) state.trapTripped = true;
    const history = updateHistory(state, now, req.path, config.ingestion.historyWindowMs);
    await store.saveClientState(clientKey, state);

    return {
      id: randomId(8),
      ts: now,
      ip,
      clientKey,
      sessionId,
      method: req.method,
      path: req.path,
      queryKeys: Object.keys(req.query ?? {}).slice(0, 50),
      ua: headers['user-agent'] ?? '',
      headers,
      headerOrder,
      bodyShape: bodyShape(req.body),
      telemetry,
      fingerprint: fingerprint(headers, headerOrder, telemetry),
      history,
      reputation: reputation.lookup(ip),
      challengePassed: verifyPassToken(cookies[PASS_COOKIE], clientKey, config.secret),
    };
  }

  /** Standalone middleware: attach the context as req.otterwall and continue. */
  function middleware() {
    return async (req, res, next) => {
      try {
        req.otterwall = await capture(req, res);
        next();
      } catch (err) {
        next(err);
      }
    };
  }

  return { capture, middleware };
}
