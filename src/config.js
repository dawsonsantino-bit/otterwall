import { randomId } from './util/crypto.js';

/**
 * Default configuration. Every value can be overridden through
 * createOtterwall(options); nested objects are merged one level deep.
 */
export const DEFAULT_CONFIG = Object.freeze({
  /** "enforce" applies actions; "monitor" only scores and logs (safe rollout). */
  mode: 'enforce',

  /** Adds x-otterwall-score / x-otterwall-action headers. Demo only: in
   *  production this hands attackers a scoring oracle. */
  exposeDebugHeaders: false,

  /** Internal endpoints (telemetry beacon, challenge, honeypot recorder). */
  internalPrefix: '/__ow',

  /** Where the dashboard is mounted. */
  dashboardPath: '/otterwall',

  /** Paths that are never scored (health checks, static assets, ...). */
  excludePaths: [],

  /** HMAC secret for challenge tokens and canary IDs. */
  secret: null,

  ingestion: {
    historyWindowMs: 60_000,
  },

  /** Rate limit applied to clients the decision engine puts in "rate_limit". */
  rateLimit: {
    windowMs: 60_000,
    max: 10,
  },

  challenge: {
    /** Leading hex zeros required in sha256(nonce + solution). */
    difficulty: 4,
    nonceTtlMs: 5 * 60_000,
    passTtlMs: 30 * 60_000,
  },

  reputation: {
    /** CIDRs you have locally decided are hostile (e.g. from past incidents). */
    denylist: [],
    /** CIDRs of hosting/cloud providers (load from published provider lists). */
    datacenter: [],
  },

  honeypot: {
    /** Hidden links that no human should ever follow. Touching one is a strong signal. */
    trapPaths: [],
    /** Store raw passwords/tokens that bots submit? Default false: they may be
     *  real victims' stolen credentials, so we keep a SHA-256 + length instead. */
    storeSecrets: false,
    /** Small delay on honeypot responses to slow crawlers down. */
    tarpitMs: 150,
  },

  repeatOffender: {
    /** Honeypot hits after which a client is flagged for human review. */
    honeypotHitsToFlag: 5,
  },

  dashboard: {
    username: 'admin',
    password: null,
  },
});

export function resolveConfig(options = {}) {
  const config = {};
  for (const [key, value] of Object.entries(DEFAULT_CONFIG)) {
    const override = options[key];
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      config[key] = { ...value, ...(override || {}) };
    } else {
      config[key] = override !== undefined ? override : value;
    }
  }
  if (!['enforce', 'monitor'].includes(config.mode)) {
    throw new Error(`Invalid mode "${config.mode}" (expected "enforce" or "monitor")`);
  }
  config.secret ||= randomId(32);
  return config;
}
