export const CHROME_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

/** A request context that looks like an ordinary first visit from a real browser. */
export function makeCtx(overrides = {}) {
  const base = {
    id: 'test',
    ts: Date.now(),
    ip: '192.0.2.1',
    clientKey: '192.0.2.1',
    sessionId: 'a'.repeat(32),
    method: 'GET',
    path: '/demo',
    queryKeys: [],
    ua: CHROME_UA,
    headers: {
      'user-agent': CHROME_UA,
      accept: 'text/html',
      'accept-language': 'en-US,en;q=0.9',
      'sec-fetch-mode': 'navigate',
    },
    headerOrder: [],
    bodyShape: null,
    telemetry: null,
    fingerprint: { hash: 'f'.repeat(16), components: {} },
    history: {
      totalRequests: 1,
      requestsInWindow: 1,
      intervalSamples: 0,
      meanIntervalMs: 0,
      intervalCv: 0,
      distinctPaths: 1,
      cookieReturned: false,
      trapTripped: false,
      honeypotHits: 0,
    },
    reputation: { categories: [], matches: [] },
    challengePassed: false,
  };
  return {
    ...base,
    ...overrides,
    headers: { ...base.headers, ...(overrides.headers ?? {}) },
    history: { ...base.history, ...(overrides.history ?? {}) },
    reputation: { ...base.reputation, ...(overrides.reputation ?? {}) },
    ua: overrides.ua ?? overrides.headers?.['user-agent'] ?? base.ua,
  };
}

export const ORGANIC_TELEMETRY = {
  webdriver: false,
  mouseMoves: 80,
  mouseSpeedCv: 0.6,
  keystrokes: 0,
  keyIntervalCv: 0,
  touchEvents: 0,
  scrollEvents: 6,
  timeOnPageMs: 9000,
};
