/**
 * Transparent detection rules.
 *
 * Each rule looks at the request context and returns a human-readable
 * detail string when it fires, or null. Its weight is a log-odds
 * contribution: positive = evidence of a bot, negative = evidence of a human.
 * The scorer sums the weights of the rules that fired, adds a prior (bias),
 * and squashes the total through a sigmoid. That is exactly a logistic
 * regression with hand-picked weights, so a trained model can later learn
 * these weights (or replace the rules outright) with the same output shape.
 */

const AUTOMATION_UA =
  /\b(curl|wget|python-requests|python-urllib|aiohttp|httpx|go-http-client|java\/|okhttp|libwww-perl|scrapy|httpclient|axios|node-fetch|undici|phantomjs|selenium|puppeteer|playwright|zgrab|masscan|nmap|nikto|sqlmap|nuclei|gobuster|dirbuster)\b/i;

const SCANNER_PATH =
  /(^|\/)(\.env|\.git\/|\.svn|\.ds_store|wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|server-status|actuator|\.aws|config\.(php|json|ya?ml)|etc\/passwd|cgi-bin|vendor\/phpunit|boaform|hnap1)/i;

export const DEFAULT_BIAS = -2.0; // prior ≈ 12% bot before any evidence

export const DEFAULT_RULES = [
  // --- User-Agent & header consistency -------------------------------------
  {
    id: 'ua.missing',
    weight: 2.5,
    evaluate: (c) => (!c.ua ? 'No User-Agent header' : null),
  },
  {
    id: 'ua.automation_tool',
    weight: 3.0,
    evaluate: (c) => {
      const m = c.ua.match(AUTOMATION_UA);
      return m ? `User-Agent identifies an automation tool ("${m[1]}")` : null;
    },
  },
  {
    id: 'ua.headless',
    weight: 3.0,
    evaluate: (c) => (/headless/i.test(c.ua) ? 'User-Agent reports a headless browser' : null),
  },
  {
    id: 'headers.no_accept_language',
    weight: 1.0,
    evaluate: (c) => (c.ua && !c.headers['accept-language'] ? 'No Accept-Language header (real browsers always send one)' : null),
  },
  {
    id: 'headers.browser_mismatch',
    weight: 1.5,
    evaluate: (c) => {
      const m = c.ua.match(/Chrome\/(\d+)/);
      if (!m || Number(m[1]) < 80 || /headless/i.test(c.ua)) return null;
      return c.headers['sec-fetch-mode'] ? null : `Claims Chrome ${m[1]} but sends no Fetch Metadata headers`;
    },
  },

  // --- Browser telemetry (client beacon) -----------------------------------
  {
    id: 'telemetry.webdriver',
    weight: 4.0,
    evaluate: (c) => (c.telemetry?.webdriver === true ? 'navigator.webdriver is true (automated browser)' : null),
  },
  {
    id: 'telemetry.absent',
    weight: 0.75,
    evaluate: (c) =>
      !c.telemetry && c.history.totalRequests > 3
        ? `No browser telemetry after ${c.history.totalRequests} requests (page JavaScript never ran)`
        : null,
  },
  {
    id: 'telemetry.no_interaction',
    weight: 1.5,
    evaluate: (c) => {
      const t = c.telemetry;
      if (!t || (t.timeOnPageMs ?? 0) < 3000) return null;
      const none = !t.mouseMoves && !t.touchEvents && !t.keystrokes && !t.scrollEvents;
      return none ? `No mouse, touch, scroll or key events in ${Math.round(t.timeOnPageMs / 1000)}s on page` : null;
    },
  },
  {
    id: 'telemetry.linear_mouse',
    weight: 1.5,
    evaluate: (c) => {
      const t = c.telemetry;
      return t && t.mouseMoves >= 10 && t.mouseSpeedCv < 0.05
        ? `Mouse speed is unnaturally constant (CV ${t.mouseSpeedCv.toFixed(3)})`
        : null;
    },
  },
  {
    id: 'telemetry.synthetic_typing',
    weight: 1.5,
    evaluate: (c) => {
      const t = c.telemetry;
      return t && t.keystrokes >= 8 && t.keyIntervalCv < 0.1
        ? `Keystroke timing is metronomic (CV ${t.keyIntervalCv.toFixed(3)})`
        : null;
    },
  },
  {
    id: 'telemetry.instant_form',
    weight: 2.0,
    evaluate: (c) => {
      const f = c.telemetry?.formFillMs;
      return typeof f === 'number' && f < 1000 ? `Form completed in ${Math.round(f)}ms` : null;
    },
  },
  {
    id: 'telemetry.organic_interaction',
    weight: -2.5,
    evaluate: (c) => {
      const t = c.telemetry;
      if (!t || t.webdriver) return null;
      if (t.mouseMoves >= 15 && t.mouseSpeedCv >= 0.25) return 'Natural, irregular mouse movement';
      if (t.touchEvents >= 5) return 'Natural touch interaction';
      if (t.keystrokes >= 8 && t.keyIntervalCv >= 0.25) return 'Natural, irregular typing rhythm';
      return null;
    },
  },

  // --- Session & timing ----------------------------------------------------
  {
    id: 'session.cookieless',
    weight: 1.0,
    evaluate: (c) =>
      !c.history.cookieReturned && c.history.totalRequests > 3
        ? `Never returned the session cookie across ${c.history.totalRequests} requests`
        : null,
  },
  {
    id: 'rate.elevated',
    weight: 1.0,
    evaluate: (c) => {
      const n = c.history.requestsInWindow;
      return n > 30 && n <= 90 ? `${n} requests in the last minute` : null;
    },
  },
  {
    id: 'rate.flood',
    weight: 2.5,
    evaluate: (c) => (c.history.requestsInWindow > 90 ? `${c.history.requestsInWindow} requests in the last minute` : null),
  },
  {
    id: 'timing.robotic',
    weight: 1.5,
    evaluate: (c) => {
      const h = c.history;
      return h.intervalSamples >= 5 && h.intervalCv < 0.15
        ? `Requests arrive like clockwork (every ~${h.meanIntervalMs}ms, CV ${h.intervalCv.toFixed(3)})`
        : null;
    },
  },

  // --- Intent --------------------------------------------------------------
  {
    id: 'path.scanner_probe',
    weight: 3.5,
    evaluate: (c) => (SCANNER_PATH.test(c.path) ? `Probed a known vulnerability-scanner path (${c.path})` : null),
  },
  {
    id: 'trap.tripped',
    weight: 4.0,
    evaluate: (c) => (c.history.trapTripped ? 'Followed a hidden trap link no human can see' : null),
  },

  // --- Local reputation ----------------------------------------------------
  {
    id: 'reputation.denylist',
    weight: 3.0,
    evaluate: (c) => (c.reputation?.categories.includes('denylist') ? 'IP is on the local denylist' : null),
  },
  {
    id: 'reputation.datacenter',
    weight: 1.0,
    evaluate: (c) =>
      c.reputation?.categories.includes('datacenter') ? 'IP belongs to a hosting/datacenter range' : null,
  },
];
