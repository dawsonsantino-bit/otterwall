import { clamp } from '../util/stats.js';

/**
 * Browser telemetry is client-supplied, so it is untrusted: whitelist the
 * fields, coerce types and clamp ranges. A determined bot can forge it;
 * the detection engine treats it as one signal among many.
 *
 * Privacy: the beacon reports counts and timing statistics only. It never
 * contains key values, field contents or mouse coordinates.
 */
const NUMBER_FIELDS = {
  mouseMoves: [0, 1e6],
  mouseSpeedCv: [0, 100],
  touchEvents: [0, 1e6],
  keystrokes: [0, 1e6],
  keyIntervalCv: [0, 100],
  scrollEvents: [0, 1e6],
  timeOnPageMs: [0, 864e5],
  formFillMs: [0, 864e5],
  screenWidth: [0, 20000],
  screenHeight: [0, 20000],
  hardwareConcurrency: [0, 1024],
  pluginsLength: [0, 1000],
  timezoneOffset: [-1000, 1000],
};

export function sanitizeTelemetry(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const t = {};
  for (const [field, [lo, hi]] of Object.entries(NUMBER_FIELDS)) {
    const v = Number(raw[field]);
    if (raw[field] !== undefined && raw[field] !== null && Number.isFinite(v)) t[field] = clamp(v, lo, hi);
  }
  if (typeof raw.webdriver === 'boolean') t.webdriver = raw.webdriver;
  if (typeof raw.timezone === 'string') t.timezone = raw.timezone.slice(0, 64);
  if (Array.isArray(raw.languages)) t.languages = raw.languages.slice(0, 10).map((l) => String(l).slice(0, 35));
  return t;
}

/** Served at <internalPrefix>/telemetry.js and included on protected pages. */
export function telemetryClientScript(prefix) {
  return `(() => {
  const endpoint = ${JSON.stringify(prefix + '/t')};
  const start = performance.now();
  const s = { mouseMoves: 0, touchEvents: 0, keystrokes: 0, scrollEvents: 0 };
  const speeds = [], keyGaps = [];
  let last = null, lastKey = null, formStart = null, formFillMs = null, dirty = true;
  const cv = (xs) => { if (xs.length < 2) return 0; const m = xs.reduce((a, b) => a + b, 0) / xs.length;
    if (!m) return 0; const v = xs.reduce((a, x) => a + (x - m) ** 2, 0) / (xs.length - 1); return Math.sqrt(v) / m; };
  addEventListener('mousemove', (e) => { s.mouseMoves++; dirty = true;
    if (last) { const dt = e.timeStamp - last.t; if (dt > 0) speeds.push(Math.hypot(e.clientX - last.x, e.clientY - last.y) / dt); }
    last = { x: e.clientX, y: e.clientY, t: e.timeStamp }; if (speeds.length > 200) speeds.shift(); }, { passive: true });
  addEventListener('touchstart', () => { s.touchEvents++; dirty = true; }, { passive: true });
  addEventListener('scroll', () => { s.scrollEvents++; dirty = true; }, { passive: true });
  addEventListener('keydown', (e) => { s.keystrokes++; dirty = true;   // timing only, never the key
    if (lastKey !== null) keyGaps.push(e.timeStamp - lastKey); lastKey = e.timeStamp; if (keyGaps.length > 200) keyGaps.shift(); });
  addEventListener('focusin', (e) => { if (formStart === null && e.target.form) formStart = performance.now(); });
  addEventListener('submit', () => { if (formStart !== null) formFillMs = performance.now() - formStart; send(true); }, true);
  function payload() { return JSON.stringify({ ...s, mouseSpeedCv: cv(speeds), keyIntervalCv: cv(keyGaps),
    timeOnPageMs: performance.now() - start, formFillMs, webdriver: navigator.webdriver === true,
    screenWidth: screen.width, screenHeight: screen.height, hardwareConcurrency: navigator.hardwareConcurrency || 0,
    pluginsLength: navigator.plugins ? navigator.plugins.length : 0, timezoneOffset: new Date().getTimezoneOffset(),
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, languages: navigator.languages || [] }); }
  function send(force) { if (!dirty && !force) return; dirty = false;
    navigator.sendBeacon(endpoint, new Blob([payload()], { type: 'application/json' })); }
  setTimeout(() => send(true), 1500); setInterval(send, 4000);
  addEventListener('pagehide', () => send(true));
})();`;
}
