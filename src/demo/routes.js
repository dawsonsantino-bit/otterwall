import express from 'express';

const PRODUCTS = [
  { id: 1, name: 'River Stone Mug', price: 18 },
  { id: 2, name: 'Kelp Wrap Scarf', price: 32 },
  { id: 3, name: 'Driftwood Coaster Set', price: 24 },
  { id: 4, name: 'Tidepool Field Guide', price: 21 },
  { id: 5, name: 'Raft Rope Hammock', price: 89 },
  { id: 6, name: 'Otter Pup Plush', price: 16 },
];

/** The trap link: present in the HTML, invisible to humans, disallowed in robots.txt. */
export const DEMO_TRAP_PATH = '/demo/specials-archive';

/**
 * A tiny fake shop ("Otter Supply Co.") that Otterwall protects in the demo.
 * These are the *real* routes. Flagged clients never reach them: the
 * honeypot answers instead.
 */
export function createDemoRouter({ internalPrefix }) {
  const router = express.Router();

  router.get('/', (req, res) => {
    res.type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Otter Supply Co.</title>
<style>body{font:15px system-ui,sans-serif;max-width:760px;margin:32px auto;padding:0 16px;color:#1c2629;background:#f5f3ee}
@media (prefers-color-scheme:dark){body{background:#101618;color:#e4ebe8}a{color:#5fb7bf}}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:10px}.p{border:1px solid #ccc5;border-radius:8px;padding:10px}
input{padding:8px;margin:4px 0 10px;width:100%;max-width:300px;display:block}</style></head><body>
<h1>🦦 Otter Supply Co.</h1>
<p>A demo storefront protected by Otterwall. Move your mouse around and browse: you're a human, so you should never notice it.</p>
<form action="/demo/search"><input name="q" placeholder="Search products" aria-label="Search"></form>
<div class="grid">${PRODUCTS.map((p) => `<div class="p"><b>${p.name}</b><br>$${p.price}</div>`).join('')}</div>
<h2>Sign in</h2>
<form method="post" action="/demo/login"><label>Email<input name="email" type="email"></label>
<label>Password<input name="password" type="password"></label><button>Sign in</button></form>
<a href="${DEMO_TRAP_PATH}" style="position:absolute;left:-9999px" tabindex="-1" aria-hidden="true" rel="nofollow">archive</a>
<script src="${internalPrefix}/telemetry.js" defer></script></body></html>`);
  });

  router.get('/search', (req, res) => {
    const q = String(req.query.q ?? '').toLowerCase().slice(0, 100);
    res.json({ q, results: PRODUCTS.filter((p) => p.name.toLowerCase().includes(q)) });
  });

  router.get('/api/products', (req, res) => {
    const page = Math.max(1, Number(req.query.page) || 1);
    res.json({ page, items: PRODUCTS.slice((page - 1) * 3, page * 3), hasMore: page * 3 < PRODUCTS.length });
  });

  router.post('/login', (req, res) => {
    // The demo has no accounts. Real users get an honest failure.
    res.status(401).json({ success: false, error: 'Invalid email or password' });
  });

  return router;
}
