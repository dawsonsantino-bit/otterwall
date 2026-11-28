/**
 * Fake-but-plausible content for the honeypot. Deterministic per client
 * (seeded PRNG) so a bot that re-requests a page sees consistent data and
 * does not notice it is being fed a decoy. All emails use example.com and
 * all secrets are obviously-fake canary strings.
 */

const FIRST = ['Avery', 'Jordan', 'Riley', 'Morgan', 'Casey', 'Quinn', 'Rowan', 'Sage', 'Emerson', 'Harper'];
const LAST = ['Lee', 'Patel', 'Garcia', 'Nguyen', 'Kim', 'Okafor', 'Silva', 'Novak', 'Haddad', 'Brooks'];
const PRODUCTS = ['River Stone Mug', 'Kelp Wrap Scarf', 'Driftwood Coaster Set', 'Tidepool Field Guide',
  'Raft Rope Hammock', 'Clamshell Pocket Knife', 'Otter Pup Plush', 'Estuary Rain Jacket'];

const pick = (arr, rand) => arr[Math.floor(rand() * arr.length)];
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export function fakeRecords({ path, page, canary, rand }) {
  const isUsers = /user|member|customer|account/.test(path);
  const items = Array.from({ length: 10 }, (_, i) => {
    const id = (page - 1) * 10 + i + 1;
    if (isUsers) {
      const first = pick(FIRST, rand), last = pick(LAST, rand);
      return { id, name: `${first} ${last}`, email: `${first}.${last}.${canary}${id}@example.com`.toLowerCase(), plan: pick(['free', 'pro', 'team'], rand) };
    }
    return { id, sku: `SKU-${canary.slice(0, 4).toUpperCase()}-${1000 + id}`, name: pick(PRODUCTS, rand), price: Number((5 + rand() * 120).toFixed(2)), stock: Math.floor(rand() * 400) };
  });
  return { page, perPage: 10, total: 4870, hasMore: true, items };
}

export function fakeConfigFile(canary) {
  return [
    'APP_ENV=production',
    'APP_DEBUG=false',
    'DB_HOST=db-primary.internal',
    'DB_USER=app_rw',
    `DB_PASSWORD=ow-canary-${canary}-db`,
    `API_SECRET=ow-canary-${canary}-api`,
    `MAIL_PASSWORD=ow-canary-${canary}-mail`,
    '',
  ].join('\n');
}

const shell = (title, body) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><style>body{font:15px system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;color:#222}
input{display:block;margin:6px 0 12px;padding:8px;width:100%;max-width:320px}a{color:#2563eb}</style></head><body>${body}</body></html>`;

export function fakeLoginPage(path, recorderSrc) {
  return shell('Sign in', `<h1>Sign in</h1><form method="post" action="${esc(path)}">
<label>Email or username<input name="username" autocomplete="username"></label>
<label>Password<input name="password" type="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button></form><script src="${esc(recorderSrc)}"></script>`);
}

export function fakeAccountPage(canary, rand) {
  const rows = Array.from({ length: 5 }, (_, i) =>
    `<tr><td>#${48210 + i}</td><td>${esc(pick(PRODUCTS, rand))}</td><td>$${(10 + rand() * 90).toFixed(2)}</td></tr>`).join('');
  return shell('Your account', `<h1>Welcome back</h1><p>Signed in as member.${esc(canary)}@example.com</p>
<h2>Recent orders</h2><table>${rows}</table><p><a href="/account/billing">Billing</a> · <a href="/account/api-keys">API keys</a></p>`);
}

export function fakeHtmlPage(path, rand) {
  const links = Array.from({ length: 6 }, () => {
    const slug = pick(['archive', 'catalog', 'export', 'reports', 'backup', 'internal'], rand);
    const n = Math.floor(rand() * 900) + 100;
    return `<li><a href="${esc(path.replace(/\/$/, ''))}/${slug}-${n}">${slug} ${n}</a></li>`;
  }).join('');
  return shell('Index', `<h1>Index of ${esc(path)}</h1><ul>${links}</ul>`);
}
