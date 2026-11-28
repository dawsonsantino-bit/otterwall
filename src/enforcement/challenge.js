import { hmacHex, randomId, safeEqualHex, sha256Hex } from '../util/crypto.js';
import { appendSetCookie, wantsHtml } from '../util/http.js';

/**
 * Proof-of-work challenge. The browser must find a number n such that
 * sha256(nonce + n) starts with `difficulty` hex zeros. Cheap for one real
 * visitor (about a second), expensive for a bot fleet making thousands of
 * requests. Passing grants a short-lived, HMAC-signed cookie bound to the
 * client key, so it cannot simply be shared across a botnet.
 */

export function makeNonce(clientKey, secret, now = Date.now()) {
  const body = `${now}.${randomId(8)}`;
  return `${body}.${hmacHex(secret, `${body}.${clientKey}`)}`;
}

export function verifySolution({ nonce, solution, clientKey, secret, difficulty, ttlMs, now = Date.now() }) {
  if (typeof nonce !== 'string' || (typeof solution !== 'string' && typeof solution !== 'number')) return false;
  const parts = nonce.split('.');
  if (parts.length !== 3) return false;
  const [ts, rand, sig] = parts;
  if (!safeEqualHex(sig, hmacHex(secret, `${ts}.${rand}.${clientKey}`))) return false;
  if (!(now - Number(ts) <= ttlMs)) return false;
  return sha256Hex(nonce + String(solution)).startsWith('0'.repeat(difficulty));
}

export function makePassToken(clientKey, secret, ttlMs, now = Date.now()) {
  const exp = now + ttlMs;
  return `${exp}.${hmacHex(secret, `pass.${exp}.${clientKey}`)}`;
}

export function verifyPassToken(token, clientKey, secret, now = Date.now()) {
  if (typeof token !== 'string') return false;
  const [exp, sig] = token.split('.');
  if (!exp || !sig || !(Number(exp) > now)) return false;
  return safeEqualHex(sig, hmacHex(secret, `pass.${exp}.${clientKey}`));
}

export function createChallenge({ config }) {
  const { difficulty, nonceTtlMs, passTtlMs } = config.challenge;
  const verifyUrl = `${config.internalPrefix}/challenge`;

  function issue(req, res, ctx) {
    const nonce = makeNonce(ctx.clientKey, config.secret);
    res.status(403).setHeader('Cache-Control', 'no-store');
    if (!wantsHtml(req)) {
      return res.json({ error: 'challenge_required', challenge: { nonce, difficulty, verifyUrl } });
    }
    return res.type('html').send(challengePage({ nonce, difficulty, verifyUrl }));
  }

  /** POST <prefix>/challenge  { nonce, solution } */
  function verifyHandler(clientKeyOf) {
    return (req, res) => {
      const clientKey = clientKeyOf(req);
      const ok = verifySolution({
        nonce: req.body?.nonce,
        solution: req.body?.solution,
        clientKey,
        secret: config.secret,
        difficulty,
        ttlMs: nonceTtlMs,
      });
      if (!ok) return res.status(400).json({ ok: false });
      const token = makePassToken(clientKey, config.secret, passTtlMs);
      appendSetCookie(res, `ow_pass=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(passTtlMs / 1000)}`);
      return res.json({ ok: true });
    };
  }

  return { issue, verifyHandler };
}

function challengePage({ nonce, difficulty, verifyUrl }) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Just a moment</title><style>body{font:16px system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f6f4ef;color:#1d2a2e}
@media (prefers-color-scheme:dark){body{background:#12191b;color:#e6ece9}}main{text-align:center;padding:16px}</style></head>
<body><main><p style="font-size:40px;margin:0">🦦</p><h1 style="font-size:20px">Checking your browser…</h1>
<p id="s">This takes a second and only happens once.</p></main>
<script>(async()=>{const n=${JSON.stringify(nonce)},d=${difficulty},p='0'.repeat(d),e=new TextEncoder();
for(let i=0;;i++){const h=await crypto.subtle.digest('SHA-256',e.encode(n+i));
const x=[...new Uint8Array(h)].map(b=>b.toString(16).padStart(2,'0')).join('');
if(x.startsWith(p)){const r=await fetch(${JSON.stringify(verifyUrl)},{method:'POST',headers:{'content-type':'application/json'},
body:JSON.stringify({nonce:n,solution:String(i)})});if(r.ok)location.reload();else document.getElementById('s').textContent='Check failed. Please reload.';return;}}})();</script>
</body></html>`;
}
