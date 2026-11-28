/**
 * Sliding-window rate limiter for clients the decision engine has put in
 * the "rate_limit" band. In-memory and per-process; entries expire on their
 * own, which is what makes this action reversible.
 */
export function createRateLimiter({ windowMs, max }) {
  const hits = new Map();

  function take(key, now = Date.now()) {
    const recent = (hits.get(key) ?? []).filter((t) => now - t < windowMs);
    if (recent.length >= max) {
      hits.set(key, recent);
      const retryAfterSec = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
      return { allowed: false, retryAfterSec };
    }
    recent.push(now);
    hits.set(key, recent);
    return { allowed: true, retryAfterSec: 0 };
  }

  // Drop idle keys so memory does not grow without bound.
  const sweeper = setInterval(() => {
    const now = Date.now();
    for (const [key, times] of hits) if (!times.some((t) => now - t < windowMs)) hits.delete(key);
  }, windowMs);
  sweeper.unref();

  return { take };
}
