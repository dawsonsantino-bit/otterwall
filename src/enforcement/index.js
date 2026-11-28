import { assertAutonomous } from '../decision/index.js';

/**
 * Applies a decision to the HTTP response. Only reversible actions can be
 * executed here; "block" is the one exception and is only reached for
 * clients a human has explicitly banned through the review queue.
 */
export function createEnforcer({ config, challenge, rateLimiter, honeypot }) {
  return async function enforce(decision, ctx, req, res, next) {
    if (config.exposeDebugHeaders) {
      res.setHeader('x-otterwall-score', String(decision.score));
      res.setHeader('x-otterwall-action', decision.action);
    }

    if (decision.action === 'block') {
      if (!decision.authorizedBy) throw new Error('block requires a human authorization record');
      return res.status(403).type('text').send('Forbidden');
    }

    assertAutonomous(decision.action);

    switch (decision.action) {
      case 'allow':
        return next();
      case 'challenge':
        return challenge.issue(req, res, ctx);
      case 'rate_limit': {
        const { allowed, retryAfterSec } = rateLimiter.take(ctx.clientKey);
        if (allowed) return next();
        res.setHeader('Retry-After', String(retryAfterSec));
        return res.status(429).json({ error: 'too_many_requests', retryAfterSec });
      }
      case 'honeypot':
      case 'flag_for_human':
        return honeypot.serve(req, res, ctx);
      default:
        throw new Error(`Unhandled action: ${decision.action}`);
    }
  };
}
