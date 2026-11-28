/**
 * Module 3 — Decision engine.
 *
 * Maps a detection score to an action and enforces Hard Design Rule 2:
 * reversible actions are decided autonomously; irreversible actions are
 * only ever *proposed* to a human reviewer.
 */

export const ACTIONS = Object.freeze({
  allow:          { reversible: true,  autonomous: true,  description: 'Pass the request through' },
  challenge:      { reversible: true,  autonomous: true,  description: 'Require a proof-of-work browser challenge' },
  rate_limit:     { reversible: true,  autonomous: true,  description: 'Throttle the client (expires automatically)' },
  honeypot:       { reversible: true,  autonomous: true,  description: 'Serve convincing fake data and record behaviour' },
  flag_for_human: { reversible: true,  autonomous: true,  description: 'Honeypot + open an evidence case for human review' },
  // Not autonomous. The engine can only propose these; a human approves them in the review queue.
  permanent_ban:            { reversible: false, autonomous: false, description: 'Permanently ban the client' },
  law_enforcement_referral: { reversible: false, autonomous: false, description: 'Release an evidence package for referral' },
});

export const IRREVERSIBLE_ACTIONS = Object.freeze(
  Object.entries(ACTIONS).filter(([, a]) => !a.reversible || !a.autonomous).map(([name]) => name),
);

const SEVERITY = ['allow', 'challenge', 'rate_limit', 'honeypot', 'flag_for_human'];

export const DEFAULT_POLICY = Object.freeze([
  { min: 0.93, action: 'flag_for_human' },
  { min: 0.8, action: 'honeypot' },
  { min: 0.6, action: 'rate_limit' },
  { min: 0.35, action: 'challenge' },
  { min: 0, action: 'allow' },
]);

export class DecisionEngine {
  constructor({ policy = DEFAULT_POLICY, honeypotHitsToFlag = 5 } = {}) {
    const sorted = [...policy].sort((a, b) => b.min - a.min);
    if (!sorted.length || sorted[sorted.length - 1].min > 0) {
      throw new Error('Policy must include a band starting at min: 0');
    }
    for (const band of sorted) {
      if (!ACTIONS[band.action]) throw new Error(`Unknown action in policy: ${band.action}`);
    }
    this.policy = sorted;
    this.honeypotHitsToFlag = honeypotHitsToFlag;
  }

  /**
   * @param {{score:number, reasons:Array}} detection
   * @param {object} ctx request context (needs ctx.history, ctx.challengePassed)
   */
  decide(detection, ctx = {}) {
    const score = detection.score;
    if (typeof score !== 'number' || Number.isNaN(score) || score < 0 || score > 1) {
      throw new Error(`Invalid score: ${score}`);
    }
    const band = this.policy.find((b) => score >= b.min);
    const notes = [`score ${score.toFixed(2)} falls in the "${band.action}" band (>= ${band.min})`];
    let action = band.action;

    const hits = ctx.history?.honeypotHits ?? 0;
    if (hits >= this.honeypotHitsToFlag && rank(action) < rank('flag_for_human') && ACTIONS[action].autonomous) {
      action = 'flag_for_human';
      notes.push(`escalated: ${hits} honeypot interactions (threshold ${this.honeypotHitsToFlag})`);
    }

    if (action === 'challenge' && ctx.challengePassed) {
      action = 'allow';
      notes.push('downgraded: client holds a valid challenge pass');
    }

    return this.#guard({ action, score, notes });
  }

  /** The human-in-the-loop guardrail. Every decision passes through here. */
  #guard(decision) {
    const spec = ACTIONS[decision.action];
    if (spec.autonomous && spec.reversible) {
      return {
        ...decision,
        reversible: true,
        proposals: decision.action === 'flag_for_human' ? ['permanent_ban', 'law_enforcement_referral'] : [],
      };
    }
    // An irreversible action reached the engine (e.g. a misconfigured policy).
    // Never execute it: contain the client reversibly and ask a human.
    return {
      action: 'flag_for_human',
      score: decision.score,
      reversible: true,
      proposals: [decision.action],
      notes: [
        ...decision.notes,
        `guardrail: "${decision.action}" is irreversible and requires human approval; converted to flag_for_human`,
      ],
    };
  }
}

function rank(action) {
  return SEVERITY.indexOf(action);
}

export function assertAutonomous(action) {
  const spec = ACTIONS[action];
  if (!spec || !spec.autonomous || !spec.reversible) {
    throw new Error(`Refusing to execute "${action}" autonomously: it requires human approval`);
  }
}
