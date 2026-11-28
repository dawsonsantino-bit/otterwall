import { sigmoid } from '../util/stats.js';
import { DEFAULT_BIAS, DEFAULT_RULES } from './rules.js';

export { DEFAULT_RULES, DEFAULT_BIAS };

/**
 * Module 2 — Detection engine.
 *
 * Detector interface (anything with this shape can be plugged in, e.g. an
 * ML classifier served over HTTP or loaded with onnxruntime):
 *
 *   {
 *     name: string,
 *     async score(ctx) -> {
 *       score: number,             // 0 = human, 1 = bot
 *       reasons: [{ rule, weight, detail }],
 *       model: string,
 *     }
 *   }
 */
export class RulesDetector {
  constructor({ rules = DEFAULT_RULES, bias = DEFAULT_BIAS } = {}) {
    const ids = new Set();
    for (const r of rules) {
      if (!r.id || typeof r.weight !== 'number' || typeof r.evaluate !== 'function') {
        throw new Error(`Invalid rule: ${JSON.stringify(r.id ?? r)}`);
      }
      if (ids.has(r.id)) throw new Error(`Duplicate rule id: ${r.id}`);
      ids.add(r.id);
    }
    this.rules = rules;
    this.bias = bias;
    this.name = 'rules-v1';
  }

  async score(ctx) {
    return this.scoreSync(ctx);
  }

  scoreSync(ctx) {
    let logit = this.bias;
    const reasons = [];
    for (const rule of this.rules) {
      let detail = null;
      try {
        detail = rule.evaluate(ctx);
      } catch {
        detail = null; // a broken rule must never take the request path down
      }
      if (detail) {
        logit += rule.weight;
        reasons.push({ rule: rule.id, weight: rule.weight, detail });
      }
    }
    reasons.sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight));
    return {
      score: Number(sigmoid(logit).toFixed(4)),
      logit: Number(logit.toFixed(3)),
      reasons,
      model: this.name,
    };
  }
}

export function createDetector(options) {
  return new RulesDetector(options);
}
