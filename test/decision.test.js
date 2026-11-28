import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { ACTIONS, DecisionEngine, IRREVERSIBLE_ACTIONS, assertAutonomous } from '../src/decision/index.js';
import { makeCtx } from './helpers.js';

const engine = new DecisionEngine();
const decide = (score, ctxOverrides = {}) => engine.decide({ score, reasons: [] }, makeCtx(ctxOverrides));

describe('DecisionEngine: score bands', () => {
  const cases = [
    [0, 'allow'],
    [0.2, 'allow'],
    [0.35, 'challenge'],
    [0.5, 'challenge'],
    [0.6, 'rate_limit'],
    [0.79, 'rate_limit'],
    [0.8, 'honeypot'],
    [0.92, 'honeypot'],
    [0.93, 'flag_for_human'],
    [1, 'flag_for_human'],
  ];
  for (const [score, action] of cases) {
    test(`score ${score} -> ${action}`, () => assert.equal(decide(score).action, action));
  }

  test('every decision explains which band it used', () => {
    assert.match(decide(0.7).notes[0], /rate_limit/);
  });

  test('rejects invalid scores', () => {
    for (const bad of [-0.1, 1.1, NaN, '0.5', undefined]) {
      assert.throws(() => engine.decide({ score: bad }, makeCtx()), /Invalid score/);
    }
  });
});

describe('DecisionEngine: context adjustments', () => {
  test('a valid challenge pass downgrades challenge to allow', () => {
    const d = decide(0.5, { challengePassed: true });
    assert.equal(d.action, 'allow');
    assert.ok(d.notes.some((n) => n.includes('challenge pass')));
  });

  test('a challenge pass does NOT downgrade stronger actions', () => {
    assert.equal(decide(0.7, { challengePassed: true }).action, 'rate_limit');
    assert.equal(decide(0.85, { challengePassed: true }).action, 'honeypot');
  });

  test('repeat honeypot offenders are escalated to human review', () => {
    const d = decide(0.85, { history: { honeypotHits: 5 } });
    assert.equal(d.action, 'flag_for_human');
    assert.ok(d.notes.some((n) => n.includes('escalated')));
  });

  test('escalation threshold is configurable', () => {
    const e = new DecisionEngine({ honeypotHitsToFlag: 2 });
    assert.equal(e.decide({ score: 0.1 }, makeCtx({ history: { honeypotHits: 2 } })).action, 'flag_for_human');
  });
});

describe('DecisionEngine: human-in-the-loop guardrail (Hard Design Rule 2)', () => {
  test('permanent ban and law-enforcement referral are classed as irreversible', () => {
    assert.ok(IRREVERSIBLE_ACTIONS.includes('permanent_ban'));
    assert.ok(IRREVERSIBLE_ACTIONS.includes('law_enforcement_referral'));
    assert.equal(ACTIONS.permanent_ban.autonomous, false);
    assert.equal(ACTIONS.law_enforcement_referral.autonomous, false);
  });

  test('the engine never outputs an irreversible or non-autonomous action, at any score', () => {
    for (let i = 0; i <= 1000; i++) {
      const d = decide(i / 1000, { history: { honeypotHits: i % 7 }, challengePassed: i % 2 === 0 });
      assert.equal(ACTIONS[d.action].autonomous, true, `score ${i / 1000} -> ${d.action}`);
      assert.equal(ACTIONS[d.action].reversible, true);
      assert.equal(d.reversible, true);
    }
  });

  test('flag_for_human proposes the irreversible actions instead of taking them', () => {
    const d = decide(0.99);
    assert.equal(d.action, 'flag_for_human');
    assert.deepEqual(d.proposals, ['permanent_ban', 'law_enforcement_referral']);
  });

  test('a policy misconfigured to auto-ban is converted to flag_for_human', () => {
    const reckless = new DecisionEngine({
      policy: [
        { min: 0.9, action: 'permanent_ban' },
        { min: 0.5, action: 'law_enforcement_referral' },
        { min: 0, action: 'allow' },
      ],
    });
    const ban = reckless.decide({ score: 0.95 }, makeCtx());
    assert.equal(ban.action, 'flag_for_human');
    assert.deepEqual(ban.proposals, ['permanent_ban']);
    assert.ok(ban.notes.some((n) => n.startsWith('guardrail:')));

    const referral = reckless.decide({ score: 0.6 }, makeCtx());
    assert.equal(referral.action, 'flag_for_human');
    assert.deepEqual(referral.proposals, ['law_enforcement_referral']);
  });

  test('assertAutonomous refuses irreversible actions', () => {
    assert.throws(() => assertAutonomous('permanent_ban'), /human approval/);
    assert.throws(() => assertAutonomous('law_enforcement_referral'), /human approval/);
    assert.throws(() => assertAutonomous('nuke_from_orbit'), /human approval/);
    assert.doesNotThrow(() => assertAutonomous('honeypot'));
  });
});

describe('DecisionEngine: policy validation', () => {
  test('policy must cover score 0', () => {
    assert.throws(() => new DecisionEngine({ policy: [{ min: 0.5, action: 'honeypot' }] }), /min: 0/);
  });

  test('unknown actions are rejected', () => {
    assert.throws(() => new DecisionEngine({ policy: [{ min: 0, action: 'hack_back' }] }), /Unknown action/);
  });

  test('policy bands can be given in any order', () => {
    const e = new DecisionEngine({ policy: [{ min: 0, action: 'allow' }, { min: 0.5, action: 'honeypot' }] });
    assert.equal(e.decide({ score: 0.6 }, makeCtx()).action, 'honeypot');
  });
});
