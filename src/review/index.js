import { randomId } from '../util/crypto.js';
import { renderMarkdown } from '../attribution/report.js';

/** The only actions that need a human. Everything else is reversible and autonomous. */
export const REVIEWABLE_PROPOSALS = Object.freeze(['permanent_ban', 'law_enforcement_referral']);

const HANDOFF_NOTE =
  'Otterwall never transmits evidence. A human must review this package and, if appropriate, submit it ' +
  'through an official channel (for example a national cybercrime reporting portal or local law enforcement), ' +
  'ideally with legal counsel.';

function validReviewer(reviewer) {
  return typeof reviewer === 'string' && reviewer.trim().length >= 2 && reviewer.length <= 100;
}

/**
 * Human review queue. This is the ONLY code path that can permanently ban
 * a client, and it can only do so with a named reviewer's approval. A law
 * enforcement referral, once approved, becomes an exportable package. There
 * is deliberately no code here (or anywhere) that sends it.
 */
export function createReviewQueue({ store }) {
  async function openCase({ clientKey, trigger, report }) {
    const now = Date.now();
    const c = {
      id: `case_${randomId(6)}`,
      clientKey,
      status: 'pending',
      createdAt: now,
      updatedAt: now,
      trigger: trigger ?? null,
      report,
      proposals: Object.fromEntries(REVIEWABLE_PROPOSALS.map((p) => [p, { status: 'pending' }])),
      transmitted: false,
    };
    await store.createCase(c);
    await store.appendEvent({ type: 'case_opened', clientKey, caseId: c.id, reportId: report?.reportId });
    return c;
  }

  async function attachEvidence(caseId, report) {
    return store.updateCase(caseId, { report });
  }

  async function decide(caseId, { proposal, verdict, reviewer, note = '' }) {
    if (!REVIEWABLE_PROPOSALS.includes(proposal)) throw new Error(`Unknown proposal: ${proposal}`);
    if (!['approve', 'reject'].includes(verdict)) throw new Error('verdict must be "approve" or "reject"');
    if (!validReviewer(reviewer)) throw new Error('A named human reviewer is required');
    const c = await store.getCase(caseId);
    if (!c) throw new Error(`Case not found: ${caseId}`);
    if (c.proposals[proposal].status !== 'pending') throw new Error(`${proposal} was already ${c.proposals[proposal].status}`);

    const decidedAt = Date.now();
    const proposals = {
      ...c.proposals,
      [proposal]: { status: verdict === 'approve' ? 'approved' : 'rejected', reviewer: reviewer.trim(), note: String(note).slice(0, 1000), decidedAt },
    };

    if (proposal === 'permanent_ban' && verdict === 'approve') {
      await store.ban(c.clientKey, { approvedBy: reviewer.trim(), caseId, note });
    }

    const status = Object.values(proposals).some((p) => p.status === 'pending') ? 'pending' : 'resolved';
    const updated = await store.updateCase(caseId, { proposals, status });
    await store.appendEvent({ type: 'review_decision', clientKey: c.clientKey, caseId, proposal, verdict, reviewer: reviewer.trim() });
    return updated;
  }

  /** Bans are reversible by a human too. */
  async function revokeBan(clientKey, reviewer) {
    if (!validReviewer(reviewer)) throw new Error('A named human reviewer is required');
    const removed = await store.unban(clientKey);
    await store.appendEvent({ type: 'review_decision', clientKey, proposal: 'revoke_ban', verdict: 'approve', reviewer: reviewer.trim() });
    return removed;
  }

  /** Export the approved package for a human to hand over manually. */
  async function exportPackage(caseId) {
    const c = await store.getCase(caseId);
    if (!c) throw new Error(`Case not found: ${caseId}`);
    if (c.proposals.law_enforcement_referral.status !== 'approved') {
      throw new Error('Referral has not been approved by a human reviewer');
    }
    const approval = c.proposals.law_enforcement_referral;
    const report = { ...c.report, status: `APPROVED FOR REFERRAL by ${approval.reviewer} at ${new Date(approval.decidedAt).toISOString()}. Not transmitted.` };
    return { caseId, transmitted: false, handoff: HANDOFF_NOTE, approval, report, markdown: renderMarkdown(report) };
  }

  return {
    openCase,
    attachEvidence,
    decide,
    revokeBan,
    exportPackage,
    listCases: (opts) => store.listCases(opts),
    getCase: (id) => store.getCase(id),
  };
}
