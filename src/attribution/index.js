import { verifyChain } from '../store/memoryStore.js';
import { lookupAll } from './feeds/index.js';
import { buildReport, renderMarkdown } from './report.js';

export { buildReport, renderMarkdown };

/**
 * Module 5 — Attribution. Pulls a client's events together, enriches them
 * with public threat intel, and opens (or refreshes) a case in the human
 * review queue. It has no ability to send a report anywhere.
 */
export function createAttribution({ store, feeds = [], review, generator = 'Otterwall' }) {
  const inFlight = new Set();

  async function report(clientKey) {
    const events = await store.eventsForClient(clientKey);
    const all = await store.allEvents();
    const chain = verifyChain(all);
    const head = await store.getChainHead();
    const ip = events.find((e) => e.ip)?.ip ?? clientKey;
    const intel = await lookupAll(feeds, ip);
    return buildReport({ clientKey, events, chain: { ...chain, head: head.hash }, intel, generator });
  }

  /** Called (not awaited) by the pipeline when a decision is flag_for_human. */
  async function openOrRefreshCase(clientKey, trigger) {
    if (inFlight.has(clientKey)) return null;
    inFlight.add(clientKey);
    try {
      const existing = await store.findOpenCaseForClient(clientKey);
      const evidence = await report(clientKey);
      if (existing) return review.attachEvidence(existing.id, evidence);
      return review.openCase({ clientKey, trigger, report: evidence });
    } finally {
      inFlight.delete(clientKey);
    }
  }

  async function refreshCase(caseId) {
    const c = await store.getCase(caseId);
    if (!c) return null;
    return review.attachEvidence(caseId, await report(c.clientKey));
  }

  return { report, openOrRefreshCase, refreshCase, renderMarkdown };
}
