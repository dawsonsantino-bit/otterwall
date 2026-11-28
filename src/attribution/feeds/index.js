/**
 * Threat-intel feed interface.
 *
 * A feed answers "what does public threat intelligence say about this IP?"
 * It queries a third-party reputation service ABOUT an address. It never
 * sends anything TO that address (Hard Design Rules 1 and 3).
 *
 *   {
 *     name: string,
 *     async lookup(ip) -> {
 *       source: string,
 *       mode: 'live' | 'offline',
 *       listed: boolean | null,   // null = unknown (offline / error)
 *       confidence: number | null, // 0-100 where the source provides it
 *       categories: string[],
 *       queriedAt: string,         // ISO timestamp
 *       raw?: object,              // source payload, kept for the evidence record
 *       error?: string,
 *     }
 *   }
 */

export { createAbuseIpdbFeed } from './abuseipdb.js';
export { createSpamhausFeed } from './spamhaus.js';

export function offlineResult(source, note) {
  return { source, mode: 'offline', listed: null, confidence: null, categories: [], queriedAt: new Date().toISOString(), note };
}

/** Run all feeds, never letting one failure break the report. */
export async function lookupAll(feeds, ip) {
  return Promise.all(
    feeds.map(async (feed) => {
      try {
        return await feed.lookup(ip);
      } catch (err) {
        return { ...offlineResult(feed.name, 'lookup failed'), error: String(err?.message ?? err) };
      }
    }),
  );
}
