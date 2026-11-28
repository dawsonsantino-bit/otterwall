import { promises as dns } from 'node:dns';
import { offlineResult } from './index.js';

const ZEN_CODES = {
  '127.0.0.2': 'SBL (spam source)',
  '127.0.0.3': 'SBL CSS (snowshoe spam)',
  '127.0.0.4': 'XBL (exploited/infected host)',
  '127.0.0.9': 'SBL DROP',
  '127.0.0.10': 'PBL (ISP policy)',
  '127.0.0.11': 'PBL (Spamhaus policy)',
};

/**
 * Spamhaus ZEN DNSBL lookup: a DNS query to Spamhaus for
 * <reversed-ip>.zen.spamhaus.org. Off by default. Spamhaus blocks queries
 * that come through large public resolvers and has usage terms, so for real
 * use, register for their Data Query Service. IPv4 only. The live path is
 * not covered by the test suite.
 */
export function createSpamhausFeed({ enabled = false, zone = 'zen.spamhaus.org', resolver = dns } = {}) {
  return {
    name: 'spamhaus',
    async lookup(ip) {
      if (!enabled) return offlineResult('spamhaus', 'Spamhaus DNSBL disabled (SPAMHAUS_DNSBL_ENABLED=false)');
      if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return offlineResult('spamhaus', 'IPv6 not supported yet');
      const query = `${ip.split('.').reverse().join('.')}.${zone}`;
      let answers = [];
      try {
        answers = await resolver.resolve4(query);
      } catch (err) {
        if (err.code !== 'ENOTFOUND' && err.code !== 'ENODATA') throw err;
      }
      return {
        source: 'spamhaus',
        mode: 'live',
        listed: answers.length > 0,
        confidence: null,
        categories: answers.map((a) => ZEN_CODES[a] ?? a),
        queriedAt: new Date().toISOString(),
        raw: { query, answers },
      };
    },
  };
}
