import { offlineResult } from './index.js';

/**
 * AbuseIPDB reputation lookup (https://docs.abuseipdb.com/#check-endpoint).
 *
 * Without an API key this is an offline stub that returns listed: null.
 * It never fabricates a result: an evidence package must not contain
 * made-up intel. The live path is not covered by the test suite.
 */
export function createAbuseIpdbFeed({ apiKey, fetchImpl = globalThis.fetch, maxAgeInDays = 90 } = {}) {
  return {
    name: 'abuseipdb',
    async lookup(ip) {
      if (!apiKey) return offlineResult('abuseipdb', 'No ABUSEIPDB_API_KEY configured');
      const url = new URL('https://api.abuseipdb.com/api/v2/check');
      url.searchParams.set('ipAddress', ip);
      url.searchParams.set('maxAgeInDays', String(maxAgeInDays));
      const res = await fetchImpl(url, { headers: { Key: apiKey, Accept: 'application/json' } });
      if (!res.ok) throw new Error(`AbuseIPDB HTTP ${res.status}`);
      const { data } = await res.json();
      return {
        source: 'abuseipdb',
        mode: 'live',
        listed: data.abuseConfidenceScore > 0,
        confidence: data.abuseConfidenceScore,
        categories: [data.usageType, data.isTor ? 'tor' : null].filter(Boolean),
        queriedAt: new Date().toISOString(),
        raw: {
          countryCode: data.countryCode,
          isp: data.isp,
          domain: data.domain,
          totalReports: data.totalReports,
          lastReportedAt: data.lastReportedAt,
        },
      };
    },
  };
}
