import { canonicalJson, randomId, sha256Hex } from '../util/crypto.js';

export const REPORT_SCHEMA = 'otterwall.evidence/v1';

const METHODOLOGY =
  'All evidence was derived from (a) logs of requests that the subject sent to infrastructure operated by the ' +
  'reporting party and (b) public threat-intelligence lookups about the subject IP address. No access to, scanning ' +
  'of, or interaction with any third-party system was performed.';

const LIMITATIONS = [
  'An IP address identifies a network endpoint, not a person. It may be a proxy, VPN, Tor exit, cloud host or compromised device.',
  'Bot scores are heuristic and probabilistic. They support, but do not prove, automated or malicious intent.',
  'Responses served to the subject after it was flagged were decoy (honeypot) content. No real user data was exposed.',
  'Secret-looking values submitted by the subject are stored as SHA-256 digests and lengths, not raw values.',
];

const iso = (ms) => new Date(ms).toISOString();

/**
 * Pure function: events + intel -> structured evidence report.
 * Kept free of I/O so it is easy to test and to re-generate.
 */
export function buildReport({ clientKey, events, chain, intel = [], now = Date.now(), generator = 'Otterwall' }) {
  const requests = events.filter((e) => e.type === 'request');
  const hp = events.filter((e) => e.type === 'honeypot_interaction');
  const inputs = events.filter((e) => e.type === 'honeypot_inputs');

  const count = (xs, f) => xs.reduce((m, x) => { const k = f(x); if (k != null) m[k] = (m[k] ?? 0) + 1; return m; }, {});
  const top = (obj, n = 10) => Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, n).map(([key, n2]) => ({ key, count: n2 }));
  const scores = requests.map((e) => e.score).filter((s) => typeof s === 'number');
  const allTs = events.map((e) => e.ts);

  const credentialAttempts = hp.filter((e) => e.template === 'login_success').length
    + inputs.filter((e) => e.submitted && e.fields?.some((f) => f?.value?.redacted)).length;

  const report = {
    schema: REPORT_SCHEMA,
    reportId: `owr_${randomId(8)}`,
    generatedAt: iso(now),
    generator,
    status: 'DRAFT: pending human review. Not transmitted to any party.',
    subject: {
      clientKey,
      ipAddresses: [...new Set(events.map((e) => e.ip).filter(Boolean))],
      userAgents: [...new Set(events.map((e) => e.ua).filter(Boolean))].slice(0, 20),
      fingerprints: [...new Set(requests.map((e) => e.fingerprint).filter(Boolean))],
      sessionIds: [...new Set(events.map((e) => e.sessionId).filter(Boolean))].slice(0, 50),
    },
    summary: {
      firstSeen: allTs.length ? iso(Math.min(...allTs)) : null,
      lastSeen: allTs.length ? iso(Math.max(...allTs)) : null,
      totalRequests: requests.length,
      honeypotInteractions: hp.length,
      recordedFormSubmissions: inputs.filter((e) => e.submitted).length,
      credentialAttempts,
      actions: count(requests, (e) => e.action),
      maxScore: scores.length ? Math.max(...scores) : null,
      meanScore: scores.length ? Number((scores.reduce((a, b) => a + b, 0) / scores.length).toFixed(3)) : null,
      topSignals: top(count(requests.flatMap((e) => e.reasons ?? []), (r) => (r.weight > 0 ? r.rule : null))),
      pathsTargeted: top(count(requests, (e) => `${e.method} ${e.path}`)),
      canaryTokensIssued: [...new Set(hp.map((e) => e.canary).filter(Boolean))],
    },
    timeline: events.map((e) => ({
      seq: e.seq,
      at: iso(e.ts),
      type: e.type,
      method: e.method,
      path: e.path,
      score: e.score,
      action: e.action,
      template: e.template,
      signals: e.reasons?.filter((r) => r.weight > 0).map((r) => r.rule),
      hash: e.hash,
    })),
    honeypot: {
      interactions: hp.map((e) => ({ seq: e.seq, at: iso(e.ts), method: e.method, path: e.path, template: e.template, query: e.query, body: e.body })),
      recordedInputs: inputs.map((e) => ({ seq: e.seq, at: iso(e.ts), path: e.path, fields: e.fields, keyTimingsMs: e.keyTimingsMs, submitted: e.submitted })),
    },
    threatIntel: intel,
    methodology: METHODOLOGY,
    limitations: LIMITATIONS,
    integrity: {
      algorithm: 'SHA-256 hash chain over the append-only event log',
      chainHead: chain?.head ?? null,
      chainValid: chain?.valid ?? null,
      eventsVerified: chain?.checked ?? null,
      reportDigest: null,
    },
  };
  report.integrity.reportDigest = sha256Hex(canonicalJson({ ...report, integrity: { ...report.integrity, reportDigest: null } }));
  return report;
}

export function renderMarkdown(report) {
  const s = report.summary;
  const lines = [
    `# Otterwall evidence report \`${report.reportId}\``,
    '',
    `> **${report.status}**`,
    '',
    `Generated ${report.generatedAt} by ${report.generator}. Schema \`${report.schema}\`.`,
    '',
    '## Subject',
    `- Client key: \`${report.subject.clientKey}\``,
    `- IP addresses: ${report.subject.ipAddresses.map((x) => `\`${x}\``).join(', ') || 'n/a'}`,
    `- User agents: ${report.subject.userAgents.map((x) => `\`${x}\``).join('; ') || 'n/a'}`,
    `- Fingerprints: ${report.subject.fingerprints.map((x) => `\`${x}\``).join(', ') || 'n/a'}`,
    '',
    '## Summary',
    `- Active from **${s.firstSeen}** to **${s.lastSeen}**`,
    `- ${s.totalRequests} requests scored, max bot score **${s.maxScore}**, mean ${s.meanScore}`,
    `- Actions taken (all reversible): ${Object.entries(s.actions).map(([k, v]) => `${k} x${v}`).join(', ') || 'none'}`,
    `- Honeypot interactions: ${s.honeypotInteractions}; recorded form submissions: ${s.recordedFormSubmissions}; credential attempts: ${s.credentialAttempts}`,
    `- Canary tokens issued: ${s.canaryTokensIssued.map((x) => `\`${x}\``).join(', ') || 'none'}`,
    '',
    '### Top detection signals',
    ...(s.topSignals.length ? s.topSignals.map((t) => `- \`${t.key}\` x${t.count}`) : ['- none']),
    '',
    '### Most-requested paths',
    ...(s.pathsTargeted.length ? s.pathsTargeted.map((t) => `- \`${t.key}\` x${t.count}`) : ['- none']),
    '',
    '## Threat intelligence',
    ...(report.threatIntel.length
      ? report.threatIntel.map((t) => `- **${t.source}** (${t.mode}): listed=${t.listed}${t.confidence != null ? `, confidence ${t.confidence}` : ''}${t.categories?.length ? `, ${t.categories.join(', ')}` : ''}${t.note ? `. ${t.note}` : ''}`)
      : ['- no feeds configured']),
    '',
    '## Timeline (first 50 events)',
    '| # | Time (UTC) | Type | Request | Score | Action |',
    '|---|---|---|---|---|---|',
    ...report.timeline.slice(0, 50).map((e) => `| ${e.seq} | ${e.at} | ${e.type} | ${e.method ?? ''} ${e.path ?? ''} | ${e.score ?? ''} | ${e.action ?? e.template ?? ''} |`),
    '',
    '## Methodology',
    report.methodology,
    '',
    '## Limitations',
    ...report.limitations.map((l) => `- ${l}`),
    '',
    '## Integrity',
    `- ${report.integrity.algorithm}`,
    `- Chain head: \`${report.integrity.chainHead}\` (valid: ${report.integrity.chainValid}, ${report.integrity.eventsVerified} events verified)`,
    `- Report digest (SHA-256): \`${report.integrity.reportDigest}\``,
    '',
  ];
  return lines.join('\n');
}
