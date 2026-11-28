# 🦦 Otterwall

**The AI that guards the gate.**

Otterwall is an autonomous defense agent for Node.js/Express. It scores every request as human or bot in real time, contains malicious automation on its own (challenges, rate limits, a convincing honeypot), and drafts evidence packages that a **human** reviews before anything irreversible happens.

Otters crack hard shells and raft together so nothing drifts through. Otterwall aims for the same thing: friendly to real visitors, hard on bots.

> [!IMPORTANT]
> **Otterwall is defensive only.** It runs only on infrastructure you own and operate. It never scans, probes, connects to, or otherwise acts on an attacker's systems. See [Hard Design Rules](#hard-design-rules).

---

## The problem

Credential stuffing, scraping, and vulnerability scanning are cheap to run and costly to defend against. Most small teams end up with one of two weak options:

- **Block on a single signal** (a User-Agent string, an IP list). Bots adapt in minutes, and real users get caught.
- **Buy a black box.** It works, but you can't explain why a request was blocked, and you can't take any evidence with you.

Otterwall is a transparent middle path. Every decision comes with human-readable reasons. Reversible containment is automatic. Once a bot is flagged, it is fed decoy data, which wastes its time and records what it tried. The result is a tamper-evident evidence trail that a person can review and, if they choose, hand to the appropriate authorities.

## Hard Design Rules

These rules are non-negotiable. They are what separates **active defense** from **hack-back**, which is illegal in most jurisdictions (for example under the U.S. CFAA and the UK Computer Misuse Act). The code enforces them, not just this document.

1. **Everything runs on your own infrastructure. Defense only. No hack-back, ever.**
   Otterwall never sends traffic to, scans, fingerprints, or interacts with an attacker's machine. "Deception" means choosing what *your own server* answers with. There is no outbound code path that targets a client IP. The only outbound calls are optional lookups *about* an IP to public reputation services (AbuseIPDB, Spamhaus).

2. **A human approves anything irreversible.**
   The AI may autonomously **allow, challenge, rate-limit, honeypot, and log**. All of these are reversible and expire. It may only **propose** a **permanent ban** or a **law-enforcement referral**.
   - The decision engine runs every decision through a guardrail. If a misconfigured policy maps a score to `permanent_ban`, the guardrail converts it to `flag_for_human` ([`src/decision/index.js`](src/decision/index.js)). A test checks 1,001 scores and asserts that no autonomous decision is ever irreversible.
   - The review queue ([`src/review/index.js`](src/review/index.js)) is the only code that can create a ban. It requires a named reviewer, and every decision is written to the audit log.
   - An approved referral produces an **exportable package**. **No code anywhere transmits it.** A human submits it through an official channel.

3. **Attribution uses only your own logs and public OSINT/threat-intel feeds.**
   Evidence comes from requests the subject sent to *you*, plus public reputation lookups. Nothing that requires unauthorized access, ever.

## Architecture

```mermaid
flowchart LR
    C([Client]) --> I

    subgraph Your infrastructure
      I[1 · Ingestion<br/>IP, headers, timing,<br/>fingerprint, body shape,<br/>browser telemetry] --> D[2 · Detection<br/>rules + heuristics<br/>score 0–1 + reasons]
      D --> E[3 · Decision<br/>score → action<br/>human-in-the-loop guardrail]
      E -->|allow| APP[Your routes]
      E -->|challenge| PW[Proof-of-work page]
      E -->|rate_limit| RL[429 + Retry-After]
      E -->|honeypot| HP[4 · Honeypot<br/>decoy data + canaries,<br/>records everything]
      E -->|flag_for_human| HP
      E -. flag_for_human .-> AT[5 · Attribution<br/>timeline + threat intel<br/>→ evidence report]
      AT --> Q[(Review queue)]
      Q --> DB[6 · Dashboard<br/>live feed + approvals]
      DB -->|named human approves| BAN[Permanent ban]
      DB -->|named human approves| PKG[Referral package<br/>export only, never sent]
      LOG[(Append-only,<br/>hash-chained event log)]
      I & E & HP & Q -.-> LOG
    end

    AT -. lookup about IP .-> OSINT[(Public threat intel<br/>AbuseIPDB · Spamhaus)]
```

| # | Module | Path | Status |
|---|---|---|---|
| 1 | **Ingestion** middleware: IP, selected headers + header order, request timing history, server and client fingerprint, body *shape* (keys and types, never values), browser telemetry beacon | [`src/ingestion/`](src/ingestion) | ✅ working |
| 2 | **Detection** engine: 20 transparent weighted rules, logistic scoring, pluggable `Detector` interface | [`src/detection/`](src/detection) | ✅ working, tested |
| 3 | **Decision** engine: score bands → action, repeat-offender escalation, human-in-the-loop guardrail | [`src/decision/`](src/decision) | ✅ working, tested |
| – | Enforcement: proof-of-work challenge, sliding-window rate limiter | [`src/enforcement/`](src/enforcement) | ✅ working |
| 4 | **Honeypot**: decoy login/admin/API/config responses, per-client canary tokens, input and keystroke-timing recorder, secret redaction | [`src/honeypot/`](src/honeypot) | ✅ first pass |
| 5 | **Attribution**: per-client timeline, feed lookups, JSON + Markdown evidence report with integrity digest | [`src/attribution/`](src/attribution) | ✅ first pass, feeds stubbed |
| 6 | **Dashboard**: live SSE feed, stats, approval queue, report and package export | [`src/dashboard/`](src/dashboard) | ✅ minimal |
| – | Storage: in-memory store (hash-chained) + Supabase/Postgres adapter and schema | [`src/store/`](src/store), [`db/schema.sql`](db/schema.sql) | memory ✅ · Supabase written, not yet tested |

### How a request is scored

The detector is a **hand-weighted logistic model**. Each rule that fires adds its weight, in log-odds, to a prior of −2.0 (about 12% bot). The total goes through a sigmoid:

```
score = sigmoid(−2.0 + Σ weights of rules that fired)
```

Positive weights are bot evidence (`ua.automation_tool +3.0`, `telemetry.webdriver +4.0`, `trap.tripped +4.0`, `timing.robotic +1.5`, …). Negative weights are human evidence (`telemetry.organic_interaction −2.5`). Every decision records exactly which rules fired and why:

```json
{ "score": 0.9998, "action": "flag_for_human", "reasons": [
  { "rule": "telemetry.webdriver", "weight": 4,   "detail": "navigator.webdriver is true (automated browser)" },
  { "rule": "ua.headless",         "weight": 3,   "detail": "User-Agent reports a headless browser" },
  { "rule": "telemetry.instant_form", "weight": 2, "detail": "Form completed in 130ms" } ] }
```

This is the same functional form as logistic regression, so a trained model can drop in later with the same output contract (see the [roadmap](#roadmap)).

| Score | Action | Reversible? | Who decides |
|---|---|---|---|
| < 0.35 | `allow` | n/a | AI |
| 0.35 – 0.6 | `challenge` (proof-of-work) | ✅ pass cookie expires | AI |
| 0.6 – 0.8 | `rate_limit` | ✅ window expires | AI |
| 0.8 – 0.93 | `honeypot` | ✅ | AI |
| ≥ 0.93, or 5+ honeypot hits | `flag_for_human` = honeypot + open a case | ✅ | AI |
| (proposal) | `permanent_ban` | ❌ | **Human** |
| (proposal) | `law_enforcement_referral` | ❌ | **Human** |

## Quickstart

Requires Node.js 20+.

```bash
git clone https://github.com/dawsonsantino-bit/otterwall.git
cd otterwall
npm install
```

**See it work in one command.** This starts an in-process demo server and runs two humans and four bots against it:

```bash
npm run simulate
```

```
  persona   kind    reqs    max  final action     actions
  alice     human      8   0.12  allow            allow×8
  bob       human      6   0.12  allow            allow×6
  scraper   bot       14   0.99  flag_for_human   honeypot×3 flag_for_human×11
  headless  bot        9   1.00  flag_for_human   rate_limit×1 flag_for_human×8
  stealth   bot       16   0.99  flag_for_human   allow×3 challenge×2 rate_limit×7 flag_for_human×4
  scanner   bot        7   1.00  flag_for_human   flag_for_human×7

  Permanent bans in effect: 0 (correct: none approved by a human)
  Sample evidence report: demo-output/owr_….md (+ .json)

✓ All checks passed: humans were never challenged, every bot was contained, and no irreversible action was taken.
```

The **stealth** bot is the interesting one. It sends perfect Chrome headers, so it starts out allowed. As evidence builds up (no cookies, no JavaScript, clockwork timing) it moves to a challenge, then a rate limit. When it follows a hidden trap link, it goes into the honeypot and gets flagged for review.

**Watch it live in the dashboard:**

```bash
npm run demo                                        # terminal 1: prints the dashboard password
npm run simulate -- --target http://127.0.0.1:3000  # terminal 2
```

- Demo shop: <http://127.0.0.1:3000/demo>. Browse it yourself and move the mouse; you should always be allowed.
- Dashboard: <http://127.0.0.1:3000/otterwall/> (user `admin`, password printed at startup). Watch the live feed, open evidence reports, and approve or reject proposals.

**Run the tests:**

```bash
npm test
```

### Using it in your own app

```js
import express from 'express';
import { createOtterwall } from 'otterwall';

const app = express();
app.set('trust proxy', 1);           // your real proxy hop count. Never `true` in production.
app.use(express.json());

const ow = createOtterwall({
  mode: 'monitor',                   // start by scoring only; switch to 'enforce' when you trust it
  honeypot: { trapPaths: ['/specials-archive'] },
  dashboard: { password: process.env.OTTERWALL_DASHBOARD_PASSWORD },
});
ow.mount(app);                       // internal routes + dashboard + protection middleware

app.get('/', (req, res) => res.send('protected'));
```

Every piece can be swapped: `createOtterwall({ store, detector, decisionEngine, feeds })`.

## Privacy and safety notes

- **Real visitors:** the telemetry beacon sends only counts and timing statistics (mouse-speed variance, keystroke-interval variance). It never sends key values, field contents, or coordinates. Bodies are logged as *shape* only. `Cookie` and `Authorization` headers are never stored.
- **Honeypot recording** only applies to clients that are already flagged (score ≥ 0.8). Bots often submit **real victims' stolen credentials**, so secret-looking fields are stored as SHA-256 + length by default (`honeypot.storeSecrets: false`).
- **Debug headers** (`x-otterwall-score`) are enabled in the demo only. In production they would give attackers a scoring oracle.
- **Evidence integrity:** every event is linked into a SHA-256 hash chain, and the Postgres schema makes the log append-only. Reports include the chain head and their own digest.
- Check the logging and recording laws in your jurisdiction, and say in your privacy policy that you use bot detection.

## Project layout

```
otterwall/
├── src/
│   ├── index.js              # createOtterwall(): wires the modules together
│   ├── config.js             # defaults + validation
│   ├── ingestion/            # 1 · request capture, fingerprint, telemetry beacon
│   ├── detection/            # 2 · rules.js (the rules) + RulesDetector
│   ├── decision/             # 3 · DecisionEngine + ACTIONS catalog + guardrail
│   ├── enforcement/          # challenge (proof-of-work), rate limiter, enforcer
│   ├── honeypot/             # 4 · decoy responses, canaries, recorder, redaction
│   ├── attribution/          # 5 · report builder, feeds/ (AbuseIPDB, Spamhaus)
│   ├── review/               # human approval queue (the only path to a ban)
│   ├── dashboard/            # 6 · Express router + single-page dashboard
│   ├── store/                # MemoryStore (hash chain) + SupabaseStore
│   ├── intel/                # local IP reputation (CIDR lists)
│   ├── demo/                 # "Otter Supply Co." demo shop
│   └── server.js             # npm run demo
├── scripts/simulate.js       # human + bot traffic simulator
├── test/                     # node:test suites (detection, decision, review, pipeline)
└── db/schema.sql             # Supabase / Postgres schema
```

## Roadmap

**ML classifier**
- [ ] Label data from the event log (reviewer verdicts are free labels)
- [ ] Train a gradient-boosted model or logistic regression on the same features; ship it behind the `Detector` interface
- [ ] Shadow mode: run ML next to the rules, log disagreements, promote once precision is proven
- [ ] Calibration and per-rule drift monitoring

**Adaptive-attacker handling**
- [ ] Treat telemetry as forgeable: signed, rotating beacon scripts; consistency checks across signals
- [ ] Link identities beyond IP (fingerprint + session graphs) so residential-proxy rotation doesn't reset history
- [ ] Rotating trap paths and honeypot templates; adaptive proof-of-work difficulty
- [ ] Remove all oracle signals in production; add response-timing jitter

**Real threat-intel integrations**
- [ ] AbuseIPDB live lookups with caching and rate-limit handling (adapter exists, needs a key)
- [ ] Spamhaus DQS, published cloud-provider IP ranges (AWS/GCP/Azure), Tor exit list, ASN lookup
- [ ] Canary-token monitoring: alert when decoy credentials or emails show up elsewhere

**Platform**
- [ ] Supabase store: integration tests, DB-side sequence for multi-instance hash chains
- [ ] IPv6 CIDR matching
- [ ] Redis-backed rate limiter and client state for horizontal scaling
- [ ] Dashboard: per-client drill-down, rule tuning UI, reviewer accounts (replace basic auth)

## Disclaimer

Otterwall is a **defensive** security tool and a learning/portfolio project. It is designed to run **only on infrastructure you own or are explicitly authorized to protect**. It does not and must not be modified to access, scan, disrupt, or retaliate against third-party systems. Evidence reports are drafts that support human judgment. They are not legal conclusions: an IP address is not a person. Talk to legal counsel before referring anything to law enforcement. Provided "as is" under the [MIT License](LICENSE), without warranty.
