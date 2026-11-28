import express from 'express';
import { createOtterwall } from '../index.js';
import { createAbuseIpdbFeed, createSpamhausFeed } from '../attribution/feeds/index.js';
import { createDemoRouter, DEMO_TRAP_PATH } from './routes.js';

/**
 * Builds the demo app: Otter Supply Co. protected by Otterwall.
 * Shared by `npm run demo`, the simulator, and the integration tests.
 */
export function buildDemoApp(overrides = {}, env = process.env) {
  const app = express();

  // DEMO ONLY: trust X-Forwarded-For so the simulator can play many clients
  // from one machine. In production set this to your real proxy hop count;
  // trusting it blindly lets anyone spoof their IP.
  app.set('trust proxy', true);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '100kb' }));
  app.use(express.urlencoded({ extended: false, limit: '100kb' }));

  const ow = createOtterwall({
    mode: env.OTTERWALL_MODE || 'enforce',
    secret: env.OTTERWALL_SECRET || undefined,
    exposeDebugHeaders: true, // demo only: lets the simulator show decisions
    excludePaths: ['/favicon.ico'],
    reputation: {
      denylist: [],
      // RFC 5737 documentation range, labelled "datacenter" for the demo.
      datacenter: ['203.0.113.0/24'],
    },
    honeypot: { trapPaths: [DEMO_TRAP_PATH] },
    dashboard: { password: env.OTTERWALL_DASHBOARD_PASSWORD || overrides.dashboardPassword },
    feeds: [
      createAbuseIpdbFeed({ apiKey: env.ABUSEIPDB_API_KEY }),
      createSpamhausFeed({ enabled: env.SPAMHAUS_DNSBL_ENABLED === 'true' }),
    ],
    ...overrides.otterwall,
  });

  app.get('/robots.txt', (req, res) => res.type('text').send(`User-agent: *\nDisallow: ${DEMO_TRAP_PATH}\n`));
  app.get('/', (req, res) => res.redirect('/demo'));

  ow.mount(app);
  app.use('/demo', createDemoRouter({ internalPrefix: ow.config.internalPrefix }));

  app.use((req, res) => res.status(404).json({ error: 'not_found' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    console.error('[demo]', err);
    res.status(500).json({ error: 'internal_error' });
  });

  return { app, ow };
}
