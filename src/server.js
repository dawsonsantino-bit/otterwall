import { randomBytes } from 'node:crypto';
import { buildDemoApp } from './demo/app.js';

try {
  process.loadEnvFile?.('.env');
} catch {
  // no .env file: defaults are fine for the demo
}

const port = Number(process.env.PORT) || 3000;
const host = process.env.HOST || '127.0.0.1';
const generated = !process.env.OTTERWALL_DASHBOARD_PASSWORD;
const dashboardPassword = process.env.OTTERWALL_DASHBOARD_PASSWORD || randomBytes(9).toString('base64url');

const { app, ow } = buildDemoApp({ dashboardPassword });

app.listen(port, host, () => {
  const base = `http://${host}:${port}`;
  console.log(`
  🦦 Otterwall demo running (${ow.config.mode} mode)

  Demo shop     ${base}/demo
  Dashboard     ${base}${ow.config.dashboardPath}/
                user: ${ow.config.dashboard.username}   password: ${generated ? dashboardPassword + '  (generated; set OTTERWALL_DASHBOARD_PASSWORD to pin it)' : '(from OTTERWALL_DASHBOARD_PASSWORD)'}

  Simulate traffic in another terminal:
    npm run simulate -- --target ${base}
`);
});
