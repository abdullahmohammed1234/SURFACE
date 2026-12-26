import { chromium, request } from '@playwright/test';
import { spawn } from 'node:child_process';
import { mkdir, readFile, rm } from 'node:fs/promises';
import path from 'node:path';

const ROOT = process.cwd();
const OUT = path.join(ROOT, 'artifacts/p5-final/screenshots');
const MATRIX = path.join(ROOT, 'artifacts/p5-final/visual-matrix');
const DB = path.join(ROOT, 'artifacts/p5-final/demo.sqlite');
const API_PORT = 4310;
const WEB_PORT = 4311;
const OSV_PORT = 4312;
const BASE = `http://127.0.0.1:${WEB_PORT}`;
const children = [];

function start(command, args, env = {}) {
  const child = spawn(command, args, { cwd: ROOT, env: { ...process.env, ...env }, shell: true, stdio: ['ignore', 'pipe', 'pipe'] });
  child.stderr.on('data', (d) => {
    const s = String(d);
    if (!s.includes('ExperimentalWarning') && !s.includes('trace-warnings')) process.stderr.write(s);
  });
  children.push(child);
  return child;
}

async function waitHttp(url, timeoutMs = 30000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timeout waiting for ${url}`);
}

const ACCESS_BUNDLE = {
  reference_date: '2026-06-30',
  asset_name: 'Northstar corporate access model',
  users: [
    { id: 'u_alice', name: 'Alice Admin', email: 'Alice@Example.com', type: 'human', department: 'Finance', status: 'active' },
    { id: 'u_bob', name: 'Bob Builder', email: 'bob@example.com', type: 'human', status: 'active' },
    { id: 'u_svc_old', name: 'Legacy Sync', type: 'service', status: 'disabled' },
    { id: 'u_carol', name: 'Carol Ops', email: 'carol@example.com', type: 'human', status: 'active' },
  ],
  permissions: [
    { id: 'p_pay_create', key: 'Payments:Create' },
    { id: 'p_pay_approve', key: 'payments:approve' },
    { id: 'p_wild', key: 'billing:*' },
    { id: 'p_iam_write', key: 'iam:write' },
    { id: 'p_audit_delete', key: 'audit:delete' },
    { id: 'p_read', key: 'billing:read' },
    { id: 'p_role_read', key: 'roles:read' },
  ],
  roles: [
    { id: 'r_operator', name: 'Payments Operator', permissions: ['p_pay_create', 'p_read'], last_used_at: '2026-06-01' },
    { id: 'r_approver', name: 'Payments Approver', permissions: ['p_pay_approve'] },
    { id: 'r_admin', name: 'Wildcard Admin', permissions: ['p_wild', 'p_iam_write', 'p_audit_delete'], last_used_at: '2025-01-01' },
    { id: 'r_unused', name: 'Legacy Unassigned', permissions: ['p_role_read'] },
  ],
  assignments: [
    { id: 'a_1', user: 'u_alice', role: 'r_operator' },
    { id: 'a_2', user: 'u_alice', role: 'r_approver' },
    { id: 'a_3', user: 'u_svc_old', role: 'r_admin' },
    { id: 'a_4', user: 'u_carol', role: 'r_admin' },
  ],
};

function attackModel(storefrontAssetId) {
  return {
    asset_name: 'Northstar production model',
    assets: [
      { id: 'web-app', name: 'Customer Portal', type: 'web_application', environment: 'production', criticality: 'high', internet_exposed: true, description: 'Customer-facing portal', owner: 'team-web' },
      { id: 'internal-db', name: 'Payments DB', type: 'server', environment: 'production', criticality: 'critical' },
      { id: 'batch-worker', name: 'Batch Worker', type: 'server', environment: 'production', criticality: 'medium' },
    ],
    services: [
      { id: 'svc-public-api', name: 'Public API', service_type: 'api', host: 'web-app', port: 443, protocol: 'https', exposure: 'internet' },
    ],
    relationships: [
      { source: 'svc-public-api', destination: `asset:${storefrontAssetId}`, type: 'depends_on', provenance: 'CMDB export 2026-12-01' },
      { source: 'svc-public-api', destination: 'internal-db', type: 'depends_on', provenance: 'CMDB export 2026-12-01' },
      { source: 'web-app', destination: 'identity:u_carol', type: 'trusts', provenance: 'Application owner access note' },
      { source: 'web-app', destination: 'batch-worker', type: 'connects_to', provenance: 'Network diagram v3' },
      { source: 'batch-worker', destination: 'web-app', type: 'connects_to', provenance: 'Network diagram v3' },
    ],
  };
}

async function ready(page) {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.waitForTimeout(500);
  await page.evaluate(() => document.fonts?.ready).catch(() => {});
}

async function shot(page, name) {
  await ready(page);
  await page.screenshot({ path: path.join(OUT, name), animations: 'disabled' });
  console.log('captured', name);
}

async function waitScan(ctx, id) {
  const end = Date.now() + 25000;
  while (Date.now() < end) {
    const res = await ctx.get(`/api/v1/scans/${id}`);
    if (res.ok()) {
      const status = (await res.json()).scan.status;
      if (status === 'completed' || status === 'partial') return;
      if (status === 'failed') throw new Error(`Scan ${id} failed`);
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Scan ${id} timeout`);
}

async function upload(ctx, body) {
  const res = await ctx.post('/api/v1/scans', { data: body });
  if (res.status() !== 202) throw new Error(`Upload failed ${res.status()} ${await res.text()}`);
  const id = (await res.json()).scan.id;
  await waitScan(ctx, id);
  return id;
}

try {
  await rm(DB, { force: true });
  await mkdir(OUT, { recursive: true });
  await mkdir(MATRIX, { recursive: true });

  start('node', ['e2e/mock-osv-server.mjs'], { MOCK_OSV_PORT: String(OSV_PORT) });
  await waitHttp(`http://127.0.0.1:${OSV_PORT}/health`);
  start('node', ['apps/api/dist/index.js'], {
    API_PORT: String(API_PORT), DATABASE_PATH: DB, WEB_ORIGINS: BASE, OSV_API_BASE_URL: `http://127.0.0.1:${OSV_PORT}`,
  });
  await waitHttp(`http://127.0.0.1:${API_PORT}/api/v1/health`);
  start('npm', ['run', 'preview', '-w', '@surface/web', '--', '--port', String(WEB_PORT), '--strictPort'], { API_PROXY_TARGET: `http://127.0.0.1:${API_PORT}` });
  await waitHttp(BASE);

  const browser = await chromium.launch();

  // Public screens.
  const publicCtx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  const pub = await publicCtx.newPage();
  await pub.goto(BASE + '/');
  await pub.getByRole('heading', { name: 'SURFACE', exact: true }).waitFor();
  await shot(pub, '01-landing-page.png');
  await pub.locator('#demo').scrollIntoViewIfNeeded();
  await pub.waitForTimeout(300);
  await shot(pub, '02-landing-product-demo.png');
  await pub.goto(BASE + '/#/signin');
  await pub.getByRole('heading', { name: 'Sign in to your workspace' }).waitFor();
  await shot(pub, '03-sign-in.png');
  await pub.goto(BASE + '/#/signin?mode=register');
  await pub.getByRole('heading', { name: 'Create a workspace' }).waitFor();
  await shot(pub, '04-registration.png');
  await publicCtx.close();

  // Seed one fictional organization through real API endpoints.
  const auth = await request.newContext({ baseURL: BASE });
  const email = 'maya.chen@northstar.example';
  const password = 'northstar demo password';
  const reg = await auth.post('/api/v1/auth/register', {
    data: { email, password, displayName: 'Maya Chen', organizationName: 'Northstar Labs' },
  });
  if (reg.status() !== 201) throw new Error(`register failed ${reg.status()} ${await reg.text()}`);

  const lockfile = await readFile(path.join(ROOT, 'e2e/fixtures/package-lock.json'), 'utf8');
  const vulnScan = await upload(auth, { filename: 'package-lock.json', content: lockfile });
  const assets = (await (await auth.get('/api/v1/assets')).json()).items;
  const asset = assets.find((a) => (a.identifiers ?? []).some((v) => v.startsWith('manifest:'))) ?? assets[0];
  await upload(auth, { engine: 'privilege', filename: 'northstar-access.json', content: JSON.stringify(ACCESS_BUNDLE) });
  await upload(auth, { engine: 'attackmap', filename: 'northstar-model.json', content: JSON.stringify(attackModel(asset.id)) });
  const ghostDemo = await readFile(path.join(ROOT, 'docs/examples/ghostprint-demo.json'), 'utf8');
  await upload(auth, { engine: 'ghostprint', filename: 'northstar-observations.json', content: ghostDemo });
  const narratives = await (await auth.get('/api/v1/narratives')).json();
  console.log('demo narratives:', narratives.items?.length ?? 0, 'vuln scan:', vulnScan);

  const storageState = await auth.storageState();
  const appCtx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1, storageState });
  const app = await appCtx.newPage();
  await app.goto(BASE + '/#/overview');
  await app.getByTestId('command-center').waitFor({ timeout: 15000 });
  await shot(app, '05-command-center.png');

  // Finding drawer from the Command Center priority feed.
  const firstFeed = app.locator('ol li button').filter({ hasText: /risk/i }).first();
  if (await firstFeed.count()) {
    await firstFeed.click();
  } else {
    await app.locator('ol li button').first().click();
  }
  await app.getByTestId('finding-drawer').waitFor({ timeout: 10000 }).catch(() => {});
  await shot(app, '16-finding-drawer.png');
  await app.keyboard.press('Escape');

  await app.goto(BASE + '/#/vulntrace');
  await app.getByTestId('scan-detail').waitFor({ timeout: 15000 });
  await app.locator('[data-scan-status="completed"]').first().waitFor({ timeout: 15000 });
  await shot(app, '06-vulntrace.png');

  await app.goto(BASE + '/#/privilege');
  await app.getByTestId('privilege-model').waitFor({ timeout: 15000 });
  await shot(app, '07-privilege.png');

  await app.goto(BASE + '/#/attackmap');
  await app.getByTestId('attackmap-model').waitFor({ timeout: 15000 });
  await app.getByTestId('attackmap-paths').waitFor({ timeout: 15000 });
  await app.getByTestId('attackmap-model').scrollIntoViewIfNeeded();
  await app.evaluate(() => window.scrollBy(0, -72));
  await shot(app, '08-attackmap.png');

  await app.goto(BASE + '/#/ghostprint');
  await app.getByTestId('ghostprint-page').waitFor({ timeout: 15000 });
  await app.getByTestId('ghostprint-findings').scrollIntoViewIfNeeded();
  await app.evaluate(() => window.scrollBy(0, -96));
  await shot(app, '09-ghostprint.png');

  await app.goto(BASE + '/#/narratives');
  await app.getByTestId('narratives-page').waitFor({ timeout: 15000 });
  const narrativeButton = app.locator('ol[aria-label="Narrative list"] li button').first();
  if (await narrativeButton.count()) await narrativeButton.click();
  await app.getByTestId('narrative-detail').waitFor({ timeout: 10000 }).catch(() => {});
  await shot(app, '10-intelligence-narrative.png');

  await app.goto(BASE + '/#/remediation');
  await app.getByTestId('remediation-page').waitFor({ timeout: 15000 });
  await shot(app, '11-remediation.png');

  await app.goto(BASE + '/#/whatif');
  await app.getByTestId('whatif-page').waitFor({ timeout: 15000 });
  const select = app.getByLabel('Add remediation action');
  const options = await select.locator('option').evaluateAll((opts) => opts.map((o) => o.value).filter(Boolean));
  for (const value of options.slice(0, 2)) {
    await select.selectOption(value);
    await app.waitForTimeout(150);
    await app.getByRole('button', { name: 'Add action' }).click();
    await app.waitForTimeout(150);
  }
  console.log('whatif options', options.length, 'actions', await app.locator('ol[aria-label="Scenario actions"] li').count());
  if (options.length > 0) {
    await app.getByRole('button', { name: 'Run simulation' }).click();
    await app.getByTestId('whatif-results').waitFor({ timeout: 15000 }).catch(async (err) => {
      console.log('WHATIF TEXT', (await app.getByTestId('whatif-page').innerText()).slice(0, 1200));
      throw err;
    });
  }
  await shot(app, '12-what-if-studio.png');

  await app.goto(BASE + '/#/reports');
  await app.getByTestId('report-page').waitFor({ timeout: 15000 });
  await app.getByTestId('report-summary').waitFor({ timeout: 15000 });
  await shot(app, '13-executive-report.png');

  // Account menu.
  await app.locator('summary').click();
  await app.getByRole('button', { name: 'Sign out' }).waitFor();
  await shot(app, '17-account-menu.png');
  await app.keyboard.press('Escape');
  await app.locator('summary').click().catch(() => {});
  await appCtx.close();

  // Mobile screens.
  const mobileCtx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true, storageState });
  const mob = await mobileCtx.newPage();
  await mob.goto(BASE + '/#/overview');
  await mob.getByTestId('command-center').waitFor({ timeout: 15000 });
  await shot(mob, '14-mobile-command-center.png');
  await mob.locator('summary').click();
  await mob.getByRole('button', { name: 'Sign out' }).waitFor();
  await shot(mob, '15-mobile-navigation.png');
  await mobileCtx.close();

  // Automated layout matrix: every page at every required viewport.
  const viewports = [
    ['desktop', 1440, 900], ['laptop', 1366, 768], ['tablet', 768, 1024], ['mobile', 390, 844], ['small', 375, 812],
  ];
  const routes = [
    ['landing', '/'], ['privacy', '/#/privacy'], ['terms', '/#/terms'], ['signin', '/#/signin'],
    ['overview', '/#/overview'], ['vulntrace', '/#/vulntrace'], ['privilege', '/#/privilege'], ['attackmap', '/#/attackmap'],
    ['ghostprint', '/#/ghostprint'], ['exposure', '/#/exposure'], ['graph', '/#/graph'], ['narratives', '/#/narratives'],
    ['remediation', '/#/remediation'], ['whatif', '/#/whatif'], ['reports', '/#/reports'],
  ];
  const overflows = [];
  const publicRoutes = new Set(['landing', 'privacy', 'terms', 'signin']);
  for (const [vpName, width, height] of viewports) {
    const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 1, isMobile: width < 768, hasTouch: width < 768, storageState });
    const guestCtx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 1, isMobile: width < 768, hasTouch: width < 768 });
    const page = await ctx.newPage();
    const guestPage = await guestCtx.newPage();
    for (const [routeName, route] of routes) {
      const target = publicRoutes.has(routeName) ? guestPage : page;
      await target.goto(BASE + route);
      await target.waitForLoadState('networkidle').catch(() => {});
      await target.waitForTimeout(350);
      const metrics = await target.evaluate(() => ({
        diff: document.documentElement.scrollWidth - window.innerWidth,
        bodyDiff: document.body.scrollWidth - window.innerWidth,
      }));
      if (metrics.diff > 1 || metrics.bodyDiff > 1) overflows.push({ viewport: vpName, width, route: routeName, ...metrics });
      await target.screenshot({ path: path.join(MATRIX, `${routeName}-${vpName}-${width}x${height}.png`), animations: 'disabled' });
    }
    await ctx.close();
    await guestCtx.close();
  }
  console.log('MATRIX_OVERFLOWS', JSON.stringify(overflows));

  await auth.dispose();
  await browser.close();
} finally {
  for (const child of children.reverse()) {
    try { child.kill(); } catch {}
  }
  await new Promise((r) => setTimeout(r, 500));
}
process.exit(0);
