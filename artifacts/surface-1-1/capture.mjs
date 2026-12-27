/**
 * SURFACE 1.1 visual QA capture.
 *
 * Seeds one fictional "Northstar Labs" workspace through the real API using the
 * shipped docs/examples sample files, a local mock OSV server (disclosed in
 * visual-qa.md) and SQLite. Captures required screenshots plus the full
 * 15-route x 5-viewport matrix with horizontal-overflow measurements.
 *
 * Run from the repository root after `npm run build`:
 *   node artifacts/surface-1-1/capture.mjs
 */
import { chromium, request } from '@playwright/test';
import { execFileSync, spawn } from 'node:child_process';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

const ROOT = process.cwd();
const OUT = path.join(ROOT, 'artifacts/surface-1-1/screenshots');
const MATRIX = path.join(ROOT, 'artifacts/surface-1-1/visual-matrix');
const DB = path.join(ROOT, 'artifacts/surface-1-1/demo.sqlite');
const SUMMARY = path.join(ROOT, 'artifacts/surface-1-1/seed-summary.json');
const API_PORT = 4320;
const WEB_PORT = 4321;
const OSV_PORT = 4322;
const BASE = `http://127.0.0.1:${WEB_PORT}`;
const children = [];
const OWNED_PORTS = [API_PORT, WEB_PORT, OSV_PORT];

/** Stop only the processes listening on the three ports owned by this capture. */
function stopOwnedPorts() {
  if (process.platform !== 'win32') return;
  try {
    const ports = OWNED_PORTS.join(',');
    execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-Command',
        `foreach ($p in ${ports}) { Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue } }`,
      ],
      { stdio: 'ignore' },
    );
  } catch {}
}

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

async function ready(page) {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.waitForTimeout(500);
  await page.evaluate(() => document.fonts?.ready).catch(() => {});
}

async function shot(page, name, options = {}) {
  await ready(page);
  await page.screenshot({ path: path.join(OUT, name), animations: 'disabled', ...options });
  console.log('captured', name);
}

async function waitScan(ctx, id) {
  const end = Date.now() + 30000;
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

async function overflowCheck(page) {
  return page.evaluate(() => ({
    documentDiff: document.documentElement.scrollWidth - window.innerWidth,
    bodyDiff: document.body.scrollWidth - window.innerWidth,
  }));
}

try {
  // Clean up any servers left by an interrupted earlier capture before removing the demo database.
  stopOwnedPorts();
  await new Promise((r) => setTimeout(r, 400));
  for (const suffix of ['', '-wal', '-shm']) await rm(`${DB}${suffix}`, { force: true });
  await mkdir(OUT, { recursive: true });
  await mkdir(MATRIX, { recursive: true });
  for (const stale of ['19-executive-report.png']) await rm(path.join(OUT, stale), { force: true });

  start('node', ['e2e/mock-osv-server.mjs'], { MOCK_OSV_PORT: String(OSV_PORT) });
  await waitHttp(`http://127.0.0.1:${OSV_PORT}/health`);
  start('node', ['apps/api/dist/index.js'], {
    API_PORT: String(API_PORT),
    DATABASE_PATH: DB,
    WEB_ORIGINS: BASE,
    OSV_API_BASE_URL: `http://127.0.0.1:${OSV_PORT}`,
  });
  await waitHttp(`http://127.0.0.1:${API_PORT}/api/v1/health`);
  start('npm', ['run', 'preview', '-w', '@surface/web', '--', '--port', String(WEB_PORT), '--strictPort'], {
    API_PROXY_TARGET: `http://127.0.0.1:${API_PORT}`,
  });
  await waitHttp(BASE);

  const browser = await chromium.launch();

  // ---------- Public screens (1440 x 900) ----------
  const publicCtx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  const pub = await publicCtx.newPage();
  await pub.goto(BASE + '/');
  await pub.getByRole('heading', { name: 'SURFACE', exact: true }).waitFor();
  await shot(pub, '01-landing-page.png');
  await pub.locator('#demo').scrollIntoViewIfNeeded();
  await pub.getByRole('tab', { name: 'What-if remediation' }).click();
  await pub.waitForTimeout(250);
  await shot(pub, '02-landing-guided-investigation.png');
  await pub.goto(BASE + '/#/signin');
  await pub.getByRole('heading', { name: 'Sign in to your workspace' }).waitFor();
  await shot(pub, '03-sign-in.png');
  await pub.goto(BASE + '/#/signin?mode=register');
  await pub.getByRole('heading', { name: 'Create a workspace' }).waitFor();
  await shot(pub, '04-registration.png');
  await publicCtx.close();

  // Mobile landing (390 x 844)
  const mPubCtx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true });
  const mPub = await mPubCtx.newPage();
  await mPub.goto(BASE + '/');
  await mPub.getByRole('heading', { name: 'SURFACE', exact: true }).waitFor();
  await shot(mPub, '05-mobile-landing.png');
  await mPubCtx.close();

  // ---------- Seed one fictional organization through real API endpoints ----------
  const auth = await request.newContext({ baseURL: BASE });
  const email = 'maya.chen@northstar.example';
  const password = 'northstar demo password';
  const reg = await auth.post('/api/v1/auth/register', {
    data: { email, password, displayName: 'Maya Chen', organizationName: 'Northstar Labs' },
  });
  if (reg.status() !== 201) throw new Error(`register failed ${reg.status()} ${await reg.text()}`);

  const vulnLock = await readFile(path.join(ROOT, 'docs/examples/vulntrace-demo-package-lock.json'), 'utf8');
  const privilegeDemo = await readFile(path.join(ROOT, 'docs/examples/privilege-demo.json'), 'utf8');
  const attackDemo = await readFile(path.join(ROOT, 'docs/examples/attackmap-model.json'), 'utf8');
  const ghostDemo = await readFile(path.join(ROOT, 'docs/examples/ghostprint-demo.json'), 'utf8');

  const vulnScan = await upload(auth, { filename: 'vulntrace-demo-package-lock.json', content: vulnLock });
  const privilegeScan = await upload(auth, { engine: 'privilege', filename: 'privilege-demo.json', content: privilegeDemo });
  const attackScan = await upload(auth, { engine: 'attackmap', filename: 'attackmap-model.json', content: attackDemo });
  const ghostScan = await upload(auth, { engine: 'ghostprint', filename: 'ghostprint-demo.json', content: ghostDemo });

  const overview = await (await auth.get('/api/v1/overview')).json();
  const narratives = await (await auth.get('/api/v1/narratives')).json();
  const priorities = await (await auth.get('/api/v1/priorities?limit=200')).json();
  const findingsAll = await (await auth.get('/api/v1/findings?limit=500')).json();
  const narrativeDetail = narratives.items?.[0] ? await (await auth.get(`/api/v1/narratives/${encodeURIComponent(narratives.items[0].id)}`)).json() : null;
  const seedSummary = {
    seededAt: new Date().toISOString(),
    organization: 'Northstar Labs',
    note: 'Seeded through real API endpoints into SQLite. VULNTRACE advisory responses came from the local mock OSV server (e2e/mock-osv-server.mjs), not live OSV.dev.',
    scanIds: { vulntrace: vulnScan, privilege: privilegeScan, attackmap: attackScan, ghostprint: ghostScan },
    overview: {
      metrics: overview.metrics,
      openByEngine: overview.openByEngine,
      openByVerification: overview.openByVerification,
      unassessedEngines: overview.unassessedEngines,
    },
    findingsTotal: findingsAll.items?.length ?? 0,
    firstNarrative: narrativeDetail
      ? { title: narrativeDetail.narrative?.title ?? narratives.items?.[0]?.title, engines: narrativeDetail.narrative?.engines, steps: narrativeDetail.narrative?.steps, known: narrativeDetail.narrative?.known, basis: narrativeDetail.narrative?.basis ?? null }
      : null,
    priorityRows: priorities.items?.length ?? 0,
    narrativesCount: narratives.items?.length ?? 0,
    narratives: (narratives.items ?? []).map((n) => ({ title: n.title, engines: n.engines, verification: n.verification, sharedEntities: n.sharedEntities })),
  };
  console.log('SEED_SUMMARY', JSON.stringify(seedSummary));
  await writeFile(SUMMARY, JSON.stringify(seedSummary, null, 2));

  const storageState = await auth.storageState();

  // ---------- Authenticated desktop (1440 x 900) ----------
  const appCtx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1, storageState });
  const app = await appCtx.newPage();
  await app.goto(BASE + '/#/overview');
  await app.getByTestId('command-center').waitFor({ timeout: 15000 });
  await shot(app, '06-command-center.png');
  await shot(app, '07-command-center-full.png', { fullPage: true });

  // Finding drawer from the Command Center priority feed (rows have a rank label).
  await app.locator('button:has(span[aria-label^="Rank "])').first().click();
  await app.getByTestId('finding-drawer').waitFor({ timeout: 10000 });
  await shot(app, '08-finding-drawer.png');
  await app.keyboard.press('Escape');
  await app.getByTestId('finding-drawer').waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});

  await app.goto(BASE + '/#/vulntrace');
  await app.getByTestId('scan-detail').waitFor({ timeout: 15000 });
  await app.locator('[data-scan-status="completed"]').first().waitFor({ timeout: 15000 });
  await shot(app, '09-vulntrace.png');

  await app.goto(BASE + '/#/privilege');
  await app.getByTestId('privilege-model').waitFor({ timeout: 15000 });
  await shot(app, '10-privilege.png');

  await app.goto(BASE + '/#/attackmap');
  await app.getByTestId('attackmap-model').waitFor({ timeout: 15000 });
  await app.getByTestId('attackmap-paths').waitFor({ timeout: 15000 });
  await shot(app, '11a-attackmap-masthead.png');
  await app.getByTestId('attackmap-model').scrollIntoViewIfNeeded();
  await app.evaluate(() => window.scrollBy(0, -72));
  await shot(app, '11-attackmap-map.png');
  // Scroll instantly: the stylesheet enables smooth scrolling, and a later scrollBy would cancel a smooth animation.
  await app.evaluate(() => {
    document.querySelector('[data-testid="attackmap-paths"]')?.scrollIntoView({ behavior: 'instant', block: 'start' });
    window.scrollBy({ top: -78, left: 0, behavior: 'instant' });
  });
  await shot(app, '12-attackmap-paths.png');
  const pathDetail = app.getByTestId('attackmap-path-detail');
  if (!(await pathDetail.isVisible().catch(() => false))) {
    const firstPath = app.getByTestId('attackmap-path-item').first();
    if (await firstPath.count()) await firstPath.click();
  }
  await pathDetail.waitFor({ timeout: 8000 }).catch(() => {});
  await app.evaluate(() => {
    document.querySelector('[data-testid="attackmap-path-detail"]')?.scrollIntoView({ behavior: 'instant', block: 'start' });
    window.scrollBy({ top: -78, left: 0, behavior: 'instant' });
  });
  await shot(app, '12b-attackmap-path-detail.png');

  await app.goto(BASE + '/#/ghostprint');
  await app.getByTestId('ghostprint-page').waitFor({ timeout: 15000 });
  await shot(app, '13-ghostprint.png');
  await app.getByTestId('ghostprint-findings').scrollIntoViewIfNeeded();
  await app.evaluate(() => window.scrollBy(0, -96));
  await shot(app, '13b-ghostprint-findings.png');

  await app.goto(BASE + '/#/exposure');
  await app.getByTestId('priority-list').waitFor({ timeout: 15000 });
  await shot(app, '14-exposure-center.png');

  await app.goto(BASE + '/#/graph');
  await app.getByTestId('intelligence-graph-page').waitFor({ timeout: 15000 });
  await app.waitForTimeout(1500);
  await shot(app, '15-intelligence-graph.png');

  await app.goto(BASE + '/#/narratives');
  await app.getByTestId('narratives-page').waitFor({ timeout: 15000 });
  const narrativeButton = app.locator('ol[aria-label="Narrative list"] li button').first();
  if (await narrativeButton.count()) await narrativeButton.click();
  await app.getByTestId('narrative-detail').waitFor({ timeout: 10000 }).catch(() => {});
  await shot(app, '16-exposure-narratives.png');

  await app.goto(BASE + '/#/remediation');
  await app.getByTestId('remediation-page').waitFor({ timeout: 15000 });
  await shot(app, '17-remediation.png');
  await shot(app, '17b-remediation-full.png', { fullPage: true });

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
  if (options.length > 0) {
    await app.getByRole('button', { name: 'Run simulation' }).click();
    await app.getByTestId('whatif-results').waitFor({ timeout: 15000 });
  }
  await shot(app, '18-what-if-studio.png');
  await app.evaluate(() => {
    document.querySelector('[data-testid="whatif-results"]')?.scrollIntoView({ behavior: 'instant', block: 'start' });
    window.scrollBy({ top: -78, left: 0, behavior: 'instant' });
  });
  await shot(app, '18b-what-if-results.png');
  console.log('whatif options', options.length);

  await app.goto(BASE + '/#/reports');
  await app.getByTestId('report-page').waitFor({ timeout: 15000 });
  await app.getByTestId('report-summary').waitFor({ timeout: 15000 });
  await shot(app, '19-executive-report.png');

  // Account menu.
  await app.locator('summary').click();
  await app.getByRole('button', { name: 'Sign out' }).waitFor();
  await shot(app, '20-account-menu.png');
  await app.keyboard.press('Escape');
  await appCtx.close();

  // ---------- Mobile screens (390 x 844) ----------
  const mobileCtx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true, storageState });
  const mob = await mobileCtx.newPage();
  await mob.goto(BASE + '/#/overview');
  await mob.getByTestId('command-center').waitFor({ timeout: 15000 });
  await shot(mob, '21-mobile-command-center.png');
  const feedButton = mob.locator('button:has(span[aria-label^="Rank "])').first();
  await feedButton.scrollIntoViewIfNeeded();
  await feedButton.click();
  await mob.getByTestId('finding-drawer').waitFor({ timeout: 10000 });
  const drawerOverflow = await overflowCheck(mob);
  console.log('MOBILE_DRAWER_OVERFLOW', JSON.stringify(drawerOverflow));
  await shot(mob, '22-mobile-finding-drawer.png');
  await mob.keyboard.press('Escape');
  await mob.goto(BASE + '/#/overview');
  await mob.getByTestId('command-center').waitFor({ timeout: 15000 });
  await mob.locator('summary').click();
  await mob.getByRole('button', { name: 'Sign out' }).waitFor();
  await shot(mob, '23-mobile-navigation.png');
  await mobileCtx.close();

  // ---------- Automated layout matrix: every route at every required viewport ----------
  const viewports = [
    ['desktop', 1440, 900],
    ['laptop', 1366, 768],
    ['tablet', 768, 1024],
    ['mobile', 390, 844],
    ['small', 375, 812],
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
      // Give lazy chunks, data fetches and the route transition time to settle before capturing.
      await target.waitForTimeout(900);
      const metrics = await overflowCheck(target);
      if (metrics.documentDiff > 1 || metrics.bodyDiff > 1) overflows.push({ viewport: vpName, width, route: routeName, ...metrics });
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
  // On Windows the shell exits but its node child can survive and keep the SQLite file locked.
  await new Promise((r) => setTimeout(r, 500));
  stopOwnedPorts();
  await new Promise((r) => setTimeout(r, 500));
}
process.exit(0);
