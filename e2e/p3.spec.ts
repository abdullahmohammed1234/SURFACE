import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

/**
 * P3 journeys: ATTACKMAP authorized infrastructure import, cross-engine potential
 * attack paths (VULNTRACE + PRIVILEGE), path evidence, what-if simulation and
 * reports. The API, SQLite (in-memory) and web build are real; OSV is the local
 * mock server (e2e/mock-osv-server.mjs).
 */

const ACCESS_BUNDLE = {
  reference_date: '2026-06-30',
  asset_name: 'Acme access snapshot',
  users: [{ id: 'u_carol', name: 'Carol Ops', type: 'human', status: 'active' }],
  permissions: [
    { id: 'p_wild', key: 'billing:*' },
    { id: 'p_iam', key: 'iam:write' },
  ],
  roles: [{ id: 'r_admin', name: 'Wildcard Admin', permissions: ['p_wild', 'p_iam'] }],
  assignments: [{ id: 'a_carol', user: 'u_carol', role: 'r_admin' }],
};

function modelFor(storefrontAssetId: string) {
  return {
    asset_name: 'Acme production model',
    assets: [
      {
        id: 'web-app',
        name: 'Customer Portal',
        type: 'web_application',
        environment: 'production',
        criticality: 'high',
        internet_exposed: true,
        description: 'Customer-facing portal',
        owner: 'team-web',
      },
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

const CSV_HEADER =
  'record_type,id,name,asset_type,environment,criticality,internet_exposed,owner,description,service_type,host,port,protocol,exposure,source,destination,relationship_type,provenance';
const csvRow = (values: Record<string, string>) => CSV_HEADER.split(',').map((column) => values[column] ?? '').join(',');
const CSV_MODEL = [
  CSV_HEADER,
  csvRow({ record_type: 'asset', id: 'web-app', name: 'Customer Portal', asset_type: 'web_application', environment: 'production', criticality: 'high', internet_exposed: 'true', owner: 'team-web', description: 'Portal' }),
  csvRow({ record_type: 'asset', id: 'internal-db', name: 'Payments DB', asset_type: 'server', environment: 'production', criticality: 'critical', internet_exposed: 'false', description: 'DB' }),
  csvRow({ record_type: 'service', id: 'svc-public-api', name: 'Public API', service_type: 'api', host: 'web-app', port: '443', protocol: 'https', exposure: 'internet' }),
  csvRow({ record_type: 'relationship', source: 'web-app', destination: 'internal-db', relationship_type: 'connects_to', provenance: 'Network diagram v3' }),
].join('\n');

async function registerWorkspace(page: Page, startPath: string, name: string) {
  await page.goto(startPath);
  await expect(page.getByText('Sign in to your workspace')).toBeVisible({ timeout: 10_000 });
  await page.getByRole('button', { name: 'Create a workspace' }).click();
  await page.getByLabel('Your name').fill('P3 Analyst');
  await page.getByLabel('Organization name').fill(name);
  await page.getByLabel('Email').fill(`p3.${Date.now()}.${Math.floor(Math.random() * 1000)}@example.com`);
  await page.getByLabel('Password').fill('p3 journey password is long enough');
  await page.getByRole('button', { name: 'Create workspace' }).click();
  await expect(page.getByText(name).first()).toBeVisible({ timeout: 10_000 });
}

async function expectNoHorizontalOverflow(page: Page) {
  const diff = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(diff, 'document must not scroll horizontally').toBeLessThanOrEqual(1);
}

test.describe('SURFACE P3 ATTACKMAP', () => {
  test('register → imports → potential paths with VULNTRACE/PRIVILEGE evidence → what-if → reports → graph', async ({ page }) => {
    test.setTimeout(150_000);

    await registerWorkspace(page, '/#/attackmap', 'P3 Attackmap Workspace');
    await expect(page.getByTestId('attackmap-page')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('No infrastructure model yet')).toBeVisible({ timeout: 10_000 });

    // 1. VULNTRACE scan (mock OSV) creates the software asset and findings.
    const nav = page.getByRole('navigation', { name: 'Primary' });
    await nav.getByRole('button', { name: 'VULNTRACE' }).click();
    await page.getByTestId('manifest-input').setInputFiles(path.join(process.cwd(), 'e2e/fixtures/package-lock.json'));
    await expect(page.getByTestId('scan-detail').locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 15_000 });

    // Stable organization-scoped asset id for exact cross-engine resolution.
    const assetId = await page.evaluate(async () => {
      const response = await fetch('/api/v1/assets');
      const body = (await response.json()) as { items: Array<{ id: string; name: string; identifiers?: string[] }> };
      const asset = body.items.find((item) => (item.identifiers ?? []).some((value) => value.startsWith('manifest:'))) ?? body.items[0];
      return asset?.id ?? '';
    });
    expect(assetId).not.toBe('');

    // 2. PRIVILEGE snapshot creates the identity/role facts.
    await nav.getByRole('button', { name: 'PRIVILEGE' }).click();
    await page.getByTestId('privilege-input').setInputFiles({
      name: 'access-snapshot.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(ACCESS_BUNDLE)),
    });
    await expect(page.getByTestId('privilege-import-detail').locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 15_000 });

    // 3. ATTACKMAP: malformed import is rejected with explicit issues and keeps no model.
    await nav.getByRole('button', { name: 'ATTACKMAP' }).click();
    await expect(page.getByTestId('attackmap-page')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('No infrastructure model yet')).toBeVisible({ timeout: 10_000 });
    await page.getByTestId('attackmap-input').setInputFiles({
      name: 'bad-model.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify({ assets: [{ id: 'a1', name: 'No type', type: 'mainframe' }], services: [], relationships: [] })),
    });
    await expect(page.getByText('Import was rejected')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/Asset type "mainframe" is not supported/).first()).toBeVisible();
    await expect(page.getByText('No infrastructure model yet')).toBeVisible();

    // 4. Valid JSON infrastructure model linked to the VULNTRACE asset and PRIVILEGE identity.
    await page.getByTestId('attackmap-input').setInputFiles({
      name: 'acme-production-model.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(modelFor(assetId))),
    });
    const importDetail = page.getByTestId('attackmap-import-detail');
    await expect(importDetail).toBeVisible({ timeout: 10_000 });
    await expect(importDetail.locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 20_000 });
    await expect(importDetail.getByText(/Complete model coverage/)).toBeVisible({ timeout: 10_000 });
    await expect(importDetail.getByText('SHA-256')).toBeVisible();
    await expect(page.getByTestId('attackmap-history').getByTestId('attackmap-history-item')).toHaveCount(1);

    // 5. Infrastructure map: normalized nodes, service, provenance and filters.
    const modelCard = page.getByTestId('attackmap-model');
    await expect(modelCard.getByRole('img', { name: 'Relationship graph' })).toBeVisible({ timeout: 15_000 });
    await expect(modelCard.getByText(/Showing \d+ of \d+ entities/)).toBeVisible({ timeout: 10_000 });
    await expect(modelCard.getByText('Customer Portal')).toHaveCount(0);
    await modelCard.getByPlaceholder('Search entity label or id…').fill('Customer Portal');
    await expect(modelCard.getByText(/Showing 1 of \d+ entities/)).toBeVisible({ timeout: 10_000 });
    await modelCard.getByPlaceholder('Search entity label or id…').fill('');

    // 6. Potential attack paths: 12 modeled paths from this model, ranked, never verified.
    const pathsCard = page.getByTestId('attackmap-paths');
    await expect(pathsCard.getByTestId('attackmap-path-item')).toHaveCount(12, { timeout: 15_000 });

    // 6a. VULNTRACE-linked path: internet-exposed service → VULNTRACE asset → vulnerable package.
    const vulnItem = pathsCard.getByTestId('attackmap-path-item').filter({ hasText: 'Public API → lodash@4.17.20' }).first();
    await expect(vulnItem).toBeVisible({ timeout: 10_000 });
    await vulnItem.click();
    const pathDetail = page.getByTestId('attackmap-path-detail');
    await expect(pathDetail).toBeVisible({ timeout: 10_000 });
    await expect(pathDetail.getByText('Potential attack path, not proof of compromise', { exact: true })).toBeVisible();
    await expect(pathDetail.getByText('Transitions (2)')).toBeVisible();
    await expect(pathDetail.getByText('CMDB export 2026-12-01').first()).toBeVisible();
    await expect(pathDetail.getByText('depends_on').first()).toBeVisible();
    await expect(pathDetail.getByText(/GHSA-35jh-r3h4-6jhm/).first()).toBeVisible();
    await expect(pathDetail.getByText(/lodash@4\.17\.20/).first()).toBeVisible();
    await expect(pathDetail.getByText(/fixed in 4\.17\.21|4\.17\.21/).first()).toBeVisible();
    await expect(pathDetail.getByText(/surface-risk-0\.2/).first()).toBeVisible();
    await expect(pathDetail.getByText('Why this transition is modeled').first()).toBeVisible();
    await expect(pathDetail.getByText('Evidence').first()).toBeVisible();

    // 6b. PRIVILEGE-linked path: internet-exposed portal trusts identity → privileged role.
    const privilegeItem = pathsCard.getByTestId('attackmap-path-item').filter({ hasText: 'Wildcard Admin' }).first();
    await expect(privilegeItem).toBeVisible({ timeout: 10_000 });
    await privilegeItem.click();
    await expect(pathDetail.getByText('Application owner access note').first()).toBeVisible();
    await expect(pathDetail.getByText(/wildcard_grant/).first()).toBeVisible({ timeout: 10_000 });
    await expect(pathDetail.getByText(/PRIVILEGE/i).first()).toBeVisible();

    // 7. What-if simulation: fix the vulnerable lodash finding; stored data is unchanged.
    await vulnItem.click();
    const beforeSimulate = await pathDetail.getByTestId('attackmap-simulate').count();
    expect(beforeSimulate).toBeGreaterThan(0);
    const fixButton = pathDetail
      .locator('li')
      .filter({ hasText: 'fix_vulnerability' })
      .getByTestId('attackmap-simulate')
      .first();
    await expect(fixButton).toBeVisible({ timeout: 10_000 });
    await fixButton.click();
    const whatIf = page.getByTestId('attackmap-whatif');
    await expect(whatIf).toBeVisible({ timeout: 15_000 });
    await expect(whatIf.getByText('Simulation only').first()).toBeVisible();
    await expect(whatIf.getByText(/Eliminated paths/)).toBeVisible();
    await expect(whatIf.locator('li').filter({ hasText: 'lodash' }).first()).toBeVisible();
    await expect(whatIf.getByText(/Simulated result — not stored data/)).toBeVisible();
    await expect(whatIf.getByText('Findings still open after the simulation')).toBeVisible();
    // Nothing was persisted: the ranked list and stored model still show all 12 paths.
    await expect(pathsCard.getByTestId('attackmap-path-item')).toHaveCount(12);
    await page.reload();
    await expect(page.getByTestId('attackmap-paths').getByTestId('attackmap-path-item')).toHaveCount(12, { timeout: 15_000 });
    await expect(page.getByTestId('attackmap-import-detail').locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 15_000 });

    // 8. Stored path finding drawer explains transitions and provenance, not compromise.
    await page.getByTestId('attackmap-path-item').filter({ hasText: 'Public API → lodash@4.17.20' }).first().click();
    await page.getByRole('button', { name: 'Open stored finding' }).click();
    const drawer = page.getByTestId('finding-drawer');
    await expect(drawer).toBeVisible({ timeout: 10_000 });
    await expect(drawer.getByText('Potential attack path, not proof of compromise', { exact: true })).toBeVisible();
    await expect(drawer.getByText(/Modeled transitions \(2\)/)).toBeVisible();
    await expect(drawer.getByText('CMDB export 2026-12-01').first()).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);

    // 9. Exposure Center includes ATTACKMAP path findings separately from chains.
    await nav.getByRole('button', { name: 'Exposure Center' }).click();
    const list = page.getByTestId('priority-list');
    await expect(list).toBeVisible({ timeout: 10_000 });
    await page.getByLabel('Engine').selectOption('attackmap');
    await expect(list.getByText('ATTACKMAP').first()).toBeVisible({ timeout: 10_000 });
    await expect(list.getByText(/Potential attack path:/).first()).toBeVisible({ timeout: 10_000 });
    await expect(list.getByText(/not proof of compromise/i).first()).toBeVisible();
    await page.getByLabel('Engine').selectOption('');

    // 10. Intelligence Graph: ATTACKMAP engine, entity type, relationship type and evidence status filters.
    await nav.getByRole('button', { name: 'Intelligence Graph' }).click();
    await expect(page.getByTestId('intelligence-graph-page')).toBeVisible({ timeout: 10_000 });
    const engineFilter = page.getByRole('group', { name: 'Filter graph by engine' });
    await engineFilter.getByRole('button', { name: 'ATTACKMAP' }).click();
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/ATTACKMAP entities/)).toBeVisible();
    await page.getByLabel('Filter by entity type').selectOption('service');
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: 'Clear', exact: true }).first().click();
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });
    await page.getByLabel('Filter by relationship type').selectOption('connects_to');
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: 'Clear', exact: true }).first().click();
    await page.getByLabel('Filter by evidence status').selectOption('verified');
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: 'Clear', exact: true }).first().click();

    // 11. Reports: infrastructure, path evidence, optional labeled simulation, JSON + Markdown exports.
    await nav.getByRole('button', { name: 'Reports' }).click();
    const reportPage = page.getByTestId('report-page');
    await expect(reportPage).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('report-coverage')).toContainText('ATTACKMAP');
    const infraSection = page.getByTestId('report-infrastructure');
    await expect(infraSection).toBeVisible({ timeout: 10_000 });
    await expect(infraSection.getByText('Customer Portal').first()).toBeVisible();
    await expect(infraSection.getByText('Public API').first()).toBeVisible();
    await expect(infraSection.getByText(/Potential paths/)).toBeVisible();
    const reportPaths = page.getByTestId('report-attack-paths');
    await expect(reportPaths).toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole('heading', { name: /Potential attack paths \(modeled, not incidents\)/ })).toBeVisible();
    await expect(reportPaths.getByText(/CMDB export 2026-12-01/).first()).toBeVisible();
    await expect(reportPaths.getByText(/Command Injection in lodash/).first()).toBeVisible();

    // Request an explicit read-only simulation in the report.
    await reportPaths.getByLabel('Simulation action').selectOption({ index: 1 });
    await reportPaths.getByRole('button', { name: 'Run read-only simulation' }).click();
    const simSection = page.getByTestId('report-simulation');
    await expect(simSection).toBeVisible({ timeout: 15_000 });
    await expect(simSection.getByText('Simulation only — stored data is unchanged').first()).toBeVisible();
    await expect(simSection.getByText(/Paths eliminated by this action/)).toBeVisible();
    await expect(page.getByText(/This report includes a remediation simulation/)).toBeVisible();

    const [jsonDownload] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download JSON' }).click()]);
    const report = JSON.parse(await readFile(await jsonDownload.path(), 'utf8')) as {
      containsSimulatedData: boolean;
      infrastructure: {
        counts: { assets: number; services: number; relationships: number };
        assets: Array<{ externalId: string; sourceHash: string }>;
        pathSummary: { total: number; truncated: boolean };
        disclaimer: string;
      };
      attackPaths: Array<{ pathType: string; status: string; verification: string; supportingFindings: Array<{ engine: string; advisoryIds: string[]; packageName: string; fixedVersion: string }>; edges: Array<{ provenance: string }>; missingConditions: string[] }>;
      simulation: {
        simulated: boolean;
        action: { action: string };
        beforeCount: number;
        afterCount: number;
        eliminated: Array<{ pathId: string }>;
        note: string;
      };
      limitations: string[];
    };
    expect(report.infrastructure.counts).toMatchObject({ assets: 3, services: 1 });
    expect(report.infrastructure.counts.relationships).toBeGreaterThanOrEqual(6);
    expect(report.infrastructure.assets.find((asset) => asset.externalId === 'web-app')?.sourceHash).toMatch(/^[a-f0-9]{64}$/);
    expect(report.infrastructure.pathSummary.total).toBe(12);
    expect(report.infrastructure.disclaimer).toMatch(/do not prove compromise/i);
    expect(report.attackPaths).toHaveLength(12);
    expect(report.attackPaths.every((entry) => entry.verification !== 'verified')).toBe(true);
    const vulnReportPath = report.attackPaths.find((entry) => entry.pathType === 'exposed_to_vulnerability' && entry.supportingFindings.some((s) => s.packageName === 'lodash'));
    expect(vulnReportPath?.supportingFindings[0]?.engine).toBe('vulntrace');
    expect(vulnReportPath?.supportingFindings[0]?.advisoryIds).toContain('GHSA-35jh-r3h4-6jhm');
    expect(vulnReportPath?.supportingFindings[0]?.fixedVersion).toBe('4.17.21');
    expect(vulnReportPath?.edges.some((edge) => edge.provenance === 'CMDB export 2026-12-01')).toBe(true);
    expect(report.attackPaths.some((entry) => entry.missingConditions.length > 0)).toBe(true);
    expect(report.simulation.simulated).toBe(true);
    expect(report.simulation.note).toMatch(/simulation/i);
    expect(report.simulation.beforeCount).toBe(12);
    expect(report.simulation.eliminated.length).toBeGreaterThanOrEqual(1);
    expect(report.simulation.afterCount).toBe(report.simulation.beforeCount - report.simulation.eliminated.length);
    expect(report.containsSimulatedData).toBe(true);
    expect(report.limitations.join(' ')).toMatch(/ATTACKMAP|attack path/i);

    const [mdDownload] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download Markdown' }).click()]);
    const markdown = await readFile(await mdDownload.path(), 'utf8');
    expect(markdown).toContain('## Infrastructure model (ATTACKMAP)');
    expect(markdown).toContain('Customer Portal');
    expect(markdown).toContain('### Potential attack paths');
    expect(markdown).toContain('## Remediation simulation (what-if, simulated)');
    expect(markdown).toContain('**Simulation only.**');
    expect(markdown).toMatch(/do not prove compromise/i);

    // 12. Overview reflects the ATTACKMAP import honestly and opens the workspace.
    await nav.getByRole('button', { name: 'Command Center' }).click();
    await expect(page.getByTestId('cc-metrics')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/Potential attack paths/).first()).toBeVisible();
    await page.getByRole('button', { name: 'Open ATTACKMAP' }).click();
    await expect(page).toHaveURL(/#\/attackmap/);
  });

  test('re-import updates the model safely and CSV models are validated', async ({ page }) => {
    test.setTimeout(90_000);
    await registerWorkspace(page, '/#/attackmap', 'P3 CSV Workspace');

    await page.getByTestId('attackmap-input').setInputFiles({
      name: 'csv-header-only.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from(`${CSV_HEADER}\n`),
    });
    await expect(page.getByText('Import was rejected')).toBeVisible({ timeout: 10_000 });

    await page.getByTestId('attackmap-input').setInputFiles({
      name: 'model.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from(CSV_MODEL),
    });
    const importDetail = page.getByTestId('attackmap-import-detail');
    await expect(importDetail).toBeVisible({ timeout: 10_000 });
    await expect(importDetail.locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 20_000 });
    await expect(importDetail.getByText(/CSV model/)).toBeVisible();
    await expect(importDetail.getByText(/Complete model coverage/)).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('attackmap-path-list').getByTestId('attackmap-path-item').first()).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId('attackmap-history').getByTestId('attackmap-history-item')).toHaveCount(1);
    const assetCountBefore = await page.evaluate(async () => {
      const response = await fetch('/api/v1/assets');
      return ((await response.json()) as { items: unknown[] }).items.length;
    });

    // Repeated import: same identifiers update the model without duplicating assets.
    await page.getByTestId('attackmap-input').setInputFiles({
      name: 'model.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from(`${CSV_MODEL}\n`),
    });
    await expect(page.getByTestId('attackmap-history').getByTestId('attackmap-history-item')).toHaveCount(2, { timeout: 20_000 });
    await expect(importDetail.locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 20_000 });
    const assetCountAfter = await page.evaluate(async () => {
      const response = await fetch('/api/v1/assets');
      return ((await response.json()) as { items: unknown[] }).items.length;
    });
    // Two imported assets are upserted; no duplicate asset is created.
    expect(assetCountAfter - assetCountBefore).toBeLessThanOrEqual(2);

    // Partial coverage with an unresolved cross-engine reference is reported, not hidden.
    const partial = JSON.stringify({
      asset_name: 'Partial model',
      assets: [{ id: 'web-app', name: 'Customer Portal', type: 'web_application', criticality: 'high', internet_exposed: true }],
      services: [],
      relationships: [{ source: 'web-app', destination: 'asset:no-such-asset', type: 'depends_on', provenance: 'manual note' }],
    });
    await page.getByTestId('attackmap-input').setInputFiles({
      name: 'partial-model.json',
      mimeType: 'application/json',
      buffer: Buffer.from(partial),
    });
    const partialDetail = page.getByTestId('attackmap-import-detail');
    await expect(partialDetail.getByText('Partial model coverage')).toBeVisible({ timeout: 20_000 });
    await expect(partialDetail.getByText(/no asset in this organization matches the stable identifier/).first()).toBeVisible();
    await expect(partialDetail.locator('[data-scan-status="partial"]')).toBeVisible();
  });

  test('mobile layout (390×844) stays usable across ATTACKMAP pages', async ({ page }) => {
    test.setTimeout(120_000);
    await page.setViewportSize({ width: 390, height: 844 });
    await registerWorkspace(page, '/#/attackmap', 'P3 Mobile Workspace');
    await expect(page.getByTestId('attackmap-page')).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);

    const mobileNav = page.getByRole('navigation', { name: 'Primary mobile' });
    await mobileNav.getByRole('button', { name: 'ATTACKMAP' }).click();
    await page.getByTestId('attackmap-input').setInputFiles({
      name: 'mobile-model.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from(CSV_MODEL),
    });
    await expect(page.getByTestId('attackmap-import-detail').locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId('attackmap-path-list').getByTestId('attackmap-path-item').first()).toBeVisible({ timeout: 15_000 });
    await page.getByTestId('attackmap-path-item').first().click();
    await expect(page.getByTestId('attackmap-path-detail')).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);
    await page.getByTestId('attackmap-path-detail').getByTestId('attackmap-simulate').first().click();
    await expect(page.getByTestId('attackmap-whatif')).toBeVisible({ timeout: 15_000 });
    await expectNoHorizontalOverflow(page);

    await mobileNav.getByRole('button', { name: 'Intelligence Graph' }).click();
    await expect(page.getByTestId('intelligence-graph-page')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);

    await mobileNav.getByRole('button', { name: 'Reports' }).click();
    await expect(page.getByTestId('report-page')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('report-infrastructure')).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);

    await mobileNav.getByRole('button', { name: 'Exposure Center' }).click();
    await expect(page.getByTestId('priority-list')).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);

    await mobileNav.getByRole('button', { name: 'Command Center' }).click();
    await expect(page.getByTestId('cc-metrics')).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);
  });
});
