import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

/**
 * P2 journeys: PRIVILEGE snapshot import, unified cross-engine Exposure Center,
 * asset context editing with risk recalculation, Reports and Intelligence Graph.
 * The API, SQLite (in-memory) and web build are real; OSV is the local mock.
 */

const ACCESS_BUNDLE = {
  reference_date: '2026-06-30',
  asset_name: 'Corporate access model',
  users: [
    { id: 'u_alice', name: 'Alice Admin', email: 'Alice@Example.com', type: 'human', department: 'Finance', status: 'active' },
    { id: 'u_bob', name: 'Bob Builder', email: 'bob@example.com', type: 'human', status: 'active' },
    { id: 'u_svc_old', name: 'Legacy Sync', type: 'service', status: 'disabled' },
    { id: 'u_carol', name: 'Carol Ops', type: 'human', status: 'active' },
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

async function registerWorkspace(page: Page, startPath: string, name: string) {
  await page.goto(startPath);
  await expect(page.getByText('Sign in to your workspace')).toBeVisible({ timeout: 10_000 });
  await page.getByRole('button', { name: 'Create a workspace' }).click();
  await page.getByLabel('Your name').fill('P2 Analyst');
  await page.getByLabel('Organization name').fill(name);
  await page.getByLabel('Email').fill(`p2.${Date.now()}.${Math.floor(Math.random() * 1000)}@example.com`);
  await page.getByLabel('Password').fill('p2 journey password is long enough');
  await page.getByRole('button', { name: 'Create workspace' }).click();
  await expect(page.getByText(name).first()).toBeVisible({ timeout: 10_000 });
}

async function uploadAccessBundle(page: Page, name = 'access-snapshot.json') {
  await page.getByTestId('privilege-input').setInputFiles({
    name,
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(ACCESS_BUNDLE)),
  });
  const detail = page.getByTestId('privilege-import-detail');
  await expect(detail).toBeVisible({ timeout: 10_000 });
  await expect(detail.locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 15_000 });
  return detail;
}

async function expectNoHorizontalOverflow(page: Page) {
  const diff = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(diff, 'document must not scroll horizontally').toBeLessThanOrEqual(1);
}

test.describe('SURFACE P2 PRIVILEGE and unified intelligence', () => {
  test('PRIVILEGE import → access model → unified exposure → asset context → reports → graph', async ({ page }) => {
    test.setTimeout(120_000);

    await registerWorkspace(page, '/#/privilege', 'P2 Privilege Workspace');
    await expect(page.getByText('No access snapshot yet')).toBeVisible({ timeout: 10_000 });

    // Malformed import is rejected with explicit issues and leaves no snapshot.
    const bad = { users: [{ id: 'u1' }], permissions: [], roles: [{ id: 'r1', permissions: ['p_missing'] }], assignments: [] };
    await page.getByTestId('privilege-input').setInputFiles({
      name: 'bad-snapshot.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(bad)),
    });
    await expect(page.getByText('Import was rejected')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/references unknown permission "p_missing"/)).toBeVisible();
    await expect(page.getByText('No access snapshot yet')).toBeVisible();

    // Valid snapshot: coverage, counts and findings.
    const detail = await uploadAccessBundle(page);
    await expect(detail.getByText('Complete snapshot coverage')).toBeVisible({ timeout: 10_000 });
    await expect(detail.getByText('Inferred access risk')).toBeVisible();
    const findingsCard = page.getByTestId('privilege-findings');
    await expect(findingsCard.getByText(/Role "Wildcard Admin" grants wildcard permission "billing:\*"/).first()).toBeVisible({
      timeout: 10_000,
    });
    await expect(page.getByTestId('privilege-history').getByTestId('privilege-history-item')).toHaveCount(1);

    // Access model: normalized users, roles, permissions and assignments.
    const model = page.getByTestId('privilege-model');
    await expect(model.getByText('Alice Admin').first()).toBeVisible({ timeout: 10_000 });
    await model.getByRole('tab', { name: /Roles/ }).click();
    await expect(model.getByText('Wildcard Admin')).toBeVisible();
    await expect(model.getByText(/Dormant \d+d/).first()).toBeVisible();
    await expect(model.getByText('Unassigned').first()).toBeVisible();
    await model.getByRole('tab', { name: /Permissions/ }).click();
    await expect(model.getByText('billing:*')).toBeVisible();
    await model.getByRole('tab', { name: /Assignments/ }).click();
    await expect(model.getByText('Payments Operator').first()).toBeVisible();

    // PRIVILEGE finding drawer: inferred risk, rule facts, recommendation, breakdown.
    await findingsCard.getByRole('button', { name: /Role "Wildcard Admin" grants wildcard permission "billing:\*"/ }).first().click();
    const drawer = page.getByTestId('finding-drawer');
    await expect(drawer).toBeVisible({ timeout: 10_000 });
    await expect(drawer.getByText('Why this finding exists')).toBeVisible();
    await expect(drawer.getByText('wildcard_grant').first()).toBeVisible();
    await expect(drawer.getByText('Rule facts from the snapshot')).toBeVisible();
    await expect(drawer.getByText('Inferred risk from a snapshot')).toBeVisible();
    await expect(drawer.getByText('Recommended remediation')).toBeVisible();
    await expect(drawer.getByText(/Least-privilege recommendation inferred from the snapshot/)).toBeVisible();
    await expect(drawer.getByText('Calculation breakdown')).toBeVisible();
    await expect(drawer.getByText('privilege-rules-0.1').first()).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);

    // Exposure Center: cross-engine filters, PRIVILEGE rows, asset grouping.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'Exposure Center' }).click();
    const list = page.getByTestId('priority-list');
    await expect(list).toBeVisible({ timeout: 10_000 });
    await expect(list.getByText(/Role "Wildcard Admin" grants wildcard permission/).first()).toBeVisible();

    await page.getByLabel('Engine').selectOption('vulntrace');
    await expect(page.getByText('No exposures match these filters')).toBeVisible({ timeout: 10_000 });
    await page.getByLabel('Engine').selectOption('privilege');
    await expect(list.getByText(/Role "Wildcard Admin" grants wildcard permission/).first()).toBeVisible({ timeout: 10_000 });
    await expect(list.getByText('PRIVILEGE').first()).toBeVisible();
    await page.getByLabel('Engine').selectOption('');

    await page.getByRole('button', { name: 'Group by asset' }).click();
    const groups = page.getByTestId('priority-groups');
    await expect(groups).toBeVisible({ timeout: 10_000 });
    await expect(groups.getByText('Corporate access model').first()).toBeVisible();
    await page.getByRole('button', { name: 'Group by asset' }).click();

    // Asset context: edit criticality, risk recalculates and keeps history.
    await page.getByRole('button', { name: 'Assets & context' }).click();
    const assetDialog = page.getByTestId('asset-context-dialog');
    await expect(assetDialog).toBeVisible({ timeout: 10_000 });
    await assetDialog.getByTestId('asset-pick').filter({ hasText: 'Corporate access model' }).click();
    const criticality = assetDialog.getByLabel('Criticality');
    await expect(criticality).toBeVisible({ timeout: 10_000 });
    await expect(assetDialog.getByText('Asset risk assessment')).toBeVisible();
    await criticality.selectOption('critical');
    await assetDialog.getByRole('button', { name: /Save asset context/ }).click();
    await expect(assetDialog.getByText('Asset context saved')).toBeVisible({ timeout: 10_000 });
    await expect(assetDialog.getByText(/Risk recalculated: \d+ → \d+/)).toBeVisible();
    await expect(assetDialog.getByText(/previous \d+ · \+\d+/).first()).toBeVisible();
    await expect(assetDialog.getByText(/Assessment history \(2\)/)).toBeVisible();
    await assetDialog.getByRole('button', { name: 'Close' }).last().click();
    await expect(assetDialog).toHaveCount(0);

    // Reports page and exports.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'Reports' }).click();
    const reportPage = page.getByTestId('report-page');
    await expect(reportPage).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('report-summary')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('report-coverage')).toContainText('PRIVILEGE');
    await expect(page.getByTestId('report-assets')).toContainText('Corporate access model');
    await expect(page.getByTestId('report-priorities')).toBeVisible();
    await expect(page.getByTestId('report-evidence')).toBeVisible();
    await expect(page.getByTestId('report-limitations')).toBeVisible();
    await expect(reportPage.getByText('surface-risk-0.2').first()).toBeVisible();

    const [jsonDownload] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download JSON' }).click()]);
    expect(jsonDownload.suggestedFilename()).toBe('surface-exposure-report.json');
    const report = JSON.parse(await readFile(await jsonDownload.path(), 'utf8')) as {
      algorithmVersion: string;
      executiveSummary: {
        openFindings: number;
        inferredFindings: number;
        verifiedFindings: number;
        engineCounts: Record<string, number>;
        openBySeverity: Record<string, number>;
        riskDistribution: Record<string, number>;
      };
      coverage: Array<{ engine: string; status: string; coverage: { complete: boolean } | null }>;
      exposurePriorities: Array<{ subjectType: string; score: number; engine: string | null }>;
      assets: Array<{ name: string; criticality: string; context: { privileged: boolean } | null; previousScore: number | null }>;
      evidence: Array<{ kind: string; verification: string }>;
      remediation: Array<{ recommendation: string }>;
      methodology: { algorithmVersion: string; weights: unknown[] };
      limitations: string[];
    };
    expect(report.algorithmVersion).toBe('surface-risk-0.2');
    expect(report.executiveSummary.verifiedFindings).toBe(0);
    expect(report.executiveSummary.inferredFindings).toBeGreaterThanOrEqual(10);
    expect(report.executiveSummary.openFindings).toBe(report.executiveSummary.inferredFindings);
    expect(report.executiveSummary.engineCounts.privilege).toBe(report.executiveSummary.inferredFindings);
    expect(report.executiveSummary.openBySeverity.high).toBeGreaterThanOrEqual(1);
    expect(Object.keys(report.executiveSummary.riskDistribution).length).toBeGreaterThanOrEqual(1);
    expect(report.coverage).toHaveLength(1);
    expect(report.coverage[0]?.engine).toBe('privilege');
    expect(report.coverage[0]?.coverage?.complete).toBe(true);
    expect(report.exposurePriorities[0]?.score).toBeGreaterThan(0);
    expect(report.exposurePriorities[0]?.engine).toBe('privilege');
    const assetEntry = report.assets.find((asset) => asset.name === 'Corporate access model');
    expect(assetEntry?.criticality).toBe('critical');
    expect(assetEntry?.previousScore).not.toBeNull();
    expect(report.evidence.length).toBeGreaterThan(0);
    expect(report.evidence.some((item) => item.verification === 'verified')).toBe(true);
    expect(report.evidence.some((item) => item.verification === 'inferred')).toBe(true);
    expect(report.remediation.length).toBeGreaterThan(0);
    expect(report.methodology.algorithmVersion).toBe('surface-risk-0.2');
    expect(report.methodology.weights.length).toBeGreaterThan(0);
    expect(report.limitations.length).toBeGreaterThanOrEqual(5);

    const [mdDownload] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download Markdown' }).click()]);
    expect(mdDownload.suggestedFilename()).toBe('surface-exposure-report.md');
    const markdown = await readFile(await mdDownload.path(), 'utf8');
    expect(markdown).toContain('# SURFACE Exposure Report');
    expect(markdown).toContain('## Executive summary');
    expect(markdown).toContain('## Scan and import coverage');
    expect(markdown).toContain('## Highest-priority exposures');
    expect(markdown).toContain('## Affected assets');
    expect(markdown).toContain('## Evidence provenance');
    expect(markdown).toContain('## Risk scoring methodology');
    expect(markdown).toContain('## Limitations');
    expect(markdown).toContain('Corporate access model');
    expect(markdown).toContain('surface-risk-0.2');

    // Intelligence Graph: engine filters and honest cross-engine overlap wording.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'Intelligence Graph' }).click();
    await expect(page.getByTestId('intelligence-graph-page')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/Entities reported by more than one engine \(0\)/)).toBeVisible();
    await expect(page.getByText(/A shared asset alone is not treated as an attack path/)).toBeVisible();
    const engineFilter = page.getByRole('group', { name: 'Filter graph by engine' });
    await engineFilter.getByRole('button', { name: 'VULNTRACE' }).click();
    await expect(page.getByText('No entities match these filters')).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });

    // Overview reflects the PRIVILEGE import honestly.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'Command Center' }).click();
    await expect(page.getByTestId('cc-metrics')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('Engine status')).toBeVisible();
    await expect(page.getByText(/inferred/).first()).toBeVisible();
    await expect(page.getByText('Recent intelligence activity').first()).toBeVisible();
    await page.getByRole('button', { name: 'Open PRIVILEGE' }).click();
    await expect(page).toHaveURL(/#\/privilege/);
  });

  test('VULNTRACE and PRIVILEGE findings are examined together across Exposure Center, reports and graph', async ({ page }) => {
    test.setTimeout(120_000);

    await registerWorkspace(page, '/#/exposure', 'P2 Cross Engine Workspace');
    await expect(page.getByText('No exposure data yet')).toBeVisible({ timeout: 10_000 });

    // VULNTRACE scan (mock OSV).
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'VULNTRACE' }).click();
    await page.getByTestId('manifest-input').setInputFiles(path.join(process.cwd(), 'e2e/fixtures/package-lock.json'));
    const scanDetail = page.getByTestId('scan-detail');
    await expect(scanDetail.locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 15_000 });

    // PRIVILEGE snapshot.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'PRIVILEGE' }).click();
    await uploadAccessBundle(page);

    // Unified Exposure Center.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'Exposure Center' }).click();
    const list = page.getByTestId('priority-list');
    await expect(list).toBeVisible({ timeout: 10_000 });
    await expect(list.getByText('VULNTRACE').first()).toBeVisible({ timeout: 10_000 });
    await expect(list.getByText('PRIVILEGE').first()).toBeVisible();
    await expect(list.getByText(/Command Injection in lodash/).first()).toBeVisible();
    await expect(list.getByText(/Role "Wildcard Admin" grants wildcard permission/).first()).toBeVisible();

    await page.getByLabel('Engine').selectOption('vulntrace');
    await expect(list.getByText('PRIVILEGE')).toHaveCount(0);
    await expect(list.getByText(/Command Injection in lodash/).first()).toBeVisible({ timeout: 10_000 });
    await page.getByLabel('Engine').selectOption('privilege');
    await expect(list.getByText('VULNTRACE')).toHaveCount(0);
    await expect(list.getByText(/Role "Wildcard Admin" grants wildcard permission/).first()).toBeVisible({ timeout: 10_000 });
    await expect(list.getByText(/Command Injection in lodash/)).toHaveCount(0);

    await page.getByLabel('Engine').selectOption('');
    await page.getByRole('button', { name: 'Group by asset' }).click();
    const groups = page.getByTestId('priority-groups');
    await expect(groups).toBeVisible({ timeout: 10_000 });
    // Two workspaces of asset findings are grouped separately; shared assets are not cross-linked.
    await expect(groups.getByText(/acme-storefront|package-lock/).first()).toBeVisible();
    await expect(groups.getByText('Corporate access model').first()).toBeVisible();

    // Reports show both engines, both coverage runs and cross-engine priorities.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'Reports' }).click();
    const reportPage = page.getByTestId('report-page');
    await expect(reportPage).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('report-coverage')).toContainText('VULNTRACE');
    await expect(page.getByTestId('report-coverage')).toContainText('PRIVILEGE');
    await expect(page.getByTestId('report-assets')).toContainText('Corporate access model');
    const [jsonDownload] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download JSON' }).click()]);
    const report = JSON.parse(await readFile(await jsonDownload.path(), 'utf8')) as {
      executiveSummary: {
        engineCounts: Record<string, number>;
        verifiedFindings: number;
        inferredFindings: number;
        openFindings: number;
      };
      coverage: Array<{ engine: string; status: string }>;
      exposurePriorities: Array<{ engine: string | null; subjectType: string }>;
      assets: Array<{ name: string; engines: string[] }>;
      chains: Array<{ finding: unknown }>;
      methodology: { algorithmVersion: string };
    };
    expect(report.executiveSummary.engineCounts.vulntrace).toBe(4);
    expect(report.executiveSummary.verifiedFindings).toBe(4);
    expect(report.executiveSummary.inferredFindings).toBeGreaterThanOrEqual(10);
    expect(report.executiveSummary.engineCounts.privilege).toBe(report.executiveSummary.inferredFindings);
    expect(report.executiveSummary.openFindings).toBe(report.executiveSummary.verifiedFindings + report.executiveSummary.inferredFindings);
    const enginesInCoverage = report.coverage.map((entry) => entry.engine).sort();
    expect(enginesInCoverage).toEqual(['privilege', 'vulntrace']);
    expect(report.coverage.every((entry) => entry.status === 'completed')).toBe(true);
    expect(report.exposurePriorities.some((entry) => entry.engine === 'vulntrace')).toBe(true);
    expect(report.exposurePriorities.some((entry) => entry.engine === 'privilege')).toBe(true);
    const accessAsset = report.assets.find((asset) => asset.name === 'Corporate access model');
    expect(accessAsset?.engines).toContain('privilege');
    const codeAsset = report.assets.find((asset) => asset.name === 'acme-storefront');
    expect(codeAsset?.engines).toContain('vulntrace');
    expect(report.methodology.algorithmVersion).toBe('surface-risk-0.2');

    // Intelligence Graph contains entities from both engines and no invented overlap.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'Intelligence Graph' }).click();
    await expect(page.getByTestId('intelligence-graph-page')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/Entities reported by more than one engine \(0\)/)).toBeVisible({ timeout: 10_000 });
    const engineFilter = page.getByRole('group', { name: 'Filter graph by engine' });
    await engineFilter.getByRole('button', { name: 'VULNTRACE' }).click();
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible();
    await engineFilter.getByRole('button', { name: 'PRIVILEGE' }).click();
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible();
    await expect(page.getByTestId('graph-overlaps').getByText(/A shared asset alone is not treated as an attack path/)).toBeVisible();
  });

  test('mobile layout (390×844) stays usable on all P2 pages', async ({ page }) => {
    test.setTimeout(120_000);
    await page.setViewportSize({ width: 390, height: 844 });

    await registerWorkspace(page, '/#/privilege', 'P2 Mobile Workspace');
    await page.getByRole('navigation', { name: 'Primary mobile' }).getByRole('button', { name: 'PRIVILEGE' }).click();
    await uploadAccessBundle(page, 'mobile-access.json');
    await expect(page.getByTestId('privilege-model').getByText('Alice Admin').first()).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);

    const mobileNav = page.getByRole('navigation', { name: 'Primary mobile' });
    await mobileNav.getByRole('button', { name: 'Exposure Center' }).click();
    await expect(page.getByTestId('priority-list')).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: 'Group by asset' }).click();
    await expect(page.getByTestId('priority-groups')).toBeVisible();
    await expectNoHorizontalOverflow(page);

    await mobileNav.getByRole('button', { name: 'Reports' }).click();
    await expect(page.getByTestId('report-page')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('report-summary')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('report-coverage')).toBeVisible();
    await expectNoHorizontalOverflow(page);

    await mobileNav.getByRole('button', { name: 'Intelligence Graph' }).click();
    await expect(page.getByTestId('intelligence-graph-page')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);

    await mobileNav.getByRole('button', { name: 'Command Center' }).click();
    await expect(page.getByTestId('cc-metrics')).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);

    await mobileNav.getByRole('button', { name: 'VULNTRACE' }).click();
    await expect(page.getByText('Analyze an npm dependency manifest')).toBeVisible();
    await expectNoHorizontalOverflow(page);
  });
});
