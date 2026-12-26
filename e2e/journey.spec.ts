import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

/**
 * Complete P1 VULNTRACE user journey against the real API, SQLite database and
 * web build. The OSV API is a local mock server (e2e/mock-osv-server.mjs) that
 * returns fixed advisory records; no live network access is needed.
 */
test.describe('SURFACE P1 VULNTRACE journey', () => {
  test('register → upload lockfile → scan → findings → evidence → risk → what-if → triage → export → overview', async ({ page }) => {
    test.setTimeout(90_000);

    // 1. A fresh workspace has no exposure data yet.
    await page.goto('/#/exposure');
    await expect(page.getByText('Sign in to your workspace')).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: 'Create a workspace' }).click();
    await page.getByLabel('Your name').fill('Journey Analyst');
    await page.getByLabel('Organization name').fill('Journey Workspace');
    await page.getByLabel('Email').fill(`journey.${Date.now()}@example.com`);
    await page.getByLabel('Password').fill('journey password is long enough');
    await page.getByRole('button', { name: 'Create workspace' }).click();
    await expect(page.getByText('Journey Workspace').first()).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('No exposure data yet')).toBeVisible();

    // Overview is honest about having no scans.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'Command Center' }).click();
    await expect(page.getByText('This workspace has no assessment data yet')).toBeVisible({ timeout: 10_000 });

    // 2. Go to VULNTRACE and upload a real package-lock.json.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'VULNTRACE' }).click();
    await expect(page.getByText('Analyze an npm dependency manifest')).toBeVisible();
    await page.getByTestId('manifest-input').setInputFiles(path.join(process.cwd(), 'e2e/fixtures/package-lock.json'));

    // Scan runs asynchronously; the page polls until it completes.
    const scanDetail = page.getByTestId('scan-detail');
    await expect(scanDetail).toBeVisible({ timeout: 10_000 });
    await expect(scanDetail.locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 15_000 });
    await expect(scanDetail.getByText(/Complete coverage: 2 exact package version\(s\) from 2 declared dependencies/)).toBeVisible();
    await expect(page.getByTestId('scan-history').getByTestId('scan-history-item')).toHaveCount(1);

    // 3. Dependency inventory distinguishes direct and transitive packages.
    const table = page.getByTestId('package-table');
    await expect(table.getByText('lodash', { exact: true }).first()).toBeVisible();
    await expect(table.getByText('minimist', { exact: true }).first()).toBeVisible();
    await expect(table.getByText('ms', { exact: true }).first()).toBeVisible();
    await expect(table.getByText('Direct', { exact: true })).toHaveCount(2);
    await expect(table.getByText('express \u2192 debug \u2192 ms')).toBeVisible();

    // 4. Vulnerability findings come from the OSV records.
    await page.getByRole('tab', { name: /Vulnerability findings/ }).click();
    const findingsGrid = page.getByTestId('scan-findings');
    await expect(findingsGrid.getByRole('button')).toHaveCount(4, { timeout: 10_000 });
    await expect(findingsGrid.getByText(/Command Injection in lodash/).first()).toBeVisible();
    await expect(findingsGrid.getByText(/Prototype Pollution in minimist/).first()).toBeVisible();
    await expect(findingsGrid.getByText(/Regular Expression Denial of Service in debug/).first()).toBeVisible();

    // 5. Open the lodash finding: why it exists, evidence, risk and remediation.
    await findingsGrid.getByRole('button', { name: /Command Injection in lodash/ }).click();
    const drawer = page.getByTestId('finding-drawer');
    await expect(drawer).toBeVisible({ timeout: 10_000 });
    await expect(drawer.getByText('Why this finding exists')).toBeVisible();
    await expect(drawer.getByText('GHSA-35jh-r3h4-6jhm').first()).toBeVisible();
    await expect(drawer.getByText('Recommended remediation')).toBeVisible();
    await expect(drawer.getByText('lodash@4.17.21').first()).toBeVisible();
    await expect(drawer.getByText('Risk assessment (finding)').first()).toBeVisible();
    await expect(drawer.getByText(/surface-risk-0\.2/).first()).toBeVisible();
    await expect(drawer.getByText('Severity base').first()).toBeVisible();
    await expect(drawer.getByText('Supporting evidence (2)')).toBeVisible();
    await expect(drawer.getByText('osv.dev').first()).toBeVisible();
    await expect(drawer.getByText(/Osv record/i).first()).toBeVisible();

    // 6. Simulate fixing lodash@4.17.20 (simulation only, no persistence).
    await drawer.getByRole('button', { name: 'Simulate fixing lodash' }).click();
    const whatIf = drawer.getByTestId('whatif-result');
    await expect(whatIf).toBeVisible({ timeout: 10_000 });
    await expect(whatIf.getByText('Findings removed')).toBeVisible();
    await expect(whatIf.getByText('Chains resolved')).toBeVisible();
    await expect(whatIf.getByText(/Asset\s+acme-storefront/)).toBeVisible();
    await expect(whatIf.getByText(/Simulation only/).first()).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);

    // 7. Exposure Center lists ranked priorities, with search and filters.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'Exposure Center' }).click();
    const list = page.getByTestId('priority-list');
    await expect(list).toBeVisible({ timeout: 10_000 });
    const rows = list.getByTestId('priority-row');
    await expect(rows.first()).toBeVisible();
    expect(await rows.count()).toBeGreaterThanOrEqual(4);
    // The decision is still open: the what-if simulation persisted nothing.
    await expect(list.getByText(/Command Injection in lodash/).first()).toBeVisible();

    await page.getByLabel('Search exposures').fill('minimist');
    await expect(list.getByText(/Prototype Pollution in minimist/).first()).toBeVisible({ timeout: 10_000 });
    await expect(list.getByText(/Command Injection in lodash/)).toHaveCount(0);
    await page.getByRole('button', { name: 'Clear search' }).click();
    await expect(list.getByText(/Command Injection in lodash/).first()).toBeVisible({ timeout: 10_000 });

    // Risk level is the risk band of the score, not the advisory severity. The
    // critical minimist advisory scores 84 of 100, so it sits in the high band
    // (critical starts at 85). No item reaches the critical band here.
    await page.getByLabel('Risk level').selectOption('critical');
    await expect(page.getByText('No exposures match these filters')).toBeVisible({ timeout: 10_000 });

    await page.getByLabel('Risk level').selectOption('high');
    await expect(list.getByText(/Prototype Pollution in minimist/).first()).toBeVisible({ timeout: 10_000 });
    await expect(list.getByText(/Regular Expression Denial of Service in debug/)).toHaveCount(0);

    await page.getByLabel('Risk level').selectOption('medium');
    await expect(list.getByText(/Regular Expression Denial of Service in debug/).first()).toBeVisible({ timeout: 10_000 });
    await expect(list.getByText(/Command Injection in lodash/)).toHaveCount(0);
    await expect(list.getByText(/Prototype Pollution in minimist/)).toHaveCount(0);

    await page.getByLabel('Risk level').selectOption('');
    await expect(list.getByText(/Command Injection in lodash/).first()).toBeVisible({ timeout: 10_000 });

    // 8. Triage the lodash finding as resolved: it leaves open priority.
    await list.getByRole('button', { name: /Command Injection in lodash/ }).first().click();
    await expect(drawer).toBeVisible({ timeout: 10_000 });
    await drawer.getByLabel('Triage status').selectOption('resolved');
    await expect(drawer.getByText('Not part of open risk priority')).toBeVisible({ timeout: 10_000 });
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await expect(list.getByText(/Command Injection in lodash/)).toHaveCount(0, { timeout: 10_000 });
    // The lodash chain had no other open finding, so it is resolved and leaves the list too.
    await expect(list.getByText(/lodash@4\.17\.20/)).toHaveCount(0);
    // Remaining findings are still listed.
    await expect(list.getByText(/Prototype Pollution in minimist/).first()).toBeVisible();

    // 9. Export the exposure report as JSON and Markdown.
    const [jsonDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: 'Export JSON' }).click(),
    ]);
    expect(jsonDownload.suggestedFilename()).toBe('surface-exposure-report.json');
    const jsonPath = await jsonDownload.path();
    const report = JSON.parse(await readFile(jsonPath, 'utf8')) as {
      summary: { findingCount: number };
      findings: Array<{
        finding: { title: string; status: string; severity: string };
        assessment: { score: number; severity: string; algorithmVersion: string } | null;
      }>;
      algorithmVersion: string;
    };
    expect(report.algorithmVersion).toBe('surface-risk-0.2');
    // The report keeps closed findings as history, but they carry no open assessment.
    expect(report.summary.findingCount).toBe(4);
    const lodashEntry = report.findings.find((f) => f.finding.title.includes('Command Injection in lodash'));
    expect(lodashEntry?.finding.status).toBe('resolved');
    expect(lodashEntry?.assessment).toBeNull();
    const minimistEntry = report.findings.find((f) => f.finding.title.includes('Prototype Pollution in minimist'));
    expect(minimistEntry?.finding.status).toBe('open');
    expect(minimistEntry?.finding.severity).toBe('critical');
    // Advisory severity is critical, but the explainable risk band is high: 84 < 85.
    expect(minimistEntry?.assessment?.severity).toBe('high');
    expect(minimistEntry?.assessment?.score).toBeLessThan(85);
    expect(minimistEntry?.assessment?.algorithmVersion).toBe('surface-risk-0.2');

    const [mdDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: 'Export Markdown' }).click(),
    ]);
    expect(mdDownload.suggestedFilename()).toBe('surface-exposure-report.md');
    const markdown = await readFile(await mdDownload.path(), 'utf8');
    expect(markdown).toContain('# SURFACE Exposure Report');
    expect(markdown).toContain('Prototype Pollution in minimist');

    // 10. Overview shows real persisted metrics after the journey.
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('button', { name: 'Command Center' }).click();
    await expect(page.getByTestId('cc-metrics')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('cc-metrics').getByText('Active findings', { exact: true })).toBeVisible();
    await expect(page.getByText('Recent intelligence activity').first()).toBeVisible();
    await expect(page.getByText('Priority intelligence feed')).toBeVisible();
    await expect(page.getByText(/Prototype Pollution in minimist|Command Injection in lodash/).first()).toBeVisible();
  });

  test('rejects a malformed manifest in the browser and shows the reason', async ({ page }) => {
    // Register directly through the API so the session cookie is set for the page's origin.
    await page.goto('/#/vulntrace');
    await expect(page.getByText('Sign in to your workspace')).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: 'Create a workspace' }).click();
    await page.getByLabel('Your name').fill('Bad Upload');
    await page.getByLabel('Organization name').fill('Bad Upload Workspace');
    await page.getByLabel('Email').fill(`bad.${Date.now()}@example.com`);
    await page.getByLabel('Password').fill('bad upload password is long');
    await page.getByRole('button', { name: 'Create workspace' }).click();
    await expect(page.getByText('Bad Upload Workspace').first()).toBeVisible({ timeout: 10_000 });

    await page.getByTestId('manifest-input').setInputFiles({
      name: 'package-lock.json',
      mimeType: 'application/json',
      buffer: Buffer.from('{ this is not valid json'),
    });
    await expect(page.getByText('Scan was not started')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('Reason: INVALID_JSON')).toBeVisible();
    // A rejected upload does not create a scan.
    await expect(page.getByText('No scans yet', { exact: true })).toBeVisible();
  });
});
