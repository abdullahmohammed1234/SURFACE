import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

/**
 * P4 GHOSTPRINT journey: authorized observation import (preview, validation,
 * confirmation, completion summary), documented inference rules, evidence
 * masking, cross-engine asset mapping, Exposure Center, Intelligence Graph,
 * reports that preserve evidence and uncertainty, and mobile layout.
 */

const DEMO_JSON = path.join(process.cwd(), 'docs/examples/ghostprint-demo.json');

async function registerWorkspace(page: Page, startPath: string, name: string) {
  await page.goto(startPath);
  await expect(page.getByText('Sign in to your workspace')).toBeVisible({ timeout: 10_000 });
  await page.getByRole('button', { name: 'Create a workspace' }).click();
  await page.getByLabel('Your name').fill('P4 Analyst');
  await page.getByLabel('Organization name').fill(name);
  await page.getByLabel('Email').fill(`p4.${Date.now()}.${Math.floor(Math.random() * 1000)}@example.com`);
  await page.getByLabel('Password').fill('p4 journey password is long enough');
  await page.getByRole('button', { name: 'Create workspace' }).click();
  await expect(page.getByText(name).first()).toBeVisible({ timeout: 10_000 });
}

async function expectNoHorizontalOverflow(page: Page) {
  const diff = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(diff, 'document must not scroll horizontally').toBeLessThanOrEqual(1);
}

async function importDemo(page: Page, content: string, filename: string) {
  await page.getByTestId('ghostprint-input').setInputFiles({
    name: filename,
    mimeType: filename.endsWith('.csv') ? 'text/csv' : 'application/json',
    buffer: Buffer.from(content),
  });
  const preview = page.getByTestId('ghostprint-preview');
  await expect(preview).toBeVisible({ timeout: 10_000 });
  await expect(preview.getByText(/observation\(s\) detected locally/)).toBeVisible();
  await page.getByTestId('ghostprint-confirm-import').click();
  const summary = page.getByTestId('ghostprint-import-summary');
  await expect(summary).toBeVisible({ timeout: 10_000 });
  await expect(summary.locator('[data-scan-status="partial"]')).toBeVisible({ timeout: 20_000 });
  return summary;
}

test.describe('SURFACE P4 GHOSTPRINT', () => {
  test('register → import observations → findings and evidence → asset and graph → Exposure Center → reports', async ({ page }, testInfo) => {
    test.setTimeout(180_000);

    // 1. Register the demonstration organization and open GHOSTPRINT.
    await registerWorkspace(page, '/#/ghostprint', 'P4 Ghostprint Workspace');
    await expect(page.getByTestId('ghostprint-page')).toBeVisible({ timeout: 10_000 });
    // 2. Empty state: no fabricated findings or metrics.
    await expect(page.getByText('No exposure observations imported yet')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/Authorized observations only/)).toBeVisible();
    await expect(page.getByText(/does not perform network discovery, scanning, crawling or collection/)).toBeVisible();

    // Seed a VULNTRACE asset and finding so the GHOSTPRINT domain observation can
    // map to it through an explicit asset_id and appear as a real cross-engine overlap.
    const nav = page.getByRole('navigation', { name: 'Primary' });
    await nav.getByRole('button', { name: 'VULNTRACE' }).click();
    await page.getByTestId('manifest-input').setInputFiles(path.join(process.cwd(), 'e2e/fixtures/package-lock.json'));
    await expect(page.getByTestId('scan-detail').locator('[data-scan-status="completed"]')).toBeVisible({ timeout: 15_000 });
    const vulnAssetId = await page.evaluate(async () => {
      const response = await fetch('/api/v1/assets');
      const body = (await response.json()) as { items: Array<{ id: string; identifiers?: string[] }> };
      const asset = body.items.find((item) => (item.identifiers ?? []).some((value) => value.startsWith('manifest:'))) ?? body.items[0];
      return asset?.id ?? '';
    });
    expect(vulnAssetId).not.toBe('');

    await nav.getByRole('button', { name: 'GHOSTPRINT' }).click();
    await expect(page.getByTestId('ghostprint-page')).toBeVisible({ timeout: 10_000 });

    // 3. Malformed import is rejected with explicit issues and leaves the workspace empty.
    await page.getByTestId('ghostprint-input').setInputFiles({
      name: 'bad-observations.json',
      mimeType: 'application/json',
      buffer: Buffer.from(
        JSON.stringify({
          reference_date: '2026-12-20',
          observations: [
            {
              id: 'bad-1',
              record_type: 'dark_web_dump',
              domain: 'acme-fictional.example',
              source: 'Unknown source',
              observed_at: '2026-12-18',
              description: 'Unsupported record type that GHOSTPRINT must reject.',
              evidence: 'Not an authorized record type.',
              metadata: {},
              collection_method: 'manual_assessment',
            },
          ],
        }),
      ),
    });
    await expect(page.getByTestId('ghostprint-preview')).toBeVisible({ timeout: 10_000 });
    await page.getByTestId('ghostprint-confirm-import').click();
    await expect(page.getByText('Import rejected')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/record_type|Unsupported|not supported/i).first()).toBeVisible();
    await page.getByTestId('ghostprint-preview').getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByText('No exposure observations imported yet')).toBeVisible();

    // 4. Import the clearly fictional demonstration dataset with the first
    // observation explicitly linked to the VULNTRACE asset.
    const demo = JSON.parse(await readFile(DEMO_JSON, 'utf8')) as {
      observations: Array<Record<string, unknown>>;
      coverage: { complete: boolean; note: string };
    };
    demo.observations[0]!.asset_id = vulnAssetId;
    const summary = await importDemo(page, JSON.stringify(demo), 'ghostprint-demo.json');

    // 5. Completion summary: validation, counts, partial coverage and gaps are visible.
    await expect(summary.getByText('Partial coverage').first()).toBeVisible({ timeout: 10_000 });
    await expect(summary.getByText(/did not collect data from the internet/i)).toBeVisible();
    await expect(summary.getByText('12 observations')).toBeVisible();
    await expect(summary.getByText('11 findings produced')).toBeVisible();
    await expect(summary.getByText(/Coverage gaps and unevaluated observations/)).toBeVisible();
    await expect(summary.getByText(/not collected/i).first()).toBeVisible();

    // 6. Overview: real counts, severity distribution, categories and ruleset.
    const overview = page.getByTestId('ghostprint-overview');
    await expect(overview).toContainText('12', { timeout: 10_000 });
    await expect(page.getByText('Open findings', { exact: true }).first()).toBeVisible();
    await expect(page.getByText('Observation categories')).toBeVisible();
    await expect(page.getByText('Confidence distribution')).toBeVisible();
    await expect(page.getByText(/ghostprint-rules-0\.1/).first()).toBeVisible();

    // 7. Review generated findings and search/filter controls.
    const findingsList = page.getByTestId('ghostprint-findings');
    await expect(findingsList.getByRole('button')).toHaveCount(11, { timeout: 10_000 });
    await page.getByLabel('Search GHOSTPRINT findings').fill('contact');
    await expect(findingsList.getByRole('button')).toHaveCount(1, { timeout: 10_000 });
    await page.getByLabel('Search GHOSTPRINT findings').fill('');

    // 8. Open the public contact finding: inferred exposure, rule, masked evidence, recommendation.
    await findingsList.getByRole('button').filter({ hasText: 'Public organizational contact' }).first().click();
    const drawer = page.getByTestId('finding-drawer');
    await expect(drawer).toBeVisible({ timeout: 10_000 });
    await expect(drawer.getByText('GHOSTPRINT inferred this exposure').first()).toBeVisible();
    await expect(drawer.getByText('GP-001').first()).toBeVisible();
    await expect(drawer.getByText(/Public organizational contact exposure/).first()).toBeVisible();
    await expect(drawer.getByText(/ghostprint-rules-0\.1/).first()).toBeVisible();
    await expect(drawer.getByText('Observation status').first()).toBeVisible();
    await expect(drawer.getByText('Inferred exposure').first()).toBeVisible();
    await expect(drawer.getByText('s***@acme-fictional.example').first()).toBeVisible();
    await expect(drawer).not.toContainText('support@acme-fictional.example');
    await expect(drawer.getByText(/not proof of compromise/i).first()).toBeVisible();
    await expect(drawer.getByText('Recommended remediation').first()).toBeVisible();

    // 9. Affected organizational entity: the finding resolves the domain asset and keeps
    // the explicitly referenced VULNTRACE asset as a related affected entity (checked in the graph).
    await expect(drawer.getByText('Affected asset').first()).toBeVisible();
    await expect(drawer.getByText('acme-fictional.example').first()).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);

    // Desktop screenshot of the GHOSTPRINT workspace with findings and exposure details.
    await page.screenshot({ path: 'docs/screenshots/ghostprint-desktop.png', fullPage: true });

    // 10. Inspect the cross-engine relationship in the Intelligence Graph.
    await nav.getByRole('button', { name: 'Intelligence Graph' }).click();
    await expect(page.getByTestId('intelligence-graph-page')).toBeVisible({ timeout: 10_000 });
    const engineFilter = page.getByRole('group', { name: 'Filter graph by engine' });
    await engineFilter.getByRole('button', { name: 'GHOSTPRINT' }).click();
    await expect(page.getByRole('img', { name: /Relationship graph/ })).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/GHOSTPRINT entities/)).toBeVisible();
    const sharedSection = page.getByText(/Entities reported by more than one engine/);
    await expect(sharedSection).toBeVisible({ timeout: 10_000 });
    const sharedItem = page.getByRole('button').filter({ hasText: vulnAssetId }).first();
    await expect(sharedItem).toBeVisible({ timeout: 10_000 });
    await expect(sharedItem.getByText('VULNTRACE')).toBeVisible();
    await expect(sharedItem.getByText('GHOSTPRINT')).toBeVisible();
    await expect(page.getByText(/not proof of an attack path/i).first()).toBeVisible();
    await sharedItem.click();
    await expect(page.getByText(/Engine overlap|engines/i).first()).toBeVisible();

    // 11. Open the Exposure Center and filter GHOSTPRINT findings.
    await nav.getByRole('button', { name: 'Exposure Center' }).click();
    const priorityList = page.getByTestId('priority-list');
    await expect(priorityList).toBeVisible({ timeout: 10_000 });
    await page.getByLabel('Engine').selectOption('ghostprint');
    await expect(priorityList.getByText('GHOSTPRINT').first()).toBeVisible({ timeout: 10_000 });
    await expect(priorityList.getByText(/Public organizational contact/i).first()).toBeVisible({ timeout: 10_000 });
    await expect(priorityList.getByText(/inferred/i).first()).toBeVisible();
    await page.getByLabel('Engine').selectOption('');

    // 12. Generate the report and verify that evidence and uncertainty are preserved.
    await nav.getByRole('button', { name: 'Reports' }).click();
    await expect(page.getByTestId('report-page')).toBeVisible({ timeout: 10_000 });
    const gpSection = page.getByTestId('report-ghostprint');
    await expect(gpSection).toBeVisible({ timeout: 10_000 });
    await expect(gpSection.getByText(/Partial/, { exact: false }).first()).toBeVisible();
    await expect(gpSection.getByText(/GP-001/).first()).toBeVisible();
    await expect(gpSection.getByText(/not proof of compromise|does not prove compromise|never claims compromise/i).first()).toBeVisible();
    await expect(gpSection.getByText(/Masked|masked/).first()).toBeVisible();

    const [jsonDownload] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download JSON' }).click()]);
    const report = JSON.parse(await readFile(await jsonDownload.path(), 'utf8')) as {
      ghostprint: {
        coverage: { imports: number; complete: boolean; gaps: string[]; fileName: string; fileHash: string; mode?: string };
        counts: { observations: number; domains: number; findingsOpen: number; findingsBySeverity: Record<string, number> };
        rulesVersion: string;
        observations: Array<{ recordType: string; findingId: string | null; evidence: string; metadata: Record<string, unknown> }>;
        findings: Array<{ ruleCode: string; verification: string; limitations: string[]; recommendation: string; evidenceIds: string[] }>;
        disclaimer: string;
      };
      evidence: Array<{ engine: string | null; kind: string }>;
      limitations: string[];
    };
    expect(report.ghostprint.rulesVersion).toBe('ghostprint-rules-0.1');
    expect(report.ghostprint.counts.observations).toBe(12);
    expect(report.ghostprint.counts.domains).toBe(2);
    expect(report.ghostprint.counts.findingsOpen).toBe(11);
    expect(report.ghostprint.findings).toHaveLength(11);
    expect(report.ghostprint.coverage.complete).toBe(false);
    expect(report.ghostprint.coverage.mode).toBe('partial');
    expect(report.ghostprint.coverage.fileName).toBe('ghostprint-demo.json');
    expect(report.ghostprint.coverage.fileHash).toMatch(/^[a-f0-9]{64}$/);
    expect(report.ghostprint.coverage.gaps.some((gap) => /not collected/i.test(gap))).toBe(true);
    expect(report.ghostprint.disclaimer).toMatch(/does not perform network discovery/i);
    expect(report.ghostprint.disclaimer).toMatch(/never claims compromise/i);
    expect(report.ghostprint.findings.every((finding) => finding.verification === 'inferred')).toBe(true);
    expect(report.ghostprint.findings.every((finding) => finding.limitations.length > 0)).toBe(true);
    expect(report.ghostprint.findings.every((finding) => finding.recommendation.length > 0)).toBe(true);
    expect(report.ghostprint.findings.some((finding) => finding.ruleCode === 'GP-001')).toBe(true);
    expect(report.ghostprint.findings.some((finding) => finding.ruleCode === 'GP-005' && (finding.evidenceIds ?? []).length > 0)).toBe(true);
    const contact = report.ghostprint.observations.find((observation) => observation.recordType === 'public_contact');
    expect(contact?.metadata.value).toBe('s***@acme-fictional.example');
    expect(contact?.evidence).toContain('s***@acme-fictional.example');
    expect(JSON.stringify(report.ghostprint.observations)).not.toContain('support@acme-fictional.example');
    expect(contact?.findingId).toBeTruthy();
    const gapObservation = report.ghostprint.observations.find((observation) => observation.metadata.record === 'caa');
    expect(gapObservation?.findingId).toBeNull();
    expect(report.evidence.some((entry) => entry.engine === 'ghostprint')).toBe(true);
    expect(report.limitations.join(' ')).toMatch(/GHOSTPRINT/);

    const [mdDownload] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download Markdown' }).click()]);
    const markdown = await readFile(await mdDownload.path(), 'utf8');
    expect(markdown).toContain('## Digital exposure (GHOSTPRINT)');
    expect(markdown).toContain('GP-001');
    expect(markdown).toMatch(/not collected/i);
    expect(markdown).toMatch(/does not perform network discovery/i);
    expect(markdown).not.toContain('support@acme-fictional.example');

    await testInfo.attach('ghostprint-desktop', { path: 'docs/screenshots/ghostprint-desktop.png', contentType: 'image/png' });
  });

  test('re-import updates findings in place, accepts CSV and reports partial empty-safe states', async ({ page }) => {
    test.setTimeout(120_000);
    await registerWorkspace(page, '/#/ghostprint', 'P4 Reimport Workspace');

    // CSV: header only is rejected locally as an empty import (not proof of no exposure).
    await page.getByTestId('ghostprint-input').setInputFiles({
      name: 'empty.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from('record_type,id,domain,source,observed_at,description,evidence,collection_method\n'),
    });
    await expect(page.getByText('Validation error')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/not proof that no exposure exists/i).first()).toBeVisible();

    const csv = await readFile(path.join(process.cwd(), 'docs/examples/ghostprint-demo.csv'), 'utf8');
    await importDemo(page, csv, 'ghostprint-demo.csv');
    // CSV carries the not_collected CAA observation, so coverage stays partial and the gap is listed.
    const summary = page.getByTestId('ghostprint-import-summary');
    await expect(summary.getByText('Partial coverage').first()).toBeVisible({ timeout: 10_000 });
    await expect(summary.getByText(/Coverage gaps and unevaluated observations/)).toBeVisible();
    await expect(page.getByTestId('ghostprint-findings').getByRole('button')).toHaveCount(11, { timeout: 10_000 });
    await expect(page.getByTestId('ghostprint-history').locator('tbody tr')).toHaveCount(1);

    // Repeated import: same observations update findings in place; no duplicates.
    await page.getByTestId('ghostprint-input').setInputFiles({
      name: 'ghostprint-demo.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from(csv),
    });
    await expect(page.getByTestId('ghostprint-preview')).toBeVisible({ timeout: 10_000 });
    await page.getByTestId('ghostprint-confirm-import').click();
    await expect(page.getByTestId('ghostprint-history').locator('tbody tr')).toHaveCount(2, { timeout: 20_000 });
    await expect(summary.locator('[data-scan-status="partial"]')).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId('ghostprint-findings').getByRole('button')).toHaveCount(11, { timeout: 10_000 });
    const findings = await page.evaluate(async () => {
      const response = await fetch('/api/v1/findings?engine=ghostprint&limit=500');
      return ((await response.json()) as { items: Array<{ details: { observationCount?: number } }> }).items;
    });
    expect(findings).toHaveLength(11);
    expect(findings.some((finding) => (finding.details.observationCount ?? 1) >= 2)).toBe(true);
  });

  test('partial DNS import does not resolve out-of-scope findings and reports disclose the assessed scope', async ({ page }) => {
    test.setTimeout(180_000);
    await registerWorkspace(page, '/#/ghostprint', 'P4 Partial Coverage Workspace');
    const demoText = await readFile(DEMO_JSON, 'utf8');
    const demo = JSON.parse(demoText) as {
      observations: Array<Record<string, unknown>>;
      reference_date?: string;
    };
    await importDemo(page, demoText, 'ghostprint-demo.json');
    await expect(page.getByTestId('ghostprint-findings').getByRole('button')).toHaveCount(11, { timeout: 10_000 });

    const spf = demo.observations.find((obs) => (obs.metadata as { record?: string }).record === 'spf');
    expect(spf).toBeTruthy();
    const partialDoc = {
      schema_version: 'ghostprint-observations-0.1',
      reference_date: demo.reference_date,
      coverage: { complete: false, mode: 'partial', categories: ['domain_email'], domains: ['acme-fictional.example'] },
      observations: [spf],
    };
    await page.getByTestId('ghostprint-input').setInputFiles({
      name: 'partial-dns.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(partialDoc)),
    });
    await expect(page.getByTestId('ghostprint-preview')).toBeVisible({ timeout: 10_000 });
    await page.getByTestId('ghostprint-confirm-import').click();
    const summary = page.getByTestId('ghostprint-import-summary');
    await expect(summary.locator('[data-scan-status="partial"]')).toBeVisible({ timeout: 20_000 });
    await expect(summary.getByText(/Coverage mode:/)).toBeVisible({ timeout: 10_000 });
    await expect(summary.getByText(/assessed categories: domain_email/)).toBeVisible();
    await expect(summary.getByText(/assessed domains: acme-fictional\.example/)).toBeVisible();
    await expect(summary.getByText(/9 finding\(s\) outside the assessed coverage were preserved as unassessed/)).toBeVisible();

    // Open findings drop only the covered DMARC finding; other categories and domains stay.
    await expect(page.getByTestId('ghostprint-findings').getByRole('button')).toHaveCount(10, { timeout: 10_000 });
    const state = await page.evaluate(async () => {
      const findingsRes = await fetch('/api/v1/findings?engine=ghostprint&limit=500');
      const observationsRes = await fetch('/api/v1/ghostprint/observations?limit=500');
      return {
        findings: ((await findingsRes.json()) as { items: Array<{ id: string; title: string; status: string; details: Record<string, unknown> }> }).items,
        observations: (await observationsRes.json()) as { total: number; items: Array<{ recordType: string; domain: string }> },
      };
    });
    expect(state.findings).toHaveLength(11);
    const dmarc = state.findings.find((finding) => finding.title.includes('DMARC'))!;
    expect(dmarc.status).toBe('resolved');
    expect(dmarc.details.autoResolved).toBe(true);
    expect(String(dmarc.details.staleReason)).toMatch(/assessing categories \[domain_email\]/);
    expect(state.findings.find((finding) => finding.title.includes('DKIM'))!.status).toBe('open');
    expect(state.findings.find((finding) => finding.title.includes('Public organizational contact'))!.status).toBe('open');
    expect(state.observations.total).toBe(11);
    expect(state.observations.items.some((obs) => obs.recordType === 'dns_observation' && obs.domain === 'acme-portal.example')).toBe(true);

    // Report page and JSON export disclose the partial scope and preserved findings.
    const nav = page.getByRole('navigation', { name: 'Primary' });
    await nav.getByRole('button', { name: 'Reports' }).click();
    const gpSection = page.getByTestId('report-ghostprint');
    await expect(gpSection).toBeVisible({ timeout: 10_000 });
    await expect(gpSection.getByText(/Coverage mode:/)).toBeVisible();
    await expect(gpSection.getByText(/partial snapshot/)).toBeVisible();
    await expect(gpSection.getByText(/Unassessed findings kept from earlier imports.*: 9/)).toBeVisible();
    await expect(gpSection.getByText(/auto-resolved historical record/).first()).toBeVisible();

    const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download JSON' }).click()]);
    const report = JSON.parse(await readFile(await download.path(), 'utf8')) as {
      ghostprint: {
        coverage: { mode: string; categories: string[]; domains: string[]; fullOrganization: boolean; preservedOutOfScope: number };
        counts: { observations: number; unassessedFindings: number; autoResolvedFindings: number };
        findings: Array<{ title: string; status: string; autoResolved?: boolean; staleReason?: string }>;
      };
    };
    expect(report.ghostprint.coverage).toMatchObject({
      mode: 'partial',
      categories: ['domain_email'],
      domains: ['acme-fictional.example'],
      fullOrganization: false,
      preservedOutOfScope: 9,
    });
    expect(report.ghostprint.counts).toMatchObject({ observations: 11, unassessedFindings: 9, autoResolvedFindings: 1 });
    const reportDmarc = report.ghostprint.findings.find((finding) => finding.title.includes('DMARC'))!;
    expect(reportDmarc.status).toBe('resolved');
    expect(reportDmarc.autoResolved).toBe(true);
    expect(String(reportDmarc.staleReason)).toMatch(/latest GHOSTPRINT import/);
  });

  test('a rejected import preserves existing observations, findings and the last successful summary', async ({ page }) => {
    test.setTimeout(120_000);
    await registerWorkspace(page, '/#/ghostprint', 'P4 Rejected Import Workspace');
    const demoText = await readFile(DEMO_JSON, 'utf8');
    const demo = JSON.parse(demoText) as { observations: Array<Record<string, unknown>> };
    await importDemo(page, demoText, 'ghostprint-demo.json');
    await expect(page.getByTestId('ghostprint-findings').getByRole('button')).toHaveCount(11, { timeout: 10_000 });

    // Schema-valid locally, rejected server-side because source_url is http (https only).
    const spf = demo.observations.find((obs) => (obs.metadata as { record?: string }).record === 'spf')!;
    const invalid = {
      schema_version: 'ghostprint-observations-0.1',
      reference_date: '2026-12-20',
      observations: [{ ...spf, source_url: 'http://acme-fictional.example/spf' }],
    };
    await page.getByTestId('ghostprint-input').setInputFiles({
      name: 'rejected-http.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(invalid)),
    });
    await expect(page.getByTestId('ghostprint-preview')).toBeVisible({ timeout: 10_000 });
    await page.getByTestId('ghostprint-confirm-import').click();
    await expect(page.getByText('Import rejected')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/source_url must be an https URL/)).toBeVisible();

    // Previous snapshot is untouched and still shown as the latest import.
    await expect(page.getByTestId('ghostprint-import-summary')).toContainText('ghostprint-demo.json');
    await expect(page.getByTestId('ghostprint-history').locator('tbody tr')).toHaveCount(1);
    await expect(page.getByTestId('ghostprint-findings').getByRole('button')).toHaveCount(11);
    const counts = await page.evaluate(async () => {
      const findingsRes = await fetch('/api/v1/findings?engine=ghostprint&limit=500');
      const observationsRes = await fetch('/api/v1/ghostprint/observations?limit=500');
      return {
        findings: ((await findingsRes.json()) as { items: unknown[] }).items.length,
        observations: ((await observationsRes.json()) as { total: number }).total,
      };
    });
    expect(counts).toEqual({ findings: 11, observations: 12 });
  });

  test('mobile layout (390×844) stays usable across GHOSTPRINT, graph, reports and Exposure Center', async ({ page }) => {
    test.setTimeout(120_000);
    await page.setViewportSize({ width: 390, height: 844 });
    await registerWorkspace(page, '/#/ghostprint', 'P4 Mobile Workspace');
    await expect(page.getByTestId('ghostprint-page')).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);

    const demo = await readFile(DEMO_JSON, 'utf8');
    await page.getByTestId('ghostprint-input').setInputFiles({
      name: 'ghostprint-demo.json',
      mimeType: 'application/json',
      buffer: Buffer.from(demo),
    });
    await expect(page.getByTestId('ghostprint-preview')).toBeVisible({ timeout: 10_000 });
    await page.getByTestId('ghostprint-confirm-import').click();
    await expect(page.getByTestId('ghostprint-import-summary').locator('[data-scan-status="partial"]')).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId('ghostprint-findings').getByRole('button')).toHaveCount(11, { timeout: 10_000 });
    await expectNoHorizontalOverflow(page);

    await page.getByTestId('ghostprint-findings').getByRole('button').first().click();
    await expect(page.getByTestId('finding-drawer')).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('finding-drawer')).toHaveCount(0);
    await expect(page.getByTestId('ghostprint-observation-list').getByRole('listitem').first()).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);

    await page.screenshot({ path: 'docs/screenshots/ghostprint-mobile.png', fullPage: true });

    const mobileNav = page.getByRole('navigation', { name: 'Primary mobile' });
    await mobileNav.getByRole('button', { name: 'GHOSTPRINT' }).click();
    await expect(page.getByTestId('ghostprint-page')).toBeVisible({ timeout: 10_000 });
    await mobileNav.getByRole('button', { name: 'Intelligence Graph' }).click();
    await expect(page.getByTestId('intelligence-graph-page')).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);
    await mobileNav.getByRole('button', { name: 'Reports' }).click();
    await expect(page.getByTestId('report-ghostprint')).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);
    await mobileNav.getByRole('button', { name: 'Exposure Center' }).click();
    await expect(page.getByTestId('priority-list')).toBeVisible({ timeout: 10_000 });
    await page.getByLabel('Engine').selectOption('ghostprint');
    await expect(page.getByTestId('priority-list').getByText('GHOSTPRINT').first()).toBeVisible({ timeout: 10_000 });
    await expectNoHorizontalOverflow(page);
    await mobileNav.getByRole('button', { name: 'Command Center' }).click();
    await expect(page.getByTestId('cc-metrics')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('GHOSTPRINT observations').first()).toBeVisible();
    await expectNoHorizontalOverflow(page);
  });
});
