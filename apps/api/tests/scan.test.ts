import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createMockOsv, LOCKFILE_V1, LOCKFILE_V3_VULNERABLE, PACKAGE_JSON_PINNED } from './fixtures.js';
import { createTestContext, registerTestAccount, waitForScan } from './helpers.js';
import type { TestContext, TestAccount } from './helpers.js';

async function uploadManifest(agent: TestAccount['agent'], filename: string, manifest: unknown) {
  return agent.post('/api/v1/scans').send({ filename, content: JSON.stringify(manifest) });
}

async function runScan(ctx: TestContext, account: TestAccount, filename: string, manifest: unknown) {
  const res = await uploadManifest(account.agent, filename, manifest);
  expect(res.status).toBe(202);
  const scanId = res.body.scan.id as string;
  const status = await waitForScan(ctx.db, scanId);
  return { scanId, status };
}

describe('VULNTRACE vertical slice', () => {
  let ctx: TestContext;
  let account: TestAccount;

  beforeEach(async () => {
    const mock = createMockOsv();
    ctx = createTestContext({}, { vulntrace: { fetchImpl: mock.fetchImpl, retryDelayMs: 0 } });
    account = await registerTestAccount(ctx.app, 'Analyst', 'Vuln Org');
  });

  afterEach(() => {
    ctx.close();
  });

  it('runs a full scan: findings, evidence, dependency relationships, chains and risk assessments', async () => {
    const { scanId, status } = await runScan(ctx, account, 'package-lock.json', LOCKFILE_V3_VULNERABLE);
    expect(status).toBe('completed');

    const scanRes = await account.agent.get(`/api/v1/scans/${scanId}`);
    expect(scanRes.status).toBe(200);
    const scan = scanRes.body.scan;
    expect(scan.status).toBe('completed');
    expect(scan.packageCount).toBe(5);
    expect(scan.findingsProduced).toBe(4);
    expect(scan.sourceFile).toBe('package-lock.json');
    expect(scan.sourceHash).toMatch(/^[0-9a-f]{64}$/);
    expect(scan.stats.packagesTotal).toBe(5);
    expect(scan.stats.directPackages).toBe(2);
    expect(scan.stats.transitivePackages).toBe(3);
    // express@4.18.2 has no advisory in the fixture; the other four packages do.
    expect(scan.stats.packagesClean).toBe(1);
    expect(scan.stats.packagesVulnerable).toBe(4);
    expect(scan.stats.packagesQueryFailed).toBe(0);
    expect(scan.stats.osvFailedBatches).toBe(0);
    expect(scan.stats.chainsBuilt).toBe(4);
    expect(scan.stats.riskFindingAssessments).toBe(4);
    expect(scan.summary.coverage.complete).toBe(true);
    expect(scan.summary.assetId).toMatch(/^ast_/);
    expect(scan.durationMs).toBeGreaterThanOrEqual(0);

    // Scan list is organization scoped.
    const listRes = await account.agent.get('/api/v1/scans?engine=vulntrace');
    expect(listRes.body.items.map((s: { id: string }) => s.id)).toEqual([scanId]);

    // Dependency inventory with direct/transitive classification.
    const packagesRes = await account.agent.get(`/api/v1/scans/${scanId}/packages`);
    expect(packagesRes.status).toBe(200);
    const packages = packagesRes.body.items as Array<{ name: string; version: string; direct: boolean; depth: number; dependencyPath: string[]; findingCount: number; highestSeverity: string | null }>;
    const byKey = new Map(packages.map((p) => [`${p.name}@${p.version}`, p]));
    expect(packages).toHaveLength(5);
    expect(byKey.get('lodash@4.17.20')?.direct).toBe(true);
    expect(byKey.get('lodash@4.17.20')?.findingCount).toBe(1);
    expect(byKey.get('lodash@4.17.20')?.highestSeverity).toBe('high');
    expect(byKey.get('express@4.18.2')?.direct).toBe(true);
    expect(byKey.get('minimist@0.2.1')?.direct).toBe(false);
    expect(byKey.get('minimist@0.2.1')?.dependencyPath).toEqual(['acme-storefront', 'express', 'minimist'].slice(1));
    expect(byKey.get('minimist@0.2.1')?.findingCount).toBe(1);
    expect(byKey.get('debug@2.6.9')?.dependencyPath).toEqual(['express', 'debug']);
    expect(byKey.get('ms@2.0.0')?.dependencyPath).toEqual(['express', 'debug', 'ms']);

    // Findings are verified, carry both package and asset entities and are backed by evidence.
    const findingsRes = await account.agent.get('/api/v1/findings');
    expect(findingsRes.status).toBe(200);
    const findings = findingsRes.body.items as Array<Record<string, unknown>>;
    expect(findings).toHaveLength(4);
    expect(findings.every((f) => f.verification === 'verified')).toBe(true);
    expect(findings.every((f) => f.source && (f.source as { engine: string }).engine === 'vulntrace')).toBe(true);
    const lodashFinding = findings.find((f) => (f.details as { osvId: string }).osvId === 'GHSA-35jh-r3h4-6jhm') as Record<string, unknown>;
    expect(lodashFinding).toBeTruthy();
    expect(lodashFinding.severity).toBe('high');
    expect(lodashFinding.confidence).toBe(0.95);
    expect(lodashFinding.correlationKey).toBe('cve-2021-23337@pkg:npm/lodash@4.17.20');
    expect((lodashFinding.details as { fixedVersion: string }).fixedVersion).toBe('4.17.21');
    expect((lodashFinding.details as { severitySource: string }).severitySource).toBe('cvss_v3');
    expect(lodashFinding.assessment).toBeTruthy();
    expect((lodashFinding.assessment as { algorithmVersion: string }).algorithmVersion).toBe('surface-risk-0.2');

    // Debug has no severity in the OSV record: confidence is lower and the assumption is explicit.
    const debugFinding = findings.find((f) => (f.details as { osvId: string }).osvId === 'GHSA-9vvw-cc9w-f27h') as Record<string, unknown>;
    expect((debugFinding.details as { severityAssumed: boolean }).severityAssumed).toBe(true);
    expect(debugFinding.confidence).toBe(0.8);

    // Finding detail: evidence, vulnerability record, relationships, chains and assessment.
    const detailRes = await account.agent.get(`/api/v1/findings/${lodashFinding.id as string}`);
    expect(detailRes.status).toBe(200);
    const detail = detailRes.body;
    expect(detail.evidence).toHaveLength(2);
    const osvEvidence = detail.evidence.find((e: { kind: string }) => e.kind === 'osv_record');
    expect(osvEvidence.provenance.source).toBe('osv.dev');
    expect(osvEvidence.provenance.sourceRecordId).toBe('GHSA-35jh-r3h4-6jhm');
    expect(osvEvidence.provenance.sourceUrl).toBe('https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm');
    expect(osvEvidence.contentHash).toMatch(/^[0-9a-f]{64}$/);
    expect(detail.evidence.some((e: { kind: string }) => e.kind === 'file')).toBe(true);
    expect(detail.vulnerability.primaryId).toBe('GHSA-35jh-r3h4-6jhm');
    expect(detail.vulnerability.externalIds.cve).toEqual(['CVE-2021-23337']);
    expect(detail.vulnerability.fixedVersion).toBe('4.17.21');
    expect(detail.asset.name).toBe('acme-storefront');
    expect(detail.asset.criticality).toBe('medium');
    expect(detail.assessment.score).toBeGreaterThan(0);
    expect(detail.assessment.factors.length).toBeGreaterThan(3);
    expect(detail.relationships.some((r: { type: string }) => r.type === 'affects')).toBe(true);
    expect(detail.relationships.some((r: { type: string }) => r.type === 'depends_on')).toBe(true);
    expect(detail.chains.length).toBeGreaterThanOrEqual(1);
    const chain = detail.chains[0];
    expect(chain.nodes[0].id).toBe(detail.asset.id);
    expect(chain.nodes[chain.nodes.length - 1].id).toBe('pkg:npm/lodash@4.17.20');
    expect(chain.verification).toBe('verified');

    // Evidence endpoint.
    const evRes = await account.agent.get(`/api/v1/evidence/${osvEvidence.id}`);
    expect(evRes.status).toBe(200);
    expect(evRes.body.provenance.sourceRecordId).toBe('GHSA-35jh-r3h4-6jhm');

    // Graph: nodes for assets, packages and vulnerabilities with relationships.
    const graphRes = await account.agent.get('/api/v1/graph');
    expect(graphRes.status).toBe(200);
    expect(graphRes.body.nodes.some((n: { kind: string }) => n.kind === 'software_package')).toBe(true);
    expect(graphRes.body.nodes.some((n: { kind: string }) => n.kind === 'vulnerability')).toBe(true);
    expect(graphRes.body.edges.some((e: { type: string }) => e.type === 'affects')).toBe(true);

    // Risk assessments are persisted for findings, chains and the asset.
    const assessmentCount = (ctx.db.prepare('SELECT COUNT(*) AS c FROM risk_assessments WHERE organization_id = ?').get(account.organizationId) as { c: number }).c;
    expect(assessmentCount).toBeGreaterThanOrEqual(4 + 1 + 4);
    const riskRes = await account.agent.get(`/api/v1/risk-assessments/${detail.assessment.id as string}`);
    expect(riskRes.status).toBe(200);
    expect(riskRes.body.sourceFindingIds).toEqual([lodashFinding.id]);
    expect(riskRes.body.explanation).toContain('Confidence');
    const subjects = ctx.db.prepare('SELECT DISTINCT subject_type FROM risk_assessments WHERE organization_id = ?').all(account.organizationId) as Array<{ subject_type: string }>;
    expect(subjects.map((s) => s.subject_type).sort()).toEqual(['asset', 'exposure_chain', 'finding']);
  });

  it('ranks priorities deterministically and serves what-if remediation without persisting changes', async () => {
    const { scanId } = await runScan(ctx, account, 'package-lock.json', LOCKFILE_V3_VULNERABLE);

    const first = await account.agent.get('/api/v1/priorities');
    const second = await account.agent.get('/api/v1/priorities');
    expect(first.status).toBe(200);
    expect(first.body.algorithmVersion).toBe('surface-risk-0.2');
    expect(first.body.items.length).toBeGreaterThanOrEqual(5);
    // Deterministic ordering across identical requests.
    expect(first.body.items.map((i: { subjectId: string; assessment: { score: number } }) => `${i.subjectId}:${i.assessment.score}`)).toEqual(
      second.body.items.map((i: { subjectId: string; assessment: { score: number } }) => `${i.subjectId}:${i.assessment.score}`),
    );
    const findingItems = (first.body.items as Array<{ subjectType: string; subjectId: string; rank: number; assessment: { score: number; severity: string; confidence: number }; correlatedWith: string | null }>);
    // Scores are sorted descending; ranks are 1..n.
    const scores = findingItems.map((i) => i.assessment.score);
    expect([...scores].sort((a, b) => b - a)).toEqual(scores);
    expect(findingItems.map((i) => i.rank)).toEqual(findingItems.map((_, idx) => idx + 1));

    // Filters and search.
    const search = await account.agent.get('/api/v1/priorities?q=lodash');
    const searchFindings = search.body.items.filter((i: { subjectType: string }) => i.subjectType === 'finding');
    expect(searchFindings.length).toBe(1);
    expect(searchFindings[0].finding.title).toContain('lodash@4.17.20');
    // The dependency chain to the same vulnerable package also matches the search.
    expect(search.body.items.length).toBeGreaterThanOrEqual(1);
    const highFilter = await account.agent.get('/api/v1/priorities?severity=critical');
    expect(highFilter.body.items.every((i: { assessment: { severity: string } }) => i.assessment.severity === 'critical')).toBe(true);

    // Snapshot persistence state before the simulation.
    const snapshot = () => ({
      assessments: (ctx.db.prepare('SELECT COUNT(*) AS c, SUM(score) AS s FROM risk_assessments WHERE organization_id = ?').get(account.organizationId) as { c: number; s: number }),
      findingStatuses: (ctx.db.prepare('SELECT id, status, risk_score, updated_at FROM findings WHERE organization_id = ? ORDER BY id').all(account.organizationId)),
      chainCount: (ctx.db.prepare('SELECT COUNT(*) AS c FROM exposure_chains WHERE organization_id = ?').get(account.organizationId) as { c: number }).c,
    });
    const beforeSnapshot = snapshot();

    // What-if: simulate fixing lodash@4.17.20 (the package, not a single finding).
    const lodashFinding = (findingsOf(first.body.items)).find((f) => f.title.includes('lodash@4.17.20'));
    expect(lodashFinding).toBeTruthy();
    const whatIf = await account.agent.post('/api/v1/prioritization/what-if').send({ packageIds: ['pkg:npm/lodash@4.17.20'] });
    expect(whatIf.status).toBe(200);
    const result = whatIf.body;
    expect(result.simulatedOnly).toBe(true);
    expect(result.targets.findingIds).toEqual([lodashFinding?.subjectId]);
    expect(result.targets.packageIds).toEqual(['pkg:npm/lodash@4.17.20']);
    expect(result.removedFindings).toHaveLength(1);
    expect(result.resolvedChains).toHaveLength(1);
    expect(result.resolvedChains[0].chainId).toMatch(/^chn_/);
    expect(result.before.items.length).toBeGreaterThan(result.after.items.length);
    expect(result.assetImpact.length).toBeGreaterThanOrEqual(1);
    expect(result.assetImpact[0].afterScore).toBeLessThan(result.assetImpact[0].beforeScore);
    expect(result.totalScoreDelta).toBeLessThan(0);
    expect(result.remainingExposure.openFindings).toBe(result.after.items.filter((i: { subjectType: string }) => i.subjectType === 'finding').length);
    expect(result.notes.some((n: string) => n.includes('Simulation only'))).toBe(true);

    // What-if by finding id, and factor change explanations for remaining items whose score moved.
    const whatIfByFinding = await account.agent
      .post('/api/v1/prioritization/what-if')
      .send({ findingIds: [lodashFinding?.subjectId] });
    expect(whatIfByFinding.status).toBe(200);
    expect(whatIfByFinding.body.targets.packageIds).toEqual([]);

    // No persistence: assessments, finding rows and chains are unchanged.
    const afterSnapshot = snapshot();
    expect(afterSnapshot.assessments).toEqual(beforeSnapshot.assessments);
    expect(afterSnapshot.findingStatuses).toEqual(beforeSnapshot.findingStatuses);
    expect(afterSnapshot.chainCount).toBe(beforeSnapshot.chainCount);

    // What-if validation: unknown findings, unknown packages, empty request.
    expect((await account.agent.post('/api/v1/prioritization/what-if').send({})).status).toBe(400);
    expect((await account.agent.post('/api/v1/prioritization/what-if').send({ findingIds: ['fnd_unknown'] })).status).toBe(400);
    expect((await account.agent.post('/api/v1/prioritization/what-if').send({ packageIds: ['pkg:npm/not-installed@1.0.0'] })).status).toBe(400);

    // Triage to resolved removes the finding from priority and recalculates the asset.
    const assetBefore = (ctx.db.prepare("SELECT score FROM risk_assessments WHERE organization_id = ? AND subject_type = 'asset' ORDER BY rowid DESC LIMIT 1").get(account.organizationId) as { score: number }).score;
    const triage = await account.agent.patch(`/api/v1/findings/${lodashFinding?.subjectId}/triage`).send({ status: 'resolved' });
    expect(triage.status).toBe(200);
    expect(triage.body.finding.status).toBe('resolved');
    expect(triage.body.assessment).toBeNull();
    const prioritiesAfter = await account.agent.get('/api/v1/priorities');
    expect(prioritiesAfter.body.items.some((i: { subjectId: string }) => i.subjectId === lodashFinding?.subjectId)).toBe(false);
    const assetAfter = (ctx.db.prepare("SELECT score FROM risk_assessments WHERE organization_id = ? AND subject_type = 'asset' ORDER BY rowid DESC LIMIT 1").get(account.organizationId) as { score: number }).score;
    expect(assetAfter).toBeLessThan(assetBefore);

    // The chain whose only finding was resolved leaves open priority and is stored as resolved.
    const resolvedChainRow = ctx.db
      .prepare(
        'SELECT c.id AS id, c.status AS status FROM exposure_chains c JOIN chain_findings cf ON cf.chain_id = c.id WHERE c.organization_id = ? AND cf.finding_id = ?',
      )
      .get(account.organizationId, String(lodashFinding?.subjectId)) as { id: string; status: string } | undefined;
    expect(resolvedChainRow?.id).toMatch(/^chn_/);
    expect(resolvedChainRow?.status).toBe('resolved');
    expect(prioritiesAfter.body.items.some((i: { subjectId: string }) => i.subjectId === resolvedChainRow?.id)).toBe(false);
    const closedDetail = (await account.agent.get(`/api/v1/findings/${lodashFinding?.subjectId}`)).body;
    expect(closedDetail.chains.find((c: { id: string }) => c.id === resolvedChainRow?.id)?.assessment).toBeNull();

    // The report keeps closed findings and chains as history, without a current assessment.
    const reportAfter = JSON.parse((await account.agent.get('/api/v1/reports/exposure?format=json')).text) as {
      findings: Array<{ finding: { id: string; status: string }; assessment: unknown }>;
      chains: Array<{ chain: { id: string }; assessment: unknown }>;
    };
    expect(reportAfter.findings.find((e) => e.finding.id === lodashFinding?.subjectId)).toMatchObject({
      finding: { status: 'resolved' },
      assessment: null,
    });
    expect(reportAfter.chains.find((e) => e.chain.id === resolvedChainRow?.id)?.assessment).toBeNull();
    const overviewAfter = (await account.agent.get('/api/v1/overview')).body;
    expect(overviewAfter.metrics.chains).toBe(3);

    // Reopening the finding reopens its chain and restores the open risk priority.
    const reopen = await account.agent.patch(`/api/v1/findings/${lodashFinding?.subjectId}/triage`).send({ status: 'open' });
    expect(reopen.status).toBe(200);
    expect(reopen.body.finding.status).toBe('open');
    expect(reopen.body.assessment).not.toBeNull();
    const prioritiesReopened = await account.agent.get('/api/v1/priorities');
    expect(prioritiesReopened.body.items.some((i: { subjectId: string }) => i.subjectId === lodashFinding?.subjectId)).toBe(true);
    expect(prioritiesReopened.body.items.some((i: { subjectId: string }) => i.subjectId === resolvedChainRow?.id)).toBe(true);
    const reopenedChain = ctx.db.prepare('SELECT status FROM exposure_chains WHERE organization_id = ? AND id = ?').get(account.organizationId, String(resolvedChainRow?.id)) as { status: string };
    expect(reopenedChain.status).toBe('open');

    // Validation on triage.
    expect((await account.agent.patch(`/api/v1/findings/${lodashFinding?.subjectId}/triage`).send({ status: 'nonsense' })).status).toBe(400);
    expect((await account.agent.patch('/api/v1/findings/fnd_missing/triage').send({ status: 'open' })).status).toBe(404);

    // Chain finding link table is populated (structured relationship, not JSON LIKE).
    const links = ctx.db.prepare('SELECT COUNT(*) AS c FROM chain_findings JOIN findings f ON f.id = chain_findings.finding_id WHERE chain_findings.organization_id = ? AND f.status = ?').get(account.organizationId, 'open') as { c: number };
    expect(links.c).toBeGreaterThan(0);
    expect(scanId).toMatch(/^scn_/);
  });

  it('deduplicates findings on a rescan and keeps assessment history', async () => {
    const first = await runScan(ctx, account, 'package-lock.json', LOCKFILE_V3_VULNERABLE);
    expect(first.status).toBe('completed');
    const findingsAfterFirst = (ctx.db.prepare('SELECT COUNT(*) AS c FROM findings WHERE organization_id = ?').get(account.organizationId) as { c: number }).c;
    expect(findingsAfterFirst).toBe(4);

    const second = await runScan(ctx, account, 'package-lock.json', LOCKFILE_V3_VULNERABLE);
    expect(second.status).toBe('completed');
    expect(second.scanId).not.toBe(first.scanId);
    const findingsAfterSecond = (ctx.db.prepare('SELECT COUNT(*) AS c FROM findings WHERE organization_id = ?').get(account.organizationId) as { c: number }).c;
    expect(findingsAfterSecond).toBe(4);
    const scan = (await account.agent.get(`/api/v1/scans/${second.scanId}`)).body.scan;
    expect(scan.stats.findingsAccepted).toBe(0);
    expect(scan.stats.findingsDuplicateMerged).toBe(4);
    expect(scan.findingsProduced).toBe(4);
    // History: a second assessment row per subject exists with previousScore set.
    const history = ctx.db.prepare("SELECT COUNT(*) AS c FROM risk_assessments WHERE organization_id = ? AND subject_type = 'finding' AND previous_score IS NOT NULL").get(account.organizationId) as { c: number };
    expect(history.c).toBe(4);
  });

  it('handles OSV outages as partial failure, never as clean results', async () => {
    let queryCalls = 0;
    const mock = createMockOsv({
      onQueryBatch: () => {
        queryCalls += 1;
        // First batch fails, second succeeds (batchSize is forced to 1 below via env? use 2 packages: one batch only)
        return new Response('down', { status: 503 });
      },
    });
    const failCtx = createTestContext({}, { vulntrace: { fetchImpl: mock.fetchImpl, retries: 0, retryDelayMs: 0 } });
    try {
      const acc = await registerTestAccount(failCtx.app, 'Outage', 'Outage Org');
      const res = await uploadManifest(acc.agent, 'package-lock.json', LOCKFILE_V3_VULNERABLE);
      expect(res.status).toBe(202);
      const scanId = res.body.scan.id as string;
      const status = await waitForScan(failCtx.db, scanId);
      expect(status).toBe('failed');
      const scan = (await acc.agent.get(`/api/v1/scans/${scanId}`)).body.scan;
      expect(scan.error).toContain('HTTP 503');
      expect(scan.stats.packagesQueryFailed).toBe(5);
      expect(scan.stats.packagesClean).toBe(0);
      expect(scan.stats.osvFailedBatches).toBe(1);
      expect(queryCalls).toBe(1);
      const findings = await acc.agent.get('/api/v1/findings');
      expect(findings.body.items).toHaveLength(0);
    } finally {
      failCtx.close();
    }
  });

  it('supports package.json pinned versions with honest incomplete coverage and v1 lockfiles', async () => {
    const pkgResult = await runScan(ctx, account, 'package.json', PACKAGE_JSON_PINNED);
    expect(pkgResult.status).toBe('completed');
    const pkgScan = (await account.agent.get(`/api/v1/scans/${pkgResult.scanId}`)).body.scan;
    expect(pkgScan.summary.format).toBe('package-json');
    expect(pkgScan.summary.coverage.complete).toBe(false);
    expect(pkgScan.summary.coverage.transitiveUnknown).toBe(true);
    expect(pkgScan.summary.warnings.join(' ')).toContain('transitive');

    // v1 lockfile with the same vulnerable packages gets the same deduped findings.
    const v1Result = await runScan(ctx, account, 'package-lock.json', LOCKFILE_V1);
    expect(['completed', 'partial']).toContain(v1Result.status);
    const v1Scan = (await account.agent.get(`/api/v1/scans/${v1Result.scanId}`)).body.scan;
    expect(v1Scan.summary.format).toBe('package-lock-v1');
    const findings = (await account.agent.get('/api/v1/findings')).body.items as Array<{ details: { osvId: string; package: { name: string } } }>;
    // lodash finding from package.json (4.17.20) and the v1 lockfile has the same dedup key.
    expect(findings.filter((f) => f.details.osvId === 'GHSA-35jh-r3h4-6jhm' && f.details.package.name === 'lodash')).toHaveLength(1);
  });

  it('returns a genuine empty scan for a lockfile with no vulnerable packages', async () => {
    const clean = {
      name: 'clean-app',
      lockfileVersion: 3,
      packages: {
        '': { name: 'clean-app', version: '1.0.0', dependencies: { 'left-pad': '1.3.0' } },
        'node_modules/left-pad': { version: '1.3.0' },
      },
    };
    const { scanId, status } = await runScan(ctx, account, 'package-lock.json', clean);
    expect(status).toBe('completed');
    const scan = (await account.agent.get(`/api/v1/scans/${scanId}`)).body.scan;
    expect(scan.findingsProduced).toBe(0);
    expect(scan.stats.packagesClean).toBe(1);
    expect(scan.stats.packagesVulnerable).toBe(0);
    expect((await account.agent.get('/api/v1/findings')).body.items).toHaveLength(0);

    const overview = (await account.agent.get('/api/v1/overview')).body;
    expect(overview.metrics.findingsOpen).toBe(0);
    expect(overview.metrics.packagesAnalyzed).toBe(1);
  });

  it('exports exposure reports in JSON and Markdown', async () => {
    await runScan(ctx, account, 'package-lock.json', LOCKFILE_V3_VULNERABLE);
    const jsonRes = await account.agent.get('/api/v1/reports/exposure?format=json');
    expect(jsonRes.status).toBe(200);
    expect(jsonRes.headers['content-disposition']).toContain('surface-exposure-report.json');
    const doc = JSON.parse(jsonRes.text) as { summary: { findingCount: number }; findings: unknown[]; algorithmVersion: string };
    expect(doc.summary.findingCount).toBe(4);
    expect(doc.findings).toHaveLength(4);
    expect(doc.algorithmVersion).toBe('surface-risk-0.2');

    const mdRes = await account.agent.get('/api/v1/reports/exposure?format=markdown');
    expect(mdRes.status).toBe(200);
    expect(mdRes.headers['content-type']).toContain('text/markdown');
    expect(mdRes.text).toContain('# SURFACE Exposure Report');
    expect(mdRes.text).toContain('Command Injection in lodash');
    expect(mdRes.text).toContain('lodash@4.17.20');
    expect(mdRes.text).toContain('Confidence');

    expect((await account.agent.get('/api/v1/reports/exposure?format=pdf')).status).toBe(400);
  });

  it('serves real overview metrics backed by persisted data', async () => {
    const emptyOverview = (await account.agent.get('/api/v1/overview')).body;
    expect(emptyOverview.latestScan).toBeNull();
    expect(emptyOverview.metrics.findingsOpen).toBe(0);
    expect(emptyOverview.metrics.assets).toBe(0);

    const { scanId } = await runScan(ctx, account, 'package-lock.json', LOCKFILE_V3_VULNERABLE);
    const overview = (await account.agent.get('/api/v1/overview')).body;
    expect(overview.latestScan.id).toBe(scanId);
    expect(overview.metrics.scans).toBe(1);
    expect(overview.metrics.assets).toBe(1);
    expect(overview.metrics.packagesAnalyzed).toBe(5);
    expect(overview.metrics.packagesInLatestScan).toBe(5);
    expect(overview.metrics.vulnerablePackages).toBe(4);
    expect(overview.metrics.findingsOpen).toBe(4);
    expect(overview.metrics.findingsVerified).toBe(4);
    expect(overview.metrics.findingsResolved).toBe(0);
    expect(overview.metrics.chains).toBe(4);
    expect(overview.severityDistribution).toEqual({ critical: 1, high: 1, medium: 2, low: 0, info: 0 });
    expect(overview.topPriorities).toHaveLength(5);
    expect(overview.algorithmVersion).toBe('surface-risk-0.2');
    expect(overview.latestAssessmentAt).toBeTruthy();
  });
});

function findingsOf(items: Array<Record<string, unknown>>): Array<{ subjectId: string; title: string }> {
  return items
    .filter((i) => i.subjectType === 'finding' && i.finding)
    .map((i) => ({ subjectId: i.subjectId as string, title: (i.finding as { title: string }).title }));
}
