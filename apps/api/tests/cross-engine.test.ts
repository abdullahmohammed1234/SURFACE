import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createMockOsv, LOCKFILE_V3_VULNERABLE } from './fixtures.js';
import { createTestContext, registerTestAccount, waitForScan } from './helpers.js';
import type { TestAccount, TestContext } from './helpers.js';

const ACCESS_BUNDLE = {
  reference_date: '2026-06-30',
  asset_name: 'Access | model <script> *demo*',
  users: [{ id: 'u_1', name: 'Dana', status: 'active', type: 'human' }],
  permissions: [
    { id: 'p_1', key: 'billing:*' },
    { id: 'p_2', key: 'billing:read' },
  ],
  roles: [{ id: 'r_1', name: 'Finance', permissions: ['p_1', 'p_2'] }],
  assignments: [{ id: 'a_1', user: 'u_1', role: 'r_1' }],
};

interface GraphResponse {
  scanRunId: string;
  engine: string;
  nodes: Array<{
    id: string;
    kind: string;
    label: string;
    name: string;
    version: string | null;
    direct: boolean;
    depth: number | null;
    dependencyPath: string[];
    vulnerable: boolean;
    findingCount: number;
    highestSeverity: string | null;
    advisoryIds: string[];
    fixedVersions: string[];
  }>;
  edges: Array<{ source: string; target: string; type: string; evidenceIds: string[] }>;
  advisories: Array<{ osvId: string; fixedVersion: string | null; severity: string; affectedPurls: string[]; title: string; sourceUrl: string | null }>;
  truncated: boolean;
  limit: number;
  totalPackages: number;
  totalEdges: number;
  note: string;
}

describe('Cross-engine Intelligence Core, dependency graph and P2 reports', () => {
  let ctx: TestContext;
  let account: TestAccount;
  let vulnScanId: string;
  let privilegeScanId: string;
  let storefrontAssetId: string;
  let accessAssetId: string;

  beforeEach(async () => {
    const mock = createMockOsv();
    ctx = createTestContext({}, { vulntrace: { fetchImpl: mock.fetchImpl, retryDelayMs: 0 } });
    account = await registerTestAccount(ctx.app, 'Lead Analyst', 'Cross Org');

    const vuln = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3_VULNERABLE) });
    expect(vuln.status).toBe(202);
    vulnScanId = vuln.body.scan.id as string;
    expect(await waitForScan(ctx.db, vulnScanId)).toBe('completed');
    storefrontAssetId = (await account.agent.get(`/api/v1/scans/${vulnScanId}`)).body.scan.summary.assetId as string;

    const access = await account.agent.post('/api/v1/scans').send({ engine: 'privilege', filename: 'access.json', content: JSON.stringify(ACCESS_BUNDLE) });
    expect(access.status).toBe(202);
    privilegeScanId = access.body.scan.id as string;
    expect(await waitForScan(ctx.db, privilegeScanId)).toBe('completed');
    accessAssetId = (await account.agent.get(`/api/v1/scans/${privilegeScanId}`)).body.scan.summary.assetId as string;
  });

  afterEach(() => {
    ctx.close();
  });

  it('returns a scan-scoped dependency graph with direct, transitive, vulnerable and advisory data', async () => {
    const res = await account.agent.get(`/api/v1/scans/${vulnScanId}/graph`);
    expect(res.status).toBe(200);
    const graph = res.body as GraphResponse;
    expect(graph.scanRunId).toBe(vulnScanId);
    expect(graph.engine).toBe('vulntrace');
    expect(graph.truncated).toBe(false);
    expect(graph.totalPackages).toBe(5);
    expect(graph.totalEdges).toBe(5);
    expect(graph.note).toContain('not confirmed attack paths');
    expect(graph.nodes).toHaveLength(6);
    const assetNode = graph.nodes.find((n) => n.kind === 'asset');
    expect(assetNode?.id).toBe(`asset:${storefrontAssetId}`);
    expect(assetNode?.label).toBe('acme-storefront');
    const byName = new Map(graph.nodes.filter((n) => n.kind === 'package').map((n) => [n.name, n]));
    const lodash = byName.get('lodash');
    expect(lodash).toMatchObject({
      version: '4.17.20',
      direct: true,
      vulnerable: true,
      findingCount: 1,
      highestSeverity: 'high',
      advisoryIds: ['GHSA-35jh-r3h4-6jhm'],
      fixedVersions: ['4.17.21'],
    });
    expect(lodash?.depth).toBe(0);
    const minimist = byName.get('minimist');
    expect(minimist).toMatchObject({ direct: false, vulnerable: true, findingCount: 1, highestSeverity: 'critical', fixedVersions: ['1.2.6'] });
    expect(minimist?.depth).toBe(1);
    expect(minimist?.dependencyPath).toEqual(['express', 'minimist']);
    const express = byName.get('express');
    expect(express).toMatchObject({ direct: true, vulnerable: false, findingCount: 0, highestSeverity: null });
    expect(byName.get('ms')?.dependencyPath).toEqual(['express', 'debug', 'ms']);
    // debug@2.6.9 is stored as vulnerable in the fixture, but the fixture advisory's
    // fixed version equals the installed version, so no upgrade target is offered.
    expect(byName.get('debug')?.fixedVersions).toEqual([]);
    expect(byName.get('debug')).toMatchObject({ vulnerable: true, findingCount: 1, highestSeverity: 'medium' });

    // Dependency edges: asset -> direct packages, package -> package for transitive dependencies.
    const edgePairs = graph.edges.map((e) => `${e.source}→${e.target}`).sort();
    expect(edgePairs).toEqual(
      [
        `asset:${storefrontAssetId}→pkg:npm/lodash@4.17.20`,
        `asset:${storefrontAssetId}→pkg:npm/express@4.18.2`,
        'pkg:npm/express@4.17.20→pkg:npm/minimist@0.2.1',
        'pkg:npm/express@4.17.20→pkg:npm/debug@2.6.9',
        'pkg:npm/debug@2.6.9→pkg:npm/ms@2.0.0',
      ]
        .map((pair) => pair.replace('express@4.17.20', 'express@4.18.2'))
        .sort(),
    );
    expect(graph.edges.every((e) => e.type === 'depends_on' && e.evidenceIds.length > 0)).toBe(true);

    expect(graph.advisories).toHaveLength(4);
    const lodashAdvisory = graph.advisories.find((a) => a.osvId === 'GHSA-35jh-r3h4-6jhm');
    expect(lodashAdvisory?.fixedVersion).toBe('4.17.21');
    expect(lodashAdvisory?.sourceUrl).toMatch(/^https:\/\//);
    expect(lodashAdvisory?.sourceUrl).toContain('GHSA-35jh-r3h4-6jhm');
    expect(lodashAdvisory?.affectedPurls).toEqual(['pkg:npm/lodash@4.17.20']);
  });

  it('bounds large dependency graphs, flags truncation and keeps the graph endpoint scoped', async () => {
    const res = await account.agent.get(`/api/v1/scans/${vulnScanId}/graph?limit=2`);
    expect(res.status).toBe(200);
    const graph = res.body as GraphResponse;
    expect(graph.limit).toBe(2);
    expect(graph.truncated).toBe(true);
    expect(graph.totalPackages).toBe(5);
    const packages = graph.nodes.filter((n) => n.kind === 'package');
    expect(packages).toHaveLength(2);
    // Vulnerable packages are kept first when the graph is truncated.
    expect(packages.every((p) => p.vulnerable)).toBe(true);
    expect(graph.nodes.some((n) => n.kind === 'asset')).toBe(true);
    // Only edges where both ends are present are returned; no dangling edges.
    const ids = new Set(graph.nodes.map((n) => n.id));
    expect(graph.edges.every((e) => ids.has(e.source) && ids.has(e.target))).toBe(true);

    // PRIVILEGE scans do not have a dependency graph.
    expect((await account.agent.get(`/api/v1/scans/${privilegeScanId}/graph`)).status).toBe(400);
    expect((await account.agent.get('/api/v1/scans/scn_missing/graph')).status).toBe(404);
    expect((await request(ctx.app).get(`/api/v1/scans/${vulnScanId}/graph`)).status).toBe(401);
    const other = await registerTestAccount(ctx.app, 'Other', 'Other Graph Org');
    expect((await other.agent.get(`/api/v1/scans/${vulnScanId}/graph`)).status).toBe(404);
  });

  it('keeps both engines in one unified, risk-ranked view without artificial correlations', async () => {
    const all = (await account.agent.get('/api/v1/findings?limit=500')).body.items as Array<{ id: string; source: { engine: string }; verification: string; category: string }>;
    expect(all).toHaveLength(6); // 4 VULNTRACE + wildcard grant and payment SoD conflict from the wildcard grant
    expect(new Set(all.map((f) => f.source.engine))).toEqual(new Set(['vulntrace', 'privilege']));
    expect(all.filter((f) => f.verification === 'verified')).toHaveLength(4);
    expect(all.filter((f) => f.verification === 'inferred')).toHaveLength(2);

    // Engine filters return only their own findings.
    const priv = (await account.agent.get('/api/v1/findings?engine=privilege')).body.items as Array<{ category: string; verification: string; details: { rule?: { code: string } } }>;
    expect(priv).toHaveLength(2);
    expect(priv.every((f) => f.category === 'access_risk' && f.verification === 'inferred')).toBe(true);
    expect(new Set(priv.map((f) => f.details.rule?.code))).toEqual(new Set(['wildcard_grant', 'sod_conflict']));
    const vuln = (await account.agent.get('/api/v1/findings?engine=vulntrace')).body.items as Array<{ category: string }>;
    expect(vuln).toHaveLength(4);
    expect(vuln.every((f) => f.category === 'vulnerability')).toBe(true);

    // Priorities mix both engines ranked by score; the same ranking backs the report.
    const priorities = (await account.agent.get('/api/v1/priorities?limit=200')).body.items as Array<{
      subjectType: string;
      subjectId: string;
      correlatedWith: string | null;
      assessment: { score: number; algorithmVersion: string };
      finding?: { source: { engine: string } };
      chain?: { id: string };
    }>;
    const findingItems = priorities.filter((p) => p.subjectType === 'finding');
    expect(new Set(findingItems.map((p) => p.finding?.source.engine))).toEqual(new Set(['vulntrace', 'privilege']));
    const scores = priorities.map((p) => p.assessment.score);
    expect([...scores].sort((a, b) => b - a)).toEqual(scores);
    expect(priorities.every((p) => p.assessment.algorithmVersion === 'surface-risk-0.2')).toBe(true);
    const topFinding = findingItems[0];
    expect(topFinding?.subjectId).toBeTruthy();
    // Engine filter on priorities works.
    const privilegePriorities = (await account.agent.get('/api/v1/priorities?engine=privilege')).body.items as Array<{ finding?: { source: { engine: string } } }>;
    expect(privilegePriorities.length).toBeGreaterThan(0);
    expect(privilegePriorities.every((p) => !p.finding || p.finding.source.engine === 'privilege')).toBe(true);

    // Cross-engine graph: no invented edges between packages and identities/roles/permissions.
    const graph = (await account.agent.get('/api/v1/graph')).body as {
      nodes: Array<{ kind: string; findingCount: number; engines?: string[] }>;
      edges: Array<{ type: string; from: { kind: string }; to: { kind: string } }>;
    };
    const edgeTypes = new Set(graph.edges.map((e) => e.type));
    expect(edgeTypes).toEqual(new Set(['depends_on', 'affects', 'member_of', 'grants']));
    const accessKinds = new Set(['identity', 'role', 'permission']);
    for (const edge of graph.edges) {
      const fromAccess = accessKinds.has(edge.from.kind);
      const toAccess = accessKinds.has(edge.to.kind);
      if (fromAccess || toAccess) {
        // Access relationships only connect access entities (identity/role/permission), never packages or assets.
        expect(accessKinds.has(edge.from.kind) || edge.from.kind === 'role').toBe(true);
        expect(accessKinds.has(edge.to.kind)).toBe(true);
      }
    }
    // Both engine findings are attached to their own assets; no finding is shared across engines.
    const sharedAssets = await account.agent.get('/api/v1/assets?limit=100');
    expect(sharedAssets.body.items).toHaveLength(2);
    const storefrontRisk = (await account.agent.get(`/api/v1/assets/${storefrontAssetId}/risk`)).body;
    const accessRisk = (await account.agent.get(`/api/v1/assets/${accessAssetId}/risk`)).body;
    expect(storefrontRisk.findings.every((f: { source: { engine: string } }) => f.source.engine === 'vulntrace')).toBe(true);
    expect(accessRisk.findings.every((f: { source: { engine: string } }) => f.source.engine === 'privilege')).toBe(true);
    expect(accessRisk.findings).toHaveLength(2);
    expect(accessRisk.assessment.score).toBeGreaterThan(0);
  });

  it('builds a JSON report with executive summary, coverage, priorities, assets, provenance, remediation and methodology', async () => {
    const res = await account.agent.get('/api/v1/reports/exposure?format=json');
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toContain('application/json');
    expect(res.headers['content-disposition']).toContain('surface-exposure-report.json');
    const report = res.body as {
      algorithmVersion: string;
      containsSimulatedData: boolean;
      summary: { findingCount: number; chainCount: number };
      executiveSummary: {
        totalFindings: number;
        openFindings: number;
        closedFindings: number;
        verifiedFindings: number;
        inferredFindings: number;
        engineCounts: Record<string, number>;
        openBySeverity: Record<string, number>;
        riskDistribution: Record<string, number>;
        highestScore: number | null;
        assetsAffected: number;
        chainCount: number;
        openChainCount: number;
      };
      coverage: Array<{
        scanId: string;
        engine: string;
        status: string;
        sourceFile: string | null;
        coverage: { complete: boolean; note: string } | null;
        errors: string[];
        findingsProduced: number;
      }>;
      exposurePriorities: Array<{ rank: number; subjectType: string; score: number; engine: string | null; verification: string }>;
      assets: Array<{
        assetId: string;
        name: string;
        engines: string[];
        openFindings: number;
        score: number | null;
        previousScore: number | null;
        context: { internetExposed: boolean; privileged: boolean; businessImpact: string | null };
      }>;
      evidence: Array<{ kind: string; verification: string; source: string; engine: string | null; contentHash: string }>;
      remediation: Array<{ subjectId: string; recommendation: string; fixedVersion?: string | null }>;
      methodology: { algorithmVersion: string; riskBands: unknown[]; weights: unknown[]; notes: string[] };
      limitations: string[];
      findings: Array<{ finding: { id: string; source: { engine: string } }; assessment: { score: number } | null }>;
      chains: Array<{ chain: { id: string }; assessment: { score: number } | null }>;
    };
    expect(report.algorithmVersion).toBe('surface-risk-0.2');
    expect(report.containsSimulatedData).toBe(false);
    expect(report.executiveSummary.totalFindings).toBe(6);
    expect(report.executiveSummary.openFindings).toBe(6);
    expect(report.executiveSummary.closedFindings).toBe(0);
    expect(report.executiveSummary.verifiedFindings).toBe(4);
    expect(report.executiveSummary.inferredFindings).toBe(2);
    expect(report.executiveSummary.engineCounts).toEqual({ vulntrace: 4, privilege: 2 });
    expect(report.executiveSummary.openBySeverity).toMatchObject({ critical: 1, high: 2, medium: 3 });
    expect(report.executiveSummary.riskDistribution).toMatchObject({ high: 2, medium: 3, low: 1 });
    expect(report.executiveSummary.highestScore).toBe(84);
    expect(report.executiveSummary.assetsAffected).toBe(2);
    expect(report.executiveSummary.openChainCount).toBeGreaterThanOrEqual(2);

    // Coverage includes both runs with engine-specific completeness notes.
    expect(report.coverage).toHaveLength(2);
    const vulnCoverage = report.coverage.find((c) => c.engine === 'vulntrace');
    const privCoverage = report.coverage.find((c) => c.engine === 'privilege');
    expect(vulnCoverage).toMatchObject({ scanId: vulnScanId, status: 'completed', sourceFile: 'package-lock.json', findingsProduced: 4 });
    expect(vulnCoverage?.coverage?.complete).toBe(true);
    expect(privCoverage).toMatchObject({ scanId: privilegeScanId, status: 'completed', sourceFile: 'access.json', findingsProduced: 2 });
    expect(privCoverage?.coverage?.note).toContain('Access outside this snapshot is not assessed');
    expect(vulnCoverage?.errors).toEqual([]);

    // Top exposures are ranked by score and include both engines.
    expect(report.exposurePriorities[0]?.score).toBe(84);
    expect(report.exposurePriorities[0]?.rank).toBe(1);
    expect(report.exposurePriorities[0]?.engine).toBe('vulntrace');
    expect(report.exposurePriorities.some((e) => e.engine === 'privilege')).toBe(true);
    for (let i = 1; i < report.exposurePriorities.length; i += 1) {
      expect(report.exposurePriorities[i - 1]!.score).toBeGreaterThanOrEqual(report.exposurePriorities[i]!.score);
    }

    // Affected assets carry criticality, context, score, engine tags and findings.
    const accessAsset = report.assets.find((a) => a.assetId === accessAssetId);
    expect(accessAsset?.engines).toEqual(['privilege']);
    expect(accessAsset?.openFindings).toBe(2);
    expect(accessAsset?.context).toEqual({ internetExposed: false, privileged: false, businessImpact: null });
    const storefrontAsset = report.assets.find((a) => a.assetId === storefrontAssetId);
    expect(storefrontAsset?.engines).toEqual(['vulntrace']);
    expect(storefrontAsset?.openFindings).toBe(4);
    expect(storefrontAsset?.score).toBe(98);
    // The asset was recalculated again when the PRIVILEGE import recomputed risk;
    // its score did not change, and the previous score records that comparison.
    expect(storefrontAsset?.previousScore).toBe(98);

    // Evidence provenance covers file uploads, OSV records and derived rule evidence.
    const kinds = new Set(report.evidence.map((e) => e.kind));
    expect(kinds).toEqual(new Set(['file', 'osv_record', 'derived']));
    expect(report.evidence.some((e) => e.kind === 'osv_record' && e.verification === 'verified' && e.source === 'osv.dev' && /^[0-9a-f]{64}$/.test(e.contentHash))).toBe(true);
    expect(report.evidence.some((e) => e.kind === 'derived' && e.verification === 'inferred' && e.engine === 'privilege')).toBe(true);

    // Remediation recommendations are concrete and evidence-backed.
    const lodashRemediation = report.remediation.find((r) => r.fixedVersion === '4.17.21');
    expect(lodashRemediation).toBeDefined();
    expect(lodashRemediation?.recommendation).toContain('lodash');
    const privilegeRemediation = report.remediation.find((r) => r.recommendation.includes('Confirm'));
    expect(privilegeRemediation).toBeDefined();

    // Methodology discloses algorithm version, bands, weights and notes.
    expect(report.methodology.algorithmVersion).toBe('surface-risk-0.2');
    expect(report.methodology.riskBands.length).toBe(5);
    expect(report.methodology.weights.length).toBeGreaterThanOrEqual(8);
    expect(report.methodology.notes.join(' ')).toContain('correlated findings are collapsed');
    expect(JSON.stringify(report.methodology.weights)).toContain('Confidence');

    // Limitations are explicit about coverage and interpretation.
    const limitations = report.limitations.join(' ');
    expect(limitations).toContain('PRIVILEGE');
    expect(limitations).toContain('live identity provider');
    expect(limitations).toContain('not confirmed attack paths');
    expect(limitations).toContain('not measured probabilities of compromise');
    expect(limitations).toContain('Partial and failed runs');

    // History stays in the report; assessments are attached to open findings and chains.
    expect(report.findings).toHaveLength(6);
    expect(report.findings.every((f) => f.assessment !== null)).toBe(true);
    expect(report.chains.length).toBeGreaterThanOrEqual(2);

    // Export is audited.
    const audit = (await account.agent.get('/api/v1/audit-logs')).body.items as Array<{ action: string; metadata: Record<string, unknown> }>;
    const exportEvent = audit.find((a) => a.action === 'report.exported');
    expect(exportEvent?.metadata.format).toBe('json');
  });

  it('builds a Markdown report with all sections, escaped untrusted text and clear caveats', async () => {
    const res = await account.agent.get('/api/v1/reports/exposure?format=markdown');
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toContain('text/markdown');
    expect(res.headers['content-disposition']).toContain('surface-exposure-report.md');
    const md = res.text;
    for (const heading of [
      '# SURFACE Exposure Report',
      '## Executive summary',
      '## Scan and import coverage',
      '## Severity and risk distribution',
      '## Highest-priority exposures',
      '## Affected assets',
      '## Findings',
      '## Risk explanations',
      '## Remediation recommendations',
      '## Exposure chains',
      '## Evidence provenance',
      '## Risk scoring methodology',
      '## Limitations',
    ]) {
      expect(md).toContain(heading);
    }
    expect(md).toContain('surface-risk-0.2');
    expect(md).toContain('not measured probabilities of compromise');
    expect(md).toContain('vulntrace');
    expect(md).toContain('privilege');
    expect(md).toContain('package-lock.json');
    expect(md).toContain('access.json');
    expect(md).toContain('coverage: complete');
    expect(md).toContain('4 verified fact(s), 2 inferred');
    // Untrusted snapshot fields are escaped: no raw HTML tags and table pipes are escaped.
    expect(md).not.toContain('<script>');
    expect(md).toContain('Access \\| model');
    expect(md).toContain('Fixed in version 4.17.21');
    expect(md).not.toContain('undefined');
  });

  it('rejects bad report formats and isolates reports per organization', async () => {
    expect((await account.agent.get('/api/v1/reports/exposure?format=xml')).status).toBe(400);
    expect((await request(ctx.app).get('/api/v1/reports/exposure?format=json')).status).toBe(401);
    const other = await registerTestAccount(ctx.app, 'Other', 'Other Report Org');
    const report = (await other.agent.get('/api/v1/reports/exposure?format=json')).body;
    expect(report.findings).toHaveLength(0);
    expect(report.coverage).toHaveLength(0);
    expect(report.assets).toHaveLength(0);
    expect(report.evidence).toHaveLength(0);
    expect(report.executiveSummary.totalFindings).toBe(0);
    expect(report.executiveSummary.highestScore).toBeNull();
    const md = (await other.agent.get('/api/v1/reports/exposure?format=markdown')).text;
    expect(md).toContain('No scan or import runs are stored');
    expect(md).toContain('No findings are stored');
    expect(md).not.toContain('package-lock.json');
  });

  it('shows asset context and previous score in the report after a criticality change', async () => {
    await account.agent.patch(`/api/v1/assets/${accessAssetId}`).send({ criticality: 'high', context: { privileged: true, businessImpact: 'Finance operations' } });
    const report = (await account.agent.get('/api/v1/reports/exposure?format=json')).body as {
      assets: Array<{ assetId: string; score: number | null; previousScore: number | null; criticality: string; context: { privileged: boolean; businessImpact: string | null } }>;
      findings: Array<{ finding: { affectedEntities: Array<{ kind: string; id: string }>; source: { engine: string } }; assessment: { score: number; previousScore?: number | null } | null }>;
    };
    const accessAsset = report.assets.find((a) => a.assetId === accessAssetId);
    expect(accessAsset?.criticality).toBe('high');
    expect(accessAsset?.context).toMatchObject({ privileged: true, businessImpact: 'Finance operations' });
    expect(accessAsset?.score).not.toBeNull();
    expect(accessAsset?.previousScore).not.toBeNull();
    expect(accessAsset?.score).not.toBe(accessAsset?.previousScore);
    const privilegeFinding = report.findings.find((f) => f.finding.source.engine === 'privilege');
    expect(privilegeFinding?.assessment).not.toBeNull();
    expect(privilegeFinding?.assessment?.score).toBeGreaterThan(28);
  });
});

describe('Report coverage for failed and partial runs', () => {
  it('keeps failed scans visible in coverage and never treats them as clean', async () => {
    const failing = createMockOsv({
      onQueryBatch: () => new Response(JSON.stringify({ error: 'unavailable' }), { status: 503, headers: { 'Content-Type': 'application/json' } }),
    });
    const ctx = createTestContext({}, { vulntrace: { fetchImpl: failing.fetchImpl, retryDelayMs: 0, retries: 1 } });
    try {
      const account = await registerTestAccount(ctx.app, 'Analyst', 'Fail Org');
      const submit = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3_VULNERABLE) });
      expect(submit.status).toBe(202);
      const status = await waitForScan(ctx.db, submit.body.scan.id as string);
      expect(status).toBe('failed');

      const report = (await account.agent.get('/api/v1/reports/exposure?format=json')).body as {
        coverage: Array<{ engine: string; status: string; findingsProduced: number; errors: string[]; coverage: { complete: boolean } | null }>;
        findings: unknown[];
        evidence: unknown[];
      };
      expect(report.coverage).toHaveLength(1);
      expect(report.coverage[0]).toMatchObject({ engine: 'vulntrace', status: 'failed', findingsProduced: 0 });
      expect(report.coverage[0]?.errors.length).toBeGreaterThan(0);
      expect(report.coverage[0]?.coverage?.complete).toBe(false);
      expect(report.findings).toHaveLength(0);
      // The uploaded manifest file evidence is stored, but no advisory or derived evidence exists.
      expect(report.evidence).toHaveLength(1);
      expect((report.evidence[0] as { kind: string }).kind).toBe('file');

      const md = (await account.agent.get('/api/v1/reports/exposure?format=markdown')).text;
      expect(md).toContain('failed');
      expect(md).toContain('Some runs are not complete');
      expect(md).toContain('not** treated as clean results');

      // The overview still shows the latest failed scan honestly.
      const overview = (await account.agent.get('/api/v1/overview')).body;
      expect(overview.latestScan.status).toBe('failed');
      expect(overview.openByEngine.vulntrace ?? 0).toBe(0);
    } finally {
      ctx.close();
    }
  });
});
