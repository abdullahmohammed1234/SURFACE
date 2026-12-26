import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createMockOsv, LOCKFILE_V3_VULNERABLE } from './fixtures.js';
import { createTestContext, registerTestAccount, waitForScan } from './helpers.js';
import type { TestAccount, TestContext } from './helpers.js';
import { insertEvidence, insertFinding } from '../src/core/repository.js';
import { recomputeOrganizationRisk } from '../src/core/riskService.js';
import type { Evidence, Finding } from '@surface/shared';

const ACCESS_BUNDLE = {
  reference_date: '2026-06-30',
  asset_name: 'Acme access snapshot',
  users: [{ id: 'u_1', name: 'Dana', status: 'active', type: 'human' }],
  permissions: [{ id: 'p_1', key: 'billing:*' }],
  roles: [{ id: 'r_1', name: 'Finance', permissions: ['p_1'] }],
  assignments: [{ id: 'a_1', user: 'u_1', role: 'r_1' }],
};

async function runVulntrace(account: TestAccount) {
  const res = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3_VULNERABLE) });
  expect(res.status).toBe(202);
  const id = res.body.scan.id as string;
  expect(await waitForScan(activeCtx.db, id)).toBe('completed');
  return id;
}
let activeCtx: TestContext;

function seedFinding(params: { orgId: string; assetId: string; orgAssetId?: string; engine: 'vulntrace' | 'privilege' | 'ghostprint'; title: string; severity: Finding['severity']; verification: Finding['verification']; confidence: number }): { finding: Finding; evidence: Evidence } {
  const now = new Date().toISOString();
  const evId = `ev_${params.engine}_${Math.random().toString(36).slice(2, 10)}`;
  const fId = `fnd_${params.engine}_${Math.random().toString(36).slice(2, 10)}`;
  const evidence: Evidence = {
    id: evId, organizationId: params.orgId, kind: 'derived', title: `${params.title} evidence`, summary: 'Deterministic test evidence.',
    contentHash: 'a'.repeat(64), provenance: { engine: params.engine, source: 'test fixture', sourceRecordId: `src-${evId}` },
    verification: params.verification, data: { record: evId }, relatedFindingIds: [fId], scanRunId: null, collectedAt: now, createdAt: now,
  };
  insertEvidence(activeCtx.db, evidence);
  const finding: Finding = {
    id: fId, organizationId: params.orgId, category: params.engine === 'privilege' ? 'access_risk' : 'vulnerability',
    title: params.title, description: 'Seeded finding for deterministic narrative test.', severity: params.severity,
    confidence: params.confidence, verification: params.verification, knowledge: params.verification === 'verified' ? 'fact' : 'inference',
    source: { engine: params.engine, source: 'test fixture', engineVersion: 'test-1.0', collectedAt: now },
    affectedEntities: [{ kind: 'asset', id: params.assetId, label: 'acme-storefront' }], evidenceIds: [evId],
    detectedAt: now, status: 'open', remediationId: null, dedupKey: `test:${fId}`, correlationKey: null, scanRunId: null,
    tags: [], riskAssessmentId: null, exposureChainIds: [], details: {}, createdAt: now, updatedAt: now,
  };
  insertFinding(activeCtx.db, finding);
  return { finding, evidence };
}

describe('P5 Command Center, narratives, remediation, what-if and reports', () => {
  let ctx: TestContext;
  let account: TestAccount;
  let other: TestAccount;

  beforeEach(async () => {
    activeCtx = createTestContext({}, { vulntrace: { fetchImpl: createMockOsv().fetchImpl, retryDelayMs: 0 } });
    ctx = activeCtx;
    account = await registerTestAccount(ctx.app, 'P5 Analyst', 'P5 Org');
    other = await registerTestAccount(ctx.app, 'Other Analyst', 'Other P5 Org');
  });

  afterEach(() => ctx.close());

  it('aggregates a real Command Center across engines, supports filters and isolates organizations', async () => {
    const empty = await account.agent.get('/api/v1/command-center');
    expect(empty.status).toBe(200);
    expect(empty.body.overview).toMatchObject({ assets: 0, activeFindings: 0, potentialAttackPaths: 0 });
    expect(empty.body.engines).toHaveLength(4);
    expect(empty.body.engines.every((e: { assessed: boolean }) => e.assessed === false)).toBe(true);
    expect(empty.body.priorityFeed).toEqual([]);

    const vulnScanId = await runVulntrace(account);
    const access = await account.agent.post('/api/v1/scans').send({ engine: 'privilege', filename: 'access.json', content: JSON.stringify(ACCESS_BUNDLE) });
    expect(access.status).toBe(202);
    expect(await waitForScan(ctx.db, access.body.scan.id)).toBe('completed');

    const res = await account.agent.get('/api/v1/command-center');
    expect(res.status).toBe(200);
    const data = res.body;
    expect(data.organizationId).toBe(account.organizationId);
    expect(data.overview.activeFindings).toBeGreaterThanOrEqual(2);
    expect(data.overview.findingsByEngine.vulntrace).toBeGreaterThan(0);
    expect(data.overview.findingsByEngine.privilege).toBeGreaterThan(0);
    expect(data.overview.criticalHigh).toBeGreaterThan(0);
    expect(data.overview.remediationRequired).toBe(data.overview.activeFindings);
    expect(data.engines.find((e: { id: string }) => e.id === 'vulntrace')).toMatchObject({ assessed: true, openFindings: data.overview.findingsByEngine.vulntrace });
    expect(data.engines.find((e: { id: string }) => e.id === 'vulntrace').latestAssessment.id).toBe(vulnScanId);
    expect(data.engines.find((e: { id: string }) => e.id === 'ghostprint')).toMatchObject({ assessed: false });
    expect(data.priorityFeed.length).toBeGreaterThan(0);
    expect(data.priorityFeed.every((i: { score: number }) => typeof i.score === 'number')).toBe(true);
    // Priority feed is ranked by score descending.
    for (let i = 1; i < data.priorityFeed.length; i += 1) expect(data.priorityFeed[i - 1].score).toBeGreaterThanOrEqual(data.priorityFeed[i].score);
    expect(data.activity.some((a: { kind: string; resourceId: string }) => a.kind === 'assessment' && a.resourceId === vulnScanId)).toBe(true);

    const onlyPriv = await account.agent.get('/api/v1/command-center?engine=privilege&severity=critical');
    expect(onlyPriv.body.priorityFeed.every((i: { engine: string; severity: string; riskBand: string }) => i.engine === 'privilege' && (i.severity === 'critical' || i.riskBand === 'critical'))).toBe(true);
    const none = await account.agent.get('/api/v1/command-center?engine=ghostprint');
    expect(none.body.priorityFeed).toEqual([]);

    // Another organization sees none of this data.
    const foreign = await other.agent.get('/api/v1/command-center');
    expect(foreign.body.organizationId).toBe(other.organizationId);
    expect(foreign.body.overview.activeFindings).toBe(0);
    expect(foreign.body.activity).toEqual([]);
    expect((await other.agent.get('/api/v1/command-center?engine=vulntrace')).body.priorityFeed).toEqual([]);
  });

  it('generates deterministic evidence-backed narratives only when stored evidence connects engines', async () => {
    const empty = await account.agent.get('/api/v1/narratives');
    expect(empty.status).toBe(200);
    expect(empty.body.items).toEqual([]);

    const scanId = await runVulntrace(account);
    const scan = await account.agent.get(`/api/v1/scans/${scanId}`);
    const assetId = scan.body.scan.summary.assetId as string;
    expect(assetId).toBeTruthy();
    const findings = (await account.agent.get('/api/v1/findings?engine=vulntrace')).body.items as Array<{ id: string; severity: Finding['severity']; confidence: number }>;
    expect(findings.length).toBeGreaterThan(0);

    // Single engine: no cross-engine narrative yet.
    expect((await account.agent.get('/api/v1/narratives')).body.items).toEqual([]);

    // Add an inferred PRIVILEGE finding referencing the same stored asset.
    const seeded = seedFinding({ orgId: account.organizationId, assetId, engine: 'privilege', title: 'Wildcard billing grant (seed)', severity: 'high', verification: 'inferred', confidence: 0.6 });
    recomputeOrganizationRisk(ctx.db, account.organizationId);

    const res = await account.agent.get('/api/v1/narratives');
    expect(res.status).toBe(200);
    const narratives = res.body.items as Array<Record<string, unknown>>;
    const shared = narratives.find((n) => n.kind === 'shared_asset');
    expect(shared).toBeTruthy();
    expect(shared!.engines).toEqual(expect.arrayContaining(['vulntrace', 'privilege']));
    expect((shared!.findings as Array<{ id: string }>).some((f) => f.id === seeded.finding.id)).toBe(true);
    expect((shared!.assets as Array<{ id: string }>)[0]!.id).toBe(assetId);
    expect(shared!.verification).toBe('inferred');
    expect(shared!.steps).toBeTruthy();
    expect((shared!.steps as unknown[]).length).toBeGreaterThanOrEqual(3);
    expect((shared!.evidence as Array<{ id: string }>).some((e) => e.id === seeded.evidence.id)).toBe(true);
    expect(String(shared!.summary)).toContain('reference the same stored asset');
    expect(shared!.disclaimer).toMatch(/does not assert compromise/i);
    expect(shared!.known).toBeTruthy();
    expect(shared!.unknown).toBeTruthy();
    expect(shared!.whyItMatters).toBeTruthy();
    expect(shared!.actions).toBeTruthy();
    expect(Number(shared!.confidence)).toBeGreaterThan(0);
    expect(Number(shared!.confidence)).toBeLessThanOrEqual(1);
    expect(shared!.drillDown).toMatchObject({ assetIds: [assetId] });
    expect(String(shared!.summary)).not.toMatch(/exploited|attacker controls|compromised/i);

    // Deterministic repeated output and rank ordering.
    const second = await account.agent.get('/api/v1/narratives');
    const strip = (items: Array<Record<string, unknown>>) => items.map(({ rank: _r, ...rest }) => rest);
    expect(strip(second.body.items as Array<Record<string, unknown>>)).toEqual(strip(narratives));
    const ranked = narratives.map((n) => Number(n.score));
    expect([...ranked].sort((a, b) => b - a)).toEqual(ranked);

    // Drill-down endpoint by id.
    const detail = await account.agent.get(`/api/v1/narratives/${String(shared!.id)}`);
    expect(detail.status).toBe(200);
    expect(detail.body.narrative.title).toBe(shared!.title);

    // A finding that references an asset not in the asset table never creates a narrative.
    seedFinding({ orgId: account.organizationId, assetId: 'asset_missing_entity', engine: 'ghostprint', title: 'Orphan exposure', severity: 'low', verification: 'inferred', confidence: 0.5 });
    const afterOrphan = await account.agent.get('/api/v1/narratives');
    expect((afterOrphan.body.items as Array<{ id: string }>).some((n) => n.id.includes('asset_missing_entity'))).toBe(false);

    // Cross-organization isolation: the other workspace has no narratives and no access by id.
    expect((await other.agent.get('/api/v1/narratives')).body.items).toEqual([]);
    expect((await other.agent.get(`/api/v1/narratives/${String(shared!.id)}`)).status).toBe(404);
  });

  it('runs a unified remediation workflow with notes, history and existing triage semantics', async () => {
    await runVulntrace(account);
    const queue = await account.agent.get('/api/v1/remediation/queue');
    expect(queue.status).toBe(200);
    expect(queue.body.canTriage).toBe(true);
    expect(queue.body.items.length).toBeGreaterThan(0);
    const item = queue.body.items[0] as { findingId: string; status: string; score: number; recommendation: string; evidenceIds: string[] };
    expect(item.recommendation.length).toBeGreaterThan(0);
    expect(item.evidenceIds.length).toBeGreaterThan(0);
    expect(queue.body.summary.open).toBeGreaterThan(0);

    const detail = await account.agent.get(`/api/v1/findings/${item.findingId}/remediation`);
    expect(detail.status).toBe(200);
    expect(detail.body.notes).toEqual([]);
    expect(detail.body.assessment).toBeTruthy();

    // Status change with a note uses the existing triage endpoint.
    const update = await account.agent.patch(`/api/v1/findings/${item.findingId}/triage`).send({ status: 'triaged', note: 'Assigned to platform team.' });
    expect(update.status).toBe(200);
    expect(update.body.finding.status).toBe('triaged');

    // Standalone note endpoint.
    const noteRes = await account.agent.post(`/api/v1/findings/${item.findingId}/remediation/notes`).send({ note: 'Patch validated in staging.' });
    expect(noteRes.status).toBe(201);
    expect(noteRes.body.note.note).toBe('Patch validated in staging.');
    expect(noteRes.body.notes).toHaveLength(2);

    const after = await account.agent.get(`/api/v1/findings/${item.findingId}/remediation`);
    expect(after.body.notes).toHaveLength(2);
    expect(after.body.history.some((h: { action: string }) => h.action === 'finding.triage_changed')).toBe(true);
    expect(after.body.history.some((h: { action: string }) => h.action === 'finding.note_added')).toBe(true);
    expect(after.body.evidence.length).toBeGreaterThan(0);

    const queueAfter = await account.agent.get('/api/v1/remediation/queue');
    const updated = queueAfter.body.items.find((i: { findingId: string }) => i.findingId === item.findingId);
    expect(updated.status).toBe('triaged');
    expect(queueAfter.body.summary.triaged).toBeGreaterThanOrEqual(1);

    // Invalid status and empty note are rejected; foreign finding is not found.
    expect((await account.agent.patch(`/api/v1/findings/${item.findingId}/triage`).send({ status: 'not_a_status' })).status).toBe(400);
    expect((await account.agent.post(`/api/v1/findings/${item.findingId}/remediation/notes`).send({ note: '   ' })).status).toBe(400);
    expect((await other.agent.get(`/api/v1/findings/${item.findingId}/remediation`)).status).toBe(404);
    expect((await other.agent.post(`/api/v1/findings/${item.findingId}/remediation/notes`).send({ note: 'cross-org' })).status).toBe(404);
    expect((await other.agent.get('/api/v1/remediation/queue')).body.items).toEqual([]);

    // Command Center still reflects the changed status as active.
    const cc = await account.agent.get('/api/v1/command-center');
    expect(cc.body.priorityFeed.find((i: { findingId: string }) => i.findingId === item.findingId).status).toBe('triaged');
  });

  it('simulates multiple What-If actions deterministically without modifying stored data', async () => {
    await runVulntrace(account);
    const findings = (await account.agent.get('/api/v1/findings?engine=vulntrace')).body.items as Array<{ id: string; status: string; title: string }>;
    expect(findings.length).toBeGreaterThanOrEqual(2);
    const targets = findings.slice(0, 2).map((f) => f.id);

    const snapshot = () => ({
      findings: ctx.db.prepare('SELECT id, status, updated_at FROM findings WHERE organization_id = ? ORDER BY id').all(account.organizationId),
      assets: ctx.db.prepare('SELECT id, name, criticality, context, updated_at FROM assets WHERE organization_id = ? ORDER BY id').all(account.organizationId),
      assessments: ctx.db.prepare('SELECT id, subject_type, subject_id, score FROM risk_assessments WHERE organization_id = ? ORDER BY id').all(account.organizationId),
      evidence: ctx.db.prepare('SELECT COUNT(*) AS c FROM evidence WHERE organization_id = ?').get(account.organizationId),
      auditCount: (ctx.db.prepare('SELECT COUNT(*) AS c FROM audit_logs WHERE organization_id = ?').get(account.organizationId) as { c: number }).c,
    });
    const before = snapshot();

    const res = await account.agent.post('/api/v1/what-if/studio').send({ actions: targets.map((targetId) => ({ action: 'remediate_finding', targetId })) });
    expect(res.status).toBe(200);
    const sim = res.body;
    expect(sim.simulatedOnly).toBe(true);
    expect(sim.actions).toHaveLength(2);
    expect(sim.risk.removedFindings.map((f: { findingId: string }) => f.findingId).sort()).toEqual([...targets].sort());
    expect(sim.risk.before.items.length - sim.risk.after.items.length).toBeGreaterThanOrEqual(2);
    expect(sim.risk.remainingExposure.openFindings).toBe(sim.risk.after.items.filter((i: { subjectType: string }) => i.subjectType === 'finding').length);
    expect(sim.explanations.length).toBeGreaterThan(0);
    expect(sim.notes.join(' ')).toMatch(/read-only simulation/i);
    expect(sim.paths).toBeTruthy();
    expect(sim.paths.note).toMatch(/No stored data was changed/i);

    // Only an audit event is added; findings, assets, assessments and evidence are untouched.
    const after = snapshot();
    expect(after.findings).toEqual(before.findings);
    expect(after.assets).toEqual(before.assets);
    expect(after.assessments).toEqual(before.assessments);
    expect(after.evidence).toEqual(before.evidence);
    expect(after.auditCount).toBe(before.auditCount + 1);

    // Deterministic output for the same actions (ignoring generatedAt).
    const repeat = await account.agent.post('/api/v1/what-if/studio').send({ actions: targets.map((targetId) => ({ action: 'remediate_finding', targetId })) });
    const normalize = (s: Record<string, unknown>) => ({ ...s, generatedAt: '', paths: s.paths ? { ...(s.paths as Record<string, unknown>), generatedAt: '' } : s.paths });
    expect(normalize(repeat.body)).toEqual(normalize(sim));

    // Unsupported action, empty scenario and foreign target are rejected.
    expect((await account.agent.post('/api/v1/what-if/studio').send({ actions: [] })).status).toBe(400);
    expect((await account.agent.post('/api/v1/what-if/studio').send({ actions: [{ action: 'launch_missiles', targetId: 'x' }] })).status).toBe(400);
    expect((await other.agent.post('/api/v1/what-if/studio').send({ actions: [{ action: 'remediate_finding', targetId: targets[0] }] })).status).toBe(400);

    // Existing single-action endpoints still work.
    const old = await account.agent.post('/api/v1/prioritization/what-if').send({ findingIds: [targets[0]] });
    expect(old.status).toBe(200);
    expect(old.body.simulatedOnly).toBe(true);

    // A non-VULNTRACE finding is simulated through risk only; it must not be rejected
    // by the ATTACKMAP path simulator, which only accepts VULNTRACE targets.
    const asset = (await account.agent.get('/api/v1/assets')).body.items[0] as { id: string };
    const seeded = seedFinding({ orgId: account.organizationId, assetId: asset.id, engine: 'ghostprint', title: 'Seeded exposure (what-if)', severity: 'medium', verification: 'inferred', confidence: 0.6 });
    recomputeOrganizationRisk(ctx.db, account.organizationId);
    const mixed = await account.agent.post('/api/v1/what-if/studio').send({
      actions: [{ action: 'remediate_finding', targetId: seeded.finding.id }],
    });
    expect(mixed.status).toBe(200);
    expect(mixed.body.risk.removedFindings.some((f: { findingId: string }) => f.findingId === seeded.finding.id)).toBe(true);
    expect(mixed.body.paths).toBeNull();
    const seededAfter = (await account.agent.get('/api/v1/findings?engine=ghostprint')).body.items.find((f: { id: string }) => f.id === seeded.finding.id);
    expect(seededAfter.status).toBe('open');
  });

  it('org-scopes report generation and includes the Cross-engine narrative context', async () => {
    await runVulntrace(account);
    const reportRes = await account.agent.get('/api/v1/reports/exposure?format=json');
    expect(reportRes.status).toBe(200);
    const report = JSON.parse(reportRes.text) as { organizationId: string; executiveSummary: { totalFindings: number }; methodology: { algorithmVersion: string }; limitations: string[]; received: unknown };
    expect(report.organizationId).toBe(account.organizationId);
    expect(report.executiveSummary.totalFindings).toBeGreaterThan(0);
    expect(report.methodology.algorithmVersion).toBeTruthy();
    expect(report.limitations.length).toBeGreaterThan(0);

    const foreign = await other.agent.get('/api/v1/reports/exposure?format=json');
    const foreignReport = JSON.parse(foreign.text) as { organizationId: string; executiveSummary: { totalFindings: number } };
    expect(foreignReport.organizationId).toBe(other.organizationId);
    expect(foreignReport.executiveSummary.totalFindings).toBe(0);
  });
});
