import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createMockOsv, LOCKFILE_V3_VULNERABLE } from './fixtures.js';
import { createTestContext, registerTestAccount, waitForScan } from './helpers.js';
import type { TestAccount, TestContext } from './helpers.js';

interface AssessmentView {
  id: string;
  score: number;
  severity: string;
  confidence: number;
  previousScore: number | null;
  algorithmVersion: string;
  factors: Array<{ code: string; value: number; explanation: string }>;
  explanation: string;
}

describe('asset criticality, persisted context and risk transparency', () => {
  let ctx: TestContext;
  let account: TestAccount;
  let assetId: string;
  let scanId: string;

  beforeEach(async () => {
    const mock = createMockOsv();
    ctx = createTestContext({}, { vulntrace: { fetchImpl: mock.fetchImpl, retryDelayMs: 0 } });
    account = await registerTestAccount(ctx.app, 'Risk Analyst', 'Risk Org');
    const scanRes = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3_VULNERABLE) });
    expect(scanRes.status).toBe(202);
    scanId = scanRes.body.scan.id as string;
    expect(await waitForScan(ctx.db, scanId)).toBe('completed');
    const scan = (await account.agent.get(`/api/v1/scans/${scanId}`)).body.scan;
    assetId = scan.summary.assetId as string;
    expect(assetId).toMatch(/^ast_/);
  });

  afterEach(() => {
    ctx.close();
  });

  it('returns the persisted asset context, current assessment, history and related findings', async () => {
    const res = await account.agent.get(`/api/v1/assets/${assetId}/risk`);
    expect(res.status).toBe(200);
    expect(res.body.asset.id).toBe(assetId);
    expect(res.body.asset.context).toEqual({ internetExposed: false, privileged: false, businessImpact: null, notes: null });
    expect(res.body.asset.criticality).toBe('medium');
    expect(res.body.assessment.score).toBe(98); // 84 top + 9 breadth (3 extra groups) + 5 chain
    expect(res.body.assessment.severity).toBe('critical');
    expect(res.body.assessment.previousScore).toBeNull();
    expect(res.body.assessment.algorithmVersion).toBe('surface-risk-0.2');
    expect(res.body.history).toHaveLength(1);
    expect(res.body.openFindings).toBe(4);
    expect(res.body.findings).toHaveLength(4);
    expect(res.body.findings.every((f: { assessment: AssessmentView | null }) => f.assessment !== null)).toBe(true);
    expect(res.body.findings[0].assessment.score).toBe(84);
    const assetFactor = res.body.assessment.factors.find((f: { code: string }) => f.code === 'asset_criticality_context');
    expect(assetFactor.value).toBe(1);
  });

  it('recalculates risk when asset criticality changes and preserves assessment history', async () => {
    const patch = await account.agent.patch(`/api/v1/assets/${assetId}`).send({ criticality: 'critical' });
    expect(patch.status).toBe(200);
    expect(patch.body.asset.criticality).toBe('critical');
    expect(patch.body.changed).toEqual(['criticality']);
    expect(patch.body.riskRecalculated).toBe(true);
    const assessment = patch.body.assessment as AssessmentView;
    expect(assessment.score).toBe(100);
    expect(assessment.severity).toBe('critical');
    expect(assessment.previousScore).toBe(98);
    expect(patch.body.previousAssessment.score).toBe(98);
    expect(patch.body.history).toHaveLength(2);
    expect(patch.body.history[0].id).not.toBe(patch.body.history[1].id);
    expect(patch.body.history[1].score).toBe(98);

    // Finding scores changed too: the high lodash finding gains 1.25 criticality.
    const risk = (await account.agent.get(`/api/v1/assets/${assetId}/risk`)).body;
    const findingScores = (risk.findings as Array<{ title: string; assessment: AssessmentView }>).map((f) => f.assessment.score);
    expect(Math.max(...findingScores)).toBe(100);
    expect(Math.min(...findingScores)).toBeGreaterThan(48);
    const findings = (await account.agent.get('/api/v1/findings?engine=vulntrace&limit=50')).body.items as Array<{ id: string; title: string; assessment: AssessmentView }>;
    const lodash = findings.find((f) => f.title.startsWith('lodash@4.17.20'));
    expect(lodash).toBeDefined();
    expect(lodash?.assessment.score).toBe(83); // 66 * 1.25 = 82.5 -> 83
    expect(lodash?.assessment.previousScore).toBe(66);
    const criticalityFactor = lodash?.assessment.factors.find((f) => f.code === 'asset_criticality');
    expect(criticalityFactor?.value).toBe(1.25);
    expect(criticalityFactor?.explanation).toContain('critical');

    // Priority list uses the recalculated score.
    const priorities = (await account.agent.get('/api/v1/priorities?engine=vulntrace&limit=100')).body.items as Array<{ subjectId: string; assessment: AssessmentView }>;
    const lodashPriority = priorities.find((p) => p.subjectId === lodash?.id);
    expect(lodashPriority?.assessment.score).toBe(83);

    // Criticality change is audited.
    const audit = (await account.agent.get('/api/v1/audit-logs')).body.items as Array<{ action: string; resourceId: string; metadata: Record<string, unknown> }>;
    const entry = audit.find((a) => a.action === 'asset.updated' && a.resourceId === assetId);
    expect(entry).toBeDefined();
    expect(entry?.metadata.changed).toEqual(['criticality']);
  });

  it('persists asset context and applies exposure multipliers consistently', async () => {
    // Asset criticality is still medium from the scan; set both context flags.
    const patch = await account.agent
      .patch(`/api/v1/assets/${assetId}`)
      .send({ context: { internetExposed: true, privileged: true, businessImpact: 'Online checkout', notes: 'Tier 1 revenue system' } });
    expect(patch.status).toBe(200);
    expect(patch.body.changed).toEqual(['context']);
    expect(patch.body.riskRecalculated).toBe(true);
    expect(patch.body.asset.context).toEqual({
      internetExposed: true,
      privileged: true,
      businessImpact: 'Online checkout',
      notes: 'Tier 1 revenue system',
    });
    expect(patch.body.history).toHaveLength(2);
    expect(patch.body.assessment.previousScore).toBe(98); // asset score at medium criticality

    // Finding scores now use the combined exposure multiplier (1.15 * 1.1 = 1.265).
    const findings = (await account.agent.get('/api/v1/findings?engine=vulntrace&limit=50')).body.items as Array<{ id: string; title: string; assessment: AssessmentView }>;
    const debug = findings.find((f) => f.title.startsWith('debug@2.6.9'));
    expect(debug).toBeDefined();
    // (34 medium + 6 verified + 8 chain) = 48; 48 * 1.0 * 1.265 = 60.72 -> 61
    expect(debug?.assessment.score).toBe(61);
    expect(debug?.assessment.previousScore).toBe(48);
    const exposure = debug?.assessment.factors.find((f) => f.code === 'exposure_context');
    expect(exposure?.value).toBeCloseTo(1.265, 4);
    expect(exposure?.explanation).toContain('internet exposed');
    const lodash = findings.find((f) => f.title.startsWith('lodash@4.17.20'));
    // 66 * 1.265 = 83.49 -> 83
    expect(lodash?.assessment.score).toBe(83);

    // Asset assessment records a context factor without changing the asset formula.
    const risk = (await account.agent.get(`/api/v1/assets/${assetId}/risk`)).body;
    expect(risk.asset.context.internetExposed).toBe(true);
    expect(risk.asset.context.privileged).toBe(true);
    expect(risk.asset.context.businessImpact).toBe('Online checkout');
    const contextFactor = (risk.assessment as AssessmentView).factors.find((f) => f.code === 'asset_context');
    expect(contextFactor).toBeDefined();
    expect(contextFactor?.value).toBe(0);
    expect((risk.assessment as AssessmentView).explanation).toContain('internet exposed yes');
    expect((risk.assessment as AssessmentView).explanation).toContain('Online checkout');
    expect(risk.history).toHaveLength(2);
    expect(risk.history[0].previousScore).toBe(risk.history[1].score);

    // Turning the flags off returns scores to the baseline and keeps history.
    const off = await account.agent
      .patch(`/api/v1/assets/${assetId}`)
      .send({ context: { internetExposed: false, privileged: false } });
    expect(off.status).toBe(200);
    expect(off.body.history).toHaveLength(3);
    expect(off.body.asset.context.internetExposed).toBe(false);
    expect(off.body.asset.context.privileged).toBe(false);
    // Unspecified context fields keep their previous value.
    expect(off.body.asset.context.businessImpact).toBe('Online checkout');
    const afterFindings = (await account.agent.get('/api/v1/findings?engine=vulntrace&limit=50')).body.items as Array<{ title: string; assessment: AssessmentView }>;
    const debugAfter = afterFindings.find((f) => f.title.startsWith('debug@2.6.9'));
    expect(debugAfter?.assessment.score).toBe(48);
    expect(debugAfter?.assessment.previousScore).toBe(61);
  });

  it('does not recalculate risk for owner or environment edits and validates updates', async () => {
    const ownerPatch = await account.agent.patch(`/api/v1/assets/${assetId}`).send({ owner: 'platform-team', environment: 'production' });
    expect(ownerPatch.status).toBe(200);
    expect(ownerPatch.body.changed.sort()).toEqual(['environment', 'owner']);
    expect(ownerPatch.body.riskRecalculated).toBe(false);
    expect(ownerPatch.body.history).toHaveLength(1);
    expect(ownerPatch.body.asset.owner).toBe('platform-team');
    expect(ownerPatch.body.asset.environment).toBe('production');

    const empty = await account.agent.patch(`/api/v1/assets/${assetId}`).send({});
    expect(empty.status).toBe(400);
    expect(empty.body.error.code).toBe('VALIDATION_FAILED');
    const unknown = await account.agent.patch(`/api/v1/assets/${assetId}`).send({ name: 'renamed', criticality: 'high' });
    expect(unknown.status).toBe(400);
    const badCriticality = await account.agent.patch(`/api/v1/assets/${assetId}`).send({ criticality: 'extreme' });
    expect(badCriticality.status).toBe(400);
    const badContext = await account.agent.patch(`/api/v1/assets/${assetId}`).send({ context: { internetExposed: 'yes' } });
    expect(badContext.status).toBe(400);
    const unknownContextKey = await account.agent.patch(`/api/v1/assets/${assetId}`).send({ context: { compromised: true } });
    expect(unknownContextKey.status).toBe(400);
    const missing = await account.agent.patch('/api/v1/assets/ast_does_not_exist').send({ criticality: 'high' });
    expect(missing.status).toBe(404);
  });

  it('creates assets with persisted context and keeps algorithm version stable', async () => {
    const created = await account.agent.post('/api/v1/assets').send({
      name: 'Customer portal',
      type: 'web_application',
      criticality: 'high',
      context: { internetExposed: true, businessImpact: 'Customer sign-in' },
    });
    expect(created.status).toBe(201);
    expect(created.body.context).toEqual({ internetExposed: true, privileged: false, businessImpact: 'Customer sign-in', notes: null });
    const fetched = await account.agent.get(`/api/v1/assets/${created.body.id}`);
    expect(fetched.body.context.internetExposed).toBe(true);
    const risk = await account.agent.get(`/api/v1/assets/${created.body.id}/risk`);
    expect(risk.status).toBe(200);
    expect(risk.body.assessment.score).toBe(0);
    expect(risk.body.assessment.severity).toBe('info');
    expect(risk.body.assessment.algorithmVersion).toBe('surface-risk-0.2');
    expect(risk.body.history).toHaveLength(1);
    expect(risk.body.openFindings).toBe(0);
    const caps = await request(ctx.app).get('/api/v1/capabilities');
    expect(caps.body.prioritization.algorithmVersion).toBe('surface-risk-0.2');
  });

  it('enforces authentication, role checks and organization isolation for assets', async () => {
    expect((await request(ctx.app).get(`/api/v1/assets/${assetId}/risk`)).status).toBe(401);
    expect((await request(ctx.app).patch(`/api/v1/assets/${assetId}`).send({ criticality: 'high' })).status).toBe(401);

    const viewer = await registerTestAccount(ctx.app, 'Viewer', 'Risk Org');
    ctx.db.prepare('INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)').run(account.organizationId, viewer.userId, 'viewer', new Date().toISOString());
    ctx.db.prepare('UPDATE sessions SET organization_id = ? WHERE user_id = ?').run(account.organizationId, viewer.userId);
    expect((await viewer.agent.get(`/api/v1/assets/${assetId}/risk`)).status).toBe(200);
    expect((await viewer.agent.patch(`/api/v1/assets/${assetId}`).send({ criticality: 'high' })).status).toBe(403);

    const other = await registerTestAccount(ctx.app, 'Other Owner', 'Other Risk Org');
    expect((await other.agent.get(`/api/v1/assets/${assetId}/risk`)).status).toBe(404);
    expect((await other.agent.get(`/api/v1/assets/${assetId}`)).status).toBe(404);
    expect((await other.agent.patch(`/api/v1/assets/${assetId}`).send({ criticality: 'high' })).status).toBe(404);
    // No assessment history leaks through the assessment endpoint either.
    const assessmentId = (await account.agent.get(`/api/v1/assets/${assetId}/risk`)).body.assessment.id as string;
    expect((await account.agent.get(`/api/v1/risk-assessments/${assessmentId}`)).status).toBe(200);
    expect((await other.agent.get(`/api/v1/risk-assessments/${assessmentId}`)).status).toBe(404);
  });

  it('rejects a context-length abuse and keeps risk recalculation bounded on repeated edits', async () => {
    const longNotes = await account.agent.patch(`/api/v1/assets/${assetId}`).send({ context: { notes: 'x'.repeat(1001) } });
    expect(longNotes.status).toBe(400);
    for (const criticality of ['high', 'critical', 'medium', 'low'] as const) {
      const res = await account.agent.patch(`/api/v1/assets/${assetId}`).send({ criticality });
      expect(res.status).toBe(200);
    }
    const risk = (await account.agent.get(`/api/v1/assets/${assetId}/risk`)).body;
    expect(risk.history).toHaveLength(5);
    expect(risk.asset.criticality).toBe('low');
    expect(risk.assessment.score).toBeLessThan(98);
    expect(risk.assessment.previousScore).not.toBeNull();
  });
});
