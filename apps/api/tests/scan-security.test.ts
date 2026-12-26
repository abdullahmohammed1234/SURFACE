import { afterEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createMockOsv, LOCKFILE_V3_VULNERABLE } from './fixtures.js';
import { createTestContext, registerTestAccount, waitForScan } from './helpers.js';
import type { TestContext } from './helpers.js';
import { VulntraceEngine } from '../src/engines/vulntrace/engine.js';
import { MAX_MANIFEST_CHARS } from '../src/routes/scans.js';

let ctx: TestContext;

afterEach(() => {
  try {
    ctx?.close();
  } catch {
    // The database was already closed by this test file.
  }
});

function makeCtx(options: { delayMs?: number } = {}) {
  const mock = createMockOsv(
    options.delayMs
      ? {
          onQueryBatch: () => null,
        }
      : {},
  );
  const fetchImpl = options.delayMs
    ? (async (input: string | URL | Request, init?: RequestInit) => {
        await new Promise((resolve) => setTimeout(resolve, options.delayMs));
        return mock.fetchImpl(input, init);
      }) as typeof fetch
    : mock.fetchImpl;
  const created = createTestContext({}, { vulntrace: { fetchImpl, retryDelayMs: 0 } });
  ctx = created;
  return created;
}

async function completeScan(agent: Awaited<ReturnType<typeof registerTestAccount>>['agent'], db: TestContext['db']) {
  const res = await agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3_VULNERABLE) });
  expect(res.status).toBe(202);
  await waitForScan(db, res.body.scan.id);
  return res.body.scan.id as string;
}

describe('upload validation and malicious manifests', () => {
  it('rejects invalid JSON, unsupported versions, bad shapes and disallowed file types', async () => {
    makeCtx();
    const account = await registerTestAccount(ctx.app);

    const badJson = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: '{not json' });
    expect(badJson.status).toBe(400);
    expect(badJson.body.error.details.reason).toBe('INVALID_JSON');

    const wrongVersion = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify({ lockfileVersion: 99, packages: {} }) });
    expect(wrongVersion.status).toBe(400);
    expect(wrongVersion.body.error.details.reason).toBe('UNSUPPORTED_LOCKFILE_VERSION');

    const arrayManifest = await account.agent.post('/api/v1/scans').send({ filename: 'package.json', content: '[]' });
    expect(arrayManifest.status).toBe(400);
    expect(arrayManifest.body.error.details.reason).toBe('INVALID_STRUCTURE');

    const randomObject = await account.agent.post('/api/v1/scans').send({ filename: 'package.json', content: JSON.stringify({ hello: 'world' }) });
    expect(randomObject.status).toBe(400);
    expect(randomObject.body.error.details.reason).toBe('UNSUPPORTED_MANIFEST');

    const exe = await account.agent.post('/api/v1/scans').send({ filename: 'payload.exe', content: 'MZ' });
    expect(exe.status).toBe(415);

    const traversal = await account.agent.post('/api/v1/scans').send({ filename: '../package-lock.json', content: JSON.stringify({ lockfileVersion: 3, packages: {} }) });
    expect(traversal.status).toBe(400);

    const urlName = await account.agent.post('/api/v1/scans').send({ filename: 'https://evil.example/package-lock.json', content: JSON.stringify({ lockfileVersion: 3, packages: {} }) });
    expect(urlName.status).toBe(400);

    const nullByte = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify({ lockfileVersion: 3, packages: {} }) + '\u0000' });
    expect(nullByte.status).toBe(415);

    const textPlain = await account.agent.post('/api/v1/scans').set('Content-Type', 'text/plain').send(JSON.stringify({ filename: 'package-lock.json', content: '{}' }));
    expect(textPlain.status).toBe(415);

    const extraFields = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: '{}', targetUrl: 'https://victim.example' });
    expect(extraFields.status).toBe(400);

    // No scan run was created by any rejected request.
    const scans = ctx.db.prepare('SELECT COUNT(*) AS c FROM scan_runs').get() as { c: number };
    expect(scans.c).toBe(0);
  });

  it('rejects oversized manifests and oversized request bodies', async () => {
    makeCtx();
    const account = await registerTestAccount(ctx.app);

    const tooLongContent = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: 'x'.repeat(MAX_MANIFEST_CHARS + 1) });
    expect(tooLongContent.status).toBe(400);

    const hugeBody = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: 'x'.repeat(3 * 1024 * 1024 + 100) });
    expect(hugeBody.status).toBe(413);

    const tooManyPackages = {
      lockfileVersion: 3,
      packages: Object.fromEntries(Array.from({ length: 5005 }, (_, i) => [`node_modules/p${i}`, { version: '1.0.0' }])),
    };
    const tooMany = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(tooManyPackages) });
    expect(tooMany.status).toBe(400);
    expect(tooMany.body.error.details.reason).toBe('TOO_MANY_PACKAGES');
  });

  it('enforces authentication, role permissions and origin checks on P1 endpoints', async () => {
    makeCtx();
    const owner = await registerTestAccount(ctx.app, 'Owner', 'Secure');
    const viewer = await registerTestAccount(ctx.app, 'Viewer', 'Secure');
    ctx.db.prepare('INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)').run(owner.organizationId, viewer.userId, 'viewer', new Date().toISOString());
    ctx.db.prepare('UPDATE sessions SET organization_id = ? WHERE user_id = ?').run(owner.organizationId, viewer.userId);

    const anon = request(ctx.app);
    for (const [method, path] of [
      ['get', '/api/v1/overview'],
      ['get', '/api/v1/scans'],
      ['get', '/api/v1/priorities'],
      ['get', '/api/v1/reports/exposure?format=json'],
      ['post', '/api/v1/prioritization/what-if'],
    ] as const) {
      const res = method === 'get' ? await anon.get(path) : await anon.post(path).send({});
      expect(res.status).toBe(401);
    }
    expect((await anon.post('/api/v1/scans').send({ filename: 'package-lock.json', content: '{}' })).status).toBe(401);

    // Viewer can read but cannot upload or triage.
    const upload = await viewer.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3_VULNERABLE) });
    expect(upload.status).toBe(403);
    expect((await viewer.agent.get('/api/v1/priorities')).status).toBe(200);
    expect((await viewer.agent.get('/api/v1/overview')).status).toBe(200);
    expect((await viewer.agent.patch('/api/v1/findings/fnd_x/triage').send({ status: 'resolved' })).status).toBe(403);

    // Foreign origin is rejected on state-changing requests.
    const foreign = await owner.agent.post('/api/v1/scans').set('Origin', 'https://evil.example').send({ filename: 'package-lock.json', content: '{}' });
    expect(foreign.status).toBe(403);
  });

  it('rejects a second scan while one is already running for the organization', async () => {
    makeCtx({ delayMs: 150 });
    const account = await registerTestAccount(ctx.app);
    const first = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3_VULNERABLE) });
    expect(first.status).toBe(202);
    const second = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3_VULNERABLE) });
    expect(second.status).toBe(409);
    expect(second.body.error.code).toBe('CONFLICT');
    const status = await waitForScan(ctx.db, first.body.scan.id, 10000);
    expect(status).toBe('completed');
  });

  it('VULNTRACE scope validation rejects remote URL targets and non-file scopes', () => {
    const engine = new VulntraceEngine();
    const base = { scopeId: 's', authorizedByUserId: 'usr_1', authorizedAt: new Date().toISOString(), authorizationRef: 'ref' };
    expect(engine.validateScope({ ...base, targets: [] }).valid).toBe(false);
    expect(engine.validateScope({ ...base, targets: [{ kind: 'manual_input', value: 'https://example.com/package-lock.json' }] }).valid).toBe(false);
    expect(engine.validateScope({ ...base, targets: [{ kind: 'repository', value: 'acme/app' }] }).valid).toBe(false);
    expect(engine.validateScope({ ...base, targets: [{ kind: 'package_lock', value: 'package-lock.json' }] }).valid).toBe(true);
    const missingAuth = engine.validateScope({ scopeId: 's', authorizedByUserId: '', authorizedAt: '', authorizationRef: '', targets: [{ kind: 'package_lock', value: 'a.json' }] });
    expect(missingAuth.valid).toBe(false);
    expect(missingAuth.reasons.length).toBeGreaterThanOrEqual(3);
  });
});

describe('cross-organization isolation for P1 resources', () => {
  it('never exposes scans, findings, evidence, assessments, priorities or what-if data across organizations', async () => {
    makeCtx();
    const alice = await registerTestAccount(ctx.app, 'Alice', 'Alpha');
    const bob = await registerTestAccount(ctx.app, 'Bob', 'Beta');

    const scanId = await completeScan(alice.agent, ctx.db);
    const priorities = (await alice.agent.get('/api/v1/priorities')).body.items as Array<Record<string, unknown>>;
    const findingItem = priorities.find((i) => i.subjectType === 'finding') as { subjectId: string; assessment: { id: string }; finding: { id: string } };
    const findingId = findingItem.finding.id;
    const assessmentId = findingItem.assessment.id;
    const detail = (await alice.agent.get(`/api/v1/findings/${findingId}`)).body;
    const evidenceId = detail.evidence[0].id as string;

    // Bob sees nothing from Alice's organization.
    expect((await bob.agent.get('/api/v1/overview')).body.metrics).toMatchObject({ scans: 0, findingsOpen: 0, packagesAnalyzed: 0, assessments: 0 });
    expect((await bob.agent.get('/api/v1/scans')).body.items).toEqual([]);
    expect((await bob.agent.get(`/api/v1/scans/${scanId}`)).status).toBe(404);
    expect((await bob.agent.get(`/api/v1/scans/${scanId}/packages`)).status).toBe(404);
    expect((await bob.agent.get(`/api/v1/findings/${findingId}`)).status).toBe(404);
    expect((await bob.agent.get(`/api/v1/evidence/${evidenceId}`)).status).toBe(404);
    expect((await bob.agent.get(`/api/v1/risk-assessments/${assessmentId}`)).status).toBe(404);
    expect((await bob.agent.get('/api/v1/priorities')).body.items).toEqual([]);
    expect((await bob.agent.get('/api/v1/reports/exposure?format=json')).body ?? null).toBeDefined();
    const bobReport = await bob.agent.get('/api/v1/reports/exposure?format=json');
    expect(JSON.parse(bobReport.text).summary.findingCount).toBe(0);

    // Bob cannot use Alice's finding, package or assessment ids in what-if.
    const whatIfFinding = await bob.agent.post('/api/v1/prioritization/what-if').send({ findingIds: [findingId] });
    expect(whatIfFinding.status).toBe(400);
    const whatIfPackage = await bob.agent.post('/api/v1/prioritization/what-if').send({ packageIds: ['pkg:npm/lodash@4.17.20'] });
    expect(whatIfPackage.status).toBe(400);

    // Bob cannot triage Alice's finding.
    const triage = await bob.agent.patch(`/api/v1/findings/${findingId}/triage`).send({ status: 'resolved' });
    expect(triage.status).toBe(404);
    expect((await alice.agent.get(`/api/v1/findings/${findingId}`)).body.finding.status).toBe('open');

    // Bob's own scan of the same lockfile creates separate records in Bob's organization.
    await completeScan(bob.agent, ctx.db);
    const bobFindings = (await bob.agent.get('/api/v1/findings')).body.items as Array<{ id: string }>;
    expect(bobFindings).toHaveLength(4);
    expect(bobFindings.some((f) => f.id === findingId)).toBe(false);
    const bobAssessment = ctx.db.prepare('SELECT DISTINCT organization_id FROM risk_assessments').all() as Array<{ organization_id: string }>;
    expect(bobAssessment.map((r) => r.organization_id).sort()).toEqual([alice.organizationId, bob.organizationId].sort());
  });
});
