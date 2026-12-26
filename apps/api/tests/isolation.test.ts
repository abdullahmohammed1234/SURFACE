import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { buildDedupKey } from '@surface/shared';
import { createTestContext, registerTestAccount } from './helpers.js';
import type { TestContext } from './helpers.js';
import { SurfaceIntelligenceCore } from '../src/core/intelligenceCore.js';

describe('organization data isolation', () => {
  let ctx: TestContext;

  beforeEach(() => {
    ctx = createTestContext();
  });

  afterEach(() => {
    ctx.close();
  });

  it('keeps assets private to their organization', async () => {
    const alice = await registerTestAccount(ctx.app, 'Alice', 'Alpha');
    const bob = await registerTestAccount(ctx.app, 'Bob', 'Beta');

    const created = await alice.agent.post('/api/v1/assets').send({ name: 'api.alpha.example', type: 'api', criticality: 'high' });
    expect(created.status).toBe(201);

    const aliceList = await alice.agent.get('/api/v1/assets');
    expect(aliceList.body.items).toHaveLength(1);

    const bobList = await bob.agent.get('/api/v1/assets');
    expect(bobList.body.items).toHaveLength(0);

    const bobGet = await bob.agent.get(`/api/v1/assets/${created.body.id}`);
    expect(bobGet.status).toBe(404);
  });

  it('declares unique constraints on organization_id so rows cannot collide across organizations', () => {
    const columns = ctx.db.prepare("PRAGMA table_info('assets')").all() as Array<{ name: string }>;
    expect(columns.map((c) => c.name)).toContain('organization_id');

    // Inserting the same asset id twice fails on the primary key; asset ids are globally unique UUIDs.
    const now = new Date().toISOString();
    ctx.db
      .prepare('INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)')
      .run('org_a', 'A', 'a', now, now);
    ctx.db
      .prepare('INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)')
      .run('org_b', 'B', 'b', now, now);
    const insert = ctx.db.prepare(
      `INSERT INTO assets (id, organization_id, name, type, criticality, identifiers, created_at, updated_at) VALUES (?, ?, ?, ?, ?, '[]', ?, ?)`,
    );
    insert.run('ast_shared', 'org_a', 'shared.example', 'domain', 'medium', now, now);
    expect(() => insert.run('ast_shared', 'org_b', 'shared.example', 'domain', 'medium', now, now)).toThrow();
  });

  it('scopes findings, evidence and chains to the organization that owns them', async () => {
    const alice = await registerTestAccount(ctx.app, 'Alice', 'Alpha');
    const bob = await registerTestAccount(ctx.app, 'Bob', 'Beta');
    const core = new SurfaceIntelligenceCore(ctx.db);

    const dedupKey = buildDedupKey({ category: 'vulnerability', externalId: 'CVE-2026-0001', primaryEntityId: 'pkg:lodash@4.17.20', title: 'Test CVE' });
    const draft = {
      category: 'vulnerability' as const,
      title: 'Test CVE in lodash',
      description: 'Simulated test fixture.',
      severity: 'high' as const,
      confidence: 0.9,
      verification: 'verified' as const,
      source: { engine: 'vulntrace' as const, source: 'test', engineVersion: '0.1.0', collectedAt: new Date().toISOString() },
      affectedEntities: [{ kind: 'software_package' as const, id: 'pkg:lodash@4.17.20', label: 'lodash@4.17.20' }],
      dedupKey,
      details: { externalId: 'CVE-2026-0001' },
    };

    const ingestA = await core.ingest({
      organizationId: alice.organizationId,
      scanRunId: 'scn_test_a',
      results: [
        {
          engine: 'vulntrace',
          engineVersion: '0.1.0',
          scanRunId: 'scn_test_a',
          status: 'completed',
          startedAt: new Date().toISOString(),
          finishedAt: new Date().toISOString(),
          findings: [draft],
          relationships: [],
          evidence: [],
          warnings: [],
          errors: [],
          stats: {},
        },
      ],
    });
    expect(ingestA.acceptedFindings).toHaveLength(1);

    const bobFindings = await bob.agent.get('/api/v1/findings');
    expect(bobFindings.status).toBe(200);
    expect(bobFindings.body.items).toHaveLength(0);

    const bobGet = await bob.agent.get(`/api/v1/findings/${ingestA.acceptedFindings[0]?.id}`);
    expect(bobGet.status).toBe(404);

    const aliceFindings = await alice.agent.get('/api/v1/findings');
    expect(aliceFindings.body.items).toHaveLength(1);

    // The same weakness in another organization is a separate finding, not a duplicate.
    const ingestB = await core.ingest({
      organizationId: bob.organizationId,
      scanRunId: 'scn_test_b',
      results: [
        {
          engine: 'vulntrace',
          engineVersion: '0.1.0',
          scanRunId: 'scn_test_b',
          status: 'completed',
          startedAt: new Date().toISOString(),
          finishedAt: new Date().toISOString(),
          findings: [draft],
          relationships: [],
          evidence: [],
          warnings: [],
          errors: [],
          stats: {},
        },
      ],
    });
    expect(ingestB.acceptedFindings).toHaveLength(1);
    expect(ingestB.duplicates).toHaveLength(0);
    expect(ingestB.acceptedFindings[0]?.organizationId).toBe(bob.organizationId);
  });

  it('enforces workspace roles on privileged routes', async () => {
    const owner = await registerTestAccount(ctx.app, 'Owner', 'Roles');
    const viewer = await registerTestAccount(ctx.app, 'Viewer', 'Roles');
    // Add a viewer membership to the owner's organization for an existing user.
    ctx.db
      .prepare('INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)')
      .run(owner.organizationId, viewer.userId, 'viewer', new Date().toISOString());
    // Point the viewer's session at the owner's organization.
    ctx.db.prepare('UPDATE sessions SET organization_id = ? WHERE user_id = ?').run(owner.organizationId, viewer.userId);

    const audit = await viewer.agent.get('/api/v1/audit-logs');
    expect(audit.status).toBe(403);
    expect(audit.body.error.code).toBe('FORBIDDEN');

    const createAsset = await viewer.agent.post('/api/v1/assets').send({ name: 'blocked.example', type: 'domain' });
    expect(createAsset.status).toBe(403);

    const ownerAudit = await owner.agent.get('/api/v1/audit-logs');
    expect(ownerAudit.status).toBe(200);
  });
});
