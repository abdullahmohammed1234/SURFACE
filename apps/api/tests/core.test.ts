import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { EngineResult, FindingDraft, RelationshipDraft } from '@surface/shared';
import { createTestContext } from './helpers.js';
import type { TestContext } from './helpers.js';
import { SurfaceIntelligenceCore, combinedConfidence, weakestVerification } from '../src/core/intelligenceCore.js';

describe('SurfaceIntelligenceCore baseline', () => {
  let ctx: TestContext;
  let core: SurfaceIntelligenceCore;
  const now = '2026-12-26T10:00:00.000Z';

  beforeEach(() => {
    ctx = createTestContext();
    core = new SurfaceIntelligenceCore(ctx.db);
    ctx.db
      .prepare('INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)')
      .run('org_1', 'Org One', 'org-one', now, now);
  });

  afterEach(() => {
    ctx.close();
  });

  function evidenceDraft(localKey: string, title: string, data: Record<string, unknown>) {
    return {
      localKey,
      kind: 'osv_record' as const,
      title,
      summary: `Summary of ${title}`,
      provenance: { engine: 'vulntrace' as const, source: 'test', sourceRecordId: localKey },
      verification: 'verified' as const,
      data,
      scanRunId: null,
      collectedAt: now,
    };
  }

  function findingDraft(overrides: Partial<FindingDraft>): FindingDraft {
    return {
      category: 'vulnerability',
      title: 'Prototype pollution',
      description: 'Simulated test finding.',
      severity: 'high',
      confidence: 0.8,
      verification: 'verified',
      source: { engine: 'vulntrace', source: 'test', engineVersion: '0.1.0', collectedAt: now },
      affectedEntities: [{ kind: 'software_package', id: 'pkg:lodash@4.17.20', label: 'lodash@4.17.20' }],
      evidenceRefs: ['ev1'],
      details: { externalId: 'CVE-2024-1234' },
      ...overrides,
    };
  }

  function result(engine: EngineResult['engine'], findings: FindingDraft[], relationships: RelationshipDraft[] = [], evidence = [evidenceDraft('ev1', 'OSV record', { id: 'OSV-1' })]): EngineResult {
    return {
      engine,
      engineVersion: '0.1.0',
      scanRunId: 'scn_1',
      status: 'completed',
      startedAt: now,
      finishedAt: now,
      findings,
      relationships,
      evidence,
      warnings: [],
      errors: [],
      stats: {},
    };
  }

  it('merges duplicate findings from two engines and keeps all evidence', async () => {
    const rel: RelationshipDraft = {
      type: 'depends_on',
      from: { kind: 'software_package', id: 'pkg:app@1.0.0', label: 'app@1.0.0' },
      to: { kind: 'software_package', id: 'pkg:lodash@4.17.20', label: 'lodash@4.17.20' },
      verification: 'verified',
      confidence: 0.95,
      evidenceRefs: ['ev1'],
    };
    const summary = await core.ingest({
      organizationId: 'org_1',
      scanRunId: 'scn_1',
      results: [
        result(
          'vulntrace',
          [findingDraft({ confidence: 0.8 })],
          [rel],
          [evidenceDraft('ev1', 'OSV record', { id: 'OSV-1' })],
        ),
        result(
          'attackmap',
          [findingDraft({ confidence: 0.9, verification: 'inferred', source: { engine: 'attackmap', source: 'derived', engineVersion: '0.1.0', collectedAt: now } })],
          [rel],
          [evidenceDraft('ev1', 'Graph analysis', { path: ['app@1.0.0', 'lodash@4.17.20'] })],
        ),
      ],
    });

    expect(summary.acceptedFindings).toHaveLength(1);
    expect(summary.duplicates).toHaveLength(1);
    expect(summary.duplicates[0]?.engines).toEqual(['attackmap']);
    expect(summary.acceptedRelationships).toHaveLength(1);
    expect(summary.rejected).toHaveLength(0);
    expect(summary.warnings).toHaveLength(0);

    const findings = core.listFindings('org_1');
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidenceIds).toHaveLength(2);
    // Higher confidence wins; the stronger (verified) verification status is kept.
    expect(findings[0]?.confidence).toBe(0.9);
    expect(findings[0]?.verification).toBe('verified');
    expect(findings[0]?.knowledge).toBe('fact');
    expect(findings[0]?.correlationKey).toBe('cve-2024-1234@pkg:lodash@4.17.20');

    const relationships = ctx.db.prepare('SELECT COUNT(*) AS c FROM relationships WHERE organization_id = ?').get('org_1') as { c: number };
    expect(relationships.c).toBe(1);
    const evidenceLinks = ctx.db.prepare('SELECT COUNT(*) AS c FROM relationship_evidence').get() as { c: number };
    expect(evidenceLinks.c).toBe(2);
  });

  it('rejects a finding without an affected entity and warns about missing evidence references', async () => {
    const summary = await core.ingest({
      organizationId: 'org_1',
      scanRunId: 'scn_1',
      results: [
        result('vulntrace', [
          findingDraft({ affectedEntities: [], title: 'No entity' }),
          findingDraft({ evidenceRefs: ['missing_key'], title: 'Missing evidence', details: { externalId: 'CVE-2024-0002' } }),
        ]),
      ],
    });
    expect(summary.rejected).toHaveLength(1);
    expect(summary.rejected[0]?.reason).toContain('no affected entity');
    expect(summary.acceptedFindings).toHaveLength(1);
    expect(summary.acceptedFindings[0]?.evidenceIds).toEqual([]);
    expect(summary.warnings.some((w) => w.includes('missing evidence'))).toBe(true);
  });

  it('builds an exposure chain from connected relationships and findings', async () => {
    const rels: RelationshipDraft[] = [
      {
        type: 'hosts',
        from: { kind: 'asset', id: 'ast_web', label: 'web.example' },
        to: { kind: 'asset', id: 'ast_db', label: 'db.internal' },
        verification: 'inferred',
        confidence: 0.7,
        evidenceRefs: ['ev1'],
      },
      {
        type: 'can_access',
        from: { kind: 'identity', id: 'idn_svc', label: 'svc-web' },
        to: { kind: 'asset', id: 'ast_web', label: 'web.example' },
        verification: 'hypothetical',
        confidence: 0.5,
        evidenceRefs: ['ev1'],
      },
    ];
    await core.ingest({
      organizationId: 'org_1',
      scanRunId: 'scn_1',
      results: [
        result(
          'attackmap',
          [
            findingDraft({
              category: 'attack_path',
              title: 'Reachable admin interface',
              verification: 'inferred',
              affectedEntities: [{ kind: 'asset', id: 'ast_db', label: 'db.internal' }],
              details: {},
            }),
          ],
          rels,
        ),
      ],
    });

    const { chains } = await core.buildExposureChains({ organizationId: 'org_1' });
    expect(chains).toHaveLength(1);
    const chain = chains[0]!;
    expect(chain.nodes.map((n) => n.id).sort()).toEqual(['ast_db', 'ast_web', 'idn_svc']);
    expect(chain.edges).toHaveLength(2);
    expect(chain.findingIds).toHaveLength(1);
    // The chain is no more certain than its weakest part.
    expect(chain.verification).toBe('hypothetical');
    expect(chain.knowledge).toBe('hypothesis');
    expect(chain.confidence).toBeLessThan(0.5);

    const graph = await core.getGraph('org_1');
    expect(graph.nodes.length).toBeGreaterThanOrEqual(3);
    expect(graph.edges).toHaveLength(2);
  });

  it('combines verification and confidence conservatively', () => {
    expect(weakestVerification(['verified', 'inferred'])).toBe('inferred');
    expect(weakestVerification(['inferred', 'unverified', 'hypothetical'])).toBe('hypothetical');
    expect(weakestVerification([])).toBe('unverified');
    expect(combinedConfidence([0.5, 0.5])).toBe(0.25);
    expect(combinedConfidence([0.9, 0.9, 0.9])).toBe(0.729);
    expect(combinedConfidence([])).toBe(0);
  });
});
