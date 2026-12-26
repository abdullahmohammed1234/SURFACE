import { describe, expect, it } from 'vitest';
import type { Finding } from '../domain/finding.js';
import type { ExposureChain } from '../domain/graph.js';
import { BaselinePrioritizationEngine, selectRepresentatives } from './engine.js';
import { scoreAsset, scoreFinding } from './score.js';
import { RISK_ALGORITHM_VERSION } from './score.js';
import { JsonReportGenerator, MarkdownReportGenerator } from '../reporting/generators.js';
import { buildCorrelationKey, buildDedupKey } from '../core/keys.js';
import { checkGrounding } from '../ai/contracts.js';
import { stableHash, canonicalJson } from '../util/hash.js';

function makeFinding(overrides: Partial<Finding> & { id: string }): Finding {
  return {
    organizationId: 'org_1',
    category: 'vulnerability',
    title: 'Test finding',
    description: 'Test description',
    severity: 'high',
    confidence: 0.8,
    verification: 'verified',
    knowledge: 'fact',
    source: {
      engine: 'vulntrace',
      source: 'osv.dev',
      engineVersion: '0.1.0',
      collectedAt: '2026-01-01T00:00:00.000Z',
    },
    affectedEntities: [{ kind: 'asset', id: 'ast_1' }],
    evidenceIds: ['evd_1'],
    detectedAt: '2026-01-01T00:00:00.000Z',
    status: 'open',
    remediationId: null,
    dedupKey: 'vulnerability:abc',
    correlationKey: null,
    scanRunId: null,
    tags: [],
    riskAssessmentId: null,
    exposureChainIds: [],
    details: {},
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    ...overrides,
  };
}

function makeChain(overrides: Partial<ExposureChain> & { id: string }): ExposureChain {
  return {
    organizationId: 'org_1',
    title: 'Test chain',
    description: '',
    summary: '',
    nodes: [
      { kind: 'asset', id: 'ast_1' },
      { kind: 'asset', id: 'ast_2' },
    ],
    edges: [],
    findingIds: [],
    evidenceIds: ['evd_1'],
    verification: 'inferred',
    knowledge: 'inference',
    confidence: 0.6,
    riskAssessmentId: null,
    status: 'open',
    dedupKey: 'chain:abc',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    ...overrides,
  };
}

describe('scoreFinding', () => {
  it('is deterministic and explains every factor', () => {
    const finding = makeFinding({ id: 'fnd_1' });
    const a = scoreFinding({ finding, entityContext: { ast_1: { assetCriticality: 'high' } } });
    const b = scoreFinding({ finding, entityContext: { ast_1: { assetCriticality: 'high' } } });
    expect(a.score).toBe(b.score);
    expect(a.inputHash).toBe(b.inputHash);
    expect(a.algorithmVersion).toBe(RISK_ALGORITHM_VERSION);
    expect(a.factors.map((f) => f.code)).toContain('severity_base');
    expect(a.factors.map((f) => f.code)).toContain('confidence');
    expect(a.explanation).toContain('Confidence');
  });

  it('does not let confidence change score or severity band', () => {
    const low = scoreFinding({ finding: makeFinding({ id: 'fnd_1', confidence: 0.2 }), entityContext: {} });
    const high = scoreFinding({ finding: makeFinding({ id: 'fnd_1', confidence: 0.99 }), entityContext: {} });
    expect(low.score).toBe(high.score);
    expect(low.severity).toBe(high.severity);
    expect(low.confidence).toBe(0.2);
    expect(high.confidence).toBe(0.99);
  });

  it('ranks verified facts above hypothetical claims of the same severity', () => {
    const verified = scoreFinding({ finding: makeFinding({ id: 'fnd_1', verification: 'verified' }), entityContext: {} });
    const hypothetical = scoreFinding({ finding: makeFinding({ id: 'fnd_2', verification: 'hypothetical' }), entityContext: {} });
    expect(verified.score).toBeGreaterThan(hypothetical.score);
  });

  it('clamps scores to 100 and records the cap factor', () => {
    const result = scoreFinding({
      finding: makeFinding({ id: 'fnd_1', severity: 'critical', verification: 'verified' }),
      entityContext: { ast_1: { assetCriticality: 'critical', internetExposed: true, privileged: true, inExposureChain: true } },
    });
    expect(result.score).toBe(100);
    expect(result.factors.some((f) => f.code === 'score_cap')).toBe(true);
  });
});

describe('BaselinePrioritizationEngine', () => {
  it('collapses correlated findings and counts them once', () => {
    const findings = [
      makeFinding({ id: 'fnd_a', severity: 'high', confidence: 0.7, correlationKey: 'cve-1@ast_1' }),
      makeFinding({ id: 'fnd_b', severity: 'high', confidence: 0.9, correlationKey: 'cve-1@ast_1', source: { engine: 'attackmap', source: 'derived', engineVersion: '0.1.0', collectedAt: '2026-01-01T00:00:00.000Z' } }),
      makeFinding({ id: 'fnd_c', severity: 'low', confidence: 0.5 }),
    ];
    const groups = selectRepresentatives(findings);
    expect(groups).toHaveLength(1);
    expect(groups[0]?.representativeFindingId).toBe('fnd_b');
    expect(groups[0]?.findingIds).toEqual(['fnd_b', 'fnd_a']);

    const engine = new BaselinePrioritizationEngine();
    const result = engine.prioritize({ organizationId: 'org_1', findings, chains: [], relationships: [], entityContext: {} });
    const duplicate = result.items.find((i) => i.subjectId === 'fnd_a');
    const representative = result.items.find((i) => i.subjectId === 'fnd_b');
    expect(duplicate?.correlatedWith).toBe('fnd_b');
    expect(representative?.correlatedWith).toBeNull();
    expect(representative?.rank).toBeLessThan(duplicate?.rank ?? 0);
    expect(representative?.assessment.score).toBe(duplicate?.assessment.score);
  });

  it('counts a chain once at its peak member severity', () => {
    const findings = [
      makeFinding({ id: 'fnd_a', severity: 'critical', correlationKey: 'cve-1@ast_1', evidenceIds: ['evd_1'] }),
      makeFinding({ id: 'fnd_b', severity: 'critical', correlationKey: 'cve-1@ast_1', evidenceIds: ['evd_1'] }),
    ];
    const chain = makeChain({ id: 'chn_1', findingIds: ['fnd_a', 'fnd_b'], verification: 'verified' });
    const engine = new BaselinePrioritizationEngine();
    const withDup = engine.prioritize({ organizationId: 'org_1', findings, chains: [chain], relationships: [], entityContext: {} });
    const collapsed = engine.prioritize({ organizationId: 'org_1', findings: [findings[0] as Finding], chains: [chain], relationships: [], entityContext: {} });
    const chainA = withDup.items.find((i) => i.subjectId === 'chn_1');
    const chainB = collapsed.items.find((i) => i.subjectId === 'chn_1');
    expect(chainA?.assessment.score).toBe(chainB?.assessment.score);
    expect(chainA?.assessment.factors.some((f) => f.code === 'correlation_collapse')).toBe(true);
  });

  it('reduces maximum remaining score in what-if remediation', () => {
    const findings = [
      makeFinding({ id: 'fnd_high', severity: 'critical', verification: 'verified' }),
      makeFinding({ id: 'fnd_low', severity: 'low', verification: 'verified', affectedEntities: [{ kind: 'asset', id: 'ast_2' }] }),
    ];
    const chain = makeChain({ id: 'chn_1', findingIds: ['fnd_high'], verification: 'verified' });
    const engine = new BaselinePrioritizationEngine();
    const input = {
      findings,
      chains: [chain],
      relationships: [],
      entityContext: { ast_1: { assetCriticality: 'critical', inExposureChain: true } },
    };
    const result = engine.simulateRemediation({ organizationId: 'org_1', remediatedFindingIds: ['fnd_high'], input });
    expect(result.maxScoreDelta).toBeLessThan(0);
    expect(result.resolvedChains).toEqual(['chn_1']);
    expect(result.after.items.some((i) => i.subjectId === 'fnd_high')).toBe(false);
  });
});

describe('scoreAsset (v0.2)', () => {
  it('returns 0 with an explanation when no findings affect the asset', () => {
    const result = scoreAsset({ assetId: 'ast_1', assetCriticality: 'high', findings: [], inExposureChain: false });
    expect(result.score).toBe(0);
    expect(result.severity).toBe('info');
    expect(result.factors[0]?.code).toBe('asset_no_findings');
  });

  it('uses the top finding, collapses correlated findings and adds capped breadth bonus', () => {
    const correlated = [
      { findingId: 'fnd_a', score: 70, confidence: 0.9, correlationKey: 'cve-1@ast_1' },
      { findingId: 'fnd_b', score: 70, confidence: 0.8, correlationKey: 'cve-1@ast_1' },
    ];
    const one = scoreAsset({ assetId: 'ast_1', assetCriticality: 'high', findings: correlated, inExposureChain: false });
    expect(one.score).toBe(70);
    expect(one.factors.some((f) => f.code === 'correlation_collapse')).toBe(true);
    expect(one.factors.some((f) => f.code === 'asset_breadth')).toBe(false);
    expect(one.confidence).toBe(0.9);

    const many = Array.from({ length: 8 }, (_, i) => ({
      findingId: `fnd_${i}`,
      score: 60,
      confidence: 0.7,
      correlationKey: `cve-${i}@ast_1`,
    }));
    const spread = scoreAsset({ assetId: 'ast_1', assetCriticality: 'high', findings: many, inExposureChain: true });
    // 60 + (7 groups * 3 = 21, capped at 12) + 5 chain bonus = 77
    expect(spread.score).toBe(77);
    expect(spread.severity).toBe('high');
    const breadth = spread.factors.find((f) => f.code === 'asset_breadth');
    expect(breadth?.value).toBe(12);
    const chain = spread.factors.find((f) => f.code === 'asset_in_exposure_chain');
    expect(chain?.value).toBe(5);
  });

  it('is deterministic and versioned', () => {
    const input = {
      assetId: 'ast_1',
      assetCriticality: 'critical' as const,
      findings: [{ findingId: 'fnd_a', score: 82, confidence: 0.9, correlationKey: null }],
      inExposureChain: false,
    };
    const a = scoreAsset(input);
    const b = scoreAsset(input);
    expect(a.inputHash).toBe(b.inputHash);
    expect(a.algorithmVersion).toBe(RISK_ALGORITHM_VERSION);
    expect(RISK_ALGORITHM_VERSION).toBe('surface-risk-0.2');
  });
});

describe('report generators', () => {
  const document = {
    title: 'Exposure report',
    organizationId: 'org_1',
    generatedAt: '2026-12-26T10:00:00.000Z',
    generatedByUserId: 'usr_1',
    algorithmVersion: 'surface-risk-0.2',
    summary: { findingCount: 1, chainCount: 0, bySeverity: { high: 1 } },
    findings: [{ finding: makeFinding({ id: 'fnd_1' }), assessment: null }],
    chains: [],
    containsSimulatedData: false,
    limitations: ['Baseline weights are not calibrated.'],
  };
  it('produces valid JSON', () => {
    const text = new JsonReportGenerator().generate(document);
    const parsed = JSON.parse(text) as { summary: { findingCount: number } };
    expect(parsed.summary.findingCount).toBe(1);
  });
  it('produces Markdown with escaped untrusted text', () => {
    const injected = {
      ...document,
      findings: [{ finding: makeFinding({ id: 'fnd_2', title: 'Evil | title <script> *bold*' }), assessment: null }],
    };
    const text = new MarkdownReportGenerator().generate(injected);
    expect(text).toContain('# Exposure report');
    expect(text).toContain('surface-risk-0.2');
    expect(text).not.toContain('<script>');
    expect(text).toContain('\\|');
  });
});

describe('dedup and correlation keys', () => {
  it('builds the same dedup key for the same weakness on the same entity', () => {
    const a = buildDedupKey({ category: 'vulnerability', externalId: 'CVE-2024-1234', primaryEntityId: 'pkg:lodash@4.17.20', title: 'Prototype pollution' });
    const b = buildDedupKey({ category: 'vulnerability', externalId: 'cve-2024-1234', primaryEntityId: 'PKG:LODASH@4.17.20', title: 'Different title' });
    expect(a).toBe(b);
    const c = buildDedupKey({ category: 'vulnerability', externalId: 'CVE-2024-9999', primaryEntityId: 'pkg:lodash@4.17.20', title: 'Other' });
    expect(a).not.toBe(c);
  });

  it('correlates only when an external id exists', () => {
    expect(buildCorrelationKey({ externalId: 'CVE-2024-1234', entityId: 'ast_1' })).toBe('cve-2024-1234@ast_1');
    expect(buildCorrelationKey({ entityId: 'ast_1' })).toBeNull();
  });
});

describe('AI grounding', () => {
  it('accepts only citations that exist in evidence', () => {
    const evidence = [{ id: 'evd_1' }, { id: 'evd_2' }];
    expect(checkGrounding(['evd_1'], evidence)).toEqual({ citedEvidenceIds: ['evd_1'], grounded: true });
    expect(checkGrounding(['evd_1', 'evd_x'], evidence)).toEqual({ citedEvidenceIds: ['evd_1'], grounded: false });
    expect(checkGrounding([], evidence)).toEqual({ citedEvidenceIds: [], grounded: false });
  });
});

describe('stable hashing', () => {
  it('is independent of object key order', () => {
    expect(canonicalJson({ b: 1, a: { d: 2, c: 3 } })).toBe('{"a":{"c":3,"d":2},"b":1}');
    expect(stableHash({ a: 1, b: 2 })).toBe(stableHash({ b: 2, a: 1 }));
    expect(stableHash('x')).not.toBe(stableHash('y'));
  });
});
