import { describe, expect, it } from 'vitest';
import { MarkdownReportGenerator, getReportGenerator, isClosedFindingStatus } from './generators.js';
import type { ReportDocument } from './contracts.js';
import { makeFixtureFinding as makeFinding } from '../prioritization/test-fixture.js';

function fullDocument(): ReportDocument {
  return {
    title: 'SURFACE Exposure Report',
    organizationId: 'org_1',
    generatedAt: '2026-12-26T10:00:00.000Z',
    generatedByUserId: 'usr_1',
    algorithmVersion: 'surface-risk-0.2',
    summary: { findingCount: 2, chainCount: 1, bySeverity: { high: 1, medium: 1 } },
    executiveSummary: {
      totalFindings: 2,
      openFindings: 2,
      closedFindings: 0,
      verifiedFindings: 1,
      inferredFindings: 1,
      otherVerificationFindings: 0,
      engineCounts: { vulntrace: 1, privilege: 1 },
      openBySeverity: { high: 1, medium: 1 },
      riskDistribution: { high: 1, low: 1 },
      highestScore: 66,
      assetsAffected: 2,
      chainCount: 1,
      openChainCount: 1,
    },
    findings: [
      { finding: makeFinding({ id: 'fnd_1', title: 'lodash advisory', source: { engine: 'vulntrace', source: 'osv.dev', engineVersion: '0.1.0', collectedAt: '2026-12-26T09:00:00.000Z' } }), assessment: null, recommendation: 'Upgrade lodash to 4.17.21.' },
      { finding: makeFinding({ id: 'fnd_2', title: 'Wildcard grant | <script> *x*', category: 'access_risk', severity: 'medium', verification: 'inferred', source: { engine: 'privilege', source: 'uploaded access snapshot', engineVersion: '0.1.0', collectedAt: '2026-12-26T09:10:00.000Z' } }), assessment: null, recommendation: 'Remove wildcard.' },
    ],
    chains: [],
    coverage: [
      {
        scanId: 'scn_1',
        engine: 'vulntrace',
        status: 'partial',
        sourceFile: 'package-lock.json',
        createdAt: '2026-12-26T09:00:00.000Z',
        finishedAt: '2026-12-26T09:00:02.000Z',
        findingsProduced: 1,
        durationMs: 2000,
        assetName: 'storefront',
        coverage: { complete: false, note: '1 package failed' },
        stats: { packagesTotal: 5 },
        warnings: ['one warning'],
        errors: ['one error'],
      },
      {
        scanId: 'scn_2',
        engine: 'privilege',
        status: 'completed',
        sourceFile: 'access.json',
        createdAt: '2026-12-26T09:10:00.000Z',
        finishedAt: '2026-12-26T09:10:01.000Z',
        findingsProduced: 1,
        durationMs: 1000,
        assetName: 'Access | model',
        coverage: { complete: true, note: 'all records stored' },
        stats: {},
        warnings: [],
        errors: [],
      },
    ],
    exposurePriorities: [
      { rank: 1, subjectType: 'finding', subjectId: 'fnd_1', title: 'lodash advisory', engine: 'vulntrace', score: 66, riskBand: 'high', findingSeverity: 'high', verification: 'verified', confidence: 0.95, status: 'open' },
    ],
    assets: [
      {
        assetId: 'ast_1',
        name: 'storefront',
        type: 'repository',
        criticality: 'high',
        context: { internetExposed: true, privileged: false, businessImpact: 'revenue' },
        score: 66,
        riskBand: 'high',
        previousScore: 60,
        openFindings: 1,
        engines: ['vulntrace'],
        findings: [{ id: 'fnd_1', title: 'lodash advisory', engine: 'vulntrace', severity: 'high', verification: 'verified', status: 'open', riskScore: 66 }],
      },
    ],
    evidence: [
      {
        id: 'evd_1',
        kind: 'osv_record',
        title: 'GHSA-1 advisory',
        source: 'osv.dev',
        engine: 'vulntrace',
        sourceRecordId: 'GHSA-1',
        sourceUrl: 'https://osv.dev/vulnerability/GHSA-1',
        contentHash: 'a'.repeat(64),
        verification: 'verified',
        collectedAt: '2026-12-26T09:00:00.000Z',
        scanRunId: 'scn_1',
      },
    ],
    remediation: [{ subjectType: 'finding', subjectId: 'fnd_1', title: 'lodash advisory', recommendation: 'Upgrade lodash to 4.17.21.', fixedVersion: '4.17.21' }],
    methodology: {
      algorithmVersion: 'surface-risk-0.2',
      summary: 'Deterministic priority model.',
      riskBands: [{ band: 'critical', min: 85 }, { band: 'info', min: 0 }],
      weights: [{ code: 'severity_base', label: 'Severity base points', value: 'high 52' }],
      notes: ['Confidence never changes a score.'],
    },
    containsSimulatedData: false,
    limitations: ['Not calibrated.', 'PRIVILEGE is snapshot based.'],
  };
}

describe('P2 report sections', () => {
  it('renders every required Markdown section and escapes untrusted text', () => {
    const markdown = new MarkdownReportGenerator().generate(fullDocument());
    for (const heading of [
      '## Executive summary',
      '## Scan and import coverage',
      '## Severity and risk distribution',
      '## Highest-priority exposures',
      '## Affected assets',
      '## Remediation recommendations',
      '## Evidence provenance',
      '## Risk scoring methodology',
      '## Limitations',
    ]) {
      expect(markdown).toContain(heading);
    }
    expect(markdown).toContain('surface-risk-0.2');
    expect(markdown).toContain('not measured probabilities of compromise');
    expect(markdown).toContain('incomplete: 1 package failed');
    expect(markdown).toContain('were **not** treated as clean results');
    expect(markdown).toContain('1 verified fact(s), 1 inferred');
    expect(markdown).toContain('Fixed in version 4.17.21');
    expect(markdown).toContain('previous 60');
    expect(markdown).toContain('internet exposed: yes');
    expect(markdown).not.toContain('<script>');
    expect(markdown).toContain('\\|');
  });

  it('JSON report contains the executive summary, coverage and methodology', () => {
    const json = JSON.parse(getReportGenerator('json').generate(fullDocument())) as ReportDocument;
    expect(json.executiveSummary?.verifiedFindings).toBe(1);
    expect(json.executiveSummary?.inferredFindings).toBe(1);
    expect(json.coverage).toHaveLength(2);
    expect(json.methodology?.algorithmVersion).toBe('surface-risk-0.2');
    expect(json.assets?.[0]?.engines).toEqual(['vulntrace']);
  });

  it('handles a minimal document without new sections', () => {
    const minimal: ReportDocument = {
      title: 'Old report',
      organizationId: 'org_1',
      generatedAt: '2026-01-01T00:00:00.000Z',
      generatedByUserId: 'usr_1',
      algorithmVersion: 'surface-risk-0.2',
      summary: { findingCount: 0, chainCount: 0, bySeverity: {} },
      findings: [],
      chains: [],
      containsSimulatedData: false,
      limitations: ['Baseline weights are not calibrated.'],
    };
    const markdown = new MarkdownReportGenerator().generate(minimal);
    expect(markdown).toContain('## Executive summary');
    expect(markdown).toContain('No scan or import runs are stored');
    expect(markdown).toContain('No findings are stored');
  });

  it('treats closed finding statuses consistently', () => {
    expect(isClosedFindingStatus('resolved')).toBe(true);
    expect(isClosedFindingStatus('accepted_risk')).toBe(true);
    expect(isClosedFindingStatus('false_positive')).toBe(true);
    expect(isClosedFindingStatus('open')).toBe(false);
    expect(isClosedFindingStatus('triaged')).toBe(false);
  });
});
