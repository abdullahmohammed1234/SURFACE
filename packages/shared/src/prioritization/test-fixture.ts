import type { Finding } from '../domain/finding.js';

/** Test-only finding fixture shared by shared-package test files. */
export function makeFixtureFinding(overrides: Partial<Finding> & { id: string }): Finding {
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
