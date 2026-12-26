/**
 * SIMULATED demo fixtures for the design system page ONLY.
 *
 * These objects are hand-written examples. They are not collected from a real
 * target, not stored in the database, and every component that renders them
 * shows a "Simulated" label. Do not import this file from real data flows.
 */
import { scoreFinding } from '@surface/shared';
import type { Evidence, Finding, GraphSnapshot } from '@surface/shared';

const T0 = '2026-12-20T09:14:00.000Z';

export const simulatedFinding: Finding = {
  id: 'fnd_simulated_0001',
  organizationId: 'org_simulated',
  category: 'vulnerability',
  title: 'Known vulnerable dependency: lodash 4.17.20 (example)',
  description:
    'Simulated example: a direct dependency resolves to a version with a published prototype pollution advisory. Shown to demonstrate the finding card layout only.',
  severity: 'high',
  confidence: 0.86,
  verification: 'verified',
  knowledge: 'fact',
  source: {
    engine: 'vulntrace',
    source: 'osv.dev (simulated)',
    engineVersion: '0.1.0',
    sourceRecordId: 'OSV-SIMULATED-0001',
    collectedAt: T0,
  },
  affectedEntities: [
    { kind: 'software_package', id: 'pkg:lodash@4.17.20', label: 'lodash@4.17.20' },
    { kind: 'asset', id: 'ast_storefront_api', label: 'storefront-api' },
  ],
  evidenceIds: ['evd_simulated_0001'],
  detectedAt: T0,
  status: 'triaged',
  remediationId: null,
  dedupKey: 'simulated:vulnerability:0001',
  correlationKey: 'cve-2021-23337@pkg:lodash@4.17.20',
  scanRunId: null,
  tags: ['simulated', 'dependency'],
  riskAssessmentId: null,
  exposureChainIds: [],
  details: { externalId: 'CVE-2021-23337', simulated: true },
  createdAt: T0,
  updatedAt: T0,
};

export const simulatedEvidence: Evidence[] = [
  {
    id: 'evd_simulated_0001',
    organizationId: 'org_simulated',
    kind: 'osv_record',
    title: 'Advisory record (simulated fixture)',
    summary: 'Simulated vulnerability record stating that the affected package version is in the range of the advisory.',
    contentHash: 'simulated00000000000000000000000000000000000000000000000000000000',
    provenance: {
      engine: 'vulntrace',
      source: 'osv.dev (simulated)',
      sourceRecordId: 'OSV-SIMULATED-0001',
      integration: 'simulated fixture',
    },
    verification: 'verified',
    data: { simulated: true },
    relatedFindingIds: ['fnd_simulated_0001'],
    scanRunId: null,
    collectedAt: T0,
    createdAt: T0,
  },
  {
    id: 'evd_simulated_0002',
    organizationId: 'org_simulated',
    kind: 'derived',
    title: 'Dependency path (simulated fixture)',
    summary: 'Simulated dependency path showing the application depends on the affected package version.',
    contentHash: 'simulated00000000000000000000000000000000000000000000000000000001',
    provenance: { engine: 'vulntrace', source: 'derived from lockfile (simulated)', integration: 'simulated fixture' },
    verification: 'inferred',
    data: { simulated: true, path: ['storefront-api', 'lodash@4.17.20'] },
    relatedFindingIds: ['fnd_simulated_0001'],
    scanRunId: null,
    collectedAt: T0,
    createdAt: T0,
  },
];

const simulatedScore = scoreFinding({
  finding: simulatedFinding,
  entityContext: {
    ast_storefront_api: { assetCriticality: 'high', internetExposed: true, inExposureChain: true },
  },
});

/** Same shape as a persisted RiskAssessment, with simulated ids. */
export const simulatedAssessment = {
  ...simulatedScore,
  verification: simulatedFinding.verification,
};

export const simulatedGraph: GraphSnapshot = {
  organizationId: 'org_simulated',
  generatedAt: T0,
  nodes: [
    { ref: { kind: 'asset', id: 'ast_storefront_api', label: 'storefront-api' }, label: 'storefront-api', kind: 'asset', criticality: 'high', findingCount: 1 },
    { ref: { kind: 'asset', id: 'ast_billing_db', label: 'billing-db' }, label: 'billing-db', kind: 'asset', criticality: 'critical', findingCount: 0 },
    { ref: { kind: 'identity', id: 'idn_build_runner', label: 'ci-build-runner' }, label: 'ci-build-runner', kind: 'identity', criticality: null, findingCount: 0 },
    { ref: { kind: 'software_package', id: 'pkg:lodash@4.17.20', label: 'lodash@4.17.20' }, label: 'lodash@4.17.20', kind: 'software_package', criticality: null, findingCount: 1 },
  ],
  edges: [
    {
      id: 'rel_simulated_1',
      organizationId: 'org_simulated',
      type: 'runs_on',
      from: { kind: 'software_package', id: 'pkg:lodash@4.17.20' },
      to: { kind: 'asset', id: 'ast_storefront_api', label: 'storefront-api' },
      verification: 'verified',
      knowledge: 'fact',
      confidence: 0.95,
      evidenceIds: ['evd_simulated_0001'],
      hypothetical: false,
      dedupKey: 'simulated:rel:1',
      attributes: {},
      createdAt: T0,
      updatedAt: T0,
    },
    {
      id: 'rel_simulated_2',
      organizationId: 'org_simulated',
      type: 'hosts',
      from: { kind: 'asset', id: 'ast_storefront_api', label: 'storefront-api' },
      to: { kind: 'asset', id: 'ast_billing_db', label: 'billing-db' },
      verification: 'inferred',
      knowledge: 'inference',
      confidence: 0.7,
      evidenceIds: [],
      hypothetical: false,
      dedupKey: 'simulated:rel:2',
      attributes: {},
      createdAt: T0,
      updatedAt: T0,
    },
    {
      id: 'rel_simulated_3',
      organizationId: 'org_simulated',
      type: 'can_access',
      from: { kind: 'identity', id: 'idn_build_runner', label: 'ci-build-runner' },
      to: { kind: 'asset', id: 'ast_storefront_api', label: 'storefront-api' },
      verification: 'hypothetical',
      knowledge: 'hypothesis',
      confidence: 0.4,
      evidenceIds: [],
      hypothetical: true,
      dedupKey: 'simulated:rel:3',
      attributes: {},
      createdAt: T0,
      updatedAt: T0,
    },
  ],
};
