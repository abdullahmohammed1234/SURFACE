import type {
  Asset,
  Evidence,
  ExposureChain,
  Finding,
  RemediationStatus,
  RiskAssessment,
  RiskFactor,
  Relationship,
  ScanRun,
  Severity,
  VerificationStatus,
} from '@surface/shared';

export interface MeResponse {
  user: { id: string; email: string; displayName: string };
  organization: { id: string; name: string; slug: string; createdAt: string; updatedAt: string };
  role: string;
  // Fields below are only present on the /auth/me response.
}

export interface StoredAssessment extends RiskAssessment {
  sourceFindingIds: string[];
  previousScore: number | null;
}

export interface FindingWithAssessment extends Finding {
  assessment: StoredAssessment | null;
}

export interface ScanCoverage {
  complete: boolean;
  declared: number;
  exact: number;
  skippedRanges: number;
  transitiveUnknown: boolean;
  note: string;
  gaps?: string[];
  provided?: unknown;
  mode?: string;
  categories?: string[];
  domains?: string[];
  fullOrganization?: boolean;
  scopeSource?: string;
  preservedOutOfScope?: number;
}

export interface ScanSummary {
  format?: string;
  rootName?: string | null;
  rootVersion?: string | null;
  fileName?: string;
  coverage?: ScanCoverage;
  warnings?: string[];
  errors?: string[];
  sourceUrl?: string | null;
  staleFindingsResolved?: number;
  skippedChains?: number;
  referenceDate?: string | null;
  counts?: {
    users?: number;
    roles?: number;
    permissions?: number;
    assignments?: number;
    assets?: number;
    services?: number;
    relationships?: number;
    paths?: number;
    pathsStored?: number;
    observations?: number;
    domains?: number;
    findings?: number;
    inserted?: number;
    updated?: number;
    reopened?: number;
    staleResolved?: number;
    preservedOutOfScope?: number;
    byCategory?: Record<string, number>;
    byRecordType?: Record<string, number>;
  };
  fileHash?: string;
  pathSummary?: { total?: number; potential?: number; incomplete?: number; truncated?: boolean };
  assetId?: string;
  assetName?: string;
  directPackages?: number;
  transitivePackages?: number;
  partial?: boolean;
}

export interface ScanRunRecord extends ScanRun {
  sourceFile: string | null;
  sourceHash: string | null;
  packageCount: number;
  durationMs: number | null;
  summary: ScanSummary;
}

export interface ScanPackageRow {
  packageId: string;
  name: string;
  version: string | null;
  ecosystem: string | null;
  purl: string | null;
  direct: boolean;
  depth: number;
  dependencyPath: string[];
  findingCount: number;
  highestSeverity: Severity | null;
}

export interface PriorityChain {
  id: string;
  title: string;
  summary: string;
  verification: VerificationStatus;
  confidence: number;
  nodeCount: number;
  findingIds: string[];
  nodes: ExposureChain['nodes'];
  edges: ExposureChain['edges'];
  engines?: string[];
}

export interface PriorityItem {
  rank: number;
  subjectType: 'finding' | 'exposure_chain';
  subjectId: string;
  correlatedWith: string | null;
  assessment: StoredAssessment;
  finding?: Finding;
  chain?: PriorityChain;
}

export interface PriorityResponse {
  algorithmVersion: string;
  total: number;
  items: PriorityItem[];
}

export interface VulnerabilityRecord {
  id: string;
  organizationId: string;
  primaryId: string;
  externalIds: { cve: string[]; osv: string[]; nvd: string[]; ghsa: string[] };
  title: string;
  description: string;
  severity: Severity;
  cvss: { baseScore: number; vector: string; version: string } | null;
  severitySource: string;
  affectedRanges: Array<{ packageName: string; ecosystem: string; ranges: string[] }>;
  fixedVersion: string | null;
  references: Array<{ type: string; url: string }>;
  sourceUrl: string;
  publishedAt: string | null;
  modifiedAt: string | null;
}

export interface FindingDetailResponse {
  finding: Finding;
  evidence: Evidence[];
  assessment: StoredAssessment | null;
  vulnerability: VulnerabilityRecord | null;
  relationships: Relationship[];
  asset: Asset | null;
  assetAssessment: StoredAssessment | null;
  assetHistory: StoredAssessment[];
  chains: Array<ExposureChain & { assessment: StoredAssessment | null }>;
}

export interface WhatIfItemView {
  subjectType: 'finding' | 'exposure_chain';
  subjectId: string;
  title: string;
  score: number;
  severity: Severity;
  confidence: number;
  rank: number;
  verification: VerificationStatus;
  correlatedWith: string | null;
  factors: RiskFactor[];
}

export interface WhatIfFactorChange {
  code: string;
  label: string;
  beforeValue: number;
  afterValue: number;
  explanation: string;
}

export interface WhatIfResponse {
  algorithmVersion: string;
  simulatedOnly: true;
  targets: { findingIds: string[]; packageIds: string[] };
  before: { items: WhatIfItemView[]; maxScore: number; totalScore: number };
  after: { items: WhatIfItemView[]; maxScore: number; totalScore: number };
  removedFindings: Array<{ findingId: string; title: string; score: number }>;
  resolvedChains: Array<{ chainId: string; title: string }>;
  remainingChains: Array<{ chainId: string; title: string }>;
  changed: Array<{
    subjectType: string;
    subjectId: string;
    title: string;
    beforeScore: number;
    afterScore: number;
    delta: number;
    changedFactors: WhatIfFactorChange[];
  }>;
  assetImpact: Array<{ assetId: string; name: string; beforeScore: number; afterScore: number; delta: number }>;
  remainingExposure: { openFindings: number; remainingChains: number };
  maxScoreDelta: number;
  totalScoreDelta: number;
  notes: string[];
}

export interface AssetRiskResponse {
  asset: Asset;
  assessment: StoredAssessment | null;
  history: StoredAssessment[];
  findings: FindingWithAssessment[];
  openFindings: number;
}

export interface AssetUpdateResponse {
  asset: Asset;
  changed: string[];
  riskRecalculated: boolean;
  assessment: StoredAssessment | null;
  previousAssessment: StoredAssessment | null;
  history: StoredAssessment[];
}

export interface ScanGraphNode {
  id: string;
  kind: 'asset' | 'package';
  label: string;
  name: string;
  version: string | null;
  purl: string | null;
  direct: boolean;
  depth: number | null;
  dependencyPath: string[];
  vulnerable: boolean;
  findingCount: number;
  highestSeverity: Severity | null;
  findingIds: string[];
  advisoryIds: string[];
  fixedVersions: string[];
}

export interface ScanGraphEdge {
  id: string;
  source: string;
  target: string;
  type: 'depends_on';
  evidenceIds: string[];
}

export interface ScanGraphAdvisory {
  osvId: string;
  title: string;
  severity: Severity;
  fixedVersion: string | null;
  sourceUrl: string | null;
  affectedPurls: string[];
}

export interface ScanDependencyGraph {
  scanRunId: string;
  engine: string;
  nodes: ScanGraphNode[];
  edges: ScanGraphEdge[];
  advisories: ScanGraphAdvisory[];
  truncated: boolean;
  limit: number;
  totalPackages: number;
  totalEdges: number;
  note: string;
}

export interface PrivilegeModelUser {
  id: string;
  principal: string;
  displayName: string | null;
  email: string | null;
  type: string;
  status: string;
  department: string | null;
  lastActiveAt: string | null;
  roles: Array<{ id: string; name: string; assignmentId: string; scope: string | null; assignedAt: string | null }>;
}

export interface PrivilegeModelRole {
  id: string;
  externalId: string | null;
  name: string;
  description: string | null;
  lastUsedAt: string | null;
  permissions: Array<{ id: string; key: string; resource: string; action: string; description: string | null }>;
  assignedUserCount: number;
  assignedUserIds: string[];
}

export interface PrivilegeModelResponse {
  users: PrivilegeModelUser[];
  roles: PrivilegeModelRole[];
  permissions: Array<{ id: string; externalId: string; key: string; resource: string; action: string; description: string | null }>;
  assignments: Array<{ id: string; externalId: string; identityId: string; roleId: string; scope: string | null; assignedAt: string | null }>;
  counts: {
    users: number;
    roles: number;
    permissions: number;
    assignments: number;
    disabledUsers: number;
    serviceAccounts: number;
    unassignedRoles: number;
    wildcardPermissions: number;
  };
  latestImport: ScanRunRecord | null;
  rules: { version: string; dormantRoleDays: number; broadSensitiveGrantThreshold: number };
}

export interface OverviewResponse {
  organizationId: string;
  algorithmVersion: string;
  latestScan: ScanRunRecord | null;
  metrics: {
    assets: number;
    scans: number;
    packagesAnalyzed: number;
    packagesInLatestScan: number;
    vulnerablePackages: number;
    findingsOpen: number;
    findingsVerified: number;
    findingsInferred: number;
    findingsResolved: number;
    findingsTotal: number;
    chains: number;
    assessments: number;
    usersInAccessModel: number;
    rolesInAccessModel: number;
    ghostprintObservations?: number;
    ghostprintDomains?: number;
    ghostprintFindingsOpen?: number;
  };
  severityDistribution: Record<string, number>;
  riskDistribution: Record<string, number>;
  openByEngine: Record<string, number>;
  openByVerification: Record<string, number>;
  openByCategory: Record<string, number>;
  latestAssessmentAt: string | null;
  topPriorities: PriorityItem[];
}

// ------------------------------- GHOSTPRINT --------------------------------

export interface GhostprintRule {
  id: string;
  code: string;
  name: string;
  description: string;
  requiredEvidence: string;
  conditions: string;
  severity: Severity;
  severityNote: string;
  confidenceCalculation: string;
  remediation: string;
  limitations: string[];
}

export interface GhostprintRulesResponse {
  version: string;
  rules: GhostprintRule[];
  recordTypes: string[];
  categories: Record<string, string>;
  collectionMethods: string[];
}

export interface GhostprintObservationRecord {
  id: string;
  fingerprint: string;
  externalId: string | null;
  recordType: string;
  category: string;
  domain: string;
  assetId: string | null;
  relatedAssetIds: string[];
  source: string;
  sourceUrl: string | null;
  observedAt: string;
  referenceDate: string;
  description: string;
  evidence: string;
  metadata: Record<string, unknown>;
  confidence: number | null;
  collectionMethod: string;
  findingId: string | null;
  scanRunId: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface GhostprintObservationsResponse {
  items: GhostprintObservationRecord[];
  total: number;
  limit: number;
  offset: number;
}

export interface GhostprintOverview {
  domains: string[];
  observations: {
    total: number;
    byCategory: Record<string, number>;
    byRecordType: Record<string, number>;
    byDomain: Array<{ domain: string; observations: number; openFindings: number }>;
    latestObservedAt: string | null;
    confidenceDistribution: Record<string, number>;
  };
  findings: {
    total: number;
    open: number;
    resolved: number;
    autoResolved: number;
    bySeverity: Record<string, number>;
    byRule: Record<string, number>;
  };
  latestImport: {
    observations: number;
    referenceDate: string | null;
    observedAt: string | null;
    complete: boolean | null;
    gaps: number;
    mode: string | null;
    categories: string[];
    domains: string[];
    fullOrganization: boolean | null;
    preservedOutOfScope: number | null;
    unassessedFindings: number;
  } | null;
}

export interface GhostprintModelResponse extends Omit<GhostprintOverview, 'latestImport'> {
  organizationId: string;
  simulation: false;
  latestImport: ScanRunRecord | null;
  rules: { version: string; count: number };
  limits: Record<string, number>;
  disclaimer: string;
}

// ------------------------------- ATTACKMAP --------------------------------

export interface AttackmapAsset {
  externalId: string;
  assetId: string;
  name: string;
  type: string;
  criticality: string;
  environment: string | null;
  owner: string | null;
  internetExposed: boolean | null;
  description: string | null;
  effectiveInternetExposed: boolean;
  sourceFile: string | null;
  sourceHash: string | null;
}

export interface AttackmapService {
  id: string;
  externalId: string;
  name: string;
  serviceType: string;
  hostAssetId: string;
  hostAssetName: string | null;
  port: number | null;
  protocol: string | null;
  exposure: string | null;
  description: string | null;
  sourceFile: string | null;
  sourceHash: string | null;
}

export interface AttackmapRelationshipView {
  id: string;
  type: string;
  from: { kind: string; id: string; label?: string };
  to: { kind: string; id: string; label?: string };
  verification: VerificationStatus;
  confidence: number;
  provenance: string;
  evidenceIds: string[];
  derivedFromServiceHost: boolean;
  dedupKey: string;
}

export type AttackmapSimulationAction = 'remove_relationship' | 'restrict_assignment' | 'fix_vulnerability' | 'remove_exposure' | 'isolate_service';

export interface AttackmapModelResponse {
  organizationId: string;
  simulation: false;
  assets: AttackmapAsset[];
  services: AttackmapService[];
  relationships: AttackmapRelationshipView[];
  counts: {
    assets: number;
    services: number;
    relationships: number;
    internetExposedAssets: number;
    internetExposedServices: number;
    relationshipsByType: Record<string, number>;
  };
  graph: { organizationId: string; nodes: Array<{
    ref: { kind: string; id: string; label?: string };
    label: string;
    kind: string;
    criticality: string | null;
    findingCount: number;
    engines?: string[];
  }>; edges: Relationship[]; generatedAt: string };
  latestImport: ScanRunRecord | null;
  rules: { pathRulesVersion: string; algorithmVersion: string; relationshipTypes: string[]; serviceExposures: string[] };
  limits: { import: Record<string, number>; path: Record<string, number> };
  simulationActions: AttackmapSimulationAction[];
  disclaimer: string;
}

export interface AttackmapPathEdge {
  relationshipId: string | null;
  relationshipKey: string;
  type: string;
  from: { kind: string; id: string; label?: string };
  to: { kind: string; id: string; label?: string };
  fromLabel: string;
  toLabel: string;
  verification: VerificationStatus;
  confidence: number;
  evidenceIds: string[];
  provenance: string;
  assumption: string;
}

export interface AttackmapSupportingFinding {
  findingId: string;
  title: string;
  engine: string;
  category: string;
  severity: Severity;
  verification: VerificationStatus;
  confidence: number;
  riskScore: number | null;
  riskBand: string | null;
  evidenceIds: string[];
  advisoryIds: string[];
  cveIds: string[];
  packageName: string | null;
  packageVersion: string | null;
  packagePurl: string | null;
  fixedVersion: string | null;
  recommendation: string | null;
  ruleCode: string | null;
  ruleFacts: Record<string, unknown> | null;
}

export interface AttackmapRemediation {
  action: AttackmapSimulationAction;
  targetId: string;
  label: string;
  description: string;
  simulationOnly: true;
}

export interface AttackmapPathView {
  pathId: string;
  dedupKey: string;
  pathType: string;
  title: string;
  description: string;
  status: 'potential' | 'incomplete';
  verification: VerificationStatus;
  confidence: number;
  severity: Severity;
  pathLength: number;
  entry: { kind: string; id: string; label?: string };
  destination: { kind: string; id: string; label?: string };
  nodes: Array<{ kind: string; id: string; label?: string }>;
  edges: AttackmapPathEdge[];
  affectedEntities: Array<{ kind: string; id: string; label?: string }>;
  supportingFindings: AttackmapSupportingFinding[];
  evidenceIds: string[];
  assumptions: string[];
  missingConditions: string[];
  remediation: AttackmapRemediation[];
  context: {
    highestFindingSeverity: Severity | null;
    supportingRiskScores: Array<{ findingId: string; title: string; riskScore: number | null; riskBand: string | null }>;
    assetCriticality: string | null;
    internetExposed: boolean;
    privileged: boolean;
    pathLength: number;
    evidenceConfidence: number;
  };
  assessment: {
    score: number;
    severity: Severity;
    confidence: number;
    factors: Array<{ code: string; label: string; value: number; explanation: string }>;
    explanation: string;
    algorithmVersion: string;
    inputHash: string;
    verification: VerificationStatus;
  };
  disclaimer: string;
  persistedFindingId: string | null;
  persistedFindingStatus: string | null;
  riskScore: number;
}

export interface AttackmapPathSummary {
  total: number;
  byType: Record<string, number>;
  byStatus: Record<string, number>;
  byVerification: Record<string, number>;
  highestScore: number | null;
  entryPoints: number;
  destinations: number;
}

export interface AttackmapPathsResponse {
  simulation: false;
  generatedAt: string;
  paths: AttackmapPathView[];
  summary: AttackmapPathSummary;
  limits: Record<string, number>;
  truncated: boolean;
  limitedEntries: number;
  expansions: number;
  rules: { pathRulesVersion: string; algorithmVersion: string; riskAlgorithmVersion: string };
  disclaimer: string;
}

export interface AttackmapSimulationResponse {
  simulation: true;
  generatedAt: string;
  action: { action: AttackmapSimulationAction; targetId: string; label: string; description: string };
  before: { paths: AttackmapPathView[]; summary: AttackmapPathSummary; truncated: boolean; limitedEntries: number; expansions: number };
  after: { paths: AttackmapPathView[]; summary: AttackmapPathSummary; truncated: boolean; limitedEntries: number; expansions: number };
  eliminated: AttackmapPathView[];
  remaining: AttackmapPathView[];
  scoreChanges: Array<{ pathId: string; title: string; beforeScore: number; afterScore: number; delta: number }>;
  unresolvedFindings: Array<{ findingId: string; title: string; engine: string; severity: string; status: string; reason: string }>;
  assumptions: string[];
  rules: { pathRulesVersion: string; algorithmVersion: string; riskAlgorithmVersion: string };
  note: string;
}

export type { RemediationStatus, Severity, VerificationStatus };
