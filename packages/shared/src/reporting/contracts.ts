import type { Finding } from '../domain/finding.js';
import type { ExposureChain } from '../domain/graph.js';
import type { RiskAssessment } from '../domain/risk.js';
import type { IsoDateTime, OrganizationId } from '../domain/ids.js';

export type ReportFormat = 'json' | 'markdown';

export interface ReportRequest {
  organizationId: OrganizationId;
  format: ReportFormat;
  generatedByUserId: string;
  /** Only include findings with detectedAt inside the range when given. */
  from?: IsoDateTime;
  to?: IsoDateTime;
  includeSimulatedData: boolean;
}

export interface ReportFindingEntry {
  finding: Finding;
  assessment: RiskAssessment | null;
  /** Optional short remediation recommendation derived from stored finding details. */
  recommendation?: string | null;
}

export interface ReportChainEntry {
  chain: ExposureChain;
  assessment: RiskAssessment | null;
}

/** One scan or import run, including gaps and failures. Coverage is never hidden. */
export interface ReportCoverageEntry {
  scanId: string;
  engine: string;
  status: string;
  sourceFile: string | null;
  createdAt: IsoDateTime;
  finishedAt: IsoDateTime | null;
  findingsProduced: number;
  durationMs: number | null;
  assetName: string | null;
  /** Engine-reported coverage or import completeness summary. */
  coverage: Record<string, unknown> | null;
  stats: Record<string, number>;
  warnings: string[];
  errors: string[];
}

export interface ReportExposureEntry {
  rank: number;
  subjectType: 'finding' | 'exposure_chain';
  subjectId: string;
  title: string;
  engine: string | null;
  score: number;
  riskBand: string;
  findingSeverity: string | null;
  verification: string;
  confidence: number;
  status: string | null;
}

export interface ReportAssetEntry {
  assetId: string;
  name: string;
  type: string;
  criticality: string;
  context: { internetExposed: boolean; privileged: boolean; businessImpact: string | null } | null;
  score: number | null;
  riskBand: string | null;
  previousScore: number | null;
  openFindings: number;
  engines: string[];
  findings: Array<{
    id: string;
    title: string;
    engine: string;
    severity: string;
    verification: string;
    status: string;
    riskScore: number | null;
  }>;
}

export interface ReportEvidenceEntry {
  id: string;
  kind: string;
  title: string;
  source: string;
  engine: string | null;
  sourceRecordId: string | null;
  sourceUrl: string | null;
  contentHash: string;
  verification: string;
  collectedAt: IsoDateTime;
  scanRunId: string | null;
}

export interface ReportRemediationEntry {
  subjectType: 'finding' | 'exposure_chain';
  subjectId: string;
  title: string;
  recommendation: string;
  fixedVersion?: string | null;
}

export interface ReportMethodology {
  algorithmVersion: string | null;
  summary: string;
  riskBands: Array<{ band: string; min: number }>;
  weights: Array<{ code: string; label: string; value: string }>;
  notes: string[];
}

export interface ReportExecutiveSummary {
  totalFindings: number;
  openFindings: number;
  closedFindings: number;
  verifiedFindings: number;
  inferredFindings: number;
  otherVerificationFindings: number;
  engineCounts: Record<string, number>;
  openBySeverity: Record<string, number>;
  riskDistribution: Record<string, number>;
  highestScore: number | null;
  assetsAffected: number;
  chainCount: number;
  openChainCount: number;
}

/** ATTACKMAP infrastructure section: imported model inventory and coverage. */
export interface ReportInfrastructureAssetEntry {
  externalId: string;
  assetId: string;
  name: string;
  type: string;
  environment: string | null;
  criticality: string;
  owner: string | null;
  internetExposed: boolean | null;
  effectiveInternetExposed: boolean;
  sourceFile: string | null;
  sourceHash: string | null;
}

export interface ReportInfrastructureServiceEntry {
  id: string;
  externalId: string;
  name: string;
  serviceType: string;
  hostAssetId: string;
  hostAssetName: string | null;
  port: number | null;
  protocol: string | null;
  exposure: string | null;
  sourceFile: string | null;
  sourceHash: string | null;
}

export interface ReportPathEdgeEntry {
  relationshipId: string | null;
  relationshipKey: string;
  type: string;
  fromLabel: string;
  toLabel: string;
  verification: string;
  confidence: number;
  provenance: string;
  evidenceIds: string[];
}

export interface ReportSupportingFindingEntry {
  findingId: string;
  title: string;
  engine: string;
  category: string;
  severity: string;
  verification: string;
  confidence: number;
  riskScore: number | null;
  riskBand: string | null;
  advisoryIds: string[];
  cveIds: string[];
  packageName: string | null;
  packageVersion: string | null;
  fixedVersion: string | null;
  recommendation: string | null;
  ruleCode: string | null;
  ruleFacts: Record<string, unknown> | null;
}

/** One modeled potential attack path. Never a confirmed incident. */
export interface ReportAttackPathEntry {
  pathId: string;
  title: string;
  pathType: string;
  status: string;
  verification: string;
  confidence: number;
  severity: string;
  riskScore: number;
  riskBand: string;
  entry: { kind: string; id: string; label: string };
  destination: { kind: string; id: string; label: string };
  pathLength: number;
  riskExplanation: string;
  nodes: Array<{ kind: string; id: string; label: string }>;
  edges: ReportPathEdgeEntry[];
  supportingFindings: ReportSupportingFindingEntry[];
  evidenceIds: string[];
  assumptions: string[];
  missingConditions: string[];
  remediation: Array<{ action: string; targetId: string; label: string }>;
  persistedFindingId: string | null;
}

export interface ReportInfrastructureSection {
  coverage: {
    imports: number;
    latestImportAt: IsoDateTime | null;
    latestStatus: string | null;
    complete: boolean | null;
    note: string | null;
    fileHash: string | null;
    fileName: string | null;
    unresolvedReferences: string[];
    skippedRelationships: number;
    pathsTruncated: boolean;
  };
  counts: {
    assets: number;
    services: number;
    relationships: number;
    internetExposedAssets: number;
    internetExposedServices: number;
    relationshipsByType: Record<string, number>;
  };
  assets: ReportInfrastructureAssetEntry[];
  services: ReportInfrastructureServiceEntry[];
  pathSummary: {
    total: number;
    byType: Record<string, number>;
    byStatus: Record<string, number>;
    byVerification: Record<string, number>;
    highestScore: number | null;
    truncated: boolean;
  };
  pathRulesVersion: string;
  disclaimer: string;
}

/** Optional read-only remediation simulation included only when explicitly requested. */
export interface ReportSimulationSection {
  simulated: true;
  action: { action: string; targetId: string; label: string; description: string };
  beforeCount: number;
  afterCount: number;
  eliminated: ReportAttackPathEntry[];
  remaining: ReportAttackPathEntry[];
  addedCount: number;
  scoreChanges: Array<{ pathId: string; title: string; beforeScore: number; afterScore: number; delta: number }>;
  unresolvedFindings: Array<{ findingId: string; title: string; engine: string; severity: string; reason: string }>;
  assumptions: string[];
  note: string;
}

/** GHOSTPRINT digital exposure section: authorized observations, coverage and rule findings. */
export interface ReportGhostprintSection {
  coverage: {
    imports: number;
    latestImportAt: IsoDateTime | null;
    latestStatus: string | null;
    complete: boolean | null;
    note: string | null;
    fileName: string | null;
    fileHash: string | null;
    referenceDate: string | null;
    gaps: string[];
    mode?: string | null;
    categories?: string[];
    domains?: string[];
    fullOrganization?: boolean | null;
    preservedOutOfScope?: number | null;
    latestAttemptStatus?: string | null;
  };
  counts: {
    observations: number;
    domains: number;
    byCategory: Record<string, number>;
    byRecordType: Record<string, number>;
    findingsOpen: number;
    findingsBySeverity: Record<string, number>;
    confidenceDistribution: Record<string, number>;
    autoResolvedFindings: number;
    unassessedFindings?: number;
  };
  rulesVersion: string;
  domains: Array<{ domain: string; observations: number; openFindings: number; categories: string[] }>;
  observations: Array<{
    recordType: string;
    category: string;
    domain: string;
    source: string;
    collectionMethod: string;
    observedAt: string;
    description: string;
    evidence: string;
    metadata: Record<string, unknown>;
    confidence: number | null;
    findingId: string | null;
  }>;
  findings: Array<{
    findingId: string;
    ruleCode: string;
    ruleName: string;
    title: string;
    severity: string;
    confidence: number;
    verification: string;
    status: string;
    domain: string;
    observationStatus: string;
    firstObservedAt: string | null;
    lastObservedAt: string | null;
    recommendation: string | null;
    limitations: string[];
    evidenceIds: string[];
    autoResolved?: boolean;
    staleReason?: string | null;
  }>;
  disclaimer: string;
}

export interface ReportDocument {
  title: string;
  organizationId: OrganizationId;
  generatedAt: IsoDateTime;
  generatedByUserId: string;
  algorithmVersion: string | null;
  summary: {
    findingCount: number;
    chainCount: number;
    bySeverity: Record<string, number>;
  };
  findings: ReportFindingEntry[];
  chains: ReportChainEntry[];
  /** True when any item in the report is simulated demo data. */
  containsSimulatedData: boolean;
  limitations: string[];
  // P2 additions. Optional so older report documents stay valid.
  executiveSummary?: ReportExecutiveSummary;
  coverage?: ReportCoverageEntry[];
  exposurePriorities?: ReportExposureEntry[];
  assets?: ReportAssetEntry[];
  evidence?: ReportEvidenceEntry[];
  remediation?: ReportRemediationEntry[];
  methodology?: ReportMethodology;
  // P3 additions (ATTACKMAP). Optional so older report documents stay valid.
  infrastructure?: ReportInfrastructureSection;
  attackPaths?: ReportAttackPathEntry[];
  simulation?: ReportSimulationSection;
  // P4 additions (GHOSTPRINT). Optional so older report documents stay valid.
  ghostprint?: ReportGhostprintSection;
}

export interface ReportGenerator {
  readonly format: ReportFormat;
  generate(document: ReportDocument): string;
}
