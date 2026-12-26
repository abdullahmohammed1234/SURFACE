import type { EngineId, VerificationStatus } from '../domain/enums.js';
import type { OrganizationId, ScanRunId } from '../domain/ids.js';
import type { EngineResult } from '../engines/contracts.js';
import type { Evidence } from '../domain/evidence.js';
import type { Finding } from '../domain/finding.js';
import type { ExposureChain, GraphSnapshot, Relationship } from '../domain/graph.js';
import type { RiskAssessment } from '../domain/risk.js';

/** An unresolved entity name or identifier proposed by an engine. */
export interface EntityCandidate {
  kind: 'asset' | 'identity' | 'software_package' | 'vulnerability';
  /** Stable identifier when known (purl, CVE, email, hostname). */
  identifier: string | null;
  label: string;
  /** Optional attributes used when SURFACE creates a new entity. */
  attributes?: Record<string, unknown>;
}

export type EntityResolutionOutcome =
  | { status: 'matched'; entityId: string; kind: EntityCandidate['kind']; score: number; method: 'exact_id' | 'normalized_id' | 'alias' }
  | { status: 'created'; entityId: string; kind: EntityCandidate['kind'] }
  | { status: 'ambiguous'; candidates: Array<{ entityId: string; kind: string; label: string; score: number }> }
  | { status: 'rejected'; reason: string };

/** Resolves entities across engines so that one real thing is one node. */
export interface EntityResolver {
  resolve(organizationId: OrganizationId, candidate: EntityCandidate): Promise<EntityResolutionOutcome>;
}

export interface DuplicateGroup {
  dedupKey: string;
  keptFindingId: string;
  mergedFindingIds: string[];
  /** Engines whose drafts merged into the kept finding. */
  engines: EngineId[];
}

export interface DuplicateDecision {
  duplicate: boolean;
  dedupKey: string;
  existingFindingId?: string;
  reason: string;
}

export interface CorrelationGroup {
  correlationKey: string;
  findingIds: string[];
  /** The finding that represents the group in prioritization. */
  representativeFindingId: string;
  rationale: string;
}

export interface IngestRequest {
  organizationId: OrganizationId;
  scanRunId: ScanRunId;
  results: EngineResult[];
}

export interface IngestSummary {
  scanRunId: ScanRunId;
  acceptedFindings: Finding[];
  acceptedRelationships: Relationship[];
  acceptedEvidence: Evidence[];
  duplicates: DuplicateGroup[];
  correlationGroups: CorrelationGroup[];
  rejected: Array<{ engine: EngineId; reason: string; draftTitle: string }>;
  warnings: string[];
}

export interface ChainConstructionRequest {
  organizationId: OrganizationId;
  /** Maximum edges in a chain. Limits combinatorial growth. */
  maxDepth?: number;
  maxChains?: number;
}

export interface ChainConstructionResult {
  chains: ExposureChain[];
  skipped: Array<{ reason: string }>;
}

/**
 * SURFACE Unified Intelligence Core.
 *
 * Responsibilities:
 * - Entity resolution: map engine drafts onto canonical organization entities.
 * - Relationship normalization: validate kinds, deduplicate edges, merge evidence.
 * - Duplicate finding handling: deterministic `dedupKey` grouping, never silent loss.
 * - Evidence provenance: every finding keeps traceable evidence ids.
 * - Exposure chain construction: connect findings and edges into explainable paths.
 * - Confidence tracking: combine confidence of parts without inflating it.
 */
export interface IntelligenceCore {
  ingest(request: IngestRequest): Promise<IngestSummary>;
  findDuplicates(organizationId: OrganizationId, draft: { dedupKey: string }): Promise<DuplicateDecision>;
  buildCorrelationGroups(organizationId: OrganizationId, findings: Finding[]): CorrelationGroup[];
  buildExposureChains(request: ChainConstructionRequest): Promise<ChainConstructionResult>;
  getGraph(organizationId: OrganizationId): Promise<GraphSnapshot>;
  /** Lowest verification level across a set of statuses (hypothetical < unverified < inferred < verified). */
  combineVerification(statuses: VerificationStatus[]): VerificationStatus;
  /** Combine confidence values for a chain. Product of independent parts, rounded to 3 decimals. */
  combineConfidence(values: number[]): number;
}

/** Contract of the Exposure Prioritization Engine. */
export interface PrioritizedItem {
  subjectType: 'finding' | 'exposure_chain';
  subjectId: string;
  assessment: RiskAssessment;
  /** 1-based position after ranking. */
  rank: number;
  /** True when the finding is correlated with a higher-ranked finding and does not add score. */
  correlatedWith: string | null;
}

export interface PrioritizationInput {
  organizationId: OrganizationId;
  findings: Finding[];
  chains: ExposureChain[];
  relationships: Relationship[];
  /** Context keyed by entity id: asset criticality, internet exposure and so on. */
  entityContext: Record<string, EntityRiskContext>;
  algorithmVersion?: string;
}

export interface EntityRiskContext {
  assetCriticality?: 'critical' | 'high' | 'medium' | 'low';
  internetExposed?: boolean;
  privileged?: boolean;
  /** True when the entity is part of a verified exposure chain. */
  inExposureChain?: boolean;
}

export interface PrioritizationResult {
  items: PrioritizedItem[];
  correlationGroups: CorrelationGroup[];
  algorithmVersion: string;
}

export interface WhatIfRemediationRequest {
  organizationId: OrganizationId;
  /** Findings the user simulates as fixed. */
  remediatedFindingIds: string[];
  /** Chains the user simulates as broken. */
  remediatedChainIds?: string[];
  input: Omit<PrioritizationInput, 'organizationId'>;
}

export interface WhatIfRemediationResult {
  before: PrioritizationResult;
  after: PrioritizationResult;
  resolvedChains: string[];
  remainingChains: string[];
  /** Change in the maximum remaining score. Negative means risk went down. */
  maxScoreDelta: number;
  removedItems: Array<{ subjectType: string; subjectId: string; score: number }>;
}

export interface ExposurePrioritizationEngine {
  readonly algorithmVersion: string;
  prioritize(input: PrioritizationInput): PrioritizationResult;
  simulateRemediation(request: WhatIfRemediationRequest): WhatIfRemediationResult;
}
