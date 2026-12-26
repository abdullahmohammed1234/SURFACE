import type {
  FindingCategory,
  EngineId,
  KnowledgeStatus,
  RemediationStatus,
  Severity,
  VerificationStatus,
} from './enums.js';
import type {
  EvidenceId,
  ExposureChainId,
  FindingId,
  IsoDateTime,
  OrganizationId,
  RemediationId,
  RiskAssessmentId,
  ScanRunId,
} from './ids.js';
import type { EntityRef } from './entities.js';
import { knowledgeStatusFromVerification } from './enums.js';

/**
 * Where a finding came from. Provenance is mandatory on every finding.
 */
export interface FindingSource {
  engine: EngineId;
  /** External data source, for example `osv.dev`, `nvd.nist.gov` or `manual`. */
  source: string;
  /** Version of the engine that produced the finding. */
  engineVersion: string;
  sourceRecordId?: string;
  sourceUrl?: string;
  collectedAt: IsoDateTime;
}

/**
 * A normalized security finding. Every engine emits findings in this shape,
 * and the Intelligence Core stores only this shape. Presentation code reads
 * findings; engines never write to presentation code.
 */
export interface Finding {
  id: FindingId;
  organizationId: OrganizationId;
  category: FindingCategory;
  title: string;
  description: string;
  severity: Severity;
  /** Probability that the finding is real, from 0 to 1. Independent of severity. */
  confidence: number;
  verification: VerificationStatus;
  knowledge: KnowledgeStatus;
  source: FindingSource;
  affectedEntities: EntityRef[];
  evidenceIds: EvidenceId[];
  detectedAt: IsoDateTime;
  /** Remediation workflow state. */
  status: RemediationStatus;
  remediationId: RemediationId | null;
  /**
   * Stable key used to detect duplicate findings from the same or different
   * engines. Derived from the category, primary external id and primary entity.
   */
  dedupKey: string;
  /**
   * Findings that share a correlation key describe the same underlying
   * weakness. Prioritization collapses them so correlated findings are not
   * counted twice.
   */
  correlationKey: string | null;
  scanRunId: ScanRunId | null;
  tags: string[];
  riskAssessmentId: RiskAssessmentId | null;
  exposureChainIds: ExposureChainId[];
  /** Data that supports the finding, kept small enough for list views. */
  details: Record<string, unknown>;
  createdAt: IsoDateTime;
  updatedAt: IsoDateTime;
}

/** Input shape for engines and ingestion. The Core assigns ids, keys and timestamps. */
export type FindingDraft = Omit<
  Finding,
  | 'id'
  | 'organizationId'
  | 'knowledge'
  | 'evidenceIds'
  | 'detectedAt'
  | 'remediationId'
  | 'riskAssessmentId'
  | 'exposureChainIds'
  | 'createdAt'
  | 'updatedAt'
  | 'status'
  | 'tags'
  | 'details'
  | 'dedupKey'
  | 'correlationKey'
  | 'scanRunId'
> & {
  /** Local evidence keys that the engine supplied with its result. */
  evidenceRefs?: string[];
  detectedAt?: IsoDateTime;
  status?: Finding['status'];
  tags?: string[];
  details?: Record<string, unknown>;
  /** Optional. When omitted, the Core builds the key from category, external id and primary entity. */
  dedupKey?: string;
  correlationKey?: string | null;
  scanRunId?: ScanRunId | null;
};

/** Add the derived knowledge status to a finding draft. */
export function withDerivedKnowledge(draft: FindingDraft): FindingDraft & { knowledge: KnowledgeStatus } {
  return { ...draft, knowledge: knowledgeStatusFromVerification(draft.verification) };
}
