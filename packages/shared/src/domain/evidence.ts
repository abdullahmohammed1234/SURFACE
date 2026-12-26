import type { EngineId, EvidenceKind, VerificationStatus } from './enums.js';
import type { EvidenceId, FindingId, IsoDateTime, OrganizationId, ScanRunId } from './ids.js';

/**
 * Evidence provenance records how a piece of evidence was collected.
 * It lets an analyst check every claim back to its source.
 */
export interface EvidenceProvenance {
  engine: EngineId | null;
  source: string;
  sourceUrl?: string;
  sourceRecordId?: string;
  tool?: string;
  toolVersion?: string;
  integration?: string;
}

/**
 * Evidence is the raw support for findings and relationships. It is immutable
 * after creation; corrections are added as new evidence.
 */
export interface Evidence {
  id: EvidenceId;
  organizationId: OrganizationId;
  kind: EvidenceKind;
  title: string;
  summary: string;
  /** SHA-256 hex digest of `data`, computed on the server at ingestion. */
  contentHash: string;
  provenance: EvidenceProvenance;
  verification: VerificationStatus;
  /** Structured source data. Size is capped at ingestion. */
  data: Record<string, unknown>;
  relatedFindingIds: FindingId[];
  scanRunId: ScanRunId | null;
  collectedAt: IsoDateTime;
  createdAt: IsoDateTime;
}

/** Evidence supplied by an engine. The Core assigns the id and content hash. */
export type EvidenceDraft = Omit<Evidence, 'id' | 'organizationId' | 'contentHash' | 'createdAt' | 'relatedFindingIds'> & {
  /** Local key used by the engine to link findings in the same result. */
  localKey: string;
};
