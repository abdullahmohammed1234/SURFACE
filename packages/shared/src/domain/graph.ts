import type { KnowledgeStatus, RelationshipType, VerificationStatus } from './enums.js';
import type { EvidenceId, ExposureChainId, IsoDateTime, OrganizationId, RelationshipId, RiskAssessmentId } from './ids.js';
import type { EntityRef } from './entities.js';

/**
 * A normalized edge between two entities in the SURFACE graph.
 * `verification` and `confidence` state how sure SURFACE is that the edge exists.
 */
export interface Relationship {
  id: RelationshipId;
  organizationId: OrganizationId;
  type: RelationshipType;
  from: EntityRef;
  to: EntityRef;
  verification: VerificationStatus;
  knowledge: KnowledgeStatus;
  /** Probability that the relationship is true, from 0 to 1. */
  confidence: number;
  evidenceIds: EvidenceId[];
  /** True when the relationship is a modeled possibility, not an observation. */
  hypothetical: boolean;
  dedupKey: string;
  attributes: Record<string, string>;
  createdAt: IsoDateTime;
  updatedAt: IsoDateTime;
}

export type RelationshipDraft = Omit<
  Relationship,
  'id' | 'organizationId' | 'knowledge' | 'evidenceIds' | 'hypothetical' | 'dedupKey' | 'attributes' | 'createdAt' | 'updatedAt'
> & {
  /** Optional. When omitted, the Core builds the key from type, from and to. */
  dedupKey?: string;
  attributes?: Record<string, string>;
  evidenceRefs?: string[];
};

/**
 * A connected set of entities and relationships that shows how exposures
 * combine. A chain carries the lowest verification level of its parts:
 * a chain with any hypothetical edge is hypothetical as a whole.
 */
export interface ExposureChain {
  id: ExposureChainId;
  organizationId: OrganizationId;
  title: string;
  description: string;
  summary: string;
  /** Ordered entity path from entry point to highest-impact entity. */
  nodes: EntityRef[];
  edges: ChainEdge[];
  findingIds: string[];
  evidenceIds: EvidenceId[];
  verification: VerificationStatus;
  knowledge: KnowledgeStatus;
  confidence: number;
  riskAssessmentId: RiskAssessmentId | null;
  status: 'open' | 'acknowledged' | 'resolved';
  dedupKey: string;
  createdAt: IsoDateTime;
  updatedAt: IsoDateTime;
}

export interface ChainEdge {
  relationshipId: RelationshipId;
  from: EntityRef;
  to: EntityRef;
  type: RelationshipType;
  verification: VerificationStatus;
}

/** Read model of the organization graph, consumed by ATTACKMAP and the UI. */
export interface GraphSnapshot {
  organizationId: OrganizationId;
  nodes: GraphNode[];
  edges: Relationship[];
  generatedAt: IsoDateTime;
}

export interface GraphNode {
  ref: EntityRef;
  label: string;
  kind: EntityRef['kind'];
  criticality: string | null;
  findingCount: number;
  /** Engines that reported findings on this entity (empty when none or not computed). */
  engines?: string[];
}
