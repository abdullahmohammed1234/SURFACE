import {
  BaselinePrioritizationEngine,
  buildCorrelationKey,
  buildDedupKey,
  canonicalJson,
  knowledgeStatusFromVerification,
  stableHash,
} from '@surface/shared';
import type {
  ChainConstructionRequest,
  ChainConstructionResult,
  CorrelationGroup,
  DuplicateDecision,
  DuplicateGroup,
  EngineResult,
  EntityCandidate,
  EntityResolutionOutcome,
  EntityResolver,
  Evidence,
  Finding,
  FindingDraft,
  GraphSnapshot,
  IngestRequest,
  IngestSummary,
  IntelligenceCore,
  Relationship,
  RelationshipDraft,
  VerificationStatus,
} from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso, transaction } from '../db/database.js';
import { newId, sha256Hex } from '../lib/ids.js';
import { VERIFICATION_RANK, combinedConfidence, verificationRank, weakestVerification } from './verification.js';
import { buildChainsForOrganization } from './chains.js';

export { combinedConfidence, verificationRank, weakestVerification };
import {
  addFindingEvidence,
  collectGraphNodes,
  findFindingByDedupKey,
  findRelationshipByDedupKey,
  getFinding,
  insertEvidence,
  insertFinding,
  insertRelationship,
  listChains,
  listFindings,
  listRelationships,
  updateFindingOnDuplicate,
  updateRelationship,
} from './repository.js';

interface ResolvedEvidenceMap {
  byLocalKey: Map<string, string>;
}

function resolveEvidence(
  db: Db,
  organizationId: string,
  result: EngineResult,
  now: string,
  warnings: string[],
): ResolvedEvidenceMap {
  const byLocalKey = new Map<string, string>();
  const seenLocalData = new Map<string, string>();
  for (const draft of result.evidence) {
    const contentHash = sha256Hex(canonicalJson({ summary: draft.summary, data: draft.data }));
    // Same content inside one result = same evidence. Reuse the id.
    const existing = seenLocalData.get(contentHash);
    if (existing) {
      byLocalKey.set(draft.localKey, existing);
      continue;
    }
    const id = newId('evidence');
    const evidence: Evidence = {
      id,
      organizationId,
      kind: draft.kind,
      title: draft.title,
      summary: draft.summary,
      contentHash,
      provenance: draft.provenance,
      verification: draft.verification,
      data: draft.data,
      relatedFindingIds: [],
      scanRunId: draft.scanRunId ?? result.scanRunId,
      collectedAt: draft.collectedAt,
      createdAt: now,
    };
    insertEvidence(db, evidence);
    seenLocalData.set(contentHash, id);
    byLocalKey.set(draft.localKey, id);
  }
  for (const draft of result.evidence) {
    if (!byLocalKey.has(draft.localKey)) warnings.push(`Evidence "${draft.localKey}" could not be resolved.`);
  }
  return { byLocalKey };
}

function linkEvidenceRefs(refs: string[] | undefined, evidence: ResolvedEvidenceMap, warnings: string[], title: string): string[] {
  const ids: string[] = [];
  for (const ref of refs ?? []) {
    const id = evidence.byLocalKey.get(ref);
    if (id) ids.push(id);
    else warnings.push(`Finding "${title}" refers to missing evidence "${ref}". The reference was dropped.`);
  }
  return [...new Set(ids)];
}

function findingEntityIds(draft: FindingDraft): string[] {
  return draft.affectedEntities.map((e) => e.id).sort();
}

function normalizeFinding(
  organizationId: string,
  scanRunId: string,
  draft: FindingDraft,
  evidenceIds: string[],
  now: string,
): Finding {
  const dedupKey =
    draft.dedupKey ??
    buildDedupKey({
      category: draft.category,
      externalId: typeof draft.details?.externalId === 'string' ? draft.details.externalId : null,
      primaryEntityId: findingEntityIds(draft)[0] ?? null,
      title: draft.title,
    });
  const correlationKey =
    draft.correlationKey !== undefined
      ? draft.correlationKey
      : buildCorrelationKey({
          externalId: typeof draft.details?.externalId === 'string' ? draft.details.externalId : null,
          entityId: findingEntityIds(draft)[0] ?? null,
        });
  return {
    id: newId('finding'),
    organizationId,
    category: draft.category,
    title: draft.title,
    description: draft.description,
    severity: draft.severity,
    confidence: Math.min(1, Math.max(0, draft.confidence)),
    verification: draft.verification,
    knowledge: knowledgeStatusFromVerification(draft.verification),
    source: draft.source,
    affectedEntities: draft.affectedEntities,
    evidenceIds,
    detectedAt: draft.detectedAt ?? now,
    status: draft.status ?? 'open',
    remediationId: null,
    dedupKey,
    correlationKey,
    scanRunId: draft.scanRunId ?? scanRunId,
    tags: draft.tags ?? [],
    riskAssessmentId: null,
    exposureChainIds: [],
    details: draft.details ?? {},
    createdAt: now,
    updatedAt: now,
  };
}

function normalizeRelationship(
  organizationId: string,
  draft: RelationshipDraft,
  evidenceIds: string[],
  now: string,
): Relationship {
  const dedupKey = draft.dedupKey ?? `rel:${stableHash(`${draft.type}|${draft.from.kind}:${draft.from.id}|${draft.to.kind}:${draft.to.id}`)}`;
  return {
    id: newId('relationship'),
    organizationId,
    type: draft.type,
    from: draft.from,
    to: draft.to,
    verification: draft.verification,
    knowledge: knowledgeStatusFromVerification(draft.verification),
    confidence: Math.min(1, Math.max(0, draft.confidence)),
    evidenceIds,
    hypothetical: draft.verification === 'hypothetical',
    dedupKey,
    attributes: draft.attributes ?? {},
    createdAt: now,
    updatedAt: now,
  };
}

/** A resolver that only matches existing entities. P1 engines add creation rules. */
export class MatchOnlyEntityResolver implements EntityResolver {
  constructor(private readonly db: Db) {}

  async resolve(organizationId: string, candidate: EntityCandidate): Promise<EntityResolutionOutcome> {
    if (!candidate.identifier) return { status: 'rejected', reason: 'No identifier to match on.' };
    if (candidate.kind === 'asset') {
      const row = this.db
        .prepare('SELECT id FROM assets WHERE organization_id = ? AND (id = ? OR name = ?)')
        .get(organizationId, candidate.identifier, candidate.label) as { id: string } | undefined;
      if (row) return { status: 'matched', entityId: row.id, kind: 'asset', score: 1, method: 'exact_id' };
    }
    if (candidate.kind === 'identity') {
      const row = this.db
        .prepare('SELECT id FROM identities WHERE organization_id = ? AND (id = ? OR principal = ?)')
        .get(organizationId, candidate.identifier, candidate.identifier) as { id: string } | undefined;
      if (row) return { status: 'matched', entityId: row.id, kind: 'identity', score: 1, method: 'exact_id' };
    }
    if (candidate.kind === 'software_package') {
      const row = this.db
        .prepare('SELECT id FROM software_packages WHERE organization_id = ? AND (purl = ? OR name = ?) LIMIT 1')
        .get(organizationId, candidate.identifier, candidate.label) as { id: string } | undefined;
      if (row) return { status: 'matched', entityId: row.id, kind: 'software_package', score: 0.9, method: 'normalized_id' };
    }
    return { status: 'rejected', reason: `No existing ${candidate.kind} matches "${candidate.identifier}".` };
  }
}

/**
 * Baseline Intelligence Core (P0).
 *
 * Implemented now: evidence persistence with content hashes, finding
 * normalization, duplicate detection by `dedupKey`, evidence merging,
 * relationship deduplication, correlation groups, exposure chain construction
 * from connected components, and graph read model.
 *
 * P1 adds: entity auto-creation, fuzzy resolution and cross-engine inference.
 */
export class SurfaceIntelligenceCore implements IntelligenceCore {
  private readonly prioritization = new BaselinePrioritizationEngine();

  constructor(private readonly db: Db) {}

  async findDuplicates(organizationId: string, draft: { dedupKey: string }): Promise<DuplicateDecision> {
    const existing = findFindingByDedupKey(this.db, organizationId, draft.dedupKey);
    if (existing) {
      return { duplicate: true, dedupKey: draft.dedupKey, existingFindingId: existing.id, reason: 'A finding with the same dedupKey exists in this organization.' };
    }
    return { duplicate: false, dedupKey: draft.dedupKey, reason: 'No existing finding has this dedupKey.' };
  }

  buildCorrelationGroups(_organizationId: string, findings: Finding[]): CorrelationGroup[] {
    return this.prioritization.prioritize({
      organizationId: _organizationId,
      findings,
      chains: [],
      relationships: [],
      entityContext: {},
    }).correlationGroups;
  }

  combineVerification(statuses: VerificationStatus[]): VerificationStatus {
    return weakestVerification(statuses);
  }

  combineConfidence(values: number[]): number {
    return combinedConfidence(values);
  }

  async ingest(request: IngestRequest): Promise<IngestSummary> {
    const { organizationId, scanRunId, results } = request;
    const warnings: string[] = [];
    const rejected: IngestSummary['rejected'] = [];
    const duplicates: DuplicateGroup[] = [];
    const acceptedFindings: Finding[] = [];
    const acceptedRelationships: Relationship[] = [];
    const acceptedEvidence: Evidence[] = [];

    transaction(this.db, () => {
      const now = nowIso();

      for (const result of results) {
        warnings.push(...result.warnings.map((w) => `[${result.engine}] ${w}`));

        const evidenceMap = resolveEvidence(this.db, organizationId, result, now, warnings);

        for (const draft of result.findings) {
          const primaryEntity = draft.affectedEntities[0];
          if (!primaryEntity) {
            rejected.push({ engine: result.engine, draftTitle: draft.title, reason: 'Finding has no affected entity.' });
            continue;
          }
          const evidenceIds = linkEvidenceRefs(draft.evidenceRefs, evidenceMap, warnings, draft.title);
          const finding = normalizeFinding(organizationId, scanRunId, draft, evidenceIds, now);

          const existing = findFindingByDedupKey(this.db, organizationId, finding.dedupKey);
          if (existing) {
            const mergedEvidence = [...new Set([...existing.evidenceIds, ...evidenceIds])];
            addFindingEvidence(this.db, existing.id, evidenceIds);
            const keepNewVerification = VERIFICATION_RANK[finding.verification] > VERIFICATION_RANK[existing.verification];
            const merged: Finding = {
              ...existing,
              confidence: Math.max(existing.confidence, finding.confidence),
              verification: keepNewVerification ? finding.verification : existing.verification,
              knowledge: knowledgeStatusFromVerification(keepNewVerification ? finding.verification : existing.verification),
              evidenceIds: mergedEvidence,
              updatedAt: now,
            };
            updateFindingOnDuplicate(this.db, merged);
            const prior = duplicates.find((d) => d.dedupKey === finding.dedupKey);
            if (prior) {
              if (!prior.engines.includes(result.engine)) prior.engines.push(result.engine);
            } else {
              duplicates.push({ dedupKey: finding.dedupKey, keptFindingId: existing.id, mergedFindingIds: [finding.id], engines: [result.engine] });
            }
            continue;
          }

          insertFinding(this.db, finding);
          acceptedFindings.push(finding);
        }

        for (const draft of result.relationships) {
          const evidenceIds = linkEvidenceRefs(draft.evidenceRefs, evidenceMap, warnings, `${draft.type} relationship`);
          const rel = normalizeRelationship(organizationId, draft, evidenceIds, now);
          const existing = findRelationshipByDedupKey(this.db, organizationId, rel.dedupKey);
          if (existing) {
            const verification =
              VERIFICATION_RANK[rel.verification] < VERIFICATION_RANK[existing.verification] ? rel.verification : existing.verification;
            const merged: Relationship = {
              ...existing,
              verification,
              knowledge: knowledgeStatusFromVerification(verification),
              confidence: Math.max(existing.confidence, rel.confidence),
              hypothetical: verification === 'hypothetical' || existing.hypothetical,
              evidenceIds: [...new Set([...existing.evidenceIds, ...evidenceIds])],
              updatedAt: now,
            };
            updateRelationship(this.db, merged);
            const stmt = this.db.prepare('INSERT OR IGNORE INTO relationship_evidence (relationship_id, evidence_id) VALUES (?, ?)');
            for (const id of evidenceIds) stmt.run(existing.id, id);
            continue;
          }
          insertRelationship(this.db, rel);
          acceptedRelationships.push(rel);
        }
      }
    });

    // Read back evidence created for accepted findings and relationships.
    const evidenceIds = new Set<string>();
    for (const f of acceptedFindings) for (const id of f.evidenceIds) evidenceIds.add(id);
    for (const r of acceptedRelationships) for (const id of r.evidenceIds) evidenceIds.add(id);
    if (evidenceIds.size > 0) {
      const rows = this.db
        .prepare(`SELECT * FROM evidence WHERE organization_id = ? AND id IN (${[...evidenceIds].map(() => '?').join(',')})`)
        .all(organizationId, ...evidenceIds) as Array<Record<string, unknown>>;
      for (const row of rows) {
        acceptedEvidence.push({
          id: String(row.id),
          organizationId: String(row.organization_id),
          kind: row.kind as Evidence['kind'],
          title: String(row.title),
          summary: String(row.summary),
          contentHash: String(row.content_hash),
          provenance: JSON.parse(String(row.provenance)) as Evidence['provenance'],
          verification: row.verification as VerificationStatus,
          data: JSON.parse(String(row.data)) as Record<string, unknown>,
          relatedFindingIds: [],
          scanRunId: row.scan_run_id === null ? null : String(row.scan_run_id),
          collectedAt: String(row.collected_at),
          createdAt: String(row.created_at),
        });
      }
    }

    const allFindings = listFindings(this.db, organizationId);
    const correlationGroups = this.buildCorrelationGroups(organizationId, allFindings);

    return {
      scanRunId,
      acceptedFindings,
      acceptedRelationships,
      acceptedEvidence,
      duplicates,
      correlationGroups,
      rejected,
      warnings,
    };
  }

  async buildExposureChains(request: ChainConstructionRequest): Promise<ChainConstructionResult> {
    return transaction(this.db, () => buildChainsForOrganization(this.db, request));
  }

  async getGraph(organizationId: string): Promise<GraphSnapshot> {
    return {
      organizationId,
      nodes: collectGraphNodes(this.db, organizationId),
      edges: listRelationships(this.db, organizationId),
      generatedAt: nowIso(),
    };
  }

  getFinding(organizationId: string, id: string) {
    return getFinding(this.db, organizationId, id);
  }

  listFindings(organizationId: string) {
    return listFindings(this.db, organizationId);
  }

  listChains(organizationId: string) {
    return listChains(this.db, organizationId);
  }
}
