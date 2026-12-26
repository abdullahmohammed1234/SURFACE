import { canonicalJson, knowledgeStatusFromVerification } from '@surface/shared';
import type { Evidence, Finding } from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso, transaction } from '../db/database.js';
import { newId, sha256Hex } from '../lib/ids.js';
import { recordAudit } from '../audit/service.js';
import { addFindingEvidence, insertEvidence, insertFinding, listFindings, listRelationships } from '../core/repository.js';
import { analyzeAttackPaths } from '../engines/attackmap/paths.js';
import { ATTACKMAP_ENGINE_VERSION, buildAttackPathFindingArtifacts } from '../engines/attackmap/engine.js';
import { loadAttackmapAnalyzerInput } from './attackmap-repository.js';

export type ReconcileTrigger =
  | 'finding_triage'
  | 'vulntrace_scan'
  | 'privilege_scan'
  | 'attackmap_import'
  | 'asset_updated'
  | 'manual';

export interface ReconcileOptions {
  trigger: ReconcileTrigger;
  changedFindingId?: string;
  changedAssetId?: string;
  actorUserId?: string | null;
  ip?: string | null;
}

export interface ReconcileSummary {
  ran: boolean;
  reason: string | null;
  totalPaths: number;
  inserted: number;
  updated: number;
  reopened: number;
  resolved: number;
  unchanged: number;
}

const MAX_PATH_FINDINGS = 200;
const ACTIVE_STATUSES = new Set(['open', 'triaged', 'in_remediation']);
const INACTIVE_STATUSES = new Set(['resolved', 'accepted_risk', 'false_positive']);

export function isSupportingFindingStatusActive(status: string): boolean {
  return !INACTIVE_STATUSES.has(status);
}

export function organizationHasAttackmapModel(db: Db, organizationId: string): boolean {
  return Boolean(db.prepare('SELECT 1 AS x FROM attackmap_assets WHERE organization_id = ? LIMIT 1').get(organizationId));
}

/**
 * Cheap dependency check for a supporting-finding change. A VULNTRACE or
 * PRIVILEGE finding can only change path eligibility when it is referenced by
 * an existing path finding or its entities participate in the stored graph.
 * When this returns false the organization is not recomputed at all.
 */
export function findingMayAffectAttackPaths(db: Db, organizationId: string, finding: Finding): boolean {
  if (finding.source.engine !== 'vulntrace' && finding.source.engine !== 'privilege') return false;
  const pathFindings = listFindings(db, organizationId).filter(
    (item) => item.source.engine === 'attackmap' && item.category === 'attack_path',
  );
  for (const pathFinding of pathFindings) {
    const supporting = pathFinding.details?.supportingFindings;
    if (!Array.isArray(supporting)) continue;
    if (supporting.some((entry) => entry && typeof entry === 'object' && (entry as { findingId?: unknown }).findingId === finding.id)) {
      return true;
    }
  }
  const entityKeys = new Set(finding.affectedEntities.map((entity) => `${entity.kind}:${entity.id}`));
  if (entityKeys.size === 0) return false;
  const relationships = listRelationships(db, organizationId);
  for (const rel of relationships) {
    if (entityKeys.has(`${rel.from.kind}:${rel.from.id}`) || entityKeys.has(`${rel.to.kind}:${rel.to.id}`)) return true;
  }
  const modelAssets = db.prepare('SELECT asset_id FROM attackmap_assets WHERE organization_id = ?').all(organizationId) as Array<{ asset_id: string }>;
  return modelAssets.some((row) => entityKeys.has(`asset:${row.asset_id}`));
}

/** Cheap dependency check for an asset context/criticality edit. */
export function assetMayAffectAttackPaths(db: Db, organizationId: string, assetId: string): boolean {
  const mapped = db.prepare('SELECT 1 AS x FROM attackmap_assets WHERE organization_id = ? AND asset_id = ? LIMIT 1').get(organizationId, assetId);
  if (mapped) return true;
  const relationships = listRelationships(db, organizationId);
  return relationships.some(
    (rel) => (rel.from.kind === 'asset' && rel.from.id === assetId) || (rel.to.kind === 'asset' && rel.to.id === assetId),
  );
}

interface ModelContext {
  runId: string | null;
  model: { filename: string; contentHash: string };
  fileEvidenceId: string | null;
}

function loadModelContext(db: Db, organizationId: string): ModelContext {
  const run = db
    .prepare(
      "SELECT id, summary FROM scan_runs WHERE organization_id = ? AND engine = 'attackmap' AND status IN ('completed','partial') ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .get(organizationId) as { id: string; summary: string } | undefined;
  let filename: string | null = null;
  let contentHash: string | null = null;
  if (run) {
    try {
      const summary = JSON.parse(run.summary) as { fileName?: unknown; fileHash?: unknown };
      if (typeof summary.fileName === 'string') filename = summary.fileName;
      if (typeof summary.fileHash === 'string') contentHash = summary.fileHash;
    } catch {
      // Fall back to the model rows below.
    }
  }
  if (!filename || !contentHash) {
    const row = db
      .prepare('SELECT source_file, source_hash FROM attackmap_assets WHERE organization_id = ? ORDER BY created_at DESC LIMIT 1')
      .get(organizationId) as { source_file: string | null; source_hash: string | null } | undefined;
    filename = filename ?? row?.source_file ?? 'infrastructure model';
    contentHash = contentHash ?? row?.source_hash ?? '';
  }
  let fileEvidenceId: string | null = null;
  if (run) {
    const evidence = db
      .prepare("SELECT id FROM evidence WHERE organization_id = ? AND scan_run_id = ? AND kind = 'file' ORDER BY created_at DESC, id DESC LIMIT 1")
      .get(organizationId, run.id) as { id: string } | undefined;
    fileEvidenceId = evidence?.id ?? null;
  }
  return { runId: run?.id ?? null, model: { filename, contentHash }, fileEvidenceId };
}

interface LinkedEvidence {
  id: string;
  contentHash: string;
}

function linkedEvidence(db: Db, organizationId: string, findingId: string): LinkedEvidence[] {
  const rows = db
    .prepare(
      `SELECT e.id, e.content_hash FROM finding_evidence fe
       JOIN evidence e ON e.id = fe.evidence_id AND e.organization_id = ?
       WHERE fe.finding_id = ?`,
    )
    .all(organizationId, findingId) as Array<{ id: string; content_hash: string }>;
  return rows.map((row) => ({ id: row.id, contentHash: row.content_hash }));
}

function detailsEqual(a: Record<string, unknown>, b: Record<string, unknown>): boolean {
  return canonicalJson(a) === canonicalJson(b);
}

function entitiesEqual(existing: Finding['affectedEntities'], desired: Finding['affectedEntities']): boolean {
  return canonicalJson(existing) === canonicalJson(desired);
}

/**
 * Reconcile persisted `attack_path` findings with the live bounded path
 * analyzer. Live analysis is authoritative for current path state.
 *
 * - Current paths are inserted or updated in place (stable finding id), with
 *   fresh severity, confidence, verification, entities, details and evidence.
 * - Paths that no longer qualify resolve their active persisted finding and are
 *   marked `autoResolved` so they are reopened if the path qualifies again.
 * - Manually closed path findings (accepted risk, false positive, or resolved
 *   without the auto marker) keep their status.
 * - Unrelated findings and other organizations are never touched.
 * - The whole pass is one transaction; a failure leaves the prior state intact.
 */
export function reconcileAttackmapPaths(db: Db, organizationId: string, options: ReconcileOptions): ReconcileSummary {
  if (!organizationHasAttackmapModel(db, organizationId)) {
    return { ran: false, reason: 'no_attackmap_model', totalPaths: 0, inserted: 0, updated: 0, reopened: 0, resolved: 0, unchanged: 0 };
  }

  return transaction(db, () => {
    const now = nowIso();
    const context = loadModelContext(db, organizationId);
    const input = loadAttackmapAnalyzerInput(db, organizationId);
    const analysis = analyzeAttackPaths(input);
    const currentPaths = analysis.paths.slice(0, MAX_PATH_FINDINGS);
    const currentKeys = new Set(currentPaths.map((path) => path.dedupKey));

    const existingPaths = listFindings(db, organizationId).filter(
      (finding) => finding.source.engine === 'attackmap' && finding.category === 'attack_path',
    );
    const byDedup = new Map<string, Finding>();
    for (const finding of existingPaths) {
      const prior = byDedup.get(finding.dedupKey);
      if (!prior || (ACTIVE_STATUSES.has(finding.status) && !ACTIVE_STATUSES.has(prior.status))) {
        byDedup.set(finding.dedupKey, finding);
      }
    }

    let inserted = 0;
    let updated = 0;
    let reopened = 0;
    let resolved = 0;
    let unchanged = 0;

    const insertUpdateEntities = (findingId: string, entities: Finding['affectedEntities'], replace: boolean) => {
      if (replace) db.prepare('DELETE FROM finding_entities WHERE finding_id = ? AND organization_id = ?').run(findingId, organizationId);
      const stmt = db.prepare(
        'INSERT INTO finding_entities (finding_id, organization_id, entity_kind, entity_id, label) VALUES (?, ?, ?, ?, ?)',
      );
      for (const entity of entities) stmt.run(findingId, organizationId, entity.kind, entity.id, entity.label ?? null);
    };

    const insertDerivedEvidence = (artifact: ReturnType<typeof buildAttackPathFindingArtifacts>): string => {
      const local = artifact.derivedEvidence;
      const contentHash = sha256Hex(canonicalJson({ summary: local.summary, data: local.data }));
      const evidence: Evidence = {
        id: newId('evidence'),
        organizationId,
        kind: local.kind,
        title: local.title,
        summary: local.summary,
        contentHash,
        provenance: local.provenance,
        verification: local.verification,
        data: local.data,
        relatedFindingIds: [],
        scanRunId: context.runId,
        collectedAt: local.collectedAt,
        createdAt: now,
      };
      insertEvidence(db, evidence);
      return evidence.id;
    };

    for (const path of currentPaths) {
      const artifact = buildAttackPathFindingArtifacts(path, { model: context.model, collectedAt: now });
      const desiredDetails: Record<string, unknown> = { ...artifact.finding.details, pathState: 'current' };
      const existing = byDedup.get(path.dedupKey);
      const derivedHash = sha256Hex(
        canonicalJson({ summary: artifact.derivedEvidence.summary, data: artifact.derivedEvidence.data }),
      );

      if (!existing) {
        const derivedEvidenceId = insertDerivedEvidence(artifact);
        const evidenceIds = [context.fileEvidenceId, derivedEvidenceId].filter((id): id is string => Boolean(id));
        insertFinding(db, {
          id: newId('finding'),
          organizationId,
          category: 'attack_path',
          title: artifact.title,
          description: artifact.description,
          severity: artifact.finding.severity,
          confidence: artifact.finding.confidence,
          verification: artifact.finding.verification,
          knowledge: knowledgeStatusFromVerification(artifact.finding.verification),
          source: {
            engine: 'attackmap',
            source: 'uploaded infrastructure model',
            engineVersion: ATTACKMAP_ENGINE_VERSION,
            sourceRecordId: path.pathId,
            collectedAt: now,
          },
          affectedEntities: artifact.finding.affectedEntities,
          evidenceIds,
          detectedAt: now,
          status: 'open',
          remediationId: null,
          dedupKey: path.dedupKey,
          correlationKey: null,
          scanRunId: context.runId,
          tags: artifact.finding.tags,
          riskAssessmentId: null,
          exposureChainIds: [],
          details: desiredDetails,
          createdAt: now,
          updatedAt: now,
        });
        inserted += 1;
        continue;
      }

      const wasAutoResolved = existing.status === 'resolved' && existing.details?.autoResolved === true;
      const nextStatus = wasAutoResolved ? 'open' : existing.status;
      const contentChanged =
        existing.title !== artifact.title ||
        existing.description !== artifact.description ||
        existing.severity !== artifact.finding.severity ||
        existing.confidence !== artifact.finding.confidence ||
        existing.verification !== artifact.finding.verification ||
        !entitiesEqual(existing.affectedEntities, artifact.finding.affectedEntities) ||
        canonicalJson(existing.tags) !== canonicalJson(artifact.finding.tags) ||
        !detailsEqual(existing.details, desiredDetails) ||
        nextStatus !== existing.status;

      const evidenceLinks = linkedEvidence(db, organizationId, existing.id);
      const hasCurrentDerived = evidenceLinks.some((entry) => entry.contentHash === derivedHash);
      const missingFile = Boolean(context.fileEvidenceId) && !evidenceLinks.some((entry) => entry.id === context.fileEvidenceId);
      let evidenceChanged = false;
      if (!hasCurrentDerived) {
        const evidenceId = insertDerivedEvidence(artifact);
        addFindingEvidence(db, existing.id, [evidenceId]);
        evidenceChanged = true;
      }
      if (missingFile && context.fileEvidenceId) {
        addFindingEvidence(db, existing.id, [context.fileEvidenceId]);
        evidenceChanged = true;
      }

      if (!contentChanged && !evidenceChanged) {
        unchanged += 1;
        continue;
      }

      db.prepare(
        `UPDATE findings SET title = ?, description = ?, severity = ?, confidence = ?, verification = ?, knowledge = ?, tags = ?, details = ?, status = ?, updated_at = ?
         WHERE organization_id = ? AND id = ?`,
      ).run(
        artifact.title,
        artifact.description,
        artifact.finding.severity,
        artifact.finding.confidence,
        artifact.finding.verification,
        knowledgeStatusFromVerification(artifact.finding.verification),
        JSON.stringify(artifact.finding.tags),
        JSON.stringify(desiredDetails),
        nextStatus,
        now,
        organizationId,
        existing.id,
      );
      insertUpdateEntities(existing.id, artifact.finding.affectedEntities, true);
      updated += 1;
      if (wasAutoResolved) reopened += 1;
    }

    // Active path findings whose dedup key is no longer produced are stale.
    for (const finding of existingPaths) {
      if (currentKeys.has(finding.dedupKey)) continue;
      if (!ACTIVE_STATUSES.has(finding.status)) continue;
      const staleDetails: Record<string, unknown> = {
        ...finding.details,
        pathState: 'stale',
        autoResolved: true,
        autoResolvedFromStatus: finding.status,
        staleReason: 'The path no longer qualifies under the current model and supporting findings.',
        staleAt: now,
      };
      db.prepare("UPDATE findings SET status = 'resolved', details = ?, updated_at = ? WHERE organization_id = ? AND id = ?").run(
        JSON.stringify(staleDetails),
        now,
        organizationId,
        finding.id,
      );
      resolved += 1;
    }

    const summary: ReconcileSummary = {
      ran: true,
      reason: null,
      totalPaths: currentPaths.length,
      inserted,
      updated,
      reopened,
      resolved,
      unchanged,
    };
    if (inserted + updated + resolved > 0) {
      recordAudit(db, {
        organizationId,
        actorUserId: options.actorUserId ?? null,
        action: 'attackmap.reconciled',
        resourceType: 'infrastructure_model',
        resourceId: context.runId,
        metadata: {
          trigger: options.trigger,
          changedFindingId: options.changedFindingId ?? null,
          changedAssetId: options.changedAssetId ?? null,
          pathRulesVersion: analysis.pathRulesVersion,
          totalPaths: summary.totalPaths,
          inserted,
          updated,
          reopened,
          resolved,
          unchanged,
          pathsTruncated: analysis.truncated,
        },
        ip: options.ip ?? null,
      });
    }
    return summary;
  });
}
