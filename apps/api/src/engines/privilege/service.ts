import { randomUUID } from 'node:crypto';
import type { Asset, AuthorizedScope, EngineResult } from '@surface/shared';
import type { Db } from '../../db/database.js';
import { nowIso } from '../../db/database.js';
import { AppError, badRequest, conflict } from '../../lib/errors.js';
import { createAsset, getAsset } from '../../modules/assets.js';
import type { SurfaceIntelligenceCore } from '../../core/intelligenceCore.js';
import { recomputeOrganizationRisk } from '../../core/riskService.js';
import { recordAudit } from '../../audit/service.js';
import { validateUpload, UPLOAD_POLICY } from '../../upload/safeUpload.js';
import {
  createScanRun,
  finishScanRun,
  hasActiveScan,
  markScanRunning,
} from '../../modules/vulntrace-repository.js';
import type { ScanRunRecord } from '../../modules/vulntrace-repository.js';
import { replacePrivilegeSnapshot } from '../../modules/privilege-repository.js';
import { PrivilegeImportError, parsePrivilegeImport } from './parser.js';
import type { PrivilegeDataset } from './parser.js';
import { PrivilegeEngine, PRIVILEGE_VERSION } from './engine.js';
import { privilegeIdentityEntityId } from './ids.js';
import { reconcileAttackmapPaths } from '../../modules/attackmap-reconcile.js';

export interface PrivilegeServiceOptions {
  /** Called when a background import throws unexpectedly (tests use this to surface errors). */
  onBackgroundError?: (error: unknown) => void;
}

export interface SubmitPrivilegeInput {
  organizationId: string;
  userId: string;
  filename: string;
  content: string;
  ip?: string | null;
}

const SAFE_IMPORT_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/;
const noopLogger = {
  info: (_message: string, _meta?: Record<string, unknown>) => undefined,
  warn: (_message: string, _meta?: Record<string, unknown>) => undefined,
  error: (_message: string, _meta?: Record<string, unknown>) => undefined,
};

function throwImportError(error: unknown): never {
  if (error instanceof PrivilegeImportError) {
    throw new AppError(400, 'BAD_REQUEST', 'The access snapshot is not valid. Nothing was imported.', {
      reason: error.code,
      issues: error.issues,
    });
  }
  throw error;
}

/** Validate an uploaded access snapshot before any scan run is created. */
export function validatePrivilegeUpload(
  filename: string,
  content: string,
  nowIso: string = new Date().toISOString(),
): { buffer: Buffer; hash: string; dataset: PrivilegeDataset } {
  if (typeof filename !== 'string' || typeof content !== 'string') {
    throw badRequest('filename and content must be strings.');
  }
  const lower = filename.toLowerCase();
  const isCsv = lower.endsWith('.csv');
  const isJson = lower.endsWith('.json');
  if (!isCsv && !isJson) {
    throw new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', 'PRIVILEGE accepts access snapshots as .json or .csv files.');
  }
  if (!SAFE_IMPORT_NAME.test(filename)) {
    throw badRequest('The uploaded filename is not allowed.');
  }
  const buffer = Buffer.from(content, 'utf8');
  let validated;
  try {
    validated = validateUpload({
      filename,
      mimeType: isCsv ? 'text/csv' : 'application/json',
      size: buffer.length,
      content: buffer,
    });
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw badRequest('The uploaded file is not valid.');
  }
  let dataset: PrivilegeDataset;
  try {
    dataset = parsePrivilegeImport(filename, content, nowIso);
  } catch (error) {
    throwImportError(error);
  }
  return { buffer, hash: validated.contentHash, dataset };
}

function findOrCreateAccessAsset(db: Db, organizationId: string, dataset: PrivilegeDataset, filename: string, hash: string): Asset {
  const stem = filename.replace(/\.(json|csv)$/i, '');
  const name = (dataset.assetName ?? stem ?? '').trim().slice(0, 200) || 'Access model';
  const existing = db
    .prepare("SELECT id FROM assets WHERE organization_id = ? AND type = 'other' AND name = ? ORDER BY created_at ASC LIMIT 1")
    .get(organizationId, name) as { id: string } | undefined;
  if (existing) {
    const asset = getAsset(db, organizationId, existing.id);
    if (asset) return asset;
  }
  return createAsset(
    db,
    organizationId,
    {
      name,
      type: 'other',
      criticality: 'medium',
      identifiers: [`access-snapshot:${hash.slice(0, 12)}`],
    },
    'privilege-import',
  );
}

const INACTIVE_STATUSES = new Set(['resolved', 'false_positive', 'accepted_risk']);

/**
 * Orchestrates PRIVILEGE imports: validates the snapshot synchronously, creates
 * a scan run, evaluates rules in the background, replaces the organization's
 * access snapshot, ingests findings through the Intelligence Core, resolves
 * stale findings from earlier snapshots, rebuilds chains and recalculates risk.
 */
export class PrivilegeScanService {
  private readonly engine = new PrivilegeEngine();

  constructor(
    private readonly db: Db,
    private readonly core: SurfaceIntelligenceCore,
    private readonly options: PrivilegeServiceOptions = {},
  ) {}

  submitScan(input: SubmitPrivilegeInput): ScanRunRecord {
    const { hash, dataset } = validatePrivilegeUpload(input.filename, input.content);

    if (hasActiveScan(this.db, input.organizationId)) {
      throw conflict('A scan or import is already running for this organization. Wait for it to finish.');
    }

    const now = nowIso();
    const scope: AuthorizedScope = {
      scopeId: `scope_${randomUUID()}`,
      authorizedByUserId: input.userId,
      authorizedAt: now,
      authorizationRef: `user-upload:${hash.slice(0, 16)}`,
      targets: [{ kind: 'access_snapshot', value: input.filename }],
    };
    const run = createScanRun(this.db, {
      organizationId: input.organizationId,
      engine: 'privilege',
      scope,
      sourceFile: input.filename,
      sourceHash: hash,
    });
    recordAudit(this.db, {
      organizationId: input.organizationId,
      actorUserId: input.userId,
      action: 'scan.started',
      resourceType: 'scan_run',
      resourceId: run.id,
      metadata: {
        engine: 'privilege',
        filename: input.filename,
        format: dataset.format,
        users: dataset.users.length,
        roles: dataset.roles.length,
        permissions: dataset.permissions.length,
        assignments: dataset.assignments.length,
      },
      ip: input.ip ?? null,
    });

    setImmediate(() => {
      this.execute(run, dataset, input.filename, hash).catch((error: unknown) => {
        this.options.onBackgroundError?.(error);
        console.error(`[scan ${run.id}] Background failure.`);
      });
    });

    return run;
  }

  private async execute(run: ScanRunRecord, dataset: PrivilegeDataset, filename: string, hash: string): Promise<void> {
    const organizationId = run.organizationId;
    const startedMs = Date.now();
    const engineResult: EngineResult = await this.runEngine(run, dataset, filename, hash).catch((error: unknown) => ({
      engine: 'privilege' as const,
      engineVersion: PRIVILEGE_VERSION,
      scanRunId: run.id,
      status: 'failed' as const,
      startedAt: run.startedAt ?? nowIso(),
      finishedAt: nowIso(),
      findings: [],
      relationships: [],
      evidence: [],
      warnings: [],
      errors: [error instanceof Error ? error.message : 'The engine failed unexpectedly.'],
      stats: {},
    }));

    try {
      if (engineResult.status === 'failed') {
        const message = engineResult.errors.slice(0, 2).join(' ').slice(0, 400) || 'The import failed during rule evaluation.';
        finishScanRun(this.db, organizationId, run.id, {
          status: 'failed',
          findingsProduced: 0,
          error: message,
          stats: engineResult.stats,
          packageCount: 0,
          durationMs: Date.now() - startedMs,
          summary: {
            format: dataset.format,
            fileName: filename,
            fileHash: hash,
            referenceDate: dataset.referenceDate,
            counts: snapshotCounts(dataset),
            coverage: { complete: false, note: 'The access snapshot was validated but rule evaluation failed. No findings were stored.' },
            warnings: [...dataset.warnings, ...engineResult.warnings].slice(0, 60),
            errors: engineResult.errors.slice(0, 10),
            partial: true,
          },
        });
        recordAudit(this.db, {
          organizationId,
          actorUserId: run.scope.authorizedByUserId,
          action: 'scan.failed',
          resourceType: 'scan_run',
          resourceId: run.id,
          metadata: { engine: 'privilege', reason: 'engine_failed' },
        });
        return;
      }

      const asset = findOrCreateAccessAsset(this.db, organizationId, dataset, filename, hash);
      replacePrivilegeSnapshot(this.db, organizationId, dataset);

      const ingest = await this.core.ingest({ organizationId, scanRunId: run.id, results: [engineResult] });

      // Findings from earlier snapshots that no longer match the current snapshot
      // describe access that is not in the imported data. Resolve them instead of
      // leaving stale claims open.
      const currentDedupKeys = new Set(engineResult.findings.map((f) => f.dedupKey).filter((key): key is string => Boolean(key)));
      let staleFindingsResolved = 0;
      for (const finding of this.core.listFindings(organizationId)) {
        if (finding.source.engine !== 'privilege') continue;
        if (INACTIVE_STATUSES.has(finding.status)) continue;
        if (currentDedupKeys.has(finding.dedupKey)) continue;
        this.db
          .prepare("UPDATE findings SET status = 'resolved', updated_at = ? WHERE organization_id = ? AND id = ?")
          .run(nowIso(), organizationId, finding.id);
        staleFindingsResolved += 1;
      }

      // Relationships of the previous snapshot that are not in the new snapshot
      // are removed so the access graph reflects only the current import.
      const currentRelKeys = new Set(engineResult.relationships.map((r) => r.dedupKey).filter((key): key is string => Boolean(key)));
      const staleRels = (
        this.db
          .prepare("SELECT id, dedup_key FROM relationships WHERE organization_id = ? AND type IN ('member_of','grants')")
          .all(organizationId) as Array<{ id: string; dedup_key: string }>
      ).filter((row) => !currentRelKeys.has(row.dedup_key));
      if (staleRels.length > 0) {
        const deleteEvidence = this.db.prepare('DELETE FROM relationship_evidence WHERE relationship_id = ?');
        const deleteRel = this.db.prepare('DELETE FROM relationships WHERE organization_id = ? AND id = ?');
        for (const row of staleRels) {
          deleteEvidence.run(row.id);
          deleteRel.run(organizationId, row.id);
        }
      }

      const chainResult = await this.core.buildExposureChains({ organizationId, maxChains: 60, maxDepth: 14 });
      // A PRIVILEGE snapshot change can add or remove path destinations and
      // privileged roles. Refresh persisted path findings before scoring.
      try {
        reconcileAttackmapPaths(this.db, organizationId, {
          trigger: 'privilege_scan',
          actorUserId: run.scope.authorizedByUserId,
        });
      } catch (error) {
        recordAudit(this.db, {
          organizationId,
          actorUserId: run.scope.authorizedByUserId,
          action: 'attackmap.reconcile_failed',
          resourceType: 'scan_run',
          resourceId: run.id,
          metadata: {
            trigger: 'privilege_scan',
            error: error instanceof Error ? error.message.slice(0, 200) : 'unknown error',
          },
        });
        throw error;
      }
      const risk = recomputeOrganizationRisk(this.db, organizationId);

      const status = engineResult.status;
      const summaryWarnings = [...dataset.warnings, ...engineResult.warnings, ...ingest.warnings].slice(0, 60);
      const stats: Record<string, number> = {
        ...engineResult.stats,
        findingsAccepted: ingest.acceptedFindings.length,
        findingsDuplicateMerged: ingest.duplicates.length,
        evidenceStored: ingest.acceptedEvidence.length,
        chainsBuilt: chainResult.chains.length,
        chainsSkipped: chainResult.skipped.length,
        riskFindingAssessments: risk.findingAssessments,
        riskChainAssessments: risk.chainAssessments,
        riskAssetAssessments: risk.assetAssessments,
        staleFindingsResolved,
        staleRelationshipsRemoved: staleRels.length,
      };
      const findingsProduced = ingest.acceptedFindings.length + ingest.duplicates.length;
      finishScanRun(this.db, organizationId, run.id, {
        status,
        findingsProduced,
        error: null,
        stats,
        packageCount: 0,
        durationMs: Date.now() - startedMs,
        summary: {
          format: dataset.format,
          fileName: filename,
          fileHash: hash,
          referenceDate: dataset.referenceDate,
          counts: snapshotCounts(dataset),
          assetId: asset.id,
          assetName: asset.name,
          coverage: {
            complete: true,
            note: `All ${dataset.users.length + dataset.roles.length + dataset.permissions.length + dataset.assignments.length} records in the uploaded snapshot were validated, stored and evaluated. Access outside this snapshot is not assessed.`,
          },
          warnings: summaryWarnings,
          errors: [],
          skippedChains: chainResult.skipped.slice(0, 10),
          staleFindingsResolved,
          partial: false,
        },
      });
      recordAudit(this.db, {
        organizationId,
        actorUserId: run.scope.authorizedByUserId,
        action: 'scan.completed',
        resourceType: 'scan_run',
        resourceId: run.id,
        metadata: {
          engine: 'privilege',
          status,
          findings: findingsProduced,
          users: dataset.users.length,
          roles: dataset.roles.length,
          permissions: dataset.permissions.length,
          assignments: dataset.assignments.length,
          staleFindingsResolved,
        },
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'The import failed unexpectedly.';
      console.error(`[scan ${run.id}] Persistence failed: ${message.slice(0, 200)}`);
      finishScanRun(this.db, organizationId, run.id, {
        status: 'failed',
        findingsProduced: 0,
        error: 'The import failed while storing results. No partial results were kept.',
        stats: {},
        packageCount: 0,
        durationMs: Date.now() - startedMs,
        summary: { format: dataset.format, fileName: filename, warnings: [], errors: ['Persistence failure'] },
      });
      recordAudit(this.db, {
        organizationId,
        actorUserId: run.scope.authorizedByUserId,
        action: 'scan.failed',
        resourceType: 'scan_run',
        resourceId: run.id,
        metadata: { engine: 'privilege', reason: 'persistence_failure' },
      });
    }
  }

  private async runEngine(run: ScanRunRecord, dataset: PrivilegeDataset, filename: string, hash: string): Promise<EngineResult> {
    markScanRunning(this.db, run.organizationId, run.id);
    const asset = findOrCreateAccessAsset(this.db, run.organizationId, dataset, filename, hash);
    return this.engine.run(
      {
        organizationId: run.organizationId,
        scanRunId: run.id,
        scope: run.scope,
        options: {
          dataset,
          file: { filename, contentHash: hash, size: Buffer.byteLength(JSON.stringify(dataset)) },
          asset: { id: asset.id, name: asset.name },
        },
      },
      { organizationId: run.organizationId, scanRunId: run.id, now: () => new Date(), logger: noopLogger },
    );
  }
}

function snapshotCounts(dataset: PrivilegeDataset): { users: number; roles: number; permissions: number; assignments: number } {
  return {
    users: dataset.users.length,
    roles: dataset.roles.length,
    permissions: dataset.permissions.length,
    assignments: dataset.assignments.length,
  };
}

export { UPLOAD_POLICY, privilegeIdentityEntityId };
