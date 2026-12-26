import { randomUUID } from 'node:crypto';
import type { Asset, AuthorizedScope, EngineResult, Evidence } from '@surface/shared';
import type { AppConfig } from '../../config/env.js';
import type { Db } from '../../db/database.js';
import { nowIso } from '../../db/database.js';
import { AppError, badRequest, conflict } from '../../lib/errors.js';
import { createAsset, getAsset } from '../../modules/assets.js';
import type { SurfaceIntelligenceCore } from '../../core/intelligenceCore.js';
import { recomputeOrganizationRisk } from '../../core/riskService.js';
import { recordAudit } from '../../audit/service.js';
import { validateUpload, UPLOAD_POLICY } from '../../upload/safeUpload.js';
import { ManifestError, parseManifestText } from './lockfile.js';
import type { ParsedManifest } from './lockfile.js';
import { VulntraceEngine, VULNTRACE_VERSION, vulnerabilityEntityId } from './engine.js';
import type { VulntraceOptions } from './engine.js';
import type { OsvFetch } from './osv.js';
import type { NormalizedVulnerability } from './normalize.js';
import {
  createScanRun,
  ensureSoftwarePackage,
  finishScanRun,
  hasActiveScan,
  markScanRunning,
  saveScanPackages,
  upsertVulnerability,
} from '../../modules/vulntrace-repository.js';
import type { ScanRunRecord } from '../../modules/vulntrace-repository.js';
import { reconcileAttackmapPaths } from '../../modules/attackmap-reconcile.js';

export interface ScanServiceOptions {
  fetchImpl?: OsvFetch;
  osvBaseUrl?: string;
  timeoutMs?: number;
  batchSize?: number;
  retries?: number;
  retryDelayMs?: number;
  maxRecords?: number;
  concurrency?: number;
  /** Called when a background scan throws unexpectedly (tests use this to surface errors). */
  onBackgroundError?: (error: unknown) => void;
}

export interface SubmitScanInput {
  organizationId: string;
  userId: string;
  filename: string;
  content: string;
  ip?: string | null;
}

const MANIFEST_EXTENSIONS = ['.json', '.lock'];
const SAFE_MANIFEST_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/;
const noopLogger = {
  info: (_message: string, _meta?: Record<string, unknown>) => undefined,
  warn: (_message: string, _meta?: Record<string, unknown>) => undefined,
  error: (_message: string, _meta?: Record<string, unknown>) => undefined,
};

function throwManifestError(error: unknown): never {
  if (error instanceof ManifestError) {
    throw new AppError(400, 'BAD_REQUEST', error.message, { reason: error.code });
  }
  throw error;
}

/** Validate an uploaded manifest request before any scan run is created. */
export function validateManifestUpload(filename: string, content: string): { buffer: Buffer; hash: string; parsed: ParsedManifest } {
  if (typeof filename !== 'string' || typeof content !== 'string') {
    throw badRequest('filename and content must be strings.');
  }
  const lower = filename.toLowerCase();
  if (!MANIFEST_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
    throw new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Only .json and .lock dependency manifests are accepted.');
  }
  const buffer = Buffer.from(content, 'utf8');
  let validated;
  try {
    validated = validateUpload({ filename, mimeType: 'application/json', size: buffer.length, content: buffer });
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw badRequest('The uploaded manifest is not valid.');
  }
  if (!SAFE_MANIFEST_NAME.test(filename)) {
    throw badRequest('The uploaded filename is not allowed.');
  }
  let parsed: ParsedManifest;
  try {
    parsed = parseManifestText(filename, content);
  } catch (error) {
    throwManifestError(error);
  }
  return { buffer, hash: validated.contentHash, parsed };
}

function findOrCreateAppAsset(db: Db, organizationId: string, manifest: ParsedManifest, filename: string, hash: string): Asset {
  const name = (manifest.rootName ?? filename.replace(/\.(json|lock)$/i, '')).slice(0, 200) || 'Uploaded application';
  const existing = db
    .prepare("SELECT id FROM assets WHERE organization_id = ? AND type = 'repository' AND name = ? ORDER BY created_at ASC LIMIT 1")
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
      type: 'repository',
      criticality: 'medium',
      identifiers: [`manifest:${hash.slice(0, 12)}`],
    },
    'vulntrace-upload',
  );
}

/**
 * Orchestrates VULNTRACE scans: validates the upload, creates a scan run,
 * runs the engine in the background, persists packages and vulnerabilities,
 * ingests findings through the Intelligence Core and recalculates risk.
 */
export class VulntraceScanService {
  private readonly engine = new VulntraceEngine();

  constructor(
    private readonly db: Db,
    private readonly config: AppConfig,
    private readonly core: SurfaceIntelligenceCore,
    private readonly options: ScanServiceOptions = {},
  ) {}

  /** Validate input synchronously, create the run and start processing. */
  submitScan(input: SubmitScanInput): ScanRunRecord {
    const { hash, parsed } = validateManifestUpload(input.filename, input.content);

    if (hasActiveScan(this.db, input.organizationId)) {
      throw conflict('A scan is already running for this organization. Wait for it to finish.');
    }

    const now = nowIso();
    const scope: AuthorizedScope = {
      scopeId: `scope_${randomUUID()}`,
      authorizedByUserId: input.userId,
      authorizedAt: now,
      authorizationRef: `user-upload:${hash.slice(0, 16)}`,
      targets: [
        {
          kind: parsed.format === 'package-json' ? 'manual_input' : 'package_lock',
          value: input.filename,
        },
      ],
    };

    const run = createScanRun(this.db, {
      organizationId: input.organizationId,
      engine: 'vulntrace',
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
      metadata: { engine: 'vulntrace', filename: input.filename, packages: parsed.packages.length },
      ip: input.ip ?? null,
    });

    // Run after the response is sent. The DB row is the source of truth for progress.
    setImmediate(() => {
      this.execute(run, parsed, input.filename, hash).catch((error: unknown) => {
        this.options.onBackgroundError?.(error);
        console.error(`[scan ${run.id}] Background failure.`);
      });
    });

    return run;
  }

  private async execute(run: ScanRunRecord, manifest: ParsedManifest, filename: string, hash: string): Promise<void> {
    const organizationId = run.organizationId;
    const startedMs = Date.now();
    const engineResult: EngineResult = await this.runEngine(run, manifest, filename, hash).catch((error: unknown) => {
      return {
        engine: 'vulntrace' as const,
        engineVersion: VULNTRACE_VERSION,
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
      } satisfies EngineResult;
    });

    try {
      // Persist packages and their direct/transitive classification for this scan.
      const asset = findOrCreateAppAsset(this.db, organizationId, manifest, filename, hash);
      const packageIds = new Map<string, string>();
      for (const pkg of manifest.packages) {
        packageIds.set(pkg.purl, ensureSoftwarePackage(this.db, organizationId, pkg, asset.id));
      }
      saveScanPackages(
        this.db,
        organizationId,
        run.id,
        manifest.packages.map((pkg) => ({
          packageId: packageIds.get(pkg.purl) as string,
          direct: pkg.direct,
          depth: pkg.depth,
          path: pkg.path,
        })),
      );

      // Persist normalized vulnerability records extracted from OSV evidence.
      for (const ev of engineResult.evidence) {
        if (ev.kind !== 'osv_record') continue;
        const data = ev.data as { vulnerability?: NormalizedVulnerability };
        const vuln = data.vulnerability;
        if (!vuln || typeof vuln.osvId !== 'string') continue;
        upsertVulnerability(this.db, {
          id: vulnerabilityEntityId(organizationId, vuln.osvId),
          organizationId,
          primaryId: vuln.osvId,
          externalIds: {
            cve: vuln.cveIds,
            osv: [vuln.osvId],
            nvd: [],
            ghsa: /^GHSA-/i.test(vuln.osvId) ? [vuln.osvId] : [],
          },
          title: vuln.summary,
          description: vuln.details,
          severity: vuln.severity,
          cvss: vuln.cvss,
          severitySource: vuln.severitySource,
          affectedRanges: vuln.affectedRanges,
          fixedVersion: vuln.fixedVersion,
          references: vuln.references,
          sourceUrl: vuln.sourceUrl,
          publishedAt: vuln.publishedAt,
          modifiedAt: vuln.modifiedAt,
        });
      }

      // Ingest through the Intelligence Core (findings, evidence, relationships).
      const ingest = await this.core.ingest({ organizationId, scanRunId: run.id, results: [engineResult] });

      // Build exposure chains and persist risk assessments.
      const chainResult = await this.core.buildExposureChains({ organizationId, maxChains: 40 });
      // A new VULNTRACE finding can add path destinations; refresh persisted
      // path findings (no-op when the organization has no ATTACKMAP model).
      try {
        reconcileAttackmapPaths(this.db, organizationId, {
          trigger: 'vulntrace_scan',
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
            trigger: 'vulntrace_scan',
            error: error instanceof Error ? error.message.slice(0, 200) : 'unknown error',
          },
        });
        throw error;
      }
      const risk = recomputeOrganizationRisk(this.db, organizationId);

      // Warnings alone (for example an assumed severity) do not downgrade a scan.
      // "partial" means some packages could not be checked against OSV.
      const status = engineResult.status === 'failed' ? 'failed' : engineResult.status === 'partial' ? 'partial' : 'completed';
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
      };
      const findingsProduced = ingest.acceptedFindings.length + ingest.duplicates.length;
      const errorMessage = engineResult.errors.length > 0 ? engineResult.errors.slice(0, 2).join(' ').slice(0, 400) : null;

      finishScanRun(this.db, organizationId, run.id, {
        status: engineResult.status === 'failed' ? 'failed' : status,
        findingsProduced,
        error: errorMessage,
        stats,
        packageCount: manifest.packages.length,
        durationMs: Date.now() - startedMs,
        summary: {
          format: manifest.format,
          rootName: manifest.rootName,
          rootVersion: manifest.rootVersion,
          fileName: filename,
          fileHash: hash,
          coverage: manifest.coverage,
          assetId: asset.id,
          assetName: asset.name,
          directPackages: manifest.packages.filter((p) => p.direct).length,
          transitivePackages: manifest.packages.filter((p) => !p.direct).length,
          queriedAt: null,
          warnings: [...manifest.warnings, ...engineResult.warnings, ...ingest.warnings].slice(0, 60),
          errors: engineResult.errors.slice(0, 10),
          skippedChains: chainResult.skipped.slice(0, 10),
          partial: status !== 'completed',
        },
      });
      recordAudit(this.db, {
        organizationId,
        actorUserId: run.scope.authorizedByUserId,
        action: engineResult.status === 'failed' ? 'scan.failed' : 'scan.completed',
        resourceType: 'scan_run',
        resourceId: run.id,
        metadata: { engine: 'vulntrace', status, findings: findingsProduced, packages: manifest.packages.length },
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'The scan failed unexpectedly.';
      console.error(`[scan ${run.id}] Persistence failed: ${message.slice(0, 200)}`);
      finishScanRun(this.db, organizationId, run.id, {
        status: 'failed',
        findingsProduced: 0,
        error: 'The scan failed while storing results. No partial results were kept.',
        stats: {},
        packageCount: manifest.packages.length,
        durationMs: Date.now() - startedMs,
        summary: { format: manifest.format, fileName: filename, warnings: [], errors: ['Persistence failure'] },
      });
      recordAudit(this.db, {
        organizationId,
        actorUserId: run.scope.authorizedByUserId,
        action: 'scan.failed',
        resourceType: 'scan_run',
        resourceId: run.id,
        metadata: { engine: 'vulntrace', reason: 'persistence_failure' },
      });
    }
  }

  private async runEngine(run: ScanRunRecord, manifest: ParsedManifest, filename: string, hash: string): Promise<EngineResult> {
    markScanRunning(this.db, run.organizationId, run.id);
    const asset = findOrCreateAppAsset(this.db, run.organizationId, manifest, filename, hash);
    const options: VulntraceOptions = {
      manifest,
      file: { filename, contentHash: hash, size: Buffer.byteLength(JSON.stringify(manifest)) },
      asset: { id: asset.id, name: asset.name },
      fetchImpl: this.options.fetchImpl,
      osvBaseUrl: this.options.osvBaseUrl ?? this.config.OSV_API_BASE_URL,
      timeoutMs: this.options.timeoutMs ?? this.config.OSV_TIMEOUT_MS,
      batchSize: this.options.batchSize,
      retries: this.options.retries,
      retryDelayMs: this.options.retryDelayMs,
      maxRecords: this.options.maxRecords ?? this.config.OSV_MAX_RECORDS,
      concurrency: this.options.concurrency,
    };
    return this.engine.run(
      { organizationId: run.organizationId, scanRunId: run.id, scope: run.scope, options },
      { organizationId: run.organizationId, scanRunId: run.id, now: () => new Date(), logger: noopLogger },
    );
  }
}

export { UPLOAD_POLICY };
export type { Evidence };
