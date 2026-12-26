import { randomUUID } from 'node:crypto';
import type { AuthorizedScope, EngineResult, Finding } from '@surface/shared';
import type { Db } from '../../db/database.js';
import { nowIso, transactionAsync } from '../../db/database.js';
import { AppError, badRequest, conflict } from '../../lib/errors.js';
import { getAsset } from '../../modules/assets.js';
import type { SurfaceIntelligenceCore } from '../../core/intelligenceCore.js';
import { isActiveFinding, recomputeOrganizationRisk } from '../../core/riskService.js';
import { recordAudit } from '../../audit/service.js';
import { validateUpload, UPLOAD_POLICY } from '../../upload/safeUpload.js';
import { createScanRun, finishScanRun, hasActiveScan, markScanRunning } from '../../modules/vulntrace-repository.js';
import type { ScanRunRecord } from '../../modules/vulntrace-repository.js';
import { GhostprintImportError, parseGhostprintImport } from './parser.js';
import type { GhostprintDataset, GhostprintCoverageScope } from './parser.js';
import { GhostprintEngine } from './engine.js';
import { GHOSTPRINT_ENGINE_VERSION, GHOSTPRINT_RULES_VERSION, evaluateGhostprintRules } from './rules.js';
import {
  getGhostprintOverview,
  materializeGhostprintAssets,
  planGhostprintAssets,
  replaceFindingEntities,
  replaceGhostprintObservations,
} from '../../modules/ghostprint-repository.js';

export interface GhostprintServiceOptions {
  /** Called when a background import throws unexpectedly (tests use this to surface errors). */
  onBackgroundError?: (error: unknown) => void;
}

export interface SubmitGhostprintInput {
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
  if (error instanceof GhostprintImportError) {
    throw new AppError(400, 'BAD_REQUEST', 'The exposure observations are not valid. Nothing was imported.', {
      reason: error.code,
      issues: error.issues,
    });
  }
  throw error;
}

/**
 * Validate an uploaded GHOSTPRINT observation bundle and its asset references
 * before any scan run is created.
 */
export function validateGhostprintUpload(
  db: Db,
  organizationId: string,
  filename: string,
  content: string,
  nowIso: string = new Date().toISOString(),
): { buffer: Buffer; hash: string; dataset: GhostprintDataset } {
  if (typeof filename !== 'string' || typeof content !== 'string') {
    throw badRequest('filename and content must be strings.');
  }
  const lower = filename.toLowerCase();
  const isCsv = lower.endsWith('.csv');
  const isJson = lower.endsWith('.json');
  if (!isCsv && !isJson) {
    throw new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', 'GHOSTPRINT accepts observations as .json or .csv files.');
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
  let dataset: GhostprintDataset;
  try {
    dataset = parseGhostprintImport(filename, content, { organizationId, nowIso });
  } catch (error) {
    throwImportError(error);
  }
  // Asset references must resolve inside the authenticated organization. A
  // non-existent or foreign asset reference rejects the import instead of
  // silently creating an unsupported relationship.
  const issues: Array<{ path: string; message: string }> = [];
  dataset.observations.forEach((obs, index) => {
    if (!obs.assetId) return;
    if (!getAsset(db, organizationId, obs.assetId)) {
      issues.push({
        path: `$.observations[${index}].asset_id`,
        message: `Asset reference "${obs.assetId}" was not found in this organization.`,
      });
    }
  });
  if (issues.length > 0) {
    throw new AppError(400, 'BAD_REQUEST', 'The exposure observations are not valid. Nothing was imported.', {
      reason: 'INVALID_GHOSTPRINT_IMPORT',
      issues,
    });
  }
  return { buffer, hash: validated.contentHash, dataset };
}

interface GhostprintRunSummary {
  format: 'json' | 'csv';
  referenceDate: string;
  counts: {
    observations: number;
    domains: number;
    findings: number;
    inserted: number;
    updated: number;
    reopened: number;
    staleResolved: number;
    preservedOutOfScope: number;
    byCategory: Record<string, number>;
    byRecordType: Record<string, number>;
  };
  coverage: {
    complete: boolean;
    note: string;
    gaps: string[];
    provided: GhostprintDataset['coverageProvided'];
    mode: GhostprintCoverageScope['mode'];
    categories: string[];
    domains: string[];
    fullOrganization: boolean;
    scopeSource: GhostprintCoverageScope['source'];
    preservedOutOfScope: number;
  };
  warnings: string[];
  errors: string[];
  staleFindingsResolved: number;
  findingsUpdated: number;
  findingsReopened: number;
  partial: boolean;
}

/**
 * Orchestrates GHOSTPRINT imports: validates the observations synchronously,
 * creates a scan run, evaluates the deterministic ruleset in the background,
 * replaces the organization's observation set, updates or creates findings
 * through the shared Intelligence Core, resolves stale findings, and
 * recalculates risk in one transaction. No network collection is performed.
 */
export class GhostprintScanService {
  private readonly engine = new GhostprintEngine();

  constructor(
    private readonly db: Db,
    private readonly core: SurfaceIntelligenceCore,
    private readonly options: GhostprintServiceOptions = {},
  ) {}

  submitScan(input: SubmitGhostprintInput): ScanRunRecord {
    const { buffer, hash, dataset } = validateGhostprintUpload(this.db, input.organizationId, input.filename, input.content);

    if (hasActiveScan(this.db, input.organizationId)) {
      throw conflict('A scan or import is already running for this organization. Wait for it to finish.');
    }

    const now = nowIso();
    const scope: AuthorizedScope = {
      scopeId: `scope_${randomUUID()}`,
      authorizedByUserId: input.userId,
      authorizedAt: now,
      authorizationRef: `user-upload:${hash.slice(0, 16)}`,
      targets: [{ kind: 'exposure_observations', value: input.filename }],
    };
    const run = createScanRun(this.db, {
      organizationId: input.organizationId,
      engine: 'ghostprint',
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
        engine: 'ghostprint',
        filename: input.filename,
        format: dataset.format,
        observations: dataset.observations.length,
        domains: new Set(dataset.observations.map((obs) => obs.domain)).size,
      },
      ip: input.ip ?? null,
    });

    setImmediate(() => {
      this.execute(run, dataset, input.filename, hash, buffer.length).catch((error: unknown) => {
        this.options.onBackgroundError?.(error);
        console.error(`[scan ${run.id}] Background failure.`);
      });
    });

    return run;
  }

  private async execute(run: ScanRunRecord, dataset: GhostprintDataset, filename: string, hash: string, uploadSize: number): Promise<void> {
    const organizationId = run.organizationId;
    const startedMs = Date.now();
    markScanRunning(this.db, organizationId, run.id);
    const assetName = (dataset.assetName ?? filename.replace(/\.(json|csv)$/i, '')).slice(0, 200) || 'Exposure observations';

    const plan = planGhostprintAssets(this.db, organizationId, dataset);
    const engineResult: EngineResult = await this.engine
      .run(
        {
          organizationId,
          scanRunId: run.id,
          scope: run.scope,
          options: {
            dataset,
            file: { filename, contentHash: hash, size: uploadSize },
            assetName,
            assetRefs: plan.refs,
          },
        },
        { organizationId, scanRunId: run.id, now: () => new Date(), logger: noopLogger },
      )
      .catch((error: unknown) => ({
        engine: 'ghostprint' as const,
        engineVersion: GHOSTPRINT_ENGINE_VERSION,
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
          assetName,
          counts: { observations: dataset.observations.length },
          coverage: {
            complete: false,
            note: 'The observations were validated but rule evaluation failed. No findings were stored; the previous observation set and findings were kept unchanged.',
          },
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
        metadata: { engine: 'ghostprint', reason: 'engine_failed' },
      });
      return;
    }

    try {
      const outcome = await transactionAsync(this.db, async () => {
        const now = nowIso();
        materializeGhostprintAssets(this.db, organizationId, plan.createdAssets, now);

        const existingBefore = new Map<string, Finding>();
        for (const finding of this.core.listFindings(organizationId)) {
          if (finding.source.engine === 'ghostprint') existingBefore.set(finding.dedupKey, finding);
        }

        const ingest = await this.core.ingest({ organizationId, scanRunId: run.id, results: [engineResult] });

        // Re-read ghostprint findings so new inserts and old rows are both visible.
        const findingsByKey = new Map<string, Finding>();
        for (const finding of this.core.listFindings(organizationId)) {
          if (finding.source.engine === 'ghostprint') findingsByKey.set(finding.dedupKey, finding);
        }

        let inserted = 0;
        let updated = 0;
        let reopened = 0;
        const findingIdByFingerprint = new Map<string, string>();
        const currentKeys = new Set<string>();

        for (const draft of engineResult.findings) {
          const dedupKey = draft.dedupKey;
          if (!dedupKey) continue;
          currentKeys.add(dedupKey);
          const current = findingsByKey.get(dedupKey);
          const prior = existingBefore.get(dedupKey);
          const fingerprint = (draft.details?.observation as { fingerprint?: string } | undefined)?.fingerprint ?? '';
          if (!current) continue;
          if (fingerprint) findingIdByFingerprint.set(fingerprint, current.id);
          if (!prior) {
            inserted += 1;
            continue;
          }
          // Repeated observation: update the existing finding in place, keep its
          // id and history, preserve firstObservedAt and advance lastObservedAt.
          const priorDetails = prior.details as Record<string, unknown>;
          const nextDetails = draft.details as Record<string, unknown>;
          const priorLast = typeof priorDetails.lastObservedAt === 'string' ? priorDetails.lastObservedAt : prior.detectedAt;
          const nextLast = typeof nextDetails.lastObservedAt === 'string' ? nextDetails.lastObservedAt : now;
          const priorFirst = typeof priorDetails.firstObservedAt === 'string' ? priorDetails.firstObservedAt : prior.detectedAt;
          const nextFirst = typeof nextDetails.firstObservedAt === 'string' ? nextDetails.firstObservedAt : now;
          // Out-of-order observations must not move the history window backwards
          // or hide the real first observation.
          const firstObservedAt = nextFirst < priorFirst ? nextFirst : priorFirst;
          const lastObservedAt = nextLast > priorLast ? nextLast : priorLast;
          const observationCount = (typeof priorDetails.observationCount === 'number' ? priorDetails.observationCount : 1) + 1;
          const wasAutoResolved = prior.status === 'resolved' && priorDetails.autoResolved === true;
          const nextStatus = wasAutoResolved ? 'open' : prior.status;
          if (wasAutoResolved) reopened += 1;
          const mergedDetails: Record<string, unknown> = {
            ...nextDetails,
            firstObservedAt,
            lastObservedAt,
            observationCount,
            previousFile: priorDetails.snapshot ?? null,
          };
          if (!wasAutoResolved) {
            delete mergedDetails.autoResolved;
            delete mergedDetails.staleReason;
            delete mergedDetails.staleAt;
          }
          this.db
            .prepare(
              `UPDATE findings SET title = ?, description = ?, severity = ?, confidence = ?, verification = ?, knowledge = ?, status = ?, details = ?, updated_at = ?
               WHERE organization_id = ? AND id = ?`,
            )
            .run(
              draft.title,
              draft.description,
              draft.severity,
              Math.min(1, Math.max(0, draft.confidence)),
              draft.verification,
              draft.verification === 'verified' ? 'fact' : draft.verification === 'inferred' ? 'inference' : 'hypothesis',
              nextStatus,
              JSON.stringify(mergedDetails),
              now,
              organizationId,
              prior.id,
            );
          replaceFindingEntities(this.db, organizationId, prior.id, draft.affectedEntities);
          updated += 1;
        }

        // Findings from earlier imports that are absent from this import are
        // auto-resolved only when the import is authoritative for their category
        // and domain. Out-of-scope findings are kept as unassessed, manual triage
        // statuses are never changed, and incremental imports never auto-resolve.
        const coverageScope = dataset.coverageScope;
        const coversFinding = (finding: Finding): boolean => {
          if (coverageScope.mode === 'incremental') return false;
          if (coverageScope.fullOrganization) return true;
          const observation = (finding.details as { observation?: { category?: string; domain?: string } } | undefined)?.observation;
          const category = observation?.category;
          const domain = observation?.domain;
          if (!category || !domain) return false;
          return (
            (coverageScope.categories as string[]).includes(category) && coverageScope.domains.includes(domain)
          );
        };
        const scopeLabel = `${coverageScope.mode} import assessing categories [${coverageScope.categories.join(', ')}] and domains [${coverageScope.domains.join(', ')}]`;
        let staleResolved = 0;
        let preservedOutOfScope = 0;
        for (const finding of findingsByKey.values()) {
          if (currentKeys.has(finding.dedupKey)) continue;
          if (!isActiveFinding(finding)) continue;
          if (finding.status !== 'open') {
            // Triaged or in-remediation findings keep their manual status.
            if (!coversFinding(finding)) preservedOutOfScope += 1;
            continue;
          }
          if (!coversFinding(finding)) {
            preservedOutOfScope += 1;
            continue;
          }
          const details = { ...(finding.details as Record<string, unknown>) };
          details.autoResolved = true;
          details.staleReason = `The exposure was not present in the latest GHOSTPRINT import (${scopeLabel}).`;
          details.staleAt = now;
          details.staleCoverage = {
            mode: coverageScope.mode,
            categories: coverageScope.categories,
            domains: coverageScope.domains,
            fullOrganization: coverageScope.fullOrganization,
          };
          this.db
            .prepare("UPDATE findings SET status = 'resolved', details = ?, updated_at = ? WHERE organization_id = ? AND id = ?")
            .run(JSON.stringify(details), now, organizationId, finding.id);
          staleResolved += 1;
        }

        replaceGhostprintObservations(this.db, organizationId, dataset, {
          findingIdsByFingerprint: findingIdByFingerprint,
          refs: plan.refs,
          scanRunId: run.id,
          now,
        });

        const chainResult = await this.core.buildExposureChains({ organizationId, maxChains: 60, maxDepth: 14 });
        const risk = recomputeOrganizationRisk(this.db, organizationId);

        const overview = getGhostprintOverview(this.db, organizationId);
        const evaluation = evaluateGhostprintRules(dataset.observations);
        const gaps = [...dataset.coverageGaps, ...evaluation.gaps];
        const byCategory: Record<string, number> = {};
        const byRecordType: Record<string, number> = {};
        for (const obs of dataset.observations) {
          byCategory[obs.category] = (byCategory[obs.category] ?? 0) + 1;
          byRecordType[obs.recordType] = (byRecordType[obs.recordType] ?? 0) + 1;
        }
        return {
          ingest,
          chainResult,
          risk,
          gaps,
          byCategory,
          byRecordType,
          inserted,
          updated,
          reopened,
          staleResolved,
          preservedOutOfScope,
          openFindings: overview.findings.open,
        };
      });

      const engineWarnings = [...dataset.warnings, ...engineResult.warnings, ...outcome.ingest.warnings];
      // The engine and the Core can report the same condition with an engine prefix.
      // Deduplicate by message so the summary never repeats one warning twice.
      const seenWarnings = new Set<string>();
      const warnings = engineWarnings
        .filter((warning) => {
          const key = warning.replace(/^\[[a-z0-9_-]+\]\s*/i, '').trim();
          if (seenWarnings.has(key)) return false;
          seenWarnings.add(key);
          return true;
        })
        .slice(0, 60);
      const coverageGaps = [...new Set(outcome.gaps)];
      const complete =
        engineResult.status === 'completed' &&
        coverageGaps.length === 0 &&
        (dataset.coverageProvided?.complete ?? true) !== false &&
        dataset.coverageScope.mode === 'snapshot';
      const status = complete ? 'completed' : 'partial';
      const summary: GhostprintRunSummary = {
        format: dataset.format,
        referenceDate: dataset.referenceDate,
        counts: {
          observations: dataset.observations.length,
          domains: new Set(dataset.observations.map((obs) => obs.domain)).size,
          findings: engineResult.findings.length,
          inserted: outcome.inserted,
          updated: outcome.updated,
          reopened: outcome.reopened,
          staleResolved: outcome.staleResolved,
          preservedOutOfScope: outcome.preservedOutOfScope,
          byCategory: outcome.byCategory,
          byRecordType: outcome.byRecordType,
        },
        coverage: {
          complete,
          note: complete
            ? `All ${dataset.observations.length} authorized observation(s) were validated, stored and evaluated against ${GHOSTPRINT_RULES_VERSION}. SURFACE analyzed only the uploaded observations and did not collect data from the internet.`
            : 'The import was stored, but some observations could not be evaluated (missing evidence, not-applicable records or reported coverage gaps). A gap is not proof that no exposure exists. SURFACE analyzed only the uploaded observations and did not collect data from the internet.',
          gaps: coverageGaps.slice(0, 40),
          provided: dataset.coverageProvided,
          mode: dataset.coverageScope.mode,
          categories: dataset.coverageScope.categories,
          domains: dataset.coverageScope.domains,
          fullOrganization: dataset.coverageScope.fullOrganization,
          scopeSource: dataset.coverageScope.source,
          preservedOutOfScope: outcome.preservedOutOfScope,
        },
        warnings,
        errors: [],
        staleFindingsResolved: outcome.staleResolved,
        findingsUpdated: outcome.updated,
        findingsReopened: outcome.reopened,
        partial: !complete,
      };
      const stats: Record<string, number> = {
        ...engineResult.stats,
        findingsAccepted: outcome.inserted,
        findingsUpdated: outcome.updated,
        findingsReopened: outcome.reopened,
        findingsDuplicateMerged: outcome.ingest.duplicates.length,
        evidenceStored: outcome.ingest.acceptedEvidence.length,
        chainsBuilt: outcome.chainResult.chains.length,
        chainsSkipped: outcome.chainResult.skipped.length,
        riskFindingAssessments: outcome.risk.findingAssessments,
        riskChainAssessments: outcome.risk.chainAssessments,
        riskAssetAssessments: outcome.risk.assetAssessments,
        staleFindingsResolved: outcome.staleResolved,
      };
      finishScanRun(this.db, organizationId, run.id, {
        status,
        findingsProduced: engineResult.findings.length,
        error: null,
        stats,
        packageCount: 0,
        durationMs: Date.now() - startedMs,
        summary: summary as unknown as Record<string, unknown>,
      });
      recordAudit(this.db, {
        organizationId,
        actorUserId: run.scope.authorizedByUserId,
        action: 'scan.completed',
        resourceType: 'scan_run',
        resourceId: run.id,
        metadata: {
          engine: 'ghostprint',
          status,
          observations: dataset.observations.length,
          findings: engineResult.findings.length,
          findingsUpdated: outcome.updated,
          findingsReopened: outcome.reopened,
          staleFindingsResolved: outcome.staleResolved,
          preservedOutOfScope: outcome.preservedOutOfScope,
          coverageMode: dataset.coverageScope.mode,
          rulesVersion: GHOSTPRINT_RULES_VERSION,
        },
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'The import failed unexpectedly.';
      console.error(`[scan ${run.id}] Persistence failed: ${message.slice(0, 200)}`);
      finishScanRun(this.db, organizationId, run.id, {
        status: 'failed',
        findingsProduced: 0,
        error: 'The import failed while storing results. No partial results were kept; the previous observation set and findings were kept unchanged.',
        stats: {},
        packageCount: 0,
        durationMs: Date.now() - startedMs,
        summary: {
          format: dataset.format,
          fileName: filename,
          warnings: [],
          errors: ['Persistence failure'],
          coverage: {
            complete: false,
            note: 'Persistence failed during the import transaction. The previous observation set and findings were kept unchanged.',
          },
        },
      });
      recordAudit(this.db, {
        organizationId,
        actorUserId: run.scope.authorizedByUserId,
        action: 'scan.failed',
        resourceType: 'scan_run',
        resourceId: run.id,
        metadata: { engine: 'ghostprint', reason: 'persistence_failure' },
      });
    }
  }
}

export { UPLOAD_POLICY, GHOSTPRINT_ENGINE_VERSION, GHOSTPRINT_RULES_VERSION };
