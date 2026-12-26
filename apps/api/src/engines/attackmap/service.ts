import { randomUUID } from 'node:crypto';
import type { Asset, AuthorizedScope, EngineResult, EntityRef, Relationship } from '@surface/shared';
import type { Db } from '../../db/database.js';
import { nowIso } from '../../db/database.js';
import { AppError, badRequest, conflict } from '../../lib/errors.js';
import { createAsset, getAsset } from '../../modules/assets.js';
import type { SurfaceIntelligenceCore } from '../../core/intelligenceCore.js';
import { recomputeOrganizationRisk } from '../../core/riskService.js';
import { recordAudit } from '../../audit/service.js';
import { validateUpload, UPLOAD_POLICY } from '../../upload/safeUpload.js';
import { createScanRun, finishScanRun, hasActiveScan, markScanRunning } from '../../modules/vulntrace-repository.js';
import type { ScanRunRecord } from '../../modules/vulntrace-repository.js';
import {
  countAttackmapModel,
  findAssetByStableIdentifier,
  getAttackmapAssetMap,
  loadAttackmapAnalyzerInput,
  replaceAttackmapModel,
} from '../../modules/attackmap-repository.js';
import type { ResolvedAttackmapAsset, ResolvedAttackmapService } from '../../modules/attackmap-repository.js';
import { InfrastructureImportError, parseInfrastructureImport } from './parser.js';
import type { InfrastructureDataset } from './parser.js';
import { AttackmapEngine, ATTACKMAP_ENGINE_VERSION } from './engine.js';
import type { AttackmapUnresolvedReference, ResolvedAttackmapRelationship } from './engine.js';
import { serviceEntityId } from './ids.js';
import { ATTACKMAP_PATH_RULES_VERSION, attackmapRelationshipDedupKey } from './paths.js';
import { reconcileAttackmapPaths } from '../../modules/attackmap-reconcile.js';

export interface AttackmapServiceOptions {
  /** Called when a background import throws unexpectedly (tests use this to surface errors). */
  onBackgroundError?: (error: unknown) => void;
}

export interface SubmitAttackmapInput {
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
  if (error instanceof InfrastructureImportError) {
    throw new AppError(400, 'BAD_REQUEST', 'The infrastructure model is not valid. Nothing was imported.', {
      reason: error.code,
      issues: error.issues,
    });
  }
  throw error;
}

/** Validate an uploaded infrastructure model before any scan run is created. */
export function validateAttackmapUpload(filename: string, content: string): { buffer: Buffer; hash: string; dataset: InfrastructureDataset } {
  if (typeof filename !== 'string' || typeof content !== 'string') {
    throw badRequest('filename and content must be strings.');
  }
  const lower = filename.toLowerCase();
  const isCsv = lower.endsWith('.csv');
  const isJson = lower.endsWith('.json');
  if (!isCsv && !isJson) {
    throw new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', 'ATTACKMAP accepts infrastructure models as .json or .csv files.');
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
  let dataset: InfrastructureDataset;
  try {
    dataset = parseInfrastructureImport(filename, content);
  } catch (error) {
    throwImportError(error);
  }
  return { buffer, hash: validated.contentHash, dataset };
}

interface ResolvedModel {
  assets: ResolvedAttackmapAsset[];
  services: ResolvedAttackmapService[];
  relationships: ResolvedAttackmapRelationship[];
  unresolvedReferences: AttackmapUnresolvedReference[];
  skippedRelationships: number;
  skippedServices: number;
  warnings: string[];
}

type EndpointResult = { ok: true; ref: EntityRef } | { ok: false; reason: string };

/**
 * Resolve imported infrastructure entities against this organization only.
 * Matching uses exact stable identifiers: imported asset/service ids, stored
 * core asset ids, stored mapping ids and documented PRIVILEGE/VULNTRACE
 * identifiers. Display-name similarity is never used.
 */
function resolveModel(db: Db, organizationId: string, dataset: InfrastructureDataset, _filename: string): ResolvedModel {
  const warnings: string[] = [];
  const existingMap = getAttackmapAssetMap(db, organizationId);
  const resolvedAssets: ResolvedAttackmapAsset[] = [];
  const assetById = new Map<string, ResolvedAttackmapAsset>();
  const assetByExternalLower = new Map<string, ResolvedAttackmapAsset>();
  let created = 0;
  let updated = 0;

  for (const record of dataset.assets) {
    const identifier = `attackmap:${record.externalId}`;
    const mappedId = existingMap.get(record.externalId);
    let existing: Asset | null = mappedId ? getAsset(db, organizationId, mappedId) : null;
    if (!existing) {
      const rows = db
        .prepare('SELECT id, identifiers FROM assets WHERE organization_id = ?')
        .all(organizationId) as Array<{ id: string; identifiers: string }>;
      const matches = rows.filter((row) => {
        try {
          const identifiers = JSON.parse(row.identifiers) as unknown;
          return Array.isArray(identifiers) && identifiers.includes(identifier);
        } catch {
          return false;
        }
      });
      if (matches.length === 1) existing = getAsset(db, organizationId, matches[0]!.id);
    }

    let asset: Asset;
    if (existing) {
      const identifiers = existing.identifiers.includes(identifier) ? existing.identifiers : [...existing.identifiers, identifier].slice(0, 50);
      const context = { ...existing.context };
      if (record.internetExposed !== null) context.internetExposed = record.internetExposed;
      db.prepare(
        `UPDATE assets SET name = ?, type = ?, criticality = ?, environment = ?, owner = ?, identifiers = ?, context = ?, updated_at = ?
         WHERE organization_id = ? AND id = ?`,
      ).run(
        record.name,
        record.type,
        record.criticality,
        record.environment,
        record.owner,
        JSON.stringify(identifiers),
        JSON.stringify(context),
        nowIso(),
        organizationId,
        existing.id,
      );
      asset = getAsset(db, organizationId, existing.id) as Asset;
      updated += 1;
    } else {
      asset = createAsset(
        db,
        organizationId,
        {
          name: record.name,
          type: record.type,
          criticality: record.criticality,
          ...(record.environment !== null ? { environment: record.environment } : {}),
          ...(record.owner !== null ? { owner: record.owner } : {}),
          identifiers: [identifier],
          context: record.internetExposed === null ? {} : { internetExposed: record.internetExposed },
        },
        'attackmap-import',
      );
      created += 1;
    }
    const resolved: ResolvedAttackmapAsset = {
      externalId: record.externalId,
      assetId: asset.id,
      name: record.name,
      type: record.type,
      criticality: record.criticality,
      environment: record.environment,
      owner: record.owner,
      internetExposed: record.internetExposed,
      description: record.description,
    };
    resolvedAssets.push(resolved);
    assetById.set(record.externalId, resolved);
    assetByExternalLower.set(record.externalId.toLowerCase(), resolved);
  }
  if (created + updated > 0) {
    warnings.push(`Asset inventory: ${created} asset(s) created, ${updated} existing asset(s) updated from the model.`);
  }

  // Services: host must resolve to an imported asset or an exact stored asset identifier.
  const resolvedServices: ResolvedAttackmapService[] = [];
  const serviceByExternalLower = new Map<string, ResolvedAttackmapService>();
  let skippedServices = 0;
  const resolveAssetRef = (raw: string): ResolvedAttackmapAsset | string => {
    if (raw.startsWith('asset:')) {
      const key = raw.slice('asset:'.length);
      const local = assetById.get(key) ?? assetByExternalLower.get(key.toLowerCase());
      if (local) return local;
      const assetId = findAssetByStableIdentifier(db, organizationId, key);
      if (!assetId) return `host asset reference "${raw}" was not found in this organization`;
      const asset = getAsset(db, organizationId, assetId);
      if (!asset) return `host asset reference "${raw}" was not found in this organization`;
      return { externalId: key, assetId: asset.id, name: asset.name, type: asset.type, criticality: asset.criticality, environment: asset.environment, owner: asset.owner, internetExposed: null, description: null };
    }
    const local = assetById.get(raw) ?? assetByExternalLower.get(raw.toLowerCase());
    if (local) return local;
    return `host asset "${raw}" is not part of this import`;
  };

  for (const record of dataset.services) {
    const host = resolveAssetRef(record.host);
    if (typeof host === 'string') {
      skippedServices += 1;
      warnings.push(`Service "${record.externalId}" was skipped: ${host}.`);
      continue;
    }
    const resolved: ResolvedAttackmapService = {
      id: serviceEntityId(organizationId, record.externalId),
      externalId: record.externalId,
      name: record.name,
      serviceType: record.serviceType,
      hostAssetId: host.assetId,
      port: record.port,
      protocol: record.protocol,
      exposure: record.exposure,
      description: record.description,
    };
    resolvedServices.push(resolved);
    serviceByExternalLower.set(record.externalId.toLowerCase(), resolved);
  }

  const unresolvedReferences: AttackmapUnresolvedReference[] = [];
  const resolvedRelationships: ResolvedAttackmapRelationship[] = [];
  let skippedRelationships = 0;

  const resolveEndpoint = (raw: string): EndpointResult => {
    const prefixIndex = raw.indexOf(':');
    const prefix = prefixIndex > 0 ? raw.slice(0, prefixIndex) : null;
    const knownPrefix = prefix !== null && ['asset', 'service', 'identity', 'role', 'permission', 'package'].includes(prefix);
    if (!knownPrefix) {
      const asset = assetById.get(raw) ?? assetByExternalLower.get(raw.toLowerCase());
      if (asset) return { ok: true, ref: { kind: 'asset', id: asset.assetId, label: asset.name } };
      const service = serviceByExternalLower.get(raw.toLowerCase());
      if (service) return { ok: true, ref: { kind: 'service', id: service.id, label: service.name } };
      return { ok: false, reason: 'no imported asset or service has this id' };
    }
    const key = raw.slice(prefixIndex + 1);
    switch (prefix) {
      case 'asset': {
        const local = assetById.get(key) ?? assetByExternalLower.get(key.toLowerCase());
        if (local) return { ok: true, ref: { kind: 'asset', id: local.assetId, label: local.name } };
        const assetId = findAssetByStableIdentifier(db, organizationId, key);
        if (!assetId) return { ok: false, reason: 'no asset in this organization matches the stable identifier' };
        const asset = getAsset(db, organizationId, assetId);
        return asset ? { ok: true, ref: { kind: 'asset', id: asset.id, label: asset.name } } : { ok: false, reason: 'asset no longer exists' };
      }
      case 'service': {
        const local = serviceByExternalLower.get(key.toLowerCase());
        if (local) return { ok: true, ref: { kind: 'service', id: local.id, label: local.name } };
        return { ok: false, reason: 'service is not part of this import' };
      }
      case 'identity': {
        const row = db
          .prepare('SELECT id, principal, display_name FROM identities WHERE organization_id = ? AND (id = ? OR principal = ?) ORDER BY id ASC LIMIT 2')
          .all(organizationId, key, key) as Array<{ id: string; principal: string; display_name: string | null }>;
        if (row.length !== 1) return { ok: false, reason: row.length === 0 ? 'no identity in PRIVILEGE data matches this stable identifier' : 'identity reference is ambiguous' };
        return { ok: true, ref: { kind: 'identity', id: row[0]!.id, label: row[0]!.display_name ?? row[0]!.principal } };
      }
      case 'role': {
        const row = db
          .prepare('SELECT id, name FROM roles WHERE organization_id = ? AND (id = ? OR external_id = ?) ORDER BY id ASC LIMIT 2')
          .all(organizationId, key, key) as Array<{ id: string; name: string }>;
        if (row.length !== 1) return { ok: false, reason: row.length === 0 ? 'no role in PRIVILEGE data matches this stable identifier' : 'role reference is ambiguous' };
        return { ok: true, ref: { kind: 'role', id: row[0]!.id, label: row[0]!.name } };
      }
      case 'permission': {
        const row = db
          .prepare('SELECT id, key FROM access_permissions WHERE organization_id = ? AND (id = ? OR external_id = ?) ORDER BY id ASC LIMIT 2')
          .all(organizationId, key, key) as Array<{ id: string; key: string }>;
        if (row.length !== 1) return { ok: false, reason: row.length === 0 ? 'no permission in PRIVILEGE data matches this stable identifier' : 'permission reference is ambiguous' };
        return { ok: true, ref: { kind: 'permission', id: row[0]!.id, label: row[0]!.key } };
      }
      case 'package': {
        const row = db
          .prepare('SELECT id, name, version FROM software_packages WHERE organization_id = ? AND (id = ? OR purl = ?) ORDER BY id ASC LIMIT 2')
          .all(organizationId, key, key) as Array<{ id: string; name: string; version: string | null }>;
        if (row.length !== 1) return { ok: false, reason: row.length === 0 ? 'no software package in VULNTRACE data matches this stable identifier' : 'package reference is ambiguous' };
        return { ok: true, ref: { kind: 'software_package', id: row[0]!.id, label: `${row[0]!.name}@${row[0]!.version ?? 'unknown'}` } };
      }
      default:
        return { ok: false, reason: 'unsupported reference prefix' };
    }
  };

  dataset.relationships.forEach((rel, index) => {
    const source = resolveEndpoint(rel.source);
    const destination = resolveEndpoint(rel.destination);
    if (!source.ok || !destination.ok) {
      const reason = [source.ok ? null : `source: ${source.reason}`, destination.ok ? null : `destination: ${destination.reason}`].filter(Boolean).join('; ');
      unresolvedReferences.push({ relationshipIndex: index, source: rel.source, destination: rel.destination, reason });
      skippedRelationships += 1;
      return;
    }
    if (source.ref.kind === destination.ref.kind && source.ref.id === destination.ref.id) {
      unresolvedReferences.push({ relationshipIndex: index, source: rel.source, destination: rel.destination, reason: 'source and destination resolve to the same entity; relationship skipped' });
      skippedRelationships += 1;
      return;
    }
    resolvedRelationships.push({ type: rel.type, from: source.ref, to: destination.ref, provenance: rel.provenance });
  });

  return { assets: resolvedAssets, services: resolvedServices, relationships: resolvedRelationships, unresolvedReferences, skippedRelationships, skippedServices, warnings };
}

function buildPseudoRelationships(
  relationships: ResolvedAttackmapRelationship[],
  services: ResolvedAttackmapService[],
  assets: ResolvedAttackmapAsset[],
  filename: string,
  organizationId: string,
  fileHash: string,
  scanRunId: string,
): Relationship[] {
  const now = nowIso();
  const list: Relationship[] = [];
  const labels = new Map(assets.map((asset) => [asset.assetId, asset.name]));
  const seen = new Set<string>();
  const add = (type: Relationship['type'], from: EntityRef, to: EntityRef, provenance: string) => {
    const dedupKey = attackmapRelationshipDedupKey(type, from, to);
    if (seen.has(dedupKey)) return;
    seen.add(dedupKey);
    list.push({
      id: '',
      organizationId,
      type,
      from,
      to,
      verification: 'verified',
      knowledge: 'fact',
      confidence: 0.95,
      evidenceIds: [],
      hypothetical: false,
      dedupKey,
      attributes: { source: 'attackmap_import', provenance, importHash: fileHash, importScanRunId: scanRunId },
      createdAt: now,
      updatedAt: now,
    });
  };
  for (const rel of relationships) add(rel.type, rel.from, rel.to, rel.provenance);
  for (const service of services) {
    add('hosts', { kind: 'asset', id: service.hostAssetId, label: labels.get(service.hostAssetId) ?? service.hostAssetId }, { kind: 'service', id: service.id, label: service.name }, `service "${service.name}" host field in ${filename}`);
  }
  return list;
}

/**
 * Orchestrates ATTACKMAP imports: validates the model synchronously, creates a
 * scan run, resolves and stores the model, runs the engine, ingests findings
 * and relationships through the Intelligence Core, resolves stale findings,
 * prunes stale imported relationships, rebuilds exposure chains and risk.
 *
 * ATTACKMAP findings never enter exposure chains; modeled paths stay distinct
 * from connected-component chains.
 */
export class AttackmapScanService {
  private readonly engine = new AttackmapEngine();

  constructor(
    private readonly db: Db,
    private readonly core: SurfaceIntelligenceCore,
    private readonly options: AttackmapServiceOptions = {},
  ) {}

  submitScan(input: SubmitAttackmapInput): ScanRunRecord {
    const { hash, dataset } = validateAttackmapUpload(input.filename, input.content);

    if (hasActiveScan(this.db, input.organizationId)) {
      throw conflict('A scan or import is already running for this organization. Wait for it to finish.');
    }

    const now = nowIso();
    const scope: AuthorizedScope = {
      scopeId: `scope_${randomUUID()}`,
      authorizedByUserId: input.userId,
      authorizedAt: now,
      authorizationRef: `user-upload:${hash.slice(0, 16)}`,
      targets: [{ kind: 'infrastructure_model', value: input.filename }],
    };
    const run = createScanRun(this.db, {
      organizationId: input.organizationId,
      engine: 'attackmap',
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
        engine: 'attackmap',
        filename: input.filename,
        format: dataset.format,
        assets: dataset.assets.length,
        services: dataset.services.length,
        relationships: dataset.relationships.length,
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

  private async execute(run: ScanRunRecord, dataset: InfrastructureDataset, filename: string, hash: string): Promise<void> {
    const organizationId = run.organizationId;
    const startedMs = Date.now();
    markScanRunning(this.db, organizationId, run.id);
    const modelLabel = (dataset.assetName ?? filename.replace(/\.(json|csv)$/i, '')).slice(0, 200) || 'Infrastructure model';

    let engineResult: EngineResult;
    let resolvedModel: ResolvedModel | null;
    try {
      resolvedModel = resolveModel(this.db, organizationId, dataset, filename);
      replaceAttackmapModel(
        this.db,
        organizationId,
        resolvedModel.assets,
        resolvedModel.services,
        { filename, hash },
        run.id,
      );
      const baseInput = loadAttackmapAnalyzerInput(this.db, organizationId);
      // Previous ATTACKMAP relationships are replaced by this import; remove them
      // from the analysis input and add the newly resolved model edges instead.
      baseInput.relationships = baseInput.relationships.filter((rel) => rel.attributes?.source !== 'attackmap_import');
      engineResult = await this.engine.run(
        {
          organizationId,
          scanRunId: run.id,
          scope: run.scope,
          options: {
            dataset,
            file: { filename, contentHash: hash, size: Buffer.byteLength(JSON.stringify({ assets: dataset.assets, services: dataset.services, relationships: dataset.relationships })) },
            assetName: modelLabel,
            assets: resolvedModel.assets,
            services: resolvedModel.services,
            relationships: resolvedModel.relationships,
            pathInput: baseInput,
            warnings: resolvedModel.warnings,
            unresolvedReferences: resolvedModel.unresolvedReferences,
            skippedRelationships: resolvedModel.skippedRelationships,
            skippedServices: resolvedModel.skippedServices,
          },
        },
        { organizationId, scanRunId: run.id, now: () => new Date(), logger: noopLogger },
      );
    } catch (error) {
      const message = error instanceof Error ? error.message.slice(0, 200) : 'unknown error';
      finishScanRun(this.db, organizationId, run.id, {
        status: 'failed',
        findingsProduced: 0,
        error: 'The import failed during model resolution or path analysis. The previous model was kept where possible.',
        stats: {},
        packageCount: 0,
        durationMs: Date.now() - startedMs,
        summary: {
          format: dataset.format,
          fileName: filename,
          fileHash: hash,
          counts: { assets: dataset.assets.length, services: dataset.services.length, relationships: dataset.relationships.length },
          coverage: { complete: false, note: 'The model was validated but analysis failed. No new paths were stored.' },
          warnings: [...dataset.warnings],
          errors: [message],
          partial: true,
        },
      });
      recordAudit(this.db, {
        organizationId,
        actorUserId: run.scope.authorizedByUserId,
        action: 'scan.failed',
        resourceType: 'scan_run',
        resourceId: run.id,
        metadata: { engine: 'attackmap', reason: 'engine_failed' },
      });
      return;
    }

    try {
      const ingest = await this.core.ingest({ organizationId, scanRunId: run.id, results: [engineResult] });

      // Imported ATTACKMAP relationships from earlier imports that are not in
      // this import are removed; other engines' relationships are never touched.
      const currentRelKeys = new Set(engineResult.relationships.map((r) => r.dedupKey).filter((key): key is string => Boolean(key)));
      const relRows = this.db
        .prepare('SELECT id, dedup_key, attributes FROM relationships WHERE organization_id = ?')
        .all(organizationId) as Array<{ id: string; dedup_key: string; attributes: string }>;
      const staleRels = relRows.filter((row) => {
        try {
          const attrs = JSON.parse(row.attributes) as Record<string, unknown>;
          return attrs.source === 'attackmap_import' && !currentRelKeys.has(row.dedup_key);
        } catch {
          return false;
        }
      });
      if (staleRels.length > 0) {
        const deleteEvidence = this.db.prepare('DELETE FROM relationship_evidence WHERE relationship_id = ?');
        const deleteRel = this.db.prepare('DELETE FROM relationships WHERE organization_id = ? AND id = ?');
        for (const row of staleRels) {
          deleteEvidence.run(row.id);
          deleteRel.run(organizationId, row.id);
        }
      }

      const chainResult = await this.core.buildExposureChains({ organizationId, maxChains: 60, maxDepth: 14 });
      // Reconcile persisted path findings with the live analyzer after the new
      // relationships are in place: updates in place, resolves stale paths and
      // keeps the import path lifecycle identical to triage reconciliation.
      let staleFindingsResolved = 0;
      try {
        const reconcile = reconcileAttackmapPaths(this.db, organizationId, {
          trigger: 'attackmap_import',
          actorUserId: run.scope.authorizedByUserId,
        });
        staleFindingsResolved = reconcile.resolved;
      } catch (error) {
        recordAudit(this.db, {
          organizationId,
          actorUserId: run.scope.authorizedByUserId,
          action: 'attackmap.reconcile_failed',
          resourceType: 'scan_run',
          resourceId: run.id,
          metadata: {
            trigger: 'attackmap_import',
            error: error instanceof Error ? error.message.slice(0, 200) : 'unknown error',
          },
        });
        throw error;
      }
      const risk = recomputeOrganizationRisk(this.db, organizationId);

      const counts = countAttackmapModel(this.db, organizationId);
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
        skippedServices: resolvedModel?.skippedServices ?? 0,
      };
      const findingsProduced = ingest.acceptedFindings.length + ingest.duplicates.length;
      const partial = status === 'partial' || staleRels.length > 0;
      finishScanRun(this.db, organizationId, run.id, {
        status,
        findingsProduced,
        error: null,
        stats,
        packageCount: counts.assets + counts.services,
        durationMs: Date.now() - startedMs,
        summary: {
          format: dataset.format,
          fileName: filename,
          fileHash: hash,
          assetName: modelLabel,
          counts: {
            assets: counts.assets,
            services: counts.services,
            relationships: counts.relationships,
            paths: engineResult.stats.paths ?? 0,
            pathsStored: engineResult.stats.pathsStored ?? 0,
          },
          coverage: {
            complete: resolvedModel?.unresolvedReferences.length === 0 && (resolvedModel?.skippedRelationships ?? 0) === 0 && (engineResult.stats.pathsTruncated ?? 0) === 0,
            note: `The uploaded model was imported as a full snapshot for this organization. Analysis covers only the imported assets, services, explicit relationships and linked findings stored in this organization. Missing relationships are not treated as proof of absence.`,
            unresolvedReferences: resolvedModel?.unresolvedReferences.slice(0, 20) ?? [],
            skippedRelationships: resolvedModel?.skippedRelationships ?? 0,
            skippedServices: resolvedModel?.skippedServices ?? 0,
          },
          pathSummary: {
            total: engineResult.stats.paths ?? 0,
            potential: engineResult.stats.pathsPotential ?? 0,
            incomplete: engineResult.stats.pathsIncomplete ?? 0,
            truncated: (engineResult.stats.pathsTruncated ?? 0) > 0,
          },
          warnings: summaryWarnings,
          errors: [],
          staleFindingsResolved,
          partial,
        },
      });
      recordAudit(this.db, {
        organizationId,
        actorUserId: run.scope.authorizedByUserId,
        action: 'scan.completed',
        resourceType: 'scan_run',
        resourceId: run.id,
        metadata: {
          engine: 'attackmap',
          status,
          findings: findingsProduced,
          paths: engineResult.stats.paths ?? 0,
          assets: counts.assets,
          services: counts.services,
          relationships: counts.relationships,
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
        metadata: { engine: 'attackmap', reason: 'persistence_failure' },
      });
    }
  }
}

export { UPLOAD_POLICY, ATTACKMAP_ENGINE_VERSION, ATTACKMAP_PATH_RULES_VERSION };
export { buildPseudoRelationships };
