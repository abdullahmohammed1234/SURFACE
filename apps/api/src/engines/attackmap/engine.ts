import type {
  AuthorizedScope,
  EngineCapabilities,
  EngineContext,
  EngineInput,
  EngineResult,
  EntityRef,
  EvidenceDraft,
  FindingDraft,
  RelationshipDraft,
  ScopeValidation,
  SecurityEngine,
} from '@surface/shared';
import type { InfrastructureDataset, AttackmapRelationshipType } from './parser.js';
import {
  ATTACKMAP_PATH_RULES_VERSION,
  ATTACKMAP_VERSION,
  analyzeAttackPaths,
  attackmapRelationshipDedupKey,
  pathToFindingDetails,
} from './paths.js';
import type { AnalyzedAttackPath, PathAnalysisInput } from './paths.js';
import type { ResolvedAttackmapAsset, ResolvedAttackmapService } from '../../modules/attackmap-repository.js';

export const ATTACKMAP_ENGINE_VERSION = ATTACKMAP_VERSION;

export interface ResolvedAttackmapRelationship {
  type: AttackmapRelationshipType;
  from: EntityRef;
  to: EntityRef;
  provenance: string;
}

export interface AttackmapUnresolvedReference {
  relationshipIndex: number;
  source: string;
  destination: string;
  reason: string;
}

export interface AttackmapOptions {
  dataset: InfrastructureDataset;
  file: { filename: string; contentHash: string; size: number };
  assetName: string;
  assets: ResolvedAttackmapAsset[];
  services: ResolvedAttackmapService[];
  relationships: ResolvedAttackmapRelationship[];
  /** Stored data plus the resolved imported model, used for path analysis. */
  pathInput: PathAnalysisInput;
  warnings: string[];
  unresolvedReferences: AttackmapUnresolvedReference[];
  skippedRelationships: number;
  skippedServices?: number;
}

const ALLOWED_SCOPE_TARGETS = new Set(['infrastructure_model']);
const MAX_PATH_FINDINGS = 200;

/** Shared path-to-finding/evidence mapping used at import and reconciliation time. */
export function buildAttackPathFindingArtifacts(
  path: AnalyzedAttackPath,
  options: { model: { filename: string; contentHash: string }; collectedAt: string },
) {
  const derivedKey = `path:${path.pathId}`;
  const title = `Potential attack path: ${path.title}`.slice(0, 200);
  const description = `${path.description}\n\nPath type: ${path.pathType}. Supporting findings: ${path.supportingFindings.length}. Missing conditions: ${path.missingConditions.length}. This is a potential path modeled from imported data, not proof of compromise.`;
  return {
    derivedKey,
    title,
    description,
    derivedEvidence: {
      kind: 'derived' as const,
      title: `Potential attack path: ${path.title}`.slice(0, 200),
      summary: path.description.slice(0, 600),
      provenance: {
        engine: 'attackmap' as const,
        source: 'attackmap path analysis',
        sourceRecordId: path.pathId,
        tool: 'attackmap-paths',
        toolVersion: ATTACKMAP_PATH_RULES_VERSION,
        integration: `derived from uploaded model ${options.model.filename}`,
      },
      verification: path.verification,
      data: {
        rulesVersion: ATTACKMAP_PATH_RULES_VERSION,
        pathId: path.pathId,
        pathType: path.pathType,
        status: path.status,
        entry: path.entry,
        destination: path.destination,
        nodes: path.nodes,
        edges: path.edges.map((edge) => ({
          type: edge.type,
          from: edge.from,
          to: edge.to,
          relationshipKey: edge.relationshipKey,
          verification: edge.verification,
          provenance: edge.provenance,
        })),
        supportingFindingIds: path.supportingFindings.map((finding) => finding.findingId),
        assumptions: path.assumptions,
        missingConditions: path.missingConditions,
        modelFile: options.model,
      },
      collectedAt: options.collectedAt,
    },
    finding: {
      title,
      description,
      severity: path.severity,
      confidence: path.confidence,
      verification: path.verification,
      affectedEntities: path.affectedEntities,
      evidenceRefs: ['file', derivedKey],
      dedupKey: path.dedupKey,
      correlationKey: null,
      tags: ['attackmap', 'attack_path', path.pathType, ...(path.status === 'incomplete' ? ['incomplete'] : [])],
      details: {
        ...pathToFindingDetails(path),
        model: options.model,
      },
    },
  };
}

const CAPABILITIES: EngineCapabilities = {
  categories: ['attack_path'],
  relationshipTypes: ['connects_to', 'hosts', 'depends_on', 'can_access', 'administers', 'trusts', 'exposes'],
  acceptsUserInput: true,
  usesExternalSources: false,
};

/**
 * ATTACKMAP — infrastructure relationship and potential attack-path engine.
 *
 * Input: a validated, authorized infrastructure model (assets, services and
 * explicit relationships with provenance). Process: normalize entities and
 * relationships, then run bounded path analysis over the imported model plus
 * stored VULNTRACE/PRIVILEGE relationships and open findings. Findings are
 * `attack_path` category and always `inferred` or `hypothetical`; a modeled
 * path is never presented as proof of compromise. No network access, scanning
 * or exploitation is performed.
 */
export class AttackmapEngine implements SecurityEngine<AttackmapOptions> {
  readonly id = 'attackmap' as const;
  readonly name = 'ATTACKMAP';
  readonly version = ATTACKMAP_ENGINE_VERSION;
  readonly capabilities = CAPABILITIES;

  validateScope(scope: AuthorizedScope): ScopeValidation {
    const reasons: string[] = [];
    if (!scope || typeof scope !== 'object') return { valid: false, reasons: ['Scope is missing.'] };
    if (!scope.authorizedByUserId) reasons.push('Scope has no authorizing user.');
    if (!scope.authorizedAt || Number.isNaN(Date.parse(scope.authorizedAt))) reasons.push('Scope has no valid authorization timestamp.');
    if (!scope.authorizationRef) reasons.push('Scope has no authorization reference.');
    if (!Array.isArray(scope.targets) || scope.targets.length === 0) {
      reasons.push('Scope has no targets. Upload an infrastructure model to create scope.');
    } else {
      for (const target of scope.targets) {
        if (!ALLOWED_SCOPE_TARGETS.has(target.kind)) {
          reasons.push(`Target kind "${target.kind}" is not supported by ATTACKMAP. Only uploaded infrastructure models are allowed.`);
        }
        if (!target.value || target.value.length > 300) reasons.push('Target value is missing or too long.');
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target.value)) {
          reasons.push('Remote URLs are not accepted as scan targets. Upload an infrastructure model file instead.');
        }
      }
    }
    return { valid: reasons.length === 0, reasons };
  }

  async run(input: EngineInput<AttackmapOptions>, ctx: EngineContext): Promise<EngineResult> {
    const startedAt = ctx.now().toISOString();
    const scope = this.validateScope(input.scope);
    if (!scope.valid) {
      return {
        engine: this.id,
        engineVersion: this.version,
        scanRunId: input.scanRunId,
        status: 'failed',
        startedAt,
        finishedAt: ctx.now().toISOString(),
        findings: [],
        relationships: [],
        evidence: [],
        warnings: [],
        errors: [`Scope validation failed: ${scope.reasons.join(' ')}`],
        stats: {},
      };
    }

    const { dataset, file, assets, services, relationships, pathInput } = input.options;
    const warnings = [...dataset.warnings, ...input.options.warnings];
    const evidence: EvidenceDraft[] = [];
    const drafts: RelationshipDraft[] = [];
    const assetLabelById = new Map(assets.map((asset) => [asset.assetId, asset.name]));
    const assetById = new Map(assets.map((asset) => [asset.assetId, asset]));

    // Verified evidence: the uploaded infrastructure model file.
    evidence.push({
      localKey: 'file',
      kind: 'file',
      title: `Infrastructure model ${file.filename}`,
      summary: `Authorized infrastructure model parsed as ${dataset.format}: ${assets.length} asset(s), ${services.length} service(s), ${relationships.length} explicit relationship(s).`,
      provenance: {
        engine: this.id,
        source: 'uploaded infrastructure model',
        tool: 'attackmap-import-normalizer',
        toolVersion: this.version,
        integration: 'file-upload',
      },
      verification: 'verified',
      data: {
        filename: file.filename,
        format: dataset.format,
        contentHash: file.contentHash,
        size: file.size,
        assetName: input.options.assetName,
        counts: { assets: assets.length, services: services.length, relationships: relationships.length },
        unresolvedReferences: input.options.unresolvedReferences.slice(0, 20),
        skippedRelationships: input.options.skippedRelationships,
      },
      scanRunId: input.scanRunId,
      collectedAt: startedAt,
    });

    const seenRelKeys = new Set<string>();
    const pushRelationship = (type: AttackmapRelationshipType, from: EntityRef, to: EntityRef, provenance: string, derived: boolean) => {
      const dedupKey = attackmapRelationshipDedupKey(type, from, to);
      if (seenRelKeys.has(dedupKey)) return;
      seenRelKeys.add(dedupKey);
      drafts.push({
        type,
        from,
        to,
        verification: 'verified',
        confidence: 0.95,
        dedupKey,
        evidenceRefs: ['file'],
        attributes: {
          source: 'attackmap_import',
          provenance: provenance.slice(0, 300),
          declaredInModel: 'true',
          derivedFromServiceHost: derived ? 'true' : 'false',
          basis: derived ? 'service host field in the uploaded infrastructure model' : 'explicit statement in the uploaded infrastructure model',
          importHash: file.contentHash,
          importScanRunId: input.scanRunId,
        },
      });
    };

    for (const rel of relationships) {
      pushRelationship(rel.type, rel.from, rel.to, rel.provenance, false);
    }
    // A service host field is a hosting statement in the model. Derive the
    // hosts edge so the service is reachable from its host in the graph.
    for (const service of services) {
      const hostRef: EntityRef = { kind: 'asset', id: service.hostAssetId, label: assetLabelById.get(service.hostAssetId) ?? assetById.get(service.hostAssetId)?.name ?? service.hostAssetId };
      const serviceRef: EntityRef = { kind: 'service', id: service.id, label: service.name };
      pushRelationship('hosts', hostRef, serviceRef, `service "${service.name}" host field in ${file.filename}`, true);
    }

    // Newly resolved model relationships are not stored yet (they are stored by
    // the Core during ingest). Give them empty ids: the analyzer keys edges by
    // their deterministic dedup key, which matches the stored edge after ingest.
    const now = startedAt;
    const modelRelationships = drafts.map((draft) => {
      const from = draft.from;
      const to = draft.to;
      return {
        id: '',
        organizationId: input.organizationId,
        type: draft.type,
        from,
        to,
        verification: draft.verification,
        knowledge: 'fact' as const,
        confidence: draft.confidence,
        evidenceIds: [],
        hypothetical: false,
        dedupKey: draft.dedupKey ?? attackmapRelationshipDedupKey(draft.type, from, to),
        attributes: draft.attributes ?? {},
        createdAt: now,
        updatedAt: now,
      };
    });
    const analysis = analyzeAttackPaths({
      ...pathInput,
      relationships: [...pathInput.relationships.filter((rel) => rel.attributes?.source !== 'attackmap_import'), ...modelRelationships],
    });
    if (analysis.truncated) {
      warnings.push(
        `Path search reached a safety limit (${analysis.limits.maxPaths} paths, ${analysis.limits.maxExpansions} expansions, depth ${analysis.limits.maxDepth}). Only the recorded paths are shown; this is not complete coverage of every possible path.`,
      );
    }

    const findings: FindingDraft[] = [];
    const modelFile = { filename: file.filename, contentHash: file.contentHash };
    for (const path of analysis.paths.slice(0, MAX_PATH_FINDINGS)) {
      const artifact = buildAttackPathFindingArtifacts(path, { model: modelFile, collectedAt: startedAt });
      evidence.push({
        ...artifact.derivedEvidence,
        localKey: artifact.derivedKey,
        scanRunId: input.scanRunId,
      });
      findings.push({
        category: 'attack_path',
        ...artifact.finding,
        source: {
          engine: this.id,
          source: 'uploaded infrastructure model',
          engineVersion: this.version,
          sourceRecordId: path.pathId,
          collectedAt: startedAt,
        },
      });
    }
    if (analysis.paths.length > MAX_PATH_FINDINGS) {
      warnings.push(`Path analysis produced ${analysis.paths.length} paths; only the highest-ranked ${MAX_PATH_FINDINGS} were stored as findings.`);
    }

    const unresolved = input.options.unresolvedReferences;
    if (unresolved.length > 0) {
      warnings.push(
        `${unresolved.length} relationship(s) were skipped because an endpoint could not be resolved in this organization. No relationship was invented.`,
      );
    }
    if (input.options.skippedRelationships > 0) {
      warnings.push(`${input.options.skippedRelationships} imported relationship(s) were skipped during entity resolution.`);
    }

    const skippedServices = input.options.skippedServices ?? 0;
    const completedWithGaps = unresolved.length > 0 || input.options.skippedRelationships > 0 || skippedServices > 0 || analysis.truncated;
    return {
      engine: this.id,
      engineVersion: this.version,
      scanRunId: input.scanRunId,
      status: completedWithGaps ? 'partial' : 'completed',
      startedAt,
      finishedAt: ctx.now().toISOString(),
      findings,
      relationships: drafts,
      evidence,
      warnings,
      errors: [],
      stats: {
        assets: assets.length,
        services: services.length,
        relationshipsImported: relationships.length,
        relationshipsDerivedHosts: drafts.length - relationships.length,
        relationshipsStored: drafts.length,
        relationshipsSkipped: input.options.skippedRelationships,
        skippedServices,
        unresolvedReferences: unresolved.length,
        paths: analysis.paths.length,
        pathsStored: findings.length,
        pathsPotential: analysis.summary.byStatus.potential ?? 0,
        pathsIncomplete: analysis.summary.byStatus.incomplete ?? 0,
        pathsTruncated: analysis.truncated ? 1 : 0,
        pathExpansions: analysis.expansions,
        findings: findings.length,
        evidenceRecords: evidence.length,
      },
    };
  }
}

export type { InfrastructureDataset };
