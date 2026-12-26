import { buildCorrelationKey, buildDedupKey } from '@surface/shared';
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
import type { GhostprintDataset } from './parser.js';
import {
  GHOSTPRINT_ENGINE_VERSION,
  GHOSTPRINT_RULES_VERSION,
  evaluateGhostprintRules,
} from './rules.js';
import type { GhostprintRuleMatch } from './rules.js';

const ALLOWED_SCOPE_TARGETS = new Set(['exposure_observations']);
const MAX_FINDINGS = 1000;

export interface GhostprintAssetRefs {
  primary: EntityRef;
  related: EntityRef[];
}

export interface GhostprintOptions {
  dataset: GhostprintDataset;
  file: { filename: string; contentHash: string; size: number };
  assetName: string;
  /** Resolved assets by observation fingerprint. */
  assetRefs: Map<string, GhostprintAssetRefs>;
  maxFindings?: number;
}

const CAPABILITIES: EngineCapabilities = {
  categories: ['identity_exposure', 'misconfiguration'],
  relationshipTypes: ['exposes', 'related_to'],
  acceptsUserInput: true,
  usesExternalSources: false,
};

/**
 * GHOSTPRINT — organizational digital exposure intelligence.
 *
 * Input: authorized, validated exposure observations (JSON or CSV). Process:
 * evaluate the documented deterministic ruleset (ghostprint-rules-0.1) over the
 * supplied records and emit findings and evidence as drafts. No network access,
 * crawling, scraping, scanning or collection is performed. Findings are inferred
 * from supplied observations (or explicit missing-evidence records) and never
 * claim compromise.
 */
export class GhostprintEngine implements SecurityEngine<GhostprintOptions> {
  readonly id = 'ghostprint' as const;
  readonly name = 'GHOSTPRINT';
  readonly version = GHOSTPRINT_ENGINE_VERSION;
  readonly capabilities = CAPABILITIES;

  validateScope(scope: AuthorizedScope): ScopeValidation {
    const reasons: string[] = [];
    if (!scope || typeof scope !== 'object') return { valid: false, reasons: ['Scope is missing.'] };
    if (!scope.authorizedByUserId) reasons.push('Scope has no authorizing user.');
    if (!scope.authorizedAt || Number.isNaN(Date.parse(scope.authorizedAt))) reasons.push('Scope has no valid authorization timestamp.');
    if (!scope.authorizationRef) reasons.push('Scope has no authorization reference.');
    if (!Array.isArray(scope.targets) || scope.targets.length === 0) {
      reasons.push('Scope has no targets. Upload an observation bundle to create scope.');
    } else {
      for (const target of scope.targets) {
        if (!ALLOWED_SCOPE_TARGETS.has(target.kind)) {
          reasons.push(`Target kind "${target.kind}" is not supported by GHOSTPRINT. Only uploaded exposure observations are allowed.`);
        }
        if (!target.value || target.value.length > 300) reasons.push('Target value is missing or too long.');
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target.value)) {
          reasons.push('Remote URLs are not accepted as scan targets. GHOSTPRINT uses authorized imported observations only.');
        }
      }
    }
    return { valid: reasons.length === 0, reasons };
  }

  async run(input: EngineInput<GhostprintOptions>, ctx: EngineContext): Promise<EngineResult> {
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

    const { dataset, file, assetRefs } = input.options;
    const warnings = [...dataset.warnings];
    const evidence: EvidenceDraft[] = [];
    const findings: FindingDraft[] = [];
    const relationships: RelationshipDraft[] = [];

    const byCategory: Record<string, number> = {};
    const byRecordType: Record<string, number> = {};
    for (const obs of dataset.observations) {
      byCategory[obs.category] = (byCategory[obs.category] ?? 0) + 1;
      byRecordType[obs.recordType] = (byRecordType[obs.recordType] ?? 0) + 1;
    }
    const domains = [...new Set(dataset.observations.map((obs) => obs.domain))].sort();

    // Verified file evidence: the uploaded authorized observation bundle.
    evidence.push({
      localKey: 'file',
      kind: 'file',
      title: `GHOSTPRINT observations ${file.filename}`,
      summary: `Authorized organizational exposure observations parsed as ${dataset.format}: ${dataset.observations.length} observation(s) across ${domains.length} domain(s). Reference date ${dataset.referenceDate}.`,
      provenance: {
        engine: this.id,
        source: 'uploaded exposure observations',
        tool: 'ghostprint-import-normalizer',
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
        referenceDate: dataset.referenceDate,
        counts: { observations: dataset.observations.length, domains: domains.length, byCategory, byRecordType },
        coverage: dataset.coverageProvided,
        coverageScope: dataset.coverageScope,
      },
      scanRunId: input.scanRunId,
      collectedAt: startedAt,
    });

    const evaluation = evaluateGhostprintRules(dataset.observations, { maxFindings: input.options.maxFindings ?? MAX_FINDINGS });
    if (evaluation.overflow > 0) {
      warnings.push(`Rule evaluation matched more findings than the import limit; only ${evaluation.matches.length} are included in this import (${evaluation.overflow} not stored).`);
    }
    const gaps = [...dataset.coverageGaps, ...evaluation.gaps];
    if (gaps.length > 0) {
      warnings.push(`${gaps.length} observation(s) were not converted into findings (missing evidence, public or not applicable observations). Stored observations remain for coverage; a gap is not proof of absence.`);
    }

    for (const match of evaluation.matches) {
      const refs = assetRefs.get(match.observation.fingerprint) ?? null;
      const primary: EntityRef = refs?.primary ?? { kind: 'asset', id: `unresolved:${match.observation.domain}`, label: match.observation.domain };
      const affected: EntityRef[] = [primary];
      const seen = new Set([`${primary.kind}:${primary.id}`]);
      for (const extra of refs?.related ?? []) {
        const key = `${extra.kind}:${extra.id}`;
        if (seen.has(key)) continue;
        seen.add(key);
        affected.push(extra);
      }
      const derivedKey = `derived:${match.rule.code}:${match.observation.fingerprint}`;
      const obs = match.observation;
      evidence.push({
        localKey: derivedKey,
        kind: 'derived',
        title: `Rule ${match.rule.code}: ${match.rule.name}`.slice(0, 200),
        summary: match.title.slice(0, 400),
        provenance: {
          engine: this.id,
          source: 'ghostprint rule evaluation',
          sourceRecordId: `${match.rule.code}:${obs.fingerprint}`.slice(0, 200),
          tool: 'ghostprint-rules',
          toolVersion: GHOSTPRINT_RULES_VERSION,
          integration: `derived from uploaded observations ${file.filename}`,
        },
        verification: 'inferred',
        data: {
          rule: {
            code: match.rule.code,
            name: match.rule.name,
            description: match.rule.description,
            conditions: match.rule.conditions,
            requiredEvidence: match.rule.requiredEvidence,
            rulesVersion: GHOSTPRINT_RULES_VERSION,
          },
          observation: {
            fingerprint: obs.fingerprint,
            externalId: obs.externalId,
            recordType: obs.recordType,
            category: obs.category,
            domain: obs.domain,
            source: obs.source,
            sourceUrl: obs.sourceUrl,
            observedAt: obs.observedAt,
            referenceDate: obs.referenceDate,
            description: obs.description,
            evidence: obs.evidence,
            metadata: obs.metadata,
            collectionMethod: obs.collectionMethod,
          },
          observationStatus: match.observationStatus,
          facts: match.facts,
          recommendation: match.remediation,
          limitations: match.rule.limitations,
          snapshotFile: { filename: file.filename, contentHash: file.contentHash, referenceDate: dataset.referenceDate },
        },
        scanRunId: input.scanRunId,
        collectedAt: startedAt,
      });

      const externalId = `${match.rule.code}:${obs.fingerprint}`;
      const dedupKey = buildDedupKey({
        category: match.findingCategory,
        externalId,
        primaryEntityId: primary.id,
        title: externalId,
      });
      findings.push({
        category: match.findingCategory,
        title: match.title,
        description: `${match.description}\n\nRecommendation: ${match.remediation}`,
        severity: match.severity,
        confidence: match.confidence,
        verification: 'inferred',
        source: {
          engine: this.id,
          source: obs.source,
          engineVersion: this.version,
          sourceRecordId: externalId.slice(0, 200),
          ...(obs.sourceUrl ? { sourceUrl: obs.sourceUrl } : {}),
          collectedAt: obs.observedAt,
        },
        affectedEntities: affected,
        evidenceRefs: ['file', derivedKey],
        dedupKey,
        correlationKey: buildCorrelationKey({ externalId: `${match.rule.code}:${obs.domain}`, entityId: primary.id }),
        tags: ['ghostprint', match.rule.code, obs.recordType, obs.category],
        details: {
          rule: { code: match.rule.code, name: match.rule.name, description: match.rule.description },
          rulesVersion: GHOSTPRINT_RULES_VERSION,
          recommendation: match.remediation,
          limitations: match.rule.limitations,
          facts: match.facts,
          observationStatus: match.observationStatus,
          observation: {
            fingerprint: obs.fingerprint,
            externalId: obs.externalId,
            recordType: obs.recordType,
            category: obs.category,
            domain: obs.domain,
            source: obs.source,
            sourceUrl: obs.sourceUrl,
            collectionMethod: obs.collectionMethod,
            observedAt: obs.observedAt,
            referenceDate: obs.referenceDate,
            description: obs.description,
            evidence: obs.evidence,
            metadata: obs.metadata,
          },
          firstObservedAt: obs.observedAt,
          lastObservedAt: obs.observedAt,
          snapshot: { format: dataset.format, referenceDate: dataset.referenceDate, fileHash: file.contentHash, fileName: file.filename },
          disclaimer:
            'GHOSTPRINT analyzes authorized imported observations only. It does not collect data from the internet and does not claim compromise, breach or unauthorized access.',
        },
      });
    }

    const confidenceDistribution: Record<string, number> = {};
    for (const finding of findings) {
      const bucket = finding.confidence >= 0.8 ? 'high' : finding.confidence >= 0.6 ? 'medium' : 'low';
      confidenceDistribution[bucket] = (confidenceDistribution[bucket] ?? 0) + 1;
    }
    const complete = gaps.length === 0 && evaluation.overflow === 0 && (dataset.coverageProvided?.complete ?? true) !== false;

    return {
      engine: this.id,
      engineVersion: this.version,
      scanRunId: input.scanRunId,
      status: complete ? 'completed' : 'partial',
      startedAt,
      finishedAt: ctx.now().toISOString(),
      findings,
      relationships,
      evidence,
      warnings,
      errors: [],
      stats: {
        ...evaluation.stats,
        observations: dataset.observations.length,
        domains: domains.length,
        findings: findings.length,
        relationships: relationships.length,
        evidenceRecords: evidence.length,
        coverageGaps: gaps.length,
        findingsHighConfidence: confidenceDistribution.high ?? 0,
        findingsMediumConfidence: confidenceDistribution.medium ?? 0,
        findingsLowConfidence: confidenceDistribution.low ?? 0,
      },
    };
  }
}

export { GHOSTPRINT_ENGINE_VERSION };
export type { GhostprintRuleMatch, GhostprintDataset };
