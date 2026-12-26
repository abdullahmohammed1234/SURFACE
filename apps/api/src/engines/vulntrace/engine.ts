import {
  buildCorrelationKey,
  buildDedupKey,
  stableHash,
} from '@surface/shared';
import type {
  AuthorizedScope,
  EngineCapabilities,
  EngineContext,
  EngineInput,
  EngineResult,
  EvidenceDraft,
  FindingDraft,
  RelationshipDraft,
  ScopeValidation,
  SecurityEngine,
} from '@surface/shared';
import type { ParsedManifest, ParsedPackage } from './lockfile.js';
import { OsvClient } from './osv.js';
import type { OsvFetch, OsvQueryResult, OsvVulnRecord } from './osv.js';
import { normalizeOsvMatch } from './normalize.js';
import type { NormalizedVulnerability } from './normalize.js';

export const VULNTRACE_VERSION = '0.1.0';

export interface VulntraceOptions {
  manifest: ParsedManifest;
  file: { filename: string; contentHash: string; size: number };
  asset: { id: string; name: string };
  /** Injected for tests. Defaults to the global fetch. */
  fetchImpl?: OsvFetch;
  osvBaseUrl?: string;
  timeoutMs?: number;
  batchSize?: number;
  retries?: number;
  retryDelayMs?: number;
  maxRecords?: number;
  concurrency?: number;
}

const EVIDENCE_MANIFEST = 'manifest';
const ALLOWED_SCOPE_TARGETS = new Set(['package_lock', 'manual_input']);

function evidenceKey(osvId: string): string {
  return `osv:${osvId}`;
}

export function vulnerabilityEntityId(organizationId: string, osvId: string): string {
  return `vul_${stableHash(`${organizationId}|${osvId}`)}`;
}

const CAPABILITIES: EngineCapabilities = {
  categories: ['vulnerability'],
  relationshipTypes: ['depends_on', 'affects'],
  acceptsUserInput: true,
  usesExternalSources: true,
};

/**
 * VULNTRACE — software supply-chain vulnerability intelligence.
 *
 * Input: a parsed npm lockfile or package.json (see lockfile.ts).
 * Process: query OSV for exact package coordinates, normalize records, emit
 * findings, evidence and relationships as drafts. Never writes to storage.
 */
export class VulntraceEngine implements SecurityEngine<VulntraceOptions> {
  readonly id = 'vulntrace' as const;
  readonly name = 'VULNTRACE';
  readonly version = VULNTRACE_VERSION;
  readonly capabilities = CAPABILITIES;

  validateScope(scope: AuthorizedScope): ScopeValidation {
    const reasons: string[] = [];
    if (!scope || typeof scope !== 'object') return { valid: false, reasons: ['Scope is missing.'] };
    if (!scope.authorizedByUserId) reasons.push('Scope has no authorizing user.');
    if (!scope.authorizedAt || Number.isNaN(Date.parse(scope.authorizedAt))) reasons.push('Scope has no valid authorization timestamp.');
    if (!scope.authorizationRef) reasons.push('Scope has no authorization reference.');
    if (!Array.isArray(scope.targets) || scope.targets.length === 0) {
      reasons.push('Scope has no targets. Upload a dependency manifest to create scope.');
    } else {
      for (const target of scope.targets) {
        if (!ALLOWED_SCOPE_TARGETS.has(target.kind)) {
          reasons.push(`Target kind "${target.kind}" is not supported by VULNTRACE. Only uploaded manifests are allowed.`);
        }
        if (!target.value || target.value.length > 300) reasons.push('Target value is missing or too long.');
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target.value)) {
          reasons.push('Remote URLs are not accepted as scan targets. Upload a manifest file instead.');
        }
      }
    }
    return { valid: reasons.length === 0, reasons };
  }

  async run(input: EngineInput<VulntraceOptions>, ctx: EngineContext): Promise<EngineResult> {
    const startedDate = ctx.now();
    const startedAt = startedDate.toISOString();
    const warnings: string[] = [];
    const errors: string[] = [];
    const findings: FindingDraft[] = [];
    const relationships: RelationshipDraft[] = [];
    const evidence: EvidenceDraft[] = [];
    const stats: Record<string, number> = {};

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

    const { manifest, file, asset } = input.options;
    const assetRef = { kind: 'asset' as const, id: asset.id, label: asset.name };
    const direct = manifest.packages.filter((p) => p.direct);
    const transitive = manifest.packages.filter((p) => !p.direct);
    stats.packagesTotal = manifest.packages.length;
    stats.directPackages = direct.length;
    stats.transitivePackages = transitive.length;
    stats.dependencyEdges = manifest.edges.length;

    warnings.push(...manifest.warnings);
    if (!manifest.coverage.complete) warnings.push(`Coverage is incomplete: ${manifest.coverage.note}`);

    // Evidence: the uploaded manifest itself.
    evidence.push({
      localKey: EVIDENCE_MANIFEST,
      kind: 'file',
      title: `Dependency manifest ${file.filename}`,
      summary: `${manifest.format} parsed with ${manifest.packages.length} exact package version(s) (${direct.length} direct, ${transitive.length} transitive). ${manifest.coverage.note}`,
      provenance: {
        engine: this.id,
        source: 'uploaded manifest',
        tool: 'vulntrace-manifest-parser',
        toolVersion: this.version,
        integration: 'file-upload',
      },
      verification: 'verified',
      data: {
        filename: file.filename,
        format: manifest.format,
        contentHash: file.contentHash,
        size: file.size,
        rootName: manifest.rootName,
        rootVersion: manifest.rootVersion,
        packageCount: manifest.packages.length,
        directCount: direct.length,
        transitiveCount: transitive.length,
        edgeCount: manifest.edges.length,
        coverage: manifest.coverage,
      },
      scanRunId: input.scanRunId,
      collectedAt: startedAt,
    });

    // Dependency relationships from the manifest.
    const packageById = new Map<string, ParsedPackage>();
    for (const pkg of manifest.packages) packageById.set(pkg.purl, pkg);
    for (const pkg of direct) {
      relationships.push({
        type: 'depends_on',
        from: assetRef,
        to: { kind: 'software_package', id: pkg.purl, label: `${pkg.name}@${pkg.version}` },
        verification: 'verified',
        confidence: 0.98,
        evidenceRefs: [EVIDENCE_MANIFEST],
        attributes: { source: 'lockfile', scope: 'direct' },
      });
    }
    for (const edge of manifest.edges) {
      const from = packageById.get(edge.from);
      const to = packageById.get(edge.to);
      if (!from || !to) continue;
      relationships.push({
        type: 'depends_on',
        from: { kind: 'software_package', id: from.purl, label: `${from.name}@${from.version}` },
        to: { kind: 'software_package', id: to.purl, label: `${to.name}@${to.version}` },
        verification: 'verified',
        confidence: 0.95,
        evidenceRefs: [EVIDENCE_MANIFEST],
        attributes: { source: 'lockfile' },
      });
    }

    if (manifest.packages.length === 0) {
      warnings.push('No package with an exact version was found. No OSV query was made.');
      stats.findings = 0;
      return {
        engine: this.id,
        engineVersion: this.version,
        scanRunId: input.scanRunId,
        status: 'completed',
        startedAt,
        finishedAt: ctx.now().toISOString(),
        findings,
        relationships,
        evidence,
        warnings,
        errors,
        stats,
      };
    }

    ctx.logger.info('vulntrace.osv_query_started', { packages: manifest.packages.length });
    const client = new OsvClient({
      baseUrl: input.options.osvBaseUrl,
      fetchImpl: input.options.fetchImpl,
      timeoutMs: input.options.timeoutMs,
      batchSize: input.options.batchSize,
      retries: input.options.retries,
      retryDelayMs: input.options.retryDelayMs,
      maxRecords: input.options.maxRecords,
      concurrency: input.options.concurrency,
      now: ctx.now,
    });
    const query: OsvQueryResult = await client.query(
      manifest.packages.map((p) => ({ name: p.name, version: p.version, purl: p.purl, ecosystem: p.ecosystem })),
    );

    warnings.push(...query.warnings);
    errors.push(...query.errors);

    stats.packagesQueried = query.stats.uniquePackages;
    stats.duplicateQueriesAvoided = query.stats.duplicateQueriesAvoided;
    stats.osvQueries = query.stats.queries;
    stats.osvBatches = query.stats.batchCount;
    stats.osvFailedBatches = query.stats.failedBatches;
    stats.osvDetailRequests = query.stats.detailRequests;
    stats.osvDetailFailures = query.stats.detailFailures;
    stats.osvRequests = query.stats.requests;
    stats.osvRequestsFailed = query.stats.requestsFailed;

    let cleanPackages = 0;
    let vulnerablePackages = 0;
    let failedPackages = 0;
    const failedNames: string[] = [];
    for (const outcome of query.outcomes.values()) {
      if (outcome.status === 'clean') cleanPackages += 1;
      else if (outcome.status === 'vulnerable') vulnerablePackages += 1;
      else {
        failedPackages += 1;
        if (failedNames.length < 10) failedNames.push(`${outcome.name}@${outcome.version}`);
      }
    }
    stats.packagesClean = cleanPackages;
    stats.packagesVulnerable = vulnerablePackages;
    stats.packagesQueryFailed = failedPackages;
    stats.advisoryRecords = query.records.size;
    if (failedPackages > 0) {
      warnings.push(`${failedPackages} package(s) could not be checked against OSV (${failedNames.join(', ')}${failedPackages > failedNames.length ? ', …' : ''}). These packages have unknown vulnerability status, not a clean result.`);
    }
    if (cleanPackages > 0) {
      stats.packagesNoKnownMatch = cleanPackages;
    }

    // Evidence for each unique advisory record (one per OSV id).
    const firstPackageForRecord = new Map<string, ParsedPackage>();
    for (const outcome of query.outcomes.values()) {
      if (outcome.status !== 'vulnerable') continue;
      const pkg = packageById.get(outcome.purl);
      if (!pkg) continue;
      for (const id of outcome.vulnIds) {
        if (!firstPackageForRecord.has(id)) firstPackageForRecord.set(id, pkg);
      }
    }

    const recordsById = new Map<string, OsvVulnRecord>();
    for (const [osvId, record] of query.records) {
      const pkg = firstPackageForRecord.get(osvId);
      if (!pkg) continue;
      const normalized = normalizeOsvMatch(record, { name: pkg.name, version: pkg.version });
      recordsById.set(osvId, record);
      if (normalized.vulnerability.severityAssumed) {
        warnings.push(`Advisory ${osvId} states no severity. A conservative "medium" rating is shown and marked as assumed.`);
      }
      evidence.push({
        localKey: evidenceKey(osvId),
        kind: 'osv_record',
        title: `${osvId} — ${normalized.vulnerability.summary}`.slice(0, 200),
        summary: `${normalized.vulnerability.summary}. Severity ${normalized.vulnerability.severity} (${normalized.vulnerability.severitySource}). Retrieved from OSV for ${pkg.name}@${pkg.version}.`,
        provenance: {
          engine: this.id,
          source: 'osv.dev',
          sourceUrl: normalized.vulnerability.sourceUrl,
          sourceRecordId: osvId,
          tool: 'osv-api',
          toolVersion: 'v1',
          integration: 'OSV /v1/querybatch + /v1/vulns',
        },
        verification: 'verified',
        data: {
          vulnerability: normalized.vulnerability,
          query: {
            endpoint: '/v1/querybatch',
            queriedAt: query.queriedAt,
            package: { name: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem },
          },
        },
        scanRunId: input.scanRunId,
        collectedAt: query.queriedAt,
      });
    }

    // Findings and vulnerability -> package relationships.
    const seenFindings = new Set<string>();
    const seenRelationships = new Set<string>();
    for (const outcome of [...query.outcomes.values()].sort((a, b) => a.purl.localeCompare(b.purl))) {
      if (outcome.status !== 'vulnerable') continue;
      const pkg = packageById.get(outcome.purl);
      if (!pkg) continue;
      const packageRef = { kind: 'software_package' as const, id: pkg.purl, label: `${pkg.name}@${pkg.version}` };

      for (const osvId of outcome.vulnIds) {
        const record = query.records.get(osvId);
        if (!record) continue;
        const { vulnerability, remediation } = normalizeOsvMatch(record, { name: pkg.name, version: pkg.version });
        const vulnEntityId = vulnerabilityEntityId(ctx.organizationId, osvId);

        const relKey = `${vulnEntityId}|${pkg.purl}`;
        if (!seenRelationships.has(relKey)) {
          seenRelationships.add(relKey);
          relationships.push({
            type: 'affects',
            from: { kind: 'vulnerability', id: vulnEntityId, label: osvId },
            to: packageRef,
            verification: 'verified',
            confidence: 0.95,
            evidenceRefs: [evidenceKey(osvId)],
            attributes: { osvId },
          });
        }

        const title = `${pkg.name}@${pkg.version}: ${vulnerability.summary}`.slice(0, 200);
        const dedupKey = buildDedupKey({ category: 'vulnerability', externalId: osvId, primaryEntityId: pkg.purl, title });
        if (seenFindings.has(dedupKey)) continue;
        seenFindings.add(dedupKey);

        const primaryExternal = vulnerability.cveIds[0] ?? osvId;
        const correlationKey = buildCorrelationKey({ externalId: primaryExternal, entityId: pkg.purl });
        const descriptionParts = [vulnerability.summary, '', vulnerability.details.slice(0, 1200)].filter(Boolean);
        descriptionParts.push('', `Remediation: ${remediation.summary}`);
        if (vulnerability.severityAssumed) {
          descriptionParts.push('The source advisory states no severity. SURFACE shows a conservative "medium" rating marked as assumed.');
        }

        findings.push({
          category: 'vulnerability',
          title,
          description: descriptionParts.join('\n').trim(),
          severity: vulnerability.severity,
          confidence: vulnerability.severityAssumed ? 0.8 : 0.95,
          verification: 'verified',
          source: {
            engine: this.id,
            source: 'osv.dev',
            engineVersion: this.version,
            sourceRecordId: osvId,
            sourceUrl: vulnerability.sourceUrl,
            collectedAt: query.queriedAt,
          },
          affectedEntities: [packageRef, assetRef],
          evidenceRefs: [EVIDENCE_MANIFEST, evidenceKey(osvId)],
          dedupKey,
          correlationKey,
          tags: ['vulntrace', 'osv', pkg.direct ? 'direct' : 'transitive', ...(vulnerability.cveIds.length > 0 ? ['cve'] : [])],
          details: {
            externalId: primaryExternal,
            osvId,
            aliases: vulnerability.aliases,
            cveIds: vulnerability.cveIds,
            cvss: vulnerability.cvss,
            severitySource: vulnerability.severitySource,
            severityAssumed: vulnerability.severityAssumed,
            affectedRanges: vulnerability.affectedRanges,
            fixedVersion: remediation.fixedVersion,
            remediation,
            package: {
              name: pkg.name,
              version: pkg.version,
              purl: pkg.purl,
              ecosystem: pkg.ecosystem,
              direct: pkg.direct,
              depth: pkg.depth,
              path: pkg.path,
            },
          },
        });
      }
    }

    stats.findings = findings.length;
    stats.relationships = relationships.length;
    stats.evidenceRecords = evidence.length;

    let status: EngineResult['status'];
    const knownOutcomes = cleanPackages + vulnerablePackages;
    if (knownOutcomes === 0 && failedPackages > 0) {
      status = 'failed';
      errors.push('No package could be checked against OSV. The scan has no vulnerability results.');
    } else if (errors.length > 0 || failedPackages > 0) {
      status = 'partial';
    } else {
      status = 'completed';
    }

    ctx.logger.info('vulntrace.osv_query_finished', {
      queried: query.stats.uniquePackages,
      clean: cleanPackages,
      vulnerable: vulnerablePackages,
      failed: failedPackages,
      findings: findings.length,
    });

    return {
      engine: this.id,
      engineVersion: this.version,
      scanRunId: input.scanRunId,
      status,
      startedAt,
      finishedAt: ctx.now().toISOString(),
      findings,
      relationships,
      evidence,
      warnings,
      errors,
      stats,
    };
  }
}

export type { NormalizedVulnerability };
