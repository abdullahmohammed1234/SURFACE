import { Router } from 'express';
import {
  ASSET_BREADTH_BONUS_CAP,
  ASSET_BREADTH_BONUS_PER_GROUP,
  ASSET_CHAIN_BONUS,
  CHAIN_BONUS,
  CHAIN_PATH_BONUS_PER_STEP,
  CRITICALITY_MULTIPLIER,
  INTERNET_EXPOSED_MULTIPLIER,
  PRIVILEGED_MULTIPLIER,
  RISK_ALGORITHM_VERSION,
  RISK_BANDS,
  SEVERITY_BASE_POINTS,
  VERIFICATION_ADJUSTMENT,
  getReportGenerator,
} from '@surface/shared';
import type {
  Asset,
  ReportAttackPathEntry,
  ReportAssetEntry,
  ReportCoverageEntry,
  ReportDocument,
  ReportEvidenceEntry,
  ReportExposureEntry,
  ReportFindingEntry,
  ReportFormat,
  ReportGhostprintSection,
  ReportInfrastructureSection,
  ReportRemediationEntry,
  ReportSimulationSection,
} from '@surface/shared';
import type { Db } from '../db/database.js';
import { badRequest } from '../lib/errors.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import type { SurfaceIntelligenceCore } from '../core/intelligenceCore.js';
import { listLatestAssessments } from '../core/riskRepository.js';
import { getPriorities, isActiveFinding } from '../core/riskService.js';
import { listOrganizationEvidence } from '../core/repository.js';
import { listAssets } from '../modules/assets.js';
import { listScanRuns } from '../modules/vulntrace-repository.js';
import { recordAudit } from '../audit/service.js';
import {
  countAttackmapModel,
  listAttackmapAssets,
  listAttackmapRelationshipRows,
  listAttackmapServices,
} from '../modules/attackmap-repository.js';
import { getLiveAttackPaths, SIMULATION_ACTIONS, simulateAttackmapRemediation } from '../modules/attackmap-service.js';
import type { AttackmapPathView, SimulationAction } from '../modules/attackmap-service.js';
import { getGhostprintOverview, listGhostprintObservations } from '../modules/ghostprint-repository.js';
import { GHOSTPRINT_RULES_VERSION } from '../engines/ghostprint/rules.js';

function stringArray(value: unknown, max = 10): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((v): v is string => typeof v === 'string').slice(0, max);
}

function numericRecord(value: unknown): Record<string, number> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const out: Record<string, number> = {};
  for (const [key, raw] of Object.entries(value as Record<string, unknown>)) {
    if (typeof raw === 'number' && Number.isFinite(raw)) out[key] = raw;
  }
  return out;
}

function recommendationFor(entry: ReportFindingEntry): { recommendation: string; fixedVersion: string | null } {
  const finding = entry.finding;
  const details = finding.details;
  if (finding.category === 'vulnerability') {
    const fixedVersion = typeof details.fixedVersion === 'string' && details.fixedVersion.length > 0 ? details.fixedVersion : null;
    const remediation = details.remediation as { summary?: unknown; fixedVersion?: unknown } | undefined;
    const pkg = details.package as { name?: unknown; version?: unknown } | undefined;
    if (typeof remediation?.summary === 'string' && remediation.summary.length > 0) {
      return { recommendation: remediation.summary, fixedVersion };
    }
    if (fixedVersion) {
      const name = typeof pkg?.name === 'string' ? pkg.name : 'the package';
      const version = typeof pkg?.version === 'string' ? pkg.version : 'the affected version';
      return { recommendation: `Upgrade ${name} from ${version} to ${fixedVersion} or later.`, fixedVersion };
    }
    return { recommendation: 'Review the advisory and apply the vendor fix or a documented compensating control.', fixedVersion: null };
  }
  if (finding.category === 'access_risk') {
    const recommendation = typeof details.recommendation === 'string' && details.recommendation.length > 0 ? details.recommendation : 'Review the recorded access with the role or policy owner and confirm the least-privilege change.';
    return { recommendation, fixedVersion: null };
  }
  if (finding.category === 'attack_path') {
    const remediation = typeof details.recommendation === 'string' && details.recommendation.length > 0 ? details.recommendation : 'Review the modeled path with the infrastructure model owner and validate the relationships before a defensive change.';
    return { recommendation: `Potential attack path (not proof of compromise). ${remediation}`, fixedVersion: null };
  }
  if (finding.source.engine === 'ghostprint') {
    const recommendation =
      typeof details.recommendation === 'string' && details.recommendation.length > 0
        ? details.recommendation
        : 'Review the observed exposure with the owning team, confirm it against the authorized observations and apply a documented remediation.';
    return { recommendation: `Digital exposure (authorized observations, not proof of compromise). ${recommendation}`, fixedVersion: null };
  }
  return { recommendation: 'Review the finding evidence and apply a documented remediation.', fixedVersion: null };
}

function toReportPath(path: AttackmapPathView): ReportAttackPathEntry {
  return {
    pathId: path.pathId,
    title: path.title,
    pathType: path.pathType,
    status: path.status,
    verification: path.verification,
    confidence: path.confidence,
    severity: path.severity,
    riskScore: path.assessment.score,
    riskBand: path.assessment.severity,
    entry: { kind: path.entry.kind, id: path.entry.id, label: path.entry.label ?? path.entry.id },
    destination: { kind: path.destination.kind, id: path.destination.id, label: path.destination.label ?? path.destination.id },
    pathLength: path.pathLength,
    riskExplanation: path.assessment.explanation,
    nodes: path.nodes.map((node) => ({ kind: node.kind, id: node.id, label: node.label ?? node.id })),
    edges: path.edges.map((edge) => ({
      relationshipId: edge.relationshipId,
      relationshipKey: edge.relationshipKey,
      type: edge.type,
      fromLabel: edge.fromLabel,
      toLabel: edge.toLabel,
      verification: edge.verification,
      confidence: edge.confidence,
      provenance: edge.provenance,
      evidenceIds: edge.evidenceIds,
    })),
    supportingFindings: path.supportingFindings.map((finding) => ({
      findingId: finding.findingId,
      title: finding.title,
      engine: finding.engine,
      category: finding.category,
      severity: finding.severity,
      verification: finding.verification,
      confidence: finding.confidence,
      riskScore: finding.riskScore,
      riskBand: finding.riskBand,
      advisoryIds: finding.advisoryIds,
      cveIds: finding.cveIds,
      packageName: finding.packageName,
      packageVersion: finding.packageVersion,
      fixedVersion: finding.fixedVersion,
      recommendation: finding.recommendation,
      ruleCode: finding.ruleCode,
      ruleFacts: finding.ruleFacts,
    })),
    evidenceIds: path.evidenceIds,
    assumptions: path.assumptions,
    missingConditions: path.missingConditions,
    remediation: path.remediation.map((action) => ({ action: action.action, targetId: action.targetId, label: action.label })),
    persistedFindingId: path.persistedFindingId,
  };
}

/**
 * Exposure report export. The document is built only from stored data for the
 * caller's organization: findings, chains, risk assessments, assets, evidence,
 * scan/import coverage and priorities. Failed or partial runs stay visible.
 */
export function reportsRouter(db: Db, core: SurfaceIntelligenceCore): Router {
  const router = Router();

  router.get('/reports/exposure', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const formatParam = typeof req.query.format === 'string' ? req.query.format.toLowerCase() : 'json';
    if (formatParam !== 'json' && formatParam !== 'markdown') {
      throw badRequest('format must be "json" or "markdown".');
    }
    const format = formatParam as ReportFormat;
    const orgId = auth.organizationId;
    const assessments = listLatestAssessments(db, orgId);
    const bySubject = new Map(assessments.map((a) => [`${a.subject.type}:${a.subject.id}`, a]));
    const storedFindings = core.listFindings(orgId);
    // Closed findings stay in the report as history, but carry no current assessment.
    const findingEntries: ReportFindingEntry[] = storedFindings.map((finding) => {
      const active = isActiveFinding(finding);
      return {
        finding,
        assessment: active ? (bySubject.get(`finding:${finding.id}`) ?? null) : null,
        recommendation: recommendationFor({ finding, assessment: null }).recommendation,
      };
    });
    const openFindings = storedFindings.filter(isActiveFinding);
    const openFindingIds = new Set(openFindings.map((f) => f.id));
    const allChains = core.listChains(orgId);
    const chains = allChains.map((chain) => ({
      chain,
      assessment: chain.findingIds.some((id) => openFindingIds.has(id)) ? (bySubject.get(`exposure_chain:${chain.id}`) ?? null) : null,
    }));
    const openChains = chains.filter((entry) => entry.assessment !== null);

    const bySeverity: Record<string, number> = {};
    for (const entry of findingEntries) {
      bySeverity[entry.finding.severity] = (bySeverity[entry.finding.severity] ?? 0) + 1;
    }

    // Priorities are ranked by the same deterministic engine used by the Exposure Center.
    const priorities = getPriorities(db, orgId).items.slice(0, 10);
    const exposurePriorities: ReportExposureEntry[] = priorities.map((item, index) => ({
      rank: index + 1,
      subjectType: item.subjectType,
      subjectId: item.subjectId,
      title: item.finding?.title ?? item.chain?.title ?? item.subjectId,
      // Chains carry the engine(s) of their member findings; report one engine only when it is unambiguous.
      engine:
        item.finding?.source.engine ??
        (item.chain && item.chain.engines.length === 1 ? (item.chain.engines[0] ?? null) : null),
      score: item.assessment.score,
      riskBand: item.assessment.severity,
      findingSeverity: item.finding?.severity ?? null,
      verification: item.finding?.verification ?? item.chain?.verification ?? item.assessment.verification,
      confidence: item.assessment.confidence,
      status: item.finding?.status ?? 'open',
    }));

    const openBySeverity: Record<string, number> = {};
    const engineCounts: Record<string, number> = {};
    const verificationCounts = { verified: 0, inferred: 0, other: 0 };
    for (const finding of storedFindings) {
      engineCounts[finding.source.engine] = (engineCounts[finding.source.engine] ?? 0) + 1;
      if (finding.verification === 'verified') verificationCounts.verified += 1;
      else if (finding.verification === 'inferred') verificationCounts.inferred += 1;
      else verificationCounts.other += 1;
    }
    for (const finding of openFindings) openBySeverity[finding.severity] = (openBySeverity[finding.severity] ?? 0) + 1;
    const riskDistribution: Record<string, number> = {};
    for (const finding of openFindings) {
      const assessment = bySubject.get(`finding:${finding.id}`);
      if (assessment) riskDistribution[assessment.severity] = (riskDistribution[assessment.severity] ?? 0) + 1;
    }

    // Scan and import coverage: every run is included, including failed and partial runs.
    const runs = listScanRuns(db, orgId, { limit: 200 });
    const coverage: ReportCoverageEntry[] = runs.map((run) => {
      const summary = run.summary ?? {};
      const rawCoverage = summary.coverage;
      let coverageValue: Record<string, unknown> | null = null;
      if (rawCoverage && typeof rawCoverage === 'object' && !Array.isArray(rawCoverage)) {
        coverageValue = rawCoverage as Record<string, unknown>;
      }
      // A failed, cancelled or partial run is never complete coverage, even when
      // manifest extraction succeeded. Make the gap explicit for readers.
      if (run.status === 'failed' || run.status === 'cancelled') {
        coverageValue = { ...(coverageValue ?? {}), complete: false, note: run.error ?? 'The run did not complete, so its results are incomplete.' };
      } else if (run.status === 'partial' || run.status === 'queued' || run.status === 'running') {
        coverageValue = {
          ...(coverageValue ?? {}),
          complete: false,
          note: (coverageValue?.note as string | undefined) ?? 'The run finished with gaps or has not finished yet.',
        };
      }
      return {
        scanId: run.id,
        engine: run.engine,
        status: run.status,
        sourceFile: run.sourceFile,
        createdAt: run.createdAt,
        finishedAt: run.finishedAt,
        findingsProduced: run.findingsProduced,
        durationMs: run.durationMs,
        assetName: typeof summary.assetName === 'string' ? summary.assetName : null,
        coverage: coverageValue,
        stats: numericRecord(run.stats),
        warnings: stringArray(summary.warnings, 20),
        errors: stringArray(summary.errors, 20),
      };
    });

    // Assets with their current assessment, previous score and related findings.
    const assets: Asset[] = listAssets(db, orgId, 5000);
    const openFindingEntries = findingEntries.filter((entry) => isActiveFinding(entry.finding));
    const assetEntries: ReportAssetEntry[] = assets
      .map((asset) => {
        const related = openFindingEntries.filter((entry) => entry.finding.affectedEntities.some((e) => e.kind === 'asset' && e.id === asset.id));
        const assessment = bySubject.get(`asset:${asset.id}`) ?? null;
        const engines = [...new Set(related.map((entry) => entry.finding.source.engine))].sort();
        return {
          assetId: asset.id,
          name: asset.name,
          type: asset.type,
          criticality: asset.criticality,
          context: {
            internetExposed: asset.context.internetExposed,
            privileged: asset.context.privileged,
            businessImpact: asset.context.businessImpact,
          },
          score: assessment ? assessment.score : null,
          riskBand: assessment ? assessment.severity : null,
          previousScore: assessment ? assessment.previousScore : null,
          openFindings: related.length,
          engines,
          findings: related.map((entry) => ({
            id: entry.finding.id,
            title: entry.finding.title,
            engine: entry.finding.source.engine,
            severity: entry.finding.severity,
            verification: entry.finding.verification,
            status: entry.finding.status,
            riskScore: entry.assessment?.score ?? null,
          })),
        } satisfies ReportAssetEntry;
      })
      .sort((a, b) => (b.score ?? -1) - (a.score ?? -1) || b.openFindings - a.openFindings || a.name.localeCompare(b.name));

    const evidence: ReportEvidenceEntry[] = listOrganizationEvidence(db, orgId, 1000).map((ev) => ({
      id: ev.id,
      kind: ev.kind,
      title: ev.title,
      source: ev.provenance.source,
      engine: ev.provenance.engine ?? null,
      sourceRecordId: ev.provenance.sourceRecordId ?? null,
      sourceUrl: typeof ev.provenance.sourceUrl === 'string' && ev.provenance.sourceUrl.length > 0 ? ev.provenance.sourceUrl : null,
      contentHash: ev.contentHash,
      verification: ev.verification,
      collectedAt: ev.collectedAt,
      scanRunId: ev.scanRunId,
    }));

    const remediation: ReportRemediationEntry[] = findingEntries
      .filter((entry) => isActiveFinding(entry.finding))
      .map((entry) => ({
        subjectType: 'finding' as const,
        subjectId: entry.finding.id,
        title: entry.finding.title,
        recommendation: entry.recommendation ?? recommendationFor(entry).recommendation,
        fixedVersion: typeof entry.finding.details.fixedVersion === 'string' ? entry.finding.details.fixedVersion : null,
      }));

    // ATTACKMAP: infrastructure coverage, inventory, live potential paths and
    // an optional read-only what-if simulation requested by query parameters.
    const infraAssets = listAttackmapAssets(db, orgId);
    const infraServices = listAttackmapServices(db, orgId);
    const infraRelationships = listAttackmapRelationshipRows(db, orgId);
    const infraCounts = countAttackmapModel(db, orgId);
    const relationshipsByType: Record<string, number> = {};
    for (const rel of infraRelationships) relationshipsByType[rel.type] = (relationshipsByType[rel.type] ?? 0) + 1;
    const attackmapRuns = runs.filter((run) => run.engine === 'attackmap');
    const latestAttackmapRun = attackmapRuns[0] ?? null;
    const latestSummary = latestAttackmapRun?.summary ?? {};
    const rawAttackmapCoverage =
      latestSummary.coverage && typeof latestSummary.coverage === 'object' && !Array.isArray(latestSummary.coverage)
        ? (latestSummary.coverage as Record<string, unknown>)
        : null;
    const unresolvedRefs = Array.isArray(rawAttackmapCoverage?.unresolvedReferences)
      ? (rawAttackmapCoverage?.unresolvedReferences as unknown[]).map((entry) => {
          if (entry && typeof entry === 'object') {
            const record = entry as Record<string, unknown>;
            return `${String(record.source ?? '?')} -> ${String(record.destination ?? '?')}: ${String(record.reason ?? 'unresolved')}`;
          }
          return String(entry);
        })
      : [];
    const livePaths = getLiveAttackPaths(db, orgId);
    const attackPaths: ReportAttackPathEntry[] = livePaths.paths.slice(0, 15).map(toReportPath);
    const infrastructure: ReportInfrastructureSection = {
      coverage: {
        imports: attackmapRuns.length,
        latestImportAt: latestAttackmapRun?.createdAt ?? null,
        latestStatus: latestAttackmapRun?.status ?? null,
        complete: typeof rawAttackmapCoverage?.complete === 'boolean' ? rawAttackmapCoverage.complete : null,
        note: typeof rawAttackmapCoverage?.note === 'string' ? rawAttackmapCoverage.note : null,
        fileHash: latestAttackmapRun?.sourceHash ?? null,
        fileName: latestAttackmapRun?.sourceFile ?? null,
        unresolvedReferences: unresolvedRefs.slice(0, 10),
        skippedRelationships:
          typeof rawAttackmapCoverage?.skippedRelationships === 'number' ? rawAttackmapCoverage.skippedRelationships : 0,
        pathsTruncated: livePaths.truncated,
      },
      counts: {
        assets: infraCounts.assets,
        services: infraCounts.services,
        relationships: infraCounts.relationships,
        internetExposedAssets: infraAssets.filter((asset) => asset.effectiveInternetExposed).length,
        internetExposedServices: infraServices.filter((service) => service.exposure === 'internet').length,
        relationshipsByType,
      },
      assets: infraAssets.map((asset) => ({
        externalId: asset.externalId,
        assetId: asset.assetId,
        name: asset.name,
        type: asset.type,
        environment: asset.environment,
        criticality: asset.criticality,
        owner: asset.owner,
        internetExposed: asset.internetExposed,
        effectiveInternetExposed: asset.effectiveInternetExposed,
        sourceFile: asset.sourceFile,
        sourceHash: asset.sourceHash,
      })),
      services: infraServices.map((service) => ({
        id: service.id,
        externalId: service.externalId,
        name: service.name,
        serviceType: service.serviceType,
        hostAssetId: service.hostAssetId,
        hostAssetName: service.hostAssetName,
        port: service.port,
        protocol: service.protocol,
        exposure: service.exposure,
        sourceFile: service.sourceFile,
        sourceHash: service.sourceHash,
      })),
      pathSummary: {
        total: livePaths.summary.total,
        byType: livePaths.summary.byType,
        byStatus: livePaths.summary.byStatus,
        byVerification: livePaths.summary.byVerification,
        highestScore: livePaths.summary.highestScore,
        truncated: livePaths.truncated,
      },
      pathRulesVersion: livePaths.rules.pathRulesVersion,
      disclaimer: livePaths.disclaimer,
    };

    let simulation: ReportSimulationSection | undefined;
    const simulateActionParam = typeof req.query.simulateAction === 'string' ? req.query.simulateAction : undefined;
    const targetIdParam = typeof req.query.targetId === 'string' ? req.query.targetId : undefined;
    if (simulateActionParam !== undefined || targetIdParam !== undefined) {
      if (!simulateActionParam || !targetIdParam) {
        throw badRequest('simulateAction and targetId must be provided together to include a simulation.');
      }
      if (!(SIMULATION_ACTIONS as string[]).includes(simulateActionParam)) {
        throw badRequest(`simulateAction must be one of: ${SIMULATION_ACTIONS.join(', ')}.`);
      }
      const sim = simulateAttackmapRemediation(db, orgId, simulateActionParam as SimulationAction, targetIdParam, {
        userId: auth.userId,
        ip: req.ip ?? null,
      });
      const beforeIds = new Set(sim.before.paths.map((path) => path.pathId));
      const addedCount = sim.after.paths.filter((path) => !beforeIds.has(path.pathId)).length;
      simulation = {
        simulated: true,
        action: sim.action,
        beforeCount: sim.before.paths.length,
        afterCount: sim.after.paths.length,
        eliminated: sim.eliminated.map(toReportPath),
        remaining: sim.remaining.slice(0, 15).map(toReportPath),
        addedCount,
        scoreChanges: sim.scoreChanges,
        unresolvedFindings: sim.unresolvedFindings.map((finding) => ({
          findingId: finding.findingId,
          title: finding.title,
          engine: finding.engine,
          severity: finding.severity,
          reason: finding.reason,
        })),
        assumptions: sim.assumptions,
        note: sim.note,
      };
    }

    // GHOSTPRINT: authorized observations, coverage, rules metadata and findings.
    const ghostprintOverview = getGhostprintOverview(db, orgId);
    const ghostprintObservationRows = listGhostprintObservations(db, orgId, { limit: 500 }).items;
    const ghostprintRuns = runs.filter((run) => run.engine === 'ghostprint');
    const latestGhostprintRun = ghostprintRuns[0] ?? null;
    // A failed latest attempt does not change the current stored snapshot. Report
    // coverage from the latest successful (completed or partial) import.
    const coverageGhostprintRun = ghostprintRuns.find((run) => run.status === 'completed' || run.status === 'partial') ?? latestGhostprintRun;
    const ghostprintSummary = coverageGhostprintRun?.summary ?? {};
    const rawGhostprintCoverage =
      ghostprintSummary.coverage && typeof ghostprintSummary.coverage === 'object' && !Array.isArray(ghostprintSummary.coverage)
        ? (ghostprintSummary.coverage as Record<string, unknown>)
        : null;
    const ghostprintFindings = storedFindings.filter((finding) => finding.source.engine === 'ghostprint');
    const coverageCategories = Array.isArray(rawGhostprintCoverage?.categories)
      ? (rawGhostprintCoverage.categories as unknown[]).filter((value): value is string => typeof value === 'string')
      : [];
    const coverageDomains = Array.isArray(rawGhostprintCoverage?.domains)
      ? (rawGhostprintCoverage.domains as unknown[]).filter((value): value is string => typeof value === 'string')
      : [];
    const coverageFullOrganization = typeof rawGhostprintCoverage?.fullOrganization === 'boolean' ? rawGhostprintCoverage.fullOrganization : null;
    const unassessedFindings = ghostprintFindings.filter((finding) => {
      if (['resolved', 'false_positive', 'accepted_risk'].includes(finding.status)) return false;
      if (coverageFullOrganization === true) return false;
      const observation = ((finding.details as Record<string, unknown>).observation ?? {}) as { category?: string; domain?: string };
      if (!observation.category || !observation.domain) return true;
      return !coverageCategories.includes(observation.category) || !coverageDomains.includes(observation.domain);
    }).length;
    const domainCategories = new Map<string, Set<string>>();
    for (const obs of ghostprintObservationRows) {
      const set = domainCategories.get(obs.domain) ?? new Set<string>();
      set.add(obs.category);
      domainCategories.set(obs.domain, set);
    }
    const ghostprintSection: ReportGhostprintSection | undefined = ghostprintOverview.observations.total > 0 || ghostprintRuns.length > 0 || ghostprintFindings.length > 0
      ? {
          coverage: {
            imports: ghostprintRuns.length,
            latestImportAt: coverageGhostprintRun?.createdAt ?? null,
            latestStatus: coverageGhostprintRun?.status ?? null,
            latestAttemptStatus: latestGhostprintRun?.status ?? null,
            complete: typeof rawGhostprintCoverage?.complete === 'boolean' ? rawGhostprintCoverage.complete : null,
            note: typeof rawGhostprintCoverage?.note === 'string' ? rawGhostprintCoverage.note : null,
            fileName: coverageGhostprintRun?.sourceFile ?? null,
            fileHash: coverageGhostprintRun?.sourceHash ?? null,
            referenceDate: typeof ghostprintSummary.referenceDate === 'string' ? ghostprintSummary.referenceDate : null,
            gaps: Array.isArray(rawGhostprintCoverage?.gaps) ? (rawGhostprintCoverage.gaps as unknown[]).filter((gap): gap is string => typeof gap === 'string').slice(0, 20) : [],
            mode: typeof rawGhostprintCoverage?.mode === 'string' ? rawGhostprintCoverage.mode : null,
            categories: coverageCategories,
            domains: coverageDomains,
            fullOrganization: coverageFullOrganization,
            preservedOutOfScope: typeof rawGhostprintCoverage?.preservedOutOfScope === 'number' ? rawGhostprintCoverage.preservedOutOfScope : null,
          },
          counts: {
            observations: ghostprintOverview.observations.total,
            domains: ghostprintOverview.domains.length,
            byCategory: ghostprintOverview.observations.byCategory,
            byRecordType: ghostprintOverview.observations.byRecordType,
            findingsOpen: ghostprintOverview.findings.open,
            findingsBySeverity: ghostprintOverview.findings.bySeverity,
            confidenceDistribution: ghostprintOverview.observations.confidenceDistribution,
            autoResolvedFindings: ghostprintOverview.findings.autoResolved,
            unassessedFindings,
          },
          rulesVersion: GHOSTPRINT_RULES_VERSION,
          domains: ghostprintOverview.observations.byDomain.map((entry) => ({
            domain: entry.domain,
            observations: entry.observations,
            openFindings: entry.openFindings,
            categories: [...(domainCategories.get(entry.domain) ?? [])].sort(),
          })),
          observations: ghostprintObservationRows.slice(0, 200).map((obs) => ({
            recordType: obs.recordType,
            category: obs.category,
            domain: obs.domain,
            source: obs.source,
            collectionMethod: obs.collectionMethod,
            observedAt: obs.observedAt,
            description: obs.description,
            evidence: obs.evidence,
            metadata: obs.metadata,
            confidence: obs.confidence,
            findingId: obs.findingId,
          })),
          findings: ghostprintFindings.map((finding) => {
            const details = finding.details as Record<string, unknown>;
            const rule = (details.rule ?? {}) as { code?: string; name?: string };
            const observation = (details.observation ?? {}) as { domain?: string };
            const observationStatus = typeof details.observationStatus === 'string' ? details.observationStatus : 'inferred_exposure';
            return {
              findingId: finding.id,
              ruleCode: rule.code ?? 'unknown',
              ruleName: rule.name ?? 'GHOSTPRINT rule',
              title: finding.title,
              severity: finding.severity,
              confidence: finding.confidence,
              verification: finding.verification,
              status: finding.status,
              domain: observation.domain ?? 'not recorded',
              observationStatus,
              firstObservedAt: typeof details.firstObservedAt === 'string' ? details.firstObservedAt : null,
              lastObservedAt: typeof details.lastObservedAt === 'string' ? details.lastObservedAt : null,
              recommendation: typeof details.recommendation === 'string' ? details.recommendation : null,
              limitations: Array.isArray(details.limitations) ? details.limitations.filter((value): value is string => typeof value === 'string') : [],
              evidenceIds: finding.evidenceIds,
              autoResolved: details.autoResolved === true,
              staleReason: typeof details.staleReason === 'string' ? details.staleReason : null,
            };
          }),
          disclaimer:
            'GHOSTPRINT analyzes only authorized organizational exposure observations supplied by this workspace. It does not perform network discovery, scanning, crawling or collection, and it never claims compromise, breach or unauthorized access from public exposure alone. Stored observation evidence may be masked to avoid retaining unnecessary personal information.',
        }
      : undefined;

    const highestScore = priorities.length > 0 ? Math.max(...priorities.map((item) => item.assessment.score)) : null;
    const assetsAffected = new Set<string>();
    for (const finding of openFindings) {
      for (const entity of finding.affectedEntities) {
        if (entity.kind === 'asset') assetsAffected.add(entity.id);
      }
    }

    const document: ReportDocument = {
      title: 'SURFACE Exposure Report',
      organizationId: orgId,
      generatedAt: new Date().toISOString(),
      generatedByUserId: auth.userId,
      algorithmVersion: RISK_ALGORITHM_VERSION,
      summary: { findingCount: findingEntries.length, chainCount: chains.length, bySeverity },
      executiveSummary: {
        totalFindings: storedFindings.length,
        openFindings: openFindings.length,
        closedFindings: storedFindings.length - openFindings.length,
        verifiedFindings: verificationCounts.verified,
        inferredFindings: verificationCounts.inferred,
        otherVerificationFindings: verificationCounts.other,
        engineCounts,
        openBySeverity,
        riskDistribution,
        highestScore,
        assetsAffected: assetsAffected.size,
        chainCount: chains.length,
        openChainCount: openChains.length,
      },
      findings: findingEntries,
      chains,
      coverage,
      exposurePriorities,
      assets: assetEntries,
      evidence,
      remediation,
      infrastructure,
      attackPaths,
      ...(simulation ? { simulation } : {}),
      ...(ghostprintSection ? { ghostprint: ghostprintSection } : {}),
      methodology: {
        algorithmVersion: RISK_ALGORITHM_VERSION,
        summary:
          'Deterministic, explainable priority model. Finding score = clamp(round((severity base + verification adjustment + chain bonus) × asset criticality multiplier × exposure context multiplier)). Asset score = top finding score + breadth bonus + chain bonus. Chain score = peak member severity base + path bonus + verification adjustment. Scores rank remediation priority on a 0–100 scale and are not probabilities of compromise.',
        riskBands: RISK_BANDS.map((band) => ({ band: band.severity, min: band.min })),
        weights: [
          { code: 'severity_base', label: 'Severity base points', value: Object.entries(SEVERITY_BASE_POINTS).map(([k, v]) => `${k} ${v}`).join(', ') },
          { code: 'verification_adjustment', label: 'Verification adjustment', value: Object.entries(VERIFICATION_ADJUSTMENT).map(([k, v]) => `${k} ${v >= 0 ? '+' : ''}${v}`).join(', ') },
          { code: 'chain_bonus', label: 'Finding in an exposure chain', value: `+${CHAIN_BONUS}` },
          { code: 'asset_criticality', label: 'Asset criticality multiplier', value: Object.entries(CRITICALITY_MULTIPLIER).map(([k, v]) => `${k} ×${v}`).join(', ') },
          { code: 'exposure_context', label: 'Exposure context multiplier', value: `internet exposed ×${INTERNET_EXPOSED_MULTIPLIER}, privileged ×${PRIVILEGED_MULTIPLIER} (multiplied together when both are recorded)` },
          { code: 'asset_breadth', label: 'Asset breadth bonus', value: `+${ASSET_BREADTH_BONUS_PER_GROUP} per extra distinct weakness group, capped at +${ASSET_BREADTH_BONUS_CAP}` },
          { code: 'asset_in_exposure_chain', label: 'Asset in an exposure chain', value: `+${ASSET_CHAIN_BONUS}` },
          { code: 'chain_path_length', label: 'Chain path bonus', value: `+${CHAIN_PATH_BONUS_PER_STEP} per step, first 3 steps only` },
          { code: 'confidence', label: 'Confidence', value: 'Reported separately; never changes a score or band' },
        ],
        notes: [
          'Findings are scored as independent units; correlated findings are collapsed to one representative before ranking so the same weakness is not counted twice.',
          'Asset criticality and persisted asset context (internet exposure, privilege) change finding scores after risk is recalculated. Every recalculation appends new assessments; older rows stay as history.',
          'PRIVILEGE findings are inferred and receive a −14 verification adjustment. Their assignments and grants remain verified facts in relationships and evidence.',
          'ATTACKMAP attack_path findings use the same surface-risk-0.2 finding formula on a synthetic path finding (highest supporting finding severity, inferred/hypothetical verification, path confidence, affected entities and evidence). Path length, missing conditions and path type are explanatory factors with value 0; no independent attack-path scoring model exists.',
          'ATTACKMAP paths are always inferred or hypothetical and never verified. A modeled path is a potential attack path, not an incident and not proof of compromise.',
        ],
      },
      containsSimulatedData: simulation !== undefined,
      limitations: [
        'VULNTRACE checks exact package versions from uploaded npm lockfiles (v1–v3) and pinned package.json files against OSV.dev. Other ecosystems, yarn/pnpm lockfiles and unpinned ranges are not analyzed.',
        'Packages whose OSV query failed are unknown, never clean. Partial and failed runs are listed in coverage and are not treated as successful checks.',
        'PRIVILEGE findings are inferred by documented rules (privilege-rules-0.1) from the uploaded access snapshot only. SURFACE does not connect to a live identity provider and does not know access outside the snapshot.',
        'PRIVILEGE rules never assert that a permission is unnecessary. Every recommendation asks the role or policy owner to confirm the change.',
        'The exposed graph and chains are dependency paths or connected components of stored relationships. They are not confirmed attack paths or exploitability analysis.',
        'Risk scores use the transparent baseline weights of surface-risk-0.2. They are not calibrated on incident data and are not measured probabilities of compromise.',
        'Severity, confidence, verification and risk priority are separate concepts. Confidence is reported separately and never changes a score.',
        'The report lists all stored findings and chains for history. Resolved, accepted-risk and false-positive findings, and chains with no open finding, carry no current assessment and are excluded from open risk priority.',
        'Chain construction is bounded (at most 60 chains and connected components up to 14 entities). Larger components are skipped with a reason in each run summary; they are not analyzed as chains.',
        'Evidence and asset sections are bounded for report size (up to 1000 evidence records and 5000 assets). Scan coverage lists up to 200 most recent runs.',
        'ATTACKMAP analyzes only the uploaded infrastructure model and linked findings stored in this organization. It never scans networks, tests credentials or fetches URLs. Missing relationships are not proof that a relationship does not exist.',
        'ATTACKMAP paths are potential paths found by bounded deterministic BFS (depth 6, 8 paths per entry, 150 paths, 20,000 expansions by default). Imported relationships are declared facts of the authorized model, not live-verified observations. Path results can be incomplete when limits are reached or references are unresolved.',
        'ATTACKMAP path findings are excluded from exposure chains and chain scoring; they are ranked as findings by the same prioritization model. The report lists up to 15 highest-priority paths and up to 15 remaining paths in a simulation.',
        'ATTACKMAP attackPaths are computed live from the stored model and current supporting findings. Persisted attack_path findings are reconciled after supporting-finding triage, asset context changes and VULNTRACE/PRIVILEGE/ATTACKMAP imports; auto-resolved path findings stay in the findings list as history with status resolved and no current assessment.',
        'GHOSTPRINT analyzes only authorized imported observations (JSON or CSV) with ruleset ghostprint-rules-0.1. It never scans networks, crawls sites, enumerates people or collects leaked credentials, and it does not claim compromise from public exposure alone.',
        'GHOSTPRINT treats a missing record as unknown unless the supplied observation records a verified absence. Coverage gaps (not_collected DNS records, skipped public or unclassified observations) are listed and are not proof that no exposure exists.',
        'GHOSTPRINT findings are inferred from supplied observations and remain separate from the verified observation records. Contact values are masked; the report includes observation evidence and uncertainty for up to 200 stored observations and every GHOSTPRINT finding.',
        'A GHOSTPRINT domain maps to an existing asset only through an exact stable identifier (asset_id, ghostprint:domain:, domain:, hostname: or attackmap:). Shared domains or names never create cross-engine attack paths, identities or permissions.',
      ],
    };

    recordAudit(db, {
      organizationId: orgId,
      actorUserId: auth.userId,
      action: 'report.exported',
      resourceType: 'report',
      resourceId: 'exposure',
      metadata: { format, findings: findingEntries.length, runs: coverage.length },
      ip: req.ip ?? null,
    });

    const text = getReportGenerator(format).generate(document);
    const extension = format === 'markdown' ? 'md' : 'json';
    res.setHeader('Content-Type', format === 'markdown' ? 'text/markdown; charset=utf-8' : 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="surface-exposure-report.${extension}"`);
    res.send(text);
  });

  return router;
}

