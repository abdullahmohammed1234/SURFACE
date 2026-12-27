import type { Evidence, Finding, MembershipRole } from '@surface/shared';
import type { Db } from '../db/database.js';
import type { SurfaceIntelligenceCore } from '../core/intelligenceCore.js';
import { listFindings, listOrganizationEvidence, listRelationships } from '../core/repository.js';
import { getPriorities, isActiveFinding, simulateWhatIf } from '../core/riskService.js';
import type { PriorityItemView, WhatIfResponse } from '../core/riskService.js';
import { listAssets } from './assets.js';
import { listScanRuns } from './vulntrace-repository.js';
import { listAuditLogs } from '../audit/service.js';
import { getLiveAttackPaths, SIMULATION_ACTIONS, simulateAttackmapRemediationActions } from './attackmap-service.js';
import type { SimulationAction } from './attackmap-service.js';
import { getGhostprintOverview } from './ghostprint-repository.js';
import { newId } from '../lib/ids.js';
import { nowIso } from '../db/database.js';

export const ENGINE_IDS = ['vulntrace', 'privilege', 'attackmap', 'ghostprint'] as const;
export type EngineId = (typeof ENGINE_IDS)[number];

export const ENGINE_INFO: Record<EngineId, { name: string; purpose: string; route: string; limitation: string }> = {
  vulntrace: {
    name: 'VULNTRACE',
    purpose: 'Software supply-chain vulnerabilities in uploaded dependency manifests.',
    route: 'vulntrace',
    limitation: 'Only uploaded npm lockfiles and pinned package.json files are checked. Unqueried packages are unknown, never clean.',
  },
  privilege: {
    name: 'PRIVILEGE',
    purpose: 'Risky identity, role and permission configurations from authorized access snapshots.',
    route: 'privilege',
    limitation: 'Rule-derived findings from the uploaded snapshot only; no live identity-provider connection.',
  },
  attackmap: {
    name: 'ATTACKMAP',
    purpose: 'Infrastructure relationships and bounded potential attack paths.',
    route: 'attackmap',
    limitation: 'Modeled potential paths only; they are not proof of compromise or live reachability.',
  },
  ghostprint: {
    name: 'GHOSTPRINT',
    purpose: 'Organizational digital exposure from authorized observations.',
    route: 'ghostprint',
    limitation: 'Analyzes only supplied observations. It does not collect data or scan networks.',
  },
};

export const REMEDIATION_STATUSES = ['open', 'triaged', 'in_remediation', 'resolved', 'accepted_risk', 'false_positive'] as const;

export function recommendationForFinding(finding: Finding): string {
  const details = finding.details as Record<string, unknown>;
  if (finding.category === 'vulnerability') {
    const fixed = typeof details.fixedVersion === 'string' && details.fixedVersion ? details.fixedVersion : null;
    const remediation = details.remediation as { summary?: unknown } | undefined;
    if (typeof remediation?.summary === 'string' && remediation.summary) return remediation.summary;
    const pkg = details.package as { name?: unknown; version?: unknown } | undefined;
    if (fixed) return `Upgrade ${typeof pkg?.name === 'string' ? pkg.name : 'the package'} from ${typeof pkg?.version === 'string' ? pkg.version : 'the affected version'} to ${fixed} or later.`;
    return 'Review the advisory and apply the vendor fix or a documented compensating control.';
  }
  if (finding.category === 'access_risk') {
    return typeof details.recommendation === 'string' && details.recommendation
      ? details.recommendation
      : 'Review the recorded access with the role or policy owner and confirm the least-privilege change.';
  }
  if (finding.category === 'attack_path') {
    const base = typeof details.recommendation === 'string' && details.recommendation
      ? details.recommendation
      : 'Review the modeled path with the infrastructure owner and validate each relationship before a defensive change.';
    return `Potential attack path (not proof of compromise). ${base}`;
  }
  if (finding.source.engine === 'ghostprint') {
    const base = typeof details.recommendation === 'string' && details.recommendation
      ? details.recommendation
      : 'Review the observed exposure with the owning team, confirm it against the authorized observations and apply a documented remediation.';
    return `Digital exposure (authorized observations, not proof of compromise). ${base}`;
  }
  return 'Review the finding evidence and apply a documented remediation.';
}

// ----------------------------- Command Center ------------------------------

export interface CommandCenterFilters {
  engine?: string;
  severity?: string;
  status?: string;
  verification?: string;
  search?: string;
}

interface AssessmentView {
  score: number;
  severity: string;
  confidence: number;
  explanation: string;
  factors: Array<{ code: string; label: string; value: number; explanation: string }>;
}

function findingAssessmentMap(db: Db, orgId: string): Map<string, AssessmentView> {
  const priorities = getPriorities(db, orgId);
  const map = new Map<string, AssessmentView>();
  for (const item of priorities.items) {
    if (item.subjectType !== 'finding') continue;
    map.set(item.subjectId, {
      score: item.assessment.score,
      severity: item.assessment.severity,
      confidence: item.assessment.confidence,
      explanation: item.assessment.explanation,
      factors: item.assessment.factors,
    });
  }
  return map;
}

function coverageNote(run: { status: string; summary?: Record<string, unknown> } | undefined): string {
  if (!run) return 'Not assessed yet.';
  const raw = run.summary?.coverage;
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const note = (raw as Record<string, unknown>).note;
    if (typeof note === 'string' && note) return note;
    if ((raw as Record<string, unknown>).complete === false) return 'Latest assessment has coverage gaps.';
  }
  if (run.status === 'failed' || run.status === 'cancelled') return 'Latest run did not complete.';
  if (run.status === 'partial') return 'Latest run completed partially.';
  if (run.status === 'queued' || run.status === 'running') return 'Assessment is still running.';
  return 'No coverage gaps recorded in the latest run.';
}

function formatAuditActivity(entry: ReturnType<typeof listAuditLogs>[number]): { kind: string; summary: string; engine: EngineId | null } | null {
  const meta = entry.metadata ?? {};
  const from = typeof meta.from === 'string' ? meta.from : null;
  const to = typeof meta.to === 'string' ? meta.to : null;
  switch (entry.action) {
    case 'finding.triage_changed':
      return { kind: 'status_changed', summary: `Finding status changed${from && to ? ` from ${from} to ${to}` : ''}.`, engine: null };
    case 'finding.note_added':
      return { kind: 'note_added', summary: 'Remediation note recorded on a finding.', engine: null };
    case 'asset.updated':
      return { kind: 'asset_updated', summary: 'Asset context updated; risk recalculated.', engine: null };
    case 'asset.created':
      return { kind: 'asset_created', summary: 'Asset added to the workspace.', engine: null };
    case 'attackmap.paths_reconciled':
      return { kind: 'reconciliation', summary: 'ATTACKMAP potential paths reconciled after an evidence change.', engine: 'attackmap' };
    case 'attackmap.reconcile_failed':
      return { kind: 'reconciliation_failed', summary: 'ATTACKMAP path reconciliation failed; change rolled back.', engine: 'attackmap' };
    case 'report.exported':
      return { kind: 'report', summary: `Exposure report exported${typeof meta.format === 'string' ? ` (${meta.format})` : ''}.`, engine: null };
    case 'prioritization.what_if':
    case 'attackmap.what_if':
      return { kind: 'simulation', summary: 'Read-only remediation simulation run; no stored data changed.', engine: entry.action === 'attackmap.what_if' ? 'attackmap' : null };
    case 'scan.completed':
    case 'scan.failed':
    case 'scan.partial':
      return { kind: 'assessment', summary: `Assessment run recorded (${entry.action.replace('scan.', '')}).`, engine: null };
    default:
      return null;
  }
}

interface EngineStatusView {
  id: EngineId;
  name: string;
  purpose: string;
  route: string;
  limitation: string;
  totalFindings: number;
  openFindings: number;
  highestConcern: { findingId: string; title: string; score: number | null; severity: string; verification: string } | null;
  latestAssessment: { id: string; status: string; completedAt: string; findingsProduced: number; sourceFile: string | null } | null;
  latestAttempt: { id: string; status: string; createdAt: string } | null;
  coverage: string;
  assessed: boolean;
}

export function buildCommandCenter(
  db: Db,
  core: SurfaceIntelligenceCore,
  orgId: string,
  filters: CommandCenterFilters = {},
) {
  const findings = core.listFindings(orgId);
  const active = findings.filter(isActiveFinding);
  const assessments = findingAssessmentMap(db, orgId);
  const assets = listAssets(db, orgId, 5000);
  const assetById = new Map(assets.map((a) => [a.id, a]));
  const scanRuns = listScanRuns(db, orgId, { limit: 200 });
  const livePaths = getLiveAttackPaths(db, orgId);
  const priorities = getPriorities(db, orgId);
  const chains = core.listChains(orgId);
  const openChainIds = new Set(
    priorities.items.filter((item) => item.subjectType === 'exposure_chain').map((item) => item.subjectId),
  );
  const ghostprint = getGhostprintOverview(db, orgId);

  const byEngine = Object.fromEntries(
    ENGINE_IDS.map((engine) => {
      const all = findings.filter((f) => f.source.engine === engine);
      const open = all.filter(isActiveFinding);
      const highest = open
        .map((f) => ({ finding: f, assessment: assessments.get(f.id) ?? null }))
        .sort((a, b) => (b.assessment?.score ?? -1) - (a.assessment?.score ?? -1) || a.finding.title.localeCompare(b.finding.title))[0] ?? null;
      const latestRun = scanRuns.find((run) => run.engine === engine) ?? null;
      const latestSuccessful = scanRuns.find((run) => run.engine === engine && (run.status === 'completed' || run.status === 'partial')) ?? null;
      return [
        engine,
        {
          id: engine,
          name: ENGINE_INFO[engine].name,
          purpose: ENGINE_INFO[engine].purpose,
          route: ENGINE_INFO[engine].route,
          limitation: ENGINE_INFO[engine].limitation,
          totalFindings: all.length,
          openFindings: open.length,
          highestConcern: highest
            ? {
                findingId: highest.finding.id,
                title: highest.finding.title,
                score: highest.assessment?.score ?? null,
                severity: highest.finding.severity,
                verification: highest.finding.verification,
              }
            : null,
          latestAssessment: latestSuccessful
            ? { id: latestSuccessful.id, status: latestSuccessful.status, completedAt: latestSuccessful.finishedAt ?? latestSuccessful.createdAt, findingsProduced: latestSuccessful.findingsProduced, sourceFile: latestSuccessful.sourceFile }
            : null,
          latestAttempt: latestRun ? { id: latestRun.id, status: latestRun.status, createdAt: latestRun.createdAt } : null,
          coverage: coverageNote(latestSuccessful ?? latestRun ?? undefined),
          assessed: latestSuccessful !== null,
        },
      ];
    }),
  ) as Record<EngineId, EngineStatusView>;

  const criticalHigh = active.filter((f) => {
    const band = assessments.get(f.id)?.severity;
    return f.severity === 'critical' || f.severity === 'high' || band === 'critical' || band === 'high';
  }).length;
  const verified = active.filter((f) => f.verification === 'verified').length;
  const inferred = active.filter((f) => f.verification === 'inferred').length;
  const unassessed = enginesUnassessed(byEngine);
  const coverageLimitations = ENGINE_IDS.filter((id) => !byEngine[id].assessed || /gap|failed|partial|unknown|not assessed/i.test(byEngine[id].coverage)).map((id) => ({
    engine: id,
    name: ENGINE_INFO[id].name,
    assessed: byEngine[id].assessed,
    note: byEngine[id].coverage,
  }));

  const feedItems = priorities.items
    .filter((item): item is PriorityItemView & { finding: Finding } => item.subjectType === 'finding' && Boolean(item.finding))
    .map((item) => {
      const f = item.finding;
      const assetEntity = f.affectedEntities.find((e) => e.kind === 'asset');
      const asset = assetEntity ? assetById.get(assetEntity.id) ?? null : null;
      return {
        findingId: f.id,
        title: f.title,
        engine: f.source.engine as EngineId,
        category: f.category,
        severity: f.severity,
        status: f.status,
        verification: f.verification,
        confidence: f.confidence,
        score: item.assessment.score,
        riskBand: item.assessment.severity,
        rank: item.rank,
        explanation: item.assessment.explanation,
        factors: item.assessment.factors,
        asset: asset ? { id: asset.id, name: asset.name, criticality: asset.criticality } : null,
        nextAction: recommendationForFinding(f),
        evidenceCount: f.evidenceIds.length,
      };
    })
    .filter((item) => {
      if (filters.engine && item.engine !== filters.engine) return false;
      if (filters.severity && item.severity !== filters.severity && item.riskBand !== filters.severity) return false;
      if (filters.status && item.status !== filters.status) return false;
      if (filters.verification && item.verification !== filters.verification) return false;
      if (filters.search) {
        const q = filters.search.trim().toLowerCase();
        if (q && !`${item.title} ${item.engine} ${item.asset?.name ?? ''} ${item.explanation}`.toLowerCase().includes(q)) return false;
      }
      return true;
    })
    .slice(0, 15);

  const activity: Array<{ id: string; kind: string; summary: string; engine: EngineId | null; resourceType: string | null; resourceId: string | null; createdAt: string }> = [];
  for (const run of scanRuns.slice(0, 12)) {
    const summary = run.summary ?? {};
    const coverage = summary.coverage as { note?: unknown } | undefined;
    const statusLabel = run.status === 'completed' ? 'completed' : run.status === 'partial' ? 'completed with gaps' : run.status === 'failed' ? 'failed' : run.status;
    activity.push({
      id: `scan:${run.id}`,
      kind: run.status === 'failed' ? 'assessment_failed' : 'assessment',
      summary: `${ENGINE_INFO[run.engine as EngineId]?.name ?? run.engine} assessment ${statusLabel}; ${run.findingsProduced} finding(s) produced.${typeof coverage?.note === 'string' && coverage.note ? ` ${coverage.note}` : ''}`,
      engine: (run.engine as EngineId) ?? null,
      resourceType: 'scan',
      resourceId: run.id,
      createdAt: run.finishedAt ?? run.createdAt,
    });
  }
  for (const log of listAuditLogs(db, orgId, 120)) {
    const mapped = formatAuditActivity(log);
    if (mapped) activity.push({ id: log.id, ...mapped, resourceType: log.resourceType, resourceId: log.resourceId, createdAt: log.createdAt });
  }
  activity.sort((a, b) => b.createdAt.localeCompare(a.createdAt) || b.id.localeCompare(a.id));

  const engineCounts = Object.fromEntries(ENGINE_IDS.map((id) => [id, active.filter((f) => f.source.engine === id).length]));

  return {
    organizationId: orgId,
    generatedAt: nowIso(),
    algorithmVersion: priorities.algorithmVersion,
    overview: {
      assets: assets.length,
      activeFindings: active.length,
      totalFindings: findings.length,
      criticalHigh,
      findingsByEngine: engineCounts,
      verified,
      inferred,
      otherVerification: active.length - verified - inferred,
      potentialAttackPaths: livePaths.summary.total,
      openChains: openChainIds.size,
      totalChains: chains.length,
      remediationRequired: active.length,
      ghostprintObservations: ghostprint.observations.total,
      unassessedEngines: unassessed,
    },
    engines: ENGINE_IDS.map((id) => byEngine[id]),
    priorityFeed: feedItems,
    activity: activity.slice(0, 20),
    coverageLimitations,
    definitions: {
      activeFindings: 'Findings with status open, triaged or in_remediation. Resolved, accepted-risk and false-positive findings are excluded.',
      criticalHigh: 'Active findings with finding severity critical/high or risk band critical/high.',
      potentialAttackPaths: 'Potential attack paths modeled by the current ATTACKMAP analyzer from the stored infrastructure model. Not proof of compromise.',
      remediationRequired: 'All active findings, including those already triaged or in remediation.',
    },
    limitations: [
      'Risk scores are deterministic heuristic priorities, not probabilities of compromise.',
      'Missing evidence is not proof of absence. Check per-engine coverage notes before drawing conclusions.',
    ],
  };
}

function enginesUnassessed(byEngine: Record<EngineId, { assessed: boolean }>): EngineId[] {
  return ENGINE_IDS.filter((id) => !byEngine[id].assessed);
}

// ------------------------------- Narratives --------------------------------

export interface Narrative {
  id: string;
  kind: 'shared_asset' | 'attack_path' | 'exposure_chain';
  title: string;
  summary: string;
  engines: EngineId[];
  assets: Array<{ id: string; name: string; criticality?: string | null; route: string }>;
  findings: Array<{
    id: string;
    title: string;
    engine: EngineId;
    severity: string;
    verification: string;
    confidence: number;
    status: string;
    score: number | null;
    riskBand: string | null;
  }>;
  evidence: Array<{ id: string; title: string; kind: string; engine: string | null; verification: string }>;
  relationships: Array<{ id: string; type: string; fromLabel: string; toLabel: string; verification: string; evidenceIds: string[] }>;
  steps: Array<{ title: string; detail: string; engine: EngineId | null; evidenceIds: string[]; verification: string }>;
  confidence: number;
  verification: 'verified' | 'inferred' | 'hypothetical';
  known: string[];
  unknown: string[];
  whyItMatters: string;
  actions: string[];
  score: number;
  rank: number;
  drillDown: { findingIds: string[]; assetIds: string[]; evidenceIds: string[]; relationshipIds: string[]; pathId?: string; chainId?: string };
  disclaimer: string;
}

function emptyNarrative(id: string, kind: Narrative['kind']): Narrative {
  return {
    id, kind, title: '', summary: '', engines: [], assets: [], findings: [], evidence: [], relationships: [], steps: [],
    confidence: 0, verification: 'inferred', known: [], unknown: [], whyItMatters: '', actions: [], score: 0, rank: 0,
    drillDown: { findingIds: [], assetIds: [], evidenceIds: [], relationshipIds: [] },
    disclaimer: 'Narrative generated deterministically from stored evidence. It does not assert compromise, exploitation or attacker control.',
  };
}

const SIGNAL_DISCLAIMER =
  'This narrative is a deterministic correlation of stored findings and their shared entity references. It does not assert compromise, exploitation or attacker control. Individual findings keep their own confidence and verification.';

export function buildNarratives(db: Db, core: SurfaceIntelligenceCore, orgId: string): Narrative[] {
  const findings = core.listFindings(orgId).filter(isActiveFinding);
  const findingById = new Map(findings.map((f) => [f.id, f]));
  const assessments = findingAssessmentMap(db, orgId);
  const assets = listAssets(db, orgId, 5000);
  const assetById = new Map(assets.map((a) => [a.id, a]));
  const evidenceRows = listOrganizationEvidence(db, orgId, 1000);
  const evidenceById = new Map(evidenceRows.map((ev) => [ev.id, ev]));
  const relationships = listRelationships(db, orgId);
  const chains = core.listChains(orgId);
  const narratives: Narrative[] = [];

  const evidenceRefs = (ids: string[]) =>
    [...new Set(ids)].map((id) => evidenceById.get(id)).filter((ev): ev is Evidence => Boolean(ev)).slice(0, 12).map((ev) => ({
      id: ev.id,
      title: ev.title,
      kind: ev.kind,
      engine: ev.provenance.engine ?? null,
      verification: ev.verification,
    }));

  const findingView = (f: Finding) => {
    const a = assessments.get(f.id);
    return {
      id: f.id, title: f.title, engine: f.source.engine as EngineId, severity: f.severity, verification: f.verification,
      confidence: f.confidence, status: f.status, score: a?.score ?? null, riskBand: a?.severity ?? null,
    };
  };

  // 1. Shared-asset correlations: active findings from at least two engines on one explicit asset.
  const byAsset = new Map<string, Finding[]>();
  for (const finding of findings) {
    for (const entity of finding.affectedEntities) {
      if (entity.kind !== 'asset') continue;
      const list = byAsset.get(entity.id) ?? [];
      if (!list.some((f) => f.id === finding.id)) list.push(finding);
      byAsset.set(entity.id, list);
    }
  }
  const seenSignatures = new Set<string>();
  for (const [assetId, assetFindings] of byAsset) {
    const engines = [...new Set(assetFindings.map((f) => f.source.engine as EngineId))].sort() as EngineId[];
    if (engines.length < 2) continue;
    const asset = assetById.get(assetId);
    if (!asset) continue;
    const sorted = [...assetFindings].sort((a, b) => (assessments.get(b.id)?.score ?? -1) - (assessments.get(a.id)?.score ?? -1) || a.id.localeCompare(b.id));
    const signature = sorted.map((f) => f.id).sort().join('|');
    if (seenSignatures.has(signature)) continue;
    seenSignatures.add(signature);
    const evidenceIds = sorted.flatMap((f) => f.evidenceIds);
    const entityKeys = new Set<string>([`asset:${assetId}`, ...sorted.flatMap((f) => f.affectedEntities.map((e) => `${e.kind}:${e.id}`))]);
    const rels = relationships
      .filter((r) => entityKeys.has(`${r.from.kind}:${r.from.id}`) || entityKeys.has(`${r.to.kind}:${r.to.id}`))
      .slice(0, 12)
      .map((r) => ({ id: r.id, type: r.type, fromLabel: r.from.label ?? r.from.id, toLabel: r.to.label ?? r.to.id, verification: r.verification, evidenceIds: r.evidenceIds }));
    const confidences = sorted.map((f) => assessments.get(f.id)?.confidence ?? f.confidence);
    const confidence = Math.round((confidences.reduce((a, b) => a + b, 0) / confidences.length) * 100) / 100;
    const scores = sorted.map((f) => assessments.get(f.id)?.score ?? 0);
    const score = Math.max(...scores, 0);
    const allVerified = sorted.every((f) => f.verification === 'verified');
    const engineNames = engines.map((e) => ENGINE_INFO[e].name).join(', ');
    const n = emptyNarrative(`narrative:asset:${assetId}`, 'shared_asset');
    n.title = `${asset.name}: ${engines.map((e) => ENGINE_INFO[e].name).join(' + ')} findings share one asset`;
    n.summary = `${engineNames} independently report ${sorted.length} active finding(s) that reference the same stored asset "${asset.name}" (${asset.type}${asset.criticality ? `, ${asset.criticality} criticality` : ''}). The correlation is based on the shared asset identifier, not on proximity or name similarity.`;
    n.engines = engines;
    n.assets = [{ id: asset.id, name: asset.name, criticality: asset.criticality, route: 'exposure' }];
    n.findings = sorted.map(findingView);
    n.evidence = evidenceRefs(evidenceIds);
    n.relationships = rels;
    n.steps = sorted.map((f) => ({
      title: `${ENGINE_INFO[f.source.engine as EngineId]?.name ?? f.source.engine}: ${f.title}`,
      detail: `${f.description} Evidence records: ${f.evidenceIds.length}. Finding status: ${f.status}; verification: ${f.verification}; confidence: ${f.confidence}.`,
      engine: f.source.engine as EngineId,
      evidenceIds: f.evidenceIds,
      verification: f.verification,
    }));
    n.steps.push({
      title: 'Shared asset correlation',
      detail: `All findings above reference asset "${asset.name}" (${asset.id}). ${rels.length} stored relationship(s) touch the involved entities. No cross-engine relationship is created beyond the shared asset reference.`,
      engine: null,
      evidenceIds: rels.flatMap((r) => r.evidenceIds).slice(0, 12),
      verification: 'inferred',
    });
    n.confidence = confidence;
    n.verification = allVerified ? 'verified' : 'inferred';
    n.known = [
      `${sorted.length} active finding(s) across ${engines.length} engines reference asset ${asset.name}.`,
      `Supporting findings: ${sorted.map((f) => `${ENGINE_INFO[f.source.engine as EngineId]?.name ?? f.source.engine} — ${f.title}`).join('; ')}.`,
      `Asset context: internetExposed=${asset.context.internetExposed}, privileged=${asset.context.privileged}, businessImpact=${asset.context.businessImpact ?? 'not recorded'}.`,
    ];
    n.unknown = [
      'Whether any finding has been exploited or whether an attacker has access to this asset.',
      'Whether the shared asset reference reflects the same deployed instance in every engine import.',
      allVerified ? 'Individual findings are verified facts; the cross-engine interpretation remains an inference.' : 'Whether inferred findings reflect actual exposure without manual validation.',
    ];
    n.whyItMatters = `Weaknesses from different domains converge on one asset. Fixing one finding may leave the asset exposed through another engine's finding, so the shared asset is a useful place to start coordinated remediation.`;
    n.actions = [
      ...new Set([
        ...sorted.slice(0, 4).map((f) => recommendationForFinding(f)),
        `Open asset "${asset.name}" in the Exposure Center to review its risk history and linked findings.`,
      ]),
    ];
    n.score = score;
    n.verification = allVerified ? 'verified' : 'inferred';
    n.drillDown = { findingIds: sorted.map((f) => f.id), assetIds: [assetId], evidenceIds: [...new Set(evidenceIds)], relationshipIds: rels.map((r) => r.id) };
    n.disclaimer = SIGNAL_DISCLAIMER;
    narratives.push(n);
  }

  // 2. Exposure-chain correlations: open chains whose member findings span engines.
  for (const chain of chains) {
    if (chain.status === 'resolved') continue;
    const chainFindings = chain.findingIds.map((id) => findingById.get(id)).filter((f): f is Finding => Boolean(f));
    if (chainFindings.length < 2) continue;
    const engines = [...new Set(chainFindings.map((f) => f.source.engine as EngineId))].sort() as EngineId[];
    if (engines.length < 2) continue;
    const signature = chainFindings.map((f) => f.id).sort().join('|');
    if (seenSignatures.has(signature)) continue;
    seenSignatures.add(signature);
    const assessment = assessments.get(chainFindings[0]!.id);
    const confidence = Math.round(chainFindings.reduce((acc, f) => acc + (assessments.get(f.id)?.confidence ?? f.confidence), 0) / chainFindings.length * 100) / 100;
    const evidenceIds = chainFindings.flatMap((f) => f.evidenceIds).concat(chain.evidenceIds ?? []);
    const chainAssetIds = chain.nodes.filter((node) => node.kind === 'asset').map((node) => node.id);
    const n = emptyNarrative(`narrative:chain:${chain.id}`, 'exposure_chain');
    n.title = `Exposure chain: ${chain.title}`;
    n.summary = `Stored exposure chain connects ${chainFindings.length} active findings across ${engines.map((e) => ENGINE_INFO[e].name).join(', ')}. ${chain.description}`;
    n.engines = engines;
    n.assets = chainAssetIds.filter((id) => assetById.has(id)).map((id) => ({ id, name: assetById.get(id)!.name, criticality: assetById.get(id)!.criticality, route: 'graph' }));
    n.findings = chainFindings.map(findingView);
    n.evidence = evidenceRefs(evidenceIds);
    const relById = new Map(relationships.map((r) => [r.id, r]));
    n.relationships = chain.edges.map((edge) => {
      const rel = relById.get(edge.relationshipId);
      const fromLabel = edge.from.label ?? edge.from.id;
      const toLabel = edge.to.label ?? edge.to.id;
      return {
        id: edge.relationshipId, type: edge.type, fromLabel, toLabel,
        verification: edge.verification, evidenceIds: rel?.evidenceIds ?? [],
      };
    });
    n.steps = n.relationships.map((edge) => ({
      title: `${edge.fromLabel} → ${edge.toLabel}`,
      detail: `Stored ${edge.type} relationship; verification: ${edge.verification}; evidence records: ${edge.evidenceIds.length}.`,
      engine: null, evidenceIds: edge.evidenceIds, verification: edge.verification,
    }));
    for (const f of chainFindings) {
      n.steps.push({ title: `${ENGINE_INFO[f.source.engine as EngineId]?.name ?? f.source.engine} finding on chain`, detail: `${f.title}. ${f.description}`, engine: f.source.engine as EngineId, evidenceIds: f.evidenceIds, verification: f.verification });
    }
    n.confidence = confidence;
    n.verification = chain.verification === 'verified' ? 'verified' : chain.verification === 'hypothetical' ? 'hypothetical' : 'inferred';
    n.known = [`Stored chain "${chain.title}" includes ${chainFindings.length} active findings across ${engines.length} engines.`, `Chain verification: ${chain.verification}; chain confidence: ${chain.confidence}.`];
    n.unknown = ['Whether the connected component represents an exploitable path; chains are stored relationship components, not confirmed attack paths.', 'Whether missing relationships outside the imported data would extend the chain.'];
    n.whyItMatters = 'A connected component spanning multiple engines shows where evidence from separate domains shares entities or relationships, which helps scope investigation and coordinated remediation.';
    n.actions = [...new Set(chainFindings.slice(0, 4).map(recommendationForFinding))];
    n.score = Math.max(...chainFindings.map((f) => assessments.get(f.id)?.score ?? 0), 0) || (assessment?.score ?? 0);
    n.drillDown = { findingIds: chainFindings.map((f) => f.id), assetIds: chainAssetIds, evidenceIds: [...new Set(evidenceIds)], relationshipIds: n.relationships.map((r) => r.id), chainId: chain.id };
    n.disclaimer = SIGNAL_DISCLAIMER;
    narratives.push(n);
  }

  // 3. Attack-path correlations: live potential paths that include findings from another engine.
  const livePaths = getLiveAttackPaths(db, orgId);
  for (const path of livePaths.paths.slice(0, 40)) {
    const supporting = path.supportingFindings
      .map((sf) => findingById.get(sf.findingId) ?? null)
      .filter((f): f is Finding => Boolean(f));
    const engines = [...new Set(['attackmap' as EngineId, ...supporting.map((f) => f.source.engine as EngineId)])].sort() as EngineId[];
    if (engines.length < 2) continue;
    const pathAssetIds = path.nodes.filter((node) => node.kind === 'asset').map((node) => node.id);
    const evidenceIds = [...new Set([...(path.evidenceIds ?? []), ...path.edges.flatMap((e) => e.evidenceIds ?? []), ...supporting.flatMap((f) => f.evidenceIds)])];
    const confidence = Math.round(((path.confidence + supporting.reduce((acc, f) => acc + (assessments.get(f.id)?.confidence ?? f.confidence), 0) / Math.max(supporting.length, 1)) / 2) * 100) / 100;
    const n = emptyNarrative(`narrative:path:${path.pathId}`, 'attack_path');
    n.title = `Potential path: ${path.title}`;
    const pathKind = path.status === 'potential' ? 'a potential path' : path.status === 'incomplete' ? 'an incomplete potential path' : `a ${path.status} potential path`;
    n.summary = `ATTACKMAP models ${pathKind} from ${path.entry.label ?? path.entry.id} to ${path.destination.label ?? path.destination.id}. The path depends on ${supporting.length} stored finding(s) across ${engines.map((e) => ENGINE_INFO[e].name).join(', ')}. This is a potential path, not a confirmed attack or proof of compromise.`;
    n.engines = engines;
    n.assets = pathAssetIds.filter((id) => assetById.has(id)).map((id) => ({ id, name: assetById.get(id)!.name, criticality: assetById.get(id)!.criticality, route: 'attackmap' }));
    n.findings = supporting.map(findingView);
    n.evidence = evidenceRefs(evidenceIds);
    n.relationships = path.edges.map((edge) => ({
      id: edge.relationshipId || edge.relationshipKey || `${edge.fromLabel}->${edge.toLabel}`, type: edge.type, fromLabel: edge.fromLabel, toLabel: edge.toLabel,
      verification: edge.verification, evidenceIds: edge.evidenceIds ?? [],
    }));
    n.steps = path.nodes.map((node, index) => ({
      title: `${index + 1}. ${node.label ?? node.id}`,
      detail: `${node.kind}${index < path.edges.length ? ` → next edge: ${path.edges[index]?.type} (${path.edges[index]?.verification})` : ' — path destination'}.`,
      engine: null,
      evidenceIds: index < path.edges.length ? (path.edges[index]?.evidenceIds ?? []) : [],
      verification: index < path.edges.length ? (path.edges[index]?.verification ?? path.verification) : path.verification,
    }));
    for (const f of supporting) {
      n.steps.push({ title: `${ENGINE_INFO[f.source.engine as EngineId]?.name ?? f.source.engine}: ${f.title}`, detail: `Supporting finding for this potential path. ${f.description}`, engine: f.source.engine as EngineId, evidenceIds: f.evidenceIds, verification: f.verification });
    }
    n.confidence = confidence;
    n.verification = path.verification === 'verified' ? 'verified' : path.status === 'incomplete' ? 'hypothetical' : 'inferred';
    n.known = [
      `Modeled path "${path.title}" (${path.pathType}, status ${path.status}) from ${path.entry.label ?? path.entry.id} to ${path.destination.label ?? path.destination.id}.`,
      `${path.edges.length} relationship step(s), ${supporting.length} supporting finding(s), risk score ${path.assessment.score}.`,
      `Edges are verified=${path.edges.filter((e) => e.verification === 'verified').length}, inferred=${path.edges.filter((e) => e.verification === 'inferred').length}, hypothetical=${path.edges.filter((e) => e.verification === 'hypothetical').length}.`,
    ];
    n.unknown = [
      'Whether the modeled path is reachable in the live network; ATTACKMAP does not scan or test connectivity.',
      'Whether credentials, configurations or relationships outside the imported model create or block this path.',
      'Whether any supporting finding has been exploited or an attacker controls any identity on the path.',
    ];
    n.whyItMatters = 'A potential path combines infrastructure relationships with findings from another engine. It helps prioritize defensive changes where multiple evidence sources participate in the same modeled route.';
    n.actions = [...new Set([...path.remediation.map((r) => r.label), ...supporting.slice(0, 3).map(recommendationForFinding)])].slice(0, 6);
    n.score = path.assessment.score;
    n.drillDown = { findingIds: supporting.map((f) => f.id), assetIds: pathAssetIds, evidenceIds, relationshipIds: n.relationships.map((r) => r.id), pathId: path.pathId, chainId: path.persistedFindingId ?? undefined };
    n.disclaimer =
      'Potential attack paths are modeled from authorized imported infrastructure data and linked findings. They do not prove compromise, exploitation, attacker control or live network reachability.';
    narratives.push(n);
  }

  narratives.sort((a, b) => b.score - a.score || b.confidence - a.confidence || a.id.localeCompare(b.id));
  narratives.forEach((n, index) => {
    n.rank = index + 1;
  });
  return narratives;
}

// ----------------------------- Remediation ---------------------------------

export function buildRemediationQueue(db: Db, core: SurfaceIntelligenceCore, orgId: string, role: MembershipRole) {
  const findings = core.listFindings(orgId);
  const findingById = new Map(findings.map((f) => [f.id, f]));
  const assets = listAssets(db, orgId, 5000);
  const assetById = new Map(assets.map((a) => [a.id, a]));
  const priorities = getPriorities(db, orgId);
  const noteCounts = new Map<string, number>();
  for (const row of db.prepare('SELECT finding_id, COUNT(*) AS c FROM finding_remediation_notes WHERE organization_id = ? GROUP BY finding_id').all(orgId) as Array<{ finding_id: string; c: number }>) {
    noteCounts.set(String(row.finding_id), Number(row.c));
  }
  const triageCounts = new Map<string, number>();
  for (const row of db.prepare("SELECT resource_id, COUNT(*) AS c FROM audit_logs WHERE organization_id = ? AND action = 'finding.triage_changed' GROUP BY resource_id").all(orgId) as Array<{ resource_id: string | null; c: number }>) {
    if (row.resource_id) triageCounts.set(String(row.resource_id), Number(row.c));
  }
  const items = priorities.items
    .filter((item) => item.subjectType === 'finding' && item.finding)
    .map((item) => {
      const finding = item.finding!;
      const assetEntity = finding.affectedEntities.find((e) => e.kind === 'asset');
      const asset = assetEntity ? assetById.get(assetEntity.id) ?? null : null;
      return {
        findingId: finding.id,
        title: finding.title,
        engine: finding.source.engine,
        category: finding.category,
        severity: finding.severity,
        status: finding.status,
        verification: finding.verification,
        confidence: finding.confidence,
        detectedAt: finding.detectedAt,
        updatedAt: finding.updatedAt,
        score: item.assessment.score,
        riskBand: item.assessment.severity,
        rank: item.rank,
        explanation: item.assessment.explanation,
        factors: item.assessment.factors,
        asset: asset ? { id: asset.id, name: asset.name, criticality: asset.criticality, owner: asset.owner ?? null, environment: asset.environment ?? null } : null,
        recommendation: recommendationForFinding(finding),
        evidenceIds: finding.evidenceIds,
        historyCount: triageCounts.get(finding.id) ?? 0,
        noteCount: noteCounts.get(finding.id) ?? 0,
      };
    });
  const open = items.filter((i) => REMEDIATION_STATUSES.slice(0, 3).includes(i.status as (typeof REMEDIATION_STATUSES)[number]));
  return {
    generatedAt: nowIso(),
    algorithmVersion: priorities.algorithmVersion,
    canTriage: role === 'owner' || role === 'admin' || role === 'analyst',
    statuses: [...REMEDIATION_STATUSES],
    summary: {
      active: findings.filter((f) => ['open', 'triaged', 'in_remediation'].includes(f.status)).length,
      open: findings.filter((f) => f.status === 'open').length,
      triaged: findings.filter((f) => f.status === 'triaged').length,
      inRemediation: findings.filter((f) => f.status === 'in_remediation').length,
      resolved: findings.filter((f) => f.status === 'resolved').length,
      acceptedRisk: findings.filter((f) => f.status === 'accepted_risk').length,
      falsePositive: findings.filter((f) => f.status === 'false_positive').length,
      withoutOwner: open.filter((i) => !i.asset?.owner).length,
    },
    items,
    findingsById: Object.fromEntries([...findingById].map(([id, f]) => [id, { id, title: f.title, status: f.status }])),
    definitions: {
      active: 'Findings with status open, triaged or in_remediation, ranked by the existing deterministic priority model.',
      owner: 'Asset owner when an asset with an owner is linked to the finding. Identity/package ownership is not modeled.',
    },
  };
}

export interface RemediationNote {
  id: string;
  findingId: string;
  authorUserId: string;
  authorName: string | null;
  note: string;
  createdAt: string;
}

export function listFindingNotes(db: Db, orgId: string, findingId: string): RemediationNote[] {
  const rows = db
    .prepare(
      `SELECT n.id, n.finding_id, n.author_user_id, u.display_name AS author_name, n.note, n.created_at
       FROM finding_remediation_notes n LEFT JOIN users u ON u.id = n.author_user_id
       WHERE n.organization_id = ? AND n.finding_id = ? ORDER BY n.created_at DESC, n.id DESC LIMIT 100`,
    )
    .all(orgId, findingId) as Array<Record<string, unknown>>;
  return rows.map((row) => ({
    id: String(row.id), findingId: String(row.finding_id), authorUserId: String(row.author_user_id),
    authorName: row.author_name === null ? null : String(row.author_name), note: String(row.note), createdAt: String(row.created_at),
  }));
}

export function addFindingNote(db: Db, orgId: string, findingId: string, authorUserId: string, note: string): RemediationNote {
  const id = newId('remediation');
  const createdAt = nowIso();
  db.prepare('INSERT INTO finding_remediation_notes (id, organization_id, finding_id, author_user_id, note, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(
    id, orgId, findingId, authorUserId, note, createdAt,
  );
  return { id, findingId, authorUserId, authorName: null, note, createdAt };
}

export function findingHistory(db: Db, orgId: string, findingId: string) {
  const rows = db
    .prepare(
      `SELECT a.id, a.action, a.actor_user_id, u.display_name AS actor_name, a.metadata, a.created_at
       FROM audit_logs a LEFT JOIN users u ON u.id = a.actor_user_id
       WHERE a.organization_id = ? AND a.resource_type = 'finding' AND a.resource_id = ?
         AND a.action IN ('finding.triage_changed', 'finding.note_added')
       ORDER BY a.created_at DESC, a.id DESC LIMIT 100`,
    )
    .all(orgId, findingId) as Array<Record<string, unknown>>;
  return rows.map((row) => {
    let metadata: Record<string, unknown>;
    try { metadata = JSON.parse(String(row.metadata)) as Record<string, unknown>; } catch { metadata = {}; }
    return {
      id: String(row.id),
      action: String(row.action),
      actorUserId: row.actor_user_id === null ? null : String(row.actor_user_id),
      actorName: row.actor_name === null ? null : String(row.actor_name),
      metadata,
      createdAt: String(row.created_at),
    };
  });
}

// ----------------------------- What-If Studio ------------------------------

export type StudioActionName = SimulationAction | 'remediate_finding';

export const STUDIO_ACTIONS: StudioActionName[] = ['remediate_finding', ...SIMULATION_ACTIONS];

export interface StudioAction {
  action: StudioActionName;
  targetId: string;
}

export function simulateStudio(db: Db, orgId: string, actions: StudioAction[]) {
  const pathSimInputs: Array<{ action: SimulationAction; targetId: string }> = [];
  const resolvedLabels: Array<{ action: string; targetId: string; label: string; description: string }> = [];
  const findings = listFindingsForStudio(db, orgId);
  const findingById = new Map(findings.map((f) => [f.id, f]));

  for (const entry of actions) {
    if (entry.action === 'remediate_finding') {
      // Only VULNTRACE findings can affect modeled paths; other engines still
      // change risk priority through simulateWhatIf below.
      if (findingById.get(entry.targetId)?.source.engine === 'vulntrace') {
        pathSimInputs.push({ action: 'fix_vulnerability', targetId: entry.targetId });
      }
      resolvedLabels.push({ action: entry.action, targetId: entry.targetId, label: `Treat finding ${entry.targetId} as remediated`, description: 'Simulate the finding being resolved. Stored findings and assessments are not changed.' });
    } else if (entry.action === 'fix_vulnerability') {
      pathSimInputs.push({ action: entry.action, targetId: entry.targetId });
      resolvedLabels.push({ action: entry.action, targetId: entry.targetId, label: `Fix vulnerability ${entry.targetId}`, description: 'Simulate the VULNTRACE finding or package being remediated. Stored data is not changed.' });
    } else {
      pathSimInputs.push({ action: entry.action, targetId: entry.targetId });
      resolvedLabels.push({ action: entry.action, targetId: entry.targetId, label: `${entry.action} on ${entry.targetId}`, description: 'Simulate this infrastructure change. Stored data is not changed.' });
    }
  }

  // Resolve fix_vulnerability targets to concrete finding ids so risk + path simulations agree.
  const findingTargets: string[] = [];
  const packageTargets: string[] = [];
  for (const entry of actions) {
    if (entry.action === 'remediate_finding') {
      findingTargets.push(entry.targetId);
    } else if (entry.action === 'fix_vulnerability') {
      const f = findings.find((item) => item.id === entry.targetId);
      if (f) findingTargets.push(f.id);
      else packageTargets.push(entry.targetId);
    }
  }

  let risk: WhatIfResponse | null = null;
  if (findingTargets.length > 0 || packageTargets.length > 0) {
    risk = simulateWhatIf(db, orgId, { findingIds: [...new Set(findingTargets)], packageIds: [...new Set(packageTargets)] });
  }

  let paths: Awaited<ReturnType<typeof simulateAttackmapRemediationActions>> | null = null;
  if (pathSimInputs.length > 0) {
    paths = simulateAttackmapRemediationActions(db, orgId, pathSimInputs);
  }

  const explanations: string[] = [];
  if (risk) {
    explanations.push(
      risk.removedFindings.length > 0
        ? `${risk.removedFindings.length} finding(s) would be removed from open risk priority. Total priority score would change by ${risk.totalScoreDelta}.`
        : 'No active findings in the open priority set would be removed by these actions.',
    );
    explanations.push(
      risk.resolvedChains.length > 0
        ? `${risk.resolvedChains.length} exposure chain(s) would no longer have open member findings.`
        : 'No exposure chain would lose all open member findings.',
    );
    if (risk.changed.length > 0) {
      explanations.push(`${risk.changed.length} remaining finding(s) would keep the same score because their contributing factors are unchanged; removing a correlated finding can change chain annotations.`);
    }
    explanations.push(`Remaining open exposure after simulation: ${risk.remainingExposure.openFindings} finding(s), ${risk.remainingExposure.remainingChains} exposure chain(s).`);
  }
  if (paths) {
    explanations.push(
      `Potential ATTACKMAP paths would change from ${paths.before.paths.length} to ${paths.after.paths.length}; ${paths.eliminated.length} path(s) eliminated and ${paths.addedCount} added.`,
    );
    if (paths.unresolvedFindings.length > 0) {
      explanations.push(`${paths.unresolvedFindings.length} supporting finding(s) remain open even if a modeled path is eliminated.`);
    }
  }
  if (!risk && paths) {
    explanations.push('These actions model infrastructure or exposure context changes. The existing risk model only recalculates finding priority for finding/package remediation, so individual finding scores are unchanged in this simulation.');
  }
  if (!risk && !paths) explanations.push('No supported actions were selected.');

  return {
    simulatedOnly: true as const,
    generatedAt: nowIso(),
    actions: actions.map((a, i) => ({ ...a, ...resolvedLabels[i] })),
    risk,
    paths,
    explanations,
    notes: [
      'This is a read-only simulation. Findings, asset records, relationships, evidence history, assessments and ATTACKMAP reconciliations are not changed.',
      'No remediation is recorded as completed. Results are deterministic for the same stored data and actions.',
      'Missing data and unmodeled relationships are not proof that exposure does not exist.',
    ],
  };
}

function listFindingsForStudio(db: Db, orgId: string): Finding[] {
  return listFindings(db, orgId);
}
