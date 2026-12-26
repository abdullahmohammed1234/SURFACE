import type { Finding } from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';
import { badRequest } from '../lib/errors.js';
import { recordAudit } from '../audit/service.js';
import { listFindings, listRelationships } from '../core/repository.js';
import { getAsset } from './assets.js';
import { loadAttackmapAnalyzerInput } from './attackmap-repository.js';
import { analyzeAttackPaths, ATTACKMAP_PATH_RULES_VERSION } from '../engines/attackmap/paths.js';
import type { AnalyzedAttackPath, AnalyzerFindingScore, PathAnalysisInput, PathAnalysisResult, PathAnalysisSummary, PathLimits, PathSimulationOverrides } from '../engines/attackmap/paths.js';

export type SimulationAction = 'remove_relationship' | 'restrict_assignment' | 'fix_vulnerability' | 'remove_exposure' | 'isolate_service';

export const SIMULATION_ACTIONS: SimulationAction[] = [
  'remove_relationship',
  'restrict_assignment',
  'fix_vulnerability',
  'remove_exposure',
  'isolate_service',
];

export interface AttackmapPathView extends AnalyzedAttackPath {
  persistedFindingId: string | null;
  persistedFindingStatus: string | null;
  riskScore: number;
}

export interface AttackmapPathsResponse {
  simulation: false;
  generatedAt: string;
  paths: AttackmapPathView[];
  summary: PathAnalysisSummary;
  limits: PathLimits;
  truncated: boolean;
  limitedEntries: number;
  expansions: number;
  rules: { pathRulesVersion: string; algorithmVersion: string; riskAlgorithmVersion: string };
  disclaimer: string;
}

const PATH_DISCLAIMER =
  'Modeled attack paths are potential paths derived from authorized imported infrastructure data and linked findings. They do not prove compromise, exploitation, attacker control of an identity, or live network reachability.';

const SIMULATION_ASSUMPTIONS = [
  'This is a read-only simulation. The stored infrastructure model, relationships, findings and risk assessments are not changed.',
  'The same bounded path analyzer and surface-risk-0.2 formula run on a copy of the model with the simulated change applied.',
  'A simulation is only as complete as the imported model and linked findings; missing relationships are not proof that a path does not exist.',
  'Path IDs and scores are deterministic for the same stored model and the same simulated action.',
];

function annotate(paths: AnalyzedAttackPath[], findings: Finding[]): AttackmapPathView[] {
  const byDedup = new Map<string, Finding>();
  for (const finding of findings) {
    if (finding.source.engine === 'attackmap' && finding.category === 'attack_path') byDedup.set(finding.dedupKey, finding);
  }
  return paths.map((path) => {
    const persisted = byDedup.get(path.dedupKey) ?? null;
    return {
      ...path,
      persistedFindingId: persisted?.id ?? null,
      persistedFindingStatus: persisted?.status ?? null,
      riskScore: path.assessment.score,
    };
  });
}

/** Analyze the stored organization model and annotate persisted path findings. */
export function getLiveAttackPaths(db: Db, organizationId: string, preloaded?: PathAnalysisInput): AttackmapPathsResponse {
  const input = preloaded ?? loadAttackmapAnalyzerInput(db, organizationId);
  const analysis = analyzeAttackPaths(input);
  const findings = input.findings;
  const paths = annotate(analysis.paths, findings);
  return {
    simulation: false,
    generatedAt: analysis.generatedAt,
    paths,
    summary: analysis.summary,
    limits: analysis.limits,
    truncated: analysis.truncated,
    limitedEntries: analysis.limitedEntries,
    expansions: analysis.expansions,
    rules: {
      pathRulesVersion: ATTACKMAP_PATH_RULES_VERSION,
      algorithmVersion: analysis.algorithmVersion,
      riskAlgorithmVersion: 'surface-risk-0.2',
    },
    disclaimer: PATH_DISCLAIMER,
  };
}

export interface SimulationTarget {
  action: SimulationAction;
  targetId: string;
  label: string;
  description: string;
  overrides: PathSimulationOverrides;
  resolvedRelationshipId?: string | null;
}

/**
 * Validate a simulation action against the organization's stored data and
 * translate it into analyzer overrides. Only stored organization data is used;
 * targets from other organizations are rejected as not found.
 */
export function resolveSimulationAction(db: Db, organizationId: string, action: SimulationAction, targetId: string): SimulationTarget {
  const trimmed = targetId.trim();
  if (!trimmed) throw badRequest('targetId is required.');
  if (action === 'remove_relationship' || action === 'restrict_assignment') {
    const rel = listRelationships(db, organizationId).find((item) => item.id === trimmed || item.dedupKey === trimmed);
    if (!rel) throw badRequest('The relationship to remove was not found in this organization.');
    if (action === 'restrict_assignment' && rel.type !== 'member_of') {
      throw badRequest('restrict_assignment only applies to a PRIVILEGE member_of role assignment.');
    }
    if (action === 'remove_relationship' && rel.attributes?.source !== 'attackmap_import') {
      throw badRequest('Only an explicitly imported ATTACKMAP relationship can be removed with remove_relationship.');
    }
    const from = rel.from.label ?? rel.from.id;
    const to = rel.to.label ?? rel.to.id;
    return {
      action,
      targetId: trimmed,
      label: action === 'restrict_assignment' ? `Remove role assignment ${from} → ${to}` : `Remove ${rel.type} relationship ${from} → ${to}`,
      description:
        action === 'restrict_assignment'
          ? `Simulate removing the role assignment relationship ${rel.id} (${rel.type}) from ${from} to ${to}.`
          : `Simulate removing the imported ${rel.type} relationship ${rel.id} from ${from} to ${to}.`,
      overrides: { removedRelationships: [rel.id, rel.dedupKey] },
      resolvedRelationshipId: rel.id,
    };
  }
  if (action === 'fix_vulnerability') {
    const finding = listFindings(db, organizationId).find((item) => item.id === trimmed);
    if (finding) {
      if (finding.source.engine !== 'vulntrace') {
        throw badRequest('fix_vulnerability only applies to a VULNTRACE finding or a software package.');
      }
      return {
        action,
        targetId: trimmed,
        label: `Treat finding as resolved: ${finding.title}`.slice(0, 200),
        description: `Simulate ${finding.title} being remediated (fixed version where listed). The stored finding is not changed.`,
        overrides: { removedFindings: [finding.id] },
      };
    }
    const pkg = db
      .prepare('SELECT id, name, version, purl FROM software_packages WHERE organization_id = ? AND (id = ? OR purl = ?) LIMIT 1')
      .get(organizationId, trimmed, trimmed) as { id: string; name: string; version: string | null; purl: string | null } | undefined;
    if (!pkg) throw badRequest('fix_vulnerability needs an existing VULNTRACE finding id, package id or package purl.');
    const affected = listFindings(db, organizationId).filter(
      (item) =>
        item.source.engine === 'vulntrace' &&
        item.affectedEntities.some(
          (entity) => entity.kind === 'software_package' && (entity.id === pkg.id || (pkg.purl !== null && entity.id === pkg.purl)),
        ),
    );
    return {
      action,
      targetId: trimmed,
      label: `Treat ${pkg.name}@${pkg.version ?? 'unknown'} as patched`,
      description: `Simulate every open VULNTRACE finding on ${pkg.name}@${pkg.version ?? 'unknown'} being remediated. The stored findings are not changed.`,
      overrides: { removedFindings: affected.map((item) => item.id) },
    };
  }
  if (action === 'remove_exposure') {
    const asset = getAsset(db, organizationId, trimmed);
    if (asset) {
      return {
        action,
        targetId: trimmed,
        label: `Remove internet exposure from ${asset.name}`,
        description: `Simulate ${asset.name} not being internet-exposed. Asset context is not changed.`,
        overrides: { removedExposureEntityIds: [asset.id] },
      };
    }
    const service = db.prepare('SELECT id, name FROM services WHERE organization_id = ? AND id = ?').get(organizationId, trimmed) as
      | { id: string; name: string }
      | undefined;
    if (service) {
      return {
        action,
        targetId: trimmed,
        label: `Remove internet exposure from ${service.name}`,
        description: `Simulate service ${service.name} not being internet-exposed. Service exposure is not changed.`,
        overrides: { removedExposureEntityIds: [service.id] },
      };
    }
    throw badRequest('remove_exposure needs an existing asset or service in this organization.');
  }
  if (action === 'isolate_service') {
    const service = db.prepare('SELECT id, name FROM services WHERE organization_id = ? AND id = ?').get(organizationId, trimmed) as
      | { id: string; name: string }
      | undefined;
    if (!service) throw badRequest('isolate_service needs an existing ATTACKMAP service in this organization.');
    return {
      action,
      targetId: trimmed,
      label: `Isolate service ${service.name}`,
      description: `Simulate isolating service ${service.name}: all modeled relationships touching it are ignored. The service is not changed.`,
      overrides: { isolatedEntityIds: [service.id] },
    };
  }
  throw badRequest('Unknown simulation action.');
}

export interface SimulationFindingView {
  findingId: string;
  title: string;
  engine: string;
  severity: string;
  status: string;
  reason: string;
}

export interface AttackmapSimulationResponse {
  simulation: true;
  generatedAt: string;
  action: { action: SimulationAction; targetId: string; label: string; description: string };
  before: { paths: AttackmapPathView[]; summary: PathAnalysisSummary; truncated: boolean; limitedEntries: number; expansions: number };
  after: { paths: AttackmapPathView[]; summary: PathAnalysisSummary; truncated: boolean; limitedEntries: number; expansions: number };
  /** Paths present before and absent after the simulated change. */
  eliminated: AttackmapPathView[];
  /** Paths still present after the simulated change (full view). */
  remaining: AttackmapPathView[];
  /** Paths with a changed score after the change. */
  scoreChanges: Array<{ pathId: string; title: string; beforeScore: number; afterScore: number; delta: number }>;
  /** Findings that supported a before path and stay open after the simulation. */
  unresolvedFindings: SimulationFindingView[];
  assumptions: string[];
  rules: { pathRulesVersion: string; algorithmVersion: string; riskAlgorithmVersion: string };
  note: string;
}

/**
 * Simulate one defensive action and compare before/after path sets. Writes no
 * model, finding or assessment rows; only an audit event when an actor is given.
 */
export function simulateAttackmapRemediation(
  db: Db,
  organizationId: string,
  action: SimulationAction,
  targetId: string,
  actor?: { userId: string; ip?: string | null },
): AttackmapSimulationResponse {
  const target = resolveSimulationAction(db, organizationId, action, targetId);
  const input = loadAttackmapAnalyzerInput(db, organizationId);
  const beforeAnalysis: PathAnalysisResult = analyzeAttackPaths(input);
  const afterAnalysis: PathAnalysisResult = analyzeAttackPaths(input, target.overrides);
  const findings = input.findings;
  const beforePaths = annotate(beforeAnalysis.paths, findings);
  const afterPaths = annotate(afterAnalysis.paths, findings);

  const afterIds = new Set(afterPaths.map((path) => path.pathId));
  const beforeIds = new Set(beforePaths.map((path) => path.pathId));
  const eliminated = beforePaths.filter((path) => !afterIds.has(path.pathId));
  const remaining = afterPaths;
  const scoreChanges: AttackmapSimulationResponse['scoreChanges'] = [];
  const beforeById = new Map(beforePaths.map((path) => [path.pathId, path]));
  for (const path of afterPaths) {
    const before = beforeById.get(path.pathId);
    if (!before) continue;
    if (before.assessment.score !== path.assessment.score) {
      scoreChanges.push({
        pathId: path.pathId,
        title: path.title,
        beforeScore: before.assessment.score,
        afterScore: path.assessment.score,
        delta: Math.round((path.assessment.score - before.assessment.score) * 100) / 100,
      });
    }
  }
  for (const path of eliminated) {
    scoreChanges.push({ pathId: path.pathId, title: path.title, beforeScore: path.assessment.score, afterScore: 0, delta: -path.assessment.score });
  }

  const fixedFindings = new Set<string>();
  for (const findingId of target.overrides.removedFindings ?? []) fixedFindings.add(findingId);
  const beforeFindingIds = new Set<string>();
  for (const path of beforePaths) for (const finding of path.supportingFindings) beforeFindingIds.add(finding.findingId);
  const findingsById = new Map(findings.map((finding) => [finding.id, finding]));
  const unresolvedFindings: SimulationFindingView[] = [];
  for (const findingId of [...beforeFindingIds].sort()) {
    if (fixedFindings.has(findingId)) continue;
    const finding = findingsById.get(findingId);
    if (!finding) continue;
    if (['resolved', 'accepted_risk', 'false_positive'].includes(finding.status)) continue;
    unresolvedFindings.push({
      findingId: finding.id,
      title: finding.title,
      engine: finding.source.engine,
      severity: finding.severity,
      status: finding.status,
      reason:
        eliminated.length > 0
          ? 'The finding is still open after the simulation; the simulated change removed the modeled path, not the underlying finding.'
          : 'The finding is still open after the simulation.',
    });
  }

  const added = afterPaths.filter((path) => !beforeIds.has(path.pathId)).length;
  const response: AttackmapSimulationResponse = {
    simulation: true,
    generatedAt: nowIso(),
    action: { action: target.action, targetId: target.targetId, label: target.label, description: target.description },
    before: {
      paths: beforePaths,
      summary: beforeAnalysis.summary,
      truncated: beforeAnalysis.truncated,
      limitedEntries: beforeAnalysis.limitedEntries,
      expansions: beforeAnalysis.expansions,
    },
    after: {
      paths: afterPaths,
      summary: afterAnalysis.summary,
      truncated: afterAnalysis.truncated,
      limitedEntries: afterAnalysis.limitedEntries,
      expansions: afterAnalysis.expansions,
    },
    eliminated,
    remaining,
    scoreChanges,
    unresolvedFindings,
    assumptions: SIMULATION_ASSUMPTIONS,
    rules: {
      pathRulesVersion: ATTACKMAP_PATH_RULES_VERSION,
      algorithmVersion: afterAnalysis.algorithmVersion,
      riskAlgorithmVersion: 'surface-risk-0.2',
    },
    note:
      `Simulation only: before ${beforePaths.length} path(s), after ${afterPaths.length} path(s), ${eliminated.length} eliminated, ${added} added. ` +
      'No stored model, finding, relationship or assessment was changed.',
  };

  if (actor) {
    recordAudit(db, {
      organizationId,
      actorUserId: actor.userId,
      action: 'attackmap.what_if',
      resourceType: 'infrastructure_model',
      resourceId: target.resolvedRelationshipId ?? target.targetId,
      metadata: {
        engine: 'attackmap',
        simulationAction: target.action,
        targetId: target.targetId,
        beforePaths: beforePaths.length,
        afterPaths: afterPaths.length,
        eliminatedPaths: eliminated.length,
        addedPaths: added,
        beforeTopScore: beforePaths[0]?.assessment.score ?? null,
        afterTopScore: afterPaths[0]?.assessment.score ?? null,
      },
      ip: actor.ip ?? null,
    });
  }
  return response;
}

export interface AttackmapMultiSimulationResponse {
  simulation: true;
  generatedAt: string;
  actions: Array<{ action: SimulationAction; targetId: string; label: string; description: string }>;
  before: { paths: AttackmapPathView[]; summary: PathAnalysisSummary };
  after: { paths: AttackmapPathView[]; summary: PathAnalysisSummary };
  eliminated: AttackmapPathView[];
  remaining: AttackmapPathView[];
  addedCount: number;
  scoreChanges: Array<{ pathId: string; title: string; beforeScore: number; afterScore: number; delta: number }>;
  unresolvedFindings: SimulationFindingView[];
  assumptions: string[];
  note: string;
}

/**
 * Combine several supported defensive actions into one read-only ATTACKMAP
 * simulation. All overrides are applied to the same copy of the stored model.
 */
export function simulateAttackmapRemediationActions(
  db: Db,
  organizationId: string,
  actions: Array<{ action: SimulationAction; targetId: string }>,
): AttackmapMultiSimulationResponse {
  if (actions.length === 0) throw badRequest('Select at least one action to simulate.');
  if (actions.length > 20) throw badRequest('Too many actions for a single simulation.');
  const targets = actions.map((entry) => resolveSimulationAction(db, organizationId, entry.action, entry.targetId));
  const overrides: PathSimulationOverrides = {
    removedRelationships: targets.flatMap((t) => t.overrides.removedRelationships ?? []),
    removedFindings: targets.flatMap((t) => t.overrides.removedFindings ?? []),
    removedExposureEntityIds: targets.flatMap((t) => t.overrides.removedExposureEntityIds ?? []),
    isolatedEntityIds: targets.flatMap((t) => t.overrides.isolatedEntityIds ?? []),
  };
  const input = loadAttackmapAnalyzerInput(db, organizationId);
  const beforeAnalysis = analyzeAttackPaths(input);
  const afterAnalysis = analyzeAttackPaths(input, overrides);
  const beforePaths = annotate(beforeAnalysis.paths, input.findings);
  const afterPaths = annotate(afterAnalysis.paths, input.findings);
  const afterIds = new Set(afterPaths.map((p) => p.pathId));
  const beforeIds = new Set(beforePaths.map((p) => p.pathId));
  const eliminated = beforePaths.filter((p) => !afterIds.has(p.pathId));
  const scoreChanges: AttackmapMultiSimulationResponse['scoreChanges'] = [];
  const beforeById = new Map(beforePaths.map((p) => [p.pathId, p]));
  for (const path of afterPaths) {
    const before = beforeById.get(path.pathId);
    if (before && before.assessment.score !== path.assessment.score) {
      scoreChanges.push({ pathId: path.pathId, title: path.title, beforeScore: before.assessment.score, afterScore: path.assessment.score, delta: Math.round((path.assessment.score - before.assessment.score) * 100) / 100 });
    }
  }
  for (const path of eliminated) {
    scoreChanges.push({ pathId: path.pathId, title: path.title, beforeScore: path.assessment.score, afterScore: 0, delta: -path.assessment.score });
  }
  const fixed = new Set(overrides.removedFindings ?? []);
  const findingsById = new Map(input.findings.map((f) => [f.id, f]));
  const beforeFindingIds = new Set<string>();
  for (const path of beforePaths) for (const finding of path.supportingFindings) beforeFindingIds.add(finding.findingId);
  const unresolvedFindings: SimulationFindingView[] = [];
  for (const id of [...beforeFindingIds].sort()) {
    if (fixed.has(id)) continue;
    const finding = findingsById.get(id);
    if (!finding || ['resolved', 'accepted_risk', 'false_positive'].includes(finding.status)) continue;
    unresolvedFindings.push({
      findingId: finding.id, title: finding.title, engine: finding.source.engine, severity: finding.severity, status: finding.status,
      reason: eliminated.length > 0 ? 'The finding is still open after the simulation; the simulated change removed a modeled path, not the underlying finding.' : 'The finding is still open after the simulation.',
    });
  }
  const addedCount = afterPaths.filter((p) => !beforeIds.has(p.pathId)).length;
  return {
    simulation: true,
    generatedAt: nowIso(),
    actions: targets.map((t) => ({ action: t.action, targetId: t.targetId, label: t.label, description: t.description })),
    before: { paths: beforePaths, summary: beforeAnalysis.summary },
    after: { paths: afterPaths, summary: afterAnalysis.summary },
    eliminated,
    remaining: afterPaths,
    addedCount,
    scoreChanges,
    unresolvedFindings,
    assumptions: SIMULATION_ASSUMPTIONS,
    note: `Simulation only: ${targets.length} action(s), before ${beforePaths.length} path(s), after ${afterPaths.length} path(s), ${eliminated.length} eliminated, ${addedCount} added. No stored data was changed.`,
  };
}

export type { AnalyzerFindingScore };
