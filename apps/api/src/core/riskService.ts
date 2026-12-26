import { scoreAsset } from '@surface/shared';
import type {
  AssetFindingScore,
  BaselinePrioritizationEngine as EngineType,
  EntityRiskContext,
  ExposureChain,
  Finding,
  PrioritizationInput,
  PrioritizedItem,
  RiskAssessment,
  RiskFactor,
  RiskAssessmentSubject,
  VerificationStatus,
} from '@surface/shared';
import { BaselinePrioritizationEngine, RISK_ALGORITHM_VERSION } from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso, transaction } from '../db/database.js';
import { badRequest } from '../lib/errors.js';
import { listAssets } from '../modules/assets.js';
import type { Asset } from '@surface/shared';
import { listChains, listFindings, listRelationships } from './repository.js';
import { getLatestAssessment, insertRiskAssessment, listLatestAssessments } from './riskRepository.js';
import type { StoredAssessment } from './riskRepository.js';
import { weakestVerification } from './intelligenceCore.js';

/** Findings in these workflow states do not contribute to open risk priority. */
export const EXCLUDED_FROM_PRIORITY: ReadonlySet<string> = new Set(['resolved', 'false_positive', 'accepted_risk']);

export function isActiveFinding(finding: Pick<Finding, 'status'>): boolean {
  return !EXCLUDED_FROM_PRIORITY.has(finding.status);
}

export function buildEntityContext(db: Db, organizationId: string, chains: ExposureChain[]): Record<string, EntityRiskContext> {
  const context: Record<string, EntityRiskContext> = {};
  for (const chain of chains) {
    for (const node of chain.nodes) {
      context[node.id] = { ...(context[node.id] ?? {}), inExposureChain: true };
    }
  }
  for (const asset of listAssets(db, organizationId, 5000)) {
    // Persisted asset context feeds the exposure-context multipliers. Defaults
    // are false, so assets without recorded context score exactly as in v0.2.
    context[asset.id] = {
      ...(context[asset.id] ?? {}),
      assetCriticality: asset.criticality,
      inExposureChain: context[asset.id]?.inExposureChain ?? false,
      internetExposed: asset.context.internetExposed,
      privileged: asset.context.privileged,
    };
  }
  return context;
}

export interface RiskInputs {
  findings: Finding[];
  activeFindings: Finding[];
  chains: ExposureChain[];
  activeChains: ExposureChain[];
  entityContext: Record<string, EntityRiskContext>;
  assets: Asset[];
}

export function loadRiskInputs(db: Db, organizationId: string): RiskInputs {
  const findings = listFindings(db, organizationId);
  const activeFindings = findings.filter(isActiveFinding);
  const activeFindingIds = new Set(activeFindings.map((f) => f.id));
  const chains = listChains(db, organizationId);
  // A chain is open only while at least one member finding is open. Chain
  // status is derived from triage state; recomputeOrganizationRisk stores it.
  const activeChains = chains.filter((c) => c.findingIds.some((id) => activeFindingIds.has(id)));
  const entityContext = buildEntityContext(db, organizationId, activeChains);
  const assets = listAssets(db, organizationId, 5000);
  return { findings, activeFindings, chains, activeChains, entityContext, assets };
}

export interface RecomputeSummary {
  calculatedAt: string;
  algorithmVersion: string;
  findingAssessments: number;
  chainAssessments: number;
  assetAssessments: number;
}

/**
 * Recalculate and persist risk assessments for findings, exposure chains and
 * assets of one organization. Deterministic for the same stored data.
 */
export function recomputeOrganizationRisk(
  db: Db,
  organizationId: string,
  engine: EngineType = new BaselinePrioritizationEngine(),
): RecomputeSummary {
  const inputs = loadRiskInputs(db, organizationId);
  const calculatedAt = nowIso();
  const result = engine.prioritize({
    organizationId,
    findings: inputs.activeFindings,
    chains: inputs.activeChains,
    relationships: listRelationships(db, organizationId),
    entityContext: inputs.entityContext,
  });

  const findingById = new Map(inputs.activeFindings.map((f) => [f.id, f]));
  const chainById = new Map(inputs.activeChains.map((c) => [c.id, c]));
  let findingAssessments = 0;
  let chainAssessments = 0;
  let assetAssessments = 0;

  transaction(db, () => {
    // Finding scores for active findings; inactive findings keep no score.
    const activeIds = new Set(inputs.activeFindings.map((f) => f.id));
    db.prepare('UPDATE findings SET risk_score = NULL WHERE organization_id = ?').run(organizationId);

    // Persist derived chain status: open while a member finding is open, resolved otherwise.
    const activeChainIds = new Set(inputs.activeChains.map((c) => c.id));
    for (const chain of inputs.chains) {
      const nextStatus = activeChainIds.has(chain.id) ? 'open' : 'resolved';
      if (chain.status !== nextStatus) {
        db.prepare('UPDATE exposure_chains SET status = ?, updated_at = ? WHERE organization_id = ? AND id = ?').run(nextStatus, calculatedAt, organizationId, chain.id);
      }
    }

    const scoreByFinding = new Map<string, { score: number; confidence: number; correlationKey: string | null }>();
    for (const item of result.items) {
      const subject: RiskAssessmentSubject = { type: item.subjectType, id: item.subjectId };
      let verification: VerificationStatus;
      let sourceFindingIds: string[];
      if (item.subjectType === 'finding') {
        const finding = findingById.get(item.subjectId);
        if (!finding) continue;
        verification = finding.verification;
        sourceFindingIds = [finding.id];
      } else {
        const chain = chainById.get(item.subjectId);
        if (!chain) continue;
        verification = chain.verification;
        sourceFindingIds = chain.findingIds.filter((id) => activeIds.has(id));
      }
      const previous = getLatestAssessment(db, organizationId, subject.type, subject.id);
      insertRiskAssessment(db, {
        organizationId,
        subject,
        score: item.assessment.score,
        severity: item.assessment.severity,
        confidence: item.assessment.confidence,
        factors: item.assessment.factors,
        explanation: item.assessment.explanation,
        verification,
        inputHash: item.assessment.inputHash,
        algorithmVersion: item.assessment.algorithmVersion,
        sourceFindingIds,
        previousScore: previous?.score ?? null,
        calculatedAt,
      });
      if (item.subjectType === 'finding') {
        findingAssessments += 1;
        db.prepare('UPDATE findings SET risk_score = ? WHERE organization_id = ? AND id = ?').run(item.assessment.score, organizationId, item.subjectId);
        const finding = findingById.get(item.subjectId);
        if (finding) scoreByFinding.set(finding.id, { score: item.assessment.score, confidence: item.assessment.confidence, correlationKey: finding.correlationKey });
      } else {
        chainAssessments += 1;
      }
    }

    // Asset-level assessments from the finding scores that affect each asset.
    for (const asset of inputs.assets) {
      const affected: AssetFindingScore[] = [];
      for (const finding of inputs.activeFindings) {
        if (!finding.affectedEntities.some((e) => e.kind === 'asset' && e.id === asset.id)) continue;
        const score = scoreByFinding.get(finding.id);
        if (!score) continue;
        affected.push({ findingId: finding.id, score: score.score, confidence: score.confidence, correlationKey: score.correlationKey });
      }
      const assetResult = scoreAsset({
        assetId: asset.id,
        assetCriticality: asset.criticality,
        findings: affected,
        inExposureChain: inputs.entityContext[asset.id]?.inExposureChain ?? false,
      });
      const previous = getLatestAssessment(db, organizationId, 'asset', asset.id);
      const affectedFindings = inputs.activeFindings.filter((f) => affected.some((a) => a.findingId === f.id));
      // Asset context is recorded as an explanatory factor. It changes finding
      // scores through buildEntityContext; the asset-level formula itself does
      // not use it in surface-risk-0.2, so the factor carries value 0.
      const ctx = asset.context;
      const hasContext = ctx.internetExposed || ctx.privileged || ctx.businessImpact !== null || ctx.notes !== null;
      const factors = hasContext
        ? [
            ...assetResult.factors,
            {
              code: 'asset_context',
              label: 'Recorded asset context',
              input: [ctx.internetExposed ? 'internet_exposed' : null, ctx.privileged ? 'privileged' : null, ctx.businessImpact ? `impact:${ctx.businessImpact}` : null]
                .filter(Boolean)
                .join('+') || 'notes only',
              value: 0,
              kind: 'adjustment' as const,
              explanation:
                'Recorded context (internet exposure, privilege, business impact) is shown for analysts. In surface-risk-0.2 it multiplies finding scores that are linked to this asset; it does not change the asset formula directly.',
              evidenceIds: [],
            },
          ]
        : assetResult.factors;
      const contextNote = hasContext
        ? ` Context: internet exposed ${ctx.internetExposed ? 'yes' : 'no'}, privileged ${ctx.privileged ? 'yes' : 'no'}${ctx.businessImpact ? `, business impact "${ctx.businessImpact}"` : ''}.`
        : '';
      insertRiskAssessment(db, {
        organizationId,
        subject: { type: 'asset', id: asset.id },
        score: assetResult.score,
        severity: assetResult.severity,
        confidence: assetResult.confidence,
        factors,
        explanation: `${assetResult.explanation}${contextNote}`,
        verification: affectedFindings.length > 0 ? weakestVerification(affectedFindings.map((f) => f.verification)) : 'unverified',
        inputHash: assetResult.inputHash,
        algorithmVersion: assetResult.algorithmVersion,
        sourceFindingIds: affected.map((a) => a.findingId).sort(),
        previousScore: previous?.score ?? null,
        calculatedAt,
      });
      assetAssessments += 1;
    }
  });

  return { calculatedAt, algorithmVersion: result.algorithmVersion, findingAssessments, chainAssessments, assetAssessments };
}

export interface PriorityItemView {
  rank: number;
  subjectType: 'finding' | 'exposure_chain';
  subjectId: string;
  correlatedWith: string | null;
  assessment: StoredAssessment;
  finding?: Finding;
  chain?: Pick<ExposureChain, 'id' | 'title' | 'summary' | 'verification' | 'confidence' | 'findingIds' | 'nodes' | 'edges'> & { nodeCount: number; engines: string[] };
}

export interface PriorityFilters {
  severity?: string;
  verification?: string;
  status?: string;
  engine?: string;
  search?: string;
}

/**
 * Ranked exposure priorities from persisted data. Ranking itself is pure: the
 * stored assessment for each subject is attached, and the same deterministic
 * engine that produced it computes rank order and correlation annotations.
 */
export function getPriorities(
  db: Db,
  organizationId: string,
  filters: PriorityFilters = {},
  engine: EngineType = new BaselinePrioritizationEngine(),
): { algorithmVersion: string; items: PriorityItemView[] } {
  const inputs = loadRiskInputs(db, organizationId);
  const result = engine.prioritize({
    organizationId,
    findings: inputs.activeFindings,
    chains: inputs.activeChains,
    relationships: listRelationships(db, organizationId),
    entityContext: inputs.entityContext,
  });
  const stored = new Map(listLatestAssessments(db, organizationId).map((a) => [`${a.subject.type}:${a.subject.id}`, a]));
  const findingById = new Map(inputs.activeFindings.map((f) => [f.id, f]));
  const chainById = new Map(inputs.activeChains.map((c) => [c.id, c]));

  let items: PriorityItemView[] = [];
  for (const item of result.items) {
    const assessment = stored.get(`${item.subjectType}:${item.subjectId}`);
    if (!assessment) continue;
    if (item.subjectType === 'finding') {
      const finding = findingById.get(item.subjectId);
      if (!finding) continue;
      items.push({ rank: item.rank, subjectType: item.subjectType, subjectId: item.subjectId, correlatedWith: item.correlatedWith, assessment, finding });
    } else {
      const chain = chainById.get(item.subjectId);
      if (!chain) continue;
      items.push({
        rank: item.rank,
        subjectType: item.subjectType,
        subjectId: item.subjectId,
        correlatedWith: item.correlatedWith,
        assessment,
        chain: {
          id: chain.id,
          title: chain.title,
          summary: chain.summary,
          verification: chain.verification,
          confidence: chain.confidence,
          nodeCount: chain.nodes.length,
          findingIds: chain.findingIds,
          nodes: chain.nodes,
          edges: chain.edges,
          engines: [...new Set(chain.findingIds.map((id) => findingById.get(id)?.source.engine).filter((value): value is Finding['source']['engine'] => Boolean(value)))].sort(),
        },
      });
    }
  }

  if (filters.severity) items = items.filter((i) => i.assessment.severity === filters.severity);
  if (filters.verification) items = items.filter((i) => (i.finding?.verification ?? i.chain?.verification) === filters.verification);
  if (filters.status) items = items.filter((i) => i.finding?.status === filters.status);
  if (filters.engine) items = items.filter((i) => (i.finding ? i.finding.source.engine === filters.engine : (i.chain?.engines.includes(filters.engine as string) ?? false)));
  if (filters.search) {
    const q = filters.search.trim().toLowerCase();
    if (q) {
      items = items.filter((item) => {
        const haystack = [
          item.finding?.title,
          item.finding?.description,
          item.chain?.title,
          typeof item.finding?.details?.osvId === 'string' ? item.finding.details.osvId : '',
          ...(item.finding?.affectedEntities ?? []).map((e) => `${e.label ?? ''} ${e.id}`),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        return haystack.includes(q);
      });
    }
  }

  return { algorithmVersion: result.algorithmVersion, items };
}

// --------------------------- What-if analysis ------------------------------

export interface WhatIfRequest {
  findingIds?: string[];
  packageIds?: string[];
}

export interface WhatIfItemView {
  subjectType: 'finding' | 'exposure_chain';
  subjectId: string;
  title: string;
  score: number;
  severity: RiskAssessment['severity'];
  confidence: number;
  rank: number;
  verification: VerificationStatus;
  correlatedWith: string | null;
  factors: RiskFactor[];
}

export interface WhatIfFactorChange {
  code: string;
  label: string;
  beforeValue: number;
  afterValue: number;
  explanation: string;
}

export interface WhatIfResponse {
  algorithmVersion: string;
  simulatedOnly: true;
  targets: { findingIds: string[]; packageIds: string[] };
  before: { items: WhatIfItemView[]; maxScore: number; totalScore: number };
  after: { items: WhatIfItemView[]; maxScore: number; totalScore: number };
  removedFindings: Array<{ findingId: string; title: string; score: number }>;
  resolvedChains: Array<{ chainId: string; title: string }>;
  remainingChains: Array<{ chainId: string; title: string }>;
  changed: Array<{
    subjectType: string;
    subjectId: string;
    title: string;
    beforeScore: number;
    afterScore: number;
    delta: number;
    changedFactors: WhatIfFactorChange[];
  }>;
  assetImpact: Array<{ assetId: string; name: string; beforeScore: number; afterScore: number; delta: number }>;
  remainingExposure: { openFindings: number; remainingChains: number };
  maxScoreDelta: number;
  totalScoreDelta: number;
  notes: string[];
}

/**
 * Read-only what-if analysis. It never writes assessments or changes findings.
 */
export function simulateWhatIf(
  db: Db,
  organizationId: string,
  request: WhatIfRequest,
  engine: EngineType = new BaselinePrioritizationEngine(),
): WhatIfResponse {
  const findingIds = [...new Set(request.findingIds ?? [])];
  const packageIds = [...new Set(request.packageIds ?? [])];
  if (findingIds.length === 0 && packageIds.length === 0) {
    throw badRequest('Select at least one finding or package to simulate remediation.');
  }
  if (findingIds.length > 500 || packageIds.length > 200) throw badRequest('Too many items selected for a single simulation.');

  const inputs = loadRiskInputs(db, organizationId);
  const allFindingIds = new Set(inputs.findings.map((f) => f.id));
  const unknownFinding = findingIds.find((id) => !allFindingIds.has(id));
  if (unknownFinding) throw badRequest(`Finding "${unknownFinding}" does not exist in this organization.`);

  const packagesInOrg = new Set(db.prepare('SELECT purl FROM software_packages WHERE organization_id = ? AND purl IS NOT NULL').all(organizationId).map((r) => String((r as { purl: string }).purl)));
  const unknownPackage = packageIds.find((id) => !packagesInOrg.has(id));
  if (unknownPackage) throw badRequest(`Package "${unknownPackage}" does not exist in this organization.`);
  // Only findings that are currently part of the risk calculation can be remediated.
  const activeIds = new Set(inputs.activeFindings.map((f) => f.id));
  const inactive = findingIds.find((id) => !activeIds.has(id));
  if (inactive) throw badRequest(`Finding "${inactive}" is already resolved or excluded from priority.`);

  const packageSet = new Set(packageIds);
  const findingsForPackages = inputs.activeFindings.filter((f) =>
    f.affectedEntities.some((e) => e.kind === 'software_package' && packageSet.has(e.id)),
  );
  const targetFindingIds = [...new Set([...findingIds, ...findingsForPackages.map((f) => f.id)])];
  if (targetFindingIds.length === 0) {
    throw badRequest('The selected packages have no open findings. Nothing to simulate.');
  }

  const prioritizationInput: PrioritizationInput = {
    organizationId,
    findings: inputs.activeFindings,
    chains: inputs.activeChains,
    relationships: listRelationships(db, organizationId),
    entityContext: inputs.entityContext,
  };

  const sim = engine.simulateRemediation({
    organizationId,
    remediatedFindingIds: targetFindingIds,
    input: prioritizationInput,
  });

  const findingById = new Map(inputs.activeFindings.map((f) => [f.id, f]));
  const chainById = new Map(inputs.activeChains.map((c) => [c.id, c]));

  const toView = (items: PrioritizedItem[]): WhatIfItemView[] =>
    items.map((item) => {
      const finding = item.subjectType === 'finding' ? findingById.get(item.subjectId) : undefined;
      const chain = item.subjectType === 'exposure_chain' ? chainById.get(item.subjectId) : undefined;
      return {
        subjectType: item.subjectType,
        subjectId: item.subjectId,
        title: finding?.title ?? chain?.title ?? item.subjectId,
        score: item.assessment.score,
        severity: item.assessment.severity,
        confidence: item.assessment.confidence,
        rank: item.rank,
        verification: finding?.verification ?? chain?.verification ?? 'unverified',
        correlatedWith: item.correlatedWith,
        factors: item.assessment.factors,
      };
    });

  const beforeItems = toView(sim.before.items);
  const afterItems = toView(sim.after.items);
  const beforeByKey = new Map(beforeItems.map((i) => [`${i.subjectType}:${i.subjectId}`, i]));
  const targets = new Set(targetFindingIds);

  const removedFindings = beforeItems
    .filter((i) => i.subjectType === 'finding' && targets.has(i.subjectId))
    .map((i) => ({ findingId: i.subjectId, title: i.title, score: i.score }));

  const resolvedSet = new Set(sim.resolvedChains);
  const resolvedChains = [...resolvedSet].map((chainId) => ({ chainId, title: chainById.get(chainId)?.title ?? chainId }));
  const remainingChains = sim.remainingChains.map((chainId) => ({ chainId, title: chainById.get(chainId)?.title ?? chainId }));

  const changed: WhatIfResponse['changed'] = [];
  for (const after of afterItems) {
    const before = beforeByKey.get(`${after.subjectType}:${after.subjectId}`);
    if (!before) continue;
    const beforeFactors = new Map(before.factors.map((f) => [f.code, f]));
    const changedFactors: WhatIfFactorChange[] = [];
    for (const factor of after.factors) {
      const prior = beforeFactors.get(factor.code);
      if (!prior || prior.value !== factor.value) {
        changedFactors.push({
          code: factor.code,
          label: factor.label,
          beforeValue: prior?.value ?? 0,
          afterValue: factor.value,
          explanation: factor.explanation,
        });
      }
    }
    const removedFactorCodes = before.factors.filter((f) => !after.factors.some((af) => af.code === f.code));
    for (const factor of removedFactorCodes) {
      changedFactors.push({ code: factor.code, label: factor.label, beforeValue: factor.value, afterValue: 0, explanation: `Factor no longer applies: ${factor.explanation}` });
    }
    if (before.score !== after.score || changedFactors.length > 0 || before.rank !== after.rank) {
      changed.push({
        subjectType: after.subjectType,
        subjectId: after.subjectId,
        title: after.title,
        beforeScore: before.score,
        afterScore: after.score,
        delta: after.score - before.score,
        changedFactors,
      });
    }
  }
  // Asset impact: before and after scores computed from the simulated item sets.
  const assetImpact: WhatIfResponse['assetImpact'] = [];
  const afterChainEntityIds = new Set(sim.remainingChains.flatMap((id) => chainById.get(id)?.nodes.map((n) => n.id) ?? []));
  for (const asset of inputs.assets) {
    const beforeFindings: AssetFindingScore[] = inputs.activeFindings
      .filter((f) => f.affectedEntities.some((e) => e.kind === 'asset' && e.id === asset.id))
      .map((f) => {
        const view = beforeItems.find((i) => i.subjectType === 'finding' && i.subjectId === f.id);
        return { findingId: f.id, score: view?.score ?? 0, confidence: view?.confidence ?? f.confidence, correlationKey: f.correlationKey };
      });
    const afterFindings: AssetFindingScore[] = inputs.activeFindings
      .filter((f) => !targets.has(f.id) && f.affectedEntities.some((e) => e.kind === 'asset' && e.id === asset.id))
      .map((f) => {
        const view = afterItems.find((i) => i.subjectType === 'finding' && i.subjectId === f.id);
        return { findingId: f.id, score: view?.score ?? 0, confidence: view?.confidence ?? f.confidence, correlationKey: f.correlationKey };
      });
    const beforeInChain = inputs.entityContext[asset.id]?.inExposureChain ?? false;
    const before = scoreAsset({ assetId: asset.id, assetCriticality: asset.criticality, findings: beforeFindings, inExposureChain: beforeInChain });
    const after = scoreAsset({ assetId: asset.id, assetCriticality: asset.criticality, findings: afterFindings, inExposureChain: afterChainEntityIds.has(asset.id) });
    if (beforeFindings.length > 0 || afterFindings.length > 0) {
      assetImpact.push({ assetId: asset.id, name: asset.name, beforeScore: before.score, afterScore: after.score, delta: after.score - before.score });
    }
  }

  const sum = (items: WhatIfItemView[]) => items.reduce((acc, i) => acc + i.score, 0);
  const beforeMax = beforeItems.reduce((m, i) => Math.max(m, i.score), 0);
  const afterMax = afterItems.reduce((m, i) => Math.max(m, i.score), 0);

  return {
    algorithmVersion: sim.before.algorithmVersion,
    simulatedOnly: true,
    targets: { findingIds: targetFindingIds, packageIds },
    before: { items: beforeItems, maxScore: beforeMax, totalScore: sum(beforeItems) },
    after: { items: afterItems, maxScore: afterMax, totalScore: sum(afterItems) },
    removedFindings,
    resolvedChains,
    remainingChains,
    changed,
    assetImpact,
    remainingExposure: {
      openFindings: afterItems.filter((i) => i.subjectType === 'finding').length,
      remainingChains: remainingChains.length,
    },
    maxScoreDelta: afterMax - beforeMax,
    totalScoreDelta: sum(afterItems) - sum(beforeItems),
    notes: [
      'Simulation only. Findings, evidence and stored assessments were not changed.',
      'A chain is resolved when the selected remediation fixes all of its member findings.',
      'Asset scores use the exposure chain context that remains after remediation.',
    ],
  };
}

export { RISK_ALGORITHM_VERSION };
export type { StoredAssessment };
