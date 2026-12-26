import type { Severity, VerificationStatus } from '../domain/enums.js';
import type { RiskAssessment, RiskFactor } from '../domain/risk.js';
import { severityFromScore } from '../domain/risk.js';
import type { ExposureChain } from '../domain/graph.js';
import type { Finding } from '../domain/finding.js';
import type { EntityRiskContext } from '../core/contracts.js';
import { stableHash, round } from '../util/hash.js';

/**
 * Baseline Exposure Prioritization algorithm, version `surface-risk-0.1`.
 *
 * Deterministic: the same inputs always produce the same score and factors.
 * Explainable: every score carries the list of factors that produced it.
 *
 * score = clamp(round((base + verificationAdj + chainAdj) * criticalityMult * exposureMult), 0, 100)
 *
 * - base: severity base points (critical 70, high 52, medium 34, low 18, info 6)
 * - verificationAdj: verified +6, unverified -6, inferred -14, hypothetical -22
 * - chainAdj: +8 when the entity is part of an exposure chain (capped later by correlation)
 * - criticalityMult: critical 1.25, high 1.1, medium 1.0, low 0.9
 * - exposureMult: internet exposed 1.15, privileged 1.1 (not stacked with itself)
 *
 * Confidence is reported separately and never changes the score or band.
 * Verified findings get higher scores through verificationAdj, not through confidence.
 */
export const RISK_ALGORITHM_VERSION = 'surface-risk-0.2';

export const SEVERITY_BASE_POINTS: Record<Severity, number> = {
  critical: 70,
  high: 52,
  medium: 34,
  low: 18,
  info: 6,
};

export const VERIFICATION_ADJUSTMENT: Record<VerificationStatus, number> = {
  verified: 6,
  inferred: -14,
  unverified: -6,
  hypothetical: -22,
};

export const CRITICALITY_MULTIPLIER: Record<NonNullable<EntityRiskContext['assetCriticality']>, number> = {
  critical: 1.25,
  high: 1.1,
  medium: 1.0,
  low: 0.9,
};

export const CHAIN_BONUS = 8;
export const INTERNET_EXPOSED_MULTIPLIER = 1.15;
export const PRIVILEGED_MULTIPLIER = 1.1;

export interface FindingScoreInput {
  finding: Pick<Finding, 'id' | 'severity' | 'confidence' | 'verification' | 'affectedEntities' | 'evidenceIds' | 'correlationKey'>;
  entityContext: Record<string, EntityRiskContext>;
}

export interface FindingScoreResult {
  score: number;
  severity: Severity;
  confidence: number;
  factors: RiskFactor[];
  explanation: string;
  inputHash: string;
  algorithmVersion: string;
}

/** Pick the most critical context across all affected entities of a finding. */
export function dominantEntityContext(
  entityIds: string[],
  entityContext: Record<string, EntityRiskContext>,
): EntityRiskContext {
  const order = { critical: 4, high: 3, medium: 2, low: 1 } as const;
  let best: EntityRiskContext = {};
  let bestRank = 0;
  for (const id of entityIds) {
    const ctx = entityContext[id];
    if (!ctx) continue;
    const rank = ctx.assetCriticality ? order[ctx.assetCriticality] : 0;
    if (rank > bestRank) {
      bestRank = rank;
      best = { ...best, assetCriticality: ctx.assetCriticality };
    }
    if (ctx.internetExposed) best = { ...best, internetExposed: true };
    if (ctx.privileged) best = { ...best, privileged: true };
    if (ctx.inExposureChain) best = { ...best, inExposureChain: true };
  }
  return best;
}

/**
 * Score one finding. Findings are scored as independent units; callers must
 * collapse correlated findings before ranking (see `selectRepresentatives`).
 */
export function scoreFinding(input: FindingScoreInput, algorithmVersion = RISK_ALGORITHM_VERSION): FindingScoreResult {
  const { finding } = input;
  const evidenceIds = [...finding.evidenceIds].sort();
  const factors: RiskFactor[] = [];

  const base = SEVERITY_BASE_POINTS[finding.severity];
  factors.push({
    code: 'severity_base',
    label: 'Severity base',
    input: finding.severity,
    value: base,
    kind: 'additive',
    explanation: `A ${finding.severity} finding starts at ${base} base points.`,
    evidenceIds,
  });

  const verificationAdj = VERIFICATION_ADJUSTMENT[finding.verification];
  factors.push({
    code: 'verification_adjustment',
    label: 'Verification status',
    input: finding.verification,
    value: verificationAdj,
    kind: 'adjustment',
    explanation:
      verificationAdj >= 0
        ? `Verification status "${finding.verification}" adds ${verificationAdj} points.`
        : `Verification status "${finding.verification}" reduces the score by ${Math.abs(verificationAdj)} points because the claim is not proven.`,
    evidenceIds,
  });

  const ctx = dominantEntityContext(
    finding.affectedEntities.map((e) => e.id),
    input.entityContext,
  );

  const chainBonus = ctx.inExposureChain ? CHAIN_BONUS : 0;
  if (chainBonus > 0) {
    factors.push({
      code: 'exposure_chain_membership',
      label: 'Part of an exposure chain',
      input: true,
      value: chainBonus,
      kind: 'additive',
      explanation: `The affected entity is part of an exposure chain, which adds ${chainBonus} points.`,
      evidenceIds,
    });
  }

  let subtotal = base + verificationAdj + chainBonus;
  const preClampSubtotal = subtotal;

  const criticality = ctx.assetCriticality ?? null;
  const criticalityMult = criticality ? CRITICALITY_MULTIPLIER[criticality] : 1.0;
  factors.push({
    code: 'asset_criticality',
    label: 'Asset criticality',
    input: criticality,
    value: criticalityMult,
    kind: 'multiplicative',
    explanation: criticality
      ? `Asset criticality "${criticality}" applies a x${criticalityMult} multiplier.`
      : 'No asset criticality context is known, so no multiplier applies (x1).',
    evidenceIds,
  });

  let exposureMult = 1.0;
  if (ctx.internetExposed) exposureMult *= INTERNET_EXPOSED_MULTIPLIER;
  if (ctx.privileged) exposureMult *= PRIVILEGED_MULTIPLIER;
  factors.push({
    code: 'exposure_context',
    label: 'Exposure context',
    input: [ctx.internetExposed ? 'internet_exposed' : null, ctx.privileged ? 'privileged' : null]
      .filter(Boolean)
      .join('+') || null,
    value: round(exposureMult, 4),
    kind: 'multiplicative',
    explanation:
      exposureMult === 1
        ? 'No internet exposure or privilege context is known, so no multiplier applies (x1).'
        : `Exposure context applies a x${round(exposureMult, 4)} multiplier (internet exposed x${INTERNET_EXPOSED_MULTIPLIER}, privileged x${PRIVILEGED_MULTIPLIER}).`,
    evidenceIds,
  });

  subtotal = subtotal * criticalityMult * exposureMult;
  const capped = Math.min(100, Math.max(0, subtotal));
  if (capped !== subtotal) {
    factors.push({
      code: 'score_cap',
      label: 'Score bounds',
      input: round(subtotal, 2),
      value: round(capped, 2),
      kind: 'cap',
      explanation: `The raw score ${round(preClampSubtotal, 2)} x ${round(criticalityMult, 2)} x ${round(exposureMult, 2)} = ${round(subtotal, 2)} is limited to the range 0 to 100.`,
      evidenceIds,
    });
  }

  const score = round(capped, 0);
  const severity = severityFromScore(score);

  factors.push({
    code: 'confidence',
    label: 'Confidence (reported separately)',
    input: finding.confidence,
    value: round(finding.confidence, 3),
    kind: 'adjustment',
    explanation: `Confidence is ${round(finding.confidence, 3)}. It is reported separately and does not change the score.`,
    evidenceIds,
  });

  const explanation = `Score ${score} (${severity}): ${finding.severity} base ${base}, verification ${formatSigned(verificationAdj)}, chain bonus ${chainBonus}, x${criticalityMult} criticality, x${round(exposureMult, 4)} exposure context. Confidence ${round(finding.confidence, 3)} is reported separately.`;

  const inputHash = stableHash({
    algorithmVersion,
    findingId: finding.id,
    severity: finding.severity,
    confidence: round(finding.confidence, 3),
    verification: finding.verification,
    entityIds: finding.affectedEntities.map((e) => e.id).sort(),
    evidenceIds,
    context: ctx,
  });

  return { score, severity, confidence: round(finding.confidence, 3), factors, explanation, inputHash, algorithmVersion };
}

export const ASSET_BREADTH_BONUS_PER_GROUP = 3;
export const ASSET_BREADTH_BONUS_CAP = 12;
export const ASSET_CHAIN_BONUS = 5;

export interface AssetFindingScore {
  findingId: string;
  score: number;
  confidence: number;
  correlationKey: string | null;
}

export interface AssetScoreInput {
  assetId: string;
  assetCriticality: NonNullable<EntityRiskContext['assetCriticality']> | null;
  /** Finding scores that affect this asset. Correlated findings are collapsed here. */
  findings: AssetFindingScore[];
  inExposureChain: boolean;
}

/**
 * Score an asset from the findings that affect it (algorithm v0.2).
 *
 * score = clamp(round(topFindingScore + breadthBonus + chainBonus, 0), 0, 100)
 *
 * - topFindingScore: highest finding score after collapsing correlated findings to their best score.
 * - breadthBonus: 3 points per extra distinct weakness (correlation key group), capped at 12.
 * - chainBonus: +5 when the asset is part of an exposure chain.
 *
 * Asset criticality is not applied here again: finding scores already include the
 * criticality multiplier. It is reported as context in the factor list.
 * Confidence equals the confidence of the top finding and is reported separately.
 */
export function scoreAsset(input: AssetScoreInput, algorithmVersion = RISK_ALGORITHM_VERSION): FindingScoreResult {
  const factors: RiskFactor[] = [];

  if (input.findings.length === 0) {
    factors.push({
      code: 'asset_no_findings',
      label: 'No findings',
      input: 0,
      value: 0,
      kind: 'additive',
      explanation: 'No open findings affect this asset, so its risk score is 0.',
      evidenceIds: [],
    });
    return {
      score: 0,
      severity: severityFromScore(0),
      confidence: 0,
      factors,
      explanation: 'Score 0 (info): no open findings affect this asset.',
      inputHash: stableHash({ algorithmVersion, assetId: input.assetId, findings: [] }),
      algorithmVersion,
    };
  }

  // Collapse correlated findings: one group contributes only its best score.
  const groupBest = new Map<string, AssetFindingScore>();
  for (const f of input.findings) {
    const key = f.correlationKey ?? `solo:${f.findingId}`;
    const current = groupBest.get(key);
    if (!current || f.score > current.score || (f.score === current.score && f.findingId < current.findingId)) {
      groupBest.set(key, f);
    }
  }
  const representatives = [...groupBest.values()].sort((a, b) => b.score - a.score || a.findingId.localeCompare(b.findingId));
  const top = representatives[0] as AssetFindingScore;
  const topEvidence = [top.findingId];

  factors.push({
    code: 'top_finding',
    label: 'Highest finding score',
    input: top.score,
    value: top.score,
    kind: 'additive',
    explanation: `Finding ${top.findingId} has the highest score (${top.score}) of the ${representatives.length} distinct weakness group(s) on this asset.`,
    evidenceIds: topEvidence,
  });

  const collapsedCount = input.findings.length - representatives.length;
  if (collapsedCount > 0) {
    factors.push({
      code: 'correlation_collapse',
      label: 'Correlated findings counted once',
      input: input.findings.length,
      value: representatives.length,
      kind: 'adjustment',
      explanation: `${collapsedCount} correlated finding(s) were collapsed into ${representatives.length} representative(s) so the same weakness is not counted twice.`,
      evidenceIds: [],
    });
  }

  const extraGroups = representatives.length - 1;
  const breadthBonus = Math.min(extraGroups * ASSET_BREADTH_BONUS_PER_GROUP, ASSET_BREADTH_BONUS_CAP);
  if (extraGroups > 0) {
    factors.push({
      code: 'asset_breadth',
      label: 'Distinct weaknesses on this asset',
      input: extraGroups,
      value: breadthBonus,
      kind: 'additive',
      explanation: `${extraGroups} extra weakness group(s) add ${ASSET_BREADTH_BONUS_PER_GROUP} points each (capped at ${ASSET_BREADTH_BONUS_CAP}).`,
      evidenceIds: [],
    });
  }

  const chainBonus = input.inExposureChain ? ASSET_CHAIN_BONUS : 0;
  if (chainBonus > 0) {
    factors.push({
      code: 'asset_in_exposure_chain',
      label: 'Part of an exposure chain',
      input: true,
      value: chainBonus,
      kind: 'additive',
      explanation: `The asset is part of an exposure chain, which adds ${chainBonus} points.`,
      evidenceIds: [],
    });
  }

  factors.push({
    code: 'asset_criticality_context',
    label: 'Asset criticality (context)',
    input: input.assetCriticality,
    value: input.assetCriticality ? CRITICALITY_MULTIPLIER[input.assetCriticality] : 1,
    kind: 'adjustment',
    explanation: input.assetCriticality
      ? `Asset criticality is "${input.assetCriticality}". Its multiplier is already applied inside each finding score, so it is not applied twice here.`
      : 'No asset criticality is set. Finding scores use no criticality multiplier.',
    evidenceIds: [],
  });

  const raw = top.score + breadthBonus + chainBonus;
  const capped = Math.min(100, Math.max(0, raw));
  if (capped !== raw) {
    factors.push({
      code: 'score_cap',
      label: 'Score bounds',
      input: raw,
      value: capped,
      kind: 'cap',
      explanation: `The raw score ${raw} is limited to the range 0 to 100.`,
      evidenceIds: [],
    });
  }

  const score = round(capped, 0);
  const severity = severityFromScore(score);
  const confidence = round(top.confidence, 3);

  factors.push({
    code: 'confidence',
    label: 'Confidence (reported separately)',
    input: confidence,
    value: confidence,
    kind: 'adjustment',
    explanation: `Confidence is taken from the highest-scoring finding (${confidence}) and does not change the score.`,
    evidenceIds: [],
  });

  const explanation = `Score ${score} (${severity}): top finding ${top.findingId} at ${top.score}, breadth bonus ${breadthBonus} across ${representatives.length} distinct weakness group(s), chain bonus ${chainBonus}. Confidence ${confidence} is reported separately.`;

  const inputHash = stableHash({
    algorithmVersion,
    assetId: input.assetId,
    inExposureChain: input.inExposureChain,
    findings: input.findings
      .map((f) => ({ id: f.findingId, score: f.score, confidence: round(f.confidence, 3), correlationKey: f.correlationKey }))
      .sort((a, b) => a.id.localeCompare(b.id)),
  });

  return { score, severity, confidence, factors, explanation, inputHash, algorithmVersion };
}

export interface ChainScoreInput {
  chain: Pick<ExposureChain, 'id' | 'nodes' | 'findingIds' | 'verification' | 'confidence' | 'evidenceIds'>;
  /** Member findings after correlation collapse. Correlated duplicates must not be passed twice. */
  findings: Array<Pick<Finding, 'id' | 'severity' | 'verification'>>;
  entityContext: Record<string, EntityRiskContext>;
}

/**
 * Score an exposure chain from its strongest member finding plus path width.
 *
 * score = clamp(max(memberBase) + CHAIN_PATH_BONUS * min(extra steps, 3) + verificationAdj, 0, 100)
 *
 * Correlated findings are collapsed by the caller, so a chain is never scored
 * higher just because several engines reported the same weakness.
 */
export const CHAIN_PATH_BONUS_PER_STEP = 4;

export function scoreChain(input: ChainScoreInput, algorithmVersion = RISK_ALGORITHM_VERSION): FindingScoreResult {
  const { chain, findings } = input;
  const evidenceIds = [...chain.evidenceIds].sort();
  const factors: RiskFactor[] = [];

  const strongest = findings.reduce<Pick<Finding, 'id' | 'severity' | 'verification'> | null>((best, f) => {
    if (!best) return f;
    return SEVERITY_BASE_POINTS[f.severity] > SEVERITY_BASE_POINTS[best.severity] ? f : best;
  }, null);

  const base = strongest ? SEVERITY_BASE_POINTS[strongest.severity] : 0;
  factors.push({
    code: 'chain_peak_severity',
    label: 'Peak member severity',
    input: strongest?.severity ?? null,
    value: base,
    kind: 'additive',
    explanation: strongest
      ? `The strongest correlated member finding (${strongest.id}) is ${strongest.severity}, worth ${base} base points.`
      : 'The chain has no member findings, so it has no severity base.',
    evidenceIds,
  });

  factors.push({
    code: 'correlation_collapse',
    label: 'Correlated findings counted once',
    input: findings.length,
    value: 1,
    kind: 'adjustment',
    explanation: `${findings.length} correlated member finding(s) counted once at the peak severity.`,
    evidenceIds,
  });

  const steps = Math.max(0, chain.nodes.length - 1);
  const pathBonus = Math.min(steps, 3) * CHAIN_PATH_BONUS_PER_STEP;
  factors.push({
    code: 'chain_path_length',
    label: 'Chain path length',
    input: steps,
    value: pathBonus,
    kind: 'additive',
    explanation: `The chain has ${steps} step(s). The first 3 steps add ${CHAIN_PATH_BONUS_PER_STEP} points each (capped at 3 steps).`,
    evidenceIds,
  });

  const verificationAdj = VERIFICATION_ADJUSTMENT[chain.verification];
  factors.push({
    code: 'verification_adjustment',
    label: 'Chain verification status',
    input: chain.verification,
    value: verificationAdj,
    kind: 'adjustment',
    explanation:
      verificationAdj >= 0
        ? `A chain with verification status "${chain.verification}" adds ${verificationAdj} points.`
        : `A chain with verification status "${chain.verification}" loses ${Math.abs(verificationAdj)} points because at least one step is not proven.`,
    evidenceIds,
  });

  const raw = base + pathBonus + verificationAdj;
  const capped = Math.min(100, Math.max(0, raw));
  if (capped !== raw) {
    factors.push({
      code: 'score_cap',
      label: 'Score bounds',
      input: raw,
      value: capped,
      kind: 'cap',
      explanation: `The raw score ${raw} is limited to the range 0 to 100.`,
      evidenceIds,
    });
  }

  const score = round(capped, 0);
  const severity = severityFromScore(score);
  const confidence = round(chain.confidence, 3);

  factors.push({
    code: 'confidence',
    label: 'Confidence (reported separately)',
    input: confidence,
    value: confidence,
    kind: 'adjustment',
    explanation: `Chain confidence is ${confidence}. It is reported separately and does not change the score.`,
    evidenceIds,
  });

  const explanation = `Score ${score} (${severity}): peak member base ${base}, path bonus ${pathBonus} for ${steps} step(s), verification ${formatSigned(verificationAdj)}. Correlated findings counted once. Confidence ${confidence} is reported separately.`;

  const inputHash = stableHash({
    algorithmVersion,
    chainId: chain.id,
    nodes: chain.nodes.map((n) => `${n.kind}:${n.id}`),
    findings: findings.map((f) => `${f.id}:${f.severity}`).sort(),
    verification: chain.verification,
    confidence,
  });

  return { score, severity, confidence, factors, explanation, inputHash, algorithmVersion };
}

/** Turn a finding score into a persisted RiskAssessment shape (id and org are added by storage). */
export function assessmentFromScore(
  result: FindingScoreResult,
  subject: RiskAssessment['subject'],
  verification: VerificationStatus,
  organizationId: string,
  id: string,
  now: string,
): RiskAssessment {
  return {
    id,
    organizationId,
    subject,
    score: result.score,
    severity: result.severity,
    confidence: result.confidence,
    factors: result.factors,
    explanation: result.explanation,
    verification,
    inputHash: result.inputHash,
    algorithmVersion: result.algorithmVersion,
    calculatedAt: now,
  };
}

function formatSigned(n: number): string {
  return n >= 0 ? `+${n}` : `${n}`;
}
