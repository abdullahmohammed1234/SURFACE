import type { RiskAssessment, RiskFactor } from '../domain/risk.js';
import type { Severity } from '../domain/enums.js';
import { round } from '../util/hash.js';

export type RiskStepOperation = 'add' | 'multiply' | 'cap' | 'info';

/** One line of a human-readable risk calculation. */
export interface RiskBreakdownStep {
  code: string;
  label: string;
  operation: RiskStepOperation;
  /** Factor value: additive points, a multiplier, or the bounded value for `cap`. */
  value: number;
  /** Running total after this step, when the step changes the score. */
  runningTotal: number | null;
  explanation: string;
}

export interface RiskBreakdown {
  subjectType: RiskAssessment['subject']['type'];
  steps: RiskBreakdownStep[];
  /** Sum of additive terms before multipliers. */
  subtotal: number | null;
  /** Product of multipliers (null when the subject type does not use them). */
  multiplier: number | null;
  rawScore: number | null;
  score: number;
  band: Severity;
  confidence: number;
  /** Always true: SURFACE risk scores are priorities, not probabilities. */
  isHeuristic: true;
  note: string;
}

const ADDITIVE_CODES: Record<RiskAssessment['subject']['type'], string[]> = {
  finding: ['severity_base', 'verification_adjustment', 'exposure_chain_membership'],
  asset: ['top_finding', 'asset_breadth', 'asset_in_exposure_chain'],
  exposure_chain: ['chain_peak_severity', 'chain_path_length', 'verification_adjustment'],
};

const MULTIPLIER_CODES: Record<RiskAssessment['subject']['type'], string[]> = {
  finding: ['asset_criticality', 'exposure_context'],
  asset: [],
  exposure_chain: [],
};

/** Factor codes that are explanatory only and never change the score. */
const INFO_CODES = new Set(['confidence', 'correlation_collapse', 'asset_criticality_context', 'asset_no_findings', 'asset_context']);

/**
 * Turn a persisted assessment into an explicit calculation breakdown.
 * Uses only the stored factors; the arithmetic is reproducible from them.
 */
export function buildRiskBreakdown(
  assessment: Pick<RiskAssessment, 'subject' | 'score' | 'severity' | 'confidence' | 'factors' | 'algorithmVersion'>,
): RiskBreakdown {
  const subjectType = assessment.subject.type;
  const additiveCodes = ADDITIVE_CODES[subjectType];
  const multiplierCodes = MULTIPLIER_CODES[subjectType];
  const factors = assessment.factors;
  const byCode = new Map(factors.map((f) => [f.code, f]));
  const steps: RiskBreakdownStep[] = [];

  let running = 0;
  let hasAdditive = false;
  for (const code of additiveCodes) {
    const factor = byCode.get(code);
    if (!factor) continue;
    hasAdditive = true;
    running = round(running + factor.value, 2);
    steps.push({
      code: factor.code,
      label: factor.label,
      operation: 'add',
      value: factor.value,
      runningTotal: running,
      explanation: factor.explanation,
    });
  }

  const subtotal: number | null = hasAdditive ? running : null;
  let multiplier: number | null = null;
  if (hasAdditive && multiplierCodes.length > 0) {
    multiplier = 1;
    for (const code of multiplierCodes) {
      const factor = byCode.get(code);
      if (!factor) continue;
      running = round(running * factor.value, 4);
      multiplier = round(multiplier * factor.value, 4);
      steps.push({
        code: factor.code,
        label: factor.label,
        operation: 'multiply',
        value: factor.value,
        runningTotal: running,
        explanation: factor.explanation,
      });
    }
  }

  const cap = byCode.get('score_cap');
  if (cap) {
    steps.push({
      code: cap.code,
      label: cap.label,
      operation: 'cap',
      value: cap.value,
      runningTotal: cap.value,
      explanation: cap.explanation,
    });
  }

  // Explanatory factors (confidence and correlation notes) are listed without changing the total.
  for (const factor of factors) {
    if (hasAdditive && (additiveCodes.includes(factor.code) || multiplierCodes.includes(factor.code) || factor.code === 'score_cap')) continue;
    if (!hasAdditive && factor.code === 'score_cap') continue;
    if (factor.kind === 'multiplicative' || factor.kind === 'cap') continue;
    steps.push({
      code: factor.code,
      label: factor.label,
      operation: 'info',
      value: factor.value,
      runningTotal: null,
      explanation: factor.explanation,
    });
  }

  return {
    subjectType,
    steps,
    subtotal,
    multiplier,
    rawScore: hasAdditive ? running : null,
    score: assessment.score,
    band: assessment.severity,
    confidence: assessment.confidence,
    isHeuristic: true,
    note: `Deterministic priority heuristic (${assessment.algorithmVersion}). It estimates organisational priority for remediation and is not a measured probability of compromise. Confidence ${assessment.confidence} is reported separately.`,
  };
}

export function riskFactorByCode(factors: RiskFactor[], code: string): RiskFactor | undefined {
  return factors.find((f) => f.code === code);
}

export { INFO_CODES as RISK_INFO_FACTOR_CODES };
