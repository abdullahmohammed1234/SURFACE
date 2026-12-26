import type { Severity, VerificationStatus } from './enums.js';
import type { EvidenceId, IsoDateTime, OrganizationId, RiskAssessmentId } from './ids.js';

/**
 * One additive term in a risk calculation. Every number in a risk score can
 * be traced to a factor, so the score is reproducible and explainable.
 */
export interface RiskFactor {
  /** Stable code, for example `severity_base` or `asset_criticality`. */
  code: string;
  label: string;
  /** Input value used by the factor (for display and reproduction). */
  input: number | string | boolean | null;
  /** Multiplier or additive term applied by this factor. */
  value: number;
  kind: 'multiplicative' | 'additive' | 'cap' | 'adjustment';
  /** Human-readable sentence that explains the effect on the score. */
  explanation: string;
  evidenceIds: EvidenceId[];
}

export interface RiskAssessmentSubject {
  type: 'finding' | 'exposure_chain' | 'asset';
  id: string;
}

/**
 * Deterministic, explainable risk assessment. `score` is a number from 0 to
 * 100. `severity` is the band the score falls into. Confidence is reported
 * separately and never changes the band.
 */
export interface RiskAssessment {
  id: RiskAssessmentId;
  organizationId: OrganizationId;
  subject: RiskAssessmentSubject;
  score: number;
  severity: Severity;
  /** Confidence in the assessment, from 0 to 1. Separate from score and severity. */
  confidence: number;
  factors: RiskFactor[];
  explanation: string;
  verification: VerificationStatus;
  /** Hash of the inputs, factor values and algorithm version. */
  inputHash: string;
  algorithmVersion: string;
  calculatedAt: IsoDateTime;
}

export const RISK_BANDS: ReadonlyArray<{ severity: Severity; min: number }> = [
  { severity: 'critical', min: 85 },
  { severity: 'high', min: 65 },
  { severity: 'medium', min: 40 },
  { severity: 'low', min: 20 },
  { severity: 'info', min: 0 },
];

export function severityFromScore(score: number): Severity {
  for (const band of RISK_BANDS) {
    if (score >= band.min) return band.severity;
  }
  return 'info';
}
