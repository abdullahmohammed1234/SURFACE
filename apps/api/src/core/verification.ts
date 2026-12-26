import type { VerificationStatus } from '@surface/shared';

export const VERIFICATION_RANK: Record<VerificationStatus, number> = {
  hypothetical: 0,
  unverified: 1,
  inferred: 2,
  verified: 3,
};

export function verificationRank(status: VerificationStatus): number {
  return VERIFICATION_RANK[status];
}

/** Lowest verification level wins, so a chain is never more certain than its weakest step. */
export function weakestVerification(statuses: VerificationStatus[]): VerificationStatus {
  if (statuses.length === 0) return 'unverified';
  return statuses.reduce<VerificationStatus>((weakest, s) => (VERIFICATION_RANK[s] < VERIFICATION_RANK[weakest] ? s : weakest), 'verified');
}

/** Multiply independent confidence values and round to 3 decimals. */
export function combinedConfidence(values: number[]): number {
  if (values.length === 0) return 0;
  const product = values.reduce((acc, v) => acc * Math.min(1, Math.max(0, v)), 1);
  return Math.round((product + Number.EPSILON) * 1000) / 1000;
}
