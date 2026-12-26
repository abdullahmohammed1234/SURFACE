import type { Severity } from '@surface/shared';

/**
 * CVSS v3.0 / v3.1 base score calculator. Pure and deterministic.
 * Formula from the FIRST CVSS v3.1 specification (Appendix A).
 */

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };

export interface CvssResult {
  baseScore: number;
  vector: string;
  /** Version string from the vector prefix, for example "3.1". */
  version: string;
}

function roundUp(value: number): number {
  const int = Math.round(value * 100000);
  return int % 10000 === 0 ? int / 100000 : (Math.floor(int / 10000) + 1) / 10;
}

function parseVector(vector: string): Record<string, string> | null {
  const parts = vector.trim().split('/');
  if (parts.length < 2) return null;
  const prefix = parts[0] ?? '';
  if (prefix !== 'CVSS:3.1' && prefix !== 'CVSS:3.0') return null;
  const metrics: Record<string, string> = { prefix };
  for (const part of parts.slice(1)) {
    const [key, value] = part.split(':');
    if (!key || !value) return null;
    metrics[key] = value;
  }
  return metrics;
}

export function parseCvssV3Vector(vector: string): CvssResult | null {
  const m = parseVector(vector);
  if (!m) return null;
  if (m['prefix'] === undefined) return null;
  const av = AV[m.AV ?? ''];
  const ac = AC[m.AC ?? ''];
  const ui = UI[m.UI ?? ''];
  const c = CIA[m.C ?? ''];
  const i = CIA[m.I ?? ''];
  const a = CIA[m.A ?? ''];
  const scope = m.S;
  if (av === undefined || ac === undefined || ui === undefined || c === undefined || i === undefined || a === undefined) return null;
  if (scope !== 'U' && scope !== 'C') return null;
  const prTable = scope === 'C' ? PR_CHANGED : PR_UNCHANGED;
  const pr = prTable[m.PR ?? ''];
  if (pr === undefined) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;

  let base: number;
  if (impact <= 0) {
    base = 0;
  } else if (scope === 'U') {
    base = roundUp(Math.min(impact + exploitability, 10));
  } else {
    base = roundUp(Math.min(1.08 * (impact + exploitability), 10));
  }
  return {
    baseScore: Math.round(base * 10) / 10,
    vector: vector.trim(),
    version: (m['prefix'] ?? 'CVSS:3.1').replace('CVSS:', ''),
  };
}

/** Map a CVSS base score to a SURFACE severity. */
export function severityFromCvss(score: number): Severity {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

/** Parse qualitative severity labels (OSV database_specific.severity and similar). */
export function severityFromLabel(label: unknown): Severity | null {
  if (typeof label !== 'string') return null;
  switch (label.trim().toUpperCase()) {
    case 'CRITICAL':
      return 'critical';
    case 'HIGH':
    case 'IMPORTANT':
      return 'high';
    case 'MODERATE':
    case 'MEDIUM':
      return 'medium';
    case 'LOW':
    case 'MINOR':
      return 'low';
    case 'NONE':
    case 'INFO':
      return 'info';
    default:
      return null;
  }
}
