import type { Severity } from '@surface/shared';
import type { OsvVulnRecord } from './osv.js';
import { parseCvssV3Vector, severityFromCvss, severityFromLabel } from './cvss.js';

export interface NormalizedVulnerability {
  osvId: string;
  aliases: string[];
  cveIds: string[];
  summary: string;
  details: string;
  severity: Severity;
  severitySource: 'cvss_v3' | 'database_specific' | 'assumed_unknown';
  severityAssumed: boolean;
  cvss: { baseScore: number; vector: string; version: string } | null;
  affectedRanges: Array<{ packageName: string; ecosystem: string; ranges: string[] }>;
  fixedVersion: string | null;
  references: Array<{ type: string; url: string }>;
  publishedAt: string | null;
  modifiedAt: string | null;
  sourceUrl: string;
}

export interface NormalizedMatch {
  vulnerability: NormalizedVulnerability;
  remediation: { summary: string; fixedVersion: string | null };
}

const MAX_DETAILS = 4000;
const MAX_REFERENCES = 25;

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value : null;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((v): v is string => typeof v === 'string');
}

function isValidDate(value: string | null): string | null {
  if (!value) return null;
  const time = Date.parse(value);
  return Number.isNaN(time) ? null : new Date(time).toISOString();
}

/** Compare two semver strings (major.minor.patch with optional prerelease). */
export function compareSemver(a: string, b: string): number {
  const [aMain = '', aPre = ''] = a.split('-', 2);
  const [bMain = '', bPre = ''] = b.split('-', 2);
  const aNums = aMain.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const bNums = bMain.split('.').map((n) => Number.parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const diff = (aNums[i] ?? 0) - (bNums[i] ?? 0);
    if (diff !== 0) return diff > 0 ? 1 : -1;
  }
  if (!aPre && !bPre) return 0;
  if (!aPre) return 1;
  if (!bPre) return -1;
  return aPre < bPre ? -1 : aPre > bPre ? 1 : 0;
}

interface AffectedEntry {
  package?: { name?: unknown; ecosystem?: unknown; purl?: unknown };
  ranges?: Array<{ type?: unknown; events?: unknown }>;
  versions?: unknown;
}

function formatRangeEvents(events: unknown): string | null {
  if (!Array.isArray(events)) return null;
  const parts: string[] = [];
  for (const event of events) {
    if (event === null || typeof event !== 'object') continue;
    const e = event as Record<string, unknown>;
    if (typeof e.introduced === 'string') {
      if (e.introduced !== '0') parts.push(`>=${e.introduced}`);
      else parts.push('>=0');
    }
    if (typeof e.fixed === 'string') {
      parts.push(`<${e.fixed}`);
    }
    if (typeof e.last_affected === 'string') parts.push(`<=${e.last_affected}`);
    if (typeof e.limit === 'string') parts.push(`<${e.limit}`);
  }
  if (parts.length === 0) return null;
  // Consolidate ">=0" segments per interval for readability.
  return parts.join(' ').replace(/>=0 <\d+\.\d+\.\d+\S*/g, (segment) => segment.replace('>=0 ', '')).trim();
}

function sanitizeReferences(value: unknown): Array<{ type: string; url: string }> {
  if (!Array.isArray(value)) return [];
  const out: Array<{ type: string; url: string }> = [];
  for (const ref of value) {
    if (ref === null || typeof ref !== 'object') continue;
    const url = asString((ref as { url?: unknown }).url);
    if (!url) continue;
    // Only https references. Never render javascript:, data: or file: links.
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      continue;
    }
    if (parsed.protocol !== 'https:') continue;
    out.push({ type: asString((ref as { type?: unknown }).type) ?? 'WEB', url: parsed.toString().slice(0, 500) });
    if (out.length >= MAX_REFERENCES) break;
  }
  return out;
}

/**
 * Normalize one OSV advisory for an installed npm package version.
 * Severity comes from CVSS v3 when available, then from database_specific.severity.
 * When the advisory states no severity at all, the finding gets "medium" marked
 * as assumed_unknown (never presented as a verified rating).
 */
export function normalizeOsvMatch(record: OsvVulnRecord, installed: { name: string; version: string }): NormalizedMatch {
  const osvId = record.id;
  const aliases = [...new Set(asStringArray(record.aliases))];
  const cveIds = [...new Set([osvId, ...aliases].filter((id) => /^CVE-\d{4}-\d+$/i.test(id)).map((id) => id.toUpperCase()))];

  const summary = asString(record.summary) ?? asString(record.details)?.split('\n')[0]?.slice(0, 200) ?? osvId;
  const detailsRaw = asString(record.details) ?? summary;
  const details = detailsRaw.length > MAX_DETAILS ? `${detailsRaw.slice(0, MAX_DETAILS)}…` : detailsRaw;

  const dbSpecific = record.database_specific && typeof record.database_specific === 'object' ? (record.database_specific as Record<string, unknown>) : {};

  // Severity: CVSS v3, then database_specific.severity, then an explicit conservative default.
  let cvss: NormalizedVulnerability['cvss'] = null;
  if (Array.isArray(record.severity)) {
    for (const item of record.severity) {
      if (item === null || typeof item !== 'object') continue;
      const type = String((item as { type?: unknown }).type ?? '');
      const score = (item as { score?: unknown }).score;
      if ((type === 'CVSS_V3' || type === 'CVSS_V31') && typeof score === 'string') {
        const parsed = parseCvssV3Vector(score);
        if (parsed) {
          cvss = parsed;
          break;
        }
      }
    }
  }
  let severity: Severity;
  let severitySource: NormalizedVulnerability['severitySource'];
  if (cvss) {
    severity = severityFromCvss(cvss.baseScore);
    severitySource = 'cvss_v3';
  } else {
    const label = severityFromLabel(dbSpecific.severity);
    if (label) {
      severity = label;
      severitySource = 'database_specific';
    } else {
      severity = 'medium';
      severitySource = 'assumed_unknown';
    }
  }

  // Affected entries and ranges (npm only).
  const affected = Array.isArray(record.affected) ? (record.affected as AffectedEntry[]) : [];
  const affectedRanges: NormalizedVulnerability['affectedRanges'] = [];
  const installedAffected = affected.find(
    (a) => a && typeof a === 'object' && a.package && String(a.package.ecosystem ?? '').toLowerCase() === 'npm' && String(a.package.name ?? '') === installed.name,
  );
  for (const a of affected) {
    if (!a || typeof a !== 'object' || !a.package) continue;
    if (String(a.package.ecosystem ?? '').toLowerCase() !== 'npm') continue;
    const packageName = String(a.package.name ?? '');
    if (!packageName) continue;
    const ranges: string[] = [];
    if (Array.isArray(a.ranges)) {
      for (const range of a.ranges) {
        if (!range || typeof range !== 'object') continue;
        const formatted = formatRangeEvents(range.events);
        if (formatted) ranges.push(`${String(range.type ?? 'RANGE')}: ${formatted}`);
      }
    }
    affectedRanges.push({ packageName, ecosystem: 'npm', ranges });
  }

  // Fixed version: smallest "fixed" event greater than the installed version for this package.
  let fixedVersion: string | null = null;
  if (installedAffected?.ranges) {
    const candidates: string[] = [];
    for (const range of installedAffected.ranges) {
      if (!range || !Array.isArray(range.events)) continue;
      for (const event of range.events) {
        if (event && typeof event === 'object' && typeof (event as { fixed?: unknown }).fixed === 'string') {
          const fixed = (event as { fixed: string }).fixed;
          if (compareSemver(fixed, installed.version) > 0) candidates.push(fixed);
        }
      }
    }
    candidates.sort(compareSemver);
    fixedVersion = candidates[0] ?? null;
  }

  const vulnerability: NormalizedVulnerability = {
    osvId,
    aliases,
    cveIds,
    summary: summary.slice(0, 300),
    details,
    severity,
    severitySource,
    severityAssumed: severitySource === 'assumed_unknown',
    cvss,
    affectedRanges: affectedRanges.slice(0, 30),
    fixedVersion,
    references: sanitizeReferences(record.references),
    publishedAt: isValidDate(asString(record.published)),
    modifiedAt: isValidDate(asString(record.modified)),
    sourceUrl: `https://osv.dev/vulnerability/${encodeURIComponent(osvId)}`,
  };

  const remediation = fixedVersion
    ? { summary: `Upgrade ${installed.name} to ${fixedVersion} or later.`, fixedVersion }
    : {
        summary: `No fixed version is listed for ${installed.name}. Review the advisory references for mitigations, or remove the dependency.`,
        fixedVersion: null,
      };

  return { vulnerability, remediation };
}
