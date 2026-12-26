import type { EntityRef } from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';
import { newId } from '../lib/ids.js';
import type { GhostprintDataset, GhostprintObservation } from '../engines/ghostprint/parser.js';

type Row = Record<string, unknown>;
const json = <T>(value: unknown, fallback: T): T => {
  try {
    return JSON.parse(String(value)) as T;
  } catch {
    return fallback;
  }
};

export const GHOSTPRINT_DOMAIN_ID_PREFIX = 'ghostprint:domain:';

export interface GhostprintPlannedAsset {
  id: string;
  domain: string;
  name: string;
}

export interface GhostprintAssetPlan {
  refs: Map<string, { primary: EntityRef; related: EntityRef[] }>;
  createdAssets: GhostprintPlannedAsset[];
}

function identifierCandidates(host: string): string[] {
  return [`ghostprint:domain:${host}`, `domain:${host}`, `hostname:${host}`, `attackmap:${host}`];
}

/**
 * Resolve observations to organization assets before an import runs. A domain
 * maps to an existing asset only through an exact stable identifier
 * (ghostprint:domain:, domain:, hostname: or attackmap:). Display names are
 * never matched, so cross-engine links stay explicit and supported.
 */
export function planGhostprintAssets(db: Db, organizationId: string, dataset: GhostprintDataset): GhostprintAssetPlan {
  const assetRows = db
    .prepare('SELECT id, name, identifiers, type FROM assets WHERE organization_id = ?')
    .all(organizationId) as Array<{ id: string; name: string; identifiers: string; type: string }>;
  const byId = new Map(assetRows.map((row) => [row.id, { id: row.id, name: row.name, type: row.type }]));
  const byIdentifier = new Map<string, { id: string; name: string; type: string }>();
  for (const row of assetRows) {
    const identifiers = json<string[]>(row.identifiers, []);
    for (const identifier of identifiers) {
      if (typeof identifier !== 'string') continue;
      byIdentifier.set(identifier.toLowerCase(), { id: row.id, name: row.name, type: row.type });
    }
  }
  const findMapped = (host: string) => {
    for (const candidate of identifierCandidates(host)) {
      const hit = byIdentifier.get(candidate);
      if (hit) return hit;
    }
    return null;
  };

  const createdAssets: GhostprintPlannedAsset[] = [];
  const plannedByDomain = new Map<string, { id: string; name: string; planned: boolean }>();
  const domains = [...new Set(dataset.observations.map((obs) => obs.domain))].sort();
  for (const domain of domains) {
    const mapped = findMapped(domain);
    if (mapped) {
      plannedByDomain.set(domain, { id: mapped.id, name: mapped.name, planned: false });
    } else {
      const asset = { id: newId('asset'), domain, name: domain };
      plannedByDomain.set(domain, { id: asset.id, name: asset.name, planned: true });
      createdAssets.push(asset);
    }
  }

  const refs = new Map<string, { primary: EntityRef; related: EntityRef[] }>();
  for (const obs of dataset.observations) {
    const domainEntry = plannedByDomain.get(obs.domain);
    if (!domainEntry) continue;
    const primary: EntityRef = { kind: 'asset', id: domainEntry.id, label: domainEntry.name };
    const related: EntityRef[] = [];
    const seen = new Set([primary.id]);
    const addRelated = (hit: { id: string; name: string } | null) => {
      if (!hit || seen.has(hit.id)) return;
      seen.add(hit.id);
      related.push({ kind: 'asset', id: hit.id, label: hit.name });
    };
    if (obs.assetId) {
      addRelated(byId.get(obs.assetId) ?? null);
    } else {
      const meta = obs.metadata;
      const hostHints: string[] = [];
      if (obs.recordType === 'internal_system_reference' && typeof meta.hostname === 'string') hostHints.push(meta.hostname);
      if (obs.recordType === 'document_metadata' && typeof meta.internal_hostname === 'string') hostHints.push(meta.internal_hostname);
      if (obs.recordType === 'digital_footprint' && typeof meta.endpoint === 'string') hostHints.push(meta.endpoint);
      for (const hint of hostHints) {
        const normalized = hint.toLowerCase();
        if (normalized === obs.domain) continue;
        addRelated(findMapped(normalized));
      }
    }
    refs.set(obs.fingerprint, { primary, related });
  }
  return { refs, createdAssets };
}

/** Insert planned domain assets inside the import transaction with stable ids. */
export function materializeGhostprintAssets(db: Db, organizationId: string, assets: GhostprintPlannedAsset[], now = nowIso()): void {
  const stmt = db.prepare(
    `INSERT OR IGNORE INTO assets (id, organization_id, name, type, criticality, environment, owner, identifiers, source, context, created_at, updated_at)
     VALUES (?, ?, ?, 'domain', 'medium', NULL, NULL, ?, 'ghostprint-import', ?, ?, ?)`,
  );
  const context = JSON.stringify({ internetExposed: false, privileged: false, businessImpact: null, notes: null });
  for (const asset of assets) {
    stmt.run(asset.id, organizationId, asset.name, JSON.stringify([`${GHOSTPRINT_DOMAIN_ID_PREFIX}${asset.domain}`]), context, now, now);
  }
}

export interface GhostprintObservationRecord extends GhostprintObservation {
  id: string;
  findingId: string | null;
  relatedAssetIds: string[];
  scanRunId: string | null;
  createdAt: string;
  updatedAt: string;
}

/**
 * Store validated observations using the import's coverage scope.
 *
 * - Full authoritative snapshot: replaces the whole organization observation set.
 * - Scoped snapshot / partial snapshot: replaces observations inside the assessed
 *   categories and domains; observations outside that scope are preserved.
 * - Incremental: replaces only observations with the same fingerprint; all other
 *   stored observations are preserved.
 */
export function replaceGhostprintObservations(
  db: Db,
  organizationId: string,
  dataset: GhostprintDataset,
  options: {
    findingIdsByFingerprint: Map<string, string>;
    refs: Map<string, { primary: EntityRef; related: EntityRef[] }>;
    scanRunId: string;
    now?: string;
  },
): void {
  const now = options.now ?? nowIso();
  const scope = dataset.coverageScope;
  if (scope.fullOrganization) {
    db.prepare('DELETE FROM ghostprint_observations WHERE organization_id = ?').run(organizationId);
  } else if (scope.mode === 'incremental') {
    const fingerprints = dataset.observations.map((obs) => obs.fingerprint);
    for (let i = 0; i < fingerprints.length; i += 500) {
      const chunk = fingerprints.slice(i, i + 500);
      db.prepare(
        `DELETE FROM ghostprint_observations WHERE organization_id = ? AND fingerprint IN (${chunk.map(() => '?').join(', ')})`,
      ).run(organizationId, ...chunk);
    }
  } else {
    db.prepare(
      `DELETE FROM ghostprint_observations WHERE organization_id = ? AND category IN (${scope.categories.map(() => '?').join(', ')}) AND domain IN (${scope.domains.map(() => '?').join(', ')})`,
    ).run(organizationId, ...scope.categories, ...scope.domains);
  }
  const stmt = db.prepare(
    `INSERT INTO ghostprint_observations
      (id, organization_id, fingerprint, external_id, record_type, category, domain, asset_id, related_asset_ids, source, source_url,
       observed_at, reference_date, description, evidence, metadata, confidence, collection_method, finding_id, scan_run_id, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  for (const obs of dataset.observations) {
    const refs = options.refs.get(obs.fingerprint);
    stmt.run(
      newId('evidence'),
      organizationId,
      obs.fingerprint,
      obs.externalId,
      obs.recordType,
      obs.category,
      obs.domain,
      refs?.primary.id ?? null,
      JSON.stringify((refs?.related ?? []).map((ref) => ref.id)),
      obs.source,
      obs.sourceUrl,
      obs.observedAt,
      obs.referenceDate,
      obs.description,
      obs.evidence,
      JSON.stringify(obs.metadata),
      obs.confidence,
      obs.collectionMethod,
      options.findingIdsByFingerprint.get(obs.fingerprint) ?? null,
      options.scanRunId,
      now,
      now,
    );
  }
}

function mapObservationRow(row: Row): GhostprintObservationRecord {
  return {
    id: String(row.id),
    fingerprint: String(row.fingerprint),
    externalId: row.external_id === null || row.external_id === undefined ? null : String(row.external_id),
    recordType: String(row.record_type) as GhostprintObservation['recordType'],
    category: String(row.category) as GhostprintObservation['category'],
    domain: String(row.domain),
    assetId: row.asset_id === null || row.asset_id === undefined ? null : String(row.asset_id),
    relatedAssetIds: json<string[]>(row.related_asset_ids, []),
    source: String(row.source),
    sourceUrl: row.source_url === null || row.source_url === undefined ? null : String(row.source_url),
    observedAt: String(row.observed_at),
    referenceDate: String(row.reference_date),
    description: String(row.description),
    evidence: String(row.evidence),
    metadata: json<Record<string, unknown>>(row.metadata, {}),
    confidence: row.confidence === null || row.confidence === undefined ? null : Number(row.confidence),
    collectionMethod: String(row.collection_method) as GhostprintObservation['collectionMethod'],
    findingId: row.finding_id === null || row.finding_id === undefined ? null : String(row.finding_id),
    scanRunId: row.scan_run_id === null || row.scan_run_id === undefined ? null : String(row.scan_run_id),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

export function listGhostprintObservations(
  db: Db,
  organizationId: string,
  options: { recordType?: string; category?: string; domain?: string; q?: string; limit?: number; offset?: number } = {},
): { items: GhostprintObservationRecord[]; total: number } {
  const limit = Math.min(Math.max(options.limit ?? 200, 1), 500);
  const offset = Math.max(options.offset ?? 0, 0);
  const clauses: string[] = ['organization_id = ?'];
  const params: Array<string | number> = [organizationId];
  if (options.recordType) {
    clauses.push('record_type = ?');
    params.push(options.recordType);
  }
  if (options.category) {
    clauses.push('category = ?');
    params.push(options.category);
  }
  if (options.domain) {
    clauses.push('domain = ?');
    params.push(options.domain.toLowerCase());
  }
  if (options.q) {
    clauses.push('(LOWER(domain) LIKE ? OR LOWER(description) LIKE ? OR LOWER(source) LIKE ?)');
    const needle = `%${options.q.toLowerCase().slice(0, 200)}%`;
    params.push(needle, needle, needle);
  }
  const where = clauses.join(' AND ');
  const total = Number((db.prepare(`SELECT COUNT(*) AS c FROM ghostprint_observations WHERE ${where}`).get(...params) as { c: number }).c);
  const rows = db
    .prepare(`SELECT * FROM ghostprint_observations WHERE ${where} ORDER BY domain ASC, observed_at DESC, rowid DESC LIMIT ? OFFSET ?`)
    .all(...params, limit, offset) as Row[];
  return { items: rows.map(mapObservationRow), total };
}

/** Update finding entities when a repeated import changes the mapped asset set. */
export function replaceFindingEntities(db: Db, organizationId: string, findingId: string, entities: EntityRef[]): void {
  db.prepare('DELETE FROM finding_entities WHERE finding_id = ? AND organization_id = ?').run(findingId, organizationId);
  const stmt = db.prepare('INSERT INTO finding_entities (finding_id, organization_id, entity_kind, entity_id, label) VALUES (?, ?, ?, ?, ?)');
  for (const entity of entities) stmt.run(findingId, organizationId, entity.kind, entity.id, entity.label ?? null);
}

export interface GhostprintOverview {
  domains: string[];
  observations: {
    total: number;
    byCategory: Record<string, number>;
    byRecordType: Record<string, number>;
    byDomain: Array<{ domain: string; observations: number; openFindings: number }>;
    latestObservedAt: string | null;
    confidenceDistribution: Record<string, number>;
  };
  findings: {
    total: number;
    open: number;
    resolved: number;
    autoResolved: number;
    bySeverity: Record<string, number>;
    byRule: Record<string, number>;
  };
  latestImport: {
    observations: number;
    referenceDate: string | null;
    observedAt: string | null;
    complete: boolean | null;
    gaps: number;
    mode: string | null;
    categories: string[];
    domains: string[];
    fullOrganization: boolean | null;
    preservedOutOfScope: number | null;
    unassessedFindings: number;
  } | null;
}

export function getGhostprintOverview(db: Db, organizationId: string): GhostprintOverview {
  const obsRows = db.prepare('SELECT * FROM ghostprint_observations WHERE organization_id = ? ORDER BY domain ASC').all(organizationId) as Row[];
  const observations = obsRows.map(mapObservationRow);
  const byCategory: Record<string, number> = {};
  const byRecordType: Record<string, number> = {};
  const confidenceDistribution: Record<string, number> = { high: 0, medium: 0, low: 0, unspecified: 0 };
  const domainMap = new Map<string, { observations: number; openFindings: number }>();
  let latestObservedAt: string | null = null;
  for (const obs of observations) {
    byCategory[obs.category] = (byCategory[obs.category] ?? 0) + 1;
    byRecordType[obs.recordType] = (byRecordType[obs.recordType] ?? 0) + 1;
    const confidence = obs.confidence;
    if (confidence === null) confidenceDistribution.unspecified = (confidenceDistribution.unspecified ?? 0) + 1;
    else if (confidence >= 0.8) confidenceDistribution.high = (confidenceDistribution.high ?? 0) + 1;
    else if (confidence >= 0.6) confidenceDistribution.medium = (confidenceDistribution.medium ?? 0) + 1;
    else confidenceDistribution.low = (confidenceDistribution.low ?? 0) + 1;
    const entry = domainMap.get(obs.domain) ?? { observations: 0, openFindings: 0 };
    entry.observations += 1;
    domainMap.set(obs.domain, entry);
    if (!latestObservedAt || obs.observedAt > latestObservedAt) latestObservedAt = obs.observedAt;
  }

  const findingRows = db
    .prepare(
      `SELECT id, status, severity, details FROM findings
       WHERE organization_id = ? AND (source LIKE '%"engine":"ghostprint"%' OR tags LIKE '%"ghostprint"%')`,
    )
    .all(organizationId) as Row[];
  const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byRule: Record<string, number> = {};
  let open = 0;
  let resolved = 0;
  let autoResolved = 0;
  const openByDomain = new Map<string, number>();
  for (const row of findingRows) {
    const status = String(row.status);
    const details = json<Record<string, unknown>>(row.details, {});
    const ruleCode = (details.rule as { code?: string } | undefined)?.code ?? 'unknown';
    const domain = (details.observation as { domain?: string } | undefined)?.domain ?? null;
    const active = !['resolved', 'false_positive', 'accepted_risk'].includes(status);
    if (active) {
      open += 1;
      bySeverity[String(row.severity)] = (bySeverity[String(row.severity)] ?? 0) + 1;
      byRule[ruleCode] = (byRule[ruleCode] ?? 0) + 1;
      if (domain) {
        const entry = domainMap.get(domain) ?? { observations: 0, openFindings: 0 };
        entry.openFindings += 1;
        domainMap.set(domain, entry);
        openByDomain.set(domain, (openByDomain.get(domain) ?? 0) + 1);
      }
    } else if (status === 'resolved') {
      resolved += 1;
      if (details.autoResolved === true) autoResolved += 1;
    }
  }
  for (const row of findingRows) {
    const details = json<Record<string, unknown>>(row.details, {});
    const ruleCode = (details.rule as { code?: string } | undefined)?.code ?? 'unknown';
    if (['resolved', 'false_positive', 'accepted_risk'].includes(String(row.status))) continue;
    byRule[ruleCode] = byRule[ruleCode] ?? 0;
  }

  const latestRun = db
    .prepare("SELECT summary FROM scan_runs WHERE organization_id = ? AND engine = 'ghostprint' ORDER BY created_at DESC, rowid DESC LIMIT 1")
    .get(organizationId) as { summary: string } | undefined;
  let latestImport: GhostprintOverview['latestImport'] = null;
  if (latestRun) {
    const summary = json<Record<string, unknown>>(latestRun.summary, {});
    const coverage = summary.coverage as
      | {
          complete?: unknown;
          gaps?: unknown;
          mode?: unknown;
          categories?: unknown;
          domains?: unknown;
          fullOrganization?: unknown;
          preservedOutOfScope?: unknown;
        }
      | undefined;
    const categories = Array.isArray(coverage?.categories) ? coverage.categories.filter((c): c is string => typeof c === 'string') : [];
    const domains = Array.isArray(coverage?.domains) ? coverage.domains.filter((d): d is string => typeof d === 'string') : [];
    const mode = typeof coverage?.mode === 'string' ? coverage.mode : null;
    const fullOrganization = typeof coverage?.fullOrganization === 'boolean' ? coverage.fullOrganization : null;
    let unassessedFindings = 0;
    if (mode !== null && fullOrganization !== true) {
      for (const row of findingRows) {
        const status = String(row.status);
        if (['resolved', 'false_positive', 'accepted_risk'].includes(status)) continue;
        const details = json<Record<string, unknown>>(row.details, {});
        const observation = (details.observation ?? {}) as { category?: string; domain?: string };
        if (!observation.category || !observation.domain) {
          unassessedFindings += 1;
          continue;
        }
        if (!categories.includes(observation.category) || !domains.includes(observation.domain)) unassessedFindings += 1;
      }
    }
    latestImport = {
      observations: observations.length,
      referenceDate: typeof summary.referenceDate === 'string' ? summary.referenceDate : null,
      observedAt: latestObservedAt,
      complete: coverage && typeof coverage.complete === 'boolean' ? coverage.complete : null,
      gaps: Array.isArray(coverage?.gaps) ? coverage.gaps.length : 0,
      mode,
      categories,
      domains,
      fullOrganization,
      preservedOutOfScope: typeof coverage?.preservedOutOfScope === 'number' ? coverage.preservedOutOfScope : null,
      unassessedFindings,
    };
  }

  return {
    domains: [...domainMap.keys()].sort(),
    observations: {
      total: observations.length,
      byCategory,
      byRecordType,
      byDomain: [...domainMap.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([domain, entry]) => ({ domain, ...entry })),
      latestObservedAt,
      confidenceDistribution,
    },
    findings: {
      total: findingRows.length,
      open,
      resolved,
      autoResolved,
      bySeverity,
      byRule,
    },
    latestImport,
  };
}
