import type { AuthorizedScope, EngineId, ScanRun } from '@surface/shared';
import type { ParsedPackage } from '../engines/vulntrace/lockfile.js';
import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';
import { newId } from '../lib/ids.js';

type Row = Record<string, unknown>;

export interface ScanRunRecord extends ScanRun {
  sourceFile: string | null;
  sourceHash: string | null;
  packageCount: number;
  durationMs: number | null;
  summary: Record<string, unknown>;
}

function json<T>(value: unknown, fallback: T): T {
  try {
    return JSON.parse(String(value)) as T;
  } catch {
    return fallback;
  }
}

function mapScan(row: Row): ScanRunRecord {
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    engine: row.engine as EngineId,
    status: row.status as ScanRun['status'],
    scope: json<AuthorizedScope>(row.scope, {
      scopeId: '',
      authorizedByUserId: '',
      authorizedAt: '',
      authorizationRef: '',
      targets: [],
    }),
    startedAt: row.started_at === null ? null : String(row.started_at),
    finishedAt: row.finished_at === null ? null : String(row.finished_at),
    findingsProduced: Number(row.findings_produced ?? 0),
    error: row.error === null ? null : String(row.error),
    stats: json<Record<string, number>>(row.stats, {}),
    createdAt: String(row.created_at),
    sourceFile: row.source_file === null || row.source_file === undefined ? null : String(row.source_file),
    sourceHash: row.source_hash === null || row.source_hash === undefined ? null : String(row.source_hash),
    packageCount: Number(row.package_count ?? 0),
    durationMs: row.duration_ms === null || row.duration_ms === undefined ? null : Number(row.duration_ms),
    summary: json<Record<string, unknown>>(row.summary, {}),
  };
}

export function createScanRun(
  db: Db,
  input: { organizationId: string; engine: EngineId; scope: AuthorizedScope; sourceFile: string; sourceHash: string },
): ScanRunRecord {
  const id = newId('scanRun');
  const now = nowIso();
  db.prepare(
    `INSERT INTO scan_runs (id, organization_id, engine, status, scope, started_at, finished_at, findings_produced, error, stats, created_at, source_file, source_hash)
     VALUES (?, ?, ?, 'queued', ?, NULL, NULL, 0, NULL, '{}', ?, ?, ?)`,
  ).run(id, input.organizationId, input.engine, JSON.stringify(input.scope), now, input.sourceFile, input.sourceHash);
  return getScanRun(db, input.organizationId, id) as ScanRunRecord;
}

export function getScanRun(db: Db, organizationId: string, id: string): ScanRunRecord | null {
  const row = db.prepare('SELECT * FROM scan_runs WHERE organization_id = ? AND id = ?').get(organizationId, id) as Row | undefined;
  return row ? mapScan(row) : null;
}

export function listScanRuns(db: Db, organizationId: string, options: { engine?: EngineId; limit?: number } = {}): ScanRunRecord[] {
  const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
  const rows = options.engine
    ? (db.prepare('SELECT * FROM scan_runs WHERE organization_id = ? AND engine = ? ORDER BY created_at DESC, rowid DESC LIMIT ?').all(organizationId, options.engine, limit) as Row[])
    : (db.prepare('SELECT * FROM scan_runs WHERE organization_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?').all(organizationId, limit) as Row[]);
  return rows.map(mapScan);
}

export function hasActiveScan(db: Db, organizationId: string): boolean {
  const row = db.prepare("SELECT 1 AS x FROM scan_runs WHERE organization_id = ? AND status IN ('queued','running') LIMIT 1").get(organizationId);
  return Boolean(row);
}

export function markScanRunning(db: Db, organizationId: string, id: string): void {
  db.prepare("UPDATE scan_runs SET status = 'running', started_at = ? WHERE organization_id = ? AND id = ?").run(nowIso(), organizationId, id);
}

export function finishScanRun(
  db: Db,
  organizationId: string,
  id: string,
  patch: {
    status: ScanRun['status'];
    findingsProduced: number;
    error: string | null;
    stats: Record<string, number>;
    packageCount: number;
    durationMs: number;
    summary: Record<string, unknown>;
  },
): void {
  db.prepare(
    `UPDATE scan_runs SET status = ?, finished_at = ?, findings_produced = ?, error = ?, stats = ?, package_count = ?, duration_ms = ?, summary = ?, started_at = COALESCE(started_at, ?)
     WHERE organization_id = ? AND id = ?`,
  ).run(
    patch.status,
    nowIso(),
    patch.findingsProduced,
    patch.error,
    JSON.stringify(patch.stats),
    patch.packageCount,
    patch.durationMs,
    JSON.stringify(patch.summary),
    nowIso(),
    organizationId,
    id,
  );
}

/** Scans left in queued/running state by a stopped process are marked failed on startup. */
export function recoverInterruptedScans(db: Db): number {
  const result = db
    .prepare("UPDATE scan_runs SET status = 'failed', finished_at = ?, error = 'The scan was interrupted before it finished.' WHERE status IN ('queued','running')")
    .run(nowIso());
  return Number(result.changes ?? 0);
}

// --------------------------- Packages -------------------------------------

export function ensureSoftwarePackage(
  db: Db,
  organizationId: string,
  pkg: Pick<ParsedPackage, 'name' | 'version' | 'purl' | 'ecosystem'>,
  assetId: string | null,
): string {
  const existing = db.prepare('SELECT id, asset_ids FROM software_packages WHERE organization_id = ? AND purl = ?').get(organizationId, pkg.purl) as
    | { id: string; asset_ids: string }
    | undefined;
  const now = nowIso();
  if (existing) {
    const assetIds = json<string[]>(existing.asset_ids, []);
    if (assetId && !assetIds.includes(assetId)) {
      assetIds.push(assetId);
      db.prepare('UPDATE software_packages SET asset_ids = ?, updated_at = ? WHERE id = ?').run(JSON.stringify(assetIds), now, existing.id);
    }
    return existing.id;
  }
  const id = newId('softwarePackage');
  db.prepare(
    `INSERT INTO software_packages (id, organization_id, name, version, ecosystem, purl, direct_dependency, repository_url, asset_ids, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?)`,
  ).run(id, organizationId, pkg.name, pkg.version, pkg.ecosystem, pkg.purl, JSON.stringify(assetId ? [assetId] : []), now, now);
  return id;
}

export function saveScanPackages(
  db: Db,
  organizationId: string,
  scanRunId: string,
  packages: Array<{ packageId: string; direct: boolean; depth: number; path: string[] }>,
): void {
  const stmt = db.prepare(
    `INSERT INTO scan_packages (scan_run_id, package_id, organization_id, direct, depth, dependency_path)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(scan_run_id, package_id) DO UPDATE SET direct = max(direct, excluded.direct), depth = min(depth, excluded.depth)`,
  );
  for (const pkg of packages) {
    stmt.run(scanRunId, pkg.packageId, organizationId, pkg.direct ? 1 : 0, pkg.depth, JSON.stringify(pkg.path));
  }
}

export interface ScanPackageRow {
  packageId: string;
  name: string;
  version: string | null;
  ecosystem: string | null;
  purl: string | null;
  direct: boolean;
  depth: number;
  dependencyPath: string[];
  findingCount: number;
  highestSeverity: string | null;
}

export function listScanPackages(db: Db, organizationId: string, scanRunId: string): ScanPackageRow[] {
  const rows = db
    .prepare(
      `SELECT sp.package_id, sp.direct, sp.depth, sp.dependency_path, p.name, p.version, p.ecosystem, p.purl
       FROM scan_packages sp JOIN software_packages p ON p.id = sp.package_id AND p.organization_id = sp.organization_id
       WHERE sp.organization_id = ? AND sp.scan_run_id = ?
       ORDER BY sp.direct DESC, p.name ASC, p.version ASC`,
    )
    .all(organizationId, scanRunId) as Row[];
  const findings = db
    .prepare(
      `SELECT fe.entity_id, f.severity FROM finding_entities fe JOIN findings f ON f.id = fe.finding_id AND f.organization_id = fe.organization_id
       WHERE fe.organization_id = ? AND fe.entity_kind = 'software_package' AND f.status NOT IN ('resolved','false_positive','accepted_risk')`,
    )
    .all(organizationId) as Array<{ entity_id: string; severity: string }>;
  const severityRank: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  const byPurl = new Map<string, { count: number; highest: string | null }>();
  for (const f of findings) {
    const entry = byPurl.get(f.entity_id) ?? { count: 0, highest: null };
    entry.count += 1;
    if (!entry.highest || (severityRank[f.severity] ?? 0) > (severityRank[entry.highest] ?? 0)) entry.highest = f.severity;
    byPurl.set(f.entity_id, entry);
  }
  return rows.map((row) => {
    const aggregate = byPurl.get(String(row.purl ?? ''));
    return {
      packageId: String(row.package_id),
      name: String(row.name),
      version: row.version === null ? null : String(row.version),
      ecosystem: row.ecosystem === null ? null : String(row.ecosystem),
      purl: row.purl === null ? null : String(row.purl),
      direct: Number(row.direct) === 1,
      depth: Number(row.depth),
      dependencyPath: json<string[]>(row.dependency_path, []),
      findingCount: aggregate?.count ?? 0,
      highestSeverity: aggregate?.highest ?? null,
    };
  });
}

// ------------------------- Vulnerabilities --------------------------------

export interface VulnerabilityRecord {
  id: string;
  organizationId: string;
  primaryId: string;
  externalIds: { cve: string[]; osv: string[]; nvd: string[]; ghsa: string[] };
  title: string;
  description: string;
  severity: string;
  cvss: { baseScore: number; vector: string; version: string } | null;
  severitySource: string;
  affectedRanges: Array<{ packageName: string; ecosystem: string; ranges: string[] }>;
  fixedVersion: string | null;
  references: Array<{ type: string; url: string }>;
  sourceUrl: string;
  publishedAt: string | null;
  modifiedAt: string | null;
  createdAt: string;
}

function mapVulnerability(row: Row): VulnerabilityRecord {
  const externalIds = json<Record<string, string[]>>(row.external_ids, {});
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    primaryId: String(row.primary_id ?? ''),
    externalIds: {
      cve: externalIds.cve ?? [],
      osv: externalIds.osv ?? [],
      nvd: externalIds.nvd ?? [],
      ghsa: externalIds.ghsa ?? [],
    },
    title: String(row.title),
    description: String(row.description),
    severity: String(row.severity),
    cvss: row.cvss === null ? null : json<{ baseScore: number; vector: string; version: string } | null>(row.cvss, null),
    severitySource: String(row.severity_source ?? 'database_specific'),
    affectedRanges: json(row.affected_ranges, []),
    fixedVersion: row.fixed_version === null || row.fixed_version === undefined ? null : String(row.fixed_version),
    references: json(row.references_json, []),
    sourceUrl: row.source_url === null || row.source_url === undefined ? '' : String(row.source_url),
    publishedAt: row.published_at === null ? null : String(row.published_at),
    modifiedAt: row.modified_at === null ? null : String(row.modified_at),
    createdAt: String(row.created_at),
  };
}

export function upsertVulnerability(
  db: Db,
  input: {
    id: string;
    organizationId: string;
    primaryId: string;
    externalIds: { cve: string[]; osv: string[]; nvd: string[]; ghsa: string[] };
    title: string;
    description: string;
    severity: string;
    cvss: { baseScore: number; vector: string; version: string } | null;
    severitySource: string;
    affectedRanges: Array<{ packageName: string; ecosystem: string; ranges: string[] }>;
    fixedVersion: string | null;
    references: Array<{ type: string; url: string }>;
    sourceUrl: string;
    publishedAt: string | null;
    modifiedAt: string | null;
  },
): void {
  const now = nowIso();
  db.prepare(
    `INSERT INTO vulnerabilities (id, organization_id, external_ids, title, description, severity, cvss, affected_packages, source, published_at, modified_at, created_at, primary_id, affected_ranges, fixed_version, references_json, source_url)
     VALUES (?, ?, ?, ?, ?, ?, ?, '[]', 'osv', ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       external_ids = excluded.external_ids, title = excluded.title, description = excluded.description, severity = excluded.severity,
       cvss = excluded.cvss, published_at = excluded.published_at, modified_at = excluded.modified_at,
       affected_ranges = excluded.affected_ranges, fixed_version = excluded.fixed_version, references_json = excluded.references_json,
       source_url = excluded.source_url, severity_source = excluded.severity_source`,
  ).run(
    input.id,
    input.organizationId,
    JSON.stringify(input.externalIds),
    input.title,
    input.description,
    input.severity,
    JSON.stringify(input.cvss),
    input.publishedAt,
    input.modifiedAt,
    now,
    input.primaryId,
    JSON.stringify(input.affectedRanges),
    input.fixedVersion,
    JSON.stringify(input.references),
    input.sourceUrl,
  );
}

export function getVulnerabilityById(db: Db, organizationId: string, id: string): VulnerabilityRecord | null {
  const row = db.prepare('SELECT * FROM vulnerabilities WHERE organization_id = ? AND id = ?').get(organizationId, id) as Row | undefined;
  return row ? mapVulnerability(row) : null;
}

export function getVulnerabilityByPrimaryId(db: Db, organizationId: string, primaryId: string): VulnerabilityRecord | null {
  const row = db.prepare('SELECT * FROM vulnerabilities WHERE organization_id = ? AND primary_id = ?').get(organizationId, primaryId) as Row | undefined;
  return row ? mapVulnerability(row) : null;
}
