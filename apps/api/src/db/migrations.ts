import type { Db } from './database.js';
import { SCHEMA_SQL } from './schema.js';

export interface Migration {
  version: number;
  name: string;
  apply(db: Db): void;
}

interface ChainRow {
  id: string;
  organization_id: string;
  finding_ids: string;
}

/**
 * Migration 2 (P1): VULNTRACE persistence, persistent risk assessments and
 * structured chain -> finding links. Every statement is additive and safe for
 * existing P0 data.
 */
function applyP1(db: Db): void {
  // Scan run metadata.
  db.exec(`ALTER TABLE scan_runs ADD COLUMN source_file TEXT;`);
  db.exec(`ALTER TABLE scan_runs ADD COLUMN source_hash TEXT;`);
  db.exec(`ALTER TABLE scan_runs ADD COLUMN package_count INTEGER NOT NULL DEFAULT 0;`);
  db.exec(`ALTER TABLE scan_runs ADD COLUMN duration_ms INTEGER;`);
  db.exec(`ALTER TABLE scan_runs ADD COLUMN summary TEXT NOT NULL DEFAULT '{}';`);

  // Package inventory with unique purls per organization.
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_packages_org_purl ON software_packages(organization_id, purl) WHERE purl IS NOT NULL;`);

  // Per-scan package classification (direct / transitive, depth, dependency path).
  db.exec(`
    CREATE TABLE IF NOT EXISTS scan_packages (
      scan_run_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
      package_id TEXT NOT NULL REFERENCES software_packages(id) ON DELETE CASCADE,
      organization_id TEXT NOT NULL,
      direct INTEGER NOT NULL DEFAULT 0,
      depth INTEGER NOT NULL DEFAULT 0,
      dependency_path TEXT NOT NULL DEFAULT '[]',
      PRIMARY KEY (scan_run_id, package_id)
    );
    CREATE INDEX IF NOT EXISTS idx_scan_packages_org ON scan_packages(organization_id, scan_run_id);
    CREATE INDEX IF NOT EXISTS idx_scan_packages_package ON scan_packages(organization_id, package_id);
  `);

  // Vulnerability records: source record id, ranges, references, fixed version.
  db.exec(`ALTER TABLE vulnerabilities ADD COLUMN primary_id TEXT;`);
  db.exec(`ALTER TABLE vulnerabilities ADD COLUMN affected_ranges TEXT NOT NULL DEFAULT '[]';`);
  db.exec(`ALTER TABLE vulnerabilities ADD COLUMN fixed_version TEXT;`);
  db.exec(`ALTER TABLE vulnerabilities ADD COLUMN references_json TEXT NOT NULL DEFAULT '[]';`);
  db.exec(`ALTER TABLE vulnerabilities ADD COLUMN source_url TEXT;`);
  db.exec(`ALTER TABLE vulnerabilities ADD COLUMN severity_source TEXT NOT NULL DEFAULT 'unknown';`);
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_vulnerabilities_org_primary ON vulnerabilities(organization_id, primary_id) WHERE primary_id IS NOT NULL;`);

  // Risk assessments: source findings and previous score for change tracking.
  db.exec(`ALTER TABLE risk_assessments ADD COLUMN source_finding_ids TEXT NOT NULL DEFAULT '[]';`);
  db.exec(`ALTER TABLE risk_assessments ADD COLUMN previous_score REAL;`);
  db.exec(`CREATE INDEX IF NOT EXISTS idx_risk_latest ON risk_assessments(organization_id, subject_type, subject_id, calculated_at);`);
  db.exec(`CREATE INDEX IF NOT EXISTS idx_findings_risk ON findings(organization_id, risk_score);`);

  // Structured chain -> finding link, replacing LIKE lookups on JSON.
  db.exec(`
    CREATE TABLE IF NOT EXISTS chain_findings (
      chain_id TEXT NOT NULL REFERENCES exposure_chains(id) ON DELETE CASCADE,
      finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
      organization_id TEXT NOT NULL,
      PRIMARY KEY (chain_id, finding_id)
    );
    CREATE INDEX IF NOT EXISTS idx_chain_findings_finding ON chain_findings(organization_id, finding_id);
    CREATE INDEX IF NOT EXISTS idx_chain_findings_chain ON chain_findings(organization_id, chain_id);
  `);

  db.exec(`CREATE INDEX IF NOT EXISTS idx_relationships_org_type ON relationships(organization_id, type);`);

  // Backfill chain_findings from P0 chains that stored finding ids as JSON.
  const chains = db.prepare('SELECT id, organization_id, finding_ids FROM exposure_chains').all() as unknown as ChainRow[];
  const insert = db.prepare('INSERT OR IGNORE INTO chain_findings (chain_id, finding_id, organization_id) VALUES (?, ?, ?)');
  const findingExists = db.prepare('SELECT 1 AS x FROM findings WHERE id = ? AND organization_id = ?');
  for (const chain of chains) {
    let ids: unknown;
    try {
      ids = JSON.parse(chain.finding_ids);
    } catch {
      ids = [];
    }
    if (!Array.isArray(ids)) continue;
    for (const id of ids) {
      if (typeof id === 'string' && findingExists.get(id, chain.organization_id)) {
        insert.run(chain.id, id, chain.organization_id);
      }
    }
  }
}

/**
 * Migration 3 (P2): persisted asset context, PRIVILEGE identity/role/permission
 * tables and assessment-history support. Additive and safe for P1 data.
 * The global `permissions` table is left untouched: its global UNIQUE key on
 * `key` cannot hold organization-scoped permission definitions, so PRIVILEGE
 * uses the organization-scoped `access_permissions` table.
 */
function applyP2(db: Db): void {
  db.exec(
    `ALTER TABLE assets ADD COLUMN context TEXT NOT NULL DEFAULT '{"internetExposed":false,"privileged":false,"businessImpact":null,"notes":null}';`,
  );
  db.exec(`ALTER TABLE identities ADD COLUMN last_active_at TEXT;`);
  db.exec(`ALTER TABLE identities ADD COLUMN department TEXT;`);
  db.exec(`ALTER TABLE roles ADD COLUMN external_id TEXT;`);
  db.exec(`ALTER TABLE roles ADD COLUMN last_used_at TEXT;`);
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_roles_org_external ON roles(organization_id, external_id) WHERE external_id IS NOT NULL;`);

  db.exec(`
    CREATE TABLE IF NOT EXISTS access_permissions (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      external_id TEXT NOT NULL,
      key TEXT NOT NULL,
      resource TEXT NOT NULL,
      action TEXT NOT NULL,
      description TEXT,
      risk_tags TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE (organization_id, external_id),
      UNIQUE (organization_id, key)
    );
    CREATE INDEX IF NOT EXISTS idx_access_permissions_org ON access_permissions(organization_id);

    CREATE TABLE IF NOT EXISTS role_assignments (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      external_id TEXT NOT NULL,
      identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
      role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
      scope TEXT,
      assigned_at TEXT,
      source TEXT NOT NULL DEFAULT 'import',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE (organization_id, external_id)
    );
    CREATE INDEX IF NOT EXISTS idx_role_assignments_org_identity ON role_assignments(organization_id, identity_id);
    CREATE INDEX IF NOT EXISTS idx_role_assignments_org_role ON role_assignments(organization_id, role_id);

    CREATE TABLE IF NOT EXISTS role_permissions (
      role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
      permission_id TEXT NOT NULL REFERENCES access_permissions(id) ON DELETE CASCADE,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      created_at TEXT NOT NULL,
      PRIMARY KEY (role_id, permission_id)
    );
    CREATE INDEX IF NOT EXISTS idx_role_permissions_org_role ON role_permissions(organization_id, role_id);
  `);
}

/**
 * Migration 4 (P3): ATTACKMAP infrastructure model. Assets resolve onto the
 * existing organization assets table; this migration adds the explicit
 * infrastructure mapping (stable external id, description, supplied exposure
 * flag) and the service inventory table. Org-scoped and additive.
 */
function applyP3(db: Db): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS attackmap_assets (
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      external_id TEXT NOT NULL,
      asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      asset_type TEXT NOT NULL,
      environment TEXT,
      criticality TEXT,
      internet_exposed INTEGER,
      description TEXT,
      owner TEXT,
      source_file TEXT,
      source_hash TEXT,
      import_id TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (organization_id, external_id),
      UNIQUE (organization_id, asset_id)
    );
    CREATE INDEX IF NOT EXISTS idx_attackmap_assets_org ON attackmap_assets(organization_id);

    CREATE TABLE IF NOT EXISTS services (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      external_id TEXT NOT NULL,
      name TEXT NOT NULL,
      service_type TEXT NOT NULL,
      host_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      port INTEGER,
      protocol TEXT,
      exposure TEXT,
      description TEXT,
      source_file TEXT,
      source_hash TEXT,
      import_id TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE (organization_id, external_id)
    );
    CREATE INDEX IF NOT EXISTS idx_services_org ON services(organization_id);
    CREATE INDEX IF NOT EXISTS idx_services_org_host ON services(organization_id, host_asset_id);
  `);
}

/**
 * Migration 5 (P4): GHOSTPRINT authorized exposure observations. Observations
 * are organization-scoped, normalized records with their source provenance and
 * metadata. Findings continue to live in the shared `findings` table.
 */
function applyP4(db: Db): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS ghostprint_observations (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      fingerprint TEXT NOT NULL,
      external_id TEXT,
      record_type TEXT NOT NULL,
      category TEXT NOT NULL,
      domain TEXT NOT NULL,
      asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
      related_asset_ids TEXT NOT NULL DEFAULT '[]',
      source TEXT NOT NULL,
      source_url TEXT,
      observed_at TEXT NOT NULL,
      reference_date TEXT NOT NULL,
      description TEXT NOT NULL,
      evidence TEXT NOT NULL,
      metadata TEXT NOT NULL DEFAULT '{}',
      confidence REAL,
      collection_method TEXT NOT NULL,
      finding_id TEXT,
      scan_run_id TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE (organization_id, fingerprint)
    );
    CREATE INDEX IF NOT EXISTS idx_ghostprint_obs_org ON ghostprint_observations(organization_id);
    CREATE INDEX IF NOT EXISTS idx_ghostprint_obs_domain ON ghostprint_observations(organization_id, domain);
    CREATE INDEX IF NOT EXISTS idx_ghostprint_obs_type ON ghostprint_observations(organization_id, record_type);
  `);
}

/**
 * Migration 6 (P5): remediation notes attached to findings. Additive only;
 * statuses and audit history remain in the existing findings and audit tables.
 */
function applyP5(db: Db): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS finding_remediation_notes (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
      author_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      note TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_finding_notes_org_finding ON finding_remediation_notes(organization_id, finding_id, created_at);
  `);
}

/** Forward-only, ordered migrations. Never edit an applied migration; add a new one. */
export const MIGRATIONS: Migration[] = [
  { version: 1, name: 'baseline_p0', apply: (db) => db.exec(SCHEMA_SQL) },
  { version: 2, name: 'p1_vulntrace_risk', apply: applyP1 },
  { version: 3, name: 'p2_cross_engine_intelligence', apply: applyP2 },
  { version: 4, name: 'p3_attackmap_infrastructure', apply: applyP3 },
  { version: 5, name: 'p4_ghostprint_exposure', apply: applyP4 },
  { version: 6, name: 'p5_remediation_notes', apply: applyP5 },
];

export const LATEST_SCHEMA_VERSION = MIGRATIONS[MIGRATIONS.length - 1]?.version ?? 0;

export interface MigrationResult {
  applied: Array<{ version: number; name: string }>;
  currentVersion: number;
}

/**
 * Apply pending migrations in order. Each migration runs in its own transaction
 * and is recorded in `schema_migrations`. Safe to run on a P0 database: the
 * baseline migration is idempotent (CREATE TABLE IF NOT EXISTS).
 */
export function runMigrations(db: Db): MigrationResult {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);
  const appliedRows = db.prepare('SELECT version FROM schema_migrations').all() as Array<{ version: number }>;
  const appliedVersions = new Set(appliedRows.map((r) => Number(r.version)));
  const applied: MigrationResult['applied'] = [];

  for (const migration of [...MIGRATIONS].sort((a, b) => a.version - b.version)) {
    if (appliedVersions.has(migration.version)) continue;
    db.exec('BEGIN IMMEDIATE');
    try {
      migration.apply(db);
      db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(
        migration.version,
        migration.name,
        new Date().toISOString(),
      );
      db.exec('COMMIT');
      applied.push({ version: migration.version, name: migration.name });
    } catch (error) {
      db.exec('ROLLBACK');
      throw new Error(`Migration ${migration.version} (${migration.name}) failed: ${error instanceof Error ? error.message : String(error)}`, { cause: error });
    }
  }

  const metaStmt = db.prepare(
    'INSERT INTO schema_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
  );
  metaStmt.run('schema_version', String(LATEST_SCHEMA_VERSION));
  metaStmt.run('migration_count', String(MIGRATIONS.length));

  return { applied, currentVersion: LATEST_SCHEMA_VERSION };
}
