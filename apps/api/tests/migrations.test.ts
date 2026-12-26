import { describe, expect, it } from 'vitest';
import { DatabaseSync } from 'node:sqlite';
import { runMigrations, LATEST_SCHEMA_VERSION, MIGRATIONS } from '../src/db/migrations.js';
import { SCHEMA_SQL } from '../src/db/schema.js';

describe('database migrations', () => {
  it('applies all migrations in order on a new database and records them', () => {
    const db = new DatabaseSync(':memory:');
    const result = runMigrations(db);
    expect(result.currentVersion).toBe(LATEST_SCHEMA_VERSION);
    expect(result.applied.map((m) => m.version)).toEqual(MIGRATIONS.map((m) => m.version));

    const rows = db.prepare('SELECT version, name FROM schema_migrations ORDER BY version').all() as Array<{ version: number; name: string }>;
    expect(rows.map((r) => r.version)).toEqual([1, 2, 3, 4, 5, 6]);
    expect(rows[1]?.name).toBe('p1_vulntrace_risk');
    expect(rows[2]?.name).toBe('p2_cross_engine_intelligence');
    expect(rows[3]?.name).toBe('p3_attackmap_infrastructure');
    expect(rows[4]?.name).toBe('p4_ghostprint_exposure');
    expect(rows[5]?.name).toBe('p5_remediation_notes');

    const columns = (table: string) => (db.prepare(`PRAGMA table_info('${table}')`).all() as Array<{ name: string }>).map((c) => c.name);
    expect(columns('scan_runs')).toEqual(expect.arrayContaining(['source_file', 'source_hash', 'package_count', 'duration_ms', 'summary']));
    expect(columns('risk_assessments')).toEqual(expect.arrayContaining(['source_finding_ids', 'previous_score']));
    expect(columns('vulnerabilities')).toEqual(expect.arrayContaining(['primary_id', 'affected_ranges', 'fixed_version', 'references_json']));
    expect(columns('chain_findings')).toEqual(expect.arrayContaining(['chain_id', 'finding_id', 'organization_id']));
    expect(columns('assets')).toContain('context');
    expect(columns('identities')).toEqual(expect.arrayContaining(['last_active_at', 'department']));
    expect(columns('roles')).toEqual(expect.arrayContaining(['external_id', 'last_used_at']));
    expect(columns('attackmap_assets')).toEqual(
      expect.arrayContaining(['organization_id', 'external_id', 'asset_id', 'name', 'asset_type', 'environment', 'criticality', 'internet_exposed', 'description', 'owner', 'source_file', 'source_hash', 'import_id']),
    );
    expect(columns('services')).toEqual(
      expect.arrayContaining(['id', 'organization_id', 'external_id', 'name', 'service_type', 'host_asset_id', 'port', 'protocol', 'exposure', 'description', 'source_file', 'source_hash', 'import_id']),
    );
    expect(columns('ghostprint_observations')).toEqual(
      expect.arrayContaining(['id', 'organization_id', 'fingerprint', 'external_id', 'record_type', 'category', 'domain', 'asset_id', 'related_asset_ids', 'source', 'source_url', 'observed_at', 'reference_date', 'description', 'evidence', 'metadata', 'confidence', 'collection_method', 'finding_id', 'scan_run_id']),
    );
    const tables = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>).map((t) => t.name);
    expect(tables).toEqual(expect.arrayContaining(['access_permissions', 'role_assignments', 'role_permissions', 'attackmap_assets', 'services', 'ghostprint_observations', 'finding_remediation_notes']));
    db.close();
  });

  it('is idempotent when run twice', () => {
    const db = new DatabaseSync(':memory:');
    runMigrations(db);
    const second = runMigrations(db);
    expect(second.applied).toEqual([]);
    expect(second.currentVersion).toBe(LATEST_SCHEMA_VERSION);
    db.close();
  });

  it('upgrades an existing P0 database and backfills chain_findings from JSON', () => {
    const db = new DatabaseSync(':memory:');
    db.exec('PRAGMA foreign_keys = ON;');
    // Simulate a P0 database: baseline schema only, P0 metadata, existing data.
    db.exec(SCHEMA_SQL);
    db.prepare('INSERT INTO schema_meta (key, value) VALUES (?, ?)').run('schema_version', '1');
    const now = '2026-01-01T00:00:00.000Z';
    db.prepare('INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)').run('org_p0', 'P0 Org', 'p0-org', now, now);
    db.prepare(
      `INSERT INTO findings (id, organization_id, category, title, description, severity, confidence, verification, knowledge, source, detected_at, dedup_key, created_at, updated_at)
       VALUES ('fnd_p0', 'org_p0', 'vulnerability', 'Old finding', 'From P0', 'high', 0.8, 'verified', 'fact', '{}', ?, 'k1', ?, ?)`,
    ).run(now, now, now);
    db.prepare(
      `INSERT INTO exposure_chains (id, organization_id, title, nodes, edges, finding_ids, evidence_ids, verification, knowledge, confidence, dedup_key, created_at, updated_at)
       VALUES ('chn_p0', 'org_p0', 'Old chain', '[]', '[]', '["fnd_p0","fnd_missing"]', '[]', 'inferred', 'inference', 0.5, 'chain:k', ?, ?)`,
    ).run(now, now);

    const result = runMigrations(db);
    // Migration 1 runs safely (IF NOT EXISTS); migrations 2 through 6 add the new structures.
    expect(result.applied.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6]);
    const links = db.prepare('SELECT chain_id, finding_id, organization_id FROM chain_findings').all() as Array<Record<string, string>>;
    expect(links).toEqual([{ chain_id: 'chn_p0', finding_id: 'fnd_p0', organization_id: 'org_p0' }]);

    // P0 data is preserved.
    const finding = db.prepare('SELECT title FROM findings WHERE id = ?').get('fnd_p0') as { title: string };
    expect(finding.title).toBe('Old finding');
    const scanColumns = (db.prepare("PRAGMA table_info('scan_runs')").all() as Array<{ name: string }>).map((c) => c.name);
    expect(scanColumns).toContain('summary');
    // Migration 3 adds asset context with a safe default for existing assets.
    db.prepare("INSERT INTO assets (id, organization_id, name, type, criticality, created_at, updated_at) VALUES ('ast_p0', 'org_p0', 'Old asset', 'domain', 'medium', ?, ?)").run(now, now);
    const context = db.prepare('SELECT context FROM assets WHERE id = ?').get('ast_p0') as { context: string };
    expect(JSON.parse(context.context)).toEqual({ internetExposed: false, privileged: false, businessImpact: null, notes: null });
    // Migration 4 adds empty ATTACKMAP tables for existing organizations.
    const attackmapCount = db.prepare('SELECT COUNT(*) AS c FROM attackmap_assets').get() as { c: number };
    expect(attackmapCount.c).toBe(0);
    db.close();
  });

  it('rolls back a failed migration and does not record it', () => {
    const db = new DatabaseSync(':memory:');
    MIGRATIONS.push({
      version: 999,
      name: 'broken',
      apply: (inner) => {
        inner.exec('CREATE TABLE tmp_should_rollback (id TEXT)');
        throw new Error('boom');
      },
    });
    try {
      expect(() => runMigrations(db)).toThrow(/Migration 999 \(broken\) failed: boom/);
      const table = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'tmp_should_rollback'").get();
      expect(table).toBeUndefined();
      const recorded = db.prepare('SELECT version FROM schema_migrations WHERE version = 999').get();
      expect(recorded).toBeUndefined();
    } finally {
      MIGRATIONS.pop();
      db.close();
    }
  });
});
