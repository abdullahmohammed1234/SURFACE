import type { GraphSnapshot, Relationship } from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso, transaction } from '../db/database.js';
import { listAssets } from './assets.js';
import { collectGraphNodes, listChains, listFindings, listRelationships } from '../core/repository.js';
import { listLatestAssessments } from '../core/riskRepository.js';
import { buildEntityContext } from '../core/riskService.js';
import type { AnalyzerAsset, AnalyzerFindingScore, AnalyzerIdentity, AnalyzerPermission, AnalyzerRole, AnalyzerService, PathAnalysisInput } from '../engines/attackmap/paths.js';
import type { InfrastructureDataset } from '../engines/attackmap/parser.js';

type Row = Record<string, unknown>;
const str = (value: unknown): string => String(value);
const strOrNull = (value: unknown): string | null => (value === null || value === undefined ? null : String(value));

export interface ResolvedAttackmapAsset {
  externalId: string;
  assetId: string;
  name: string;
  type: string;
  criticality: string;
  environment: string | null;
  owner: string | null;
  internetExposed: boolean | null;
  description: string | null;
}

export interface ResolvedAttackmapService {
  id: string;
  externalId: string;
  name: string;
  serviceType: string;
  hostAssetId: string;
  port: number | null;
  protocol: string | null;
  exposure: string | null;
  description: string | null;
}

export interface AttackmapAssetRow {
  externalId: string;
  assetId: string;
  name: string;
  type: string;
  criticality: string;
  environment: string | null;
  owner: string | null;
  internetExposed: boolean | null;
  description: string | null;
  effectiveInternetExposed: boolean;
  sourceFile: string | null;
  sourceHash: string | null;
}

export interface AttackmapServiceRow {
  id: string;
  externalId: string;
  name: string;
  serviceType: string;
  hostAssetId: string;
  hostAssetName: string | null;
  port: number | null;
  protocol: string | null;
  exposure: string | null;
  description: string | null;
  sourceFile: string | null;
  sourceHash: string | null;
}

function mapServiceRow(row: Row): AnalyzerService {
  return {
    id: str(row.id),
    externalId: str(row.external_id),
    name: str(row.name),
    serviceType: str(row.service_type),
    hostAssetId: str(row.host_asset_id),
    port: row.port === null || row.port === undefined ? null : Number(row.port),
    protocol: strOrNull(row.protocol),
    exposure: strOrNull(row.exposure),
    description: strOrNull(row.description),
  };
}

/** Load the stored infrastructure model for the read API. */
export function listAttackmapAssets(db: Db, organizationId: string): AttackmapAssetRow[] {
  const rows = db
    .prepare(
      `SELECT aa.*, a.context AS asset_context, a.criticality AS asset_criticality
       FROM attackmap_assets aa JOIN assets a ON a.id = aa.asset_id AND a.organization_id = aa.organization_id
       WHERE aa.organization_id = ? ORDER BY aa.name ASC, aa.external_id ASC`,
    )
    .all(organizationId) as Row[];
  return rows.map((row) => {
    let context: Record<string, unknown>;
    try {
      context = JSON.parse(str(row.asset_context ?? '{}')) as Record<string, unknown>;
    } catch {
      context = {};
    }
    return {
      externalId: str(row.external_id),
      assetId: str(row.asset_id),
      name: str(row.name),
      type: str(row.asset_type),
      criticality: str(row.criticality ?? row.asset_criticality ?? 'medium'),
      environment: strOrNull(row.environment),
      owner: strOrNull(row.owner),
      internetExposed: row.internet_exposed === null || row.internet_exposed === undefined ? null : Number(row.internet_exposed) === 1,
      description: strOrNull(row.description),
      effectiveInternetExposed: context.internetExposed === true,
      sourceFile: strOrNull(row.source_file),
      sourceHash: strOrNull(row.source_hash),
    };
  });
}

export function listAttackmapServices(db: Db, organizationId: string): AttackmapServiceRow[] {
  const rows = db
    .prepare(
      `SELECT s.*, a.name AS host_asset_name
       FROM services s LEFT JOIN assets a ON a.id = s.host_asset_id AND a.organization_id = s.organization_id
       WHERE s.organization_id = ? ORDER BY s.name ASC, s.external_id ASC`,
    )
    .all(organizationId) as Row[];
  return rows.map((row) => ({
    id: str(row.id),
    externalId: str(row.external_id),
    name: str(row.name),
    serviceType: str(row.service_type),
    hostAssetId: str(row.host_asset_id),
    hostAssetName: strOrNull(row.host_asset_name),
    port: row.port === null || row.port === undefined ? null : Number(row.port),
    protocol: strOrNull(row.protocol),
    exposure: strOrNull(row.exposure),
    description: strOrNull(row.description),
    sourceFile: strOrNull(row.source_file),
    sourceHash: strOrNull(row.source_hash),
  }));
}

export function listAttackmapRelationshipRows(db: Db, organizationId: string): Relationship[] {
  return listRelationships(db, organizationId).filter((rel) => rel.attributes?.source === 'attackmap_import');
}

/**
 * Replace the organization's ATTACKMAP model rows (full snapshot semantics like
 * PRIVILEGE). Core assets are kept because other engines can reference them;
 * only the ATTACKMAP mapping and service rows are replaced.
 */
export function replaceAttackmapModel(
  db: Db,
  organizationId: string,
  assets: ResolvedAttackmapAsset[],
  services: ResolvedAttackmapService[],
  file: { filename: string; hash: string },
  importId: string,
  now = nowIso(),
): void {
  transaction(db, () => {
    db.prepare('DELETE FROM services WHERE organization_id = ?').run(organizationId);
    db.prepare('DELETE FROM attackmap_assets WHERE organization_id = ?').run(organizationId);
    const insertAsset = db.prepare(
      `INSERT INTO attackmap_assets (organization_id, external_id, asset_id, name, asset_type, environment, criticality, internet_exposed, description, owner, source_file, source_hash, import_id, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (const asset of assets) {
      insertAsset.run(
        organizationId,
        asset.externalId,
        asset.assetId,
        asset.name,
        asset.type,
        asset.environment,
        asset.criticality,
        asset.internetExposed === null ? null : asset.internetExposed ? 1 : 0,
        asset.description,
        asset.owner,
        file.filename,
        file.hash,
        importId,
        now,
        now,
      );
    }
    const insertService = db.prepare(
      `INSERT INTO services (id, organization_id, external_id, name, service_type, host_asset_id, port, protocol, exposure, description, source_file, source_hash, import_id, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (const service of services) {
      insertService.run(
        service.id,
        organizationId,
        service.externalId,
        service.name,
        service.serviceType,
        service.hostAssetId,
        service.port,
        service.protocol,
        service.exposure,
        service.description,
        file.filename,
        file.hash,
        importId,
        now,
        now,
      );
    }
  });
}

/** Existing ATTACKMAP asset mapping for stable-id resolution on repeated imports. */
export function getAttackmapAssetMap(db: Db, organizationId: string): Map<string, string> {
  const rows = db.prepare('SELECT external_id, asset_id FROM attackmap_assets WHERE organization_id = ?').all(organizationId) as Row[];
  return new Map(rows.map((row) => [str(row.external_id), str(row.asset_id)]));
}

/** Current ATTACKMAP service entity ids by external id, for cross-engine references. */
export function getAttackmapServiceMap(db: Db, organizationId: string): Map<string, string> {
  const rows = db.prepare('SELECT external_id, id FROM services WHERE organization_id = ?').all(organizationId) as Row[];
  return new Map(rows.map((row) => [str(row.external_id), str(row.id)]));
}

/**
 * Load every stored input needed for path analysis: assets, services, access
 * model entities, relationships, findings, latest finding scores and entity
 * context (criticality and recorded exposure context).
 */
export function loadAttackmapAnalyzerInput(db: Db, organizationId: string): PathAnalysisInput {
  const assets: AnalyzerAsset[] = listAssets(db, organizationId, 5000).map((asset) => ({
    id: asset.id,
    name: asset.name,
    type: asset.type,
    criticality: asset.criticality,
    context: asset.context,
  }));
  const serviceRows = db.prepare('SELECT * FROM services WHERE organization_id = ? ORDER BY id ASC').all(organizationId) as Row[];
  const identityRows = db.prepare('SELECT id, principal, display_name, status FROM identities WHERE organization_id = ? ORDER BY principal ASC').all(organizationId) as Row[];
  const roleRows = db.prepare('SELECT id, external_id, name FROM roles WHERE organization_id = ? ORDER BY id ASC').all(organizationId) as Row[];
  const permissionRows = db.prepare('SELECT id, external_id, key, resource, action FROM access_permissions WHERE organization_id = ? ORDER BY id ASC').all(organizationId) as Row[];
  const identities: AnalyzerIdentity[] = identityRows.map((row) => ({
    id: str(row.id),
    principal: str(row.principal),
    displayName: strOrNull(row.display_name),
    status: str(row.status),
  }));
  const roles: AnalyzerRole[] = roleRows.map((row) => ({ id: str(row.id), externalId: strOrNull(row.external_id), name: str(row.name) }));
  const permissions: AnalyzerPermission[] = permissionRows.map((row) => ({
    id: str(row.id),
    externalId: str(row.external_id),
    key: str(row.key),
    resource: str(row.resource),
    action: str(row.action),
  }));

  const findings = listFindings(db, organizationId);
  const findingScores: Record<string, AnalyzerFindingScore> = {};
  for (const assessment of listLatestAssessments(db, organizationId)) {
    if (assessment.subject.type !== 'finding') continue;
    findingScores[assessment.subject.id] = { score: assessment.score, riskBand: assessment.severity };
  }

  const activeChainIds = new Set(findings.filter((f) => !['resolved', 'false_positive', 'accepted_risk'].includes(f.status)).map((f) => f.id));
  const chains = listChains(db, organizationId).filter((chain) => chain.findingIds.some((id) => activeChainIds.has(id)));
  const entityContext = buildEntityContext(db, organizationId, chains);

  return {
    organizationId,
    assets,
    services: serviceRows.map(mapServiceRow),
    identities,
    roles,
    permissions,
    relationships: listRelationships(db, organizationId),
    findings,
    entityContext,
    findingScores,
  };
}

/** Full organization graph snapshot, used by the ATTACKMAP infrastructure map. */
export function getAttackmapGraphSnapshot(db: Db, organizationId: string): GraphSnapshot {
  return {
    organizationId,
    nodes: collectGraphNodes(db, organizationId),
    edges: listRelationships(db, organizationId),
    generatedAt: nowIso(),
  };
}

/** Resolve a cross-engine asset reference by exact stable identifier only. */
export function findAssetByStableIdentifier(db: Db, organizationId: string, key: string): string | null {
  if (!key) return null;
  const byId = db.prepare('SELECT id FROM assets WHERE organization_id = ? AND id = ?').get(organizationId, key) as { id: string } | undefined;
  if (byId) return byId.id;
  const byExternal = db.prepare('SELECT asset_id FROM attackmap_assets WHERE organization_id = ? AND external_id = ?').get(organizationId, key) as
    | { asset_id: string }
    | undefined;
  if (byExternal) return byExternal.asset_id;
  const rows = db.prepare('SELECT id, identifiers FROM assets WHERE organization_id = ?').all(organizationId) as Array<{ id: string; identifiers: string }>;
  const matches: string[] = [];
  for (const row of rows) {
    let identifiers: unknown;
    try {
      identifiers = JSON.parse(row.identifiers);
    } catch {
      identifiers = [];
    }
    if (Array.isArray(identifiers) && identifiers.some((value) => value === key || value === `attackmap:${key}`)) {
      matches.push(row.id);
    }
  }
  return matches.length === 1 ? (matches[0] as string) : null;
}

/** Summary counts for the import summary and reports. */
export function countAttackmapModel(db: Db, organizationId: string): { assets: number; services: number; relationships: number } {
  const assets = db.prepare('SELECT COUNT(*) AS c FROM attackmap_assets WHERE organization_id = ?').get(organizationId) as { c: number };
  const services = db.prepare('SELECT COUNT(*) AS c FROM services WHERE organization_id = ?').get(organizationId) as { c: number };
  const relationships = listAttackmapRelationshipRows(db, organizationId).length;
  return { assets: Number(assets.c ?? 0), services: Number(services.c ?? 0), relationships };
}

export type { InfrastructureDataset };
