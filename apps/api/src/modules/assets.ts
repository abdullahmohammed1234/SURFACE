import { DEFAULT_ASSET_CONTEXT } from '@surface/shared';
import type { Asset, AssetContext, AssetContextInput, CreateAssetInput, UpdateAssetInput } from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso, transaction } from '../db/database.js';
import { newId } from '../lib/ids.js';

interface AssetRow {
  id: string;
  organization_id: string;
  name: string;
  type: Asset['type'];
  criticality: Asset['criticality'];
  environment: string | null;
  owner: string | null;
  identifiers: string;
  source: string | null;
  context?: string | null;
  created_at: string;
  updated_at: string;
}

/** Parse persisted asset context; missing or malformed values fall back to the safe default. */
export function parseAssetContext(raw: unknown): AssetContext {
  let value: unknown = raw;
  if (typeof raw === 'string') {
    try {
      value = JSON.parse(raw);
    } catch {
      return { ...DEFAULT_ASSET_CONTEXT };
    }
  }
  if (!value || typeof value !== 'object') return { ...DEFAULT_ASSET_CONTEXT };
  const record = value as Record<string, unknown>;
  return {
    internetExposed: record.internetExposed === true,
    privileged: record.privileged === true,
    businessImpact: typeof record.businessImpact === 'string' && record.businessImpact.length > 0 ? record.businessImpact : null,
    notes: typeof record.notes === 'string' && record.notes.length > 0 ? record.notes : null,
  };
}

export function mergeAssetContext(base: AssetContext, patch: AssetContextInput): AssetContext {
  return {
    internetExposed: patch.internetExposed ?? base.internetExposed,
    privileged: patch.privileged ?? base.privileged,
    businessImpact: patch.businessImpact === undefined ? base.businessImpact : patch.businessImpact,
    notes: patch.notes === undefined ? base.notes : patch.notes,
  };
}

export function mapAsset(row: AssetRow): Asset {
  return {
    id: row.id,
    organizationId: row.organization_id,
    name: row.name,
    type: row.type,
    criticality: row.criticality,
    environment: row.environment,
    owner: row.owner,
    identifiers: JSON.parse(row.identifiers) as string[],
    source: row.source,
    context: parseAssetContext(row.context),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listAssets(db: Db, organizationId: string, limit = 100): Asset[] {
  const rows = db
    .prepare('SELECT * FROM assets WHERE organization_id = ? ORDER BY created_at DESC, id DESC LIMIT ?')
    .all(organizationId, limit) as unknown as AssetRow[];
  return rows.map(mapAsset);
}

export function getAsset(db: Db, organizationId: string, id: string): Asset | null {
  const row = db.prepare('SELECT * FROM assets WHERE organization_id = ? AND id = ?').get(organizationId, id) as unknown as AssetRow | undefined;
  return row ? mapAsset(row) : null;
}

export function createAsset(db: Db, organizationId: string, input: CreateAssetInput, source = 'manual'): Asset {
  const now = nowIso();
  const asset: Asset = {
    id: newId('asset'),
    organizationId,
    name: input.name,
    type: input.type,
    criticality: input.criticality,
    environment: input.environment ?? null,
    owner: input.owner ?? null,
    identifiers: input.identifiers,
    source,
    context: mergeAssetContext({ ...DEFAULT_ASSET_CONTEXT }, input.context ?? {}),
    createdAt: now,
    updatedAt: now,
  };
  db.prepare(
    `INSERT INTO assets (id, organization_id, name, type, criticality, environment, owner, identifiers, source, context, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    asset.id,
    asset.organizationId,
    asset.name,
    asset.type,
    asset.criticality,
    asset.environment,
    asset.owner,
    JSON.stringify(asset.identifiers),
    asset.source,
    JSON.stringify(asset.context),
    asset.createdAt,
    asset.updatedAt,
  );
  return asset;
}

export interface AssetUpdateResult {
  asset: Asset;
  changed: string[];
  previousCriticality: Asset['criticality'];
}

/**
 * Update editable asset fields. Criticality and context feed risk scoring, so
 * callers must recalculate organization risk after this returns.
 */
export function updateAsset(db: Db, organizationId: string, id: string, input: UpdateAssetInput): AssetUpdateResult | null {
  return transaction(db, () => {
    const row = db.prepare('SELECT * FROM assets WHERE organization_id = ? AND id = ?').get(organizationId, id) as unknown as AssetRow | undefined;
    if (!row) return null;
    const current = mapAsset(row);
    const changed: string[] = [];
    const nextCriticality = input.criticality ?? current.criticality;
    if (input.criticality !== undefined && input.criticality !== current.criticality) changed.push('criticality');
    const nextEnvironment = input.environment === undefined ? current.environment : input.environment;
    if (input.environment !== undefined && input.environment !== current.environment) changed.push('environment');
    const nextOwner = input.owner === undefined ? current.owner : input.owner;
    if (input.owner !== undefined && input.owner !== current.owner) changed.push('owner');
    const nextContext = input.context === undefined ? current.context : mergeAssetContext(current.context, input.context);
    if (input.context !== undefined && JSON.stringify(nextContext) !== JSON.stringify(current.context)) changed.push('context');
    const now = nowIso();
    db.prepare(
      `UPDATE assets SET criticality = ?, environment = ?, owner = ?, context = ?, updated_at = ? WHERE organization_id = ? AND id = ?`,
    ).run(nextCriticality, nextEnvironment, nextOwner, JSON.stringify(nextContext), now, organizationId, id);
    const updated = db.prepare('SELECT * FROM assets WHERE organization_id = ? AND id = ?').get(organizationId, id) as unknown as AssetRow;
    return { asset: mapAsset(updated), changed, previousCriticality: current.criticality };
  });
}
