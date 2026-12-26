import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';
import { newId } from '../lib/ids.js';

export interface AuditEntryInput {
  organizationId: string | null;
  actorUserId: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  metadata?: Record<string, unknown>;
  ip?: string | null;
}

export interface AuditLogEntry {
  id: string;
  organizationId: string | null;
  actorUserId: string | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  metadata: Record<string, unknown>;
  ip: string | null;
  createdAt: string;
}

/** Append an audit log entry. Audit entries are never updated or deleted by the app. */
export function recordAudit(db: Db, input: AuditEntryInput): void {
  db.prepare(
    `INSERT INTO audit_logs (id, organization_id, actor_user_id, action, resource_type, resource_id, metadata, ip, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    newId('auditLog'),
    input.organizationId,
    input.actorUserId,
    input.action,
    input.resourceType,
    input.resourceId ?? null,
    JSON.stringify(input.metadata ?? {}),
    input.ip ?? null,
    nowIso(),
  );
}

export function listAuditLogs(db: Db, organizationId: string, limit = 100): AuditLogEntry[] {
  const rows = db
    .prepare(
      `SELECT id, organization_id, actor_user_id, action, resource_type, resource_id, metadata, ip, created_at
       FROM audit_logs WHERE organization_id = ? ORDER BY created_at DESC, id DESC LIMIT ?`,
    )
    .all(organizationId, Math.min(Math.max(limit, 1), 500)) as Array<Record<string, unknown>>;
  return rows.map((row) => ({
    id: String(row.id),
    organizationId: row.organization_id === null ? null : String(row.organization_id),
    actorUserId: row.actor_user_id === null ? null : String(row.actor_user_id),
    action: String(row.action),
    resourceType: String(row.resource_type),
    resourceId: row.resource_id === null ? null : String(row.resource_id),
    metadata: JSON.parse(String(row.metadata)) as Record<string, unknown>,
    ip: row.ip === null ? null : String(row.ip),
    createdAt: String(row.created_at),
  }));
}
