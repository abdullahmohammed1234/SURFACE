import type { IdentityType } from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso, transaction } from '../db/database.js';
import type { PrivilegeDataset } from '../engines/privilege/parser.js';
import {
  privilegeAssignmentId,
  privilegeIdentityEntityId,
  privilegePermissionEntityId,
  privilegeRoleEntityId,
} from '../engines/privilege/ids.js';
import { listScanRuns } from './vulntrace-repository.js';
import type { ScanRunRecord } from './vulntrace-repository.js';

type Row = Record<string, unknown>;

export interface PrivilegeModelUser {
  id: string;
  principal: string;
  displayName: string | null;
  email: string | null;
  type: IdentityType;
  status: string;
  department: string | null;
  lastActiveAt: string | null;
  roles: Array<{ id: string; name: string; assignmentId: string; scope: string | null; assignedAt: string | null }>;
}

export interface PrivilegeModelRole {
  id: string;
  externalId: string | null;
  name: string;
  description: string | null;
  lastUsedAt: string | null;
  permissions: Array<{ id: string; key: string; resource: string; action: string; description: string | null }>;
  assignedUserCount: number;
  assignedUserIds: string[];
}

export interface PrivilegeModel {
  users: PrivilegeModelUser[];
  roles: PrivilegeModelRole[];
  permissions: Array<{ id: string; externalId: string; key: string; resource: string; action: string; description: string | null }>;
  assignments: Array<{ id: string; externalId: string; identityId: string; roleId: string; scope: string | null; assignedAt: string | null }>;
  counts: {
    users: number;
    roles: number;
    permissions: number;
    assignments: number;
    disabledUsers: number;
    serviceAccounts: number;
    unassignedRoles: number;
    wildcardPermissions: number;
  };
  latestImport: ScanRunRecord | null;
}

function json<T>(value: unknown, fallback: T): T {
  try {
    return JSON.parse(String(value)) as T;
  } catch {
    return fallback;
  }
}

/**
 * Replace the organization's PRIVILEGE access snapshot with a newly validated
 * import. Each import is a full point-in-time snapshot, so previous snapshot
 * rows for this organization are removed first in one transaction.
 */
export function replacePrivilegeSnapshot(db: Db, organizationId: string, dataset: PrivilegeDataset, now = nowIso()): void {
  transaction(db, () => {
    db.prepare('DELETE FROM role_assignments WHERE organization_id = ?').run(organizationId);
    db.prepare('DELETE FROM role_permissions WHERE organization_id = ?').run(organizationId);
    db.prepare('DELETE FROM roles WHERE organization_id = ?').run(organizationId);
    db.prepare('DELETE FROM access_permissions WHERE organization_id = ?').run(organizationId);
    db.prepare('DELETE FROM identities WHERE organization_id = ?').run(organizationId);

    const insertUser = db.prepare(
      `INSERT INTO identities (id, organization_id, principal, display_name, type, provider, email, mfa_enabled, status, created_at, updated_at, last_active_at, department)
       VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)`,
    );
    for (const user of dataset.users) {
      insertUser.run(
        privilegeIdentityEntityId(organizationId, user.externalId),
        organizationId,
        user.externalId,
        user.displayName,
        user.type,
        'uploaded snapshot',
        user.email,
        user.status === 'active' || user.status === 'disabled' ? user.status : 'unknown',
        now,
        now,
        user.lastActiveAt,
        user.department,
      );
    }

    const permIdsByExternal = new Map<string, string>();
    const insertPermission = db.prepare(
      `INSERT INTO access_permissions (id, organization_id, external_id, key, resource, action, description, risk_tags, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (const permission of dataset.permissions) {
      const id = privilegePermissionEntityId(organizationId, permission.externalId);
      permIdsByExternal.set(permission.externalId, id);
      insertPermission.run(id, organizationId, permission.externalId, permission.key, permission.resource, permission.action, permission.description, '[]', now, now);
    }

    const roleIdsByExternal = new Map<string, string>();
    const insertRole = db.prepare(
      `INSERT INTO roles (id, organization_id, name, description, scope, permission_ids, created_at, external_id, last_used_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const insertRolePermission = db.prepare(
      'INSERT OR IGNORE INTO role_permissions (role_id, permission_id, organization_id, created_at) VALUES (?, ?, ?, ?)',
    );
    for (const role of dataset.roles) {
      const id = privilegeRoleEntityId(organizationId, role.externalId);
      roleIdsByExternal.set(role.externalId, id);
      const permissionEntityIds = role.permissionIds.map((permId) => permIdsByExternal.get(permId)).filter((value): value is string => Boolean(value));
      insertRole.run(id, organizationId, role.name, role.description, 'organization', JSON.stringify(permissionEntityIds), now, role.externalId, role.lastUsedAt);
      for (const permissionEntityId of permissionEntityIds) insertRolePermission.run(id, permissionEntityId, organizationId, now);
    }

    const insertAssignment = db.prepare(
      `INSERT INTO role_assignments (id, organization_id, external_id, identity_id, role_id, scope, assigned_at, source, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'import', ?, ?)`,
    );
    for (const assignment of dataset.assignments) {
      const identityId = privilegeIdentityEntityId(organizationId, assignment.userId);
      const roleId = roleIdsByExternal.get(assignment.roleId);
      if (!roleId) continue;
      insertAssignment.run(
        privilegeAssignmentId(organizationId, assignment.externalId),
        organizationId,
        assignment.externalId,
        identityId,
        roleId,
        assignment.scope,
        assignment.assignedAt,
        now,
        now,
      );
    }
  });
}

/** Current PRIVILEGE access model for the UI. Empty arrays when no snapshot exists. */
export function getPrivilegeModel(db: Db, organizationId: string): PrivilegeModel {
  const userRows = db.prepare('SELECT * FROM identities WHERE organization_id = ? ORDER BY principal ASC').all(organizationId) as Row[];
  const roleRows = db.prepare('SELECT * FROM roles WHERE organization_id = ? ORDER BY name ASC, id ASC').all(organizationId) as Row[];
  const permissionRows = db.prepare('SELECT * FROM access_permissions WHERE organization_id = ? ORDER BY key ASC').all(organizationId) as Row[];
  const assignmentRows = db.prepare('SELECT * FROM role_assignments WHERE organization_id = ? ORDER BY id ASC').all(organizationId) as Row[];

  const permissionById = new Map(permissionRows.map((p) => [String(p.id), { id: String(p.id), externalId: String(p.external_id), key: String(p.key), resource: String(p.resource), action: String(p.action), description: p.description === null ? null : String(p.description) }]));
  const roleById = new Map(roleRows.map((r) => [String(r.id), r]));

  const assignments = assignmentRows.map((a) => ({
    id: String(a.id),
    externalId: String(a.external_id),
    identityId: String(a.identity_id),
    roleId: String(a.role_id),
    scope: a.scope === null || a.scope === undefined ? null : String(a.scope),
    assignedAt: a.assigned_at === null || a.assigned_at === undefined ? null : String(a.assigned_at),
  }));

  const roles: PrivilegeModelRole[] = roleRows.map((role) => {
    const id = String(role.id);
    const permissionIds = json<string[]>(role.permission_ids, []);
    const roleAssignments = assignments.filter((a) => a.roleId === id);
    const userIds = [...new Set(roleAssignments.map((a) => a.identityId))].sort();
    return {
      id,
      externalId: role.external_id === null || role.external_id === undefined ? null : String(role.external_id),
      name: String(role.name),
      description: role.description === null || role.description === undefined ? null : String(role.description),
      lastUsedAt: role.last_used_at === null || role.last_used_at === undefined ? null : String(role.last_used_at),
      permissions: permissionIds.map((pid) => permissionById.get(pid)).filter((p): p is NonNullable<typeof p> => Boolean(p)),
      assignedUserCount: userIds.length,
      assignedUserIds: userIds,
    };
  });

  const users: PrivilegeModelUser[] = userRows.map((user) => {
    const id = String(user.id);
    const userAssignments = assignments.filter((a) => a.identityId === id);
    return {
      id,
      principal: String(user.principal),
      displayName: user.display_name === null || user.display_name === undefined ? null : String(user.display_name),
      email: user.email === null || user.email === undefined ? null : String(user.email),
      type: user.type as IdentityType,
      status: String(user.status),
      department: user.department === null || user.department === undefined ? null : String(user.department),
      lastActiveAt: user.last_active_at === null || user.last_active_at === undefined ? null : String(user.last_active_at),
      roles: userAssignments
        .map((assignment) => {
          const role = roleById.get(assignment.roleId);
          if (!role) return null;
          return { id: String(role.id), name: String(role.name), assignmentId: assignment.id, scope: assignment.scope, assignedAt: assignment.assignedAt };
        })
        .filter((value): value is NonNullable<typeof value> => Boolean(value)),
    };
  });

  const latestImport = listScanRuns(db, organizationId, { engine: 'privilege', limit: 1 })[0] ?? null;
  return {
    users,
    roles,
    permissions: [...permissionById.values()],
    assignments,
    counts: {
      users: users.length,
      roles: roles.length,
      permissions: permissionRows.length,
      assignments: assignments.length,
      disabledUsers: users.filter((u) => u.status === 'disabled').length,
      serviceAccounts: users.filter((u) => u.type === 'service').length,
      unassignedRoles: roles.filter((r) => r.assignedUserCount === 0).length,
      wildcardPermissions: [...permissionById.values()].filter((p) => p.resource === '*' || p.action === '*').length,
    },
    latestImport,
  };
}

