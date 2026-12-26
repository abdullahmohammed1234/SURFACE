import type { Severity } from '@surface/shared';
import type { PrivilegeDataset, PrivilegePermission, PrivilegeRole, PrivilegeUser } from './parser.js';

/**
 * PRIVILEGE rules. Every rule is explicit, deterministic and documented here.
 *
 * Verified facts (the uploaded snapshot) are separated from inferred risk:
 * a rule match is an inference from recorded grants. None of these rules
 * claims that a permission is "unnecessary"; recommendations ask the role or
 * policy owner to confirm and narrow access.
 *
 * Rules:
 * 1. wildcard_grant        A role grants a wildcard permission (resource "*" and/or action "*").
 * 2. sensitive_permission  A role grants a sensitive or destructive permission.
 * 3. broad_sensitive_grant A sensitive permission is assigned to at least 5 identities through one role.
 * 4. sod_conflict          One identity holds both sides of a defined conflicting duty pair.
 * 5. disabled_identity_access A disabled identity still holds permissions through role assignments.
 * 6. unassigned_role       A role has no assignment rows in the snapshot.
 * 7. dormant_role          A role's last_used_at is more than 90 days before the reference date.
 */

export type PrivilegeRuleCode =
  | 'wildcard_grant'
  | 'sensitive_permission'
  | 'broad_sensitive_grant'
  | 'sod_conflict'
  | 'disabled_identity_access'
  | 'unassigned_role'
  | 'dormant_role';

export const PRIVILEGE_RULE_META: Record<PrivilegeRuleCode, { name: string; description: string }> = {
  wildcard_grant: {
    name: 'Wildcard permission grant',
    description: 'A role grants a permission whose resource or action is "*". Wildcard grants cover every action in their scope and are rarely needed.',
  },
  sensitive_permission: {
    name: 'Sensitive or destructive permission',
    description:
      'A role grants a permission whose action is destructive (delete, destroy, drop, purge, admin, manage, grant, revoke, impersonate) or whose resource is sensitive (iam, roles, permissions, users, secrets, keys, kms, billing, payments, audit, logs) with a write, create, export or approval action.',
  },
  broad_sensitive_grant: {
    name: 'Broad sensitive grant',
    description: 'A sensitive or destructive permission is granted through one role to at least 5 identities. The rule shows blast radius; it does not prove each holder does not need the permission.',
  },
  sod_conflict: {
    name: 'Segregation-of-duties conflict',
    description:
      'One identity holds both sides of a defined conflicting duty pair: (payment initiation + payment approval), (access administration + audit-log deletion), or (access administration + secret reading). Duties may come from one or several roles.',
  },
  disabled_identity_access: {
    name: 'Disabled identity still holds access',
    description: 'A user whose imported status is "disabled" still has role assignments that grant at least one permission.',
  },
  unassigned_role: {
    name: 'Unassigned role',
    description: 'No assignment row in the imported snapshot references this role. The role may be used outside the snapshot.',
  },
  dormant_role: {
    name: 'Dormant role',
    description: 'The role last_used_at date is more than 90 days before the snapshot reference date. The role may still be required; confirm with its owner.',
  },
};

export const SENSITIVE_RESOURCES = new Set([
  'iam',
  'roles',
  'permissions',
  'users',
  'secrets',
  'keys',
  'kms',
  'billing',
  'payments',
  'audit',
  'logs',
]);

export const DESTRUCTIVE_ACTIONS = new Set(['delete', 'destroy', 'drop', 'purge', 'admin', 'manage', 'grant', 'revoke', 'impersonate']);

export const SENSITIVE_ACTIONS = new Set(['write', 'update', 'create', 'delete', 'admin', 'manage', 'grant', 'revoke', 'export', 'approve', 'impersonate']);

export const DORMANT_ROLE_DAYS = 90;
export const BROAD_SENSITIVE_GRANT_THRESHOLD = 5;

interface Capability {
  code: string;
  label: string;
  resources: string[];
  actions: string[];
}

export const SOD_CAPABILITIES: Record<string, Capability> = {
  payment_initiate: {
    code: 'payment_initiate',
    label: 'payment initiation',
    resources: ['payments', 'billing'],
    actions: ['create', 'write', 'charge', 'refund'],
  },
  payment_approve: {
    code: 'payment_approve',
    label: 'payment approval',
    resources: ['payments', 'billing'],
    actions: ['approve'],
  },
  manage_access: {
    code: 'manage_access',
    label: 'access administration',
    resources: ['iam', 'roles', 'permissions', 'users'],
    actions: ['write', 'admin', 'manage', 'grant', 'assign', 'update', 'create'],
  },
  erase_audit: {
    code: 'erase_audit',
    label: 'audit-log deletion',
    resources: ['audit', 'logs'],
    actions: ['delete', 'purge', 'write', 'manage'],
  },
  read_secrets: {
    code: 'read_secrets',
    label: 'secret reading',
    resources: ['secrets', 'keys'],
    actions: ['read', 'export', 'write', 'admin'],
  },
};

export interface SodPair {
  code: string;
  name: string;
  a: string;
  b: string;
  severity: Severity;
}

export const SOD_PAIRS: SodPair[] = [
  { code: 'payments_initiate_approve', name: 'payment initiation and payment approval', a: 'payment_initiate', b: 'payment_approve', severity: 'high' },
  { code: 'access_admin_audit_erase', name: 'access administration and audit-log deletion', a: 'manage_access', b: 'erase_audit', severity: 'high' },
  { code: 'access_admin_secret_read', name: 'access administration and secret reading', a: 'manage_access', b: 'read_secrets', severity: 'medium' },
];

/** A rule match before entity ids and evidence are attached. */
export interface PrivilegeRuleFinding {
  ruleCode: PrivilegeRuleCode;
  title: string;
  description: string;
  severity: Severity;
  confidence: number;
  /** Stable key of the finding subject, unique inside the rule. */
  subjectKey: string;
  primary: { kind: 'identity' | 'role'; externalId: string };
  /** Extra entities (permissions, roles) to attach to the finding. */
  extraEntities: Array<{ kind: 'permission' | 'role' | 'identity'; externalId: string }>;
  facts: Record<string, unknown>;
  recommendation: string;
}

export function isWildcardPermission(permission: Pick<PrivilegePermission, 'resource' | 'action'>): boolean {
  return permission.resource === '*' || permission.action === '*';
}

/** Explain why a non-wildcard permission is sensitive, or return null. */
export function sensitiveReason(permission: Pick<PrivilegePermission, 'resource' | 'action'>): string | null {
  if (isWildcardPermission(permission)) return null;
  const reasons: string[] = [];
  if (DESTRUCTIVE_ACTIONS.has(permission.action)) reasons.push(`action "${permission.action}" is destructive`);
  if (SENSITIVE_RESOURCES.has(permission.resource) && SENSITIVE_ACTIONS.has(permission.action)) {
    reasons.push(`resource "${permission.resource}" is sensitive and action "${permission.action}" can change or disclose it`);
  }
  return reasons.length > 0 ? reasons.join('; ') : null;
}

function capabilityMatches(permission: PrivilegePermission, capability: Capability): boolean {
  const resourceMatches = permission.resource === '*' || capability.resources.includes(permission.resource);
  const actionMatches = permission.action === '*' || capability.actions.includes(permission.action);
  return resourceMatches && actionMatches;
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/**
 * Evaluate all PRIVILEGE rules over a validated dataset. Deterministic output:
 * findings are sorted by severity, rule code and subject key.
 */
export function evaluatePrivilegeRules(dataset: PrivilegeDataset, maxFindings = 1000): { findings: PrivilegeRuleFinding[]; overflow: number; stats: Record<string, number> } {
  const permissionById = new Map(dataset.permissions.map((p) => [p.externalId, p]));
  const roleById = new Map(dataset.roles.map((r) => [r.externalId, r]));
  const assignmentsByRole = new Map<string, typeof dataset.assignments>();
  const assignmentsByUser = new Map<string, typeof dataset.assignments>();
  for (const assignment of dataset.assignments) {
    const forRole = assignmentsByRole.get(assignment.roleId) ?? [];
    forRole.push(assignment);
    assignmentsByRole.set(assignment.roleId, forRole);
    const forUser = assignmentsByUser.get(assignment.userId) ?? [];
    forUser.push(assignment);
    assignmentsByUser.set(assignment.userId, forUser);
  }
  const rolePermissions = new Map<string, PrivilegePermission[]>();
  for (const role of dataset.roles) {
    const list: PrivilegePermission[] = [];
    for (const permId of role.permissionIds) {
      const permission = permissionById.get(permId);
      if (permission) list.push(permission);
    }
    rolePermissions.set(role.externalId, list);
  }

  const findings: PrivilegeRuleFinding[] = [];
  const stats = {
    rulesEvaluated: 7,
    wildcardGrants: 0,
    sensitiveGrants: 0,
    broadSensitiveGrants: 0,
    sodConflicts: 0,
    disabledIdentityFindings: 0,
    unassignedRoles: 0,
    dormantRoles: 0,
  };

  const roleLabel = (role: PrivilegeRole): string => role.name || role.externalId;
  const userLabel = (user: PrivilegeUser): string => user.displayName || user.externalId;

  // Rules 1-3: role-level permission grants.
  for (const role of [...dataset.roles].sort((a, b) => a.externalId.localeCompare(b.externalId))) {
    const roleAssignments = assignmentsByRole.get(role.externalId) ?? [];
    const assignedIdentityIds = [...new Set(roleAssignments.map((a) => a.userId))].sort();
    const assignedCount = assignedIdentityIds.length;
    const perms = [...(rolePermissions.get(role.externalId) ?? [])].sort((a, b) => a.key.localeCompare(b.key));
    for (const permission of perms) {
      const permRef = { kind: 'permission' as const, externalId: permission.externalId };
      if (isWildcardPermission(permission)) {
        stats.wildcardGrants += 1;
        const fullWildcard = permission.resource === '*' && permission.action === '*';
        const severity: Severity = assignedCount === 0 ? 'low' : fullWildcard ? 'high' : 'medium';
        findings.push({
          ruleCode: 'wildcard_grant',
          title: `Role "${roleLabel(role)}" grants wildcard permission "${permission.key}"`,
          description:
            `Role "${roleLabel(role)}" (${role.externalId}) grants "${permission.key}". ` +
            (assignedCount === 0
              ? 'The role is not assigned to any identity in this snapshot, so the grant is latent.'
              : `The role is assigned to ${assignedCount} identit${assignedCount === 1 ? 'y' : 'ies'} (${assignedIdentityIds.slice(0, 8).join(', ')}${assignedCount > 8 ? ', …' : ''}).`) +
            ' A wildcard action covers every action in its scope; this is inferred risk from the recorded grant, not proof of misuse.',
          severity,
          confidence: 0.95,
          subjectKey: `${role.externalId}|${permission.externalId}`,
          primary: { kind: 'role', externalId: role.externalId },
          extraEntities: [permRef],
          facts: { role: { id: role.externalId, name: roleLabel(role) }, permissionKey: permission.key, permissionId: permission.externalId, assignedIdentityIds, assignedCount, fullWildcard },
          recommendation: `Review role "${roleLabel(role)}" and replace "${permission.key}" with the specific permissions the role needs. Confirm the change with the role owner before removal.`,
        });
        continue;
      }
      const reason = sensitiveReason(permission);
      if (!reason) continue;
      stats.sensitiveGrants += 1;
      const severity: Severity = assignedCount === 0 ? 'low' : 'high';
      findings.push({
        ruleCode: 'sensitive_permission',
        title: `Role "${roleLabel(role)}" grants sensitive permission "${permission.key}"`,
        description:
          `Role "${roleLabel(role)}" (${role.externalId}) grants "${permission.key}" because ${reason}. ` +
          (assignedCount === 0
            ? 'The role is not assigned to any identity in this snapshot, so the grant is latent.'
            : `The role is assigned to ${assignedCount} identit${assignedCount === 1 ? 'y' : 'ies'} (${assignedIdentityIds.slice(0, 8).join(', ')}${assignedCount > 8 ? ', …' : ''}).`) +
          ' The match is inferred from the recorded grant; confirm whether every holder needs it.',
        severity,
        confidence: 0.85,
        subjectKey: `${role.externalId}|${permission.externalId}`,
        primary: { kind: 'role', externalId: role.externalId },
        extraEntities: [permRef],
        facts: { role: { id: role.externalId, name: roleLabel(role) }, permissionKey: permission.key, permissionId: permission.externalId, reason, assignedIdentityIds, assignedCount },
        recommendation: `Confirm that every holder of role "${roleLabel(role)}" needs "${permission.key}". If not, remove the permission from the role or split it into a narrower role.`,
      });
      if (assignedCount >= BROAD_SENSITIVE_GRANT_THRESHOLD) {
        stats.broadSensitiveGrants += 1;
        findings.push({
          ruleCode: 'broad_sensitive_grant',
          title: `Sensitive permission "${permission.key}" is granted to ${assignedCount} identities through role "${roleLabel(role)}"`,
          description:
            `Role "${roleLabel(role)}" grants "${permission.key}" (${reason}) to ${assignedCount} identities, at or above the threshold of ${BROAD_SENSITIVE_GRANT_THRESHOLD}. ` +
            'This is a broad blast radius inferred from assignment evidence. It does not show that any specific holder does not need the permission.',
          severity: 'medium',
          confidence: 0.7,
          subjectKey: `${role.externalId}|${permission.externalId}`,
          primary: { kind: 'role', externalId: role.externalId },
          extraEntities: [permRef],
          facts: { role: { id: role.externalId, name: roleLabel(role) }, permissionKey: permission.key, permissionId: permission.externalId, assignedIdentityIds, assignedCount, threshold: BROAD_SENSITIVE_GRANT_THRESHOLD },
          recommendation: `Review the ${assignedCount} holders of "${permission.key}" through role "${roleLabel(role)}". Narrow the assignment where the business need is not documented.`,
        });
      }
    }
  }

  // Rule 4: segregation-of-duties conflicts per identity.
  for (const user of [...dataset.users].sort((a, b) => a.externalId.localeCompare(b.externalId))) {
    const userAssignments = assignmentsByUser.get(user.externalId) ?? [];
    if (userAssignments.length === 0) continue;
    const grants: Array<{ permission: PrivilegePermission; role: PrivilegeRole; assignmentId: string }> = [];
    for (const assignment of userAssignments) {
      const role = roleById.get(assignment.roleId);
      if (!role) continue;
      for (const permission of rolePermissions.get(role.externalId) ?? []) {
        grants.push({ permission, role, assignmentId: assignment.externalId });
      }
    }
    if (grants.length === 0) continue;
    for (const pair of SOD_PAIRS) {
      const capA = SOD_CAPABILITIES[pair.a];
      const capB = SOD_CAPABILITIES[pair.b];
      if (!capA || !capB) continue;
      const sideA = grants.filter((g) => capabilityMatches(g.permission, capA));
      const sideB = grants.filter((g) => capabilityMatches(g.permission, capB));
      if (sideA.length === 0 || sideB.length === 0) continue;
      stats.sodConflicts += 1;
      const describe = (side: typeof grants) =>
        side
          .map((g) => `"${g.permission.key}" via role "${roleLabel(g.role)}"`)
          .filter((value, index, all) => all.indexOf(value) === index)
          .slice(0, 6)
          .join(', ');
      const roleIds = [...new Set([...sideA, ...sideB].map((g) => g.role.externalId))].sort();
      const assignmentIds = [...new Set([...sideA, ...sideB].map((g) => g.assignmentId))].sort();
      findings.push({
        ruleCode: 'sod_conflict',
        title: `Identity "${userLabel(user)}" holds conflicting duties: ${pair.name}`,
        description:
          `Identity "${userLabel(user)}" (${user.externalId}) holds ${capA.label} through ${describe(sideA)} and ${capB.label} through ${describe(sideB)}. ` +
          `SURFACE classifies the pair "${pair.name}" as a segregation-of-duties conflict. This is an inferred risk from recorded assignments; confirm the conflict with the policy owner.`,
        severity: pair.severity,
        confidence: 0.8,
        subjectKey: `${user.externalId}|${pair.code}`,
        primary: { kind: 'identity', externalId: user.externalId },
        extraEntities: roleIds.map((roleId) => ({ kind: 'role' as const, externalId: roleId })),
        facts: {
          identity: { id: user.externalId, name: userLabel(user) },
          pair: { code: pair.code, name: pair.name },
          sideA: { capability: capA.label, grants: uniqueGrants(sideA) },
          sideB: { capability: capB.label, grants: uniqueGrants(sideB) },
          roleIds,
          assignmentIds,
        },
        recommendation: `Split duties so identity "${userLabel(user)}" does not hold both ${capA.label} and ${capB.label}. Move one duty to a different identity or role, and confirm the change with the policy owner.`,
      });
    }
  }

  // Rule 5: disabled identities that still hold permissions.
  for (const user of [...dataset.users].sort((a, b) => a.externalId.localeCompare(b.externalId))) {
    if (user.status !== 'disabled') continue;
    const userAssignments = assignmentsByUser.get(user.externalId) ?? [];
    if (userAssignments.length === 0) continue;
    const grants: Array<{ permission: PrivilegePermission; role: PrivilegeRole }> = [];
    for (const assignment of userAssignments) {
      const role = roleById.get(assignment.roleId);
      if (!role) continue;
      for (const permission of rolePermissions.get(role.externalId) ?? []) grants.push({ permission, role });
    }
    if (grants.length === 0) continue;
    stats.disabledIdentityFindings += 1;
    const hasWildcard = grants.some((g) => isWildcardPermission(g.permission));
    const hasSensitive = grants.some((g) => sensitiveReason(g.permission) !== null || isWildcardPermission(g.permission));
    const severity: Severity = hasWildcard ? 'high' : hasSensitive ? 'medium' : 'low';
    const permissionKeys = [...new Set(grants.map((g) => g.permission.key))].sort();
    const roles = [...new Map(userAssignments.map((a) => [a.roleId, { id: a.roleId, name: roleLabel(roleById.get(a.roleId) as PrivilegeRole) }])).values()];
    findings.push({
      ruleCode: 'disabled_identity_access',
      title: `Disabled identity "${userLabel(user)}" still holds ${permissionKeys.length} permission${permissionKeys.length === 1 ? '' : 's'}`,
      description:
        `The imported snapshot marks "${user.externalId}" as disabled, but ${userAssignments.length} assignment row(s) still give it ${permissionKeys.length} permission(s) through ${roles.length} role(s): ${permissionKeys.slice(0, 10).join(', ')}${permissionKeys.length > 10 ? ', …' : ''}. ` +
        'The assignments and status come from the uploaded file. Removing access is inferred as the least-privilege action; confirm the status in the source system first.',
      severity,
      confidence: 0.9,
      subjectKey: user.externalId,
      primary: { kind: 'identity', externalId: user.externalId },
      extraEntities: roles.map((role) => ({ kind: 'role' as const, externalId: role.id })),
      facts: { identity: { id: user.externalId, name: userLabel(user), status: user.status }, roles, permissionKeys, assignmentIds: userAssignments.map((a) => a.externalId).sort() },
      recommendation: `Remove the role assignment(s) from disabled identity "${userLabel(user)}" or confirm its status in the source system. Re-import the snapshot after the change.`,
    });
  }

  // Rules 6-7: role lifecycle.
  const referenceMs = Date.parse(dataset.referenceDate);
  const dormantCutoffMs = referenceMs - DORMANT_ROLE_DAYS * 24 * 60 * 60 * 1000;
  for (const role of [...dataset.roles].sort((a, b) => a.externalId.localeCompare(b.externalId))) {
    const roleAssignments = assignmentsByRole.get(role.externalId) ?? [];
    const perms = rolePermissions.get(role.externalId) ?? [];
    if (roleAssignments.length === 0) {
      stats.unassignedRoles += 1;
      findings.push({
        ruleCode: 'unassigned_role',
        title: `Role "${roleLabel(role)}" is not assigned to any identity`,
        description:
          `No assignment row in the imported snapshot references role "${roleLabel(role)}" (${role.externalId}). The role grants ${perms.length} permission(s). ` +
          'A role can be used outside this snapshot, so the finding recommends confirming ownership before removal.',
        severity: 'low',
        confidence: 0.95,
        subjectKey: role.externalId,
        primary: { kind: 'role', externalId: role.externalId },
        extraEntities: [],
        facts: { role: { id: role.externalId, name: roleLabel(role) }, permissionKeys: perms.map((p) => p.key).sort(), permissionCount: perms.length },
        recommendation: `Confirm with the role owner whether role "${roleLabel(role)}" is still needed. Remove it if unused, or include its assignments in the next import.`,
      });
    }
    if (role.lastUsedAt) {
      const lastUsedMs = Date.parse(role.lastUsedAt);
      if (!Number.isNaN(lastUsedMs) && lastUsedMs < dormantCutoffMs) {
        stats.dormantRoles += 1;
        const days = Math.floor((referenceMs - lastUsedMs) / (24 * 60 * 60 * 1000));
        const hasSensitive = perms.some((p) => isWildcardPermission(p) || sensitiveReason(p) !== null);
        findings.push({
          ruleCode: 'dormant_role',
          title: `Role "${roleLabel(role)}" was last used ${days} days before the reference date`,
          description:
            `The snapshot records last_used_at ${role.lastUsedAt.slice(0, 10)} for role "${roleLabel(role)}" (${role.externalId}), which is ${days} days before the reference date ${dataset.referenceDate.slice(0, 10)} (threshold: more than ${DORMANT_ROLE_DAYS} days). ` +
            `The role has ${roleAssignments.length} assignment(s) and ${perms.length} permission(s). Dormancy is inferred from the recorded last-use date; the role may still be required.`,
          severity: hasSensitive ? 'medium' : 'low',
          confidence: 0.8,
          subjectKey: role.externalId,
          primary: { kind: 'role', externalId: role.externalId },
          extraEntities: [],
          facts: { role: { id: role.externalId, name: roleLabel(role) }, lastUsedAt: role.lastUsedAt, referenceDate: dataset.referenceDate, daysSinceLastUse: days, thresholdDays: DORMANT_ROLE_DAYS, assignedCount: roleAssignments.length, permissionKeys: perms.map((p) => p.key).sort() },
          recommendation: `Confirm that role "${roleLabel(role)}" is still needed. Remove its permissions or the role if the last-use record is accurate and the owner agrees.`,
        });
      }
    }
  }

  const sorted = findings.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.ruleCode.localeCompare(b.ruleCode) ||
      a.subjectKey.localeCompare(b.subjectKey),
  );
  const selected = sorted.slice(0, maxFindings);
  return { findings: selected, overflow: sorted.length - selected.length, stats: { ...stats, ruleMatches: sorted.length } };
}

function uniqueGrants(grants: Array<{ permission: PrivilegePermission; role: PrivilegeRole; assignmentId: string }>): Array<{ permissionKey: string; roleId: string; roleName: string; assignmentId: string }> {
  const seen = new Set<string>();
  const list: Array<{ permissionKey: string; roleId: string; roleName: string; assignmentId: string }> = [];
  for (const grant of grants) {
    const key = `${grant.permission.key}|${grant.assignmentId}`;
    if (seen.has(key)) continue;
    seen.add(key);
    list.push({ permissionKey: grant.permission.key, roleId: grant.role.externalId, roleName: grant.role.name, assignmentId: grant.assignmentId });
  }
  return list.sort((a, b) => a.permissionKey.localeCompare(b.permissionKey) || a.roleId.localeCompare(b.roleId));
}

