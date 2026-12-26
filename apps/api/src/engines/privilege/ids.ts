import { stableHash } from '@surface/shared';

/** Deterministic entity ids for PRIVILEGE entities, scoped to one organization. */
export function privilegeIdentityEntityId(organizationId: string, userId: string): string {
  return `idn_${stableHash(`${organizationId}|privilege|user|${userId}`)}`;
}

export function privilegeRoleEntityId(organizationId: string, roleId: string): string {
  return `rol_${stableHash(`${organizationId}|privilege|role|${roleId}`)}`;
}

export function privilegePermissionEntityId(organizationId: string, permissionId: string): string {
  return `prm_${stableHash(`${organizationId}|privilege|permission|${permissionId}`)}`;
}

export function privilegeAssignmentId(organizationId: string, assignmentId: string): string {
  return `asg_${stableHash(`${organizationId}|privilege|assignment|${assignmentId}`)}`;
}
