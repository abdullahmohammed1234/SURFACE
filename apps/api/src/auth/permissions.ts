import type { MembershipRole } from '@surface/shared';

/** Permission keys used by the API. The same list is stored in the `permissions` table. */
export const PERMISSION_DEFINITIONS = [
  { key: 'organization:read', resource: 'organization', action: 'read', description: 'Read organization workspace settings' },
  { key: 'organization:manage', resource: 'organization', action: 'manage', description: 'Change organization settings and members' },
  { key: 'assets:read', resource: 'assets', action: 'read', description: 'Read assets' },
  { key: 'assets:write', resource: 'assets', action: 'write', description: 'Create and change assets' },
  { key: 'findings:read', resource: 'findings', action: 'read', description: 'Read findings and evidence' },
  { key: 'findings:triage', resource: 'findings', action: 'triage', description: 'Change finding workflow status' },
  { key: 'scans:run', resource: 'scans', action: 'run', description: 'Start authorized engine runs' },
  { key: 'audit:read', resource: 'audit', action: 'read', description: 'Read the audit log' },
] as const;

export type PermissionKey = (typeof PERMISSION_DEFINITIONS)[number]['key'];

/** Workspace role to permission mapping. Kept small and explicit. */
export const ROLE_PERMISSIONS: Record<MembershipRole, readonly PermissionKey[]> = {
  owner: PERMISSION_DEFINITIONS.map((p) => p.key),
  admin: [
    'organization:read',
    'organization:manage',
    'assets:read',
    'assets:write',
    'findings:read',
    'findings:triage',
    'scans:run',
    'audit:read',
  ],
  analyst: ['organization:read', 'assets:read', 'assets:write', 'findings:read', 'findings:triage', 'scans:run'],
  viewer: ['organization:read', 'assets:read', 'findings:read'],
};

export function roleHasPermission(role: MembershipRole, permission: PermissionKey): boolean {
  return ROLE_PERMISSIONS[role].includes(permission);
}
