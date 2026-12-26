import { stableHash } from '@surface/shared';

/** Deterministic service entity id, scoped to one organization. */
export function serviceEntityId(organizationId: string, serviceExternalId: string): string {
  return `svc_${stableHash(`${organizationId}|attackmap|service|${serviceExternalId}`)}`;
}

/** Deterministic path identifier helper for UI links. */
export function pathAnchorId(pathId: string): string {
  return `attackmap-path-${pathId}`;
}
