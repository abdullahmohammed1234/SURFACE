import { normalizeLabel, stableHash } from '../util/hash.js';

export interface DedupKeyInput {
  category: string;
  /** Primary external identifier (CVE, OSV id, GHSA id). Falls back to a normalized title. */
  externalId?: string | null;
  /** Primary affected entity id or identifier. */
  primaryEntityId?: string | null;
  title: string;
}

/**
 * Build a stable duplicate-detection key. Two engines that report the same
 * weakness on the same entity produce the same key, so the Core can merge them
 * and keep both evidence sets.
 */
export function buildDedupKey(input: DedupKeyInput): string {
  const external = input.externalId ? normalizeLabel(input.externalId) : normalizeLabel(input.title);
  const entity = normalizeLabel(input.primaryEntityId ?? 'unknown');
  return `${input.category}:${stableHash(`${input.category}|${external}|${entity}`)}`;
}

export interface CorrelationKeyInput {
  /** External id of the underlying weakness, for example `CVE-2024-1234`. */
  externalId?: string | null;
  /** Entity that carries the weakness overlap. */
  entityId?: string | null;
  /** Fallback topic when no external id exists. */
  topic?: string | null;
}

/**
 * Build a correlation key. Findings with the same correlation key describe the
 * same underlying weakness and are collapsed during prioritization.
 * Returns null when there is not enough information to correlate safely.
 */
export function buildCorrelationKey(input: CorrelationKeyInput): string | null {
  if (!input.externalId) return null;
  const entity = input.entityId ? normalizeLabel(input.entityId) : '*';
  return `${normalizeLabel(input.externalId)}@${entity}`;
}
