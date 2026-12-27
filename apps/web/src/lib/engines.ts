/**
 * Shared engine identities. Each engine keeps the same layout and language but
 * carries a quiet accent hue, a short domain line and an evidence note so the
 * four workspaces stay recognisable without becoming four visual systems.
 */
export type EngineId = 'vulntrace' | 'privilege' | 'attackmap' | 'ghostprint';

export interface EngineMeta {
  id: EngineId;
  label: string;
  number: string;
  domain: string;
  tagline: string;
  evidence: string;
  /** Text color utility for the engine accent. */
  text: string;
  /** Border utility for the engine accent. */
  border: string;
  /** Soft background utility for the engine accent. */
  soft: string;
  /** Solid background utility for dots and rules. */
  solid: string;
}

export const ENGINE_META: Record<EngineId, EngineMeta> = {
  vulntrace: {
    id: 'vulntrace',
    label: 'VULNTRACE',
    number: '01',
    domain: 'Software supply chain',
    tagline: 'Know which dependencies expose you.',
    evidence: 'Verified advisory matches from OSV.dev. Risk priority is a heuristic, never a probability of compromise.',
    text: 'text-engine-vulntrace',
    border: 'border-engine-vulntrace/50',
    soft: 'bg-engine-vulntrace/10',
    solid: 'bg-engine-vulntrace',
  },
  privilege: {
    id: 'privilege',
    label: 'PRIVILEGE',
    number: '02',
    domain: 'Identity & access',
    tagline: 'See who can do what, and where access is risky.',
    evidence: 'Snapshot assignments and grants are verified facts. Access-risk findings are inferred and ask the owner to confirm.',
    text: 'text-engine-privilege',
    border: 'border-engine-privilege/50',
    soft: 'bg-engine-privilege/10',
    solid: 'bg-engine-privilege',
  },
  attackmap: {
    id: 'attackmap',
    label: 'ATTACKMAP',
    number: '03',
    domain: 'Infrastructure relationships',
    tagline: 'Map how exposure could travel.',
    evidence: 'Imported model relationships are declared facts. Analyzed paths are modeled possibilities, never confirmed attacks.',
    text: 'text-engine-attackmap',
    border: 'border-engine-attackmap/50',
    soft: 'bg-engine-attackmap/10',
    solid: 'bg-engine-attackmap',
  },
  ghostprint: {
    id: 'ghostprint',
    label: 'GHOSTPRINT',
    number: '04',
    domain: 'Digital exposure',
    tagline: 'Understand what your organization shows the outside world.',
    evidence: 'Observations come only from authorized imports and contact values are masked. Exposure findings are inferred, not proof of compromise.',
    text: 'text-engine-ghostprint',
    border: 'border-engine-ghostprint/50',
    soft: 'bg-engine-ghostprint/10',
    solid: 'bg-engine-ghostprint',
  },
};

export const ENGINE_ORDER: EngineId[] = ['vulntrace', 'privilege', 'attackmap', 'ghostprint'];

export function isEngineId(value: string): value is EngineId {
  return value === 'vulntrace' || value === 'privilege' || value === 'attackmap' || value === 'ghostprint';
}
