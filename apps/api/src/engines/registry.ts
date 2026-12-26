import type { EngineDescriptor, EngineId, SecurityEngine } from '@surface/shared';

/**
 * Engine registry. P0 registers the four engine contracts as descriptors and
 * provides no engine implementations yet. P1 adds implementations here.
 *
 * Keep this honest: `implementationStatus: 'contract_only'` means SURFACE does
 * not run the engine and will not show findings for it.
 */
export const ENGINE_DESCRIPTORS: EngineDescriptor[] = [
  {
    id: 'vulntrace',
    name: 'VULNTRACE',
    version: '0.1.0',
    description: 'Software supply-chain vulnerability intelligence from dependency manifests and OSV/NVD records.',
    capabilities: {
      categories: ['vulnerability'],
      relationshipTypes: ['depends_on', 'affects'],
      acceptsUserInput: true,
      usesExternalSources: true,
    },
    implementationStatus: 'contract_only',
  },
  {
    id: 'ghostprint',
    name: 'GHOSTPRINT',
    version: '0.1.0',
    description: 'Organizational digital exposure intelligence from authorized imported observations: public contact and metadata exposure, document metadata, domain/email configuration gaps and digital footprint discrepancies.',
    capabilities: {
      categories: ['identity_exposure', 'misconfiguration'],
      relationshipTypes: ['exposes', 'related_to'],
      acceptsUserInput: true,
      usesExternalSources: false,
    },
    implementationStatus: 'contract_only',
  },
  {
    id: 'privilege',
    name: 'PRIVILEGE',
    version: '0.1.0',
    description: 'Identity, access and permission intelligence: excessive permissions, risky grants and missing MFA.',
    capabilities: {
      categories: ['access_risk', 'misconfiguration'],
      relationshipTypes: ['member_of', 'can_access', 'grants', 'trusts', 'authenticates_to'],
      acceptsUserInput: true,
      usesExternalSources: false,
    },
    implementationStatus: 'contract_only',
  },
  {
    id: 'attackmap',
    name: 'ATTACKMAP',
    version: '0.1.0',
    description: 'Infrastructure relationship intelligence and bounded potential attack-path analysis over authorized imported infrastructure models, linked VULNTRACE findings and PRIVILEGE access facts.',
    capabilities: {
      categories: ['attack_path'],
      relationshipTypes: ['connects_to', 'hosts', 'depends_on', 'can_access', 'administers', 'trusts', 'exposes'],
      acceptsUserInput: true,
      usesExternalSources: false,
    },
    implementationStatus: 'contract_only',
  },
];

export class EngineRegistry {
  private readonly engines = new Map<EngineId, SecurityEngine<unknown>>();

  register<T>(engine: SecurityEngine<T>): void {
    if (this.engines.has(engine.id)) throw new Error(`Engine "${engine.id}" is already registered.`);
    this.engines.set(engine.id, engine as unknown as SecurityEngine<unknown>);
  }

  get(id: EngineId): SecurityEngine<unknown> | undefined {
    return this.engines.get(id);
  }

  listImplemented(): EngineId[] {
    return [...this.engines.keys()];
  }

  descriptors(): EngineDescriptor[] {
    return ENGINE_DESCRIPTORS.map((d) => ({
      ...d,
      implementationStatus: this.engines.has(d.id) ? 'implemented' : 'contract_only',
    }));
  }
}
