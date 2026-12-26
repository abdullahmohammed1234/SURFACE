import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import type { AuthorizedScope, EntityRef, Finding, Relationship, RelationshipType } from '@surface/shared';
import { createMockOsv, LOCKFILE_V3_VULNERABLE } from './fixtures.js';
import { createTestContext, registerTestAccount, waitForScan } from './helpers.js';
import type { TestAccount, TestContext } from './helpers.js';
import { InfrastructureImportError, parseCsvTable, parseInfrastructureImport } from '../src/engines/attackmap/parser.js';
import {
  analyzeAttackPaths,
  attackmapRelationshipDedupKey,
  PATH_LIMITS,
} from '../src/engines/attackmap/paths.js';
import type { AnalyzerAsset, PathAnalysisInput } from '../src/engines/attackmap/paths.js';
import { AttackmapEngine } from '../src/engines/attackmap/engine.js';

const ACCESS_BUNDLE = {
  reference_date: '2026-06-30',
  asset_name: 'Acme access snapshot',
  users: [{ id: 'u_carol', name: 'Carol Ops', type: 'human', status: 'active' }],
  permissions: [
    { id: 'p_wild', key: 'billing:*' },
    { id: 'p_iam', key: 'iam:write' },
  ],
  roles: [{ id: 'r_admin', name: 'Wildcard Admin', permissions: ['p_wild', 'p_iam'] }],
  assignments: [{ id: 'a_carol', user: 'u_carol', role: 'r_admin' }],
};

function modelFor(storefrontAssetId: string, overrides: Record<string, unknown> = {}) {
  return {
    asset_name: 'Acme production model',
    assets: [
      {
        id: 'web-app',
        name: 'Customer Portal',
        type: 'web_application',
        environment: 'production',
        criticality: 'high',
        internet_exposed: true,
        description: 'Customer-facing portal',
        owner: 'team-web',
      },
      { id: 'internal-db', name: 'Payments DB', type: 'server', environment: 'production', criticality: 'critical' },
      { id: 'batch-worker', name: 'Batch Worker', type: 'server', environment: 'production', criticality: 'medium' },
    ],
    services: [
      { id: 'svc-public-api', name: 'Public API', service_type: 'api', host: 'web-app', port: 443, protocol: 'https', exposure: 'internet' },
    ],
    relationships: [
      { source: 'svc-public-api', destination: `asset:${storefrontAssetId}`, type: 'depends_on', provenance: 'CMDB export 2026-12-01' },
      { source: 'svc-public-api', destination: 'internal-db', type: 'depends_on', provenance: 'CMDB export 2026-12-01' },
      { source: 'web-app', destination: 'identity:u_carol', type: 'trusts', provenance: 'Application owner access note' },
      { source: 'web-app', destination: 'batch-worker', type: 'connects_to', provenance: 'Network diagram v3' },
      { source: 'batch-worker', destination: 'web-app', type: 'connects_to', provenance: 'Network diagram v3' },
    ],
    ...overrides,
  };
}

const CSV_HEADER =
  'record_type,id,name,asset_type,environment,criticality,internet_exposed,owner,description,service_type,host,port,protocol,exposure,source,destination,relationship_type,provenance';
const csvRow = (values: Record<string, string>) => CSV_HEADER.split(',').map((column) => values[column] ?? '').join(',');
const CSV_MODEL = [
  CSV_HEADER,
  csvRow({ record_type: 'asset', id: 'web-app', name: 'Customer Portal', asset_type: 'web_application', environment: 'production', criticality: 'high', internet_exposed: 'true', owner: 'team-web', description: 'Portal' }),
  csvRow({ record_type: 'asset', id: 'internal-db', name: 'Payments DB', asset_type: 'server', environment: 'production', criticality: 'critical', internet_exposed: 'false', description: 'DB' }),
  csvRow({ record_type: 'service', id: 'svc-public-api', name: 'Public API', service_type: 'api', host: 'web-app', port: '443', protocol: 'https', exposure: 'internet' }),
  csvRow({ record_type: 'relationship', source: 'web-app', destination: 'internal-db', relationship_type: 'connects_to', provenance: 'Network diagram v3' }),
].join('\n');

function expectImportError(fn: () => unknown): InfrastructureImportError {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(InfrastructureImportError);
    return error as InfrastructureImportError;
  }
  throw new Error('Expected an InfrastructureImportError.');
}

// ----------------------------- Parser tests --------------------------------

describe('ATTACKMAP infrastructure parser', () => {
  it('normalizes a JSON model and rejects ambiguous or malformed records', () => {
    const parsed = parseInfrastructureImport('infra.json', JSON.stringify(modelFor('asset_123')));
    expect(parsed.format).toBe('json');
    expect(parsed.assetName).toBe('Acme production model');
    expect(parsed.assets).toHaveLength(3);
    expect(parsed.assets.find((a) => a.externalId === 'internal-db')).toMatchObject({ criticality: 'critical', internetExposed: null, type: 'server' });
    expect(parsed.assets.find((a) => a.externalId === 'web-app')?.internetExposed).toBe(true);
    expect(parsed.services[0]).toMatchObject({ externalId: 'svc-public-api', serviceType: 'api', host: 'web-app', port: 443, protocol: 'https', exposure: 'internet' });
    expect(parsed.relationships).toHaveLength(5);

    const base = () => JSON.parse(JSON.stringify(modelFor('asset_123'))) as Record<string, unknown>;
    const raw = (doc: Record<string, unknown>, index = 0) => (doc.assets as Array<Record<string, unknown>>)[index]!;
    const rel = (doc: Record<string, unknown>, index = 0) => (doc.relationships as Array<Record<string, unknown>>)[index]!;

    expectImportError(() => parseInfrastructureImport('infra.txt', JSON.stringify(modelFor('a'))));
    expectImportError(() => parseInfrastructureImport('infra.json', '{not json'));
    const unknownTop = base();
    unknownTop.extra = 1;
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(unknownTop)));
    const unknownField = base();
    raw(unknownField).nickname = 'x';
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(unknownField)));
    const missingId = base();
    delete raw(missingId).id;
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(missingId)));
    const badType = base();
    raw(badType).type = 'mainframe';
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(badType)));
    const badExposure = base();
    raw(badExposure).internet_exposed = 'maybe';
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(badExposure)));
    const dupAsset = base();
    (dupAsset.assets as Array<Record<string, unknown>>).push({ id: 'WEB-APP', name: 'Duplicate', type: 'server' });
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(dupAsset)));
    const dupService = base();
    (dupService.services as Array<Record<string, unknown>>).push({ id: 'WEB-APP', name: 'Collides with asset', service_type: 'api', host: 'web-app' });
    // collides with an asset id, but case differs from service rule; make exact collision explicit
    expect(() => parseInfrastructureImport('infra.json', JSON.stringify(dupService))).toThrow(InfrastructureImportError);
    const collide = base();
    (collide.services as Array<Record<string, unknown>>).push({ id: 'web-app', name: 'Collides', service_type: 'api', host: 'web-app' });
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(collide)));
    const unknownHost = base();
    (unknownHost.services as Array<Record<string, unknown>>)[0]!.host = 'ghost-asset';
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(unknownHost)));
    const badPort = base();
    (badPort.services as Array<Record<string, unknown>>)[0]!.port = 70000;
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(badPort)));
    const badServiceType = base();
    (badServiceType.services as Array<Record<string, unknown>>)[0]!.service_type = 'API Service!';
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(badServiceType)));
    const missingProvenance = base();
    delete rel(missingProvenance).provenance;
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(missingProvenance)));
    const badRelType = base();
    rel(badRelType).type = 'runs_on';
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(badRelType)));
    const unknownLocal = base();
    rel(unknownLocal).source = 'no-such-asset';
    const unknownError = expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(unknownLocal)));
    expect(unknownError.issues.some((issue) => /does not match an asset or service id/.test(issue.message))).toBe(true);
    const selfLoop = base();
    rel(selfLoop).source = 'web-app';
    rel(selfLoop).destination = 'web-app';
    rel(selfLoop).type = 'connects_to';
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(selfLoop)));
    const dupRel = base();
    (dupRel.relationships as Array<Record<string, unknown>>).push({ ...rel(dupRel) });
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(dupRel)));
    const hostsWrong = base();
    rel(hostsWrong).type = 'hosts';
    rel(hostsWrong).source = 'web-app';
    rel(hostsWrong).destination = 'internal-db';
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(hostsWrong)));
    const noAssets = base();
    noAssets.assets = [];
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(noAssets)));
    expectImportError(() => parseInfrastructureImport('infra.json', '   '));
    const tooMany = base();
    tooMany.assets = Array.from({ length: 1001 }, (_, i) => ({ id: `a${i}`, name: `A ${i}`, type: 'server' }));
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(tooMany)));
  });

  it('accepts cross-engine prefixed references and rejects unknown prefixes', () => {
    const doc = modelFor('asset_123');
    doc.relationships.push({ source: 'web-app', destination: 'identity:u_carol', type: 'trusts', provenance: 'x' } as never);
    // duplicate relationship rejected
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(doc)));
    const withRefs = JSON.parse(JSON.stringify(modelFor('asset_123'))) as { relationships: Array<Record<string, unknown>> };
    withRefs.relationships = [
      { source: 'svc-public-api', destination: 'service:svc-other', type: 'depends_on', provenance: 'svc map' },
      { source: 'web-app', destination: 'package:pkg:npm/lodash@4.17.20', type: 'depends_on', provenance: 'owner note' },
      { source: 'web-app', destination: 'role:r_admin', type: 'trusts', provenance: 'owner note' },
    ];
    const parsed = parseInfrastructureImport('infra.json', JSON.stringify(withRefs));
    expect(parsed.relationships.map((r) => r.destination)).toEqual(['service:svc-other', 'package:pkg:npm/lodash@4.17.20', 'role:r_admin']);
    const badPrefix = JSON.parse(JSON.stringify(withRefs)) as { relationships: Array<Record<string, unknown>> };
    badPrefix.relationships[0]!.destination = 'url:https://example.com';
    // "url" is not a recognised prefix, so this is treated as a local id and rejected
    expectImportError(() => parseInfrastructureImport('infra.json', JSON.stringify(badPrefix)));
  });

  it('parses a CSV bundle and rejects malformed CSV structure', () => {
    const parsed = parseInfrastructureImport('infra.csv', CSV_MODEL);
    expect(parsed.format).toBe('csv');
    expect(parsed.assets).toHaveLength(2);
    expect(parsed.services[0]).toMatchObject({ externalId: 'svc-public-api', exposure: 'internet', port: 443 });
    expect(parsed.relationships[0]).toMatchObject({ source: 'web-app', destination: 'internal-db', type: 'connects_to', provenance: 'Network diagram v3' });
    expect(parsed.warnings.join(' ')).toContain('asset_name');

    const withQuoted = CSV_MODEL.replace('Customer Portal', '"Customer, Portal"');
    expect(parseInfrastructureImport('infra.csv', withQuoted).assets[0]?.name).toBe('Customer, Portal');
    expect(() => parseCsvTable('a,b\n"unterminated,1')).toThrow(InfrastructureImportError);
    expectImportError(() => parseInfrastructureImport('infra.csv', 'record_type,id,name\nasset,a1,A1'));
    expectImportError(() => parseInfrastructureImport('infra.csv', 'record_type,id,id\nasset,a1,x'));
    expectImportError(() => parseInfrastructureImport('infra.csv', 'record_type,id,bogus\nasset,a1,x'));
    expectImportError(() => parseInfrastructureImport('infra.csv', 'record_type,id,asset_type,service_type\nasset,a1,server,api'));
    expectImportError(() => parseInfrastructureImport('infra.csv', 'record_type,id,asset_type\nwidget,w1,server'));
    expectImportError(() => parseInfrastructureImport('infra.csv', 'record_type,id,asset_type\nasset,a1,server,extra'));
    expectImportError(() => parseInfrastructureImport('infra.csv', 'record_type,id,name\nasset,a1'));
  });

  it('rejects remote URLs as scope targets', () => {
    const engine = new AttackmapEngine();
    const scope = (value: string): AuthorizedScope => ({
      scopeId: 's',
      authorizedByUserId: 'u',
      authorizedAt: new Date().toISOString(),
      authorizationRef: 'ref',
      targets: [{ kind: 'infrastructure_model', value }],
    });
    expect(engine.validateScope(scope('infra.json')).valid).toBe(true);
    const url = engine.validateScope(scope('https://example.com/infra.json'));
    expect(url.valid).toBe(false);
    expect(url.reasons.join(' ')).toContain('Remote URLs are not accepted');
  });
});

// ------------------------------ Path unit tests ----------------------------

function syntheticAsset(id: string, overrides: Partial<AnalyzerAsset> = {}): AnalyzerAsset {
  return {
    id,
    name: id,
    type: 'server',
    criticality: 'low',
    context: { internetExposed: false, privileged: false, businessImpact: null, notes: null },
    ...overrides,
  };
}

function syntheticRel(id: string, type: RelationshipType, from: EntityRef, to: EntityRef, dedupKey?: string): Relationship {
  return {
    id,
    organizationId: 'org_synthetic',
    type,
    from,
    to,
    verification: 'verified',
    knowledge: 'fact',
    confidence: 0.95,
    evidenceIds: [],
    hypothetical: false,
    dedupKey: dedupKey ?? attackmapRelationshipDedupKey(type, from, to),
    attributes: { source: 'attackmap_import', provenance: `test ${id}` },
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
  };
}

function vulnFinding(id: string, entity: EntityRef, severity: Finding['severity'] = 'high'): Finding {
  return {
    id,
    organizationId: 'org_synthetic',
    category: 'vulnerability',
    title: `Vulnerability in ${entity.label ?? entity.id}`,
    description: 'test finding',
    severity,
    confidence: 1,
    verification: 'verified',
    knowledge: 'fact',
    source: { engine: 'vulntrace', source: 'osv.dev', engineVersion: '0.1.0', collectedAt: '2026-01-01T00:00:00.000Z' },
    affectedEntities: [entity],
    evidenceIds: [],
    detectedAt: '2026-01-01T00:00:00.000Z',
    status: 'open',
    remediationId: null,
    dedupKey: `fnd:${id}`,
    correlationKey: null,
    scanRunId: null,
    tags: [],
    riskAssessmentId: null,
    exposureChainIds: [],
    details: {},
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
  };
}

function syntheticInput(partial: Partial<PathAnalysisInput>): PathAnalysisInput {
  return {
    organizationId: 'org_synthetic',
    assets: [],
    services: [],
    identities: [],
    roles: [],
    permissions: [],
    relationships: [],
    findings: [],
    entityContext: {},
    ...partial,
  };
}

describe('ATTACKMAP path analysis', () => {
  it('enforces max depth and finds a bounded chain only when it fits', () => {
    const entry: EntityRef = { kind: 'asset', id: 'e', label: 'entry' };
    const m1: EntityRef = { kind: 'asset', id: 'm1', label: 'm1' };
    const m2: EntityRef = { kind: 'asset', id: 'm2', label: 'm2' };
    const target: EntityRef = { kind: 'asset', id: 't', label: 'target' };
    const base = syntheticInput({
      assets: [
        syntheticAsset('e', { criticality: 'high', context: { internetExposed: true, privileged: false, businessImpact: null, notes: null } }),
        syntheticAsset('m1', { criticality: 'low' }),
        syntheticAsset('m2', { criticality: 'medium' }),
        syntheticAsset('t', { criticality: 'critical' }),
      ],
      relationships: [
        syntheticRel('r1', 'connects_to', entry, m1),
        syntheticRel('r2', 'connects_to', m1, m2),
        syntheticRel('r3', 'connects_to', m2, target),
      ],
    });
    expect(analyzeAttackPaths(base, {}).paths.filter((p) => p.destination.id === 't')).toHaveLength(1);
    const shallow = analyzeAttackPaths({ ...base, limits: { maxDepth: 2 } });
    expect(shallow.paths.filter((p) => p.destination.id === 't')).toHaveLength(0);
    expect(shallow.limits.maxDepth).toBe(2);
    // Missing conditions: no finding supports a sensitive-asset path.
    const path = analyzeAttackPaths(base).paths.find((p) => p.destination.id === 't')!;
    expect(path.pathType).toBe('exposed_to_sensitive_asset');
    expect(path.status).toBe('incomplete');
    expect(path.verification).toBe('hypothetical');
    expect(path.missingConditions.length).toBeGreaterThan(0);
    expect(path.verification).not.toBe('verified');
    expect(path.assessment.algorithmVersion).toBe('surface-risk-0.2');
    expect(path.disclaimer).toContain('does not prove compromise');
  });

  it('handles cycles, duplicate edges and duplicate paths without looping', () => {
    const e: EntityRef = { kind: 'asset', id: 'e', label: 'entry' };
    const m: EntityRef = { kind: 'asset', id: 'm', label: 'm' };
    const t: EntityRef = { kind: 'asset', id: 't', label: 'target' };
    const r1 = syntheticRel('r1', 'connects_to', e, m);
    const r2 = syntheticRel('r2', 'connects_to', m, e);
    const r3 = syntheticRel('r3', 'connects_to', m, t);
    const duplicate = syntheticRel('r4', 'connects_to', e, m, r1.dedupKey);
    const input = syntheticInput({
      assets: [
        syntheticAsset('e', { criticality: 'high', context: { internetExposed: true, privileged: false, businessImpact: null, notes: null } }),
        syntheticAsset('m'),
        syntheticAsset('t', { criticality: 'critical' }),
      ],
      relationships: [r1, r2, r3, duplicate],
    });
    const result = analyzeAttackPaths(input);
    const targetPaths = result.paths.filter((p) => p.destination.id === 't');
    expect(targetPaths).toHaveLength(1);
    expect(targetPaths[0]?.nodes.map((n) => n.id)).toEqual(['e', 'm', 't']);
    expect(targetPaths[0]?.pathLength).toBe(2);
    expect(result.truncated).toBe(false);
    // Deterministic: the same input returns the same ordered path ids.
    expect(analyzeAttackPaths(input).paths.map((p) => p.pathId)).toEqual(result.paths.map((p) => p.pathId));
  });

  it('never invents an edge: no relationship or path to a vulnerable package means no path', () => {
    const pkg: EntityRef = { kind: 'software_package', id: 'pkg:npm/lodash@4.17.20', label: 'lodash@4.17.20' };
    const finding = vulnFinding('f_lodash', pkg, 'high');
    const asset = syntheticAsset('e', { criticality: 'high', context: { internetExposed: true, privileged: false, businessImpact: null, notes: null } });
    const result = analyzeAttackPaths(syntheticInput({ assets: [asset], findings: [finding], entityContext: {} }));
    expect(result.paths).toHaveLength(0);

    // Add a finding on the asset but no edge: still no path.
    const assetFinding = { ...vulnFinding('f_asset', { kind: 'asset', id: 'e', label: 'e' }, 'high') };
    const noEdge = analyzeAttackPaths(syntheticInput({ assets: [asset], findings: [finding, assetFinding], entityContext: {} }));
    expect(noEdge.paths).toHaveLength(0);
  });

  it('creates a potential, not verified, vulnerability path only with a real dependency chain', () => {
    const entry: EntityRef = { kind: 'service', id: 'svc', label: 'svc' };
    const app: EntityRef = { kind: 'asset', id: 'app', label: 'app' };
    const pkg: EntityRef = { kind: 'software_package', id: 'pkg:lodash', label: 'lodash@4.17.20' };
    const finding = vulnFinding('f_lodash', pkg, 'high');
    const input = syntheticInput({
      assets: [syntheticAsset('app', { criticality: 'high' })],
      services: [{ id: 'svc', externalId: 'svc', name: 'svc', serviceType: 'api', hostAssetId: 'app', port: 443, protocol: 'https', exposure: 'internet', description: null }],
      relationships: [
        syntheticRel('r_dep', 'depends_on', entry, app),
        syntheticRel('r_pkg', 'depends_on', app, pkg),
      ],
      findings: [finding],
      entityContext: {},
    });
    const result = analyzeAttackPaths(input);
    const path = result.paths.find((p) => p.pathType === 'exposed_to_vulnerability')!;
    expect(path).toBeDefined();
    expect(path.status).toBe('potential');
    expect(path.verification).toBe('inferred');
    expect(path.supportingFindings[0]?.findingId).toBe('f_lodash');
    expect(path.edges.map((edge) => edge.type)).toEqual(['depends_on', 'depends_on']);
    expect(path.nodes.map((node) => node.id)).toEqual(['svc', 'app', 'pkg:lodash']);
    expect(path.missingConditions).toEqual([]);
    expect(path.assessment.factors.some((f) => f.code === 'path_context' && f.value === 0)).toBe(true);
    expect(path.remediation.some((r) => r.action === 'fix_vulnerability' && r.targetId === 'f_lodash')).toBe(true);
  });

  it('bounds path count and expansions with explicit limits', () => {
    const assets: AnalyzerAsset[] = [];
    const relationships: Relationship[] = [];
    const entryRef: EntityRef = { kind: 'asset', id: 'entry', label: 'entry' };
    assets.push(syntheticAsset('entry', { criticality: 'high', context: { internetExposed: true, privileged: false, businessImpact: null, notes: null } }));
    for (let i = 0; i < 12; i += 1) {
      const ref: EntityRef = { kind: 'asset', id: `t${i}`, label: `t${i}` };
      assets.push(syntheticAsset(`t${i}`, { criticality: 'critical' }));
      relationships.push(syntheticRel(`r${i}`, 'connects_to', entryRef, ref));
    }
    const input = syntheticInput({ assets, relationships });
    const full = analyzeAttackPaths(input);
    expect(full.paths.length).toBeLessThanOrEqual(PATH_LIMITS.maxPaths);
    const limited = analyzeAttackPaths(input, {});
    void limited;
    const capped = analyzeAttackPaths(syntheticInput({ ...input, limits: { maxPathsPerEntry: 3 } }));
    expect(capped.paths).toHaveLength(3);
    expect(capped.limitedEntries).toBeGreaterThanOrEqual(1);
    const oneExpansion = analyzeAttackPaths(syntheticInput({ ...input, limits: { maxExpansions: 5 } }));
    expect(oneExpansion.expansions).toBeLessThanOrEqual(5);
    expect(oneExpansion.truncated).toBe(true);
    expect(oneExpansion.paths.length).toBeLessThan(full.paths.length);
  });

  it('stays fast on a large synthetic graph and never exceeds the expansion limit', () => {
    const assets: AnalyzerAsset[] = [];
    const relationships: Relationship[] = [];
    const entryRef: EntityRef = { kind: 'asset', id: 'n0', label: 'n0' };
    assets.push(syntheticAsset('n0', { criticality: 'low', context: { internetExposed: true, privileged: false, businessImpact: null, notes: null } }));
    const width = 3;
    const depth = 5;
    let previous: EntityRef[] = [entryRef];
    let counter = 0;
    for (let level = 1; level <= depth; level += 1) {
      const next: EntityRef[] = [];
      for (let j = 0; j < width ** level && counter < 350; j += 1) {
        counter += 1;
        const id = `n${counter}`;
        assets.push(syntheticAsset(id, { criticality: level === depth ? 'critical' : 'low' }));
        const ref: EntityRef = { kind: 'asset', id, label: id };
        next.push(ref);
      }
      for (const from of previous) {
        for (const to of next.slice(0, 12)) {
          relationships.push(syntheticRel(`r_${from.id}_${to.id}`, 'connects_to', from, to));
        }
      }
      previous = next;
    }
    const started = Date.now();
    const result = analyzeAttackPaths(syntheticInput({ assets, relationships }));
    const elapsed = Date.now() - started;
    expect(elapsed).toBeLessThan(2500);
    expect(result.expansions).toBeLessThanOrEqual(PATH_LIMITS.maxExpansions);
    expect(result.paths.length).toBeLessThanOrEqual(PATH_LIMITS.maxPaths);
  });
});

// ------------------------------ API journey --------------------------------

describe('ATTACKMAP API, cross-engine integration, what-if and reports', () => {
  let ctx: TestContext;
  let account: TestAccount;
  let storefrontAssetId: string;
  let lodashFindingId: string;

  async function importModel(content: string, filename = 'infra.json', agent = account.agent) {
    const submit = await agent.post('/api/v1/scans').send({ engine: 'attackmap', filename, content });
    expect(submit.status).toBe(202);
    const scanId = submit.body.scan.id as string;
    const status = await waitForScan(ctx.db, scanId);
    return { scanId, status };
  }

  type PathFindingItem = {
    id: string;
    status: string;
    dedupKey: string;
    updatedAt: string;
    category: string;
    source: { engine: string };
    assessment: { score: number } | null;
    details: {
      pathId?: string;
      pathState?: string;
      autoResolved?: boolean;
      supportingFindings?: Array<{ findingId: string; engine: string; confidence: number }>;
    };
  };
  type LivePathItem = {
    pathId: string;
    dedupKey: string;
    pathType: string;
    entry: { id: string };
    destination: { id: string };
    supportingFindings: Array<{ findingId: string; engine: string }>;
    persistedFindingId: string | null;
    persistedFindingStatus: string | null;
    assessment: { score: number };
  };
  async function pathFindingItems(agent = account.agent): Promise<PathFindingItem[]> {
    return (await agent.get('/api/v1/findings?engine=attackmap&limit=500')).body.items as PathFindingItem[];
  }
  async function livePaths(agent = account.agent): Promise<LivePathItem[]> {
    return (await agent.get('/api/v1/attackmap/paths')).body.paths as LivePathItem[];
  }
  async function reconcileAudits(agent = account.agent) {
    return ((await agent.get('/api/v1/audit-logs?limit=500')).body.items as Array<{ action: string; metadata: Record<string, unknown> }>).filter(
      (entry) => entry.action === 'attackmap.reconciled',
    );
  }
  async function expectPersistedMatchesLive(agent = account.agent) {
    const live = await livePaths(agent);
    const findings = await pathFindingItems(agent);
    const open = findings.filter((finding) => finding.status === 'open');
    expect(open.map((finding) => finding.dedupKey).sort()).toEqual(live.map((path) => path.dedupKey).sort());
    expect(open).toHaveLength(live.length);
    for (const path of live) {
      expect(path.persistedFindingId).not.toBeNull();
      expect(path.persistedFindingStatus).toBe('open');
      const persisted = open.find((finding) => finding.id === path.persistedFindingId);
      expect(persisted?.details.pathId).toBe(path.pathId);
      expect(persisted?.details.pathState).toBe('current');
    }
    return { live, findings, open };
  }

  beforeEach(async () => {
    const mock = createMockOsv();
    ctx = createTestContext({}, { vulntrace: { fetchImpl: mock.fetchImpl, retryDelayMs: 0 } });
    account = await registerTestAccount(ctx.app, 'Lead Analyst', 'Attackmap Org');

    const vuln = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3_VULNERABLE) });
    expect(vuln.status).toBe(202);
    const vulnScanId = vuln.body.scan.id as string;
    expect(await waitForScan(ctx.db, vulnScanId)).toBe('completed');
    storefrontAssetId = (await account.agent.get(`/api/v1/scans/${vulnScanId}`)).body.scan.summary.assetId as string;

    const access = await account.agent.post('/api/v1/scans').send({ engine: 'privilege', filename: 'access.json', content: JSON.stringify(ACCESS_BUNDLE) });
    expect(access.status).toBe(202);
    const privilegeScanId = access.body.scan.id as string;
    expect(await waitForScan(ctx.db, privilegeScanId)).toBe('completed');

    const lodash = (await account.agent.get('/api/v1/findings?engine=vulntrace&limit=200')).body.items.find(
      (f: { details: { package?: { name?: string } } }) => f.details.package?.name === 'lodash',
    );
    lodashFindingId = lodash.id as string;
  });

  afterEach(() => {
    ctx.close();
  });

  it('imports a JSON model, links VULNTRACE and PRIVILEGE evidence and produces ranked potential paths', async () => {
    const { scanId, status } = await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    expect(status).toBe('completed');
    const scan = (await account.agent.get(`/api/v1/scans/${scanId}`)).body.scan;
    expect(scan.engine).toBe('attackmap');
    expect(scan.summary.coverage.complete).toBe(true);
    expect(scan.summary.fileHash).toMatch(/^[a-f0-9]{64}$/);
    expect(scan.summary.counts).toMatchObject({ assets: 3, services: 1, paths: 12 });
    expect(scan.summary.counts.relationships).toBe(6); // 5 declared + 1 hosts edge derived from the service host
    expect(scan.stats.pathsPotential).toBe(10);
    expect(scan.stats.pathsIncomplete).toBe(2);
    expect(scan.summary.warnings.join(' ')).toContain('3 asset(s) created');
    expect(scan.summary.errors).toEqual([]);

    // Scan engine filters include ATTACKMAP.
    expect((await account.agent.get('/api/v1/scans?engine=attackmap')).body.items.map((s: { id: string }) => s.id)).toEqual([scanId]);
    expect((await account.agent.get(`/api/v1/scans/${scanId}/packages`)).status).toBe(400);

    // Model endpoint.
    const modelRes = await account.agent.get('/api/v1/attackmap/model');
    expect(modelRes.status).toBe(200);
    const model = modelRes.body;
    expect(model.assets).toHaveLength(3);
    expect(model.services).toHaveLength(1);
    expect(model.services[0]).toMatchObject({ externalId: 'svc-public-api', hostAssetId: model.assets.find((a: { externalId: string }) => a.externalId === 'web-app').assetId });
    expect(model.counts.relationships).toBe(6);
    expect(model.counts.internetExposedAssets).toBe(1);
    expect(model.counts.internetExposedServices).toBe(1);
    expect(model.counts.relationshipsByType).toMatchObject({ depends_on: 2, trusts: 1, connects_to: 2, hosts: 1 });
    expect(model.latestImport.id).toBe(scanId);
    expect(model.rules.pathRulesVersion).toBe('attackmap-paths-0.1');
    const webAsset = model.assets.find((a: { externalId: string }) => a.externalId === 'web-app');
    expect(webAsset).toMatchObject({ internetExposed: true, effectiveInternetExposed: true, criticality: 'high', owner: 'team-web', sourceFile: 'infra.json' });
    expect(webAsset.sourceHash).toMatch(/^[a-f0-9]{64}$/);
    const graph = model.graph as { nodes: Array<{ kind: string }>; edges: Array<{ type: string; attributes: Record<string, string>; evidenceIds: string[] }> };
    expect(graph.nodes.some((n) => n.kind === 'service')).toBe(true);
    const importedEdges = graph.edges.filter((e) => e.attributes.source === 'attackmap_import');
    expect(importedEdges).toHaveLength(6);
    expect(importedEdges.every((e) => e.evidenceIds.length > 0 && e.type !== undefined)).toBe(true);
    const trustEdge = graph.edges.find((e) => e.type === 'trusts')!;
    expect(trustEdge.attributes).toMatchObject({ source: 'attackmap_import', provenance: 'Application owner access note' });
    expect(trustEdge.attributes.importHash).toBe(scan.summary.fileHash);

    // Live path analysis: ranked, typed, deterministic, and never verified.
    const pathsRes = await account.agent.get('/api/v1/attackmap/paths');
    expect(pathsRes.status).toBe(200);
    const live = pathsRes.body;
    expect(live.simulation).toBe(false);
    expect(live.paths).toHaveLength(12);
    expect(live.summary.total).toBe(12);
    expect(live.summary.byType).toEqual({
      exposed_to_vulnerability: 8,
      exposed_to_sensitive_asset: 2,
      exposed_to_privilege: 1,
      identity_to_privileged_resource: 1,
    });
    expect(live.summary.byStatus).toEqual({ potential: 10, incomplete: 2 });
    expect(live.summary.byVerification).toEqual({ inferred: 10, hypothetical: 2 });
    const scores = live.paths.map((p: { assessment: { score: number } }) => p.assessment.score);
    expect([...scores].sort((a, b) => b - a)).toEqual(scores);
    expect(live.paths.every((p: { verification: string }) => p.verification !== 'verified')).toBe(true);
    expect(live.paths.every((p: { persistedFindingId: string | null }) => typeof p.persistedFindingId === 'string')).toBe(true);
    expect(live.paths.every((p: { assessment: { algorithmVersion: string } }) => p.assessment.algorithmVersion === 'surface-risk-0.2')).toBe(true);
    // Same stored model -> identical paths and ids.
    expect((await account.agent.get('/api/v1/attackmap/paths')).body.paths.map((p: { pathId: string }) => p.pathId)).toEqual(live.paths.map((p: { pathId: string }) => p.pathId));

    // Priority path: internet-exposed web-app -> trusted identity -> privileged role.
    const privilegePath = live.paths.find((p: { pathType: string; entry: { id: string } }) => p.pathType === 'exposed_to_privilege' && p.entry.id === webAsset.assetId);
    expect(privilegePath).toBeDefined();
    expect(privilegePath.verification).toBe('inferred');
    expect(privilegePath.status).toBe('potential');
    expect(privilegePath.edges.map((e: { type: string }) => e.type)).toEqual(['trusts', 'member_of']);
    expect(privilegePath.edges[0].provenance).toBe('Application owner access note');
    expect(privilegePath.edges[0].verification).toBe('verified');
    expect(privilegePath.supportingFindings.some((f: { ruleCode: string }) => f.ruleCode === 'wildcard_grant')).toBe(true);
    expect(privilegePath.supportingFindings.every((f: { engine: string }) => f.engine === 'privilege')).toBe(true);
    expect(privilegePath.category).toBeUndefined();
    expect(privilegePath.context.privileged).toBe(true);
    expect(privilegePath.context.internetExposed).toBe(true);
    expect(privilegePath.assessment.score).toBeGreaterThan(0);

    // VULNTRACE-linked path: service -> VULNTRACE asset -> vulnerable package, with advisory and fixed version.
    const vulnPath = live.paths.find(
      (p: { pathType: string; entry: { kind: string }; destination: { id: string } }) => p.pathType === 'exposed_to_vulnerability' && p.entry.kind === 'service' && p.destination.id.includes('lodash'),
    );
    expect(vulnPath).toBeDefined();
    expect(vulnPath.entry.kind).toBe('service');
    expect(vulnPath.edges.map((e: { type: string }) => e.type)).toEqual(['depends_on', 'depends_on']);
    // Live analysis reads stored edges, so both the imported and VULNTRACE dependency edges carry relationship ids.
    expect(vulnPath.edges[0].relationshipId).toMatch(/^rel_/);
    expect(vulnPath.edges[0].relationshipKey).toMatch(/^rel:/);
    expect(vulnPath.edges[1].relationshipId).toMatch(/^rel_/);
    expect(vulnPath.edges[0].provenance).toBe('CMDB export 2026-12-01');
    expect(vulnPath.edges[1].relationshipId).toMatch(/^rel_/); // stored VULNTRACE dependency
    const support = vulnPath.supportingFindings[0];
    expect(support.engine).toBe('vulntrace');
    expect(support.advisoryIds).toEqual(['GHSA-35jh-r3h4-6jhm']);
    expect(support.cveIds).toEqual(['CVE-2021-23337']);
    expect(support.packageName).toBe('lodash');
    expect(support.packageVersion).toBe('4.17.20');
    expect(support.fixedVersion).toBe('4.17.21');
    expect(support.riskScore).toBeGreaterThan(0);
    expect(support.findingId).toBe(lodashFindingId);
    expect(vulnPath.severity).toBe('high');
    expect(vulnPath.verification).toBe('inferred');
    expect(vulnPath.status).toBe('potential');
    expect(vulnPath.remediation.some((r: { action: string; targetId: string }) => r.action === 'fix_vulnerability' && r.targetId === lodashFindingId)).toBe(true);
    expect(vulnPath.missingConditions).toEqual([]);

    // Sensitive-asset path is incomplete/hypothetical; no finding is invented to support it.
    const sensitive = live.paths.find((p: { pathType: string }) => p.pathType === 'exposed_to_sensitive_asset');
    expect(sensitive.status).toBe('incomplete');
    expect(sensitive.verification).toBe('hypothetical');
    expect(sensitive.missingConditions.join(' ')).toContain('No open VULNTRACE or PRIVILEGE finding');
    expect(sensitive.supportingFindings).toEqual([]);

    // Persisted attack_path findings are scored, never verified, and excluded from chains.
    const findings = (await account.agent.get('/api/v1/findings?engine=attackmap&limit=200')).body.items as Array<{
      id: string;
      category: string;
      verification: string;
      status: string;
      dedupKey: string;
      assessment: { score: number; algorithmVersion: string; factors: Array<{ code: string }> } | null;
      affectedEntities: EntityRef[];
      details: { edges?: Array<{ type: string; provenance: string }>; disclaimer?: string; pathId?: string };
    }>;
    expect(findings).toHaveLength(12);
    expect(findings.every((f) => f.category === 'attack_path' && f.assessment !== null && f.assessment.algorithmVersion === 'surface-risk-0.2')).toBe(true);
    expect(findings.every((f) => f.verification === 'inferred' || f.verification === 'hypothetical')).toBe(true);
    expect(findings.every((f) => f.details.disclaimer?.includes('does not prove compromise'))).toBe(true);
    expect(findings.some((f) => f.details.edges?.some((e) => e.provenance === 'CMDB export 2026-12-01'))).toBe(true);
    for (const finding of findings) {
      const detail = (await account.agent.get(`/api/v1/findings/${finding.id}`)).body;
      const kinds = (detail.evidence as Array<{ kind: string; verification: string }>).map((e) => e.kind).sort();
      expect(kinds).toEqual(['derived', 'file']);
      expect(detail.evidence.find((e: { kind: string }) => e.kind === 'file').verification).toBe('verified');
      const derived = detail.evidence.find((e: { kind: string }) => e.kind === 'derived');
      expect(derived.verification).not.toBe('verified');
      expect(derived.provenance.tool).toBe('attackmap-paths');
    }
    const chains = (await account.agent.get('/api/v1/graph')).body;
    void chains;
    const reportChains = ((await account.agent.get('/api/v1/reports/exposure?format=json')).body.chains as Array<{
      chain: { findingIds: string[]; edges: Array<{ type: string }> };
    }>).map((entry) => entry.chain);
    const attackFindingIds = new Set(findings.map((f) => f.id));
    expect(reportChains.length).toBeGreaterThanOrEqual(1);
    expect(reportChains.every((chain) => chain.findingIds.every((id) => !attackFindingIds.has(id)))).toBe(true);
    expect(reportChains.every((chain) => chain.edges.every((edge) => edge.type !== 'trusts' && edge.type !== 'connects_to' && edge.type !== 'hosts'))).toBe(true);

    // Prioritization includes path findings with the existing algorithm.
    const priorities = (await account.agent.get('/api/v1/priorities?engine=attackmap&limit=200')).body.items as Array<{
      subjectType: string;
      finding?: { category: string; source: { engine: string } };
      assessment: { algorithmVersion: string; score: number };
    }>;
    expect(priorities.length).toBeGreaterThan(0);
    expect(priorities.every((p) => !p.finding || p.finding.source.engine === 'attackmap')).toBe(true);
    expect(priorities.every((p) => p.assessment.algorithmVersion === 'surface-risk-0.2')).toBe(true);

    // Audit log.
    const audit = (await account.agent.get('/api/v1/audit-logs')).body.items as Array<{ action: string }>;
    expect(audit.map((a) => a.action)).toContain('scan.started');
    expect(audit.map((a) => a.action)).toContain('scan.completed');
  });

  it('supports CSV imports and reports unresolved references instead of inventing relationships', async () => {
    const { scanId, status } = await importModel(CSV_MODEL, 'infra.csv');
    expect(status).toBe('completed');
    const scan = (await account.agent.get(`/api/v1/scans/${scanId}`)).body.scan;
    expect(scan.summary.format).toBe('csv');
    expect(scan.summary.counts).toMatchObject({ assets: 2, services: 1 });
    const model = (await account.agent.get('/api/v1/attackmap/model')).body;
    // CSV model has a host edge derived from the service host plus one connects_to relationship.
    expect(model.counts.relationships).toBe(2);
    const sensitive = (await account.agent.get('/api/v1/attackmap/paths')).body.paths.filter((p: { pathType: string }) => p.pathType === 'exposed_to_sensitive_asset');
    expect(sensitive.length).toBeGreaterThanOrEqual(1);

    // Unknown cross-engine reference is skipped and reported, not guessed.
    const partial = JSON.parse(JSON.stringify(modelFor(storefrontAssetId))) as { relationships: Array<Record<string, unknown>> };
    partial.relationships.push({ source: 'web-app', destination: 'asset:missing_asset_id', type: 'depends_on', provenance: 'test unknown ref' });
    partial.relationships.push({ source: 'web-app', destination: 'identity:u_ghost', type: 'trusts', provenance: 'test unknown identity' });
    const other = await registerTestAccount(ctx.app, 'Partial', 'Partial Org');
    const submitted = await other.agent.post('/api/v1/scans').send({ engine: 'attackmap', filename: 'partial.json', content: JSON.stringify(partial) });
    expect(submitted.status).toBe(202);
    const scanId2 = submitted.body.scan.id as string;
    expect(await waitForScan(ctx.db, scanId2)).toBe('partial');
    const scan2 = (await other.agent.get(`/api/v1/scans/${scanId2}`)).body.scan;
    expect(scan2.status).toBe('partial');
    expect(scan2.summary.coverage.complete).toBe(false);
    // Four edges reference data that does not exist in this organization: the other
    // organization's VULNTRACE asset, its PRIVILEGE identity and the two added ghosts.
    expect(scan2.summary.coverage.unresolvedReferences).toHaveLength(4);
    expect(scan2.summary.coverage.unresolvedReferences[0].reason).toContain('no asset in this organization matches');
    expect(scan2.summary.warnings.join(' ')).toContain('4 relationship(s) were skipped');
    // References from the other organization never resolve even though the stable id exists there.
    expect(scan2.stats.unresolvedReferences).toBe(4);
    const otherModel = (await other.agent.get('/api/v1/attackmap/model')).body;
    expect(otherModel.counts.relationships).toBe(4); // 3 resolved declared edges + derived hosts; unresolved edges were not stored
    expect(otherModel.latestImport.status).toBe('partial');
  });

  it('supports repeated imports with stable asset ids, stale finding resolution and stale relationship pruning', async () => {
    const first = await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    expect(first.status).toBe('completed');
    const firstModel = (await account.agent.get('/api/v1/attackmap/model')).body;
    const webAssetId = firstModel.assets.find((a: { externalId: string }) => a.externalId === 'web-app').assetId as string;
    const firstPaths = (await account.agent.get('/api/v1/attackmap/paths')).body.paths as Array<{ pathId: string; persistedFindingId: string }>;
    expect(firstPaths).toHaveLength(12);

    // Second import: drop the trust relationship and the internal-db dependency, lower criticality.
    const updated = JSON.parse(JSON.stringify(modelFor(storefrontAssetId))) as {
      assets: Array<Record<string, unknown>>;
      relationships: Array<Record<string, unknown>>;
      asset_name: string;
    };
    updated.asset_name = 'Acme production model v2';
    updated.assets[1]!.criticality = 'low';
    updated.relationships = (updated.relationships as Array<Record<string, unknown>>).filter((r) => r.type !== 'trusts' && r.destination !== 'internal-db');
    const second = await importModel(JSON.stringify(updated));
    expect(second.status).toBe('completed');
    const scan2 = (await account.agent.get(`/api/v1/scans/${second.scanId}`)).body.scan;
    expect(scan2.stats.staleRelationshipsRemoved).toBe(2);
    expect(scan2.stats.staleFindingsResolved).toBeGreaterThan(0);
    expect(scan2.stats.paths).toBe(9); // 8 vulnerability paths and the identity -> privileged role path remain
    const model2 = (await account.agent.get('/api/v1/attackmap/model')).body;
    const webAsset2 = model2.assets.find((a: { externalId: string }) => a.externalId === 'web-app');
    expect(webAsset2.assetId).toBe(webAssetId); // stable reference on repeated import
    expect(model2.counts.relationships).toBe(4);
    expect(model2.assets.find((a: { externalId: string }) => a.externalId === 'internal-db').criticality).toBe('low');

    const findings = (await account.agent.get('/api/v1/findings?engine=attackmap&limit=200')).body.items as Array<{ status: string; category: string }>;
    const open = findings.filter((f) => f.status === 'open');
    const resolved = findings.filter((f) => f.status === 'resolved');
    expect(open).toHaveLength(9);
    expect(resolved.length).toBeGreaterThanOrEqual(3);
    expect(resolved.every((f) => f.category === 'attack_path')).toBe(true);

    // Third import with identical content: findings merge as duplicates, nothing goes stale.
    const third = await importModel(JSON.stringify(updated));
    expect(third.status).toBe('completed');
    const scan3 = (await account.agent.get(`/api/v1/scans/${third.scanId}`)).body.scan;
    expect(scan3.stats.staleRelationshipsRemoved).toBe(0);
    expect(scan3.stats.staleFindingsResolved).toBe(0);
    expect(scan3.stats.findingsDuplicateMerged).toBe(9);
    const openAfter = ((await account.agent.get('/api/v1/findings?engine=attackmap&limit=200')).body.items as Array<{ status: string }>).filter((f) => f.status === 'open');
    expect(openAfter).toHaveLength(9);
  });

  it('simulates remediation without changing the model, findings, relationships or assessments', async () => {
    await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    const liveBefore = (await account.agent.get('/api/v1/attackmap/paths')).body;
    const modelBefore = (await account.agent.get('/api/v1/attackmap/model')).body;
    const counts = () => ({
      findings: (ctx.db.prepare('SELECT COUNT(*) AS c FROM findings').get() as { c: number }).c,
      relationships: (ctx.db.prepare('SELECT COUNT(*) AS c FROM relationships').get() as { c: number }).c,
      assessments: (ctx.db.prepare('SELECT COUNT(*) AS c FROM risk_assessments').get() as { c: number }).c,
      assets: (ctx.db.prepare('SELECT COUNT(*) AS c FROM assets').get() as { c: number }).c,
      scans: (ctx.db.prepare('SELECT COUNT(*) AS c FROM scan_runs').get() as { c: number }).c,
    });
    const beforeCounts = counts();
    const findingsBefore = (await account.agent.get('/api/v1/findings?engine=attackmap&limit=200')).body.items as Array<{ id: string; status: string; assessment: { score: number } | null }>;

    // 1. Restrict the privileged assignment (PRIVILEGE member_of verified relationship).
    const privilegePath = liveBefore.paths.find((p: { pathType: string }) => p.pathType === 'exposed_to_privilege') as {
      remediation: Array<{ action: string; targetId: string }>;
    };
    const restrict = privilegePath.remediation.find((r) => r.action === 'restrict_assignment')!;
    const simRes = await account.agent.post('/api/v1/attackmap/what-if').send({ action: restrict.action, targetId: restrict.targetId });
    expect(simRes.status).toBe(200);
    const sim = simRes.body;
    expect(sim.simulation).toBe(true);
    expect(sim.before.paths).toHaveLength(12);
    expect(sim.after.paths).toHaveLength(10);
    expect(sim.eliminated).toHaveLength(2);
    expect(sim.eliminated.every((p: { pathType: string }) => p.pathType === 'exposed_to_privilege' || p.pathType === 'identity_to_privileged_resource')).toBe(true);
    expect(sim.remaining).toHaveLength(10);
    expect(sim.unresolvedFindings.some((f: { engine: string }) => f.engine === 'privilege')).toBe(true);
    expect(sim.assumptions.join(' ')).toContain('read-only simulation');
    expect(sim.scoreChanges.some((c: { pathId: string; afterScore: number; delta: number }) => c.pathId === sim.eliminated[0].pathId && c.afterScore === 0 && c.delta < 0)).toBe(true);
    expect(sim.note).toContain('No stored model, finding, relationship or assessment was changed');
    // Nothing was mutated by the simulation.
    expect(counts()).toEqual({ ...beforeCounts, assessments: beforeCounts.assessments }); // same counts (no recompute)
    const modelAfterSim = (await account.agent.get('/api/v1/attackmap/model')).body;
    expect({ ...modelAfterSim, graph: { ...modelAfterSim.graph, generatedAt: '' } }).toEqual({
      ...modelBefore,
      graph: { ...modelBefore.graph, generatedAt: '' },
    });
    expect((await account.agent.get('/api/v1/attackmap/paths')).body.paths).toEqual(liveBefore.paths);
    const findingsAfterSim = (await account.agent.get('/api/v1/findings?engine=attackmap&limit=200')).body.items as Array<{ id: string; status: string; assessment: { score: number } | null }>;
    expect(findingsAfterSim).toEqual(findingsBefore);
    expect((await account.agent.get('/api/v1/audit-logs')).body.items.some((a: { action: string }) => a.action === 'attackmap.what_if')).toBe(true);

    // 2. Patch the vulnerable dependency: lodash paths disappear, other vulnerability findings remain open.
    const fixRes = await account.agent.post('/api/v1/attackmap/what-if').send({ action: 'fix_vulnerability', targetId: lodashFindingId });
    expect(fixRes.status).toBe(200);
    expect(fixRes.body.eliminated).toHaveLength(2);
    expect(fixRes.body.eliminated.every((p: { destination: { id: string } }) => p.destination.id.includes('lodash'))).toBe(true);
    expect(fixRes.body.after.paths).toHaveLength(10);
    expect(fixRes.body.unresolvedFindings.some((f: { findingId: string; engine: string }) => f.findingId !== lodashFindingId && f.engine === 'vulntrace')).toBe(true);
    expect(fixRes.body.unresolvedFindings.some((f: { findingId: string }) => f.findingId === lodashFindingId)).toBe(false);

    // 2b. Package-level fix removes every open finding on the package.
    const pkgPurl = 'pkg:npm/lodash@4.17.20';
    const pkgFix = await account.agent.post('/api/v1/attackmap/what-if').send({ action: 'fix_vulnerability', targetId: pkgPurl });
    expect(pkgFix.status).toBe(200);
    expect(pkgFix.body.eliminated).toHaveLength(2);

    // 3. Remove internet exposure from the web-app asset (service entry paths stay).
    const webAssetId = modelBefore.assets.find((a: { externalId: string }) => a.externalId === 'web-app').assetId as string;
    const exposure = await account.agent.post('/api/v1/attackmap/what-if').send({ action: 'remove_exposure', targetId: webAssetId });
    expect(exposure.status).toBe(200);
    expect(exposure.body.eliminated).toHaveLength(6);
    expect(exposure.body.remaining.every((p: { entry: { id: string } }) => p.entry.id !== webAssetId)).toBe(true);
    expect(exposure.body.after.paths).toHaveLength(6);

    // 4. Isolate the public API service: every path through it is gone.
    const serviceId = modelBefore.services[0].id as string;
    const isolate = await account.agent.post('/api/v1/attackmap/what-if').send({ action: 'isolate_service', targetId: serviceId });
    expect(isolate.status).toBe(200);
    expect(isolate.body.eliminated).toHaveLength(10);
    expect(isolate.body.remaining).toHaveLength(2);

    // 5. Remove an imported relationship by its stored id.
    const trustRel = modelBefore.graph.edges.find((e: { type: string }) => e.type === 'trusts') as { id: string };
    const removeRel = await account.agent.post('/api/v1/attackmap/what-if').send({ action: 'remove_relationship', targetId: trustRel.id });
    expect(removeRel.status).toBe(200);
    expect(removeRel.body.eliminated).toHaveLength(1);
    expect(removeRel.body.eliminated[0].pathType).toBe('exposed_to_privilege');

    // Invalid targets are rejected, including cross-organization references.
    expect((await account.agent.post('/api/v1/attackmap/what-if').send({ action: 'remove_relationship', targetId: 'rel_missing' })).status).toBe(400);
    expect((await account.agent.post('/api/v1/attackmap/what-if').send({ action: 'restrict_assignment', targetId: trustRel.id })).status).toBe(400);
    expect((await account.agent.post('/api/v1/attackmap/what-if').send({ action: 'isolate_service', targetId: webAssetId })).status).toBe(400);
    expect((await account.agent.post('/api/v1/attackmap/what-if').send({ action: 'bogus', targetId: 'x' })).status).toBe(400);
  });

  it('enforces authentication, authorization and organization isolation', async () => {
    await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    const paths = (await account.agent.get('/api/v1/attackmap/paths')).body.paths as Array<{ pathId: string; remediation: Array<{ action: string; targetId: string }>; persistedFindingId: string }>;
    const findingId = paths[0]!.persistedFindingId;
    const model = (await account.agent.get('/api/v1/attackmap/model')).body;
    const webAssetId = model.assets.find((a: { externalId: string }) => a.externalId === 'web-app').assetId as string;

    expect((await request(ctx.app).get('/api/v1/attackmap/model')).status).toBe(401);
    expect((await request(ctx.app).get('/api/v1/attackmap/paths')).status).toBe(401);
    expect((await request(ctx.app).post('/api/v1/attackmap/what-if').send({ action: 'remove_exposure', targetId: webAssetId })).status).toBe(401);

    // Viewer can read and run read-only simulations, but cannot import.
    const viewer = await registerTestAccount(ctx.app, 'Viewer', 'Attackmap Org');
    ctx.db.prepare('INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)').run(account.organizationId, viewer.userId, 'viewer', new Date().toISOString());
    ctx.db.prepare('UPDATE sessions SET organization_id = ? WHERE user_id = ?').run(account.organizationId, viewer.userId);
    expect((await viewer.agent.get('/api/v1/attackmap/model')).status).toBe(200);
    expect((await viewer.agent.get('/api/v1/attackmap/paths')).status).toBe(200);
    expect((await viewer.agent.post('/api/v1/attackmap/what-if').send({ action: 'remove_exposure', targetId: webAssetId })).status).toBe(200);
    const viewerImport = await viewer.agent.post('/api/v1/scans').send({ engine: 'attackmap', filename: 'infra.json', content: JSON.stringify(modelFor(storefrontAssetId)) });
    expect(viewerImport.status).toBe(403);

    // Another organization cannot see any ATTACKMAP data or reference this organization's targets.
    const other = await registerTestAccount(ctx.app, 'Other Owner', 'Other Org');
    expect((await other.agent.get('/api/v1/attackmap/model')).body.assets).toHaveLength(0);
    expect((await other.agent.get('/api/v1/attackmap/model')).body.services).toHaveLength(0);
    expect((await other.agent.get('/api/v1/attackmap/model')).body.latestImport).toBeNull();
    expect((await other.agent.get('/api/v1/attackmap/paths')).body.paths).toHaveLength(0);
    expect((await other.agent.get('/api/v1/findings?engine=attackmap')).body.items).toHaveLength(0);
    expect((await other.agent.get('/api/v1/scans?engine=attackmap')).body.items).toHaveLength(0);
    expect((await other.agent.get(`/api/v1/findings/${findingId}`)).status).toBe(404);
    expect((await other.agent.post('/api/v1/attackmap/what-if').send({ action: 'remove_exposure', targetId: webAssetId })).status).toBe(400);
    const otherReport = (await other.agent.get('/api/v1/reports/exposure?format=json')).body;
    expect(otherReport.attackPaths).toEqual([]);
    expect(otherReport.infrastructure.counts.assets).toBe(0);
    expect(otherReport.infrastructure.coverage.imports).toBe(0);
  });

  it('extends JSON and Markdown reports with infrastructure, paths and optional simulation data', async () => {
    await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    const paths = (await account.agent.get('/api/v1/attackmap/paths')).body.paths as Array<{ remediation: Array<{ action: string; targetId: string }> }>;
    const restrict = paths.find((p) => p.remediation.some((r) => r.action === 'restrict_assignment'))!.remediation.find((r) => r.action === 'restrict_assignment')!;

    const jsonRes = await account.agent.get('/api/v1/reports/exposure?format=json');
    expect(jsonRes.status).toBe(200);
    const report = jsonRes.body;
    expect(report.containsSimulatedData).toBe(false);
    expect(report.simulation).toBeUndefined();
    expect(report.infrastructure.counts).toMatchObject({ assets: 3, services: 1, relationships: 6, internetExposedAssets: 1, internetExposedServices: 1 });
    expect(report.infrastructure.counts.relationshipsByType).toMatchObject({ depends_on: 2, trusts: 1, hosts: 1 });
    expect(report.infrastructure.assets).toHaveLength(3);
    expect(report.infrastructure.services[0]).toMatchObject({ externalId: 'svc-public-api', hostAssetName: 'Customer Portal', port: 443 });
    expect(report.infrastructure.coverage).toMatchObject({ imports: 1, latestStatus: 'completed', complete: true });
    expect(report.infrastructure.coverage.fileHash).toMatch(/^[a-f0-9]{64}$/);
    expect(report.infrastructure.pathSummary).toMatchObject({ total: 12, highestScore: report.attackPaths[0].riskScore, truncated: false });
    expect(report.infrastructure.pathSummary.byStatus).toEqual({ potential: 10, incomplete: 2 });
    expect(report.attackPaths).toHaveLength(12);
    const reportPriv = report.attackPaths.find((p: { pathType: string }) => p.pathType === 'exposed_to_privilege');
    expect(reportPriv.status).toBe('potential');
    expect(reportPriv.verification).toBe('inferred');
    expect(reportPriv.riskExplanation).toContain('Confidence');
    expect(reportPriv.riskExplanation).toContain('Path length 2 step(s).');
    expect(reportPriv.edges[0].provenance).toBe('Application owner access note');
    expect(reportPriv.supportingFindings.some((f: { ruleCode: string }) => f.ruleCode === 'wildcard_grant')).toBe(true);
    expect(reportPriv.assumptions.join(' ')).toContain('not proof of compromise');
    expect(reportPriv.missingConditions).toEqual([]);
    const reportVuln = report.attackPaths.find((p: { pathType: string; destination: { id: string } }) => p.pathType === 'exposed_to_vulnerability' && p.destination.id.includes('lodash'));
    expect(reportVuln.supportingFindings[0]).toMatchObject({ engine: 'vulntrace', advisoryIds: ['GHSA-35jh-r3h4-6jhm'], fixedVersion: '4.17.21', packageName: 'lodash' });
    expect(reportVuln.remediation.some((r: { action: string }) => r.action === 'fix_vulnerability')).toBe(true);
    expect(report.limitations.join(' ')).toContain('Missing relationships are not proof that a relationship does not exist');

    // Simulation data is added only when explicitly requested, and is clearly labeled.
    const simRes = await account.agent.get(
      `/api/v1/reports/exposure?format=json&simulateAction=restrict_assignment&targetId=${encodeURIComponent(restrict.targetId)}`,
    );
    expect(simRes.status).toBe(200);
    expect(simRes.body.containsSimulatedData).toBe(true);
    expect(simRes.body.simulation.simulated).toBe(true);
    expect(simRes.body.simulation.action.action).toBe('restrict_assignment');
    expect(simRes.body.simulation.beforeCount).toBe(12);
    expect(simRes.body.simulation.afterCount).toBe(10);
    expect(simRes.body.simulation.eliminated).toHaveLength(2);
    expect(simRes.body.simulation.assumptions.join(' ')).toContain('read-only simulation');
    expect(simRes.body.infrastructure.pathSummary.total).toBe(12); // stored model view unchanged
    expect((await account.agent.get('/api/v1/reports/exposure?format=json&simulateAction=restrict_assignment')).status).toBe(400);
    expect((await account.agent.get('/api/v1/reports/exposure?format=json&simulateAction=nope&targetId=x')).status).toBe(400);

    const mdRes = await account.agent.get('/api/v1/reports/exposure?format=markdown');
    expect(mdRes.status).toBe(200);
    const md = mdRes.text;
    expect(md).toContain('## Infrastructure model (ATTACKMAP)');
    expect(md).toContain('### Asset inventory');
    expect(md).toContain('### Service inventory');
    expect(md).toContain('### Potential attack paths');
    expect(md).toContain('not confirmed security incidents');
    expect(md).toContain('Modeled transitions:');
    expect(md).toContain('Application owner access note');
    expect(md).toContain('GHSA-35jh-r3h4-6jhm');
    expect(md).toContain('Missing conditions:');
    expect(md).not.toContain('## Remediation simulation (what-if, simulated)');

    const mdSim = await account.agent.get(
      `/api/v1/reports/exposure?format=markdown&simulateAction=restrict_assignment&targetId=${encodeURIComponent(restrict.targetId)}`,
    );
    expect(mdSim.status).toBe(200);
    expect(mdSim.text).toContain('**This report includes simulated demo data.**');
    expect(mdSim.text).toContain('## Remediation simulation (what-if, simulated)');
    expect(mdSim.text).toContain('**Simulation only.**');
    expect(mdSim.text).toContain('Eliminated paths (in the simulation):');
  });

  it('reconciles persisted path findings after VULNTRACE triage, resolve and reopen, and keeps reports and what-if in agreement', async () => {
    await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    const liveBefore = await expectPersistedMatchesLive();
    expect(liveBefore.live).toHaveLength(12);
    const lodashBefore = liveBefore.live.filter((path) => path.destination.id.includes('lodash'));
    expect(lodashBefore).toHaveLength(2);
    const removedPathIds = lodashBefore.map((path) => path.pathId);
    const removedFindingIds = lodashBefore.map((path) => path.persistedFindingId as string);
    const beforeById = new Map(liveBefore.findings.map((finding) => [finding.id, finding]));
    const auditBefore = (await reconcileAudits()).length;

    // Simulation only: the live and persisted views must stay unchanged.
    const counts = () => ({
      findings: (ctx.db.prepare('SELECT COUNT(*) AS c FROM findings').get() as { c: number }).c,
      relationships: (ctx.db.prepare('SELECT COUNT(*) AS c FROM relationships').get() as { c: number }).c,
      chains: (ctx.db.prepare('SELECT COUNT(*) AS c FROM exposure_chains').get() as { c: number }).c,
    });
    const countsBefore = counts();
    const sim = await account.agent.post('/api/v1/attackmap/what-if').send({ action: 'fix_vulnerability', targetId: lodashFindingId });
    expect(sim.status).toBe(200);
    expect(sim.body.eliminated.map((path: { pathId: string }) => path.pathId).sort()).toEqual([...removedPathIds].sort());
    expect(sim.body.after.paths).toHaveLength(10);
    expect((await reconcileAudits()).length).toBe(auditBefore);
    await expectPersistedMatchesLive();
    expect(counts()).toEqual(countsBefore);

    // Active -> active triage does not change path eligibility and must not reconcile.
    const toTriaged = await account.agent.patch(`/api/v1/findings/${lodashFindingId}/triage`).send({ status: 'triaged' });
    expect(toTriaged.status).toBe(200);
    expect((await reconcileAudits()).length).toBe(auditBefore);
    const afterTriaged = await expectPersistedMatchesLive();
    expect(afterTriaged.live.map((path) => path.pathId)).toEqual(liveBefore.live.map((path) => path.pathId));
    expect(afterTriaged.findings.find((finding) => finding.id === removedFindingIds[0])?.updatedAt).toBe(
      beforeById.get(removedFindingIds[0] as string)?.updatedAt,
    );

    // Resolve the supporting VULNTRACE finding: the two supported paths stop qualifying.
    const resolve = await account.agent.patch(`/api/v1/findings/${lodashFindingId}/triage`).send({ status: 'resolved' });
    expect(resolve.status).toBe(200);
    const afterResolve = await expectPersistedMatchesLive();
    expect(afterResolve.live).toHaveLength(10);
    expect(afterResolve.live.some((path) => removedPathIds.includes(path.pathId))).toBe(false);
    expect(afterResolve.findings).toHaveLength(12); // no duplicate path findings
    const stale = afterResolve.findings.filter((finding) => removedFindingIds.includes(finding.id));
    expect(stale).toHaveLength(2);
    for (const finding of stale) {
      expect(finding.status).toBe('resolved');
      expect(finding.assessment).toBeNull();
      expect(finding.details.pathState).toBe('stale');
      expect(finding.details.autoResolved).toBe(true);
      const detail = await account.agent.get(`/api/v1/findings/${finding.id}`);
      expect(detail.status).toBe(200);
      expect(detail.body.finding.status).toBe('resolved');
      expect(detail.body.finding.details.pathState).toBe('stale');
      expect(detail.body.assessment).toBeNull();
    }
    // Remaining paths kept their finding ids and were not recreated.
    for (const path of afterResolve.live) {
      expect(beforeById.has(path.persistedFindingId as string)).toBe(true);
    }

    // JSON and Markdown reports agree with the current path set; stale paths are historical only.
    const report = (await account.agent.get('/api/v1/reports/exposure?format=json')).body;
    const reportPathIds = (report.attackPaths as Array<{ pathId: string; persistedFindingId: string | null }>).map((path) => path.pathId);
    expect(reportPathIds).toEqual(afterResolve.live.map((path) => path.pathId));
    const reportPathEntries = (report.attackPaths as Array<{ persistedFindingId: string | null }>).map((path) => path.persistedFindingId);
    expect(reportPathEntries.every((id) => afterResolve.open.some((finding) => finding.id === id))).toBe(true);
    const reportPathFindings = (report.findings as Array<{ finding: { id: string; category: string; status: string }; assessment: unknown }>)
      .filter((entry) => entry.finding.category === 'attack_path');
    expect(reportPathFindings.filter((entry) => entry.finding.status === 'open')).toHaveLength(10);
    expect(reportPathFindings.filter((entry) => entry.finding.status === 'resolved').every((entry) => entry.assessment === null)).toBe(true);
    const md = (await account.agent.get('/api/v1/reports/exposure?format=markdown')).text as string;
    expect(md).toContain('### Potential attack paths');
    for (const path of afterResolve.live) expect(md).toContain(`Path: \`${path.pathId}\``);
    for (const pathId of removedPathIds) expect(md).not.toContain(`Path: \`${pathId}\``);

    // Reopen the supporting finding: the same paths reappear and the same findings reopen.
    const reopen = await account.agent.patch(`/api/v1/findings/${lodashFindingId}/triage`).send({ status: 'open' });
    expect(reopen.status).toBe(200);
    const afterReopen = await expectPersistedMatchesLive();
    expect(afterReopen.live).toHaveLength(12);
    expect(afterReopen.live.map((path) => path.pathId)).toEqual(liveBefore.live.map((path) => path.pathId));
    expect(afterReopen.live.map((path) => path.assessment.score)).toEqual(liveBefore.live.map((path) => path.assessment.score));
    expect(afterReopen.findings).toHaveLength(12);
    for (const findingId of removedFindingIds) {
      const reopened = afterReopen.findings.find((finding) => finding.id === findingId);
      expect(reopened?.status).toBe('open');
      expect(reopened?.details.pathState).toBe('current');
      expect(reopened?.details.autoResolved).toBeUndefined();
    }
    const audits = await reconcileAudits();
    expect(audits.length).toBeGreaterThanOrEqual(auditBefore + 2);
    expect(audits.some((entry) => entry.metadata.trigger === 'finding_triage' && entry.metadata.resolved === 2 && entry.metadata.reopened === 0)).toBe(true);
    expect(audits.some((entry) => entry.metadata.trigger === 'finding_triage' && entry.metadata.reopened === 2)).toBe(true);
    // Determinism and caps stay intact.
    expect(afterReopen.live.length).toBeLessThanOrEqual(PATH_LIMITS.maxPaths);
  });

  it('reconciles a PRIVILEGE-supported path when its supporting finding is resolved and reopened, without touching unrelated paths', async () => {
    await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    const before = await expectPersistedMatchesLive();
    const privilegePaths = before.live.filter((path) => path.supportingFindings.some((finding) => finding.engine === 'privilege'));
    expect(privilegePaths.length).toBeGreaterThan(0);
    const privilegeFindingId = privilegePaths[0]!.supportingFindings.find((finding) => finding.engine === 'privilege')!.findingId;
    const affectedIds = privilegePaths.map((path) => path.pathId);
    const affectedFindingIds = privilegePaths.map((path) => path.persistedFindingId as string);
    const beforeFindingIdSet = new Set(before.findings.map((finding) => finding.id));
    const unrelated = before.live.filter((path) => !affectedIds.includes(path.pathId));
    const unrelatedBefore = unrelated.map((path) => before.findings.find((finding) => finding.id === path.persistedFindingId));
    expect(unrelated).toHaveLength(10);

    const resolve = await account.agent.patch(`/api/v1/findings/${privilegeFindingId}/triage`).send({ status: 'resolved' });
    expect(resolve.status).toBe(200);
    const afterResolve = await expectPersistedMatchesLive();
    expect(afterResolve.live.some((path) => affectedIds.includes(path.pathId))).toBe(false);
    const temporaryFindingIds = afterResolve.open.filter((finding) => !beforeFindingIdSet.has(finding.id)).map((finding) => finding.id);
    expect(temporaryFindingIds.length).toBeGreaterThan(0);
    expect(afterResolve.findings).toHaveLength(12 + temporaryFindingIds.length);
    for (const findingId of affectedFindingIds) {
      const old = afterResolve.findings.find((finding) => finding.id === findingId);
      expect(old?.status).toBe('resolved');
      expect(old?.details.pathState).toBe('stale');
      expect(old?.details.autoResolved).toBe(true);
    }
    for (let index = 0; index < unrelated.length; index += 1) {
      const original = unrelatedBefore[index]!;
      const current = afterResolve.findings.find((finding) => finding.id === original.id);
      expect(current?.status).toBe(original.status);
      expect(current?.updatedAt).toBe(original.updatedAt);
      expect(current?.details).toEqual(original.details);
    }

    const reopen = await account.agent.patch(`/api/v1/findings/${privilegeFindingId}/triage`).send({ status: 'open' });
    expect(reopen.status).toBe(200);
    const afterReopen = await expectPersistedMatchesLive();
    expect(afterReopen.live).toHaveLength(before.live.length);
    expect(afterReopen.live.map((path) => path.pathId)).toEqual(before.live.map((path) => path.pathId));
    for (const findingId of affectedFindingIds) {
      const restored = afterReopen.findings.find((finding) => finding.id === findingId);
      expect(restored?.status).toBe('open');
      expect(restored?.details.pathState).toBe('current');
    }
    // The temporary unsupported path variants are historical now.
    expect(afterReopen.open.some((finding) => affectedFindingIds.includes(finding.id))).toBe(true);
    for (const findingId of temporaryFindingIds) {
      const temporary = afterReopen.findings.find((finding) => finding.id === findingId);
      expect(temporary?.status).toBe('resolved');
      expect(temporary?.details.pathState).toBe('stale');
      expect(temporary?.details.autoResolved).toBe(true);
    }
    expect(afterReopen.findings.filter((finding) => finding.status === 'open')).toHaveLength(before.live.length);
  });

  it('reconciles paths after relationship replacement by re-import, asset exposure edits and same-path evidence updates', async () => {
    await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    const first = await expectPersistedMatchesLive();
    const firstIds = first.live.map((path) => path.pathId);
    const firstFindingIds = first.live.map((path) => path.persistedFindingId as string);
    expect(firstIds).toHaveLength(12);

    // Re-import without the trust edge and internal-db dependency.
    const updated = JSON.parse(JSON.stringify(modelFor(storefrontAssetId))) as {
      assets: Array<Record<string, unknown>>;
      relationships: Array<Record<string, unknown>>;
    };
    updated.relationships = updated.relationships.filter((rel) => rel.type !== 'trusts' && rel.destination !== 'internal-db');
    const secondImport = await importModel(JSON.stringify(updated));
    expect(secondImport.status).toBe('completed');
    const afterRemoval = await expectPersistedMatchesLive();
    expect(afterRemoval.live).toHaveLength(9);
    expect(afterRemoval.findings).toHaveLength(12);
    const removedIds = firstIds.filter((id) => !afterRemoval.live.some((path) => path.pathId === id));
    expect(removedIds).toHaveLength(3);
    const removedFindings = afterRemoval.findings.filter((finding) => finding.status === 'resolved');
    expect(removedFindings).toHaveLength(3);
    expect(removedFindings.every((finding) => finding.details.autoResolved === true && finding.details.pathState === 'stale')).toBe(true);

    // Re-import the original model: the same paths and finding ids return.
    const restoreImport = await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    expect(restoreImport.status).toBe('completed');
    const restored = await expectPersistedMatchesLive();
    expect(restored.live.map((path) => path.pathId)).toEqual(firstIds);
    expect(restored.live.map((path) => path.persistedFindingId)).toEqual(firstFindingIds);
    expect(restored.open).toHaveLength(12);
    expect(restored.findings).toHaveLength(12);

    // Same path id with changed supporting evidence/confidence is updated in place.
    ctx.db.prepare('UPDATE findings SET confidence = 0.5, updated_at = ? WHERE organization_id = ? AND id = ?').run(
      new Date().toISOString(),
      account.organizationId,
      lodashFindingId,
    );
    const evidenceBefore = restored.live.find((path) => path.destination.id.includes('lodash'))!.persistedFindingId as string;
    const reimportAfterChange = await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    expect(reimportAfterChange.status).toBe('completed');
    const afterChange = await expectPersistedMatchesLive();
    expect(afterChange.findings).toHaveLength(12);
    const changedPath = afterChange.live.find((path) => path.destination.id.includes('lodash'))!;
    expect(changedPath.persistedFindingId).toBe(evidenceBefore);
    const changedFinding = afterChange.findings.find((finding) => finding.id === evidenceBefore)!;
    expect(changedFinding.details.supportingFindings?.some((support) => support.findingId === lodashFindingId && support.confidence === 0.5)).toBe(true);

    // Asset exposure edit changes path entries; reverting restores the same ids.
    const model = (await account.agent.get('/api/v1/attackmap/model')).body;
    const webAssetId = model.assets.find((asset: { externalId: string }) => asset.externalId === 'web-app').assetId as string;
    const untouched = afterChange.live.filter((path) => path.entry.id !== webAssetId).map((path) => path.persistedFindingId as string);
    const untouchedBefore = afterChange.findings.filter((finding) => untouched.includes(finding.id));
    const hide = await account.agent.patch(`/api/v1/assets/${webAssetId}`).send({ context: { internetExposed: false } });
    expect(hide.status).toBe(200);
    expect(hide.body.pathsReconciled).toBe(true);
    const afterHide = await expectPersistedMatchesLive();
    expect(afterHide.live).toHaveLength(6);
    expect(afterHide.live.every((path) => path.entry.id !== webAssetId)).toBe(true);
    expect(afterHide.findings.filter((finding) => finding.status === 'resolved')).toHaveLength(6);
    for (const original of untouchedBefore) {
      const current = afterHide.findings.find((finding) => finding.id === original.id);
      expect(current?.updatedAt).toBe(original.updatedAt);
    }
    const show = await account.agent.patch(`/api/v1/assets/${webAssetId}`).send({ context: { internetExposed: true } });
    expect(show.status).toBe(200);
    const afterShow = await expectPersistedMatchesLive();
    expect(afterShow.live.map((path) => path.pathId)).toEqual(afterChange.live.map((path) => path.pathId));
    expect(afterShow.open).toHaveLength(12);
  });

  it('keeps reconciliation inside the organization boundary', async () => {
    await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    const before = await expectPersistedMatchesLive();
    const auditBefore = (await reconcileAudits()).length;
    const other = await registerTestAccount(ctx.app, 'Other Owner', 'Other Org');
    const submit = await other.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3_VULNERABLE) });
    expect(submit.status).toBe(202);
    expect(await waitForScan(ctx.db, submit.body.scan.id as string)).toBe('completed');
    const otherLodash = (await other.agent.get('/api/v1/findings?engine=vulntrace&limit=200')).body.items.find(
      (finding: { details: { package?: { name?: string } } }) => finding.details.package?.name === 'lodash',
    ) as { id: string };
    expect(otherLodash).toBeDefined();
    const otherTriage = await other.agent.patch(`/api/v1/findings/${otherLodash.id}/triage`).send({ status: 'resolved' });
    expect(otherTriage.status).toBe(200);

    const after = await expectPersistedMatchesLive();
    expect(after.live.map((path) => path.pathId)).toEqual(before.live.map((path) => path.pathId));
    expect(after.findings.map((finding) => `${finding.id}:${finding.status}`)).toEqual(
      before.findings.map((finding) => `${finding.id}:${finding.status}`),
    );
    expect((await reconcileAudits()).length).toBe(auditBefore);
    expect(await pathFindingItems(other.agent)).toHaveLength(0);
    expect(await livePaths(other.agent)).toHaveLength(0);
    // Another organization cannot triage this organization's finding.
    expect((await other.agent.patch(`/api/v1/findings/${lodashFindingId}/triage`).send({ status: 'resolved' })).status).toBe(404);
  });

  it('rolls back triage and path changes when reconciliation fails, records the failure and recovers on retry', async () => {
    await importModel(JSON.stringify(modelFor(storefrontAssetId)));
    const before = await expectPersistedMatchesLive();
    const triageAuditsBefore = ((await account.agent.get('/api/v1/audit-logs?limit=500')).body.items as Array<{ action: string }>).filter(
      (entry) => entry.action === 'finding.triage_changed',
    ).length;
    ctx.db.exec(
      "CREATE TRIGGER fail_path_reconcile BEFORE UPDATE ON findings WHEN OLD.category = 'attack_path' BEGIN SELECT RAISE(ABORT, 'forced reconciliation failure'); END;",
    );
    try {
      const failed = await account.agent.patch(`/api/v1/findings/${lodashFindingId}/triage`).send({ status: 'resolved' });
      expect(failed.status).toBe(500);
    } finally {
      ctx.db.exec('DROP TRIGGER fail_path_reconcile');
    }

    // Nothing partial: the supporting finding and all path findings stay as before.
    const afterFailure = await expectPersistedMatchesLive();
    expect(afterFailure.live.map((path) => path.pathId)).toEqual(before.live.map((path) => path.pathId));
    expect(afterFailure.findings.map((finding) => `${finding.id}:${finding.status}`)).toEqual(
      before.findings.map((finding) => `${finding.id}:${finding.status}`),
    );
    const lodashAfter = await account.agent.get(`/api/v1/findings/${lodashFindingId}`);
    expect(lodashAfter.body.finding.status).toBe('open');
    const logsAfterFailure = (await account.agent.get('/api/v1/audit-logs?limit=500')).body.items as Array<{ action: string; metadata: Record<string, unknown> }>;
    expect(logsAfterFailure.filter((entry) => entry.action === 'finding.triage_changed')).toHaveLength(triageAuditsBefore);
    expect(
      logsAfterFailure.some(
        (entry) => entry.action === 'attackmap.reconcile_failed' && entry.metadata.trigger === 'finding_triage',
      ),
    ).toBe(true);

    // Once the failure is gone, the same triage succeeds and reconciles.
    const retry = await account.agent.patch(`/api/v1/findings/${lodashFindingId}/triage`).send({ status: 'resolved' });
    expect(retry.status).toBe(200);
    const afterRetry = await expectPersistedMatchesLive();
    expect(afterRetry.live).toHaveLength(10);
    expect(afterRetry.findings).toHaveLength(12);
  });

  it('rejects invalid ATTACKMAP uploads with issue details and creates no scan run', async () => {
    const bad = modelFor(storefrontAssetId) as Record<string, unknown>;
    (bad.relationships as Array<Record<string, unknown>>)[0]!.provenance = '';
    const res = await account.agent.post('/api/v1/scans').send({ engine: 'attackmap', filename: 'infra.json', content: JSON.stringify(bad) });
    expect(res.status).toBe(400);
    expect(res.body.error.details.reason).toBe('INVALID_INFRASTRUCTURE_IMPORT');
    expect(res.body.error.details.issues.some((i: { message: string }) => /provenance|Source provenance/i.test(i.message))).toBe(true);
    expect((await account.agent.post('/api/v1/scans').send({ engine: 'attackmap', filename: 'infra.txt', content: JSON.stringify(modelFor(storefrontAssetId)) })).status).toBe(415);
    expect((await account.agent.post('/api/v1/scans').send({ engine: 'attackmap', filename: '../evil.json', content: '{}' })).status).toBe(400);
    expect((await account.agent.get('/api/v1/scans?engine=attackmap')).body.items).toHaveLength(0);
  });
});
