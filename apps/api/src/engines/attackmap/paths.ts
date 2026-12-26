import { buildDedupKey, scoreFinding, stableHash } from '@surface/shared';
import type {
  AssetContext,
  AssetCriticality,
  EntityRef,
  EntityRiskContext,
  Finding,
  Relationship,
  RiskFactor,
  Severity,
  VerificationStatus,
} from '@surface/shared';
import { isWildcardPermission, sensitiveReason } from '../privilege/rules.js';

/**
 * ATTACKMAP path analysis.
 *
 * Reads the stored infrastructure model, PRIVILEGE access model, VULNTRACE
 * dependency relationships and active findings, then finds bounded potential
 * attack paths with deterministic breadth-first search. It never writes to
 * the database and never invents an edge: every transition is a stored
 * relationship with provenance.
 *
 * A modeled path is a potential attack path. It is not proof of compromise,
 * reachability or exploitation. Missing conditions make a path `hypothetical`
 * and `incomplete`; a path with all required conditions present is `inferred`
 * and `potential`. A path is never `verified`.
 */

export const ATTACKMAP_PATH_RULES_VERSION = 'attackmap-paths-0.1';
export const ATTACKMAP_VERSION = '0.1.0';

export interface PathLimits {
  /** Maximum edges in one path. */
  maxDepth: number;
  /** Maximum paths recorded for one entry point. */
  maxPathsPerEntry: number;
  /** Maximum paths returned in total. */
  maxPaths: number;
  /** Maximum BFS state expansions (safe operation bound). */
  maxExpansions: number;
}

export const PATH_LIMITS: PathLimits = {
  maxDepth: 6,
  maxPathsPerEntry: 8,
  maxPaths: 150,
  maxExpansions: 20_000,
};

export interface AnalyzerAsset {
  id: string;
  name: string;
  type: string;
  criticality: AssetCriticality;
  context: AssetContext;
}

export interface AnalyzerService {
  id: string;
  externalId: string;
  name: string;
  serviceType: string;
  hostAssetId: string;
  port: number | null;
  protocol: string | null;
  exposure: string | null;
  description: string | null;
}

export interface AnalyzerIdentity {
  id: string;
  principal: string;
  displayName: string | null;
  status: string;
}

export interface AnalyzerRole {
  id: string;
  externalId: string | null;
  name: string;
}

export interface AnalyzerPermission {
  id: string;
  externalId: string;
  key: string;
  resource: string;
  action: string;
}

export interface AnalyzerFindingScore {
  score: number;
  riskBand: string;
}

export interface PathAnalysisInput {
  organizationId: string;
  assets: AnalyzerAsset[];
  services: AnalyzerService[];
  identities: AnalyzerIdentity[];
  roles: AnalyzerRole[];
  permissions: AnalyzerPermission[];
  relationships: Relationship[];
  /** All stored findings; closed ones and ATTACKMAP's own path findings are ignored. */
  findings: Finding[];
  entityContext: Record<string, EntityRiskContext>;
  /** Latest persisted risk score per finding id, when available. */
  findingScores?: Record<string, AnalyzerFindingScore>;
  limits?: Partial<PathLimits>;
}

export interface PathSimulationOverrides {
  /** Relationship ids or dedup keys removed in the simulation. */
  removedRelationships?: string[];
  /** Finding ids treated as fixed; also use `fixedPackages` for every finding on a package. */
  removedFindings?: string[];
  /** Entry entity ids whose internet exposure is removed in the simulation. */
  removedExposureEntityIds?: string[];
  /** Entities isolated in the simulation (all relationships touching them are ignored). */
  isolatedEntityIds?: string[];
}

export type AttackPathType = 'exposed_to_vulnerability' | 'exposed_to_privilege' | 'exposed_to_sensitive_asset' | 'identity_to_privileged_resource';

export type AttackPathStatus = 'potential' | 'incomplete';

export interface PathEdgeView {
  relationshipId: string | null;
  relationshipKey: string;
  type: string;
  from: EntityRef;
  to: EntityRef;
  fromLabel: string;
  toLabel: string;
  verification: VerificationStatus;
  confidence: number;
  evidenceIds: string[];
  provenance: string;
  assumption: string;
}

export interface SupportingFindingView {
  findingId: string;
  title: string;
  engine: string;
  category: string;
  severity: Severity;
  verification: VerificationStatus;
  confidence: number;
  riskScore: number | null;
  riskBand: string | null;
  evidenceIds: string[];
  advisoryIds: string[];
  cveIds: string[];
  packageName: string | null;
  packageVersion: string | null;
  packagePurl: string | null;
  fixedVersion: string | null;
  recommendation: string | null;
  ruleCode: string | null;
  ruleFacts: Record<string, unknown> | null;
}

export interface PathRemediationAction {
  action: 'remove_relationship' | 'restrict_assignment' | 'fix_vulnerability' | 'remove_exposure' | 'isolate_service';
  targetId: string;
  label: string;
  description: string;
  simulationOnly: true;
}

export interface PathContext {
  highestFindingSeverity: Severity | null;
  supportingRiskScores: Array<{ findingId: string; title: string; riskScore: number | null; riskBand: string | null }>;
  assetCriticality: AssetCriticality | null;
  internetExposed: boolean;
  privileged: boolean;
  pathLength: number;
  evidenceConfidence: number;
}

export interface PathAssessment {
  score: number;
  severity: Severity;
  confidence: number;
  factors: RiskFactor[];
  explanation: string;
  inputHash: string;
  algorithmVersion: string;
  verification: VerificationStatus;
}

export interface AnalyzedAttackPath {
  pathId: string;
  dedupKey: string;
  pathType: AttackPathType;
  title: string;
  description: string;
  status: AttackPathStatus;
  verification: VerificationStatus;
  confidence: number;
  severity: Severity;
  pathLength: number;
  entry: EntityRef;
  destination: EntityRef;
  nodes: EntityRef[];
  edges: PathEdgeView[];
  affectedEntities: EntityRef[];
  supportingFindings: SupportingFindingView[];
  evidenceIds: string[];
  assumptions: string[];
  missingConditions: string[];
  remediation: PathRemediationAction[];
  context: PathContext;
  assessment: PathAssessment;
  disclaimer: string;
}

export interface PathAnalysisSummary {
  total: number;
  byType: Record<string, number>;
  byStatus: Record<string, number>;
  byVerification: Record<string, number>;
  highestScore: number | null;
  entryPoints: number;
  destinations: number;
}

export interface PathAnalysisResult {
  paths: AnalyzedAttackPath[];
  summary: PathAnalysisSummary;
  limits: PathLimits;
  truncated: boolean;
  limitedEntries: number;
  expansions: number;
  generatedAt: string;
  algorithmVersion: string;
  pathRulesVersion: string;
}

const TRAVERSAL_TYPES = new Set([
  'hosts',
  'exposes',
  'connects_to',
  'depends_on',
  'can_access',
  'administers',
  'trusts',
  'member_of',
  'grants',
]);

const EDGE_TYPE_ORDER = ['hosts', 'exposes', 'connects_to', 'depends_on', 'can_access', 'administers', 'trusts', 'member_of', 'grants'];

const EDGE_ASSUMPTION: Record<string, string> = {
  hosts: 'Hosting is declared in the imported infrastructure model; runtime deployment is not live-verified.',
  exposes: 'Exposure classification is declared in the imported infrastructure model or recorded asset context.',
  connects_to: 'Connectivity is declared in the imported infrastructure model and is not live-verified.',
  depends_on: 'A service or asset dependency does not by itself prove network reachability.',
  can_access: 'Modeled access does not prove that an attacker controls the identity or can authenticate.',
  administers: 'Administrative access is declared in the imported model and does not prove an attacker holds those credentials.',
  trusts: 'A trust relationship is declared in the imported model; the ability to abuse the trust is not proven.',
  member_of: 'A role assignment is a verified fact of the uploaded PRIVILEGE snapshot; it does not prove that an attacker controls the identity.',
  grants: 'A permission grant is a verified fact of the uploaded PRIVILEGE snapshot; it does not prove misuse.',
};

const GLOBAL_ASSUMPTION = 'A modeled path is a potential attack path, not proof of compromise, reachability or exploitation.';

const KIND_ORDER: Record<string, number> = { asset: 0, service: 1, identity: 2, role: 3, permission: 4, software_package: 5, vulnerability: 6 };

const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const INACTIVE = new Set(['resolved', 'accepted_risk', 'false_positive']);

const PATH_DISCLAIMER =
  'Potential attack path modeled from authorized imported infrastructure data and linked findings. It does not prove compromise, exploitation, attacker control of an identity, or live network reachability.';

export function attackPathFindingDedupKey(pathId: string, destinationId: string): string {
  return buildDedupKey({ category: 'attack_path', externalId: pathId, primaryEntityId: destinationId, title: pathId });
}

export function attackmapRelationshipDedupKey(type: string, from: EntityRef, to: EntityRef): string {
  return `rel:${stableHash(`${type}|${from.kind}:${from.id}|${to.kind}:${to.id}`)}`;
}

function keyOf(ref: { kind: string; id: string }): string {
  return `${ref.kind}:${ref.id}`;
}

function clampLimit(value: number | undefined, fallback: number, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  return Math.min(Math.max(Math.round(value), min), max);
}

function resolveLimits(input?: Partial<PathLimits>): PathLimits {
  return {
    maxDepth: clampLimit(input?.maxDepth, PATH_LIMITS.maxDepth, 1, 10),
    maxPathsPerEntry: clampLimit(input?.maxPathsPerEntry, PATH_LIMITS.maxPathsPerEntry, 1, 20),
    maxPaths: clampLimit(input?.maxPaths, PATH_LIMITS.maxPaths, 1, 300),
    maxExpansions: clampLimit(input?.maxExpansions, PATH_LIMITS.maxExpansions, 1, 50_000),
  };
}

interface NodeInfo {
  ref: EntityRef;
  label: string;
  kind: string;
  asset?: AnalyzerAsset;
  service?: AnalyzerService;
  identity?: AnalyzerIdentity;
  role?: AnalyzerRole;
  permission?: AnalyzerPermission;
}

interface GraphEdge {
  rel: Relationship;
  type: string;
  fromKey: string;
  toKey: string;
  relationshipKey: string;
}

interface PathState {
  entryKey: string;
  entryKind: string;
  nodeKey: string;
  nodes: string[];
  edges: GraphEdge[];
  depth: number;
}

interface Destination {
  pathType: AttackPathType;
  nodeKey: string;
  supporting: Finding[];
  privileged: boolean;
  missingConditions: string[];
  severityBasis: string;
}

function supportingFindingView(finding: Finding, scores: Record<string, AnalyzerFindingScore> | undefined): SupportingFindingView {
  const details = finding.details ?? {};
  const rule = details.rule as { code?: unknown; name?: unknown } | undefined;
  const pkg = details.package as { name?: unknown; version?: unknown; purl?: unknown } | undefined;
  const remediation = details.remediation as { summary?: unknown; fixedVersion?: unknown } | undefined;
  const advisoryIds: string[] = [];
  const osvId = typeof details.osvId === 'string' ? details.osvId : null;
  if (osvId) advisoryIds.push(osvId);
  const cveIds = Array.isArray(details.cveIds) ? details.cveIds.filter((v): v is string => typeof v === 'string') : [];
  const fixedVersion =
    typeof details.fixedVersion === 'string' && details.fixedVersion.length > 0
      ? details.fixedVersion
      : typeof remediation?.fixedVersion === 'string' && remediation.fixedVersion.length > 0
        ? remediation.fixedVersion
        : null;
  const recommendation =
    typeof details.recommendation === 'string'
      ? details.recommendation
      : typeof remediation?.summary === 'string'
        ? remediation.summary
        : null;
  const score = scores?.[finding.id] ?? null;
  return {
    findingId: finding.id,
    title: finding.title,
    engine: finding.source.engine,
    category: finding.category,
    severity: finding.severity,
    verification: finding.verification,
    confidence: finding.confidence,
    riskScore: score ? score.score : null,
    riskBand: score ? score.riskBand : null,
    evidenceIds: finding.evidenceIds,
    advisoryIds,
    cveIds,
    packageName: typeof pkg?.name === 'string' ? pkg.name : null,
    packageVersion: typeof pkg?.version === 'string' ? pkg.version : null,
    packagePurl: typeof pkg?.purl === 'string' ? pkg.purl : null,
    fixedVersion,
    recommendation,
    ruleCode: typeof rule?.code === 'string' ? rule.code : null,
    ruleFacts: details.facts && typeof details.facts === 'object' && !Array.isArray(details.facts) ? (details.facts as Record<string, unknown>) : null,
  };
}

/**
 * Run bounded path analysis over stored relationships and findings.
 * Deterministic for the same input and overrides.
 */
export function analyzeAttackPaths(input: PathAnalysisInput, overrides: PathSimulationOverrides = {}): PathAnalysisResult {
  const limits = resolveLimits(input.limits);
  const removedRelationships = new Set(overrides.removedRelationships ?? []);
  const removedFindings = new Set(overrides.removedFindings ?? []);
  const removedExposure = new Set(overrides.removedExposureEntityIds ?? []);
  const isolated = new Set(overrides.isolatedEntityIds ?? []);

  // ----------------------------- Nodes -----------------------------------
  const nodes = new Map<string, NodeInfo>();
  for (const asset of input.assets) {
    const ref: EntityRef = { kind: 'asset', id: asset.id, label: asset.name };
    nodes.set(keyOf(ref), { ref, label: asset.name, kind: 'asset', asset });
  }
  for (const service of input.services) {
    const ref: EntityRef = { kind: 'service', id: service.id, label: service.name };
    nodes.set(keyOf(ref), { ref, label: service.name, kind: 'service', service });
  }
  for (const identity of input.identities) {
    const label = identity.displayName ?? identity.principal;
    const ref: EntityRef = { kind: 'identity', id: identity.id, label };
    nodes.set(keyOf(ref), { ref, label, kind: 'identity', identity });
  }
  for (const role of input.roles) {
    const ref: EntityRef = { kind: 'role', id: role.id, label: role.name };
    nodes.set(keyOf(ref), { ref, label: role.name, kind: 'role', role });
  }
  for (const permission of input.permissions) {
    const ref: EntityRef = { kind: 'permission', id: permission.id, label: permission.key };
    nodes.set(keyOf(ref), { ref, label: permission.key, kind: 'permission', permission });
  }
  const ensureNode = (ref: EntityRef): NodeInfo => {
    const key = keyOf(ref);
    const existing = nodes.get(key);
    if (existing) {
      if (!existing.ref.label && ref.label) existing.ref = { ...existing.ref, label: ref.label };
      return existing;
    }
    const info: NodeInfo = { ref: { ...ref, label: ref.label ?? ref.id }, label: ref.label ?? ref.id, kind: ref.kind };
    nodes.set(key, info);
    return info;
  };

  // ----------------------------- Findings --------------------------------
  const activeFindings = input.findings.filter(
    (finding) => !INACTIVE.has(finding.status) && finding.source.engine !== 'attackmap' && finding.category !== 'attack_path' && !removedFindings.has(finding.id),
  );
  const findingsByEntity = new Map<string, Finding[]>();
  for (const finding of activeFindings) {
    for (const entity of finding.affectedEntities) {
      const key = keyOf(entity);
      const list = findingsByEntity.get(key) ?? [];
      list.push(finding);
      findingsByEntity.set(key, list);
    }
  }
  const sortFindings = (list: Finding[]): Finding[] => {
    const unique = [...new Map(list.map((f) => [f.id, f])).values()];
    return unique.sort(
      (a, b) =>
        SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
        (input.findingScores?.[b.id]?.score ?? -1) - (input.findingScores?.[a.id]?.score ?? -1) ||
        a.id.localeCompare(b.id),
    );
  };

  // --------------------------- Privilege flags ---------------------------
  const privilegedRoles = new Set<string>();
  const privilegedPermissions = new Set<string>();
  for (const permission of input.permissions) {
    if (isWildcardPermission(permission) || sensitiveReason(permission) !== null) {
      privilegedPermissions.add(permission.id);
    }
  }
  for (const rel of input.relationships) {
    if (rel.type !== 'grants' || rel.from.kind !== 'role' || rel.to.kind !== 'permission') continue;
    if (rel.to.id && privilegedPermissions.has(rel.to.id)) privilegedRoles.add(rel.from.id);
  }
  for (const finding of activeFindings) {
    if (finding.source.engine !== 'privilege') continue;
    for (const entity of finding.affectedEntities) {
      if (entity.kind === 'role') privilegedRoles.add(entity.id);
    }
  }

  // ----------------------------- Edges -----------------------------------
  const adjacency = new Map<string, GraphEdge[]>();
  const allEdges: GraphEdge[] = [];
  for (const rel of input.relationships) {
    if (!TRAVERSAL_TYPES.has(rel.type)) continue;
    if (removedRelationships.has(rel.id) || removedRelationships.has(rel.dedupKey)) continue;
    const fromKey = keyOf(rel.from);
    const toKey = keyOf(rel.to);
    if (fromKey === toKey) continue;
    ensureNode(rel.from);
    ensureNode(rel.to);
    const fromInfo = nodes.get(fromKey);
    const toInfo = nodes.get(toKey);
    if (!fromInfo || !toInfo) continue;
    if (isolated.has(rel.from.id) || isolated.has(rel.to.id)) continue;
    if (!transitionAllowed(rel.type, fromInfo.kind, toInfo.kind)) continue;
    const edge: GraphEdge = { rel, type: rel.type, fromKey, toKey, relationshipKey: rel.dedupKey };
    allEdges.push(edge);
    const list = adjacency.get(fromKey) ?? [];
    list.push(edge);
    adjacency.set(fromKey, list);
  }
  for (const list of adjacency.values()) {
    list.sort(
      (a, b) =>
        EDGE_TYPE_ORDER.indexOf(a.type) - EDGE_TYPE_ORDER.indexOf(b.type) ||
        (KIND_ORDER[nodes.get(a.toKey)?.kind ?? ''] ?? 9) - (KIND_ORDER[nodes.get(b.toKey)?.kind ?? ''] ?? 9) ||
        a.toKey.localeCompare(b.toKey) ||
        a.relationshipKey.localeCompare(b.relationshipKey) ||
        a.rel.id.localeCompare(b.rel.id),
    );
  }

  // ----------------------------- Entries ---------------------------------
  const entries: string[] = [];
  for (const asset of [...input.assets].sort((a, b) => a.id.localeCompare(b.id))) {
    if (asset.context.internetExposed === true && !removedExposure.has(asset.id) && !isolated.has(asset.id)) {
      const key = `asset:${asset.id}`;
      if (nodes.has(key)) entries.push(key);
    }
  }
  for (const service of [...input.services].sort((a, b) => a.id.localeCompare(b.id))) {
    if (service.exposure === 'internet' && !removedExposure.has(service.id) && !isolated.has(service.id)) {
      const key = `service:${service.id}`;
      if (nodes.has(key)) entries.push(key);
    }
  }
  for (const identity of [...input.identities].sort((a, b) => a.id.localeCompare(b.id))) {
    const key = `identity:${identity.id}`;
    if (isolated.has(identity.id)) continue;
    if ((adjacency.get(key)?.length ?? 0) > 0 && nodes.has(key)) entries.push(key);
  }

  // ------------------------------ Search ---------------------------------
  const queue: PathState[] = entries.map((entryKey) => ({
    entryKey,
    entryKind: nodes.get(entryKey)?.kind ?? '',
    nodeKey: entryKey,
    nodes: [entryKey],
    edges: [],
    depth: 0,
  }));
  const pathCountByEntry = new Map<string, number>();
  const limitedEntrySet = new Set<string>();
  const seenPathKeys = new Set<string>();
  const found: Array<{ state: PathState; destination: Destination }> = [];
  let expansions = 0;
  let truncated = false;

  const inspectDestination = (state: PathState): Destination | null => {
    const node = nodes.get(state.nodeKey);
    if (!node) return null;
    const entryKind = state.entryKind;
    const entryKey = state.entryKey;

    if (node.kind === 'software_package') {
      if (entryKind === 'identity') return null;
      const supporting = sortFindings(findingsByEntity.get(state.nodeKey) ?? []).filter((f) => f.source.engine === 'vulntrace');
      if (supporting.length === 0) return null;
      const missing: string[] = [];
      const weakestEdge = weakestVerification(state.edges.map((e) => e.rel.verification));
      if (weakestEdge !== 'verified') missing.push(`At least one relationship on the path is ${weakestEdge} rather than a verified fact of the imported data.`);
      const serviceToPackage = state.edges.some((e) => e.type === 'depends_on' && (nodes.get(e.fromKey)?.kind === 'service') && nodes.get(e.toKey)?.kind === 'software_package' && e.rel.attributes.source === 'attackmap_import');
      if (serviceToPackage) {
        missing.push('The link from the service to the vulnerable package comes from the imported infrastructure model, not from a software inventory.');
      }
      return { pathType: 'exposed_to_vulnerability', nodeKey: state.nodeKey, supporting, privileged: false, missingConditions: missing, severityBasis: 'highest supporting vulnerability finding severity' };
    }

    if (node.kind === 'role' || node.kind === 'permission') {
      const privileged = node.kind === 'role' ? privilegedRoles.has(node.ref.id) : privilegedPermissions.has(node.ref.id);
      if (!privileged) return null;
      const supporting = sortFindings(
        state.nodes.flatMap((key) => findingsByEntity.get(key) ?? []).filter((f) => f.source.engine === 'privilege'),
      );
      const missing: string[] = [];
      const weakestEdge = weakestVerification(state.edges.map((e) => e.rel.verification));
      if (weakestEdge !== 'verified') missing.push(`At least one relationship on the path is ${weakestEdge} rather than a verified fact of the imported data.`);
      const reachesIdentity = state.nodes.some((key) => nodes.get(key)?.kind === 'identity');
      if (!reachesIdentity && entryKind !== 'identity') {
        missing.push('No identity is modeled on this path; an attacker would still need a way to act through the entry asset or service.');
      }
      return {
        pathType: entryKind === 'identity' ? 'identity_to_privileged_resource' : 'exposed_to_privilege',
        nodeKey: state.nodeKey,
        supporting,
        privileged: true,
        missingConditions: missing,
        severityBasis: supporting.length > 0 ? 'highest supporting PRIVILEGE finding severity' : 'privileged destination with a wildcard or sensitive grant',
      };
    }

    if (node.kind === 'asset' && state.nodeKey !== entryKey) {
      const asset = node.asset;
      if (!asset || (asset.criticality !== 'critical' && asset.criticality !== 'high')) return null;
      if (asset.context.internetExposed === true && state.depth < 1) return null;
      const supporting = sortFindings(
        state.nodes.flatMap((key) => findingsByEntity.get(key) ?? []).filter((f) => f.source.engine === 'vulntrace' || f.source.engine === 'privilege'),
      );
      const missing: string[] = [];
      const weakestEdge = weakestVerification(state.edges.map((e) => e.rel.verification));
      if (weakestEdge !== 'verified') missing.push(`At least one relationship on the path is ${weakestEdge} rather than a verified fact of the imported data.`);
      if (supporting.length === 0) {
        missing.push('No open VULNTRACE or PRIVILEGE finding supports this modeled path; it shows a possible route to a sensitive asset only.');
      }
      return {
        pathType: entryKind === 'identity' ? 'identity_to_privileged_resource' : 'exposed_to_sensitive_asset',
        nodeKey: state.nodeKey,
        supporting,
        privileged: false,
        missingConditions: missing,
        severityBasis: supporting.length > 0 ? 'highest supporting finding severity' : `destination asset criticality (${asset.criticality})`,
      };
    }
    return null;
  };

  while (queue.length > 0) {
    if (expansions >= limits.maxExpansions) {
      truncated = true;
      break;
    }
    const state = queue.shift() as PathState;
    expansions += 1;
    const currentCount = pathCountByEntry.get(state.entryKey) ?? 0;
    if (currentCount >= limits.maxPathsPerEntry) {
      limitedEntrySet.add(state.entryKey);
      continue;
    }

    if (state.depth > 0) {
      const destination = inspectDestination(state);
      if (destination) {
        const pathKey = `${state.entryKey}>${destination.nodeKey}|${state.nodes.join('>')}|${state.edges.map((e) => `${e.type}:${e.relationshipKey}`).join(',')}`;
        if (!seenPathKeys.has(pathKey)) {
          if (found.length >= limits.maxPaths) {
            truncated = true;
            break;
          }
          seenPathKeys.add(pathKey);
          found.push({ state, destination });
          pathCountByEntry.set(state.entryKey, (pathCountByEntry.get(state.entryKey) ?? 0) + 1);
          if ((pathCountByEntry.get(state.entryKey) ?? 0) >= limits.maxPathsPerEntry) limitedEntrySet.add(state.entryKey);
        }
      }
    }
    if (state.depth >= limits.maxDepth) continue;
    const current = nodes.get(state.nodeKey);
    if (!current) continue;
    if (current.kind === 'role' || current.kind === 'permission') continue;
    const outgoing = adjacency.get(state.nodeKey) ?? [];
    for (const edge of outgoing) {
      if (state.nodes.includes(edge.toKey)) continue; // cycle detection
      if (isolated.has(nodes.get(edge.toKey)?.ref.id ?? '')) continue;
      queue.push({
        entryKey: state.entryKey,
        entryKind: state.entryKind,
        nodeKey: edge.toKey,
        nodes: [...state.nodes, edge.toKey],
        edges: [...state.edges, edge],
        depth: state.depth + 1,
      });
    }
  }

  // ---------------------------- Build paths ------------------------------
  const paths: AnalyzedAttackPath[] = [];
  for (const { state, destination } of found) {
    const path = buildPath(state, destination, input, nodes);
    paths.push(path);
  }
  paths.sort(
    (a, b) =>
      b.assessment.score - a.assessment.score ||
      b.confidence - a.confidence ||
      a.pathLength - b.pathLength ||
      a.pathId.localeCompare(b.pathId),
  );

  const byType: Record<string, number> = {};
  const byStatus: Record<string, number> = {};
  const byVerification: Record<string, number> = {};
  for (const path of paths) {
    byType[path.pathType] = (byType[path.pathType] ?? 0) + 1;
    byStatus[path.status] = (byStatus[path.status] ?? 0) + 1;
    byVerification[path.verification] = (byVerification[path.verification] ?? 0) + 1;
  }
  return {
    paths,
    summary: {
      total: paths.length,
      byType,
      byStatus,
      byVerification,
      highestScore: paths.length > 0 ? Math.max(...paths.map((p) => p.assessment.score)) : null,
      entryPoints: new Set(paths.map((p) => keyOf(p.entry))).size,
      destinations: new Set(paths.map((p) => keyOf(p.destination))).size,
    },
    limits,
    truncated,
    limitedEntries: limitedEntrySet.size,
    expansions,
    generatedAt: new Date().toISOString(),
    algorithmVersion: 'surface-risk-0.2',
    pathRulesVersion: ATTACKMAP_PATH_RULES_VERSION,
  };
}

function weakestVerification(statuses: VerificationStatus[]): VerificationStatus {
  const order: VerificationStatus[] = ['hypothetical', 'unverified', 'inferred', 'verified'];
  let weakest: VerificationStatus = 'verified';
  for (const status of statuses) {
    if (order.indexOf(status) < order.indexOf(weakest)) weakest = status;
  }
  return weakest;
}

/** Only transitions whose meaning supports the modeled step are allowed. */
function transitionAllowed(type: string, fromKind: string, toKind: string): boolean {
  if (fromKind === 'vulnerability' || toKind === 'vulnerability' || fromKind === 'finding' || toKind === 'finding') return false;
  const infraFrom = fromKind === 'asset' || fromKind === 'service';
  const infraTo = toKind === 'asset' || toKind === 'service';
  switch (type) {
    case 'hosts':
      return fromKind === 'asset' && toKind === 'service';
    case 'exposes':
      return infraFrom && infraTo;
    case 'connects_to':
      return infraFrom && infraTo;
    case 'depends_on':
      if (toKind === 'software_package') return fromKind === 'asset' || fromKind === 'service' || fromKind === 'software_package';
      if (fromKind === 'software_package') return toKind === 'software_package';
      return infraFrom && infraTo;
    case 'can_access':
      return (fromKind === 'identity' || infraFrom) && infraTo;
    case 'administers':
      return fromKind === 'identity' && (infraTo || toKind === 'role' || toKind === 'permission');
    case 'trusts':
      return (infraFrom || fromKind === 'identity') && (infraTo || toKind === 'identity' || toKind === 'role');
    case 'member_of':
      return fromKind === 'identity' && toKind === 'role';
    case 'grants':
      return fromKind === 'role' && toKind === 'permission';
    default:
      return false;
  }
}

function buildPath(
  state: PathState,
  destination: Destination,
  input: PathAnalysisInput,
  nodes: Map<string, NodeInfo>,
): AnalyzedAttackPath {
  const entryNode = nodes.get(state.entryKey) as NodeInfo;
  const destNode = nodes.get(destination.nodeKey) as NodeInfo;
  const orderedNodes = state.nodes.map((key) => nodes.get(key)).filter((n): n is NodeInfo => Boolean(n));
  const uniqueNodes = [...new Map(orderedNodes.map((n) => [keyOf(n.ref), n])).values()];
  const edgeViews: PathEdgeView[] = state.edges.map((edge) => {
    const from = nodes.get(edge.fromKey) as NodeInfo;
    const to = nodes.get(edge.toKey) as NodeInfo;
    const attrs = edge.rel.attributes ?? {};
    const provenance = typeof attrs.provenance === 'string' && attrs.provenance.length > 0 ? attrs.provenance : attrs.source ?? 'stored relationship';
    return {
      relationshipId: edge.rel.id || null,
      relationshipKey: edge.relationshipKey,
      type: edge.type,
      from: from.ref,
      to: to.ref,
      fromLabel: from.label,
      toLabel: to.label,
      verification: edge.rel.verification,
      confidence: edge.rel.confidence,
      evidenceIds: edge.rel.evidenceIds,
      provenance,
      assumption: EDGE_ASSUMPTION[edge.type] ?? 'Modeled from a stored relationship.',
    };
  });

  const supportingFindings = destination.supporting.slice(0, 6).map((finding) => supportingFindingView(finding, input.findingScores));
  const highest = destination.supporting[0];
  const severity: Severity = highest
    ? highest.severity
    : destination.pathType === 'exposed_to_sensitive_asset'
      ? destinationDestinationCriticality(destNode) === 'critical'
        ? 'high'
        : destinationDestinationCriticality(destNode) === 'high'
          ? 'medium'
          : 'low'
      : 'medium';

  const assumptions = [GLOBAL_ASSUMPTION];
  for (const edge of edgeViews) {
    if (!assumptions.includes(edge.assumption)) assumptions.push(edge.assumption);
  }

  const missingConditions = [...destination.missingConditions];
  if (supportingFindings.some((f) => f.verification !== 'verified' && f.engine === 'vulntrace') && destination.pathType === 'exposed_to_vulnerability') {
    if (!missingConditions.some((m) => m.includes('vulnerability finding'))) {
      missingConditions.push('At least one supporting vulnerability finding is not a verified advisory match.');
    }
  }

  const status: AttackPathStatus = missingConditions.length > 0 ? 'incomplete' : 'potential';
  const verification: VerificationStatus = status === 'incomplete' ? 'hypothetical' : 'inferred';

  const findingIds = destination.supporting.map((f) => f.id).sort();
  const edgeKeys = state.edges.map((e) => `${e.type}:${e.relationshipKey}`);
  const pathId = `pth_${stableHash({
    organizationId: input.organizationId,
    entry: state.entryKey,
    destination: destination.nodeKey,
    nodes: state.nodes,
    edges: edgeKeys,
    findings: findingIds,
  })}`;

  let confidence = 1;
  for (const edge of state.edges) confidence *= edge.rel.confidence;
  for (const finding of destination.supporting.slice(0, 6)) confidence *= finding.confidence;
  confidence = Math.round(Math.min(1, Math.max(0, confidence)) * 1000) / 1000;

  const evidenceIds = [
    ...new Set([
      ...state.edges.flatMap((e) => e.rel.evidenceIds),
      ...destination.supporting.flatMap((f) => f.evidenceIds),
    ]),
  ].sort();

  const affectedEntities: EntityRef[] = [];
  const pushEntity = (ref: EntityRef) => {
    if (affectedEntities.length >= 12) return;
    if (affectedEntities.some((e) => keyOf(e) === keyOf(ref))) return;
    affectedEntities.push({ kind: ref.kind, id: ref.id, label: ref.label });
  };
  pushEntity(destNode.ref);
  pushEntity(entryNode.ref);
  for (const node of orderedNodes) pushEntity(node.ref);

  const context: PathContext = {
    highestFindingSeverity: highest?.severity ?? null,
    supportingRiskScores: supportingFindings.map((f) => ({
      findingId: f.findingId,
      title: f.title,
      riskScore: f.riskScore,
      riskBand: f.riskBand,
    })),
    assetCriticality: dominantCriticality(uniqueNodes),
    internetExposed: entryNode.kind === 'service' ? (entryNode.service?.exposure === 'internet' || entryNode.asset?.context.internetExposed === true) : entryNode.asset?.context.internetExposed === true,
    privileged: destination.privileged || uniqueNodes.some((n) => n.asset?.context.privileged === true),
    pathLength: state.edges.length,
    evidenceConfidence: confidence,
  };

  const entryRef: EntityRef = { kind: entryNode.ref.kind, id: entryNode.ref.id, label: entryNode.label };
  const destinationRef: EntityRef = { kind: destNode.ref.kind, id: destNode.ref.id, label: destNode.label };
  const title = `${entryNode.label} → ${destNode.label}`;

  const remediation = buildRemediation(state, destination, entryNode, destNode, supportingFindings, nodes);
  const path: Omit<AnalyzedAttackPath, 'assessment'> = {
    pathId,
    dedupKey: attackPathFindingDedupKey(pathId, destNode.ref.id),
    pathType: destination.pathType,
    title,
    description: describePath(destination.pathType, entryNode, destNode, state.edges.length, status),
    status,
    verification,
    confidence,
    severity,
    pathLength: state.edges.length,
    entry: entryRef,
    destination: destinationRef,
    nodes: orderedNodes.map((n) => ({ kind: n.ref.kind, id: n.ref.id, label: n.label })),
    edges: edgeViews,
    affectedEntities,
    supportingFindings,
    evidenceIds,
    assumptions,
    missingConditions,
    remediation,
    context,
    disclaimer: PATH_DISCLAIMER,
  };
  const assessment = assessAttackPath(path, input.entityContext);
  return { ...path, assessment };
}

function destinationDestinationCriticality(node: NodeInfo): AssetCriticality | null {
  return node.asset?.criticality ?? null;
}

function dominantCriticality(nodes: NodeInfo[]): AssetCriticality | null {
  const order: Record<AssetCriticality, number> = { critical: 4, high: 3, medium: 2, low: 1 };
  let best: AssetCriticality | null = null;
  for (const node of nodes) {
    const value = node.asset?.criticality;
    if (!value) continue;
    if (!best || order[value] > order[best]) best = value;
  }
  return best;
}

function describePath(type: AttackPathType, entry: NodeInfo, destination: NodeInfo, steps: number, status: AttackPathStatus): string {
  const base = (() => {
    switch (type) {
      case 'exposed_to_vulnerability':
        return `An internet-exposed entry (${entry.label}) reaches ${destination.label} through ${steps} modeled relationship(s), and an open VULNTRACE finding affects that package.`;
      case 'exposed_to_privilege':
        return `An internet-exposed entry (${entry.label}) reaches the privileged resource ${destination.label} through ${steps} modeled relationship(s).`;
      case 'exposed_to_sensitive_asset':
        return `An internet-exposed entry (${entry.label}) reaches the sensitive asset ${destination.label} through ${steps} modeled relationship(s).`;
      case 'identity_to_privileged_resource':
        return `Identity ${entry.label} reaches the privileged resource ${destination.label} through ${steps} modeled relationship(s).`;
    }
  })();
  return `${base} This is a ${status === 'potential' ? 'potential' : 'potential but incomplete'} path modeled from imported data, not proof of compromise or reachability.`;
}

function buildRemediation(
  state: PathState,
  destination: Destination,
  entryNode: NodeInfo,
  destNode: NodeInfo,
  supportingFindings: SupportingFindingView[],
  nodes: Map<string, NodeInfo>,
): PathRemediationAction[] {
  const actions: PathRemediationAction[] = [];
  const seen = new Set<string>();
  const add = (action: PathRemediationAction) => {
    const key = `${action.action}|${action.targetId}`;
    if (seen.has(key) || actions.length >= 8) return;
    seen.add(key);
    actions.push(action);
  };

  for (const finding of supportingFindings) {
    if (finding.engine !== 'vulntrace') continue;
    const fixed = finding.fixedVersion ? ` Replace the vulnerable dependency with version ${finding.fixedVersion} or later.` : ' No fixed version is listed in the advisory; apply a vendor fix or compensating control.';
    add({
      action: 'fix_vulnerability',
      targetId: finding.findingId,
      label: finding.fixedVersion ? `Upgrade ${finding.packageName ?? 'the package'} to ${finding.fixedVersion}` : `Remediate ${finding.advisoryIds[0] ?? 'the advisory'}`,
      description: `Simulate remediating "${finding.title}".${fixed} The stored finding is not changed.`,
      simulationOnly: true,
    });
  }

  for (const edge of state.edges) {
    const from = nodes.get(edge.fromKey);
    const to = nodes.get(edge.toKey);
    if (!from || !to) continue;
    if (edge.type === 'member_of') {
      add({
        action: 'restrict_assignment',
        targetId: edge.rel.id,
        label: `Remove role assignment ${from.label} → ${to.label}`,
        description: `Simulate removing the verified PRIVILEGE role assignment from ${from.label} to ${to.label}. Confirm with the role owner before a real change.`,
        simulationOnly: true,
      });
      continue;
    }
    if (edge.type === 'depends_on' && to.kind === 'software_package') continue;
    if (edge.rel.attributes.source === 'attackmap_import') {
      add({
        action: 'remove_relationship',
        targetId: edge.rel.id || edge.relationshipKey,
        label: `Remove ${edge.type} relationship ${from.label} → ${to.label}`,
        description: `Simulate removing the imported ${edge.type} relationship from ${from.label} to ${to.label} (provenance: ${edge.rel.attributes.provenance ?? 'imported model'}). The stored model is not changed.`,
        simulationOnly: true,
      });
    }
  }

  if (destination.pathType !== 'identity_to_privileged_resource') {
    add({
      action: 'remove_exposure',
      targetId: entryNode.ref.id,
      label: `Remove internet exposure from ${entryNode.label}`,
      description: `Simulate removing external reachability from ${entryNode.label}. The recorded asset context or service exposure is not changed.`,
      simulationOnly: true,
    });
  }

  for (const node of state.nodes) {
    const info = nodes.get(node);
    if (info?.kind === 'service') {
      add({
        action: 'isolate_service',
        targetId: info.ref.id,
        label: `Isolate service ${info.label}`,
        description: `Simulate isolating service ${info.label}: every modeled relationship that touches the service is ignored while the rest of the model stays.`,
        simulationOnly: true,
      });
    }
  }

  if (actions.length === 0) {
    add({
      action: 'remove_relationship',
      targetId: state.edges[0]?.relationshipKey ?? state.edges[0]?.rel.id ?? destNode.ref.id,
      label: `Review the modeled path to ${destNode.label}`,
      description: 'No single removable imported edge or supported finding is available. Review the modeled relationships with the model owner.',
      simulationOnly: true,
    });
  }
  return actions;
}

/**
 * Score one path with the existing surface-risk-0.2 finding formula. Severity,
 * verification, confidence, asset criticality and recorded exposure context
 * behave exactly as for findings. Path length and missing conditions are
 * shown as explanatory factors with value 0; they do not change weights.
 */
export function assessAttackPath(
  path: Pick<AnalyzedAttackPath, 'pathId' | 'severity' | 'confidence' | 'verification' | 'affectedEntities' | 'evidenceIds' | 'pathLength' | 'missingConditions' | 'context' | 'pathType'>,
  entityContext: Record<string, EntityRiskContext>,
): PathAssessment {
  const result = scoreFinding({
    finding: {
      id: path.pathId,
      severity: path.severity,
      confidence: path.confidence,
      verification: path.verification,
      affectedEntities: path.affectedEntities,
      evidenceIds: path.evidenceIds,
      correlationKey: null,
    },
    entityContext,
  });
  const extra: RiskFactor[] = [
    {
      code: 'path_context',
      label: 'Path length and context (explanatory)',
      input: `${path.pathLength} step(s); internet exposed ${path.context.internetExposed ? 'yes' : 'no'}; privileged ${path.context.privileged ? 'yes' : 'no'}; criticality ${path.context.assetCriticality ?? 'unknown'}`,
      value: 0,
      kind: 'adjustment',
      explanation:
        'Path length, internet exposure, privilege context and asset criticality are shown for analysts. In surface-risk-0.2 the criticality and exposure multipliers above apply through the affected entities; path length does not change the weight.',
      evidenceIds: path.evidenceIds,
    },
  ];
  if (path.missingConditions.length > 0) {
    extra.push({
      code: 'missing_conditions',
      label: 'Missing conditions (explanatory)',
      input: path.missingConditions.join(' '),
      value: 0,
      kind: 'adjustment',
      explanation: 'The path is hypothetical because one or more required conditions are not supported by the imported data or linked findings.',
      evidenceIds: [],
    });
  }
  return {
    score: result.score,
    severity: result.severity,
    confidence: result.confidence,
    factors: [...result.factors, ...extra],
    explanation: `${result.explanation} Path length ${path.pathLength} step(s)${path.missingConditions.length > 0 ? '; missing conditions make this an incomplete, hypothetical path' : ''}.`,
    inputHash: result.inputHash,
    algorithmVersion: result.algorithmVersion,
    verification: path.verification,
  };
}

export function pathToFindingDetails(path: AnalyzedAttackPath): Record<string, unknown> {
  return {
    pathId: path.pathId,
    pathType: path.pathType,
    pathRulesVersion: ATTACKMAP_PATH_RULES_VERSION,
    status: path.status,
    riskAssessment: path.assessment,
    rawFindingSeverity: path.severity,
    entry: path.entry,
    destination: path.destination,
    nodes: path.nodes,
    edges: path.edges,
    pathLength: path.pathLength,
    supportingFindings: path.supportingFindings,
    evidenceIds: path.evidenceIds,
    assumptions: path.assumptions,
    missingConditions: path.missingConditions,
    remediation: path.remediation,
    context: path.context,
    disclaimer: path.disclaimer,
    recommendation: path.remediation[0]?.description ?? 'Review the modeled path with the model owner.',
  };
}

/** Path analysis limits and path-rule version for docs/UI. */
export { PATH_LIMITS as ATTACKMAP_PATH_LIMITS };
