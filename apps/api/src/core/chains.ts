import { knowledgeStatusFromVerification, stableHash } from '@surface/shared';
import type { ChainConstructionRequest, ChainConstructionResult, ChainEdge, EntityRef, ExposureChain, Finding, Relationship, VerificationStatus } from '@surface/shared';
import { nowIso } from '../db/database.js';
import { newId } from '../lib/ids.js';
import { listFindings, listRelationships, replaceChains } from './repository.js';
import { combinedConfidence, weakestVerification } from './verification.js';

const INACTIVE_STATUSES = new Set(['resolved', 'false_positive', 'accepted_risk']);

const keyOf = (ref: { kind: string; id: string }): string => `${ref.kind}:${ref.id}`;

/**
 * Build exposure chains for an organization.
 *
 * Strategy 1 (dependency paths): for every finding on a software package,
 * find the shortest `depends_on` path from an application root (an asset with
 * no incoming dependency edge, or a package root) to the vulnerable package.
 * The chain shows how the application reaches the vulnerable package. All open
 * findings on the target package are members of the chain.
 *
 * Strategy 2 (connected components, P0 fallback): findings that do not affect
 * a software package use connected components of non-package relationships.
 * Components larger than maxDepth + 1 entities are skipped with a reason.
 *
 * Chain verification is always the weakest status of its parts, and chain
 * confidence is the product of part confidences.
 */
export function buildChainsForOrganization(db: Parameters<typeof listRelationships>[0], request: ChainConstructionRequest): ChainConstructionResult {
  const organizationId = request.organizationId;
  const maxDepth = Math.max(1, Math.min(request.maxDepth ?? 10, 20));
  const maxChains = Math.max(1, Math.min(request.maxChains ?? 40, 200));
  // ATTACKMAP modeled paths are separate from exposure chains: imported
  // infrastructure relationships and ATTACKMAP attack_path findings (which
  // always carry a pathId) never enter chains.
  const relationships = listRelationships(db, organizationId).filter((rel) => rel.attributes?.source !== 'attackmap_import');
  const findings = listFindings(db, organizationId).filter(
    (f) =>
      !INACTIVE_STATUSES.has(f.status) &&
      !(f.source.engine === 'attackmap' && f.category === 'attack_path' && typeof (f.details as { pathId?: unknown } | undefined)?.pathId === 'string'),
  );
  const now = nowIso();
  const chains: ExposureChain[] = [];
  const skipped: Array<{ reason: string }> = [];

  if (relationships.length === 0) {
    return { chains: [], skipped: [{ reason: 'No relationships exist for this organization.' }] };
  }

  const refs = new Map<string, EntityRef>();
  for (const rel of relationships) {
    refs.set(keyOf(rel.from), rel.from);
    refs.set(keyOf(rel.to), rel.to);
  }

  const handledFindings = new Set<string>();

  // ------------------------- Strategy 1: dependency paths ------------------
  const depRels = relationships.filter((r) => r.type === 'depends_on');
  const forward = new Map<string, string[]>();
  const incoming = new Set<string>();
  for (const rel of depRels) {
    const from = keyOf(rel.from);
    const to = keyOf(rel.to);
    if (from === to) continue;
    const list = forward.get(from) ?? [];
    if (!list.includes(to)) list.push(to);
    forward.set(from, list);
    incoming.add(to);
  }
  for (const list of forward.values()) list.sort();
  const roots = [...forward.keys()]
    .filter((key) => !incoming.has(key))
    .sort((a, b) => {
      const aAsset = a.startsWith('asset:') ? 0 : 1;
      const bAsset = b.startsWith('asset:') ? 0 : 1;
      return aAsset - bAsset || a.localeCompare(b);
    });

  const edgeByPair = new Map<string, Relationship>();
  for (const rel of depRels) {
    const pair = `${keyOf(rel.from)}→${keyOf(rel.to)}`;
    const existing = edgeByPair.get(pair);
    if (!existing || rel.id < existing.id) edgeByPair.set(pair, rel);
  }

  const findingsByPackage = new Map<string, Finding[]>();
  for (const finding of findings) {
    for (const entity of finding.affectedEntities) {
      if (entity.kind !== 'software_package') continue;
      const key = keyOf(entity);
      const list = findingsByPackage.get(key) ?? [];
      list.push(finding);
      findingsByPackage.set(key, list);
    }
  }

  if (roots.length > 0) {
    for (const targetKey of [...findingsByPackage.keys()].sort()) {
      const members = [...new Map((findingsByPackage.get(targetKey) ?? []).map((f) => [f.id, f])).values()].sort((a, b) => a.id.localeCompare(b.id));
      if (members.length === 0) continue;
      // Breadth-first search from all roots; first path found is the shortest.
      const parent = new Map<string, string | null>();
      const depth = new Map<string, number>();
      const queue: string[] = [];
      for (const root of roots) {
        parent.set(root, null);
        depth.set(root, 0);
        queue.push(root);
      }
      let found = false;
      while (queue.length > 0) {
        const current = queue.shift() as string;
        if (current === targetKey) {
          found = true;
          break;
        }
        const currentDepth = depth.get(current) ?? 0;
        if (currentDepth >= maxDepth) continue;
        for (const next of forward.get(current) ?? []) {
          if (parent.has(next)) continue;
          parent.set(next, current);
          depth.set(next, currentDepth + 1);
          queue.push(next);
        }
      }
      if (!found || !parent.has(targetKey)) {
        const label = refs.get(targetKey)?.label ?? targetKey;
        skipped.push({ reason: `No dependency path from an application root to ${label} within ${maxDepth} steps; chain not built.` });
        continue;
      }
      const path: string[] = [];
      let cursor: string | null = targetKey;
      while (cursor !== null) {
        path.unshift(cursor);
        cursor = parent.get(cursor) ?? null;
      }
      if (path.length < 2) {
        skipped.push({ reason: `${refs.get(targetKey)?.label ?? targetKey} is itself a root with no dependency path; chain not built.` });
        continue;
      }
      const nodes = path.map((key) => refs.get(key)).filter((ref): ref is EntityRef => Boolean(ref));
      const chainEdges: ChainEdge[] = [];
      for (let i = 0; i < path.length - 1; i++) {
        const rel = edgeByPair.get(`${path[i]}→${path[i + 1]}`);
        if (!rel) continue;
        chainEdges.push({ relationshipId: rel.id, from: rel.from, to: rel.to, type: rel.type, verification: rel.verification });
      }
      if (chainEdges.length !== path.length - 1) continue;

      const verification = weakestVerification([...chainEdges.map((e) => e.verification), ...members.map((f) => f.verification)]);
      const confidence = combinedConfidence([...chainEdges.map((e) => edgeByPair.get(`${keyOf(e.from)}→${keyOf(e.to)}`)?.confidence ?? 0), ...members.map((f) => f.confidence)]);
      const evidenceIds = [...new Set([...chainEdges.flatMap((e) => edgeByPair.get(`${keyOf(e.from)}→${keyOf(e.to)}`)?.evidenceIds ?? []), ...members.flatMap((f) => f.evidenceIds)])].sort();
      const rootLabel = nodes[0]?.label ?? nodes[0]?.id ?? path[0];
      const targetLabel = refs.get(targetKey)?.label ?? targetKey;

      for (const member of members) handledFindings.add(member.id);
      chains.push({
        id: newId('exposureChain'),
        organizationId,
        title: `${rootLabel} → ${targetLabel} (${members.length} finding${members.length === 1 ? '' : 's'})`,
        description: `Dependency path of ${chainEdges.length} step(s) from ${rootLabel} to ${targetLabel}. ${members.length} open finding(s) affect the target package. Removing this exposure requires remediating the target package or removing the dependency path.`,
        summary: nodes.map((n) => n.label ?? n.id).join(' → '),
        nodes,
        edges: chainEdges,
        findingIds: members.map((f) => f.id),
        evidenceIds,
        verification,
        knowledge: knowledgeStatusFromVerification(verification),
        confidence,
        riskAssessmentId: null,
        status: 'open',
        dedupKey: `chain:dep:${stableHash(targetKey)}`,
        createdAt: now,
        updatedAt: now,
      });
    }
  }

  // ------------------- Strategy 2: connected components --------------------
  const componentRels = relationships.filter(
    (r) => r.from.kind !== 'software_package' && r.to.kind !== 'software_package',
  );
  const remainingFindings = findings.filter(
    (f) => !handledFindings.has(f.id) && !f.affectedEntities.some((e) => e.kind === 'software_package'),
  );

  if (componentRels.length > 0 && remainingFindings.length > 0) {
    const adjacency = new Map<string, Set<string>>();
    const componentRefs = new Map<string, EntityRef>();
    for (const rel of componentRels) {
      const a = keyOf(rel.from);
      const b = keyOf(rel.to);
      componentRefs.set(a, rel.from);
      componentRefs.set(b, rel.to);
      if (!adjacency.has(a)) adjacency.set(a, new Set());
      if (!adjacency.has(b)) adjacency.set(b, new Set());
      adjacency.get(a)?.add(b);
      adjacency.get(b)?.add(a);
    }
    const visited = new Set<string>();
    const components: string[][] = [];
    for (const start of [...adjacency.keys()].sort()) {
      if (visited.has(start)) continue;
      const queue = [start];
      const component: string[] = [];
      visited.add(start);
      while (queue.length > 0) {
        const current = queue.shift() as string;
        component.push(current);
        for (const next of [...(adjacency.get(current) ?? [])].sort()) {
          if (!visited.has(next)) {
            visited.add(next);
            queue.push(next);
          }
        }
      }
      components.push(component.sort());
    }

    for (const component of components) {
      if (component.length < 2) {
        skipped.push({ reason: `Component ${component[0] ?? '?'} has a single entity; no chain exists.` });
        continue;
      }
      if (component.length > maxDepth + 1) {
        skipped.push({ reason: `Component with ${component.length} entities exceeds maxDepth ${maxDepth}.` });
        continue;
      }
      const memberKeys = new Set(component);
      const componentFindings = remainingFindings.filter((f) => f.affectedEntities.some((e) => memberKeys.has(keyOf(e))));
      if (componentFindings.length === 0) continue;
      const rels = componentRels.filter((r) => memberKeys.has(keyOf(r.from)) && memberKeys.has(keyOf(r.to)));

      const incomingCount = new Map<string, number>();
      for (const key of component) incomingCount.set(key, 0);
      for (const rel of rels) {
        if (rel.from.id !== rel.to.id) incomingCount.set(keyOf(rel.to), (incomingCount.get(keyOf(rel.to)) ?? 0) + 1);
      }
      const entry = [...component].sort((a, b) => (incomingCount.get(a) ?? 0) - (incomingCount.get(b) ?? 0) || a.localeCompare(b))[0] as string;
      const order: string[] = [];
      const seen = new Set<string>([entry]);
      const queue = [entry];
      while (queue.length > 0) {
        const current = queue.shift() as string;
        order.push(current);
        for (const next of [...(adjacency.get(current) ?? [])].sort()) {
          if (!seen.has(next)) {
            seen.add(next);
            queue.push(next);
          }
        }
      }
      const nodes = order.map((k) => componentRefs.get(k)).filter((ref): ref is EntityRef => Boolean(ref));
      const edges: ChainEdge[] = rels.map((r) => ({ relationshipId: r.id, from: r.from, to: r.to, type: r.type, verification: r.verification }));
      const verification: VerificationStatus = weakestVerification([...rels.map((r) => r.verification), ...componentFindings.map((f) => f.verification)]);
      const confidence = combinedConfidence([...rels.map((r) => r.confidence), ...componentFindings.map((f) => f.confidence)]);
      const evidenceIds = [...new Set([...rels.flatMap((r) => r.evidenceIds), ...componentFindings.flatMap((f) => f.evidenceIds)])].sort();
      const startLabel = componentRefs.get(entry)?.label ?? componentRefs.get(entry)?.id ?? entry;
      const highestFinding = [...componentFindings].sort((a, b) => a.id.localeCompare(b.id))[0];

      chains.push({
        id: newId('exposureChain'),
        organizationId,
        title: `${startLabel} → ${highestFinding?.title ?? 'exposed entity'}`.slice(0, 200),
        description: `Connected component of ${component.length} entities and ${rels.length} relationships that includes ${componentFindings.length} finding(s).`,
        summary: nodes.map((n) => n.label ?? n.id).join(' → '),
        nodes,
        edges,
        findingIds: componentFindings.map((f) => f.id).sort(),
        evidenceIds,
        verification,
        knowledge: knowledgeStatusFromVerification(verification),
        confidence,
        riskAssessmentId: null,
        status: 'open',
        dedupKey: `chain:component:${stableHash(component)}`,
        createdAt: now,
        updatedAt: now,
      });
    }
  }

  chains.sort((a, b) => b.confidence - a.confidence || a.dedupKey.localeCompare(b.dedupKey));
  const selected = chains.slice(0, maxChains);
  if (chains.length > selected.length) {
    skipped.push({ reason: `${chains.length - selected.length} chain(s) were not stored because maxChains is ${maxChains}.` });
  }
  replaceChains(db, organizationId, selected);
  return { chains: selected, skipped };
}
