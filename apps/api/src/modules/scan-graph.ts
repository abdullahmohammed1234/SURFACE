import type { Finding } from '@surface/shared';
import type { Db } from '../db/database.js';
import { listFindings, listRelationships } from '../core/repository.js';
import { listScanPackages } from './vulntrace-repository.js';
import type { ScanRunRecord } from './vulntrace-repository.js';
import { getVulnerabilityByPrimaryId } from './vulntrace-repository.js';

export interface ScanGraphNode {
  id: string;
  kind: 'asset' | 'package';
  label: string;
  name: string;
  version: string | null;
  purl: string | null;
  direct: boolean;
  depth: number | null;
  dependencyPath: string[];
  vulnerable: boolean;
  findingCount: number;
  highestSeverity: string | null;
  findingIds: string[];
  advisoryIds: string[];
  fixedVersions: string[];
}

export interface ScanGraphEdge {
  id: string;
  source: string;
  target: string;
  type: 'depends_on';
  evidenceIds: string[];
}

export interface ScanGraphAdvisory {
  osvId: string;
  title: string;
  severity: string;
  fixedVersion: string | null;
  sourceUrl: string | null;
  affectedPurls: string[];
}

export interface ScanDependencyGraph {
  scanRunId: string;
  engine: string;
  nodes: ScanGraphNode[];
  edges: ScanGraphEdge[];
  advisories: ScanGraphAdvisory[];
  truncated: boolean;
  limit: number;
  totalPackages: number;
  totalEdges: number;
  note: string;
}

const SEVERITY_RANK: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const CLOSED = new Set(['resolved', 'false_positive', 'accepted_risk']);

/**
 * Scan-scoped dependency graph for VULNTRACE. Nodes are the application asset
 * and the exact packages extracted from the manifest; edges are stored
 * `depends_on` relationships from the lockfile. Dependency edges are not
 * attack paths. Large graphs are bounded by a node limit and flagged as
 * truncated.
 */
export function getScanDependencyGraph(
  db: Db,
  organizationId: string,
  scan: ScanRunRecord,
  options: { limit?: number } = {},
): ScanDependencyGraph {
  const limit = Math.min(Math.max(options.limit ?? 250, 1), 500);
  const packages = listScanPackages(db, organizationId, scan.id);
  const assetId = typeof scan.summary.assetId === 'string' ? scan.summary.assetId : null;
  const assetName = typeof scan.summary.assetName === 'string' ? scan.summary.assetName : (scan.sourceFile ?? 'Application');

  const purls = new Set(packages.map((p) => p.purl ?? p.packageId));
  const findings = listFindings(db, organizationId).filter((f) => f.source.engine === 'vulntrace');
  const findingsByPurl = new Map<string, Finding[]>();
  for (const finding of findings) {
    for (const entity of finding.affectedEntities) {
      if (entity.kind !== 'software_package') continue;
      if (!purls.has(entity.id)) continue;
      const list = findingsByPurl.get(entity.id) ?? [];
      list.push(finding);
      findingsByPurl.set(entity.id, list);
    }
  }

  // Stored dependency edges for this scan: application asset -> direct packages,
  // and package -> package edges where both ends are in this scan's inventory.
  const rels = listRelationships(db, organizationId).filter((r) => r.type === 'depends_on');
  const edgesAll: Array<{ rel: (typeof rels)[number]; source: string; target: string }> = [];
  for (const rel of rels) {
    const target = rel.to.kind === 'software_package' ? rel.to.id : null;
    if (!target || !purls.has(target)) continue;
    if (rel.from.kind === 'asset') {
      if (!assetId || rel.from.id !== assetId) continue;
      edgesAll.push({ rel, source: `asset:${rel.from.id}`, target });
    } else if (rel.from.kind === 'software_package' && purls.has(rel.from.id)) {
      edgesAll.push({ rel, source: rel.from.id, target });
    }
  }

  const rankPackage = (purl: string, direct: boolean, depth: number): [number, number, number, string] => {
    const affected = findingsByPurl.get(purl) ?? [];
    const openCount = affected.filter((f) => !CLOSED.has(f.status)).length;
    return [openCount > 0 ? 0 : 1, direct ? 0 : 1, depth, purl];
  };
  const ordered = [...packages].sort((a, b) => {
    const ak = rankPackage(a.purl ?? a.packageId, a.direct, a.depth);
    const bk = rankPackage(b.purl ?? b.packageId, b.direct, b.depth);
    return (ak[0] ?? 1) - (bk[0] ?? 1) || (ak[1] ?? 1) - (bk[1] ?? 1) || (ak[2] ?? 0) - (bk[2] ?? 0) || (ak[3] ?? '').localeCompare(bk[3] ?? '');
  });
  const selected = ordered.slice(0, limit);
  const selectedPurls = new Set(selected.map((p) => p.purl ?? p.packageId));
  const truncated = ordered.length > selected.length;

  const advisoriesById = new Map<string, ScanGraphAdvisory>();
  const nodes: ScanGraphNode[] = [];
  let rootHasEdge = false;
  for (const pkg of selected) {
    const id = pkg.purl ?? pkg.packageId;
    const affected = (findingsByPurl.get(id) ?? []).sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || a.id.localeCompare(b.id));
    const open = affected.filter((f) => !CLOSED.has(f.status));
    const considered = open.length > 0 ? open : affected;
    const advisoryIds: string[] = [];
    const fixedVersions: string[] = [];
    for (const finding of considered) {
      const osvId = typeof finding.details.osvId === 'string' ? finding.details.osvId : null;
      const fixedVersion = typeof finding.details.fixedVersion === 'string' ? finding.details.fixedVersion : null;
      if (osvId && !advisoryIds.includes(osvId)) advisoryIds.push(osvId);
      if (fixedVersion && !fixedVersions.includes(fixedVersion)) fixedVersions.push(fixedVersion);
      if (osvId) {
        const existing = advisoriesById.get(osvId);
        const vuln = getVulnerabilityByPrimaryId(db, organizationId, osvId);
        if (existing) {
          if (!existing.affectedPurls.includes(id)) existing.affectedPurls.push(id);
        } else {
          advisoriesById.set(osvId, {
            osvId,
            title: vuln?.title ?? finding.title,
            severity: vuln?.severity ?? finding.severity,
            fixedVersion: vuln?.fixedVersion ?? fixedVersion,
            sourceUrl: vuln?.sourceUrl ?? finding.source.sourceUrl ?? null,
            affectedPurls: [id],
          });
        }
      }
    }
    const highestSeverity = considered.length > 0 ? (considered[0]?.severity ?? null) : null;
    nodes.push({
      id,
      kind: 'package',
      label: `${pkg.name}@${pkg.version ?? '?'}`,
      name: pkg.name,
      version: pkg.version,
      purl: pkg.purl,
      direct: pkg.direct,
      depth: pkg.depth,
      dependencyPath: pkg.dependencyPath,
      vulnerable: considered.length > 0,
      findingCount: considered.length,
      highestSeverity,
      findingIds: considered.map((f) => f.id),
      advisoryIds,
      fixedVersions,
    });
  }

  const edges: ScanGraphEdge[] = edgesAll
    .filter((edge) => selectedPurls.has(edge.target) && (edge.source.startsWith('asset:') || selectedPurls.has(edge.source)))
    .map((edge) => {
      if (edge.source.startsWith('asset:')) rootHasEdge = true;
      return {
        id: edge.rel.id,
        source: edge.source,
        target: edge.target,
        type: 'depends_on' as const,
        evidenceIds: edge.rel.evidenceIds,
      };
    });

  if (assetId && rootHasEdge && packages.length > 0) {
    const directCount = selected.filter((p) => p.direct).length;
    nodes.unshift({
      id: `asset:${assetId}`,
      kind: 'asset',
      label: assetName,
      name: assetName,
      version: null,
      purl: null,
      direct: true,
      depth: 0,
      dependencyPath: [],
      vulnerable: false,
      findingCount: selected.reduce((sum, p) => sum + p.findingCount, 0),
      highestSeverity: null,
      findingIds: [],
      advisoryIds: [],
      fixedVersions: [],
    });
    void directCount;
  }

  return {
    scanRunId: scan.id,
    engine: scan.engine,
    nodes,
    edges,
    advisories: [...advisoriesById.values()].sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || a.osvId.localeCompare(b.osvId)),
    truncated,
    limit,
    totalPackages: packages.length,
    totalEdges: edgesAll.length,
    note: 'Edges are dependency relationships declared in the uploaded lockfile. They show how the application reaches a package; they are not confirmed attack paths.',
  };
}
