import type {
  ChainEdge,
  EntityRef,
  Evidence,
  ExposureChain,
  Finding,
  GraphNode,
  Relationship,
  VerificationStatus,
} from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';
import { newId } from '../lib/ids.js';

type Row = Record<string, unknown>;

const str = (v: unknown): string => String(v);
const strOrNull = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));
const json = <T>(v: unknown, fallback: T): T => {
  try {
    return JSON.parse(String(v)) as T;
  } catch {
    return fallback;
  }
};

// ----------------------------- Evidence -----------------------------------

export function insertEvidence(db: Db, evidence: Evidence): void {
  db.prepare(
    `INSERT INTO evidence (id, organization_id, kind, title, summary, content_hash, provenance, verification, data, scan_run_id, collected_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    evidence.id,
    evidence.organizationId,
    evidence.kind,
    evidence.title,
    evidence.summary,
    evidence.contentHash,
    JSON.stringify(evidence.provenance),
    evidence.verification,
    JSON.stringify(evidence.data),
    evidence.scanRunId,
    evidence.collectedAt,
    evidence.createdAt,
  );
}

function mapEvidence(row: Row): Evidence {
  return {
    id: str(row.id),
    organizationId: str(row.organization_id),
    kind: row.kind as Evidence['kind'],
    title: str(row.title),
    summary: str(row.summary),
    contentHash: str(row.content_hash),
    provenance: json(row.provenance, { engine: null, source: 'unknown' }),
    verification: row.verification as VerificationStatus,
    data: json(row.data, {}),
    relatedFindingIds: [],
    scanRunId: strOrNull(row.scan_run_id),
    collectedAt: str(row.collected_at),
    createdAt: str(row.created_at),
  };
}

export function getEvidenceByIds(db: Db, organizationId: string, ids: string[]): Evidence[] {
  if (ids.length === 0) return [];
  const placeholders = ids.map(() => '?').join(',');
  const rows = db
    .prepare(`SELECT * FROM evidence WHERE organization_id = ? AND id IN (${placeholders}) ORDER BY collected_at ASC`)
    .all(organizationId, ...ids) as Row[];
  return rows.map(mapEvidence);
}

/** All stored evidence for an organization, newest first, bounded for reports. */
export function listOrganizationEvidence(db: Db, organizationId: string, limit = 1000): Evidence[] {
  const capped = Math.min(Math.max(limit, 1), 2000);
  const rows = db
    .prepare('SELECT * FROM evidence WHERE organization_id = ? ORDER BY collected_at DESC, rowid DESC LIMIT ?')
    .all(organizationId, capped) as Row[];
  return rows.map(mapEvidence);
}

// ----------------------------- Findings -----------------------------------

export interface FindingRecord {
  finding: Finding;
  evidence: Evidence[];
}

function mapFinding(db: Db, row: Row): Finding {
  const id = str(row.id);
  const orgId = str(row.organization_id);
  const entities = db
    .prepare('SELECT entity_kind, entity_id, label FROM finding_entities WHERE finding_id = ? AND organization_id = ?')
    .all(id, orgId) as Row[];
  const evidenceRows = db
    .prepare(
      `SELECT e.id FROM finding_evidence fe JOIN evidence e ON e.id = fe.evidence_id
       WHERE fe.finding_id = ? AND e.organization_id = ? ORDER BY e.collected_at ASC`,
    )
    .all(id, orgId) as Row[];
  const chainRows = db
    .prepare(
      `SELECT c.id FROM exposure_chains c JOIN chain_findings cf ON cf.chain_id = c.id
       WHERE cf.organization_id = ? AND cf.finding_id = ? AND c.organization_id = ?`,
    )
    .all(orgId, id, orgId) as Row[];

  return {
    id,
    organizationId: orgId,
    category: row.category as Finding['category'],
    title: str(row.title),
    description: str(row.description),
    severity: row.severity as Finding['severity'],
    confidence: Number(row.confidence),
    verification: row.verification as Finding['verification'],
    knowledge: row.knowledge as Finding['knowledge'],
    source: json(row.source, {
      engine: 'vulntrace',
      source: 'unknown',
      engineVersion: '0.0.0',
      collectedAt: str(row.detected_at),
    }),
    affectedEntities: entities.map((e) => {
      const ref: EntityRef = { kind: e.entity_kind as EntityRef['kind'], id: str(e.entity_id) };
      if (e.label !== null) ref.label = str(e.label);
      return ref;
    }),
    evidenceIds: evidenceRows.map((e) => str(e.id)),
    detectedAt: str(row.detected_at),
    status: row.status as Finding['status'],
    remediationId: strOrNull(row.remediation_id),
    dedupKey: str(row.dedup_key),
    correlationKey: strOrNull(row.correlation_key),
    scanRunId: strOrNull(row.scan_run_id),
    tags: json<string[]>(row.tags, []),
    riskAssessmentId: null,
    exposureChainIds: chainRows.map((c) => str(c.id)),
    details: json(row.details, {}),
    createdAt: str(row.created_at),
    updatedAt: str(row.updated_at),
  };
}

export function insertFinding(db: Db, finding: Finding): void {
  db.prepare(
    `INSERT INTO findings (id, organization_id, category, title, description, severity, confidence, verification, knowledge, source, detected_at, status, remediation_id, dedup_key, correlation_key, scan_run_id, tags, details, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    finding.id,
    finding.organizationId,
    finding.category,
    finding.title,
    finding.description,
    finding.severity,
    finding.confidence,
    finding.verification,
    finding.knowledge,
    JSON.stringify(finding.source),
    finding.detectedAt,
    finding.status,
    finding.remediationId,
    finding.dedupKey,
    finding.correlationKey,
    finding.scanRunId,
    JSON.stringify(finding.tags),
    JSON.stringify(finding.details),
    finding.createdAt,
    finding.updatedAt,
  );
  const entityStmt = db.prepare(
    'INSERT INTO finding_entities (finding_id, organization_id, entity_kind, entity_id, label) VALUES (?, ?, ?, ?, ?)',
  );
  for (const entity of finding.affectedEntities) {
    entityStmt.run(finding.id, finding.organizationId, entity.kind, entity.id, entity.label ?? null);
  }
  const evidenceStmt = db.prepare('INSERT OR IGNORE INTO finding_evidence (finding_id, evidence_id) VALUES (?, ?)');
  for (const evidenceId of finding.evidenceIds) evidenceStmt.run(finding.id, evidenceId);
}

export function findFindingByDedupKey(db: Db, organizationId: string, dedupKey: string): Finding | null {
  const row = db.prepare('SELECT * FROM findings WHERE organization_id = ? AND dedup_key = ?').get(organizationId, dedupKey) as Row | undefined;
  return row ? mapFinding(db, row) : null;
}

export function getFinding(db: Db, organizationId: string, id: string): FindingRecord | null {
  const row = db.prepare('SELECT * FROM findings WHERE organization_id = ? AND id = ?').get(organizationId, id) as Row | undefined;
  if (!row) return null;
  const finding = mapFinding(db, row);
  const evidence = getEvidenceByIds(db, organizationId, finding.evidenceIds);
  for (const ev of evidence) ev.relatedFindingIds = [finding.id];
  return { finding, evidence };
}

export function listFindings(db: Db, organizationId: string): Finding[] {
  const rows = db
    .prepare('SELECT * FROM findings WHERE organization_id = ? ORDER BY detected_at DESC, id DESC')
    .all(organizationId) as Row[];
  return rows.map((row) => mapFinding(db, row));
}

export function updateFindingOnDuplicate(db: Db, finding: Finding): void {
  db.prepare('UPDATE findings SET confidence = ?, verification = ?, knowledge = ?, updated_at = ? WHERE organization_id = ? AND id = ?').run(
    finding.confidence,
    finding.verification,
    finding.knowledge,
    finding.updatedAt,
    finding.organizationId,
    finding.id,
  );
}

export function addFindingEvidence(db: Db, findingId: string, evidenceIds: string[]): void {
  const stmt = db.prepare('INSERT OR IGNORE INTO finding_evidence (finding_id, evidence_id) VALUES (?, ?)');
  for (const id of evidenceIds) stmt.run(findingId, id);
}

// --------------------------- Relationships --------------------------------

export function mapRelationship(db: Db, row: Row): Relationship {
  const id = str(row.id);
  const orgId = str(row.organization_id);
  const evidenceRows = db
    .prepare(
      `SELECT re.evidence_id FROM relationship_evidence re JOIN evidence e ON e.id = re.evidence_id
       WHERE re.relationship_id = ? AND e.organization_id = ?`,
    )
    .all(id, orgId) as Row[];
  const from: EntityRef = { kind: row.from_kind as EntityRef['kind'], id: str(row.from_id) };
  if (row.from_label !== null) from.label = str(row.from_label);
  const to: EntityRef = { kind: row.to_kind as EntityRef['kind'], id: str(row.to_id) };
  if (row.to_label !== null) to.label = str(row.to_label);
  return {
    id,
    organizationId: orgId,
    type: row.type as Relationship['type'],
    from,
    to,
    verification: row.verification as VerificationStatus,
    knowledge: row.knowledge as Relationship['knowledge'],
    confidence: Number(row.confidence),
    evidenceIds: evidenceRows.map((e) => str(e.evidence_id)),
    hypothetical: Number(row.hypothetical) === 1,
    dedupKey: str(row.dedup_key),
    attributes: json(row.attributes, {}),
    createdAt: str(row.created_at),
    updatedAt: str(row.updated_at),
  };
}

export function insertRelationship(db: Db, rel: Relationship): void {
  db.prepare(
    `INSERT INTO relationships (id, organization_id, type, from_kind, from_id, from_label, to_kind, to_id, to_label, verification, knowledge, confidence, hypothetical, dedup_key, attributes, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    rel.id,
    rel.organizationId,
    rel.type,
    rel.from.kind,
    rel.from.id,
    rel.from.label ?? null,
    rel.to.kind,
    rel.to.id,
    rel.to.label ?? null,
    rel.verification,
    rel.knowledge,
    rel.confidence,
    rel.hypothetical ? 1 : 0,
    rel.dedupKey,
    JSON.stringify(rel.attributes),
    rel.createdAt,
    rel.updatedAt,
  );
  const stmt = db.prepare('INSERT OR IGNORE INTO relationship_evidence (relationship_id, evidence_id) VALUES (?, ?)');
  for (const id of rel.evidenceIds) stmt.run(rel.id, id);
}

export function findRelationshipByDedupKey(db: Db, organizationId: string, dedupKey: string): Relationship | null {
  const row = db.prepare('SELECT * FROM relationships WHERE organization_id = ? AND dedup_key = ?').get(organizationId, dedupKey) as Row | undefined;
  return row ? mapRelationship(db, row) : null;
}

export function updateRelationship(db: Db, rel: Relationship): void {
  db.prepare(
    'UPDATE relationships SET verification = ?, knowledge = ?, confidence = ?, hypothetical = ?, updated_at = ? WHERE organization_id = ? AND id = ?',
  ).run(rel.verification, rel.knowledge, rel.confidence, rel.hypothetical ? 1 : 0, rel.updatedAt, rel.organizationId, rel.id);
}

export function listRelationships(db: Db, organizationId: string): Relationship[] {
  const rows = db.prepare('SELECT * FROM relationships WHERE organization_id = ? ORDER BY created_at ASC, id ASC').all(organizationId) as Row[];
  return rows.map((row) => mapRelationship(db, row));
}

// ---------------------------- Chains --------------------------------------

function mapChain(row: Row): ExposureChain {
  return {
    id: str(row.id),
    organizationId: str(row.organization_id),
    title: str(row.title),
    description: str(row.description),
    summary: str(row.summary),
    nodes: json<EntityRef[]>(row.nodes, []),
    edges: json<ChainEdge[]>(row.edges, []),
    findingIds: json<string[]>(row.finding_ids, []),
    evidenceIds: json<string[]>(row.evidence_ids, []),
    verification: row.verification as VerificationStatus,
    knowledge: row.knowledge as ExposureChain['knowledge'],
    confidence: Number(row.confidence),
    riskAssessmentId: null,
    status: row.status as ExposureChain['status'],
    dedupKey: str(row.dedup_key),
    createdAt: str(row.created_at),
    updatedAt: str(row.updated_at),
  };
}

export function listChains(db: Db, organizationId: string): ExposureChain[] {
  const rows = db.prepare('SELECT * FROM exposure_chains WHERE organization_id = ? ORDER BY confidence DESC, id ASC').all(organizationId) as Row[];
  return rows.map(mapChain);
}

export function replaceChains(db: Db, organizationId: string, chains: ExposureChain[]): void {
  db.prepare('DELETE FROM exposure_chains WHERE organization_id = ?').run(organizationId);
  const stmt = db.prepare(
    `INSERT INTO exposure_chains (id, organization_id, title, description, summary, nodes, edges, finding_ids, evidence_ids, verification, knowledge, confidence, status, dedup_key, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  const chainFindingStmt = db.prepare('INSERT OR IGNORE INTO chain_findings (chain_id, finding_id, organization_id) VALUES (?, ?, ?)');
  for (const c of chains) {
    stmt.run(
      c.id,
      c.organizationId,
      c.title,
      c.description,
      c.summary,
      JSON.stringify(c.nodes),
      JSON.stringify(c.edges),
      JSON.stringify(c.findingIds),
      JSON.stringify(c.evidenceIds),
      c.verification,
      c.knowledge,
      c.confidence,
      c.status,
      c.dedupKey,
      c.createdAt,
      c.updatedAt,
    );
    for (const findingId of c.findingIds) chainFindingStmt.run(c.id, findingId, organizationId);
  }
}

// --------------------------- Graph nodes ----------------------------------

export function collectGraphNodes(db: Db, organizationId: string): GraphNode[] {
  const nodes = new Map<string, GraphNode>();

  const assets = db.prepare('SELECT id, name, criticality FROM assets WHERE organization_id = ?').all(organizationId) as Row[];
  for (const a of assets) {
    nodes.set(`asset:${str(a.id)}`, {
      ref: { kind: 'asset', id: str(a.id), label: str(a.name) },
      label: str(a.name),
      kind: 'asset',
      criticality: strOrNull(a.criticality),
      findingCount: 0,
    });
  }

  const identities = db.prepare('SELECT id, principal, display_name FROM identities WHERE organization_id = ?').all(organizationId) as Row[];
  for (const i of identities) {
    const label = strOrNull(i.display_name) ?? str(i.principal);
    nodes.set(`identity:${str(i.id)}`, {
      ref: { kind: 'identity', id: str(i.id), label },
      label,
      kind: 'identity',
      criticality: null,
      findingCount: 0,
    });
  }

  const services = db.prepare('SELECT id, name, exposure, service_type FROM services WHERE organization_id = ?').all(organizationId) as Row[];
  for (const s of services) {
    nodes.set(`service:${str(s.id)}`, {
      ref: { kind: 'service', id: str(s.id), label: str(s.name) },
      label: str(s.name),
      kind: 'service',
      criticality: null,
      findingCount: 0,
    });
  }

  const findingEntities = db
    .prepare('SELECT DISTINCT entity_kind, entity_id, label FROM finding_entities WHERE organization_id = ?')
    .all(organizationId) as Row[];
  for (const e of findingEntities) {
    const kind = str(e.entity_kind) as EntityRef['kind'];
    const id = str(e.entity_id);
    const key = `${kind}:${id}`;
    if (nodes.has(key)) continue;
    const label = strOrNull(e.label) ?? id;
    nodes.set(key, { ref: { kind, id, label }, label, kind, criticality: null, findingCount: 0 });
  }

  const counts = db
    .prepare(
      `SELECT fe.entity_kind, fe.entity_id, COUNT(DISTINCT fe.finding_id) AS c
       FROM finding_entities fe JOIN findings f ON f.id = fe.finding_id
       WHERE fe.organization_id = ? AND f.organization_id = ?
       GROUP BY fe.entity_kind, fe.entity_id`,
    )
    .all(organizationId, organizationId) as Row[];
  for (const c of counts) {
    const key = `${str(c.entity_kind)}:${str(c.entity_id)}`;
    const node = nodes.get(key);
    if (node) node.findingCount = Number(c.c);
  }

  const relRows = db
    .prepare(
      `SELECT from_kind, from_id, from_label, to_kind, to_id, to_label FROM relationships WHERE organization_id = ?`,
    )
    .all(organizationId) as Row[];
  for (const r of relRows) {
    for (const side of ['from', 'to'] as const) {
      const kind = str(r[`${side}_kind`]) as EntityRef['kind'];
      const id = str(r[`${side}_id`]);
      const key = `${kind}:${id}`;
      if (nodes.has(key)) continue;
      const label = strOrNull(r[`${side}_label`]) ?? id;
      nodes.set(key, { ref: { kind, id, label }, label, kind, criticality: null, findingCount: 0 });
    }
  }

  // Engines that reported findings on each entity, so the UI can filter the graph
  // without inventing engine links. Entities without findings get an empty list.
  const engineRows = db
    .prepare(
      `SELECT DISTINCT fe.entity_kind, fe.entity_id, f.source FROM finding_entities fe
       JOIN findings f ON f.id = fe.finding_id AND f.organization_id = fe.organization_id
       WHERE fe.organization_id = ?`,
    )
    .all(organizationId) as Row[];
  const enginesByKey = new Map<string, Set<string>>();
  for (const row of engineRows) {
    const key = `${str(row.entity_kind)}:${str(row.entity_id)}`;
    const source = json<{ engine?: unknown }>(row.source, {});
    const engine = typeof source.engine === 'string' ? source.engine : null;
    if (!engine) continue;
    const set = enginesByKey.get(key) ?? new Set<string>();
    set.add(engine);
    enginesByKey.set(key, set);
  }
  for (const [key, node] of nodes) {
    node.engines = [...(enginesByKey.get(key) ?? [])].sort();
  }

  return [...nodes.values()].sort((a, b) => `${a.kind}:${a.ref.id}`.localeCompare(`${b.kind}:${b.ref.id}`));
}

export function nextTimestamp(previous?: string): string {
  const now = nowIso();
  if (!previous) return now;
  return now > previous ? now : previous;
}

export const idFactories = {
  evidence: () => newId('evidence'),
  finding: () => newId('finding'),
  relationship: () => newId('relationship'),
  chain: () => newId('exposureChain'),
};
