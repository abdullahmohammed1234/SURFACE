import type { RiskAssessment, RiskFactor, RiskAssessmentSubject, VerificationStatus } from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso } from '../db/database.js';
import { newId } from '../lib/ids.js';

type Row = Record<string, unknown>;

export interface StoredAssessment extends RiskAssessment {
  sourceFindingIds: string[];
  previousScore: number | null;
}

function json<T>(value: unknown, fallback: T): T {
  try {
    return JSON.parse(String(value)) as T;
  } catch {
    return fallback;
  }
}

function mapAssessment(row: Row): StoredAssessment {
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    subject: { type: String(row.subject_type), id: String(row.subject_id) } as RiskAssessmentSubject,
    score: Number(row.score),
    severity: row.severity as RiskAssessment['severity'],
    confidence: Number(row.confidence),
    factors: json<RiskFactor[]>(row.factors, []),
    explanation: String(row.explanation),
    verification: row.verification as VerificationStatus,
    inputHash: String(row.input_hash),
    algorithmVersion: String(row.algorithm_version),
    calculatedAt: String(row.calculated_at),
    sourceFindingIds: json<string[]>(row.source_finding_ids, []),
    previousScore: row.previous_score === null || row.previous_score === undefined ? null : Number(row.previous_score),
  };
}

export interface InsertAssessmentInput {
  organizationId: string;
  subject: RiskAssessmentSubject;
  score: number;
  severity: RiskAssessment['severity'];
  confidence: number;
  factors: RiskFactor[];
  explanation: string;
  verification: VerificationStatus;
  inputHash: string;
  algorithmVersion: string;
  sourceFindingIds: string[];
  previousScore: number | null;
  calculatedAt?: string;
}

/** Persist a new assessment row. Assessments are append-only history. */
export function insertRiskAssessment(db: Db, input: InsertAssessmentInput): StoredAssessment {
  const id = newId('riskAssessment');
  const calculatedAt = input.calculatedAt ?? nowIso();
  db.prepare(
    `INSERT INTO risk_assessments (id, organization_id, subject_type, subject_id, score, severity, confidence, factors, explanation, verification, input_hash, algorithm_version, calculated_at, source_finding_ids, previous_score)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.organizationId,
    input.subject.type,
    input.subject.id,
    input.score,
    input.severity,
    input.confidence,
    JSON.stringify(input.factors),
    input.explanation,
    input.verification,
    input.inputHash,
    input.algorithmVersion,
    calculatedAt,
    JSON.stringify(input.sourceFindingIds),
    input.previousScore,
  );
  return {
    id,
    organizationId: input.organizationId,
    subject: input.subject,
    score: input.score,
    severity: input.severity,
    confidence: input.confidence,
    factors: input.factors,
    explanation: input.explanation,
    verification: input.verification,
    inputHash: input.inputHash,
    algorithmVersion: input.algorithmVersion,
    calculatedAt,
    sourceFindingIds: input.sourceFindingIds,
    previousScore: input.previousScore,
  };
}

export function getAssessmentById(db: Db, organizationId: string, id: string): StoredAssessment | null {
  const row = db.prepare('SELECT * FROM risk_assessments WHERE organization_id = ? AND id = ?').get(organizationId, id) as Row | undefined;
  return row ? mapAssessment(row) : null;
}

/** Latest assessment per (subject_type, subject_id). */
export function listLatestAssessments(db: Db, organizationId: string): StoredAssessment[] {
  const rows = db
    .prepare(
      `SELECT ra.* FROM risk_assessments ra
       JOIN (
         SELECT subject_type, subject_id, MAX(rowid) AS max_rowid
         FROM risk_assessments WHERE organization_id = ? GROUP BY subject_type, subject_id
       ) latest ON ra.rowid = latest.max_rowid
       WHERE ra.organization_id = ?
       ORDER BY ra.score DESC, ra.subject_type ASC, ra.subject_id ASC`,
    )
    .all(organizationId, organizationId) as Row[];
  return rows.map(mapAssessment);
}

export function getLatestAssessment(db: Db, organizationId: string, subjectType: string, subjectId: string): StoredAssessment | null {
  const row = db
    .prepare(
      'SELECT * FROM risk_assessments WHERE organization_id = ? AND subject_type = ? AND subject_id = ? ORDER BY calculated_at DESC, rowid DESC LIMIT 1',
    )
    .get(organizationId, subjectType, subjectId) as Row | undefined;
  return row ? mapAssessment(row) : null;
}

/** Assessment history for one subject, newest first. Append-only rows are preserved. */
export function listSubjectAssessments(db: Db, organizationId: string, subjectType: string, subjectId: string, limit = 25): StoredAssessment[] {
  const rows = db
    .prepare(
      'SELECT * FROM risk_assessments WHERE organization_id = ? AND subject_type = ? AND subject_id = ? ORDER BY calculated_at DESC, rowid DESC LIMIT ?',
    )
    .all(organizationId, subjectType, subjectId, limit) as Row[];
  return rows.map(mapAssessment);
}

export function countAssessments(db: Db, organizationId: string): number {
  const row = db.prepare('SELECT COUNT(*) AS c FROM risk_assessments WHERE organization_id = ?').get(organizationId) as { c: number };
  return Number(row.c);
}
