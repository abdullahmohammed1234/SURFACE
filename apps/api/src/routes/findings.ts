import { Router } from 'express';
import { z } from 'zod';
import { remediationStatusSchema, stableHash } from '@surface/shared';
import type { Finding } from '@surface/shared';
import type { SurfaceIntelligenceCore } from '../core/intelligenceCore.js';
import type { Db } from '../db/database.js';
import { transaction } from '../db/database.js';
import { AppError, notFound } from '../lib/errors.js';
import {
  findingMayAffectAttackPaths,
  isSupportingFindingStatusActive,
  reconcileAttackmapPaths,
} from '../modules/attackmap-reconcile.js';
import { parseInput, parseLimit } from '../lib/validate.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import { getEvidenceByIds, listRelationships } from '../core/repository.js';
import { getLatestAssessment, listLatestAssessments, listSubjectAssessments } from '../core/riskRepository.js';
import { isActiveFinding, recomputeOrganizationRisk } from '../core/riskService.js';
import { getVulnerabilityByPrimaryId } from '../modules/vulntrace-repository.js';
import { getAsset } from '../modules/assets.js';
import type { Asset } from '@surface/shared';
import { recordAudit } from '../audit/service.js';
import { addFindingNote } from '../modules/p5-intelligence.js';

export const triageSchema = z
  .object({ status: remediationStatusSchema, note: z.string().trim().min(1).max(2000).optional() })
  .strict();

function matchesFinding(finding: Finding, filters: { severity?: string; verification?: string; status?: string; engine?: string; search?: string }): boolean {
  if (filters.severity && finding.severity !== filters.severity) return false;
  if (filters.verification && finding.verification !== filters.verification) return false;
  if (filters.status && finding.status !== filters.status) return false;
  if (filters.engine && finding.source.engine !== filters.engine) return false;
  if (filters.search) {
    const q = filters.search.trim().toLowerCase();
    if (q) {
      const haystack = [
        finding.title,
        finding.description,
        typeof finding.details?.osvId === 'string' ? finding.details.osvId : '',
        ...(Array.isArray(finding.details?.cveIds) ? (finding.details.cveIds as string[]) : []),
        ...finding.affectedEntities.map((e) => `${e.label ?? ''} ${e.id}`),
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(q)) return false;
    }
  }
  return true;
}

export function findingsRouter(db: Db, core: SurfaceIntelligenceCore): Router {
  const router = Router();

  router.get('/findings', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const limit = parseLimit(req.query.limit, 200, 500);
    const stored = listLatestAssessments(db, auth.organizationId);
    const assessmentBySubject = new Map(stored.map((a) => [`${a.subject.type}:${a.subject.id}`, a]));
    const filters = {
      severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
      verification: typeof req.query.verification === 'string' ? req.query.verification : undefined,
      status: typeof req.query.status === 'string' ? req.query.status : undefined,
      engine: typeof req.query.engine === 'string' ? req.query.engine : undefined,
      search: typeof req.query.q === 'string' ? req.query.q.slice(0, 200) : undefined,
    };
    const items = core
      .listFindings(auth.organizationId)
      .filter((f) => matchesFinding(f, filters))
      .slice(0, limit)
      .map((finding) => ({ ...finding, assessment: isActiveFinding(finding) ? (assessmentBySubject.get(`finding:${finding.id}`) ?? null) : null }));
    res.json({ items });
  });

  router.get('/findings/:id', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const record = core.getFinding(auth.organizationId, String(req.params.id));
    if (!record) throw notFound('Finding not found.');
    const { finding, evidence } = record;
    // Resolved, accepted-risk and false-positive findings are not part of open risk priority.
    const assessment = isActiveFinding(finding) ? getLatestAssessment(db, auth.organizationId, 'finding', finding.id) : null;
    const osvId = typeof finding.details?.osvId === 'string' ? finding.details.osvId : null;
    const vulnerability = osvId ? getVulnerabilityByPrimaryId(db, auth.organizationId, osvId) : null;

    const entityKeys = new Set(finding.affectedEntities.map((e) => `${e.kind}:${e.id}`));
    if (osvId) entityKeys.add(`vulnerability:vul_${stableHash(`${auth.organizationId}|${osvId}`)}`);
    const relationships = listRelationships(db, auth.organizationId).filter(
      (r) => entityKeys.has(`${r.from.kind}:${r.from.id}`) || entityKeys.has(`${r.to.kind}:${r.to.id}`),
    );

    const assetEntity = finding.affectedEntities.find((e) => e.kind === 'asset');
    const asset: Asset | null = assetEntity ? getAsset(db, auth.organizationId, assetEntity.id) : null;
    // Asset assessment and history let the UI show persisted context and score changes.
    const assetHistory = asset ? listSubjectAssessments(db, auth.organizationId, 'asset', asset.id, 10) : [];
    const assetAssessment = assetHistory[0] ?? null;
    const chainAssessments = listLatestAssessments(db, auth.organizationId).filter((a) => a.subject.type === 'exposure_chain' && finding.exposureChainIds.includes(a.subject.id));
    const chains = core
      .listChains(auth.organizationId)
      .filter((c) => finding.exposureChainIds.includes(c.id))
      .map((chain) => ({
        ...chain,
        // A resolved chain (all member findings closed) has no current assessment.
        assessment: chain.status === 'resolved' ? null : (chainAssessments.find((a) => a.subject.id === chain.id) ?? null),
      }));

    res.json({ finding, evidence, assessment, vulnerability, relationships, asset, assetAssessment, assetHistory, chains });
  });

  router.get('/evidence/:id', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const evidence = getEvidenceByIds(db, auth.organizationId, [String(req.params.id)])[0];
    if (!evidence) throw notFound('Evidence not found.');
    res.json(evidence);
  });

  router.patch('/findings/:id/triage', requirePermission('findings:triage'), (req, res) => {
    const auth = getAuth(req);
    const input = parseInput(triageSchema, req.body, 'body');
    const record = core.getFinding(auth.organizationId, String(req.params.id));
    if (!record) throw notFound('Finding not found.');
    const previous = record.finding.status;
    if (previous === input.status) {
      if (input.note) {
        transaction(db, () => {
          const created = addFindingNote(db, auth.organizationId, record.finding.id, auth.userId, input.note!);
          recordAudit(db, {
            organizationId: auth.organizationId,
            actorUserId: auth.userId,
            action: 'finding.note_added',
            resourceType: 'finding',
            resourceId: record.finding.id,
            metadata: { noteId: created.id, length: input.note!.length },
            ip: req.ip ?? null,
          });
        });
      }
      res.json({ finding: record.finding, assessment: isActiveFinding(record.finding) ? getLatestAssessment(db, auth.organizationId, 'finding', record.finding.id) : null });
      return;
    }
    try {
      transaction(db, () => {
        db.prepare('UPDATE findings SET status = ?, updated_at = ? WHERE organization_id = ? AND id = ?').run(
          input.status,
          new Date().toISOString(),
          auth.organizationId,
          record.finding.id,
        );
        if (input.note) {
          const created = addFindingNote(db, auth.organizationId, record.finding.id, auth.userId, input.note);
          recordAudit(db, {
            organizationId: auth.organizationId,
            actorUserId: auth.userId,
            action: 'finding.note_added',
            resourceType: 'finding',
            resourceId: record.finding.id,
            metadata: { noteId: created.id, length: input.note.length, withStatusChange: true },
            ip: req.ip ?? null,
          });
        }
        // Only an eligibility change (active <-> closed) of a VULNTRACE or
        // PRIVILEGE finding can add or remove attack-path support. Attack-path
        // triage itself stays a manual triage decision.
        const eligibilityChanged = isSupportingFindingStatusActive(previous) !== isSupportingFindingStatusActive(input.status);
        const isSupportingEngine = record.finding.source.engine === 'vulntrace' || record.finding.source.engine === 'privilege';
        if (eligibilityChanged && isSupportingEngine && findingMayAffectAttackPaths(db, auth.organizationId, record.finding)) {
          reconcileAttackmapPaths(db, auth.organizationId, {
            trigger: 'finding_triage',
            changedFindingId: record.finding.id,
            actorUserId: auth.userId,
            ip: req.ip ?? null,
          });
        }
        recordAudit(db, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: 'finding.triage_changed',
          resourceType: 'finding',
          resourceId: record.finding.id,
          metadata: { from: previous, to: input.status },
          ip: req.ip ?? null,
        });
        // Triage changes which findings contribute to open risk priority, and
        // reconciliation may have added, updated or resolved path findings.
        recomputeOrganizationRisk(db, auth.organizationId);
      });
    } catch (error) {
      // The transaction rolled back the triage change and all path updates.
      // Record the failed reconciliation outside it so the gap stays visible.
      recordAudit(db, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'attackmap.reconcile_failed',
        resourceType: 'finding',
        resourceId: record.finding.id,
        metadata: {
          trigger: 'finding_triage',
          from: previous,
          to: input.status,
          error: error instanceof Error ? error.message.slice(0, 200) : 'unknown error',
        },
        ip: req.ip ?? null,
      });
      throw new AppError(
        500,
        'INTERNAL',
        'The triage change could not be saved because attack-path reconciliation failed. No partial changes were kept.',
      );
    }
    const updated = core.getFinding(auth.organizationId, record.finding.id);
    const updatedFinding = updated?.finding ?? record.finding;
    res.json({ finding: updatedFinding, assessment: isActiveFinding(updatedFinding) ? getLatestAssessment(db, auth.organizationId, 'finding', updatedFinding.id) : null });
  });

  router.get('/exposure-chains', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    res.json({ items: core.listChains(auth.organizationId) });
  });

  router.get('/graph', requirePermission('findings:read'), async (req, res) => {
    const auth = getAuth(req);
    res.json(await core.getGraph(auth.organizationId));
  });

  return router;
}
