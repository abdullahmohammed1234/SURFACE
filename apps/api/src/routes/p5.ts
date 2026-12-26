import { Router } from 'express';
import { z } from 'zod';
import type { Db } from '../db/database.js';
import type { SurfaceIntelligenceCore } from '../core/intelligenceCore.js';
import { badRequest, notFound } from '../lib/errors.js';
import { parseInput } from '../lib/validate.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import { recordAudit } from '../audit/service.js';
import { transaction } from '../db/database.js';
import { getLatestAssessment } from '../core/riskRepository.js';
import { isActiveFinding } from '../core/riskService.js';
import {
  STUDIO_ACTIONS,
  addFindingNote,
  buildCommandCenter,
  buildNarratives,
  buildRemediationQueue,
  findingHistory,
  listFindingNotes,
  simulateStudio,
} from '../modules/p5-intelligence.js';

const noteSchema = z.object({ note: z.string().trim().min(1).max(2000) }).strict();
const studioSchema = z
  .object({
    actions: z
      .array(
        z
          .object({
            action: z.enum(['remediate_finding', 'remove_relationship', 'restrict_assignment', 'fix_vulnerability', 'remove_exposure', 'isolate_service']),
            targetId: z.string().trim().min(1).max(300),
          })
          .strict(),
      )
      .min(1)
      .max(20),
  })
  .strict();

export function p5Router(db: Db, core: SurfaceIntelligenceCore): Router {
  const router = Router();

  router.get('/command-center', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const filters = {
      engine: typeof req.query.engine === 'string' ? req.query.engine : undefined,
      severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
      status: typeof req.query.status === 'string' ? req.query.status : undefined,
      verification: typeof req.query.verification === 'string' ? req.query.verification : undefined,
      search: typeof req.query.q === 'string' ? req.query.q.slice(0, 200) : undefined,
    };
    res.json(buildCommandCenter(db, core, auth.organizationId, filters));
  });

  router.get('/narratives', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const all = buildNarratives(db, core, auth.organizationId);
    const engine = typeof req.query.engine === 'string' ? req.query.engine : undefined;
    const items = engine ? all.filter((n) => n.engines.includes(engine as never)) : all;
    res.json({
      generatedAt: new Date().toISOString(),
      total: items.length,
      items,
      methodology:
        'Narratives are generated deterministically from stored findings, shared asset references, exposure chains and live ATTACKMAP potential paths. Examples are never templated without matching stored evidence.',
    });
  });

  router.get('/narratives/:id', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const all = buildNarratives(db, core, auth.organizationId);
    const narrative = all.find((n) => n.id === String(req.params.id));
    if (!narrative) throw notFound('Narrative not found.');
    res.json({ narrative, generatedAt: new Date().toISOString() });
  });

  router.get('/remediation/queue', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    res.json(buildRemediationQueue(db, core, auth.organizationId, auth.role));
  });

  router.get('/findings/:id/remediation', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const record = core.getFinding(auth.organizationId, String(req.params.id));
    if (!record) throw notFound('Finding not found.');
    const finding = record.finding;
    const assessment = isActiveFinding(finding) ? getLatestAssessment(db, auth.organizationId, 'finding', finding.id) : null;
    const related = core
      .listFindings(auth.organizationId)
      .filter((other) => other.id !== finding.id && isActiveFinding(other))
      .filter((other) => {
        const keys = new Set(finding.affectedEntities.map((e) => `${e.kind}:${e.id}`));
        return other.affectedEntities.some((e) => keys.has(`${e.kind}:${e.id}`));
      })
      .slice(0, 8)
      .map((other) => ({ id: other.id, title: other.title, engine: other.source.engine, severity: other.severity, status: other.status, verification: other.verification }));
    const queue = buildRemediationQueue(db, core, auth.organizationId, auth.role);
    const queueItem = queue.items.find((item) => item.findingId === finding.id) ?? null;
    res.json({
      finding,
      evidence: record.evidence,
      assessment,
      queueItem,
      notes: listFindingNotes(db, auth.organizationId, finding.id),
      history: findingHistory(db, auth.organizationId, finding.id),
      related,
      canTriage: queue.canTriage,
    });
  });

  router.post('/findings/:id/remediation/notes', requirePermission('findings:triage'), (req, res) => {
    const auth = getAuth(req);
    const input = parseInput(noteSchema, req.body, 'body');
    const record = core.getFinding(auth.organizationId, String(req.params.id));
    if (!record) throw notFound('Finding not found.');
    const note = transaction(db, () => {
      const created = addFindingNote(db, auth.organizationId, record.finding.id, auth.userId, input.note);
      recordAudit(db, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'finding.note_added',
        resourceType: 'finding',
        resourceId: record.finding.id,
        metadata: { noteId: created.id, length: input.note.length },
        ip: req.ip ?? null,
      });
      return created;
    });
    res.status(201).json({ note, notes: listFindingNotes(db, auth.organizationId, record.finding.id) });
  });

  router.post('/what-if/studio', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const input = parseInput(studioSchema, req.body, 'body');
    for (const action of input.actions) {
      if (!STUDIO_ACTIONS.includes(action.action)) throw badRequest(`Unsupported simulation action: ${action.action}`);
    }
    const result = simulateStudio(db, auth.organizationId, input.actions);
    recordAudit(db, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'prioritization.studio_simulation',
      resourceType: 'organization',
      resourceId: auth.organizationId,
      metadata: {
        actions: input.actions,
        findingsRemoved: result.risk?.removedFindings.length ?? 0,
        chainsResolved: result.risk?.resolvedChains.length ?? 0,
        pathsEliminated: result.paths?.eliminated.length ?? 0,
      },
      ip: req.ip ?? null,
    });
    res.json(result);
  });

  return router;
}
