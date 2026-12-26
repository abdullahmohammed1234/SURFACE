import { Router } from 'express';
import { z } from 'zod';
import type { Db } from '../db/database.js';
import { notFound } from '../lib/errors.js';
import { parseInput, parseLimit } from '../lib/validate.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import { getAssessmentById } from '../core/riskRepository.js';
import { getPriorities, simulateWhatIf } from '../core/riskService.js';
import { recordAudit } from '../audit/service.js';

export const whatIfSchema = z
  .object({
    findingIds: z.array(z.string().min(1).max(120)).max(500).optional(),
    packageIds: z.array(z.string().min(1).max(300)).max(200).optional(),
  })
  .strict();

export function riskRouter(db: Db): Router {
  const router = Router();

  router.get('/priorities', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const search = typeof req.query.q === 'string' ? req.query.q.slice(0, 200) : undefined;
    const limit = parseLimit(req.query.limit, 100, 200);
    const result = getPriorities(db, auth.organizationId, {
      severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
      verification: typeof req.query.verification === 'string' ? req.query.verification : undefined,
      status: typeof req.query.status === 'string' ? req.query.status : undefined,
      engine: typeof req.query.engine === 'string' ? req.query.engine : undefined,
      search,
    });
    res.json({
      algorithmVersion: result.algorithmVersion,
      total: result.items.length,
      items: result.items.slice(0, limit),
    });
  });

  router.get('/risk-assessments/:id', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const assessment = getAssessmentById(db, auth.organizationId, String(req.params.id));
    if (!assessment) throw notFound('Risk assessment not found.');
    res.json(assessment);
  });

  router.post('/prioritization/what-if', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const input = parseInput(whatIfSchema, req.body, 'body');
    const result = simulateWhatIf(db, auth.organizationId, input);
    recordAudit(db, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'prioritization.what_if',
      resourceType: 'organization',
      resourceId: auth.organizationId,
      metadata: { findingCount: result.targets.findingIds.length, packageCount: result.targets.packageIds.length },
      ip: req.ip ?? null,
    });
    res.json(result);
  });

  return router;
}
