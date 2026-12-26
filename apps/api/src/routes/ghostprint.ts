import { Router } from 'express';
import type { Db } from '../db/database.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import { getGhostprintOverview, listGhostprintObservations } from '../modules/ghostprint-repository.js';
import { listScanRuns } from '../modules/vulntrace-repository.js';
import { GHOSTPRINT_RULES, GHOSTPRINT_RULES_VERSION } from '../engines/ghostprint/rules.js';
import {
  GHOSTPRINT_CATEGORY_BY_TYPE,
  GHOSTPRINT_COLLECTION_METHODS,
  GHOSTPRINT_LIMITS,
  GHOSTPRINT_RECORD_TYPES,
} from '../engines/ghostprint/parser.js';

const DISCLAIMER =
  'GHOSTPRINT analyzes only authorized organizational exposure observations supplied by this workspace. It does not perform network discovery, scanning, crawling or collection, and it never claims compromise, breach or unauthorized access from public exposure alone.';

/** Read-only GHOSTPRINT endpoints: exposure overview, stored observations and rules metadata. */
export function ghostprintRouter(db: Db): Router {
  const router = Router();

  const rulesPayload = () => ({
    version: GHOSTPRINT_RULES_VERSION,
    rules: GHOSTPRINT_RULES.map((rule) => ({ ...rule })),
    recordTypes: GHOSTPRINT_RECORD_TYPES,
    categories: GHOSTPRINT_CATEGORY_BY_TYPE,
    collectionMethods: GHOSTPRINT_COLLECTION_METHODS,
  });

  router.get('/ghostprint/model', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const organizationId = auth.organizationId;
    const overview = getGhostprintOverview(db, organizationId);
    const latestImport = listScanRuns(db, organizationId, { engine: 'ghostprint', limit: 1 })[0] ?? null;
    res.json({
      organizationId,
      simulation: false,
      ...overview,
      latestImport,
      rules: { version: GHOSTPRINT_RULES_VERSION, count: GHOSTPRINT_RULES.length },
      limits: GHOSTPRINT_LIMITS,
      disclaimer: DISCLAIMER,
    });
  });

  router.get('/ghostprint/rules', requirePermission('findings:read'), (_req, res) => {
    res.json(rulesPayload());
  });

  router.get('/ghostprint/observations', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const rawLimit = typeof req.query.limit === 'string' ? Number(req.query.limit) : undefined;
    const rawOffset = typeof req.query.offset === 'string' ? Number(req.query.offset) : undefined;
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Number(rawLimit), 1), 500) : 200;
    const offset = Number.isFinite(rawOffset) ? Math.max(Number(rawOffset), 0) : 0;
    const recordType = typeof req.query.recordType === 'string' && req.query.recordType.length > 0 ? req.query.recordType : undefined;
    const category = typeof req.query.category === 'string' && req.query.category.length > 0 ? req.query.category : undefined;
    const domain = typeof req.query.domain === 'string' && req.query.domain.length > 0 ? req.query.domain : undefined;
    const q = typeof req.query.q === 'string' ? req.query.q.slice(0, 200) : undefined;
    const result = listGhostprintObservations(db, auth.organizationId, { recordType, category, domain, q, limit, offset });
    res.json({ items: result.items, total: result.total, limit, offset });
  });

  return router;
}
