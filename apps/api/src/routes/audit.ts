import { Router } from 'express';
import type { Db } from '../db/database.js';
import { parseLimit } from '../lib/validate.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import { listAuditLogs } from '../audit/service.js';

export function auditRouter(db: Db): Router {
  const router = Router();
  router.get('/audit-logs', requirePermission('audit:read'), (req, res) => {
    const auth = getAuth(req);
    const limit = parseLimit(req.query.limit, 100, 500);
    res.json({ items: listAuditLogs(db, auth.organizationId, limit) });
  });
  return router;
}
