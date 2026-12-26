import { Router } from 'express';
import type { Db } from '../db/database.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import { getPrivilegeModel } from '../modules/privilege-repository.js';

/** Read-only view of the current PRIVILEGE access snapshot for the UI. */
export function privilegeRouter(db: Db): Router {
  const router = Router();

  router.get('/privilege/model', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const model = getPrivilegeModel(db, auth.organizationId);
    res.json({
      ...model,
      rules: {
        version: 'privilege-rules-0.1',
        dormantRoleDays: 90,
        broadSensitiveGrantThreshold: 5,
      },
    });
  });

  return router;
}
