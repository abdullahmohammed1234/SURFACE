import { Router } from 'express';
import { z } from 'zod';
import type { EngineId } from '@surface/shared';
import type { Db } from '../db/database.js';
import { badRequest, notFound } from '../lib/errors.js';
import { parseInput, parseLimit } from '../lib/validate.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import type { VulntraceScanService } from '../engines/vulntrace/service.js';
import type { PrivilegeScanService } from '../engines/privilege/service.js';
import type { AttackmapScanService } from '../engines/attackmap/service.js';
import type { GhostprintScanService } from '../engines/ghostprint/service.js';
import { getScanRun, listScanPackages, listScanRuns } from '../modules/vulntrace-repository.js';
import { getScanDependencyGraph } from '../modules/scan-graph.js';

/** Maximum manifest payload: 2 MB of file text plus JSON escaping overhead. */
export const SCAN_BODY_LIMIT = '3mb';
export const MAX_MANIFEST_CHARS = 2 * 1024 * 1024;

export const submitScanSchema = z
  .object({
    filename: z.string().trim().min(1).max(160),
    content: z.string().min(1).max(MAX_MANIFEST_CHARS),
    engine: z.enum(['vulntrace', 'privilege', 'attackmap', 'ghostprint']).optional(),
  })
  .strict();

export function scansRouter(
  db: Db,
  scanService: VulntraceScanService,
  privilegeService: PrivilegeScanService,
  attackmapService: AttackmapScanService,
  ghostprintService: GhostprintScanService,
): Router {
  const router = Router();

  router.post('/scans', requirePermission('scans:run'), (req, res) => {
    const auth = getAuth(req);
    const input = parseInput(submitScanSchema, req.body, 'body');
    const engine = input.engine ?? 'vulntrace';
    const submitInput = {
      organizationId: auth.organizationId,
      userId: auth.userId,
      filename: input.filename,
      content: input.content,
      ip: req.ip,
    };
    const scan =
      engine === 'privilege'
        ? privilegeService.submitScan(submitInput)
        : engine === 'attackmap'
          ? attackmapService.submitScan(submitInput)
          : engine === 'ghostprint'
            ? ghostprintService.submitScan(submitInput)
            : scanService.submitScan(submitInput);
    res.status(202).json({ scan });
  });

  router.get('/scans', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const engine = typeof req.query.engine === 'string' && req.query.engine.length > 0 ? (req.query.engine as EngineId) : undefined;
    if (engine && engine !== 'vulntrace' && engine !== 'privilege' && engine !== 'attackmap' && engine !== 'ghostprint') {
      res.json({ items: [] });
      return;
    }
    const limit = parseLimit(req.query.limit, 50, 200);
    res.json({ items: listScanRuns(db, auth.organizationId, { limit, engine }) });
  });

  router.get('/scans/:id', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const scan = getScanRun(db, auth.organizationId, String(req.params.id));
    if (!scan) throw notFound('Scan run not found.');
    res.json({ scan });
  });

  router.get('/scans/:id/packages', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const scan = getScanRun(db, auth.organizationId, String(req.params.id));
    if (!scan) throw notFound('Scan run not found.');
    if (scan.engine !== 'vulntrace') throw badRequest('Package inventory is only available for VULNTRACE scans.');
    res.json({ scanRunId: scan.id, items: listScanPackages(db, auth.organizationId, scan.id) });
  });

  /** Scan-scoped dependency graph for VULNTRACE (bounded and truncation-flagged). */
  router.get('/scans/:id/graph', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const scan = getScanRun(db, auth.organizationId, String(req.params.id));
    if (!scan) throw notFound('Scan run not found.');
    if (scan.engine !== 'vulntrace') throw badRequest('Dependency graphs are only available for VULNTRACE scans.');
    const limitParam = typeof req.query.limit === 'string' ? Number(req.query.limit) : undefined;
    const limit = Number.isFinite(limitParam) ? Number(limitParam) : undefined;
    res.json(getScanDependencyGraph(db, auth.organizationId, scan, { limit }));
  });

  return router;
}
