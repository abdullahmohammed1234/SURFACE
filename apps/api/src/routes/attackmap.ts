import { Router } from 'express';
import { z } from 'zod';
import type { Db } from '../db/database.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import { parseInput } from '../lib/validate.js';
import {
  countAttackmapModel,
  getAttackmapGraphSnapshot,
  listAttackmapAssets,
  listAttackmapRelationshipRows,
  listAttackmapServices,
} from '../modules/attackmap-repository.js';
import { getLiveAttackPaths, SIMULATION_ACTIONS, simulateAttackmapRemediation } from '../modules/attackmap-service.js';
import { listScanRuns } from '../modules/vulntrace-repository.js';
import { ATTACKMAP_PATH_RULES_VERSION, PATH_LIMITS } from '../engines/attackmap/paths.js';
import { ATTACKMAP_LIMITS, ATTACKMAP_RELATIONSHIP_TYPES, SERVICE_EXPOSURES } from '../engines/attackmap/parser.js';

const whatIfSchema = z
  .object({
    action: z.enum(['remove_relationship', 'restrict_assignment', 'fix_vulnerability', 'remove_exposure', 'isolate_service']),
    targetId: z.string().trim().min(1).max(240),
  })
  .strict();

/** Read-only ATTACKMAP endpoints: infrastructure model, live path analysis, what-if simulation. */
export function attackmapRouter(db: Db): Router {
  const router = Router();

  router.get('/attackmap/model', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const organizationId = auth.organizationId;
    const assets = listAttackmapAssets(db, organizationId);
    const services = listAttackmapServices(db, organizationId);
    const relationships = listAttackmapRelationshipRows(db, organizationId).map((rel) => ({
      id: rel.id,
      type: rel.type,
      from: rel.from,
      to: rel.to,
      verification: rel.verification,
      confidence: rel.confidence,
      provenance: rel.attributes?.provenance ?? 'imported model',
      evidenceIds: rel.evidenceIds,
      derivedFromServiceHost: rel.attributes?.derivedFromServiceHost === 'true',
      dedupKey: rel.dedupKey,
    }));
    const relationshipsByType: Record<string, number> = {};
    for (const rel of relationships) relationshipsByType[rel.type] = (relationshipsByType[rel.type] ?? 0) + 1;
    const latestImport = listScanRuns(db, organizationId, { engine: 'attackmap', limit: 1 })[0] ?? null;
    res.json({
      organizationId,
      simulation: false,
      assets,
      services,
      relationships,
      counts: {
        ...countAttackmapModel(db, organizationId),
        internetExposedAssets: assets.filter((asset) => asset.effectiveInternetExposed).length,
        internetExposedServices: services.filter((service) => service.exposure === 'internet').length,
        relationshipsByType,
      },
      graph: getAttackmapGraphSnapshot(db, organizationId),
      latestImport,
      rules: {
        pathRulesVersion: ATTACKMAP_PATH_RULES_VERSION,
        algorithmVersion: 'surface-risk-0.2',
        relationshipTypes: ATTACKMAP_RELATIONSHIP_TYPES,
        serviceExposures: SERVICE_EXPOSURES,
      },
      limits: {
        import: ATTACKMAP_LIMITS,
        path: PATH_LIMITS,
      },
      simulationActions: SIMULATION_ACTIONS,
      disclaimer:
        'The infrastructure map reflects only the uploaded model and linked findings for this organization. Missing relationships are not proof that a relationship does not exist, and modeled attack paths are potential paths, not incidents.',
    });
  });

  router.get('/attackmap/paths', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    res.json(getLiveAttackPaths(db, auth.organizationId));
  });

  router.post('/attackmap/what-if', requirePermission('findings:read'), (req, res) => {
    const auth = getAuth(req);
    const input = parseInput(whatIfSchema, req.body, 'body');
    const result = simulateAttackmapRemediation(db, auth.organizationId, input.action, input.targetId, {
      userId: auth.userId,
      ip: req.ip ?? null,
    });
    res.json(result);
  });

  return router;
}
