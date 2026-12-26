import { Router } from 'express';
import { createAssetInputSchema, updateAssetInputSchema } from '@surface/shared';
import type { Db } from '../db/database.js';
import { notFound } from '../lib/errors.js';
import { parseInput, parseLimit } from '../lib/validate.js';
import { getAuth, requirePermission } from '../middleware/auth.js';
import { createAsset, getAsset, listAssets, updateAsset } from '../modules/assets.js';
import { recordAudit } from '../audit/service.js';
import { listFindings } from '../core/repository.js';
import { listLatestAssessments, listSubjectAssessments } from '../core/riskRepository.js';
import { isActiveFinding, recomputeOrganizationRisk } from '../core/riskService.js';
import { transaction } from '../db/database.js';
import { assetMayAffectAttackPaths, reconcileAttackmapPaths } from '../modules/attackmap-reconcile.js';

export function assetsRouter(db: Db): Router {
  const router = Router();

  router.get('/assets', requirePermission('assets:read'), (req, res) => {
    const auth = getAuth(req);
    const limit = parseLimit(req.query.limit, 100, 200);
    res.json({ items: listAssets(db, auth.organizationId, limit) });
  });

  router.get('/assets/:id', requirePermission('assets:read'), (req, res) => {
    const auth = getAuth(req);
    const asset = getAsset(db, auth.organizationId, String(req.params.id));
    if (!asset) throw notFound('Asset not found.');
    res.json(asset);
  });

  /**
   * Asset risk view: the persisted context, current asset assessment, assessment
   * history with previous-score comparison, and the findings that affect it.
   */
  router.get('/assets/:id/risk', requirePermission('assets:read'), (req, res) => {
    const auth = getAuth(req);
    const asset = getAsset(db, auth.organizationId, String(req.params.id));
    if (!asset) throw notFound('Asset not found.');
    const history = listSubjectAssessments(db, auth.organizationId, 'asset', asset.id, 25);
    const assessment = history[0] ?? null;
    const latest = new Map(listLatestAssessments(db, auth.organizationId).map((a) => [`${a.subject.type}:${a.subject.id}`, a]));
    const findings = listFindings(db, auth.organizationId)
      .filter((f) => f.affectedEntities.some((e) => e.kind === 'asset' && e.id === asset.id))
      .map((finding) => ({
        ...finding,
        assessment: isActiveFinding(finding) ? (latest.get(`finding:${finding.id}`) ?? null) : null,
      }))
      .sort((a, b) => (b.assessment?.score ?? -1) - (a.assessment?.score ?? -1) || a.title.localeCompare(b.title));
    const openFindings = findings.filter((f) => isActiveFinding(f)).length;
    res.json({ asset, assessment, history, findings, openFindings });
  });

  router.post('/assets', requirePermission('assets:write'), (req, res) => {
    const auth = getAuth(req);
    const input = parseInput(createAssetInputSchema, req.body, 'body');
    const asset = createAsset(db, auth.organizationId, input);
    // A new asset gets an initial (score 0) assessment so its risk view is never empty.
    recomputeOrganizationRisk(db, auth.organizationId);
    recordAudit(db, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'asset.created',
      resourceType: 'asset',
      resourceId: asset.id,
      metadata: { name: asset.name, type: asset.type },
      ip: req.ip,
    });
    res.status(201).json(asset);
  });

  /**
   * Edit criticality, environment, owner or persisted context. Every accepted
   * change appends new risk assessments; history rows are never rewritten.
   */
  router.patch('/assets/:id', requirePermission('assets:write'), (req, res) => {
    const auth = getAuth(req);
    const input = parseInput(updateAssetInputSchema, req.body, 'body');
    const outcome = transaction(db, () => {
      const result = updateAsset(db, auth.organizationId, String(req.params.id), input);
      if (!result) return null;
      let riskRecalculated = false;
      let pathsReconciled = false;
      if (result.changed.includes('criticality') || result.changed.includes('context')) {
        // Asset exposure/criticality feeds path entries and path severity. If the
        // asset participates in the model graph, refresh persisted path findings
        // in the same transaction as the edit and risk recalculation.
        if (assetMayAffectAttackPaths(db, auth.organizationId, result.asset.id)) {
          const summary = reconcileAttackmapPaths(db, auth.organizationId, {
            trigger: 'asset_updated',
            changedAssetId: result.asset.id,
            actorUserId: auth.userId,
            ip: req.ip ?? null,
          });
          pathsReconciled = summary.ran && summary.inserted + summary.updated + summary.resolved > 0;
        }
        recomputeOrganizationRisk(db, auth.organizationId);
        riskRecalculated = true;
      }
      recordAudit(db, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: 'asset.updated',
        resourceType: 'asset',
        resourceId: result.asset.id,
        metadata: {
          changed: result.changed,
          previousCriticality: result.previousCriticality,
          criticality: result.asset.criticality,
          riskRecalculated,
          pathsReconciled,
        },
        ip: req.ip ?? null,
      });
      return { result, riskRecalculated, pathsReconciled };
    });
    if (!outcome) throw notFound('Asset not found.');
    const { result, riskRecalculated, pathsReconciled } = outcome;
    const history = listSubjectAssessments(db, auth.organizationId, 'asset', result.asset.id, 25);
    res.json({
      asset: result.asset,
      changed: result.changed,
      riskRecalculated,
      pathsReconciled,
      assessment: history[0] ?? null,
      previousAssessment: history[1] ?? null,
      history,
    });
  });

  return router;
}
